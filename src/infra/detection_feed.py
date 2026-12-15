"""Account-local durable detection journal.

A conditional sequence update, journal entry and source detection share one
DynamoDB transaction. Event timestamps are evidence, never delivery checkpoints.
The sequence partition is local to one Core installation, not fleet-wide.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

from ..management.detection_query import canonical, index_record
from .serialization import dynamodb_safe, json_default

_SERIALIZER = TypeSerializer()
_DESERIALIZER = TypeDeserializer()
_PARTITION = "detections"
_INLINE_BYTES = 200_000
_PAYLOAD_BYTES = 1_000_000
_PAGE_BYTES = 1_200_000


def payload_bucket() -> str:
    """A restored feed may use its own bucket without moving raw ingestion data."""
    return os.getenv("DETECTION_PAYLOAD_BUCKET") or os.getenv("INGESTION_BUCKET", "")


def _encode(value: dict) -> dict:
    return {key: _SERIALIZER.serialize(item) for key, item in dynamodb_safe(value).items()}


def _decode(value: dict) -> dict:
    return {key: _DESERIALIZER.deserialize(item) for key, item in value.items()}


def _json(value: Any) -> bytes:
    return json.dumps(value, default=json_default, sort_keys=True, separators=(",", ":")).encode()


def _cursor(epoch: str, sequence: int) -> str:
    return (
        base64.urlsafe_b64encode(_json({"version": 1, "epoch": epoch, "sequence": sequence}))
        .decode()
        .rstrip("=")
    )


def _position(token: str, epoch: str) -> int:
    try:
        if not isinstance(token, str) or len(token) > 512:
            raise ValueError
        value = json.loads(
            base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        )
        if set(value) != {"version", "epoch", "sequence"} or value["version"] != 1:
            raise ValueError
        if value["epoch"] != epoch:
            raise ValueError("Cursor belongs to another feed incarnation")
        sequence = value["sequence"]
        if type(sequence) is not int or sequence < 0 or sequence > 10**18:
            raise ValueError
        return sequence
    except (ValueError, TypeError, KeyError, UnicodeDecodeError) as error:
        raise ValueError(
            "Invalid detection feed cursor; use a cursor from this deployment"
        ) from error


class RetentionGap(Exception):
    def __init__(self, head_cursor: str):
        super().__init__(
            "Detection replay is incomplete. Backfill or explicitly reset this consumer."
        )
        self.head_cursor = head_cursor


class FeedStorageError(Exception):
    def __init__(self, code, status=410):
        self.code = code
        self.status = status
        super().__init__(code)


class DetectionFeed:
    def __init__(self, ddb, table_name: str, *, s3=None, bucket: str = "", retention_days: int = 7):
        if not table_name or not 7 <= retention_days <= 30:
            raise ValueError("A feed table and retention between 7 and 30 days are required")
        self.ddb, self.table_name = ddb, table_name
        self.s3, self.bucket, self.retention_days = s3, bucket, retention_days

    def require_active(self, head=None):
        """Readers fail closed during upgrades; native detection commits keep running."""
        head = self._head() if head is None else head
        if os.getenv("DETECTION_ACTIVATION_REQUIRED") == "true":
            activation = head.get("activation", {})
            runtime = os.getenv("DETECTION_RUNTIME_ID", "")
            if (
                len(runtime) != 64
                or activation.get("runtime_sha256") != runtime
                or activation.get("epoch") != head.get("epoch")
                or activation.get("table_id") != head.get("table_id")
            ):
                raise FeedStorageError("detection_activation_required", 503)
        return head

    def storage_identity(self):
        # No process-wide cache: restore/recreation can reuse the table name.
        table = self.ddb.describe_table(TableName=self.table_name)["Table"]
        identity = table.get("TableId")
        if table.get("TableStatus") != "ACTIVE" or not isinstance(identity, str) or not identity:
            raise FeedStorageError("detection_feed_storage_identity_unavailable")
        return identity

    def _raw_head(self):
        key = _encode({"pk": _PARTITION, "sequence": 0})
        head = self.ddb.get_item(TableName=self.table_name, Key=key, ConsistentRead=True).get(
            "Item"
        )
        return _decode(head) if head else {}

    def _head(self, *, initialize: bool = False) -> dict:
        identity = self.storage_identity()
        head = self._raw_head()
        if head:
            if head.get("table_id") != identity:
                raise FeedStorageError("detection_feed_storage_recovery_required")
            return head
        if not initialize:
            return {}
        if self.ddb.query(
            TableName=self.table_name,
            ConsistentRead=True,
            Limit=1,
            KeyConditionExpression="pk = :pk AND #seq > :zero",
            ExpressionAttributeNames={"#seq": "sequence"},
            ExpressionAttributeValues=_encode({":pk": _PARTITION, ":zero": 0}),
        ).get("Items"):
            raise FeedStorageError("detection_feed_head_missing")
        candidate = {
            "pk": _PARTITION,
            "sequence": 0,
            "epoch": uuid.uuid4().hex,
            "last_sequence": 0,
            "started_at": datetime.now(UTC).isoformat(),
            "table_id": identity,
            "start_sequence": 0,
        }
        try:
            self.ddb.put_item(
                TableName=self.table_name,
                Item=_encode(candidate),
                ConditionExpression="attribute_not_exists(pk)",
            )
            return candidate
        except ClientError as error:
            if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            return self._head()

    def _source(self, table: str, item: dict) -> dict:
        key = {"severity_bucket": item["severity_bucket"], "timestamp": item["timestamp"]}
        result = self.ddb.get_item(TableName=table, Key=_encode(key), ConsistentRead=True).get(
            "Item"
        )
        return _decode(result) if result else {}

    def _identity_key(self, identity: str) -> dict:
        return {"pk": "identity#" + hashlib.sha256(identity.encode()).hexdigest(), "sequence": 0}

    def _seen(self, identity: str) -> bool:
        item = self.ddb.get_item(
            TableName=self.table_name,
            Key=_encode(self._identity_key(identity)),
            ConsistentRead=True,
        ).get("Item")
        return bool(item and int(_decode(item)["expires_at"]) > time.time())

    def commit_detection(self, source_table: str, item: dict) -> bool:
        """Commit once; caller retries a transaction failure through its durable queue.

        Existing detections pre-dating feed activation are not automatically
        replayed. Backfill is a separate explicit operation.
        """
        if not isinstance(item.get("detection_id"), str) or not item["detection_id"]:
            raise ValueError("Detection identity is required for durable delivery")
        stored = self._source(source_table, item)
        if stored:
            if stored.get("detection_id") != item["detection_id"]:
                raise ValueError("Different detections cannot share the same source key")
            return False
        if self._seen(item["detection_id"]):
            return False
        # This reserved payload field is overwritten only at the durable writer.
        # It extends the open evidence object without changing the feed envelope.
        provenance = item.get("provenance") or {}
        live = (
            item.get("evaluation_mode") == "production"
            and isinstance(provenance, dict)
            and provenance.get("mode", "live" if not item.get("integration_id") else None) == "live"
        )
        item = {
            **item,
            "_opencdr_delivery": {"schema": "1.0.0", "origin": "live" if live else "ineligible"},
        }
        payload = _json(item)
        if len(payload) > _PAYLOAD_BYTES:
            raise ValueError("Detection payload exceeds the feed byte limit")
        digest = hashlib.sha256(payload).hexdigest()
        body: dict[str, Any] = {"payload": item}
        if len(payload) > _INLINE_BYTES:
            if not self.s3 or not self.bucket:
                raise ValueError("Large detections require the feed payload bucket")
            key = f"detection-feed/{digest}.json"
            self.s3.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=payload,
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )
            body = {"payload_key": key, "payload_sha256": digest}
        for attempt in range(6):
            head = self._head(initialize=True)
            previous = int(head["last_sequence"])
            sequence = previous + 1
            now = datetime.now(UTC)
            entry = {
                "pk": _PARTITION,
                "sequence": sequence,
                "epoch": head["epoch"],
                "schema_version": "1.2.0",
                "change_type": "detection.created",
                "detection_id": item["detection_id"],
                "revision": 1,
                "kind": "correlation" if item.get("item_type") == "correlation" else "signal",
                "committed_at": now.isoformat(),
                "expires_at": int(now.timestamp()) + self.retention_days * 86400,
                **body,
            }
            try:
                self.ddb.transact_write_items(
                    TransactItems=[
                        {
                            "Update": {
                                "TableName": self.table_name,
                                "Key": _encode({"pk": _PARTITION, "sequence": 0}),
                                "UpdateExpression": "SET last_sequence = :next",
                                "ConditionExpression": "last_sequence = :previous AND epoch = :epoch",
                                "ExpressionAttributeValues": _encode(
                                    {
                                        ":next": sequence,
                                        ":previous": previous,
                                        ":epoch": head["epoch"],
                                    }
                                ),
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.table_name,
                                "Item": _encode(entry),
                                "ConditionExpression": "attribute_not_exists(pk)",
                            }
                        },
                        {
                            "Put": {
                                "TableName": source_table,
                                "Item": _encode(item),
                                "ConditionExpression": "attribute_not_exists(severity_bucket)",
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.table_name,
                                "Item": _encode(
                                    {
                                        **self._identity_key(item["detection_id"]),
                                        **index_record(
                                            ":".join(
                                                (
                                                    os.getenv("OPENCDR_ACCOUNT_ID", ""),
                                                    os.getenv(
                                                        "OPENCDR_HOME_REGION",
                                                        os.getenv("AWS_REGION", ""),
                                                    ),
                                                    os.getenv("STAGE", "dev"),
                                                )
                                            ),
                                            {
                                                "account_id": os.getenv("OPENCDR_ACCOUNT_ID", ""),
                                                "home_region": os.getenv(
                                                    "OPENCDR_HOME_REGION",
                                                    os.getenv("AWS_REGION", ""),
                                                ),
                                                "stage": os.getenv("STAGE", "dev"),
                                            },
                                            item,
                                            now.isoformat(),
                                            1,
                                            max(
                                                int(item.get("expires_at", 0)),
                                                int(now.timestamp()) + self.retention_days * 86400,
                                            ),
                                        ),
                                        "automation_origin": item["_opencdr_delivery"]["origin"],
                                        "source_key": {
                                            "severity_bucket": item["severity_bucket"],
                                            "timestamp": item["timestamp"],
                                        },
                                        "payload_sha256": hashlib.sha256(
                                            canonical(item).encode()
                                        ).hexdigest(),
                                        "expires_at": max(
                                            int(item.get("expires_at", 0)),
                                            int(now.timestamp()) + self.retention_days * 86400,
                                        ),
                                    }
                                ),
                                "ConditionExpression": "attribute_not_exists(pk) OR expires_at <= :now",
                                "ExpressionAttributeValues": _encode(
                                    {":now": int(now.timestamp())}
                                ),
                            }
                        },
                    ]
                )
                return True
            except ClientError as error:
                if error.response["Error"]["Code"] != "TransactionCanceledException":
                    raise
                reasons = error.response.get("CancellationReasons", [])
                if not reasons or any(
                    reason.get("Code")
                    not in {"None", "ConditionalCheckFailed", "TransactionConflict"}
                    for reason in reasons
                ):
                    raise
                stored = self._source(source_table, item)
                if stored:
                    if stored.get("detection_id") != item["detection_id"]:
                        raise ValueError(
                            "Different detections cannot share the same source key"
                        ) from error
                    return False
                if self._seen(item["detection_id"]):
                    return False
                # Desynchronize writers contending for the account-local head.
                # Re-read all transaction conditions on the next attempt; other
                # cancellation reasons must still fail without this retry.
                if attempt < 5:
                    time.sleep(random.uniform(0, min(0.25, 0.02 * 2**attempt)))
        raise RuntimeError("Detection feed is busy; retry the source write")

    def page(self, *, cursor: str | None = None, limit: int = 100, start: str = "earliest") -> dict:
        """Read a bounded consistent sequence range without advancing consumer state.

        Cursors are opaque, deployment-incarnation-bound positions, not credentials
        or proof of receipt. API authorization remains mandatory on every call.
        """
        if type(limit) is not int or not 1 <= limit <= 100 or start not in {"earliest", "latest"}:
            raise ValueError("Feed limit must be 1–100; start must be earliest or latest")
        if cursor and start != "earliest":
            raise ValueError("Specify either cursor or start, not both")
        head = self.require_active()
        if not head:
            if cursor:
                raise ValueError("Cursor does not belong to an initialized feed")
            return {
                "schema_version": "1.2.0",
                "items": [],
                "next_cursor": None,
                "head_cursor": None,
                "has_more": False,
                "started_at": None,
                "retention_days": self.retention_days,
            }
        high = int(head["last_sequence"])
        after = _position(cursor, head["epoch"]) if cursor else high if start == "latest" else 0
        if after > high:
            raise ValueError("Cursor is ahead of the durable feed")
        head_cursor = _cursor(head["epoch"], high)
        if after < int(head.get("start_sequence", 0)):
            raise RetentionGap(head_cursor)
        result = {
            "schema_version": "1.2.0",
            "items": [],
            "next_cursor": _cursor(head["epoch"], after),
            "head_cursor": head_cursor,
            "has_more": False,
            "started_at": head["started_at"],
            "retention_days": self.retention_days,
        }
        if after == high:
            return result
        rows = self.ddb.query(
            TableName=self.table_name,
            ConsistentRead=True,
            KeyConditionExpression="pk = :pk AND #seq BETWEEN :low AND :high",
            ExpressionAttributeNames={"#seq": "sequence"},
            ExpressionAttributeValues=_encode(
                {":pk": _PARTITION, ":low": after + 1, ":high": high}
            ),
            Limit=limit,
        ).get("Items", [])
        total = 0
        identities = set()
        for raw in rows:
            entry = _decode(raw)
            if (
                int(entry["sequence"]) != after + 1
                or int(entry["expires_at"]) <= time.time()
                or entry["epoch"] != head["epoch"]
            ):
                raise RetentionGap(head_cursor)
            # A historical import may repeat an already journaled identity.
            # Keep each page suitable for one atomic consumer transaction, which
            # cannot operate on the same destination item twice. Never skip it.
            if entry["detection_id"] in identities:
                break
            if "payload_key" in entry:
                if not self.s3 or not self.bucket:
                    raise RuntimeError("Feed payload storage is unavailable")
                body = self.s3.get_object(Bucket=self.bucket, Key=entry["payload_key"])["Body"]
                try:
                    payload = body.read(_PAYLOAD_BYTES + 1)
                finally:
                    body.close()
                if (
                    len(payload) > _PAYLOAD_BYTES
                    or hashlib.sha256(payload).hexdigest() != entry["payload_sha256"]
                ):
                    raise RuntimeError("Detection payload integrity check failed")
                entry["payload"] = json.loads(payload)
            public = {
                key: value
                for key, value in entry.items()
                if key not in {"pk", "epoch", "payload_key", "payload_sha256", "expires_at"}
            }
            size = len(_json(public))
            if result["items"] and total + size > _PAGE_BYTES:
                break
            result["items"].append(public)
            identities.add(entry["detection_id"])
            total += size
            after = int(entry["sequence"])
        if not result["items"]:
            raise RetentionGap(head_cursor)
        result.update(next_cursor=_cursor(head["epoch"], after), has_more=after < high)
        self.require_active()
        return result
