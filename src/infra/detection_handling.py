"""Core-owned handling, immutable audit and atomic metadata delivery."""

import hashlib
import time
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from ..management.delegation import audit_identity, transaction_fences
from ..management.detection_handling import initial, validate
from ..management.detection_query import canonical
from .detection_consumers import ConsumerError
from .detection_feed import _decode, _encode, _json


class DetectionHandling:
    def __init__(self, feed, source, identity):
        if not isinstance(identity, str) or not 1 <= len(identity) <= 512:
            raise ConsumerError("invalid_detection_id", 400)
        self.feed, self.source, self.identity = feed, source, identity
        self.digest = hashlib.sha256(identity.encode()).hexdigest()
        self.key = {"pk": "handling#" + self.digest, "sequence": 0}

    def _get(self, key):
        raw = self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(key), ConsistentRead=True
        ).get("Item")
        return _decode(raw) if raw else None

    def _index(self):
        row = self._get(self.feed._identity_key(self.identity))
        if not row or int(row.get("expires_at", 0)) <= time.time():
            raise ConsumerError("detection_not_found_or_expired", 404)
        if "source_key" not in row:
            raise ConsumerError("detection_index_backfill_required", 409)
        return row

    def read(self):
        self.feed._head()
        row = self._get(self.key)
        if row:
            return {"detection_id": self.identity, "handling": row["handling"]}
        self._index()
        return {"detection_id": self.identity, "handling": initial()}

    def history(self, query):
        if set(query) - {"after", "limit"}:
            raise ValueError("Unsupported audit query")
        after, limit = int(query.get("after", "0")), int(query.get("limit", "50"))
        if after < 0 or not 1 <= limit <= 100:
            raise ValueError("Invalid audit page")
        self.read()
        page = self.feed.ddb.query(
            TableName=self.feed.table_name,
            ConsistentRead=True,
            KeyConditionExpression="pk = :pk AND #seq > :after",
            ExpressionAttributeNames={"#seq": "sequence"},
            ExpressionAttributeValues=_encode({":pk": self.key["pk"], ":after": after}),
            Limit=limit,
        )
        rows = [_decode(row) for row in page.get("Items", [])]
        return {
            "detection_id": self.identity,
            "items": [
                {k: v for k, v in row.items() if k not in {"pk", "sequence"}} for row in rows
            ],
            "next_after": str(rows[-1]["sequence"]) if page.get("LastEvaluatedKey") else None,
        }

    def update(self, body, actor):
        # Validate all input, including rejecting caller-supplied actor/verified SIEM fields.
        validate(body, initial())
        request_digest = hashlib.sha256(canonical(body).encode()).hexdigest()
        request_key = {
            "pk": "handling-request#" + self.digest + "#" + body["request_id"],
            "sequence": 0,
        }
        self.feed._head()
        prior = self._get(request_key)
        if prior:
            if prior["request_digest"] != request_digest or prior["actor"] != actor:
                raise ConsumerError("handling_request_conflict")
            return {
                "detection_id": self.identity,
                "handling": prior["handling"],
                "idempotent": True,
            }
        head = self.feed._head()
        if not head:
            raise ConsumerError("detection_feed_unavailable", 503)
        index = self._index()
        stored = self._get(self.key)
        previous = stored["handling"] if stored else initial()
        if previous["rev"] != body["expected_rev"]:
            raise ConsumerError("handling_revision_conflict")
        updated = validate(body, previous)
        at = datetime.now(UTC).isoformat()
        updated.update(rev=int(previous["rev"]) + 1, updated_at=at, updated_by=actor)
        raw = self.feed.ddb.get_item(
            TableName=self.source, Key=_encode(index["source_key"]), ConsistentRead=True
        ).get("Item")
        payload = _decode(raw) if raw else {}
        if not payload or int(payload.get("expires_at", 0)) <= time.time():
            raise ConsumerError("detection_evidence_expired", 410)
        if hashlib.sha256(canonical(payload).encode()).hexdigest() != index["payload_sha256"]:
            raise ConsumerError("detection_evidence_integrity_failure", 502)
        encoded = _json(payload)
        entry_body = {"payload": payload}
        if len(encoded) > 200_000:
            if not self.feed.s3 or not self.feed.bucket:
                raise ConsumerError("detection_payload_storage_unavailable", 503)
            sha = hashlib.sha256(encoded).hexdigest()
            key = "detection-feed/" + sha + ".json"
            self.feed.s3.put_object(
                Bucket=self.feed.bucket,
                Key=key,
                Body=encoded,
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )
            entry_body = {"payload_key": key, "payload_sha256": sha}
        event = {
            "detection_id": self.identity,
            "rev": updated["rev"],
            "actor": actor,
            "request_id": body["request_id"],
            "reason": body["reason"],
            "at": at,
            "before": previous,
            "after": updated,
        }
        if audit_identity():
            event["identity"] = audit_identity()
        for _ in range(6):
            current = self.feed._head()
            if not current or current["epoch"] != head["epoch"]:
                raise ConsumerError("handling_feed_changed")
            sequence = int(current["last_sequence"]) + 1
            entry = {
                "pk": "detections",
                "sequence": sequence,
                "epoch": head["epoch"],
                "schema_version": "1.2.0",
                "change_type": "detection.handling_updated",
                "detection_id": self.identity,
                "revision": updated["rev"],
                "kind": index["kind"],
                "committed_at": at,
                "indexed_committed_at": index["committed_at"],
                "source_expires_at": int(index["expires_at"]),
                "handling": updated,
                "expires_at": int(time.time()) + self.feed.retention_days * 86400,
                **entry_body,
            }
            guard = "handling.rev = :rev" if stored else "attribute_not_exists(handling)"
            values = {":rev": previous["rev"]} if stored else {}
            try:
                self.feed.ddb.transact_write_items(
                    TransactItems=[
                        *transaction_fences(),
                        {
                            "Update": {
                                "TableName": self.feed.table_name,
                                "Key": _encode({"pk": "detections", "sequence": 0}),
                                "UpdateExpression": "SET last_sequence = :next",
                                "ConditionExpression": "epoch = :epoch AND last_sequence = :last",
                                "ExpressionAttributeValues": _encode(
                                    {
                                        ":epoch": head["epoch"],
                                        ":last": current["last_sequence"],
                                        ":next": sequence,
                                    }
                                ),
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.feed.table_name,
                                "Item": _encode(
                                    {**self.key, "detection_id": self.identity, "handling": updated}
                                ),
                                "ConditionExpression": guard,
                                "ExpressionAttributeValues": _encode(values),
                            }
                            if values
                            else {
                                "TableName": self.feed.table_name,
                                "Item": _encode(
                                    {**self.key, "detection_id": self.identity, "handling": updated}
                                ),
                                "ConditionExpression": guard,
                            }
                        },
                        {
                            "Update": {
                                "TableName": self.feed.table_name,
                                "Key": _encode(self.feed._identity_key(self.identity)),
                                "UpdateExpression": "SET handling = :handling",
                                "ConditionExpression": "attribute_exists(pk) AND expires_at > :now AND "
                                + guard,
                                "ExpressionAttributeValues": _encode(
                                    {**values, ":handling": updated, ":now": int(time.time())}
                                ),
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.feed.table_name,
                                "Item": _encode(
                                    {"pk": self.key["pk"], "sequence": updated["rev"], **event}
                                ),
                                "ConditionExpression": "attribute_not_exists(pk)",
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.feed.table_name,
                                "Item": _encode(
                                    {
                                        **request_key,
                                        "request_digest": request_digest,
                                        "actor": actor,
                                        "handling": updated,
                                    }
                                ),
                                "ConditionExpression": "attribute_not_exists(pk)",
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.feed.table_name,
                                "Item": _encode(entry),
                                "ConditionExpression": "attribute_not_exists(pk)",
                            }
                        },
                    ]
                )
                return {"detection_id": self.identity, "handling": updated, "idempotent": False}
            except ClientError as error:
                if error.response["Error"]["Code"] != "TransactionCanceledException":
                    raise
                prior = self._get(request_key)
                if prior:
                    if prior["request_digest"] != request_digest or prior["actor"] != actor:
                        raise ConsumerError("handling_request_conflict") from None
                    return {
                        "detection_id": self.identity,
                        "handling": prior["handling"],
                        "idempotent": True,
                    }
                actual = self._get(self.key)
                if (actual["handling"]["rev"] if actual else 0) != previous["rev"]:
                    raise ConsumerError("handling_revision_conflict") from None
        raise ConsumerError("handling_busy")
