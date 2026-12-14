"""Principal-owned delivery receipts, separate from stateless browsing.

One outstanding page per consumer is replayed until acknowledged. A receipt is
an assertion by its authenticated consumer, not proof of the consumer's storage.
It never changes journal retention or deletes evidence.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from ..management.detection_query import canonical
from .detection_feed import RetentionGap, _cursor, _decode, _encode, _position

VERSION = "1.0.0"


class ConsumerError(Exception):
    def __init__(self, code, status=409):
        self.code, self.status = code, status
        super().__init__(code)


def principal(identity):
    """Use Gateway-authenticated immutable principal ID, never a supplied header.

    Role session names vary across Lambda invocations. Their unique role ID does
    not; deleting/recreating a same-named role produces a different owner.
    """
    arn, caller = identity.get("userArn"), identity.get("caller")
    if not isinstance(arn, str) or not isinstance(caller, str):
        raise ConsumerError("consumer_identity_unavailable", 403)
    match = re.fullmatch(r"arn:(aws(?:-us-gov|-cn)?):(iam|sts)::([0-9]{12}):(.+)", arn)
    identifier = caller.split(":", 1)[0]
    if not match or not re.fullmatch(r"(?:AROA|AIDA)[A-Z0-9]{12,64}", identifier):
        raise ConsumerError("consumer_identity_unavailable", 403)
    resource = match[4]
    if not (
        identifier.startswith("AROA")
        and (resource.startswith("assumed-role/") or resource.startswith("role/"))
        or identifier.startswith("AIDA")
        and resource.startswith("user/")
    ):
        raise ConsumerError("consumer_identity_unavailable", 403)
    return ":".join((match[1], match[3], identifier))


class DetectionConsumers:
    def __init__(self, feed, owner, name):
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", name):
            raise ConsumerError("invalid_consumer_id", 400)
        self.feed, self.owner, self.name = feed, owner, name
        self.key = {
            "pk": "consumer#" + hashlib.sha256(owner.encode()).hexdigest() + "#" + name,
            "sequence": 0,
        }

    def _load(self):
        raw = self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(self.key), ConsistentRead=True
        ).get("Item")
        if not raw:
            raise ConsumerError("consumer_not_found", 404)
        row = _decode(raw)
        if row.get("retired"):
            raise ConsumerError("consumer_retired", 410)
        return row

    def _head(self, row):
        head = self.feed.require_active()
        if not head or head["epoch"] != row["epoch"]:
            raise ConsumerError("consumer_feed_incarnation_changed", 410)
        if max(
            int(row["acknowledged_sequence"]), int(row.get("pending", {}).get("to_sequence", 0))
        ) > int(head["last_sequence"]):
            raise ConsumerError("consumer_feed_checkpoint_ahead", 410)
        return head

    def view(self, row=None):
        row = self._load() if row is None else row
        head = self._head(row)
        result = {k: v for k, v in row.items() if k not in {"pk", "sequence", "epoch", "owner"}}
        result.update(
            schema_version=VERSION,
            principal=self.owner,
            head_cursor=_cursor(head["epoch"], int(head["last_sequence"])),
            lag_records=max(0, int(head["last_sequence"]) - int(row["acknowledged_sequence"])),
            history_complete=False,
        )
        return result

    def register(self, body):
        if set(body) - {"initial_cursor", "checkpoint_sha256"}:
            raise ConsumerError("invalid_consumer_registration", 400)
        initial, digest = body.get("initial_cursor"), body.get("checkpoint_sha256")
        if (initial is None) != (digest is None) or (
            digest is not None
            and (not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest))
        ):
            raise ConsumerError("invalid_consumer_registration", 400)
        head = self.feed._head(initialize=True)
        self.feed.require_active(head)
        sequence = _position(initial, head["epoch"]) if initial is not None else 0
        if sequence > int(head["last_sequence"]):
            raise ConsumerError("consumer_checkpoint_ahead", 409)
        row = {
            **self.key,
            "owner": self.owner,
            "consumer_id": self.name,
            "epoch": head["epoch"],
            "rev": 1,
            "acknowledged_cursor": _cursor(head["epoch"], sequence),
            "acknowledged_sequence": sequence,
            "initial_cursor": _cursor(head["epoch"], sequence),
            "checkpoint_sha256": digest,
            "initialization": "declared_checkpoint" if initial is not None else "feed_start",
            "registered_at": datetime.now(UTC).isoformat(),
        }
        try:
            self.feed.ddb.put_item(
                TableName=self.feed.table_name,
                Item=_encode(row),
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as error:
            if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            existing = self._load()
            if any(existing[k] != row[k] for k in ("epoch", "initial_cursor", "checkpoint_sha256")):
                raise ConsumerError("consumer_registration_conflict") from None
            row = existing
        return self.view(row)

    def _feed_fence(self, row):
        fence = {
            "ConditionCheck": {
                "TableName": self.feed.table_name,
                "Key": _encode({"pk": "detections", "sequence": 0}),
                "ConditionExpression": "epoch = :epoch AND last_sequence >= :position",
                "ExpressionAttributeValues": _encode(
                    {
                        ":epoch": row["epoch"],
                        ":position": max(
                            int(row["acknowledged_sequence"]),
                            int(row.get("pending", {}).get("to_sequence", 0)),
                        ),
                    }
                ),
            }
        }
        if os.getenv("DETECTION_ACTIVATION_REQUIRED") == "true":
            condition = fence["ConditionCheck"]
            condition["ConditionExpression"] += (
                " AND activation.runtime_sha256 = :runtime AND activation.epoch = :epoch"
            )
            condition["ExpressionAttributeValues"][":runtime"] = {
                "S": os.getenv("DETECTION_RUNTIME_ID", "")
            }
        return fence

    def _save(self, previous, row):
        row = {**row, "rev": int(previous["rev"]) + 1}
        try:
            self.feed.ddb.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(row),
                            "ConditionExpression": "rev = :rev AND epoch = :epoch",
                            "ExpressionAttributeValues": _encode(
                                {":rev": previous["rev"], ":epoch": previous["epoch"]}
                            ),
                        }
                    },
                    self._feed_fence(row),
                ]
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "TransactionCanceledException":
                raise ConsumerError("consumer_revision_conflict") from None
            raise
        return row

    def _checked(self, body, fields):
        if (
            set(body) - fields
            or type(body.get("expected_rev")) is not int
            or body["expected_rev"] < 1
        ):
            raise ConsumerError("invalid_consumer_request", 400)
        row = self._load()
        self._head(row)
        if row["rev"] != body["expected_rev"]:
            raise ConsumerError("consumer_revision_conflict")
        return row

    def _ack(self, row, token):
        pending = row.get("pending")
        if not isinstance(token, str) or not pending or token != pending["receipt_id"]:
            raise ConsumerError("consumer_receipt_conflict")
        row = {**row}
        row.update(
            acknowledged_cursor=pending["to_cursor"],
            acknowledged_sequence=pending["to_sequence"],
            last_acknowledged_at=datetime.now(UTC).isoformat(),
            last_receipt_id=token,
        )
        del row["pending"]
        return row

    def acknowledge(self, body):
        # An exact retry of the last acknowledged receipt is harmless, even when
        # the previous HTTP response was lost. Older receipts cannot advance state.
        if (
            set(body) - {"expected_rev", "receipt_id"}
            or type(body.get("expected_rev")) is not int
            or body["expected_rev"] < 1
        ):
            raise ConsumerError("invalid_consumer_request", 400)
        current = self._load()
        if (
            isinstance(body.get("receipt_id"), str)
            and current.get("last_receipt_id") == body["receipt_id"]
        ):
            return self.view(current)
        row = self._checked(body, {"expected_rev", "receipt_id"})
        return self.view(self._save(row, self._ack(row, body.get("receipt_id"))))

    def read(self, body):
        previous = self._checked(body, {"expected_rev", "receipt_id", "limit"})
        limit = body.get("limit", 20)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ConsumerError("invalid_consumer_request", 400)
        row = self._ack(previous, body["receipt_id"]) if "receipt_id" in body else previous
        pending = row.get("pending")
        try:
            page = self.feed.page(
                cursor=pending["from_cursor"] if pending else row["acknowledged_cursor"],
                limit=int(pending["count"]) if pending else limit,
            )
        except RetentionGap:
            # Retention of the next page must not invalidate a prior durable ACK.
            if row is not previous:
                self._save(previous, row)
            raise
        if pending:
            if page["next_cursor"] != pending["to_cursor"]:
                raise ConsumerError("consumer_pending_page_changed", 502)
            page.update(head_cursor=pending["head_cursor"], has_more=pending["has_more"])
        elif page["items"]:
            row = {
                **row,
                "pending": {
                    "receipt_id": uuid.uuid4().hex,
                    "from_cursor": row["acknowledged_cursor"],
                    "to_cursor": page["next_cursor"],
                    "to_sequence": int(page["items"][-1]["sequence"]),
                    "count": len(page["items"]),
                    "head_cursor": page["head_cursor"],
                    "has_more": page["has_more"],
                    "offered_at": datetime.now(UTC).isoformat(),
                },
            }
        if row is not previous:
            row = self._save(previous, row)
        page["consumer"] = self.view(row)
        return page

    def reconcile(self, body):
        required = {
            "expected_rev",
            "backfill_job_id",
            "plan_digest",
            "reason",
            "accept_unrecoverable",
            "request_id",
        }
        if (
            set(body) != required
            or type(body["expected_rev"]) is not int
            or body["expected_rev"] < 1
            or body["accept_unrecoverable"] is not True
        ):
            raise ConsumerError("invalid_consumer_reconciliation", 400)
        for field, pattern in [
            ("backfill_job_id", r"[A-Za-z0-9_-]{1,80}"),
            ("request_id", r"[a-f0-9]{32}"),
            ("plan_digest", r"[a-f0-9]{64}"),
        ]:
            if not isinstance(body[field], str) or not re.fullmatch(pattern, body[field]):
                raise ConsumerError("invalid_consumer_reconciliation", 400)
        if not isinstance(body["reason"], str) or not 1 <= len(body["reason"]) <= 512:
            raise ConsumerError("invalid_consumer_reconciliation", 400)
        digest = hashlib.sha256(
            canonical({k: v for k, v in body.items() if k != "expected_rev"}).encode()
        ).hexdigest()
        current = self._load()
        request_key = {"pk": self.key["pk"] + "#reconcile#" + body["request_id"], "sequence": 0}
        prior = self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(request_key), ConsistentRead=True
        ).get("Item")
        if prior and _decode(prior)["request_digest"] != digest:
            raise ConsumerError("consumer_reconciliation_conflict")
        if prior and current.get("last_reconciliation", {}).get("request_id") != body["request_id"]:
            # The request already succeeded and has since been superseded.
            # Never reinterpret its old intent against a newer checkpoint.
            raise ConsumerError("consumer_reconciliation_superseded")
        if current.get("last_reconciliation", {}).get("request_id") == body["request_id"]:
            if current["last_reconciliation"]["request_digest"] != digest:
                raise ConsumerError("consumer_reconciliation_conflict")
            return self.view(current)
        self._head(current)
        if current["rev"] != body["expected_rev"]:
            raise ConsumerError("consumer_revision_conflict")
        raw = self.feed.ddb.get_item(
            TableName=self.feed.table_name,
            Key=_encode({"pk": "backfill#" + body["backfill_job_id"], "sequence": 0}),
            ConsistentRead=True,
        ).get("Item")
        job = _decode(raw) if raw else {}
        if (
            job.get("state") != "completed"
            or job.get("plan_digest") != body["plan_digest"]
            or job.get("epoch") != current["epoch"]
        ):
            raise ConsumerError("consumer_backfill_not_eligible")
        target = int(job["start_sequence"])
        if target < int(current["acknowledged_sequence"]):
            raise ConsumerError("consumer_reconciliation_would_rewind")
        audit = {
            "request_id": body["request_id"],
            "request_digest": digest,
            "backfill_job_id": body["backfill_job_id"],
            "plan_digest": body["plan_digest"],
            "reason": body["reason"],
            "accepted_by": self.owner,
            "at": datetime.now(UTC).isoformat(),
            "previous_cursor": current["acknowledged_cursor"],
            "previous_sequence": current["acknowledged_sequence"],
            "to_cursor": job["start_cursor"],
            "to_sequence": target,
            "discarded_pending": current.get("pending"),
            "accept_unrecoverable": True,
            "history_complete": False,
            "backfill_counts": job["counts"],
            "missing_history_count": None,
        }
        row = {
            **current,
            "rev": int(current["rev"]) + 1,
            "acknowledged_cursor": job["start_cursor"],
            "acknowledged_sequence": target,
            "last_reconciliation": audit,
        }
        row.pop("pending", None)
        row.pop("last_receipt_id", None)
        try:
            self.feed.ddb.transact_write_items(
                TransactItems=[
                    self._feed_fence(row),
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(row),
                            "ConditionExpression": "rev = :rev AND epoch = :epoch",
                            "ExpressionAttributeValues": _encode(
                                {":rev": current["rev"], ":epoch": current["epoch"]}
                            ),
                        }
                    },
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(
                                {"pk": self.key["pk"], "sequence": -row["rev"], **audit}
                            ),
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode({**request_key, "request_digest": digest}),
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                ]
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "TransactionCanceledException":
                raise ConsumerError("consumer_reconciliation_conflict") from None
            raise
        return self.view(row)

    def reconciliations(self, query):
        if set(query) - {"after", "limit"}:
            raise ConsumerError("invalid_consumer_request", 400)
        after, limit = int(query.get("after", "0")), int(query.get("limit", "50"))
        if not -(10**18) <= after <= 0 or not 1 <= limit <= 100:
            raise ConsumerError("invalid_consumer_request", 400)
        self._load()
        page = self.feed.ddb.query(
            TableName=self.feed.table_name,
            ConsistentRead=True,
            KeyConditionExpression="pk = :pk AND #seq < :after",
            ExpressionAttributeNames={"#seq": "sequence"},
            ExpressionAttributeValues=_encode({":pk": self.key["pk"], ":after": after}),
            Limit=limit,
            ScanIndexForward=False,
        )
        rows = [_decode(raw) for raw in page.get("Items", [])]
        return {
            "schema_version": VERSION,
            "consumer_id": self.name,
            "items": [
                {k: v for k, v in row.items() if k not in {"pk", "sequence"}} for row in rows
            ],
            "next_after": str(rows[-1]["sequence"]) if page.get("LastEvaluatedKey") else None,
        }
