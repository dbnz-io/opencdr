"""Reviewed consumer ownership handoff without resetting or acknowledging progress.

An administrator freezes a source revision and an asserted durable checkpoint.
Only the named new principal can accept. Retirement, adoption and the permanent
handoff receipt commit together; feed replacement requires separate recovery.
"""

import hashlib
import re
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from ..management.detection_query import canonical
from .detection_consumers import ConsumerError, DetectionConsumers
from .detection_feed import _decode, _encode

OWNER = r"aws(?:-us-gov|-cn)?:[0-9]{12}:(?:AROA|AIDA)[A-Z0-9]{12,64}"


def checkpoint_matches(row, checkpoint):
    """A caller asserts persistence; matching a receipt does not prove storage."""
    if (
        not isinstance(checkpoint, dict)
        or set(checkpoint) != {"cursor", "sequence", "receipt_id"}
        or type(checkpoint["sequence"]) is not int
        or checkpoint["sequence"] < 0
        or not isinstance(checkpoint["cursor"], str)
        or not 1 <= len(checkpoint["cursor"]) <= 512
        or checkpoint["receipt_id"] is not None
        and (
            not isinstance(checkpoint["receipt_id"], str)
            or not re.fullmatch(r"[a-f0-9]{32}", checkpoint["receipt_id"])
        )
    ):
        return False
    if (checkpoint["cursor"], checkpoint["sequence"]) == (
        row["acknowledged_cursor"],
        row["acknowledged_sequence"],
    ):
        return checkpoint["receipt_id"] in (None, row.get("last_receipt_id"))
    pending = row.get("pending", {})
    return bool(pending) and (
        checkpoint["cursor"],
        checkpoint["sequence"],
        checkpoint["receipt_id"],
    ) == (pending["to_cursor"], pending["to_sequence"], pending["receipt_id"])


class DetectionHandoffs:
    def __init__(self, feed, name):
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", name):
            raise ConsumerError("invalid_handoff_id", 400)
        self.feed, self.name = feed, name
        self.key = {"pk": "handoff#" + name, "sequence": 0}

    def _load(self):
        item = self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(self.key), ConsistentRead=True
        ).get("Item")
        if not item:
            raise ConsumerError("handoff_not_found", 404)
        return _decode(item)

    def view(self, row=None):
        row = self._load() if row is None else row
        return {
            k: v for k, v in row.items() if k not in {"pk", "sequence", "source", "request_digest"}
        }

    def create(self, body, actor):
        if not isinstance(body, dict) or set(body) != {
            "consumer_id",
            "previous_owner",
            "target_owner",
            "checkpoint",
            "reason",
        }:
            raise ConsumerError("invalid_handoff_plan", 400)
        if (
            any(
                not isinstance(body[k], str) or not re.fullmatch(OWNER, body[k])
                for k in ("previous_owner", "target_owner")
            )
            or body["previous_owner"] == body["target_owner"]
        ):
            raise ConsumerError("invalid_handoff_owner", 400)
        if not isinstance(body["reason"], str) or not 1 <= len(body["reason"]) <= 512:
            raise ConsumerError("invalid_handoff_reason", 400)
        request_digest = hashlib.sha256(canonical(body).encode()).hexdigest()
        try:
            prior = self._load()
        except ConsumerError as error:
            if error.status != 404:
                raise
        else:
            if prior["request_digest"] != request_digest:
                raise ConsumerError("handoff_request_conflict")
            return self.view(prior)
        consumer = DetectionConsumers(self.feed, body["previous_owner"], body["consumer_id"])
        source = consumer._load()
        consumer._head(source)
        if not checkpoint_matches(source, body["checkpoint"]):
            raise ConsumerError("handoff_checkpoint_conflict")
        destination = DetectionConsumers(self.feed, body["target_owner"], body["consumer_id"])
        if self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(destination.key), ConsistentRead=True
        ).get("Item"):
            raise ConsumerError("handoff_target_exists")
        row = {
            **self.key,
            **body,
            "schema_version": "1.0.0",
            "handoff_id": self.name,
            "state": "planned",
            "source": source,
            "source_rev": source["rev"],
            "source_epoch": source["epoch"],
            "requested_by": actor,
            "requested_at": datetime.now(UTC).isoformat(),
            "history_complete": False,
            "request_digest": request_digest,
        }
        row["plan_digest"] = hashlib.sha256(canonical(row).encode()).hexdigest()
        try:
            self.feed.ddb.put_item(
                TableName=self.feed.table_name,
                Item=_encode(row),
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise ConsumerError("handoff_request_conflict") from None
            raise
        return self.view(row)

    def accept(self, owner, consumer_id, digest):
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ConsumerError("invalid_handoff_digest", 400)
        plan = self._load()
        if plan["target_owner"] != owner or plan["consumer_id"] != consumer_id:
            raise ConsumerError("handoff_target_identity_mismatch", 403)
        if plan["plan_digest"] != digest:
            raise ConsumerError("handoff_plan_conflict")
        target = DetectionConsumers(self.feed, owner, consumer_id)
        if plan["state"] == "accepted":
            row = target._load()
            if row.get("last_handoff_id") != self.name:
                raise ConsumerError("handoff_superseded")
            return {"handoff": self.view(plan), "consumer": target.view(row)}
        source = plan["source"]
        original = DetectionConsumers(self.feed, plan["previous_owner"], consumer_id)
        original._head(source)
        adopted = {**source, **target.key, "owner": owner, "rev": 1, "last_handoff_id": self.name}
        at = datetime.now(UTC).isoformat()
        retired = {
            **source,
            "rev": int(source["rev"]) + 1,
            "retired": {"handoff_id": self.name, "target_owner": owner, "at": at},
        }
        accepted = {**plan, "state": "accepted", "accepted_by": owner, "accepted_at": at}
        try:
            self.feed.ddb.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(retired),
                            "ConditionExpression": "rev = :rev AND epoch = :epoch AND attribute_not_exists(retired)",
                            "ExpressionAttributeValues": _encode(
                                {":rev": source["rev"], ":epoch": source["epoch"]}
                            ),
                        }
                    },
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(adopted),
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(accepted),
                            "ConditionExpression": "#state = :planned AND plan_digest = :digest",
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": _encode(
                                {":planned": "planned", ":digest": digest}
                            ),
                        }
                    },
                    {
                        "ConditionCheck": {
                            "TableName": self.feed.table_name,
                            "Key": _encode({"pk": "detections", "sequence": 0}),
                            "ConditionExpression": "epoch = :epoch AND last_sequence >= :sequence",
                            "ExpressionAttributeValues": _encode(
                                {
                                    ":epoch": source["epoch"],
                                    ":sequence": max(
                                        int(source["acknowledged_sequence"]),
                                        int(source.get("pending", {}).get("to_sequence", 0)),
                                    ),
                                }
                            ),
                        }
                    },
                ]
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "TransactionCanceledException":
                raise ConsumerError("handoff_state_conflict") from None
            raise
        return {"handoff": self.view(accepted), "consumer": target.view(adopted)}
