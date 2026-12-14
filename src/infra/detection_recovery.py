"""Reviewed feed rotation and explicit replay after lost or replaced storage.

Neither operation restores AWS resources or claims complete history. Old rows
remain intact. A replay uses a fresh consumer rather than rewinding an ACK.
"""

import hashlib
import re
import uuid
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from ..management.detection_query import canonical
from .detection_consumers import ConsumerError
from .detection_feed import _cursor, _decode, _encode, _position
from .detection_handoffs import OWNER


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def storage_context(feed):
    identity, head = feed.storage_identity(), feed._raw_head()
    snapshot = {"table_id": identity, "head": head}
    return {
        "schema_version": "1.0.0",
        "table_id": identity,
        "bound_table_id": head.get("table_id"),
        "epoch": head.get("epoch"),
        "last_sequence": int(head.get("last_sequence", 0)),
        "binding_state": "uninitialized"
        if not head
        else "ready"
        if head.get("table_id") == identity
        else "recovery_required",
        "storage_digest": digest(snapshot),
        "activation": head.get("activation"),
        "activation_revision": int(head.get("activation_revision", 0)),
        "history_complete": False,
    }


def validate_checkpoint(value):
    if not isinstance(value, dict) or set(value) != {
        "cursor",
        "sequence",
        "receipt_id",
        "principal",
    }:
        raise ConsumerError("invalid_recovery_checkpoint", 400)
    if type(value["sequence"]) is not int or not 0 <= value["sequence"] <= 10**18:
        raise ConsumerError("invalid_recovery_checkpoint", 400)
    cursor = value["cursor"]
    if cursor is None:
        if value["sequence"] or value["receipt_id"] is not None:
            raise ConsumerError("invalid_recovery_checkpoint", 400)
    elif not isinstance(cursor, str) or not 1 <= len(cursor) <= 512:
        raise ConsumerError("invalid_recovery_checkpoint", 400)
    for key, pattern in (("receipt_id", r"[a-f0-9]{32}"), ("principal", OWNER)):
        if value[key] is not None and (
            not isinstance(value[key], str) or not re.fullmatch(pattern, value[key])
        ):
            raise ConsumerError("invalid_recovery_checkpoint", 400)


class FeedRecovery:
    def __init__(self, feed, name):
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", name):
            raise ConsumerError("invalid_feed_recovery_id", 400)
        self.feed, self.name = feed, name
        self.key = {"pk": "recovery#" + name, "sequence": 0}

    def load(self):
        raw = self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(self.key), ConsistentRead=True
        ).get("Item")
        if not raw:
            raise ConsumerError("feed_recovery_not_found", 404)
        return _decode(raw)

    def view(self, row=None):
        return {
            k: v
            for k, v in (self.load() if row is None else row).items()
            if k not in {"pk", "sequence", "head", "request_digest"}
        }

    def create(self, body, actor):
        if (
            not isinstance(body, dict)
            or set(body) != {"storage_digest", "reason", "accept_unrecoverable"}
            or body["accept_unrecoverable"] is not True
            or not isinstance(body["reason"], str)
            or not 1 <= len(body["reason"]) <= 512
            or not isinstance(body["storage_digest"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", body["storage_digest"])
        ):
            raise ConsumerError("invalid_feed_recovery_plan", 400)
        try:
            prior = self.load()
        except ConsumerError as error:
            if error.status != 404:
                raise
        else:
            if prior["request_digest"] != digest(body):
                raise ConsumerError("feed_recovery_request_conflict")
            return self.view(prior)
        context = storage_context(self.feed)
        head = self.feed._raw_head()
        if not head:
            # A genuinely new empty feed can initialize normally. A missing head
            # over existing rows needs separate forensic recovery, not a guess.
            raise ConsumerError("feed_recovery_head_required")
        if (
            context["storage_digest"] != body["storage_digest"]
            or digest({"table_id": context["table_id"], "head": head}) != body["storage_digest"]
        ):
            raise ConsumerError("feed_recovery_storage_conflict")
        row = {
            **self.key,
            **body,
            "schema_version": "1.0.0",
            "recovery_id": self.name,
            "state": "planned",
            "table_id": context["table_id"],
            "head": head,
            "previous_epoch": head["epoch"],
            "target_epoch": uuid.uuid4().hex,
            "start_sequence": head["last_sequence"],
            "requested_by": actor,
            "requested_at": datetime.now(UTC).isoformat(),
            "history_complete": False,
            "request_digest": digest(body),
        }
        row["plan_digest"] = digest(row)
        try:
            self.feed.ddb.put_item(
                TableName=self.feed.table_name,
                Item=_encode(row),
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise ConsumerError("feed_recovery_request_conflict") from None
            raise
        return self.view(row)

    def apply(self, body, actor):
        if not isinstance(body, dict) or set(body) != {"plan_digest"}:
            raise ConsumerError("invalid_feed_recovery_acceptance", 400)
        plan = self.load()
        if plan["plan_digest"] != body["plan_digest"]:
            raise ConsumerError("feed_recovery_plan_conflict")
        if self.feed.storage_identity() != plan["table_id"]:
            raise ConsumerError("feed_recovery_storage_conflict")
        if plan["state"] == "applied":
            head = self.feed._head()
            if head.get("last_recovery_id") != self.name or head["epoch"] != plan["target_epoch"]:
                raise ConsumerError("feed_recovery_superseded")
            return self.view(plan)
        if storage_context(self.feed)["storage_digest"] != plan["storage_digest"]:
            raise ConsumerError("feed_recovery_storage_conflict")
        old = plan["head"]
        at = datetime.now(UTC).isoformat()
        head = {
            **old,
            "epoch": plan["target_epoch"],
            "table_id": plan["table_id"],
            "start_sequence": old["last_sequence"],
            "started_at": at,
            "last_recovery_id": self.name,
            "activation_revision": int(old.get("activation_revision", 0)) + 1,
        }
        head.pop("activation", None)
        applied = {
            **plan,
            "state": "applied",
            "applied_at": at,
            "applied_by": actor,
            "start_cursor": _cursor(head["epoch"], int(head["last_sequence"])),
        }
        binding = "table_id = :table" if old.get("table_id") else "attribute_not_exists(table_id)"
        conditions = ["epoch = :epoch", "last_sequence = :last", binding]
        values = {
            ":epoch": old["epoch"],
            ":last": old["last_sequence"],
            **({":table": old["table_id"]} if old.get("table_id") else {}),
        }
        # Rotation replaces the entire head. Fence every activation/deployment
        # field so a concurrent pause, activation or deployment claim cannot be
        # silently overwritten after the storage-context check above.
        for field in ("activation_revision", "activation", "deployment_pending"):
            if field in old:
                conditions.append(f"{field} = :{field}")
                values[":" + field] = old[field]
            else:
                conditions.append(f"attribute_not_exists({field})")
        try:
            self.feed.ddb.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(head),
                            "ConditionExpression": " AND ".join(conditions),
                            "ExpressionAttributeValues": _encode(values),
                        }
                    },
                    {
                        "Put": {
                            "TableName": self.feed.table_name,
                            "Item": _encode(applied),
                            "ConditionExpression": "#state = :planned AND plan_digest = :digest",
                            "ExpressionAttributeNames": {"#state": "state"},
                            "ExpressionAttributeValues": _encode(
                                {":planned": "planned", ":digest": plan["plan_digest"]}
                            ),
                        }
                    },
                ]
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "TransactionCanceledException":
                raise ConsumerError("feed_recovery_state_conflict") from None
            raise
        return self.view(applied)


def recover_consumer(consumer, body):
    required = {
        "backfill_job_id",
        "plan_digest",
        "target_epoch",
        "target_owner",
        "previous_checkpoint",
        "request_id",
        "reason",
        "accept_unrecoverable",
    }
    if (
        not isinstance(body, dict)
        or set(body) != required
        or body["accept_unrecoverable"] is not True
        or not isinstance(body["reason"], str)
        or not 1 <= len(body["reason"]) <= 512
    ):
        raise ConsumerError("invalid_consumer_recovery", 400)
    for field, pattern in (
        ("backfill_job_id", r"[A-Za-z0-9_-]{1,80}"),
        ("plan_digest", r"[a-f0-9]{64}"),
        ("target_epoch", r"[a-f0-9]{32}"),
        ("request_id", r"[a-f0-9]{32}"),
    ):
        if not isinstance(body[field], str) or not re.fullmatch(pattern, body[field]):
            raise ConsumerError("invalid_consumer_recovery", 400)
    if body["target_owner"] != consumer.owner:
        raise ConsumerError("consumer_recovery_identity_mismatch", 403)
    validate_checkpoint(body["previous_checkpoint"])
    # The fresh namespace is part of the protocol, not caller-controlled reuse.
    if consumer.name != "recovery-" + body["request_id"]:
        raise ConsumerError("consumer_recovery_requires_fresh_namespace", 400)
    feed = consumer.feed
    head = feed._head()
    if not head or head["epoch"] != body["target_epoch"]:
        raise ConsumerError("consumer_recovery_feed_changed")
    request_digest = digest(body)
    try:
        prior = consumer._load()
    except ConsumerError as error:
        if error.status != 404:
            raise
    else:
        if prior.get("last_recovery", {}).get("request_digest") != request_digest:
            raise ConsumerError("consumer_recovery_conflict")
        return consumer.view(prior)
    raw = feed.ddb.get_item(
        TableName=feed.table_name,
        Key=_encode({"pk": "backfill#" + body["backfill_job_id"], "sequence": 0}),
        ConsistentRead=True,
    ).get("Item")
    job = _decode(raw) if raw else {}
    if (
        job.get("state") != "completed"
        or job.get("plan_digest") != body["plan_digest"]
        or job.get("epoch") != head["epoch"]
        or int(job["start_sequence"]) < int(head.get("start_sequence", 0))
        or _position(job["end_cursor"], head["epoch"]) > int(head["last_sequence"])
    ):
        raise ConsumerError("consumer_recovery_backfill_not_eligible")
    audit = {
        **body,
        "request_digest": request_digest,
        "accepted_by": consumer.owner,
        "at": datetime.now(UTC).isoformat(),
        "history_complete": False,
        "missing_history_count": None,
        "backfill_counts": job["counts"],
        "previous_checkpoint_verified": False,
        "table_id": head["table_id"],
    }
    row = {
        **consumer.key,
        "owner": consumer.owner,
        "consumer_id": consumer.name,
        "epoch": head["epoch"],
        "rev": 1,
        "acknowledged_cursor": job["start_cursor"],
        "acknowledged_sequence": job["start_sequence"],
        "initial_cursor": job["start_cursor"],
        "checkpoint_sha256": request_digest,
        "initialization": "reviewed_recovery",
        "registered_at": audit["at"],
        "last_recovery": audit,
    }
    try:
        feed.ddb.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": feed.table_name,
                        "Item": _encode(row),
                        "ConditionExpression": "attribute_not_exists(pk)",
                    }
                },
                {
                    "Put": {
                        "TableName": feed.table_name,
                        "Item": _encode({"pk": consumer.key["pk"], "sequence": -1, **audit}),
                        "ConditionExpression": "attribute_not_exists(pk)",
                    }
                },
                {
                    "ConditionCheck": {
                        "TableName": feed.table_name,
                        "Key": _encode({"pk": "detections", "sequence": 0}),
                        "ConditionExpression": "epoch = :epoch AND table_id = :table AND last_sequence >= :end",
                        "ExpressionAttributeValues": _encode(
                            {
                                ":epoch": head["epoch"],
                                ":table": head["table_id"],
                                ":end": _position(job["end_cursor"], head["epoch"]),
                            }
                        ),
                    }
                },
            ]
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == "TransactionCanceledException":
            raise ConsumerError("consumer_recovery_conflict") from None
        raise
    return consumer.view(row)
