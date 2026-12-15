"""Bounded, resumable retained-source replay. Never evaluates or writes a source.

A DynamoDB scan is not a snapshot. Completed jobs describe what was observed,
not proof of complete history; reconciliation explicitly accepts that limitation.
"""

import hashlib
import re
import time
import uuid
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from ..management.detection_query import canonical, index_record
from .detection_consumers import ConsumerError
from .detection_feed import _cursor, _decode, _encode, _json
from .metrics import emit_metric

VERSION = "1.0.0"


class DetectionBackfill:
    def __init__(self, feed, source_table, deployment, job_id):
        if not isinstance(job_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", job_id):
            raise ConsumerError("invalid_backfill_id", 400)
        self.feed, self.source, self.deployment, self.job_id = (
            feed,
            source_table,
            deployment,
            job_id,
        )
        self.key = {"pk": "backfill#" + job_id, "sequence": 0}

    def load(self):
        raw = self.feed.ddb.get_item(
            TableName=self.feed.table_name, Key=_encode(self.key), ConsistentRead=True
        ).get("Item")
        if not raw:
            raise ConsumerError("backfill_not_found", 404)
        return _decode(raw)

    def view(self, row=None):
        row = self.load() if row is None else row
        return {
            k: v
            for k, v in row.items()
            if k not in {"pk", "sequence", "scan_cursor", "lease_token", "lease_until", "epoch"}
        }

    def create(self, body, actor):
        if (
            set(body) != {"reason"}
            or not isinstance(body["reason"], str)
            or not 1 <= len(body["reason"]) <= 512
        ):
            raise ConsumerError("invalid_backfill_plan", 400)
        try:
            existing = self.load()
            return self.view(existing) if existing["reason"] == body["reason"] else self._conflict()
        except ConsumerError as error:
            if error.status != 404:
                raise
        indexes = self.feed.ddb.describe_table(TableName=self.feed.table_name)["Table"].get(
            "GlobalSecondaryIndexes", []
        )
        if not any(x["IndexName"] == "by-day" and x["IndexStatus"] == "ACTIVE" for x in indexes):
            raise ConsumerError("detection_index_not_ready", 409)
        head = self.feed._head(initialize=True)
        source_identity = self.feed.ddb.describe_table(TableName=self.source)["Table"]
        if source_identity.get("TableStatus") != "ACTIVE" or not source_identity.get("TableId"):
            raise ConsumerError("backfill_source_not_ready")
        immutable = {
            "schema_version": VERSION,
            "job_id": self.job_id,
            "deployment": self.deployment,
            "source_table": self.source,
            "source_table_id": source_identity["TableId"],
            "feed_table_id": head["table_id"],
            "reason": body["reason"],
            "created_by": actor,
            "created_at": datetime.now(UTC).isoformat(),
            "start_cursor": _cursor(head["epoch"], int(head["last_sequence"])),
            "start_sequence": int(head["last_sequence"]),
            "history_complete": False,
            "scan_consistency": "strong_per_item_not_snapshot",
        }
        row = {
            **self.key,
            **immutable,
            "epoch": head["epoch"],
            "rev": 1,
            "state": "planned",
            "counts": {k: 0 for k in ("published", "expired", "invalid", "conflict")},
            "plan_digest": hashlib.sha256(canonical(immutable).encode()).hexdigest(),
        }
        try:
            self.feed.ddb.put_item(
                TableName=self.feed.table_name,
                Item=_encode(row),
                ConditionExpression="attribute_not_exists(pk)",
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise ConsumerError("backfill_revision_conflict") from None
            raise
        return self.view(row)

    @staticmethod
    def _conflict():
        raise ConsumerError("backfill_plan_conflict")

    def _fence(self, job, token):
        return {
            "ConditionCheck": {
                "TableName": self.feed.table_name,
                "Key": _encode(self.key),
                "ConditionExpression": "rev = :rev AND lease_token = :token AND lease_until > :now",
                "ExpressionAttributeValues": _encode(
                    {":rev": job["rev"], ":token": token, ":now": int(time.time())}
                ),
            }
        }

    def _result(self, item):
        key = {k: item[k] for k in ("severity_bucket", "timestamp")}
        digest = hashlib.sha256(canonical(key).encode()).hexdigest()
        position = int(digest[:28], 16) + 1  # 112 bits fits DynamoDB's 38-digit precision.
        result = {
            "pk": self.key["pk"],
            "sequence": position,
            "source_key_sha256": digest,
            "detection_id": item.get("detection_id")
            if isinstance(item.get("detection_id"), str) and len(item["detection_id"]) <= 512
            else None,
            "job_id": self.job_id,
        }
        raw = self.feed.ddb.get_item(
            TableName=self.feed.table_name,
            Key=_encode({"pk": result["pk"], "sequence": position}),
            ConsistentRead=True,
        ).get("Item")
        if raw:
            existing = _decode(raw)
            if existing["source_key_sha256"] != digest:
                raise ConsumerError("backfill_result_key_collision", 409)
            return result, existing
        return result, None

    def _finish_item(self, job, token, result, outcome, reason):
        row = {**result, "outcome": outcome, "reason": reason}
        self.feed.ddb.transact_write_items(
            TransactItems=[
                self._fence(job, token),
                {
                    "Put": {
                        "TableName": self.feed.table_name,
                        "Item": _encode(row),
                        "ConditionExpression": "attribute_not_exists(pk)",
                    }
                },
            ]
        )
        return row

    def publish(self, job, token, item):
        result, existing = self._result(item)
        if existing:
            return existing
        identity = item.get("detection_id")
        if not isinstance(identity, str) or not 1 <= len(identity) <= 512:
            return self._finish_item(
                job, token, result, "invalid", "missing_or_invalid_detection_id"
            )
        expiry = item.get("expires_at")
        try:
            if isinstance(expiry, bool) or int(expiry) != expiry:
                raise ValueError
            expiry = int(expiry)
        except (ValueError, TypeError, OverflowError):
            return self._finish_item(
                job, token, result, "invalid", "missing_or_invalid_source_expiry"
            )
        if expiry <= time.time():
            return self._finish_item(job, token, result, "expired", "source_expired")
        if item.get("item_type", "signal") not in {"signal", "correlation"}:
            return self._finish_item(job, token, result, "invalid", "unknown_detection_kind")
        raw_payload = _json(item)
        digest = hashlib.sha256(canonical(item).encode()).hexdigest()
        if len(raw_payload) > 1_000_000 or len(item) > 80:
            return self._finish_item(
                job, token, result, "invalid", "source_exceeds_backfill_bounds"
            )
        body = {"payload": item}
        if len(raw_payload) > 200_000:
            if not self.feed.s3 or not self.feed.bucket:
                raise ConsumerError("backfill_payload_store_unavailable", 503)
            blob_digest = hashlib.sha256(raw_payload).hexdigest()
            key = "detection-feed/" + blob_digest + ".json"
            self.feed.s3.put_object(
                Bucket=self.feed.bucket,
                Key=key,
                Body=raw_payload,
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )
            body = {"payload_key": key, "payload_sha256": blob_digest}
        source_key = {k: item[k] for k in ("severity_bucket", "timestamp")}
        names = {f"#a{i}": key for i, key in enumerate(item)}
        values = {f":v{i}": value for i, value in enumerate(item.values())}
        condition = " AND ".join(f"#a{i} = :v{i}" for i in range(len(item)))
        for _ in range(6):
            if expiry <= time.time():
                return self._finish_item(job, token, result, "expired", "source_expired")
            head = self.feed._head()
            if not head or head["epoch"] != job["epoch"]:
                raise ConsumerError("backfill_feed_incarnation_changed", 410)
            previous = int(head["last_sequence"])
            old = self.feed.ddb.get_item(
                TableName=self.feed.table_name,
                Key=_encode(self.feed._identity_key(identity)),
                ConsistentRead=True,
            ).get("Item")
            old = _decode(old) if old else {}
            if (
                old.get("source_key", source_key) != source_key
                or old.get("payload_sha256", digest) != digest
            ):
                return self._finish_item(
                    job, token, result, "conflict", "identity_or_payload_conflict"
                )
            now = datetime.now(UTC)
            indexed_at = old.get("committed_at", now.isoformat())
            receipt = {
                **old,
                **self.feed._identity_key(identity),
                **index_record(
                    ":".join(self.deployment[k] for k in ("account_id", "home_region", "stage")),
                    self.deployment,
                    item,
                    indexed_at,
                    1,
                    old.get(
                        "expires_at",
                        max(expiry, int(now.timestamp()) + self.feed.retention_days * 86400),
                    ),
                ),
                "source_key": source_key,
                "payload_sha256": digest,
            }
            if not old.get("committed_at"):
                receipt["summary"].update(
                    delivery_origin="backfill",
                    backfill_job_id=self.job_id,
                    original_commit_time_known=False,
                )
            elif old.get("summary"):
                receipt["summary"] = old["summary"]
            entry = {
                "pk": "detections",
                "sequence": previous + 1,
                "epoch": head["epoch"],
                "schema_version": "1.2.0",
                "change_type": "detection.backfilled",
                "detection_id": identity,
                "revision": 1,
                "kind": receipt["kind"],
                "committed_at": now.isoformat(),
                "indexed_committed_at": indexed_at,
                "source_expires_at": expiry,
                "backfill_job_id": self.job_id,
                "original_commit_time_known": old.get("summary", {}).get(
                    "original_commit_time_known", bool(old.get("committed_at"))
                ),
                "expires_at": int(now.timestamp()) + self.feed.retention_days * 86400,
                **({"handling": old["handling"]} if "handling" in old else {}),
                **body,
            }
            outcome = {
                **result,
                "outcome": "published",
                "journal_sequence": previous + 1,
                "payload_sha256": digest,
            }
            receipt_put = {"TableName": self.feed.table_name, "Item": _encode(receipt)}
            if old:
                receipt_put.update(
                    ConditionExpression="expires_at = :expiry AND "
                    + (
                        "handling.rev = :handling_rev"
                        if "handling" in old
                        else "attribute_not_exists(handling)"
                    ),
                    ExpressionAttributeValues=_encode(
                        {
                            ":expiry": old["expires_at"],
                            **(
                                {":handling_rev": old["handling"]["rev"]}
                                if "handling" in old
                                else {}
                            ),
                        }
                    ),
                )
            else:
                receipt_put["ConditionExpression"] = "attribute_not_exists(pk)"
            try:
                self.feed.ddb.transact_write_items(
                    TransactItems=[
                        self._fence(job, token),
                        {
                            "ConditionCheck": {
                                "TableName": self.source,
                                "Key": _encode(source_key),
                                "ConditionExpression": condition,
                                "ExpressionAttributeNames": names,
                                "ExpressionAttributeValues": _encode(values),
                            }
                        },
                        {
                            "Update": {
                                "TableName": self.feed.table_name,
                                "Key": _encode({"pk": "detections", "sequence": 0}),
                                "UpdateExpression": "SET last_sequence = :next",
                                "ConditionExpression": "last_sequence = :prior AND epoch = :epoch",
                                "ExpressionAttributeValues": _encode(
                                    {
                                        ":next": previous + 1,
                                        ":prior": previous,
                                        ":epoch": head["epoch"],
                                    }
                                ),
                            }
                        },
                        {
                            "Put": {
                                "TableName": self.feed.table_name,
                                "Item": _encode(entry),
                                "ConditionExpression": "attribute_not_exists(pk)",
                            }
                        },
                        {"Put": receipt_put},
                        {
                            "Put": {
                                "TableName": self.feed.table_name,
                                "Item": _encode(outcome),
                                "ConditionExpression": "attribute_not_exists(pk)",
                            }
                        },
                    ]
                )
                return outcome
            except ClientError as error:
                if error.response["Error"]["Code"] != "TransactionCanceledException":
                    raise
                reasons = error.response.get("CancellationReasons", [])
                if not reasons or any(
                    r.get("Code") not in {"None", "ConditionalCheckFailed"} for r in reasons
                ):
                    raise
                if reasons[0].get("Code") == "ConditionalCheckFailed":
                    raise ConsumerError("backfill_lease_lost") from None
                if reasons[1].get("Code") == "ConditionalCheckFailed":
                    return self._finish_item(
                        job, token, result, "conflict", "source_changed_during_backfill"
                    )
                _, seen = self._result(item)
                if seen:
                    return seen
        raise ConsumerError("backfill_busy", 409)

    def step(self, body):
        if (
            set(body) - {"expected_rev", "plan_digest", "limit"}
            or type(body.get("expected_rev")) is not int
        ):
            raise ConsumerError("invalid_backfill_step", 400)
        limit = body.get("limit", 10)
        if type(limit) is not int or not 1 <= limit <= 25:
            raise ConsumerError("invalid_backfill_step", 400)
        job = self.load()
        source_identity = self.feed.ddb.describe_table(TableName=self.source)["Table"]
        if (
            source_identity.get("TableId") != job.get("source_table_id")
            or source_identity.get("TableStatus") != "ACTIVE"
            or self.feed.storage_identity() != job.get("feed_table_id")
        ):
            raise ConsumerError("backfill_storage_changed", 410)
        if job["plan_digest"] != body.get("plan_digest") or job["rev"] != body["expected_rev"]:
            raise ConsumerError("backfill_revision_or_plan_conflict")
        if job["state"] == "completed":
            return self.view(job)
        token = uuid.uuid4().hex
        try:
            self.feed.ddb.update_item(
                TableName=self.feed.table_name,
                Key=_encode(self.key),
                UpdateExpression="SET lease_token = :token, lease_until = :until",
                ConditionExpression="rev = :rev AND (attribute_not_exists(lease_until) OR lease_until < :now)",
                ExpressionAttributeValues=_encode(
                    {
                        ":rev": job["rev"],
                        ":token": token,
                        ":until": int(time.time()) + 60,
                        ":now": int(time.time()),
                    }
                ),
            )
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                raise ConsumerError("backfill_busy") from None
            raise
        args = {"TableName": self.source, "Limit": limit, "ConsistentRead": True}
        if job.get("scan_cursor"):
            args["ExclusiveStartKey"] = _encode(job["scan_cursor"])
        page = self.feed.ddb.scan(**args)
        counts = dict(job["counts"])
        cursor = job.get("scan_cursor")
        deadline = time.monotonic() + 12
        consumed = 0
        for raw in page.get("Items", []):
            if consumed and time.monotonic() > deadline:
                break
            item = _decode(raw)
            outcome = self.publish(job, token, item)
            counts[outcome["outcome"]] += 1
            cursor = {k: item[k] for k in ("severity_bucket", "timestamp")}
            consumed += 1
        finished = consumed == len(page.get("Items", [])) and not page.get("LastEvaluatedKey")
        if consumed == len(page.get("Items", [])) and page.get("LastEvaluatedKey"):
            cursor = _decode(page["LastEvaluatedKey"])
        updated = {
            **job,
            "counts": counts,
            "rev": int(job["rev"]) + 1,
            "state": "completed" if finished else "running",
            "scan_cursor": cursor,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        updated.pop("lease_token", None)
        updated.pop("lease_until", None)
        if finished:
            head = self.feed._head()
            if not head or head["epoch"] != job["epoch"]:
                raise ConsumerError("backfill_feed_incarnation_changed", 410)
            updated.update(
                end_cursor=_cursor(head["epoch"], int(head["last_sequence"])),
                retained_source_scan_complete=True,
            )
        self.feed.ddb.put_item(
            TableName=self.feed.table_name,
            Item=_encode(updated),
            ConditionExpression="rev = :rev AND lease_token = :token AND lease_until > :now",
            ExpressionAttributeValues=_encode(
                {":rev": job["rev"], ":token": token, ":now": int(time.time())}
            ),
        )
        emit_metric("DetectionBackfillStepRecords", consumed)
        emit_metric("DetectionBackfillPublished", counts["published"] - job["counts"]["published"])
        emit_metric(
            "DetectionBackfillFindings",
            sum(counts[k] - job["counts"][k] for k in ("expired", "invalid", "conflict")),
        )
        if finished:
            emit_metric("DetectionBackfillCompleted")
        return self.view(updated)

    def results(self, query):
        if set(query) - {"after", "limit"}:
            raise ConsumerError("invalid_backfill_query", 400)
        after, limit = int(query.get("after", "0")), int(query.get("limit", "50"))
        if after < 0 or after > 2**112 or not 1 <= limit <= 100:
            raise ConsumerError("invalid_backfill_query", 400)
        self.load()
        page = self.feed.ddb.query(
            TableName=self.feed.table_name,
            ConsistentRead=True,
            KeyConditionExpression="pk = :pk AND #seq > :after",
            ExpressionAttributeNames={"#seq": "sequence"},
            ExpressionAttributeValues=_encode({":pk": self.key["pk"], ":after": after}),
            Limit=limit,
        )
        rows = [_decode(raw) for raw in page.get("Items", [])]
        return {
            "schema_version": VERSION,
            "job_id": self.job_id,
            "deployment": self.deployment,
            "items": [
                {k: v for k, v in row.items() if k not in {"pk", "sequence"}} for row in rows
            ],
            "next_after": str(rows[-1]["sequence"]) if page.get("LastEvaluatedKey") else None,
        }
