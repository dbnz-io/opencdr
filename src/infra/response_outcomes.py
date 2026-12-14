"""Retained worker-authored response history and permanent execution claims.

No remote request can write outcomes. Accepted is not proof of execution. A
started attempt without a terminal event becomes unknown; it is never replayed.
"""

import os
from datetime import UTC, datetime

import boto3

from ..management.case_contract import CaseError, identifier, text
from ..management.case_store import Cases, decode, digest, public, stamp, wire


class OutcomeUnavailable(RuntimeError):
    """Fail closed before effects; SQS can retry safely."""


TERMINAL = {"succeeded", "failed", "skipped", "denied", "dry-run", "unknown"}
# These are fixed worker event names, never caller-provided outcome values.
EVENTS = {
    "IR_POLICY_DENIED": "denied",
    "IR_UNSUPPORTED_SOURCE": "denied",
    "IR_TARGET_RESOLUTION_FAILED": "failed",
    "IR_NO_RESPONSE_MODULE": "skipped",
    "IR_UNKNOWN_RESPONSE_MODULE": "skipped",
    "IR_SKIPPED_FAILED_API_CALL": "skipped",
    "IR_ROLE_RESOLUTION_FAILED": "failed",
    "IR_ACCOUNT_DISABLED": "denied",
    "IR_RATE_LIMIT_CHECK_FAILED": "denied",
    "IR_CIRCUIT_BREAKER_TRIPPED": "denied",
    "IR_ASSUME_ROLE_FAILED": "failed",
    "IR_ACTION_REPLAY_BLOCKED": "unknown",
    "IR_ACTION_ALREADY_DELIVERED": "unknown",
    "IR_ACTION_EXCEPTION": "unknown",
    "IR_ACTION_SUCCESS": "succeeded",
    "IR_ACTION_FAILED": "failed",
    "IR_ROLLBACK_ORIGINAL_MODE_UNKNOWN": "denied",
    "IR_ROLLBACK_ACTION_NOT_FOUND": "skipped",
    "IR_ROLLBACK_NOT_SUPPORTED": "denied",
    "IR_ROLLBACK_ALREADY_DONE": "skipped",
    "IR_ROLLBACK_UNKNOWN_MODULE": "skipped",
    "IR_ROLLBACK_NO_ROLE_ARN": "denied",
    "IR_ROLLBACK_INVALID_STATE": "failed",
    "IR_ROLLBACK_RATE_LIMIT_CHECK_FAILED": "denied",
    "IR_ROLLBACK_CIRCUIT_BREAKER_TRIPPED": "denied",
    "IR_ROLLBACK_ASSUME_ROLE_FAILED": "failed",
    "IR_ROLLBACK_EXCEPTION": "unknown",
    "IR_ROLLBACK_SUCCESS": "succeeded",
    "IR_ROLLBACK_FAILED": "failed",
}


def installed():
    return bool(os.getenv("CASE_TABLE_NAME"))


def effective(row):
    value = public(row)
    value["effective_state"] = row["state"]
    if (
        row["state"] in {"accepted", "started"}
        and (datetime.now(UTC) - datetime.fromisoformat(row["updated_at"])).total_seconds() > 300
    ):
        value["effective_state"] = "unknown"
    return value


class Journal:
    def __init__(self, client=None, table=None, guard=None):
        self.guard = guard
        self.store = Cases(
            client or boto3.client("dynamodb"),
            table or os.environ["CASE_TABLE_NAME"],
            None,
            None,
            "worker",
            [],
            None,
        )

    def begin(self, operation, action, message_id):
        source = text(action.get("source_detection_id") or action.get("detection_id"), 512)
        action_id = text(action.get("detection_id"), 512)
        module = str(action.get("response_module") or "none")[:128]
        attempt = digest(
            {
                "operation": operation,
                "action_id": action_id,
                "module": module,
                "message_id": message_id,
            }
        )[:32]
        key = {"pk": "OUTCOME#" + digest(source), "sk": attempt}
        existing = self.store.get(**key)
        if existing:
            return existing if existing["state"] == "accepted" else None
        now = stamp()
        value = {
            **key,
            "schema_version": "1.0.0",
            "attempt_id": attempt,
            "source_detection_id": source,
            "action_id": action_id,
            "module": module,
            "operation": operation,
            "state": "accepted",
            "code": "worker_received",
            "rev": 1,
            "execution_claimed": False,
            "dry_run": action.get("dry_run") is True
            or action.get("response_mode") == "dry-run"
            or os.getenv("DREDGE_DRY_RUN", "true").lower() == "true",
            "created_at": now,
            "updated_at": now,
            "executor": os.getenv("AWS_LAMBDA_FUNCTION_NAME", "local-worker"),
        }
        try:
            self.store.transact([self.store.put(value), self.event(value)])
        except CaseError:
            existing = self.store.get(**key)
            if existing:
                return existing if existing["state"] == "accepted" else None
            raise
        return value

    def event(self, value):
        return self.store.put(
            {**value, "pk": "OUTCOME_EVENT#" + value["attempt_id"], "sk": f"{value['rev']:012d}"}
        )

    def transition(self, previous, state, code, *, claim=False):
        if previous["state"] in TERMINAL:
            return previous
        value = {
            **previous,
            "state": state,
            "code": code,
            "rev": int(previous["rev"]) + 1,
            "updated_at": stamp(),
            "execution_claimed": previous["execution_claimed"] or claim,
        }
        writes = [self.store.put(value, "rev = :rev", {":rev": previous["rev"]}), self.event(value)]
        if claim:
            writes.append(
                self.store.put(
                    {
                        "pk": "EFFECT#"
                        + digest(
                            {
                                "operation": value["operation"],
                                "action_id": value["action_id"],
                                "module": value["module"],
                            }
                        ),
                        "sk": "CLAIM",
                        "attempt_id": value["attempt_id"],
                        "claimed_at": value["updated_at"],
                    }
                )
            )
        if self.guard:
            writes.extend(self.guard.transition(previous, value, claim))
        if not claim and previous["execution_claimed"] and state in TERMINAL:
            claim_key = {
                "pk": "EFFECT#"
                + digest(
                    {
                        "operation": value["operation"],
                        "action_id": value["action_id"],
                        "module": value["module"],
                    }
                ),
                "sk": "CLAIM",
            }
            self.store.complete_claim(writes, claim_key, value["attempt_id"])
        else:
            self.store.transact(writes)
        return value

    def query(self, query, history=False):
        allowed = {"detection_id", "after", "limit"} | ({"attempt_id"} if history else set())
        if set(query) - allowed:
            raise CaseError("invalid_outcome_query")
        source = text(query.get("detection_id"), 512)
        limit = int(query.get("limit", "20"))
        if not 1 <= limit <= 50:
            raise CaseError("invalid_outcome_limit")
        pk = "OUTCOME#" + digest(source)
        if history:
            attempt = identifier(query.get("attempt_id"))
            if not self.store.get(pk, attempt):
                raise CaseError("outcome_not_found", 404)
            pk = "OUTCOME_EVENT#" + attempt
            after = int(query.get("after", "0"))
            if not 0 <= after < 1000000000000:
                raise CaseError("invalid_outcome_cursor")
            cursor = f"{after:012d}"
        else:
            cursor = identifier(query["after"]) if query.get("after") else "!"
        response = self.store.client.query(
            TableName=self.store.table,
            ConsistentRead=True,
            KeyConditionExpression="pk = :pk AND sk > :after",
            ExpressionAttributeValues=wire({":pk": pk, ":after": cursor}),
            Limit=limit,
        )
        items = [effective(decode(row)) for row in response.get("Items", [])]
        return {
            "detection_id": source,
            "items": items,
            "next_after": (str(items[-1]["rev"]) if history else items[-1]["attempt_id"])
            if items and response.get("LastEvaluatedKey")
            else None,
            "coverage": "worker_observations_only_no_historical_backfill",
        }


class OutcomeLogger:
    """Records terminal worker events without storing raw errors, targets or secrets."""

    def __init__(self, logger, journal, row):
        self.logger, self.journal, self.row = logger, journal, row

    def start(self):
        if not self.journal:
            return True
        try:
            self.row = self.journal.transition(
                self.row, "started", "execution_reserved", claim=True
            )
            return True
        except CaseError:
            current = self.journal.store.get(self.row["pk"], self.row["sk"])
            if current and current["state"] != "accepted":
                return False  # Another delivery owns this attempt.
            effect = self.journal.store.get(
                "EFFECT#"
                + digest(
                    {
                        "operation": self.row["operation"],
                        "action_id": self.row["action_id"],
                        "module": self.row["module"],
                    }
                ),
                "CLAIM",
            )
            if not effect:
                raise OutcomeUnavailable("Execution claim could not be confirmed") from None
            self._record("denied", "prior_execution_requires_reconciliation")
            return False
        except Exception as error:
            raise OutcomeUnavailable("Execution claim unavailable") from error

    def _record(self, state, code):
        if not self.journal or self.row["state"] in TERMINAL:
            return
        if state == "succeeded" and self.row["dry_run"]:
            state = "dry-run"
        try:
            self.row = self.journal.transition(self.row, state, code)
        except Exception as error:
            if not self.row["execution_claimed"]:
                raise OutcomeUnavailable("Outcome journal unavailable before execution") from error
            self.logger.error(
                event_name="IR_OUTCOME_RECORD_FAILED",
                event_type="ERROR",
                message="Execution outcome could not be persisted; reconcile before any replay",
                details={"attempt_id": self.row["attempt_id"]},
            )

    def _emit(self, level, *args, **kwargs):
        name = kwargs.get("event_name")
        if name in EVENTS:
            result = (kwargs.get("details") or {}).get("operation_result") or {}
            if self.row and (result.get("details") or {}).get("dry_run") is True:
                self.row["dry_run"] = True
            self._record(EVENTS[name], name)
        return getattr(self.logger, level)(*args, **kwargs)

    def info(self, *args, **kwargs):
        return self._emit("info", *args, **kwargs)

    def warning(self, *args, **kwargs):
        return self._emit("warning", *args, **kwargs)

    def error(self, *args, **kwargs):
        return self._emit("error", *args, **kwargs)


def observe(logger, operation, action, record, *, guard=None):
    if not installed():
        if os.getenv("OUTCOME_JOURNAL_REQUIRED") == "true":
            raise OutcomeUnavailable("Outcome journal is required")
        return OutcomeLogger(logger, None, None)
    try:
        journal = (
            Journal(client=guard.client, table=guard.table, guard=guard) if guard else Journal()
        )
        row = journal.begin(
            operation, action, record.get("messageId") or digest(record.get("body", ""))
        )
        return OutcomeLogger(logger, journal, row) if row else None
    except Exception as error:
        raise OutcomeUnavailable("Outcome journal unavailable") from error


def handle(path, query):
    if not installed():
        return 503, {"code": "capability_unavailable"}
    try:
        return 200, Journal().query(query, path.endswith("/history"))
    except CaseError as error:
        return error.status, {"code": error.code}
    except (TypeError, ValueError, OverflowError):
        return 400, {"code": "invalid_outcome_query"}
