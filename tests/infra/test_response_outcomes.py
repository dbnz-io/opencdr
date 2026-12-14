import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from dredge.aws_ir.models import OperationResult

from src.handlers import ir_rollback, responder
from src.infra import response_outcomes as outcomes
from tests.handlers.test_ir_rollback import make_item
from tests.management.test_cases import cases as cases_fixture

cases = cases_fixture


@pytest.fixture
def observed(cases, monkeypatch):
    monkeypatch.setattr(responder, "Logger", MagicMock())
    monkeypatch.setattr(ir_rollback, "Logger", MagicMock())
    monkeypatch.setenv("CASE_TABLE_NAME", cases.table)
    monkeypatch.setenv("DREDGE_DRY_RUN", "false")
    monkeypatch.setattr(responder, "_resolve_role_arn", lambda _: "role")
    monkeypatch.setattr(responder, "_recent_action_count", lambda: 0)
    monkeypatch.setattr(ir_rollback, "_recent_action_count", lambda: 0)
    monkeypatch.setattr(responder, "_get_dredge", MagicMock())
    monkeypatch.setattr(ir_rollback, "_get_dredge", MagicMock())
    monkeypatch.setattr(responder, "_outbox_table", None)
    monkeypatch.setattr(ir_rollback, "_outbox_table", None)
    monkeypatch.setattr(responder, "_ir_actions_table", None)
    return outcomes.Journal(cases.client, cases.table)


def record(message="message", **fields):
    return {
        "messageId": message,
        "body": json.dumps({"detection_id": "d", "response_module": "test_module", **fields}),
    }


def test_worker_outcome_success_and_permanent_claim_across_distinct_messages(observed, monkeypatch):
    execute = MagicMock(
        return_value=OperationResult(
            operation="op", target="secret-target", success=True, details={}
        )
    )
    monkeypatch.setitem(responder.RESPONSE_MODULE_HANDLERS, "test_module", execute)
    responder._process_record(record(), "worker", None, MagicMock())
    responder._process_record(record(), "worker", None, MagicMock())
    responder._process_record(record("different"), "worker", None, MagicMock())
    assert execute.call_count == 1
    rows = observed.query({"detection_id": "d"})["items"]
    assert sorted(r["state"] for r in rows) == ["denied", "succeeded"]
    success = next(r for r in rows if r["state"] == "succeeded")
    history = observed.query({"detection_id": "d", "attempt_id": success["attempt_id"]}, True)[
        "items"
    ]
    assert [r["state"] for r in history] == ["accepted", "started", "succeeded"]
    assert "secret-target" not in json.dumps(history, default=str)
    assert all("expires_at" not in r for r in history)


@pytest.mark.parametrize("result,expected", [(True, "dry-run"), (False, "failed")])
def test_dry_run_and_failed_execution_are_distinct(observed, monkeypatch, result, expected):
    monkeypatch.setitem(
        responder.RESPONSE_MODULE_HANDLERS,
        "test_module",
        MagicMock(
            return_value=OperationResult(
                operation="op", target="t", success=result, details={"dry_run": True}
            )
        ),
    )
    responder._process_record(record(), "worker", None, MagicMock())
    row = observed.query({"detection_id": "d"})["items"][0]
    assert row["state"] == expected and row["dry_run"] and row["execution_claimed"]


def test_exception_is_unknown_and_redelivery_cannot_execute_again(observed, monkeypatch):
    execute = MagicMock(side_effect=TimeoutError("effect may have happened"))
    monkeypatch.setitem(responder.RESPONSE_MODULE_HANDLERS, "test_module", execute)
    responder._process_record(record(), "worker", None, MagicMock())
    responder._process_record(record("again"), "worker", None, MagicMock())
    assert execute.call_count == 1
    assert "unknown" in [r["state"] for r in observed.query({"detection_id": "d"})["items"]]


def test_journal_outage_before_effect_retries_but_post_effect_outage_never_replays(
    observed, monkeypatch
):
    execute = MagicMock(
        return_value=OperationResult(operation="op", target="t", success=True, details={})
    )
    monkeypatch.setitem(responder.RESPONSE_MODULE_HANDLERS, "test_module", execute)
    original = outcomes.Journal.transition

    def unavailable(self, row, state, code, **kwargs):
        if state == "started":
            raise RuntimeError("storage down")
        return original(self, row, state, code, **kwargs)

    monkeypatch.setattr(outcomes.Journal, "transition", unavailable)
    result = responder.lambda_handler({"Records": [record()]}, None)
    assert result["batchItemFailures"] == [{"itemIdentifier": "message"}]
    execute.assert_not_called()

    def terminal_unavailable(self, row, state, code, **kwargs):
        if state == "succeeded":
            raise RuntimeError("lost write")
        return original(self, row, state, code, **kwargs)

    monkeypatch.setattr(outcomes.Journal, "transition", terminal_unavailable)
    assert responder.lambda_handler({"Records": [record()]}, None)["batchItemFailures"] == [], (
        responder.Logger.return_value.error.call_args_list
    )
    assert execute.call_count == 1
    assert responder.lambda_handler({"Records": [record()]}, None)["batchItemFailures"] == [], (
        responder.Logger.return_value.error.call_args_list
    )
    assert execute.call_count == 1
    row = observed.query({"detection_id": "d"})["items"][0]
    assert row["state"] == "started"
    row["updated_at"] = (datetime.now(UTC) - timedelta(minutes=6)).isoformat()
    assert outcomes.effective(row)["effective_state"] == "unknown"


def test_multi_action_resolution_failure_has_own_record_and_parent_identity(observed, monkeypatch):
    execute = MagicMock(
        return_value=OperationResult(operation="op", target="t", success=True, details={})
    )
    monkeypatch.setitem(responder.RESPONSE_MODULE_HANDLERS, "test_module", execute)
    responder._process_record(
        record(
            resolved_response_actions=[
                {"action_id": "one", "module": "test_module", "resolution_error": "missing target"},
                {"action_id": "two", "module": "test_module", "target": {}},
            ]
        ),
        "worker",
        None,
        MagicMock(),
    )
    rows = observed.query({"detection_id": "d"})["items"]
    assert {r["action_id"]: r["state"] for r in rows} == {"one": "failed", "two": "succeeded"}
    assert execute.call_count == 1


def test_rollback_duplicate_messages_and_changed_dry_run_default_are_safe(observed, monkeypatch):
    table = MagicMock()
    table.get_item.return_value = {"Item": make_item(dry_run=True, source_detection_id="parent")}
    monkeypatch.setattr(ir_rollback, "_ir_actions_table", table)
    execute = MagicMock(
        return_value=OperationResult(
            operation="undo", target="t", success=True, details={"dry_run": True}
        )
    )
    monkeypatch.setitem(ir_rollback.ROLLBACK_MODULE_HANDLERS, "disable_access_key", execute)
    for message in ["one", "one", "two"]:
        ir_rollback._process_record(
            record(message, detection_id="d-1"), "worker", None, MagicMock()
        )
    assert execute.call_count == 1
    ir_rollback._get_dredge.assert_called_with(make_item()["role_arn"], force_dry_run=True)
    rows = observed.query({"detection_id": "parent"})["items"]
    assert sorted(r["state"] for r in rows) == ["denied", "dry-run"]
    assert all(r["operation"] == "rollback" for r in rows)


def test_legacy_rollback_without_original_mode_is_denied(observed, monkeypatch):
    table = MagicMock()
    table.get_item.return_value = {"Item": make_item()}
    monkeypatch.setattr(ir_rollback, "_ir_actions_table", table)
    ir_rollback._process_record(record(detection_id="d-1"), "worker", None, MagicMock())
    ir_rollback._get_dredge.assert_not_called()
    assert (
        observed.query({"detection_id": "d-1"})["items"][0]["code"]
        == "IR_ROLLBACK_ORIGINAL_MODE_UNKNOWN"
    )


def test_accepted_dry_run_cannot_turn_live_when_retried_after_default_change(observed, monkeypatch):
    monkeypatch.setenv("DREDGE_DRY_RUN", "true")
    action = json.loads(record()["body"])
    observed.begin("response", action, "message")
    monkeypatch.setenv("DREDGE_DRY_RUN", "false")
    execute = MagicMock(
        return_value=OperationResult(
            operation="op", target="t", success=True, details={"dry_run": True}
        )
    )
    monkeypatch.setitem(responder.RESPONSE_MODULE_HANDLERS, "test_module", execute)
    responder._process_record(record(), "worker", None, MagicMock())
    responder._get_dredge.assert_called_once_with("role", force_dry_run=True)
    assert observed.query({"detection_id": "d"})["items"][0]["state"] == "dry-run"


def test_outcome_contract_and_history_pagination_are_source_bound(observed):
    from pathlib import Path

    from jsonschema import Draft202012Validator

    from src.management.case_contract import CaseError
    from src.management.case_store import canonical

    row = observed.begin("response", {"detection_id": "d", "response_module": "example"}, "message")
    observed.transition(row, "denied", "IR_POLICY_DENIED")
    first = observed.query(
        {"detection_id": "d", "attempt_id": row["attempt_id"], "limit": "1"}, True
    )
    assert first["next_after"] == "1" and first["items"][0]["state"] == "accepted"
    second = observed.query(
        {"detection_id": "d", "attempt_id": row["attempt_id"], "after": first["next_after"]}, True
    )
    assert second["items"][0]["state"] == "denied" and second["next_after"] is None
    schema = json.loads(
        (
            Path(__file__).resolve().parents[2] / "management/schemas/response-outcome.schema.json"
        ).read_text()
    )
    Draft202012Validator(schema).validate(json.loads(canonical(second["items"][0])))
    with pytest.raises(CaseError, match="outcome_not_found"):
        observed.query({"detection_id": "other", "attempt_id": row["attempt_id"]}, True)
