"""Review -> enqueue -> existing rollback worker with real authority/claim tables."""

import json
import os
import time
from unittest.mock import MagicMock

import boto3
import pytest
from dredge.aws_ir.models import OperationResult

from src.handlers import api, ir_rollback, reviewed_jobs
from src.infra.response_outcomes import OutcomeUnavailable
from src.management.approval_authority import ApprovalGrants
from tests.handlers.test_reviewed_mutations import (
    DEPLOYMENT,
    SCOPE,
    A,
    B,
    approved,
    command,
)
from tests.handlers.test_reviewed_mutations import (
    case_api as case_api_fixture,
)
from tests.handlers.test_reviewed_mutations import (
    journal as journal_fixture,
)
from tests.handlers.test_reviewed_mutations import (
    runtime as runtime_fixture,
)

runtime, case_api, journal = runtime_fixture, case_api_fixture, journal_fixture


@pytest.fixture
def jobs(runtime, monkeypatch):
    table = boto3.resource("dynamodb").create_table(
        TableName="reviewed-actions",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "detection_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "detection_id", "KeyType": "HASH"}],
    )
    monkeypatch.setattr(api, "ir_actions_table", table)
    monkeypatch.setattr(ir_rollback, "_ir_actions_table", table)
    monkeypatch.setattr(ir_rollback, "_outbox_table", None)
    monkeypatch.setattr(ir_rollback, "_recent_action_count", lambda: 0)
    monkeypatch.setattr(ir_rollback, "_get_dredge", MagicMock())
    for name, value in {
        "OPENCDR_ACCOUNT_ID": DEPLOYMENT["account_id"],
        "OPENCDR_HOME_REGION": DEPLOYMENT["home_region"],
        "STAGE": DEPLOYMENT["stage"],
        "IR_ACCOUNT_ROLES_TABLE_NAME": "runtime-roles",
        "DREDGE_DRY_RUN": "false",
    }.items():
        monkeypatch.setenv(name, value)
    queue = boto3.client("sqs").create_queue(QueueName="reviewed-rollback")["QueueUrl"]
    monkeypatch.setenv("IR_ROLLBACK_QUEUE_URL", queue)
    for n, actor in enumerate([A, B]):
        code, value = runtime(
            "administrator",
            "PUT",
            "/review-grants/" + actor,
            command(
                100 + n,
                expected_rev=1,
                grant={
                    "enabled": True,
                    "expires_at": int(time.time()) + 3600,
                    "permissions": ["mutate", "approve", "policy_admin", "response"],
                    "target_ids": [SCOPE],
                    "operations": ["response.execute", "configuration.write"],
                },
            ),
        )
        assert code == 200, value
    code, value = runtime(
        "administrator",
        "PUT",
        "/review-policy",
        command(
            102,
            expected_rev=1,
            policy={
                "reviewers": [B],
                "allow_self_if_sole": False,
                "emergency_actors": [],
                "max_lifetime_seconds": 3600,
                "operations": ["response.execute", "configuration.write"],
            },
        ),
    )
    assert code == 200, value
    role = "arn:aws:iam::111111111111:role/opencdr-test-ir-role"
    api.ir_account_roles_table.put_item(
        Item={"aws_account_id": "111111111111", "role_arn": role, "enabled": True, "rev": 1}
    )
    table.put_item(
        Item={
            "detection_id": "action-1",
            "source_detection_id": "source-1",
            "account_id": "111111111111",
            "role_arn": role,
            "response_module": "disable_access_key",
            "rollback_supported": True,
            "rolled_back": False,
            "dry_run": False,
            "rollback_kwargs": json.dumps({"user_name": "fixture", "access_key_id": "fixture-key"}),
            "expires_at": int(time.time()) + 10000,
        }
    )
    execute = MagicMock(
        return_value=OperationResult(
            operation="enable_access_key",
            target="fixture",
            success=True,
            details={"dry_run": False},
        )
    )
    monkeypatch.setitem(ir_rollback.ROLLBACK_MODULE_HANDLERS, "disable_access_key", execute)
    return runtime, table, execute, queue


def enqueue(jobs):
    call, _, _, queue = jobs
    identity = approved(
        call, {"kind": "response.rollback", "detection_id": "action-1"}, tier="responder"
    )
    body = command(22, expected_rev=2)
    code, result = call("responder", "POST", "/reviews/" + identity + "/execute", body)
    assert code == 202 and result["execution"]["state"] == "queued", result
    messages = boto3.client("sqs").receive_message(QueueUrl=queue)["Messages"]
    record = {"messageId": messages[0]["MessageId"], "body": messages[0]["Body"]}
    return identity, body, record


def run(record):
    ir_rollback._process_record(record, None, None, MagicMock())


def receipt(call, identity):
    code, value = call("responder", "GET", "/reviews/" + identity + "/execution")
    assert code == 200, value
    return value["execution"]


def test_approved_rollback_claims_existing_effect_once(jobs):
    call, table, execute, _ = jobs
    identity, body, record = enqueue(jobs)
    run(record)
    saved = receipt(call, identity)
    assert saved["state"] == "succeeded" and saved["dispatch_attempted"]
    assert (
        execute.call_count == 1
        and table.get_item(Key={"detection_id": "action-1"})["Item"]["rolled_back"]
    )
    run(record)
    run({**record, "messageId": "duplicate-delivery"})
    assert execute.call_count == 1
    assert call("responder", "POST", "/reviews/" + identity + "/execute", body)[1]["idempotent"]
    value = call("responder", "GET", "/reviews/" + identity + "/verification")[1]
    assert value["external_effect_verified"] is False and value["retry_allowed"] is False


def test_legacy_and_forged_queue_messages_do_not_execute(jobs):
    _, _, execute, _ = jobs
    run({"messageId": "legacy", "body": json.dumps({"detection_id": "action-1"})})
    run({"messageId": "forged", "body": json.dumps({"reviewed_job": "a" * 32, "actor": A})})
    assert not execute.called


def test_changed_undo_state_is_blocked_before_assuming_role(jobs):
    call, table, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    table.update_item(
        Key={"detection_id": "action-1"},
        UpdateExpression="SET rollback_kwargs = :value",
        ExpressionAttributeValues={":value": json.dumps({"user_name": "different"})},
    )
    run(record)
    assert receipt(call, identity)["state"] == "blocked"
    assert not execute.called and not ir_rollback._get_dredge.called


def test_withdrawal_and_queue_expiry_cannot_replay(jobs):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    code, _ = call(
        "responder",
        "POST",
        "/reviews/" + identity + "/withdrawals",
        command(30, expected_rev=2),
        actor=B,
    )
    assert code == 200
    run(record)
    assert receipt(call, identity)["state"] == "blocked" and not execute.called


def test_unknown_effect_is_retained_and_not_retried(jobs):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    execute.side_effect = RuntimeError("lost external acknowledgment")
    run(record)
    assert receipt(call, identity)["state"] == "unknown"
    run({**record, "messageId": "another-delivery"})
    assert execute.call_count == 1


def test_revocation_at_claim_prevents_effect_and_no_partial_claim(jobs, monkeypatch):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    guard_client = reviewed_jobs.client()
    original = guard_client.transact_write_items
    grants = ApprovalGrants(
        boto3.client("dynamodb"), os.environ["CASE_TABLE_NAME"], SCOPE, A, lambda _: True
    )
    row = grants.get(grants.partition, A)
    grant = {
        k: row[k] for k in ["enabled", "expires_at", "permissions", "target_ids", "operations"]
    }
    grant["expires_at"] = int(grant["expires_at"])

    def race(**kwargs):
        if any("EFFECT#" in json.dumps(item) for item in kwargs["TransactItems"]):
            grants.configure(A, {**grant, "enabled": False}, expected_rev=2, **command(199))
        return original(**kwargs)

    monkeypatch.setattr(guard_client, "transact_write_items", race)
    monkeypatch.setattr(reviewed_jobs, "client", lambda: guard_client)
    with pytest.raises(Exception, match="claim|Execution"):
        run(record)
    assert not execute.called
    rows = boto3.client("dynamodb").scan(TableName=os.environ["CASE_TABLE_NAME"])["Items"]
    assert not any(item["pk"]["S"].startswith("EFFECT#") for item in rows)
    run(record)  # Redelivery observes revoked authority and retains a denial.
    # Actor A lost read authority; owner B can still inspect the receipt.
    saved = call("responder", "GET", "/reviews/" + identity + "/execution", actor=B)[1]["execution"]
    assert saved["state"] == "blocked" and not saved["dispatch_attempted"]


@pytest.fixture
def replay_job(jobs, monkeypatch):
    from src.domain.ingestion import validate_config
    from src.handlers import s3_ingestion
    from tests.qa.test_s3_ingestion import CONFIG, FALCO

    table = boto3.resource("dynamodb").create_table(
        TableName="reviewed-ingestion",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ["pk", "sk"]],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="reviewed-ingestion")
    s3.put_bucket_versioning(
        Bucket="reviewed-ingestion", VersioningConfiguration={"Status": "Enabled"}
    )
    key = "ingest/fixture/input.json"
    version = s3.put_object(Bucket="reviewed-ingestion", Key=key, Body=json.dumps(FALCO))[
        "VersionId"
    ]
    config = {**validate_config(CONFIG, "fixture", "reviewed-ingestion", []), "rev": 1}
    table.put_item(Item={"pk": "INTEGRATION#fixture", "sk": "CONFIG", **config})
    table.put_item(
        Item={
            "pk": "INTEGRATION#fixture",
            "sk": "JOB#original",
            "status": "DISPATCHED",
            "bucket": "reviewed-ingestion",
            "key": key,
            "version_id": version,
            "config": config,
            "rules_json": "[]",
            "lists_json": "{}",
        }
    )
    monkeypatch.setenv("INGESTION_TABLE_NAME", table.name)
    monkeypatch.setenv("INGESTION_BUCKET", "reviewed-ingestion")
    monkeypatch.setenv("INGESTION_QUEUE_URL", jobs[3])
    monkeypatch.setattr(
        s3_ingestion,
        "load_detection_rules",
        MagicMock(side_effect=AssertionError("No fresh rules after approval")),
    )
    monkeypatch.setattr(
        s3_ingestion,
        "load_detection_lists",
        MagicMock(side_effect=AssertionError("No fresh lists after approval")),
    )
    monkeypatch.setattr(s3_ingestion, "Logger", MagicMock())
    identity = approved(
        jobs[0],
        {
            "kind": "ingestion.replay",
            "integration_id": "fixture",
            "object_id": "original",
            "basis": "original_snapshot",
        },
        tier="operator",
    )
    code, result = jobs[0](
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    assert code == 202, result
    message = {"messageId": "reviewed", "body": json.dumps({"reviewed_job": identity})}
    return jobs, table, identity, message


def test_reviewed_replay_pins_original_snapshot_and_never_notifies(replay_job):
    from src.handlers import s3_ingestion

    jobs, table, identity, message = replay_job
    assert s3_ingestion.lambda_handler({"Records": [message]}, None) == {"batchItemFailures": []}
    saved = receipt(jobs[0], identity)
    assert saved["state"] == "succeeded" and saved["dispatch_attempted"]
    rows = table.scan()["Items"]
    replayed = [r for r in rows if r.get("replay_run") == identity]
    assert (
        len(replayed) == 1
        and replayed[0]["mode"] == "analysis"
        and replayed[0]["rules_json"] == "[]"
    )
    assert s3_ingestion.lambda_handler(
        {"Records": [{**message, "messageId": "duplicate"}]}, None
    ) == {"batchItemFailures": []}
    assert len(table.scan()["Items"]) == len(rows)


def test_uncertain_parser_attempt_is_not_automatically_replayed(replay_job, monkeypatch):
    from src.handlers import s3_ingestion

    jobs, _, identity, message = replay_job
    process = MagicMock(side_effect=RuntimeError("uncertain parser delivery"))
    monkeypatch.setattr(s3_ingestion, "process_object", process)
    assert s3_ingestion.lambda_handler({"Records": [message]}, None) == {"batchItemFailures": []}
    assert receipt(jobs[0], identity)["state"] == "unknown"
    s3_ingestion.lambda_handler({"Records": [{**message, "messageId": "duplicate"}]}, None)
    assert process.call_count == 1


def test_replay_binding_revocation_and_legacy_queue_denied(replay_job, monkeypatch):
    from src.handlers import s3_ingestion

    jobs, table, identity, message = replay_job
    table.update_item(
        Key={"pk": "INTEGRATION#fixture", "sk": "CONFIG"},
        UpdateExpression="SET enabled = :no, rev = :rev",
        ExpressionAttributeValues={":no": False, ":rev": 2},
    )
    process = MagicMock()
    monkeypatch.setattr(s3_ingestion, "process_object", process)
    assert s3_ingestion.lambda_handler({"Records": [message]}, None) == {"batchItemFailures": []}
    assert receipt(jobs[0], identity)["state"] == "blocked"
    assert s3_ingestion.lambda_handler(
        {"Records": [{"messageId": "legacy", "body": json.dumps({"replay": {}})}]}, None
    ) == {"batchItemFailures": []}
    assert not process.called


def test_cancel_before_claim_is_durable_and_does_not_execute(jobs):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    body = command(900, expected_rev=2)
    status, value = call("responder", "POST", "/reviews/" + identity + "/cancel", body)
    assert status == 200 and value["execution"]["state"] == "cancelled", value
    assert call("responder", "POST", "/reviews/" + identity + "/cancel", body)[1]["idempotent"]
    run(record)
    execute.assert_not_called()
    assert receipt(call, identity)["state"] == "cancelled"


def test_cancel_cannot_reset_completed_or_uncertain_effect(jobs):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    execute.side_effect = RuntimeError("Provider outcome unknown")
    run(record)
    status, value = call(
        "responder", "POST", "/reviews/" + identity + "/cancel", command(900, expected_rev=2)
    )
    assert status == 409 and value["code"] == "job_already_started_or_terminal", value
    run(record)
    assert execute.call_count == 1


def test_actual_expiry_before_claim_never_assumes_role(jobs, monkeypatch):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    until = receipt(call, identity)["authorized_until"]
    with monkeypatch.context() as expiry:
        expiry.setattr(reviewed_jobs.time, "time", lambda: until + 1)
        run(record)
    execute.assert_not_called()
    assert receipt(call, identity)["state"] == "blocked"


def freeze_case_owner():
    from src.management.case_store import wire

    boto3.client("dynamodb").put_item(
        TableName=os.environ["CASE_TABLE_NAME"],
        Item=wire(
            {
                "pk": "OWNERSHIP",
                "sk": "STATE",
                "schema": "opencdr.ownership/1",
                "state": "frozen",
                "revision": 1,
            }
        ),
    )


def test_frozen_owner_rejects_rollback_effect_claim(jobs):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    freeze_case_owner()
    with pytest.raises(OutcomeUnavailable, match="Outcome journal unavailable"):
        run(record)
    assert not execute.called
    assert receipt(call, identity)["state"] == "queued"


def test_freeze_racing_rollback_claim_keeps_job_unclaimed(jobs, monkeypatch):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    guard_client = reviewed_jobs.client()
    original = guard_client.transact_write_items

    def race(**kwargs):
        if any("EFFECT#" in json.dumps(item) for item in kwargs["TransactItems"]):
            freeze_case_owner()
        return original(**kwargs)

    monkeypatch.setattr(guard_client, "transact_write_items", race)
    monkeypatch.setattr(reviewed_jobs, "client", lambda: guard_client)
    with pytest.raises(OutcomeUnavailable, match="Execution claim could not be confirmed"):
        run(record)
    assert not execute.called
    assert receipt(call, identity)["state"] == "queued"


def test_freeze_after_claim_allows_outcome_drain_without_replay(jobs):
    call, _, execute, _ = jobs
    identity, _, record = enqueue(jobs)
    result = execute.return_value

    def claimed_effect(*args, **kwargs):
        freeze_case_owner()
        return result

    execute.side_effect = claimed_effect
    run(record)
    assert receipt(call, identity)["state"] == "succeeded"
    run(record)
    assert execute.call_count == 1
