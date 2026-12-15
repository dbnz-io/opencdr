"""Core HTTP enforcement, atomic execution and uncertain-response reconciliation."""

import time
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError

from src.handlers import api
from tests.handlers.test_cases import case_api as case_api_fixture
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_detection_queries import journal as journal_fixture
from tests.management.test_release_review import manifest

case_api, journal = case_api_fixture, journal_fixture
A = "aws:111111111111:AROAABCDEFGHIJKLMNOP"
B = "aws:111111111111:AROAQRSTUVWXYZABCDEF"
SCOPE = ":".join(DEPLOYMENT[k] for k in ["account_id", "home_region", "stage"])


def command(n, **values):
    return {"request_id": f"{n:032x}", "reason": "Reviewed fixture", **values}


@pytest.fixture
def runtime(case_api, monkeypatch):
    import tests.handlers.test_cases as fixture_module

    ddb = boto3.resource("dynamodb")
    for attr, name, keys in [
        ("detection_rules_table", "runtime-rules", ["rule_kind", "rule_id"]),
        ("detection_lists_table", "runtime-lists", ["list_id", "item_key"]),
        ("settings_table", "runtime-settings", ["setting_id"]),
        ("ir_account_roles_table", "runtime-roles", ["aws_account_id"]),
    ]:
        table = ddb.create_table(
            TableName=name,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
            KeySchema=[
                {"AttributeName": k, "KeyType": t}
                for k, t in zip(keys, ["HASH", "RANGE"], strict=False)
            ],
        )
        monkeypatch.setattr(api, attr, table)
    monkeypatch.setenv("OPENCDR_REVIEW_ENFORCEMENT", "true")
    monkeypatch.setenv("OPENCDR_REVISION_TRACKING", "true")
    monkeypatch.setattr(
        api.ssm, "put_parameter", MagicMock(side_effect=AssertionError("Secret write forbidden"))
    )

    def call(tier, method, path, body=None, actor=A, query=None):
        principal = actor.split(":")[-1]
        monkeypatch.setattr(
            fixture_module,
            "IDENTITY",
            {
                "userArn": "arn:aws:sts::111111111111:assumed-role/test/session",
                "caller": principal + ":session",
            },
        )
        return case_api(tier, method, path, body, query)

    for i, actor in enumerate([A, B]):
        payload = command(
            i + 1,
            expected_rev=0,
            grant={
                "enabled": True,
                "expires_at": int(time.time()) + 3600,
                "permissions": ["mutate", "approve", "policy_admin", "response"],
                "target_ids": [SCOPE],
                "operations": [
                    "release.apply",
                    "rule.write",
                    "list.write",
                    "configuration.write",
                    "package.apply",
                ],
            },
        )
        code, value = call("administrator", "PUT", "/review-grants/" + actor, payload)
        assert code == 200, value
    code, value = call(
        "administrator",
        "PUT",
        "/review-policy",
        command(
            3,
            expected_rev=0,
            policy={
                "reviewers": [B],
                "allow_self_if_sole": False,
                "emergency_actors": [],
                "max_lifetime_seconds": 3600,
                "operations": [
                    "release.apply",
                    "rule.write",
                    "list.write",
                    "configuration.write",
                    "package.apply",
                ],
            },
        ),
    )
    assert code == 200, value
    return call


def operation():
    doc = manifest()
    doc["rules"][0]["conditions"] = [{"field": "activity_name", "op": "equals", "value": "x"}]
    return {"kind": "release.apply", "manifest": doc}


def approved(call, op=None, number=20, tier="operator"):
    code, value = call(
        tier,
        "POST",
        "/reviews",
        command(number, operation=op or operation(), expires_at=int(time.time()) + 1200),
    )
    assert code == 200, value
    identity = value["review"]["approval_id"]
    code, value = call(
        tier,
        "POST",
        "/reviews/" + identity + "/decisions",
        command(number + 1, expected_rev=1, approve=True, mode="peer"),
        actor=B,
    )
    assert code == 200, value
    return identity


def test_direct_iam_and_legacy_writes_cannot_bypass_review(runtime):
    for tier in ["operator", "responder", "administrator", "legacy"]:
        for method, path, body in [
            ("PUT", "/rules/s", {"rule_kind": "signal", "expected_rev": 0}),
            (
                "POST",
                "/rule-releases/apply",
                {**operation()["manifest"], "expected_plan_digest": "f" * 64},
            ),
            ("PUT", "/settings/global", {"expected_rev": 0}),
            ("POST", "/ir-actions/d/rollback", {}),
            ("POST", "/integrations/x/jobs/y/replay", {}),
        ]:
            code, value = runtime(tier, method, path, body)
            assert code in {403, 428}, (tier, path, value)
    assert api.detection_rules_table.scan()["Items"] == []


def test_review_executes_atomically_and_has_durable_receipt(runtime):
    identity = approved(runtime)
    body = command(22, expected_rev=2)
    code, value = runtime("operator", "POST", "/reviews/" + identity + "/execute", body)
    assert code == 200, value
    assert (
        value["execution"]["stored"] and value["execution"]["runtime_activation"] == "not_verified"
    )
    rule = api.detection_rules_table.get_item(Key={"rule_kind": "signal", "rule_id": "s"})["Item"]
    assert rule["rev"] == 1 and rule["updated_by"] == A
    assert runtime("operator", "POST", "/reviews/" + identity + "/execute", body)[1]["idempotent"]
    assert (
        runtime(
            "operator", "POST", "/reviews/" + identity + "/execute", command(23, expected_rev=2)
        )[0]
        == 409
    )
    assert (
        runtime("observer", "GET", "/reviews/" + identity + "/execution")[1]["execution"][
            "request_id"
        ]
        == body["request_id"]
    )
    assert api._handle_rule_runtime_status()["statusCode"] == 200


def test_changed_dependency_rejects_without_partial_writes(runtime):
    identity = approved(runtime)
    api._configuration_write("external")
    api._configuration_write("external", complete=True)
    code, value = runtime(
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    assert code == 409, value
    assert "Item" not in api.detection_rules_table.get_item(
        Key={"rule_kind": "signal", "rule_id": "s"}
    )


def test_dependency_racing_transaction_is_atomic(runtime, monkeypatch):
    from src.handlers import reviewed_mutations

    identity = approved(runtime)
    client = reviewed_mutations.client()
    real = client.transact_write_items

    def race(**kwargs):
        api.detection_rules_table.put_item(
            Item={"rule_kind": "_meta", "rule_id": "management", "generation": "raced"}
        )
        return real(**kwargs)

    monkeypatch.setattr(client, "transact_write_items", race)
    monkeypatch.setattr(reviewed_mutations, "client", lambda: client)
    code, value = runtime(
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    assert code == 409, value
    assert "Item" not in api.detection_rules_table.get_item(
        Key={"rule_kind": "signal", "rule_id": "s"}
    )
    assert runtime("observer", "GET", "/reviews/" + identity + "/execution")[1]["execution"] is None


def test_lost_transaction_response_reconciles_without_second_mutation(runtime, monkeypatch):
    from src.handlers import reviewed_mutations

    identity = approved(runtime)
    body = command(22, expected_rev=2)
    client = reviewed_mutations.client()
    real = client.transact_write_items
    calls = []

    def lost(**kwargs):
        calls.append(True)
        real(**kwargs)
        raise EndpointConnectionError(endpoint_url="fixture-lost-response")

    monkeypatch.setattr(client, "transact_write_items", lost)
    monkeypatch.setattr(reviewed_mutations, "client", lambda: client)
    assert runtime("operator", "POST", "/reviews/" + identity + "/execute", body)[0] >= 500
    code, value = runtime("operator", "POST", "/reviews/" + identity + "/execute", body)
    assert code == 200 and value["idempotent"] and len(calls) == 1


def test_package_lists_and_rules_commit_together_without_secret_side_effects(runtime):
    rule = operation()["manifest"]["rules"][0]
    rule["conditions"] = [
        {
            "op": "any_of",
            "value": [[{"field": "actor.user_name", "op": "in_list", "list_id": "users"}]],
        }
    ]
    package = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "users",
                "action": "put",
                "expected_rev": 0,
                "document": {"matcher": "exact", "values": ["a", "b"]},
            },
            {
                "resource": "rule",
                "id": "s",
                "rule_kind": "signal",
                "action": "put",
                "expected_rev": 0,
                "document": rule,
            },
            {
                "resource": "settings",
                "id": "isolated",
                "action": "put",
                "expected_rev": 0,
                "document": {"notifications_enabled": False},
            },
        ],
    }
    identity = approved(runtime, package)
    assert api.detection_lists_table.scan()["Items"] == []
    code, value = runtime(
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    assert code == 200, value
    meta = api.detection_lists_table.get_item(Key={"list_id": "users", "item_key": "META"})["Item"]
    assert api._active_list_values(meta) == ["a", "b"]
    assert (
        api.settings_table.get_item(Key={"setting_id": "isolated"})["Item"]["notifications_enabled"]
        is False
    )
    assert api.ssm.put_parameter.call_count == 0


def test_context_rule_package_pins_typed_collection_dependency(runtime):
    rule = {
        **operation()["manifest"]["rules"][0],
        "contract_version": "3.2.0",
        "conditions": [
            {
                "op": "array_any_in_list",
                "field": "raw_event.detail.requestParameters.instancesSet.items",
                "item_field": "instanceId",
                "list_id": "protected",
            }
        ],
    }
    list_document = {"matcher": "exact", "value_type": "string", "values": ["i-protected"]}
    package = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "protected",
                "action": "put",
                "expected_rev": 0,
                "document": list_document,
            },
            {
                "resource": "rule",
                "id": "s",
                "rule_kind": "signal",
                "action": "put",
                "expected_rev": 0,
                "document": rule,
            },
        ],
    }
    status, detail = runtime(
        "operator",
        "POST",
        "/reviews",
        command(19, operation=package, expires_at=int(time.time()) + 1200),
    )
    assert status == 409 and detail["code"] == "mutation_list_dependency_incompatible"
    assert api.detection_rules_table.scan()["Items"] == []
    assert api.detection_lists_table.scan()["Items"] == []

    list_document["value_type"] = "resource_id"
    identity = approved(runtime, package)
    status, detail = runtime(
        "operator",
        "POST",
        "/reviews/" + identity + "/execute",
        command(22, expected_rev=2),
    )
    assert status == 200, detail
    stored = api.detection_rules_table.get_item(Key={"rule_kind": "signal", "rule_id": "s"})["Item"]
    assert stored["conditions"] == rule["conditions"]
    assert not stored["enabled"]
    assert detail["execution"]["runtime_activation"] == "not_verified"


def test_raw_secrets_and_wrong_operation_scope_are_rejected(runtime):
    changes = [
        {
            "resource": "settings",
            "id": "x",
            "action": "put",
            "expected_rev": 0,
            "document": {"channels": {"slack": {"webhook_url": "secret"}}},
        }
    ]
    code, value = runtime(
        "operator",
        "POST",
        "/reviews",
        command(
            20,
            operation={"kind": "configuration.write", "changes": changes},
            expires_at=int(time.time()) + 500,
        ),
    )
    assert code == 400, value
    assert api.ssm.put_parameter.call_count == 0
    changes = [
        {
            "resource": "rule",
            "id": "s",
            "rule_kind": "signal",
            "action": "put",
            "expected_rev": 0,
            "document": operation()["manifest"]["rules"][0],
        }
    ]
    assert (
        runtime(
            "operator",
            "POST",
            "/reviews",
            command(
                21,
                operation={"kind": "configuration.write", "changes": changes},
                expires_at=int(time.time()) + 500,
            ),
        )[0]
        == 400
    )


def test_authority_revocation_at_atomic_commit_blocks_every_resource(runtime, monkeypatch):
    import os

    from src.handlers import reviewed_mutations
    from src.management.approval_authority import ApprovalGrants

    identity = approved(runtime)
    client = reviewed_mutations.client()
    real = client.transact_write_items
    grants = ApprovalGrants(
        boto3.client("dynamodb"), os.environ["CASE_TABLE_NAME"], SCOPE, A, lambda _: True
    )
    row = grants.get(grants.partition, A)
    value = {
        k: row[k] for k in ["enabled", "expires_at", "permissions", "target_ids", "operations"]
    }
    value["expires_at"] = int(value["expires_at"])

    def revoke(**kwargs):
        grants.configure(A, {**value, "enabled": False}, expected_rev=1, **command(99))
        return real(**kwargs)

    monkeypatch.setattr(client, "transact_write_items", revoke)
    monkeypatch.setattr(reviewed_mutations, "client", lambda: client)
    code, result = runtime(
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    assert code == 409, result
    assert not api.detection_rules_table.scan()["Items"]


def test_dispatch_deadline_cannot_be_extended_by_client(runtime):
    identity = approved(runtime)
    code, result = runtime(
        "operator",
        "POST",
        "/reviews/" + identity + "/execute",
        command(22, expected_rev=2, not_after=int(time.time()) + 1),
    )
    assert code == 403 and result["code"] == "approval_execution_lifetime_exhausted"
    assert not api.detection_rules_table.scan()["Items"]


def test_missing_dependency_package_rejected_before_proposal(runtime):
    rule = operation()["manifest"]["rules"][0]
    rule["conditions"] = [
        {
            "op": "any_of",
            "value": [[{"field": "actor.user_name", "op": "in_list", "list_id": "missing"}]],
        }
    ]
    code, result = runtime(
        "operator",
        "POST",
        "/reviews",
        command(
            30,
            operation={
                "kind": "rule.write",
                "changes": [
                    {
                        "resource": "rule",
                        "rule_kind": "signal",
                        "id": "s",
                        "expected_rev": 0,
                        "action": "put",
                        "document": rule,
                    }
                ],
            },
            expires_at=int(time.time()) + 1000,
        ),
    )
    assert code == 409 and result["code"] == "mutation_list_dependency_missing"


def test_verification_observes_stored_state_and_evaluator_independently(runtime):
    identity = approved(runtime)
    _, receipt = runtime(
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    code, observed = runtime("observer", "GET", "/reviews/" + identity + "/verification")
    assert (
        code == 200
        and observed["stored_matches"]
        and observed["runtime_activation"] == "not_verified"
    )
    generation = receipt["execution"]["configuration_generation"]
    api.detection_rules_table.update_item(
        Key={"rule_kind": "_meta", "rule_id": "catalog"},
        UpdateExpression="SET signal_observed_generation = :g, correlation_observed_generation = :g",
        ExpressionAttributeValues={":g": generation},
    )
    assert (
        runtime("observer", "GET", "/reviews/" + identity + "/verification")[1][
            "runtime_activation"
        ]
        == "verified"
    )
    api.detection_rules_table.update_item(
        Key={"rule_kind": "signal", "rule_id": "s"},
        UpdateExpression="SET rev = :r",
        ExpressionAttributeValues={":r": 2},
    )
    assert (
        runtime("observer", "GET", "/reviews/" + identity + "/verification")[1]["stored_matches"]
        is False
    )
