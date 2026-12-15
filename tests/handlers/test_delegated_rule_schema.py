"""Exact Core schema discovery requires live owner-local Library authority."""

import copy
import time
from unittest.mock import Mock

import boto3
import pytest
from botocore.client import BaseClient

from src.handlers import api
from src.management import delegation
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_reviewed_mutations import SCOPE, A, B, command
from tests.handlers.test_reviewed_mutations import case_api as case_api
from tests.handlers.test_reviewed_mutations import journal as journal
from tests.handlers.test_reviewed_mutations import runtime as runtime


def setup_subject(runtime, permissions=("library",)):
    actor = delegation.actor_id("schema-fixture", "workspace", "engineer")
    for path, body in [
        (
            "/identity/issuers/schema-fixture",
            command(8000, expected_rev=0, tenant="workspace", principals=[A], enabled=True),
        ),
        (
            "/identity/subjects/" + actor,
            command(
                8001,
                expected_rev=0,
                issuer="schema-fixture",
                tenant="workspace",
                subject="engineer",
                permissions=list(permissions),
                agent_ids=[SCOPE],
                enabled=True,
            ),
        ),
    ]:
        code, response = runtime("administrator", "PUT", path, body, actor=B)
        assert code == 200, response
    now = int(time.time())
    envelope = {
        "identity": {
            "issuer": "schema-fixture",
            "tenant": "workspace",
            "subject": "engineer",
            "audience": DEPLOYMENT,
            "issued_at": now,
            "expires_at": now + 60,
        },
        "operation": {"method": "GET", "path": "/rules/schema", "query": {}, "body": {}},
    }
    return actor, envelope


def change_subject(actor, **values):
    assignments = ", ".join("#" + key + " = :" + key for key in values)
    boto3.client("dynamodb").update_item(
        TableName="cases",
        Key=delegation.wire({"pk": "IDENTITY_SUBJECT", "sk": actor}),
        UpdateExpression="SET " + assignments,
        ExpressionAttributeNames={"#" + key: key for key in values},
        ExpressionAttributeValues=delegation.wire(
            {":" + key: value for key, value in values.items()}
        ),
    )


def test_exact_core_rule_schema_is_library_scoped_read_only(runtime, monkeypatch):
    _, envelope = setup_subject(runtime)
    original = BaseClient._make_api_call

    def only_reads(client, name, values):
        assert name not in {
            "PutItem",
            "UpdateItem",
            "DeleteItem",
            "TransactWriteItems",
            "PutObject",
            "SendMessage",
            "Publish",
            "Invoke",
        }
        return original(client, name, values)

    with monkeypatch.context() as no_mutations:
        no_mutations.setattr(BaseClient, "_make_api_call", only_reads)
        code, response = runtime("observer", "POST", "/delegated", envelope)
    assert code == 200, response
    assert response["deployment"] == DEPLOYMENT
    assert response["contract_version"] == "3.2.0"
    assert "array_any_in_list" in response["condition_operators"]
    assert "array_any_in_list" in response["condition_requirements"]["list_reference"]
    assert delegation.operation_permission("GET", "/rules/schema") == "library"


def test_direct_rule_schema_has_native_owner_without_changing_domain_contract(runtime):
    domain_contract = api.rule_contract()
    assert "deployment" not in domain_contract
    code, response = runtime("observer", "GET", "/rules/schema")
    assert code == 200, response
    assert response["deployment"] == DEPLOYMENT
    assert response == {**domain_contract, "deployment": DEPLOYMENT}
    assert api.rule_contract() == domain_contract


def test_legacy_rule_schema_preserves_exact_domain_payload(runtime):
    domain_contract = api.rule_contract()
    assert "deployment" not in domain_contract
    code, response = runtime("legacy", "GET", "/rules/schema")
    assert code == 200, response
    assert response == domain_contract
    assert "deployment" not in response
    assert api.rule_contract() == domain_contract


@pytest.mark.parametrize("permissions", [("read",), ("review",), ("execute",)])
def test_general_read_or_other_permissions_do_not_grant_schema(runtime, monkeypatch, permissions):
    _, envelope = setup_subject(runtime, permissions)
    schema = Mock(side_effect=AssertionError("Denied subject must not reach schema handler"))
    monkeypatch.setattr(api, "rule_contract", schema)
    code, response = runtime("observer", "POST", "/delegated", envelope)
    assert code == 403 and response["code"] == "delegation_permission_denied"
    schema.assert_not_called()


@pytest.mark.parametrize("change", ["audience", "account-scope", "disabled"])
def test_wrong_owner_or_revoked_subject_never_receives_schema(runtime, monkeypatch, change):
    actor, envelope = setup_subject(runtime)
    if change == "audience":
        envelope = copy.deepcopy(envelope)
        envelope["identity"]["audience"] = {**DEPLOYMENT, "account_id": "999988887777"}
    elif change == "account-scope":
        change_subject(actor, agent_ids=["999988887777:us-east-1:other"])
    else:
        change_subject(actor, enabled=False)
    schema = Mock(side_effect=AssertionError("Denied scope must not reach schema handler"))
    monkeypatch.setattr(api, "rule_contract", schema)
    code, response = runtime("observer", "POST", "/delegated", envelope)
    assert code == 403 and "condition_operators" not in response
    assert "deployment" not in response
    schema.assert_not_called()


@pytest.mark.parametrize("changed", [{"enabled": False}, {"rev": 2}])
def test_final_delegation_fence_withholds_schema_after_in_flight_change(
    runtime, monkeypatch, changed
):
    actor, envelope = setup_subject(runtime)
    original = api.rule_contract

    def delayed_schema():
        result = original()
        change_subject(actor, **changed)
        return result

    monkeypatch.setattr(api, "rule_contract", delayed_schema)
    code, response = runtime("observer", "POST", "/delegated", envelope)
    assert code == 403 and response["code"] == "delegation_revoked"
    assert "contract_version" not in response and "condition_operators" not in response
    assert "deployment" not in response


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/rules/schema"),
        ("PUT", "/rules/schema"),
        ("DELETE", "/rules/schema"),
        ("GET", "/rules/schema/"),
        ("GET", "/v1/rules/schema"),
        ("GET", "/rules"),
    ],
)
def test_no_other_verb_path_or_fleet_schema_permission_is_added(runtime, method, path):
    _, envelope = setup_subject(runtime)
    envelope["operation"].update(method=method, path=path)
    code, response = runtime("observer", "POST", "/delegated", envelope)
    assert code == 403 and response["code"] == "delegation_operation_not_supported"
