"""Exercise the scoped companion on the existing preflight and approvals boundary."""

import json
import time

import pytest
from botocore.client import BaseClient

from src.handlers import api, reviewed_mutations
from src.management.case_contract import CaseError
from src.management.case_store import digest
from src.management.context_list_scope import ACCOUNT_GUARD, LIST_ID, REGION_GUARD, RULE_ID
from src.management.delegation import actor_id, operation_permission
from src.management.detection_query import canonical
from src.management.identity_store import Identities
from src.management.library_contract import MAX_DOCUMENT_BYTES
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_reviewed_mutations import SCOPE, A, B, approved, command
from tests.handlers.test_reviewed_mutations import case_api as case_api
from tests.handlers.test_reviewed_mutations import journal as journal
from tests.handlers.test_reviewed_mutations import runtime as runtime

PATH = "/reviews/context-list-scope"
EVENT_REGION = "us-west-2"
ACCOUNT = DEPLOYMENT["account_id"]


def list_change(list_id, value_type, values, revision=0):
    return {
        "resource": "list",
        "id": list_id,
        "action": "put",
        "expected_rev": revision,
        "document": {"matcher": "exact", "value_type": value_type, "values": values},
    }


def request(revision=1):
    return {
        "operation": {
            "kind": "package.apply",
            "changes": [list_change(LIST_ID, "resource_id", ["i-01234567"], revision)],
        },
        "recipient_account_id": ACCOUNT,
        "event_region": EVENT_REGION,
    }


def signal():
    return {
        "rule_id": RULE_ID,
        "rule_kind": "signal",
        "contract_version": "3.2.0",
        "enabled": True,
        "notify": False,
        "severity": "HIGH",
        "response_module": "disable_user",
        "conditions": [
            {"field": "source", "op": "equals", "value": "cloudtrail"},
            {
                "field": "raw_event.detail.recipientAccountId",
                "op": "in_list",
                "list_id": ACCOUNT_GUARD,
            },
            {"field": "raw_event.detail.awsRegion", "op": "in_list", "list_id": REGION_GUARD},
            {"field": "api.service", "op": "equals", "value": "ec2.amazonaws.com"},
            {
                "field": "activity_name",
                "op": "in",
                "value": ["StopInstances", "TerminateInstances"],
            },
            {
                "field": "raw_event.detail.requestParameters.instancesSet.items",
                "op": "array_any_in_list",
                "list_id": LIST_ID,
                "item_field": "instanceId",
            },
        ],
    }


def seed(runtime):
    changes = [
        list_change(LIST_ID, "resource_id", ["i-12345678"]),
        list_change(ACCOUNT_GUARD, "aws_account_id", [ACCOUNT]),
        list_change(REGION_GUARD, "string", [EVENT_REGION]),
        {
            "resource": "rule",
            "id": RULE_ID,
            "rule_kind": "signal",
            "action": "put",
            "expected_rev": 0,
            "document": signal(),
        },
    ]
    review = approved(
        runtime, {"kind": "package.apply", "changes": changes}, number=120, tier="responder"
    )
    code, result = runtime(
        "responder", "POST", f"/reviews/{review}/execute", command(122, expected_rev=2)
    )
    assert code == 200, result


def test_scope_reuses_one_compiler_snapshot_and_creates_no_review(runtime, monkeypatch):
    seed(runtime)
    original = BaseClient._make_api_call
    compile_operation = reviewed_mutations.compile_operation
    compiled = []

    def read_only(self, name, params):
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
        return original(self, name, params)

    def compile_once(*args, **kwargs):
        compiled.append(compile_operation(*args, **kwargs))
        return compiled[-1]

    body = request()
    with monkeypatch.context() as fixture:
        fixture.setattr(BaseClient, "_make_api_call", read_only)
        fixture.setattr(reviewed_mutations, "compile_operation", compile_once)
        code, proof = runtime("operator", "POST", PATH, body)
    assert len(compiled) == 1
    assert code == 200, proof
    assert set(proof) == {
        "schema_version",
        "report_only",
        "complete",
        "scope",
        "state",
        "consumer",
        "guards",
        "preflight",
        "dependencies_sha256",
        "deployment",
        "evidence_sha256",
    }
    assert proof["schema_version"] == "1.0.0" and proof["report_only"] and proof["complete"]
    assert proof["state"] == "scoped"
    assert proof["scope"] == {
        "list_id": LIST_ID,
        "recipient_account_id": ACCOUNT,
        "event_region": EVENT_REGION,
        "base_revision": 1,
    }
    assert proof["deployment"] == DEPLOYMENT
    assert EVENT_REGION != proof["deployment"]["home_region"]
    preflight = proof["preflight"]
    assert preflight["operation_sha256"] == digest(body["operation"])
    assert preflight["plan_sha256"] == digest(compiled[0]["plan"])
    assert preflight["material_sha256"] == digest(compiled[0]["material"])
    assert proof["dependencies_sha256"] == digest(compiled[0]["material"]["dependencies"])
    assert preflight["actor"] == A and preflight["owner"] == SCOPE
    assert 0 < preflight["expires_at"] - preflight["issued_at"] <= 60
    assert preflight["required_access"] == "responder" and preflight["response_required"]
    assert proof["evidence_sha256"] == digest(
        {key: value for key, value in proof.items() if key != "evidence_sha256"}
    )
    assert [guard["list_id"] for guard in proof["guards"]] == [ACCOUNT_GUARD, REGION_GUARD]
    assert all(
        set(guard) == {"list_id", "rev", "active_version", "sha256"}
        and guard["rev"] == guard["active_version"] == 1
        for guard in proof["guards"]
    )
    assert set(proof["consumer"]) == {"rule_id", "rev", "sha256"}
    assert proof["consumer"]["rule_id"] == RULE_ID and proof["consumer"]["rev"] == 1

    denied, _ = runtime(
        "operator",
        "POST",
        "/reviews",
        command(
            123,
            operation=body["operation"],
            preflight=preflight,
            expires_at=int(time.time()) + 600,
        ),
    )
    assert denied == 403
    assert len(runtime("observer", "GET", "/reviews")[1]["items"]) == 1
    before = api.detection_lists_table.get_item(Key={"list_id": LIST_ID, "item_key": "META"})[
        "Item"
    ]
    code, result = runtime(
        "responder",
        "POST",
        "/reviews",
        command(
            124,
            operation=body["operation"],
            preflight=preflight,
            expires_at=int(time.time()) + 600,
        ),
    )
    assert code == 200 and result["review"]["state"] == "pending"
    assert (
        api.detection_lists_table.get_item(Key={"list_id": LIST_ID, "item_key": "META"})["Item"]
        == before
    )


def test_guard_change_invalidates_the_native_proposal_proof(runtime):
    seed(runtime)
    body = request()
    code, proof = runtime("operator", "POST", PATH, body)
    assert code == 200, proof
    operation = {
        "kind": "package.apply",
        "changes": [list_change(REGION_GUARD, "string", ["us-west-1"], revision=1)],
    }
    update = approved(runtime, operation, number=130, tier="responder")
    assert (
        runtime("responder", "POST", f"/reviews/{update}/execute", command(132, expected_rev=2))[0]
        == 200
    )
    code, error = runtime(
        "responder",
        "POST",
        "/reviews",
        command(
            133,
            operation=body["operation"],
            preflight=proof["preflight"],
            expires_at=int(time.time()) + 600,
        ),
    )
    assert (code, error["code"]) == (409, "review_preflight_evidence_changed")
    assert len(runtime("observer", "GET", "/reviews")[1]["items"]) == 2
    code, error = runtime("operator", "POST", PATH, body)
    assert (code, error["code"]) == (409, "context_list_scope_unavailable")


def test_unbound_create_is_report_only_and_otherwise_known_revision_is_required(runtime):
    code, proof = runtime("operator", "POST", PATH, request(0))
    assert code == 200, proof
    assert proof["state"] == "unbound_create"
    assert proof["consumer"] is None and proof["guards"] == []
    assert proof["scope"]["base_revision"] == 0
    assert not runtime("observer", "GET", "/reviews")[1]["items"]
    assert not api.detection_lists_table.scan()["Items"]

    code, error = runtime("operator", "POST", PATH, request())
    assert (code, error["code"]) == (409, "mutation_revision_conflict")
    api.detection_rules_table.put_item(
        Item={
            "rule_kind": "list",
            "rule_id": LIST_ID,
            "values": ["i-01234567"],
            "rev": 1,
        }
    )
    code, error = runtime("operator", "POST", PATH, request(0))
    assert (code, error["code"]) == (409, "review_legacy_list_migration_required")


@pytest.mark.parametrize("metadata", ["x", "é"])
@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_scope_uses_full_native_library_document_byte_limit(runtime, metadata, offset):
    body = request(0)
    doc = body["operation"]["changes"][0]["document"]
    doc["values"] = [f"i-{index:017x}" for index in range(2800)]
    doc["description"] = metadata
    target_bytes = MAX_DOCUMENT_BYTES + offset

    def native_size():
        return len(json.dumps({**doc, "list_id": LIST_ID}, allow_nan=False).encode())

    doc["description"] += "a" * (target_bytes - native_size())
    assert native_size() == target_bytes
    code, response = runtime("operator", "POST", PATH, body)
    if offset <= 0:
        assert code == 200 and response["state"] == "unbound_create"
    else:
        assert (code, response["code"]) == (413, "library_document_too_large")


def test_scope_retains_the_native_operation_byte_limit(runtime):
    body = request(0)
    body["operation"]["changes"][0]["document"]["values"] = [
        f"i-{index:017x}" for index in range(7000)
    ]
    code, response = runtime("operator", "POST", PATH, body)
    assert (code, response["code"]) == (413, "review_preflight_operation_limit")


@pytest.mark.parametrize(
    "scenario",
    [
        "negative_nested_consumer",
        "correlation",
        "missing_guard",
        "partial_guard",
        "legacy_guard",
        "malformed",
        "cross_owner",
        "rule_bound",
    ],
)
def test_unsupported_or_incomplete_scope_never_returns_a_proof(runtime, scenario):
    seed(runtime)
    body = request()
    if scenario == "cross_owner":
        body["recipient_account_id"] = "999999999999"
    elif scenario in {"negative_nested_consumer", "malformed", "rule_bound"}:
        other = {
            **signal(),
            "rule_id": "another-signal",
            "enabled": False,
            "response_module": "",
            "rev": 1,
        }
        if scenario == "negative_nested_consumer":
            other["conditions"] = [
                {
                    "op": "any_of",
                    "value": [
                        [{"field": "activity_name", "op": "not_in_list", "list_id": LIST_ID}]
                    ],
                }
            ]
        elif scenario == "malformed":
            other["conditions"] = [{"field": "activity_name", "op": "unknown_future_operation"}]
        else:
            other["conditions"] = [{"field": "activity_name", "op": "equals", "value": "test"}]
            for index in range(90):
                api.detection_rules_table.put_item(Item={**other, "rule_id": f"rule-{index:02d}"})
        api.detection_rules_table.put_item(Item=other)
    elif scenario == "correlation":
        api.detection_rules_table.put_item(
            Item={
                "rule_id": "ambiguous-correlation",
                "rule_kind": "correlation",
                "rev": 1,
                "enabled": True,
                "notify": False,
                "severity": "HIGH",
                "group_by": "actor.user_name",
                "threshold": 2,
                "time_window_seconds": 300,
                "signal_conditions": [],
            }
        )
    elif scenario == "missing_guard":
        api.detection_lists_table.delete_item(Key={"list_id": REGION_GUARD, "item_key": "META"})
    elif scenario == "partial_guard":
        api.detection_lists_table.update_item(
            Key={"list_id": REGION_GUARD, "item_key": "META"},
            UpdateExpression="SET entry_count = :n",
            ExpressionAttributeValues={":n": 2},
        )
    else:
        api.detection_rules_table.put_item(
            Item={
                "rule_kind": "list",
                "rule_id": REGION_GUARD,
                "values": ["us-west-1"],
                "rev": 1,
            }
        )

    code, error = runtime("operator", "POST", PATH, body)
    assert code == 409 and set(error) == {"code", "deployment"}
    assert len(runtime("observer", "GET", "/reviews")[1]["items"]) == 1


@pytest.mark.parametrize(
    ("physical", "decoded", "expected"),
    [(None, 1, 409), (2, 1, 409), (1, None, 409), (True, 1, 409), (1, True, 409), (1, 1, 200)],
)
def test_scope_requires_the_physical_revision_of_wrapped_rules(
    runtime, physical, decoded, expected
):
    seed(runtime)
    key = {"rule_kind": "signal", "rule_id": RULE_ID}
    stored = api.detection_rules_table.get_item(Key=key, ConsistentRead=True)["Item"]
    assert stored.pop("rev") == 1
    if decoded is not None:
        stored["rev"] = decoded
    wrapper = {**key, "rule_body": canonical(stored)}
    if physical is not None:
        wrapper["rev"] = physical
    api.detection_rules_table.put_item(Item=wrapper)

    code, result = runtime("operator", "POST", PATH, request())
    assert code == expected, result
    if expected == 200:
        assert result["consumer"]["rev"] == physical
    else:
        assert result["code"] == "context_list_scope_unavailable"
    assert len(runtime("observer", "GET", "/reviews")[1]["items"]) == 1


def test_only_the_versioned_core_review_boundary_exposes_scope_evidence(
    runtime, journal, monkeypatch
):
    code, status = runtime("observer", "GET", "/status")
    assert code == 200 and status["capabilities"]["context_list_scope"] == "1.0.0"
    for tier in ("observer", "triage", "delivery"):
        assert runtime(tier, "POST", PATH, request(0))[0] == 403
    assert operation_permission("POST", PATH) == "review"
    for method, path in (("GET", PATH), ("POST", "/v1" + PATH)):
        with pytest.raises(CaseError):
            operation_permission(method, path)
    assert runtime("operator", "GET", PATH)[0] == 400
    body = request(0)
    body["operation"]["changes"][0]["document"]["values"] = []
    assert runtime("operator", "POST", PATH, body)[0] == 400

    human = actor_id("opencdr-saas", "org-a", "scope-viewer")
    grant = {
        "enabled": True,
        "expires_at": int(time.time()) + 3600,
        "permissions": ["read"],
        "target_ids": [SCOPE],
        "operations": ["package.apply"],
    }
    identities = Identities(journal[1], "cases", A, lambda _: None)
    base = {"expected_rev": 0, "request_id": "a" * 32, "reason": "Scope report fixture"}
    identities.update(
        "issuer",
        "opencdr-saas",
        {
            **base,
            "tenant": "org-a",
            "principals": [A],
            "enabled": True,
        },
    )
    subject = {
        **base,
        "issuer": "opencdr-saas",
        "tenant": "org-a",
        "subject": "scope-viewer",
        "agent_ids": [SCOPE],
        "permissions": ["read"],
        "enabled": True,
    }
    identities.update("subject", human, subject)
    now = int(time.time())
    envelope = {
        "identity": {
            "issuer": "opencdr-saas",
            "tenant": "org-a",
            "subject": "scope-viewer",
            "audience": DEPLOYMENT,
            "issued_at": now,
            "expires_at": now + 40,
        },
        "operation": {"method": "POST", "path": PATH, "query": {}, "body": request(0)},
    }
    code, error = runtime("operator", "POST", "/delegated", envelope)
    assert (code, error["code"]) == (403, "delegation_permission_denied")
    identities.update(
        "subject",
        human,
        {
            **subject,
            "expected_rev": 1,
            "request_id": "b" * 32,
            "permissions": ["read", "review"],
        },
    )
    code, error = runtime("operator", "POST", "/delegated", envelope)
    assert (code, error["code"]) == (404, "review_preflight_not_found")
    code, result = runtime(
        "administrator",
        "PUT",
        f"/review-grants/{human}",
        command(140, expected_rev=0, grant=grant),
        actor=B,
    )
    assert code == 200, result
    code, proof = runtime("operator", "POST", "/delegated", envelope)
    assert code == 200, proof
    assert proof["preflight"]["actor"] == human and proof["preflight"]["expires_at"] <= now + 40
    assert proof["state"] == "unbound_create"
    assert not runtime("observer", "GET", "/reviews", actor=B)[1]["items"]

    key = {"rule_kind": "signal", "rule_id": "unrelated-signal"}
    stored = {
        **signal(),
        **key,
        "rev": 1,
        "enabled": False,
        "response_module": "",
        "conditions": [{"field": "activity_name", "op": "equals", "value": "unrelated"}],
    }
    api.detection_rules_table.put_item(Item=stored)
    code, scoped = runtime("operator", "POST", "/delegated", envelope)
    assert code == 200 and scoped["state"] == "unbound_create"
    api.detection_rules_table.put_item(Item={**key, "rule_body": canonical(stored), "rev": 2})
    code, error = runtime("operator", "POST", "/delegated", envelope)
    assert (code, error["code"]) == (409, "context_list_scope_unavailable")

    monkeypatch.setenv("OPENCDR_REVISION_TRACKING", "false")
    assert not runtime("observer", "GET", "/status")[1]["capabilities"]["context_list_scope"]
    assert runtime("operator", "POST", PATH, request(0), actor=B)[0] == 403
