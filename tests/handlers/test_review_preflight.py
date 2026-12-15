"""Owner-local rule preview uses the actual compiler and persists no work."""

import copy
import time

import pytest
from botocore.client import BaseClient

from src.handlers import api
from src.management.case_store import digest
from src.management.delegation import operation_permission
from tests.domain.test_rule_management import signal_rule
from tests.handlers.test_reviewed_mutations import approved, command
from tests.handlers.test_reviewed_mutations import case_api as case_api
from tests.handlers.test_reviewed_mutations import journal as journal
from tests.handlers.test_reviewed_mutations import runtime as runtime


def simple():
    return {
        "kind": "release.apply",
        "manifest": {
            "release_id": "preflight",
            "release_version": 1,
            "contract_version": "3.1.0",
            "removal_policy": "ignore",
            "rules": [signal_rule()],
        },
    }


def indirect(runtime):
    correlation = {
        "rule_kind": "correlation",
        "rule_id": "armed",
        "description": "Approved dependency",
        "enabled": False,
        "notify": False,
        "severity": "HIGH",
        "response_module": "disable_user",
        "group_by": "actor.user_name",
        "threshold": 2,
        "time_window_seconds": 300,
        "signal_conditions": [{"field": "actor.user_name", "op": "in_list", "list_id": "users"}],
    }
    package = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "users",
                "action": "put",
                "expected_rev": 0,
                "document": {"matcher": "exact", "values": ["a"]},
            },
            {
                "resource": "rule",
                "id": "armed",
                "rule_kind": "correlation",
                "action": "put",
                "expected_rev": 0,
                "document": correlation,
            },
        ],
    }
    identity = approved(runtime, package, number=500, tier="responder")
    assert (
        runtime("responder", "POST", f"/reviews/{identity}/execute", command(502, expected_rev=2))[
            0
        ]
        == 200
    )
    return {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "users",
                "action": "put",
                "expected_rev": 1,
                "document": {"matcher": "exact", "values": ["b"]},
            },
        ],
    }


def preview(runtime, operation):
    code, proof = runtime("operator", "POST", "/reviews/preflight", {"operation": operation})
    assert code == 200, proof
    return proof


def propose(runtime, operation, proof, tier="responder", number=600):
    return runtime(
        tier,
        "POST",
        "/reviews",
        command(
            number,
            operation=operation,
            expires_at=int(time.time()) + 1000,
            preflight=proof,
        ),
    )


def rehash(proof):
    proof["evidence_sha256"] = digest({k: v for k, v in proof.items() if k != "evidence_sha256"})
    return proof


def test_preview_exact_read_only_native_plan_and_capability(runtime, monkeypatch):
    operation = indirect(runtime)
    mutations = {
        "PutItem",
        "UpdateItem",
        "DeleteItem",
        "TransactWriteItems",
        "PutObject",
        "SendMessage",
        "Publish",
        "Invoke",
    }
    original = BaseClient._make_api_call

    def only_reads(self, name, params):
        assert name not in mutations, f"Preflight must not issue {name}"
        return original(self, name, params)

    with monkeypatch.context() as isolated:
        isolated.setattr(BaseClient, "_make_api_call", only_reads)
        proof = preview(runtime, operation)
    assert proof["report_only"] is True and proof["complete"] is True
    assert proof["response_required"] is True and proof["required_access"] == "responder"
    assert proof["operation_sha256"] == digest(operation)
    assert proof["plan_sha256"] == digest(proof["plan"])
    assert proof["plan"]["targets"][0]["expected_revisions"]
    assert proof["generation"] and proof["expires_at"] - proof["issued_at"] <= 60
    assert rehash(copy.deepcopy(proof)) == proof
    code, status = runtime("observer", "GET", "/status")
    assert code == 200 and status["capabilities"]["review_preflight"] == "1.0.0"
    assert operation_permission("POST", "/reviews/preflight") == "review"
    for tier in ["observer", "triage", "delivery"]:
        assert runtime(tier, "POST", "/reviews/preflight", {"operation": operation})[0] == 403


def test_indirect_response_preview_never_grants_mutation_or_peer_authority(runtime):
    operation = indirect(runtime)
    proof = preview(runtime, operation)
    assert not any("response" in key for key in operation["changes"][0]["document"])
    code, denied = propose(runtime, operation, proof, tier="operator")
    assert code == 403 and denied["code"] == "mutation_iam_access_required"
    code, proposed = propose(runtime, operation, proof)
    assert code == 200, proposed
    review_id = proposed["review"]["approval_id"]
    detail = runtime("observer", "GET", f"/reviews/{review_id}")[1]
    assert detail["binding"]["plan"] == proof["plan"]
    assert digest(detail["binding"]["material"]) == proof["material_sha256"]
    assert (
        runtime("responder", "POST", f"/reviews/{review_id}/execute", command(601, expected_rev=1))[
            0
        ]
        == 403
    )


@pytest.mark.parametrize(
    "change",
    [
        "expired",
        "owner",
        "actor",
        "target",
        "operation",
        "generation",
        "dependency",
        "checksum",
        "boolean",
    ],
)
def test_proposal_rechecks_proof_operation_and_dependencies(runtime, change):
    operation = indirect(runtime)
    proof = preview(runtime, operation)
    if change == "expired":
        proof.update(issued_at=1, expires_at=2)
    elif change in {"owner", "actor"}:
        proof[change] = "other"
    elif change == "target":
        proof["plan"]["targets"][0]["target_id"] = "other"
    elif change == "operation":
        operation["changes"][0]["document"]["values"] = ["other"]
    elif change == "generation":
        api.detection_rules_table.update_item(
            Key={"rule_kind": "_meta", "rule_id": "management"},
            UpdateExpression="SET generation = :v",
            ExpressionAttributeValues={":v": "changed"},
        )
    elif change == "dependency":
        api.detection_rules_table.update_item(
            Key={"rule_kind": "correlation", "rule_id": "armed"},
            UpdateExpression="SET rev = :v",
            ExpressionAttributeValues={":v": 2},
        )
    elif change == "boolean":
        proof["response_required"] = 1
    if change != "checksum":
        rehash(proof)
    else:
        proof["evidence_sha256"] = "0" * 64
    code, result = propose(runtime, operation, proof)
    assert code == 409, result
    # Only the original setup review exists; a rejected proof creates no review.
    assert len(runtime("observer", "GET", "/reviews")[1]["items"]) == 1


@pytest.mark.parametrize(
    "operation",
    [
        {"kind": "response.rollback"},
        {
            "kind": "package.apply",
            "changes": [
                {
                    "resource": "settings",
                    "id": "global",
                    "action": "put",
                    "expected_rev": 0,
                    "document": {},
                }
            ],
        },
        {"kind": "package.apply", "changes": []},
    ],
)
def test_preview_rejects_other_resources_and_jobs(runtime, operation):
    assert runtime("operator", "POST", "/reviews/preflight", {"operation": operation})[0] == 400


def test_simple_preview_legacy_proposal_and_null_proof_contract(runtime):
    operation = simple()
    proof = preview(runtime, operation)
    assert proof["required_access"] == "operator" and proof["response_required"] is False
    code, result = propose(runtime, operation, None, tier="operator")
    assert code == 400 and result["code"] == "invalid_review_preflight_proof"
    body = command(610, operation=operation, expires_at=int(time.time()) + 1000)
    code, legacy = runtime("operator", "POST", "/reviews", body)
    assert code == 200, legacy


def test_response_grant_is_freshly_required_after_observation(runtime):
    from tests.handlers.test_reviewed_mutations import SCOPE, A

    operation = indirect(runtime)
    proof = preview(runtime, operation)
    code, _ = runtime(
        "administrator",
        "PUT",
        "/review-grants/" + A,
        command(
            620,
            expected_rev=1,
            grant={
                "enabled": True,
                "expires_at": int(time.time()) + 3600,
                "permissions": ["read", "mutate", "approve", "policy_admin"],
                "target_ids": [SCOPE],
                "operations": ["package.apply", "release.apply"],
            },
        ),
    )
    assert code == 200
    code, rejected = propose(runtime, operation, proof)
    assert code == 403 and rejected["code"] == "approval_permission_denied"
    assert len(runtime("observer", "GET", "/reviews")[1]["items"]) == 1


def test_delegated_preview_needs_review_permission_and_owner_read_grant_not_new_mutation_authority(
    runtime, journal
):
    from src.management.delegation import actor_id
    from src.management.identity_store import Identities
    from tests.handlers.test_detection_queries import DEPLOYMENT
    from tests.handlers.test_reviewed_mutations import SCOPE, A

    human = actor_id("opencdr-saas", "org-a", "viewer")
    code, _ = runtime(
        "administrator",
        "PUT",
        "/review-grants/" + human,
        command(
            630,
            expected_rev=0,
            grant={
                "enabled": True,
                "expires_at": int(time.time()) + 3600,
                "permissions": ["read"],
                "target_ids": [SCOPE],
                "operations": ["release.apply"],
            },
        ),
    )
    assert code == 200
    identities = Identities(journal[1], "cases", A, lambda _: None)
    base = {"expected_rev": 0, "request_id": "a" * 32, "reason": "Offline delegated preview"}
    identities.update(
        "issuer", "opencdr-saas", {**base, "tenant": "org-a", "principals": [A], "enabled": True}
    )
    grant = {
        **base,
        "issuer": "opencdr-saas",
        "tenant": "org-a",
        "subject": "viewer",
        "agent_ids": [SCOPE],
        "permissions": ["read"],
        "enabled": True,
    }
    identities.update("subject", human, grant)
    now = int(time.time())
    envelope = {
        "identity": {
            "issuer": "opencdr-saas",
            "tenant": "org-a",
            "subject": "viewer",
            "audience": DEPLOYMENT,
            "issued_at": now,
            "expires_at": now + 60,
        },
        "operation": {
            "method": "POST",
            "path": "/reviews/preflight",
            "query": {},
            "body": {"operation": simple()},
        },
    }
    code, rejected = runtime("operator", "POST", "/delegated", envelope)
    assert code == 403 and rejected["code"] == "delegation_permission_denied"
    identities.update(
        "subject",
        human,
        {**grant, "expected_rev": 1, "request_id": "b" * 32, "permissions": ["read", "review"]},
    )
    code, proof = runtime("operator", "POST", "/delegated", envelope)
    assert code == 200 and proof["actor"] == human, proof
    envelope["operation"].update(
        path="/reviews",
        body=command(631, operation=simple(), preflight=proof, expires_at=now + 1000),
    )
    code, rejected = runtime("operator", "POST", "/delegated", envelope)
    assert code == 403 and rejected["code"] == "approval_permission_denied"
