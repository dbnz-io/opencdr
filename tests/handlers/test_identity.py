import json
import time

import boto3
import pytest

from src.management.delegation import actor_id
from src.management.identity_store import Identities
from tests.handlers.test_cases import case_api as case_api_fixture
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_detection_queries import journal as journal_fixture
from tests.management.test_cases import ACTOR, command, create_body

case_api = case_api_fixture
journal = journal_fixture


@pytest.fixture
def delegated(case_api):
    store = Identities(
        boto3.client("dynamodb"), "cases", "aws:111111111111:AIDAADMINISTRATOR00", lambda _: None
    )
    store.update(
        "issuer",
        "opencdr-saas",
        {**command(), "tenant": "org-a", "principals": [ACTOR], "enabled": True},
    )
    actor = actor_id("opencdr-saas", "org-a", "user-a")
    scope = ":".join(DEPLOYMENT[k] for k in ("account_id", "home_region", "stage"))
    grant = {
        **command(),
        "issuer": "opencdr-saas",
        "tenant": "org-a",
        "subject": "user-a",
        "permissions": ["read", "triage"],
        "agent_ids": [scope],
        "enabled": True,
    }
    store.update("subject", actor, grant)

    def envelope(method, path, body=None, query=None):
        now = int(time.time())
        return {
            "identity": {
                "issuer": "opencdr-saas",
                "tenant": "org-a",
                "subject": "user-a",
                "audience": DEPLOYMENT,
                "issued_at": now,
                "expires_at": now + 60,
            },
            "operation": {"method": method, "path": path, "query": query or {}, "body": body or {}},
        }

    return store, actor, scope, grant, envelope


def test_core_delegation_records_human_and_never_falls_back_to_service_authority(
    case_api, delegated
):
    _, actor, scope, _, envelope = delegated
    body = create_body(scope=[scope])
    code, result = case_api("triage", "POST", "/delegated", envelope("POST", "/cases", body))
    assert code == 200, result
    case = result["case"]
    assert case["created_by"] == actor
    assert case_api("triage", "POST", "/delegated", envelope("POST", "/cases", body))[1][
        "idempotent"
    ]
    assert case_api("triage", "POST", "/cases", body) == (
        403,
        {"code": "delegation_assertion_required"},
    )
    code, history = case_api(
        "observer", "POST", "/delegated", envelope("GET", f"/cases/{case['case_id']}/history")
    )
    assert code == 200, history
    assert history["items"][0]["detail"]["identity"]["transport_principal"] == ACTOR


def test_delegation_cannot_broaden_iam_tier_or_account_scope(case_api, delegated):
    _, _, scope, _, envelope = delegated
    body = create_body(scope=[scope])
    assert case_api("observer", "POST", "/delegated", envelope("POST", "/cases", body))[0] == 403
    body["agent_ids"] = ["another-account"]
    assert (
        case_api("administrator", "POST", "/delegated", envelope("POST", "/cases", body))[0] == 403
    )
    assert (
        case_api(
            "administrator",
            "POST",
            "/delegated",
            envelope("PUT", "/identity/issuers/opencdr-saas", {}),
        )[0]
        == 403
    )
    assert case_api("administrator", "GET", "/identity/issuers/opencdr-saas")[0] == 403


def test_revoked_subject_and_unsigned_actor_headers_cannot_read_case_state(case_api, delegated):
    store, actor, scope, grant, envelope = delegated
    body = create_body(scope=[scope])
    result = case_api("triage", "POST", "/delegated", envelope("POST", "/cases", body))[1]
    store.update("subject", actor, {**grant, **command(1), "enabled": False})
    assert (
        case_api(
            "observer", "POST", "/delegated", envelope("GET", f"/cases/{result['case']['case_id']}")
        )[0]
        == 403
    )


def test_owner_admin_uses_revisioned_identity_api_and_untrusted_roles_cannot_create_grants(
    case_api,
):
    body = {
        **command(),
        "tenant": "org-a",
        "principals": ["aws:111111111111:AROASEPARATEISSUER00"],
        "enabled": True,
    }
    assert case_api("operator", "PUT", "/identity/issuers/opencdr-saas", body)[0] == 403
    code, saved = case_api("administrator", "PUT", "/identity/issuers/opencdr-saas", body)
    assert code == 200, json.dumps(saved)
    assert saved["identity"]["rev"] == 1
    assert case_api("administrator", "PUT", "/identity/issuers/opencdr-saas", body)[1]["idempotent"]
    assert (
        case_api(
            "administrator",
            "PUT",
            "/identity/issuers/opencdr-saas",
            {**body, "request_id": "f" * 32},
        )[0]
        == 409
    )
