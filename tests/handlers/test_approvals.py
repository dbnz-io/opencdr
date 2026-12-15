import time

import pytest

from tests.handlers.test_cases import case_api as case_api_fixture
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_detection_queries import journal as journal_fixture

case_api, journal = case_api_fixture, journal_fixture
ACTOR = "aws:111111111111:AROAABCDEFGHIJKLMNOP"


def grant_body():
    return {
        "expected_rev": 0,
        "request_id": "1" * 32,
        "reason": "Owner authorization",
        "grant": {
            "enabled": True,
            "expires_at": int(time.time()) + 3600,
            "permissions": ["policy_admin", "mutate", "approve"],
            "operations": ["release.apply"],
            "target_ids": [":".join(DEPLOYMENT[k] for k in ("account_id", "home_region", "stage"))],
        },
    }


def test_core_review_registry_is_authenticated_and_owner_scoped(case_api):
    route = "/review-grants/" + ACTOR
    original = grant_body()
    code, result = case_api("administrator", "PUT", route, original)
    assert code == 200, result
    assert result["grant"]["updated_by"] == ACTOR
    assert result["idempotent"] is False
    # The expiry is part of the request digest. Retry with the original timestamp.
    code, replay = case_api("administrator", "PUT", route, original)
    assert code == 200, replay
    assert replay["idempotent"] is True
    assert replay["grant"] == result["grant"]

    changed = {**original["grant"], "expires_at": original["grant"]["expires_at"] + 1}
    code, conflict = case_api("administrator", "PUT", route, {**original, "grant": changed})
    assert code == 409, conflict
    body = grant_body()
    body["grant"]["target_ids"] = ["outside"]
    assert case_api("administrator", "PUT", route, body)[0] == 403
    assert case_api("observer", "GET", "/reviews")[0] == 200
    assert case_api("observer", "GET", route)[0] == 403


@pytest.mark.parametrize(
    "tier", ["legacy", "observer", "triage", "operator", "responder", "delivery", "integration"]
)
def test_core_other_entrypoints_cannot_create_review_grants(case_api, tier):
    assert case_api(tier, "PUT", "/review-grants/" + ACTOR, grant_body())[0] == 403


def test_core_public_proposal_uses_trusted_release_adapter(case_api, monkeypatch):
    from unittest.mock import MagicMock

    from src.handlers import api
    from tests.management.test_release_review import manifest

    assert case_api("administrator", "PUT", "/review-grants/" + ACTOR, grant_body())[0] == 200
    policy = {
        "reviewers": [ACTOR],
        "allow_self_if_sole": True,
        "emergency_actors": [],
        "max_lifetime_seconds": 3600,
        "operations": ["release.apply"],
    }
    assert (
        case_api(
            "administrator",
            "PUT",
            "/review-policy",
            {"expected_rev": 0, "request_id": "2" * 32, "reason": "Owner policy", "policy": policy},
        )[0]
        == 200
    )
    monkeypatch.setattr(
        api,
        "_configuration_status",
        lambda: {"supported": True, "writing": False, "generation": "one"},
    )
    monkeypatch.setattr(api, "_all_stored_rules", lambda **_: [])
    rules = MagicMock()
    rules.get_item.return_value = {}  # No central configuration ownership binding.
    monkeypatch.setattr(api, "detection_rules_table", rules)
    table = MagicMock()
    table.get_item.return_value = {"Item": {"list_id": "users", "rev": 1}}
    monkeypatch.setattr(api, "detection_lists_table", table)
    monkeypatch.setattr(api, "_active_list_values", lambda _: ["user"])
    body = {
        "request_id": "3" * 32,
        "reason": "Owner compiled candidate",
        "expires_at": int(time.time()) + 1000,
        "operation": {"kind": "release.apply", "manifest": manifest()},
    }
    code, result = case_api("operator", "POST", "/reviews", body)
    assert code == 200, result
    assert result["review"]["state"] == "pending"
    code, detail = case_api("observer", "GET", "/reviews/" + result["review"]["approval_id"])
    assert code == 200, detail
    assert detail["binding"]["material"]["content"] == manifest()
    assert detail["binding"]["material"]["dependencies"]["lists"]["users"]["values"] == ["user"]
    table.put_item.assert_not_called()
