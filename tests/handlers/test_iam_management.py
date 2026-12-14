import json
from unittest.mock import MagicMock

import pytest

from src.handlers import api


def event(access, method, path, body=None, qs=None):
    return {
        "path": f"/management/{access}{path}",
        "httpMethod": method,
        "requestContext": {"identity": {"userArn": "arn:aws:iam::123456789012:role/operator"}},
        "queryStringParameters": qs,
        "body": json.dumps(body) if body is not None else None,
    }


def test_iam_permissions_are_selected_by_function_not_body(monkeypatch):
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "observer")
    request = event(
        "observer", "PUT", "/rules/example", {"access": "administrator", "expected_rev": 0}
    )
    assert api.lambda_handler(request, None)["statusCode"] == 403
    assert api.lambda_handler(event("administrator", "GET", "/status"), None)["statusCode"] == 403
    request = event("observer", "GET", "/status")
    request["requestContext"] = {}
    assert api.lambda_handler(request, None)["statusCode"] == 403


def test_legacy_access_can_be_disabled(monkeypatch):
    monkeypatch.setenv("OPENCDR_LEGACY_API_ENABLED", "false")
    assert api.lambda_handler({"path": "/status", "httpMethod": "GET"}, None)["statusCode"] == 403


@pytest.mark.parametrize(
    "access", ["observer", "operator", "responder", "administrator", "delivery"]
)
def test_handoff_plans_require_administrator_and_acceptance_is_delivery_only(monkeypatch, access):
    from src.handlers import detection_consumers, detection_handoffs

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", access)
    planned = MagicMock(return_value=(200, {"state": "planned"}))
    accepted = MagicMock(return_value=(200, {"state": "accepted"}))
    monkeypatch.setattr(detection_handoffs, "handle", planned)
    monkeypatch.setattr(detection_consumers, "handle", accepted)
    assert api.lambda_handler(event(access, "POST", "/detections/handoffs/replacement", {}), None)[
        "statusCode"
    ] == (200 if access == "administrator" else 403)
    assert api.lambda_handler(
        event(access, "POST", "/detections/consumers/fleet/handoff", {}), None
    )["statusCode"] == (200 if access == "delivery" else 403)
    assert planned.call_count == int(access == "administrator")
    assert accepted.call_count == int(access == "delivery")


def test_delivery_is_separate_from_observer_and_cannot_manage_rules(monkeypatch):
    from src.handlers import detection_consumers

    handler = MagicMock(return_value=(200, {"schema_version": "1.0.0", "rev": 1}))
    monkeypatch.setattr(detection_consumers, "handle", handler)
    path = "/detections/consumers/test"
    for access in ("observer", "operator", "responder", "administrator"):
        monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", access)
        assert api.lambda_handler(event(access, "POST", path, {}), None)["statusCode"] == 403
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "delivery")
    assert api.lambda_handler(event("delivery", "POST", path, {}), None)["statusCode"] == 200
    assert handler.call_count == 1
    for method, target in [
        ("PUT", "/rules/test"),
        ("GET", "/rules"),
        ("POST", "/rule-releases/apply"),
        ("GET", "/detections"),
    ]:
        assert api.lambda_handler(event("delivery", method, target, {}), None)["statusCode"] == 403
    request = event("delivery", "POST", path, {})
    request["requestContext"] = {}
    assert api.lambda_handler(request, None)["statusCode"] == 403


def test_detection_feed_requires_signed_read_access_and_reports_gaps(monkeypatch):
    from src.infra.detection_feed import RetentionGap

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "observer")
    monkeypatch.setenv("DETECTION_FEED_TABLE_NAME", "feed")
    monkeypatch.setattr(api.boto3, "client", MagicMock())
    journal = MagicMock()
    journal.page.return_value = {"items": [], "next_cursor": "cursor", "has_more": False}
    factory = MagicMock(return_value=journal)
    monkeypatch.setattr(api, "DetectionFeed", factory)
    request = event("observer", "GET", "/detections/feed", qs={"cursor": "prior", "limit": "2"})
    response = api.lambda_handler(request, None)
    assert response["statusCode"] == 200
    assert "deployment" in json.loads(response["body"])
    # Wire serialization must preserve the journal's compact byte budget.
    assert response["body"] == json.dumps(json.loads(response["body"]), separators=(",", ":"))
    journal.page.assert_called_once_with(cursor="prior", limit=2, start="earliest")
    journal.page.side_effect = RetentionGap("head")
    response = api.lambda_handler(request, None)
    assert response["statusCode"] == 410
    assert json.loads(response["body"])["code"] == "retention_gap"
    request["requestContext"] = {}
    assert api.lambda_handler(request, None)["statusCode"] == 403


def test_uninstalled_detection_feed_is_not_reported_as_empty(monkeypatch):
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "observer")
    monkeypatch.delenv("DETECTION_FEED_TABLE_NAME", raising=False)
    response = api.lambda_handler(event("observer", "GET", "/detections/feed"), None)
    assert response["statusCode"] == 503
    assert json.loads(response["body"])["code"] == "capability_unavailable"


@pytest.mark.parametrize(
    "access,method,expected",
    [
        ("observer", "GET", 200),
        ("observer", "POST", 403),
        ("operator", "POST", 403),
        ("responder", "POST", 403),
        ("delivery", "POST", 403),
        ("administrator", "POST", 200),
    ],
)
def test_backfill_creation_is_administrator_only(monkeypatch, access, method, expected):
    from src.handlers import detection_backfill

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", access)
    handler = MagicMock(return_value=(200, {"state": "planned"}))
    monkeypatch.setattr(detection_backfill, "handle", handler)
    response = api.lambda_handler(
        event(access, method, "/detections/backfills/repair", {"reason": "repair"}), None
    )
    assert response["statusCode"] == expected
    assert handler.called == (expected == 200)


def test_operator_cannot_modify_armed_rule_or_referenced_list(monkeypatch):
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "operator")
    table = MagicMock()
    table.get_item.return_value = {"Item": {"response_module": "disable_user"}}
    monkeypatch.setattr(api, "detection_rules_table", table)
    rule = {"rule_kind": "signal", "expected_rev": 1, "response_module": ""}
    assert (
        api.lambda_handler(event("operator", "PUT", "/rules/example", rule), None)["statusCode"]
        == 403
    )
    monkeypatch.setattr(
        api,
        "_all_stored_rules",
        lambda: [{"response_module": "disable_user", "conditions": [{"list_id": "users"}]}],
    )
    assert (
        api.lambda_handler(
            event("operator", "DELETE", "/lists/users", qs={"expected_rev": "1"}), None
        )["statusCode"]
        == 403
    )
    table.put_item.assert_not_called()


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("PUT", "/settings/global", {}),
        ("DELETE", "/ir-roles/123456789012", {}),
        ("POST", "/rule-releases/apply", {"rules": []}),
    ],
)
def test_iam_mutation_requires_review_guard(monkeypatch, method, path, body):
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "administrator")
    monkeypatch.setattr(api, "_all_stored_rules", lambda: [])
    assert api.lambda_handler(event("administrator", method, path, body), None)["statusCode"] == 428


@pytest.mark.parametrize("rev", [True, False, 1.5, None, -1, "1.5"])
def test_invalid_revisions_are_rejected(rev):
    with pytest.raises(ValueError):
        api._pop_expected_rev({"expected_rev": rev})


def test_operator_release_permission_checks_only_rules_it_would_change(monkeypatch):
    armed_rule = {
        "rule_id": "armed",
        "rule_kind": "signal",
        "release_id": "prior",
        "response_module": "disable_user",
        "rev": 1,
    }
    monkeypatch.setattr(api, "_all_stored_rules", lambda: [armed_rule])
    manifest = {
        "release_id": "new",
        "release_version": 1,
        "contract_version": "3.0.0",
        "removal_policy": "ignore",
        "rules": [
            {
                "rule_id": "unarmed",
                "rule_kind": "signal",
                "description": "test",
                "enabled": False,
                "notify": False,
                "severity": "LOW",
                "conditions": [{"field": "activity_name", "op": "equals", "value": "x"}],
            }
        ],
    }
    assert not api._response_sensitive("/rule-releases/apply", manifest, {})
    assert api._response_sensitive(
        "/rule-releases/apply", {**manifest, "removal_policy": "delete"}, {}
    )


def test_index_queries_require_iam_and_read_scope(monkeypatch):
    from src.handlers import detection_queries

    monkeypatch.setattr(detection_queries, "handle", lambda *a: (200, {"items": []}))
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "observer")
    for path in ("/detections", "/detections/summary", "/detections/detail"):
        assert api._required_scope_for("GET", path) == "read"
        assert api.lambda_handler(event("observer", "GET", path), None)["statusCode"] == 200
    monkeypatch.delenv("OPENCDR_MANAGEMENT_ACCESS")
    monkeypatch.setenv("OPENCDR_LEGACY_API_ENABLED", "true")
    monkeypatch.setattr(api, "_caller_scopes", lambda *args: {"read"})
    assert (
        api.lambda_handler({"path": "/detections", "httpMethod": "GET"}, None)["statusCode"] == 403
    )


@pytest.mark.parametrize(
    "access", ["observer", "operator", "responder", "administrator", "delivery"]
)
def test_feed_recovery_admin_and_delivery_authority_are_separate(monkeypatch, access):
    from src.handlers import detection_consumers, detection_recovery

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", access)
    handler = MagicMock(return_value=(200, {"state": "planned"}))
    accept = MagicMock(return_value=(200, {"rev": 1}))
    monkeypatch.setattr(detection_recovery, "handle", handler)
    monkeypatch.setattr(detection_consumers, "handle", accept)
    for path in ("/detections/recoveries/restore", "/detections/recoveries/restore/apply"):
        assert api.lambda_handler(event(access, "POST", path, {}), None)["statusCode"] == (
            200 if access == "administrator" else 403
        )
    assert api.lambda_handler(
        event(access, "POST", "/detections/consumers/recovery-id/recover", {}), None
    )["statusCode"] == (200 if access == "delivery" else 403)
    assert handler.call_count == 2 * int(access == "administrator")
    assert accept.call_count == int(access == "delivery")


@pytest.mark.parametrize(
    "access", ["observer", "delivery", "triage", "operator", "responder", "administrator"]
)
def test_handling_authority_is_separate_from_response_and_configuration(monkeypatch, access):
    from src.handlers import detection_handling

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", access)
    handling = MagicMock(return_value=(200, {"detection_id": "d", "handling": {"rev": 1}}))
    monkeypatch.setattr(detection_handling, "handle", handling)
    response = api.lambda_handler(
        event(access, "PUT", "/detections/handling", {"expected_rev": 0}, qs={"detection_id": "d"}),
        None,
    )
    assert response["statusCode"] == (403 if access in {"observer", "delivery"} else 200)
    if access == "triage":
        for method, path in [
            ("PUT", "/rules/example"),
            ("POST", "/rule-releases/apply"),
            ("POST", "/ir-actions/d/rollback"),
            ("POST", "/detections/consumers/x"),
        ]:
            assert (
                api.lambda_handler(event(access, method, path, {"expected_rev": 0}), None)[
                    "statusCode"
                ]
                == 403
            )


def test_operator_cannot_change_indirect_armed_dependencies(monkeypatch):
    from tests.domain.test_response_effects import correlation, signal

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "operator")
    monkeypatch.setattr(api, "_all_stored_rules", lambda: [signal(), correlation()])
    table = MagicMock()
    table.get_item.return_value = {"Item": {**signal(), "rev": 1}}
    monkeypatch.setattr(api, "detection_rules_table", table)
    for method, path, body, qs in [
        ("PUT", "/rules/s", {**signal(), "expected_rev": 1}, None),
        ("DELETE", "/lists/l", {}, {"expected_rev": "1"}),
    ]:
        assert (
            api.lambda_handler(event("operator", method, path, body, qs=qs), None)["statusCode"]
            == 403
        )
    table.put_item.assert_not_called()
    table.delete_item.assert_not_called()
