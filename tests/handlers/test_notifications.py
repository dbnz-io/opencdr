"""Core notification setup uses real owner approval and revision checks, with mock providers."""

import io
import json
import time
from unittest.mock import Mock

import boto3
import pytest

from src.handlers import api, notifier
from src.notifier import managed
from tests.handlers.test_detection_packages import (
    DEPLOYMENT,
    ROUTE,
    SETUP,
    A,
    B,
    _request,
    _setup_request,
    command,
)
from tests.handlers.test_detection_packages import (
    case_api as case_api_fixture,
)
from tests.handlers.test_detection_packages import (
    empty_review_table as empty_review_fixture,
)
from tests.handlers.test_detection_packages import (
    journal as journal_fixture,
)
from tests.handlers.test_detection_packages import (
    packaged_rules as packages_fixture,
)
from tests.handlers.test_detection_packages import (
    runtime as runtime_fixture,
)

case_api, journal, runtime = case_api_fixture, journal_fixture, runtime_fixture
empty_review_table, packaged_rules = empty_review_fixture, packages_fixture
ADMIN = "administrator"
PATH = "/notifications"
CHANNEL = "slack"
URL = "https://hooks.slack.com/services/T/test/never-log-me"


def body(n=123, rev=0, channel=CHANNEL):
    return {"channel": channel, "request_id": f"{n:032x}", "expected_rev": rev}


def setup(n=123, rev=0, **kwargs):
    return {**body(n, rev), "severities": ["HIGH"], "config": {"webhook_url": URL}, **kwargs}


def call(rt, action="", request=None):
    return rt(ADMIN, "POST" if request else "GET", PATH + action, request)


def success(result):
    status, data = result
    assert status == 200, data
    return data


def execute(rt, proposal, n, peer=False):
    path = "/reviews/" + proposal["approval_id"]
    review = success(rt(ADMIN, "GET", path))
    assert proposal["content_sha256"] == review["binding"]["plan"]["content_sha256"]
    assert "never-log-me" not in json.dumps(review)
    assert rt(ADMIN, "POST", path + "/execute", command(n + 1, expected_rev=1))[0] == 403
    success(
        rt(
            ADMIN,
            "POST",
            path + "/decisions",
            command(n + 2, expected_rev=1, approve=True, mode="peer" if peer else "self_exception"),
            actor=B if peer else A,
        )
    )
    receipt = success(rt(ADMIN, "POST", path + "/execute", command(n + 3, expected_rev=2)))
    assert receipt["execution"]["stored"]


def test_peer_review_preserves_other_settings(runtime):
    before = {
        "setting_id": "global",
        "rev": 4,
        "notifications_enabled": True,
        "guardduty_notify": {"default": False},
        "channels": {"securityhub": {"enabled": True}},
    }
    api.settings_table.put_item(Item=before)
    assert success(call(runtime))["review_setup"] == "configured"
    assert call(runtime, "/setup", setup(rev=4, bootstrap=True))[0] == 409
    request = setup(rev=4)
    proposal = success(call(runtime, "/setup", request))
    assert proposal["actor"] == A and not proposal["can_self_approve"]
    assert proposal["deployment"] == DEPLOYMENT and proposal["revision"] == 4
    assert proposal == success(call(runtime, "/setup", request))
    assert api.settings_table.scan()["Items"] == [before]
    assert call(runtime, "/setup", setup(rev=4, severities=["LOW"]))[0] == 409
    execute(runtime, proposal, 800, True)
    doc = api.settings_table.scan()["Items"][0]
    assert doc["guardduty_notify"] == before["guardduty_notify"]
    assert doc["channels"]["securityhub"] == before["channels"]["securityhub"]
    assert doc["channels"]["slack"]["destination_ref"].startswith("ssm:")
    assert "never-log-me" not in str(doc)
    assert call(runtime, "/remove", body(880, 4))[0] == 409
    execute(runtime, success(call(runtime, "/remove", body(881, 5))), 890, True)
    doc = api.settings_table.scan()["Items"][0]
    assert doc["channels"] == before["channels"] and doc["rev"] == 6


def test_notifications_first_authority_is_pinned(runtime, empty_review_table, packaged_rules):
    initial = success(call(runtime))
    assert initial["review_setup"] == "empty"
    assert initial["global_enable_blocked"] is False
    assert initial["legacy_webhook_migration_required"] is False
    assert call(runtime, "/setup", setup())[0] == 428
    proposal = success(call(runtime, "/setup", setup(bootstrap=True)))
    assert proposal["can_self_approve"] and proposal["review_revision"] == 1
    assert proposal == success(call(runtime, "/setup", setup(bootstrap=True)))
    assert runtime(ADMIN, "POST", PATH + "/setup", setup(521, bootstrap=True), actor=B)[0] == 403
    modified = {
        "kind": "configuration.write",
        "changes": [
            {
                "resource": "settings",
                "id": "global",
                "expected_rev": 0,
                "action": "put",
                "document": {"notifications_enabled": False},
            }
        ],
    }
    assert (
        runtime(
            ADMIN,
            "POST",
            "/reviews",
            command(221, operation=modified, expires_at=int(time.time()) + 60),
        )[0]
        == 403
    )
    execute(runtime, proposal, 300)
    assert success(call(runtime))["review_setup"] == "notification-only"
    assert success(runtime(ADMIN, "GET", ROUTE))["review_setup"] == "notification-only"
    grant = success(runtime(ADMIN, "POST", SETUP, _setup_request()))["grant"]
    assert grant["operations"] == ["package.apply"]
    assert success(runtime(ADMIN, "POST", ROUTE, _request()))["review"]["state"] == "pending"


def test_review_install_notifications_after_embedded_extended_package(runtime, empty_review_table):
    from src.handlers import detection_packages
    from tests.handlers.test_detection_packages import _propose, _rule_rows

    package = next(p for p in detection_packages.catalog()["profiles"] if p["id"] == "aws-extended")
    params = {"package_id": package["id"], "manifest_sha256": package["sha256"]}
    success(runtime(ADMIN, "POST", SETUP, _setup_request(**params)))
    review = "/reviews/" + _propose(runtime, _request(**params))
    success(
        runtime(
            ADMIN,
            "POST",
            review + "/decisions",
            command(701, expected_rev=1, approve=True, mode="self_exception"),
        )
    )
    success(runtime(ADMIN, "POST", review + "/execute", command(702, expected_rev=2)))
    original = _rule_rows()
    assert len(original) == 26
    notification = success(call(runtime, "/setup", setup(bootstrap=True)))
    execute(runtime, notification, 710)
    assert success(call(runtime))["channels"][0]["channel"] == "slack"
    assert _rule_rows() == original


def test_after_packages_and_remove(runtime, empty_review_table, packaged_rules):
    original = success(runtime(ADMIN, "POST", SETUP, _setup_request()))["grant"]
    assert success(call(runtime))["review_setup"] == "package-only"
    proposal = success(call(runtime, "/setup", setup(bootstrap=True)))
    execute(runtime, proposal, 300)
    grant = success(runtime(ADMIN, "GET", f"/review-grants/{A}"))["grant"]
    assert grant["expires_at"] == original["expires_at"]
    assert grant["package_content_sha256"] == original["package_content_sha256"]
    assert grant["operations"] == ["package.apply"]
    assert success(call(runtime))["channels"][0]["severities"] == ["HIGH"]
    remove = success(call(runtime, "/remove", {**body(400, 1), "bootstrap": True}))
    execute(runtime, remove, 450)
    assert success(call(runtime))["channels"] == []


@pytest.mark.parametrize("mode", ["legacy", "operator", "observer", "responder"])
def test_require_direct_administrator(runtime, mode):
    assert runtime(mode, "GET", PATH)[0] == 403
    assert runtime(mode, "POST", PATH + "/setup", setup())[0] == 403


@pytest.mark.parametrize(
    "fields",
    [
        {"expected_rev": True},
        {"severities": []},
        {"severities": ["UNKNOWN"]},
        {"severities": ["HIGH", "HIGH"]},
        {"config": {"webhook_url": "https://attacker.example/test"}},
        {"config": {"webhook_url": "https://hooks.slack.com:443@other.example/services/secret"}},
        {"config": {"webhook_url": "http://hooks.slack.com/services/secret"}},
        {"channel": "email", "config": {"topic_arn": "arn:aws:sns:us-east-1:222222222222:test"}},
        {"channel": "webhook", "config": {"webhook_url": "https://127.0.0.1/foo"}},
        {
            "channel": "jira",
            "config": {
                "base_url": "https://jira.example",
                "project_key": "ACME",
                "email": "admin@acme.com",
                "api_token": "secret",
            },
        },
    ],
)
def test_validation(runtime, fields):
    code, response = call(runtime, "/setup", setup(**fields))
    assert code == 400, response
    assert "secret" not in json.dumps(response)


def test_existing_legacy_channel_stays_unchanged(runtime):
    api.settings_table.put_item(
        Item={
            "rev": 1,
            "setting_id": "global",
            "notifications_enabled": False,
            "channels": {"discord": {"enabled": True, "webhook_url": "ssm:/old"}},
        }
    )
    snapshot = success(call(runtime))
    assert snapshot["global_enable_blocked"] is True
    assert snapshot["legacy_webhook_migration_required"] is False
    assert "ssm:/old" not in json.dumps(snapshot)
    assert call(runtime, "/setup", setup(rev=1))[1]["code"] == "notification_global_disabled"
    assert (
        call(runtime, "/remove", body(123, 1, "discord"))[1]["code"]
        == "notification_legacy_channel"
    )


@pytest.mark.parametrize("has_targets", [True, False])
def test_legacy_webhook_preflight_matches_setup_and_remove(runtime, has_targets):
    before = {
        "rev": 1,
        "setting_id": "global",
        "notifications_enabled": True,
        "channels": {
            "webhook": {"enabled": False, "targets": [{"url": URL}] if has_targets else []},
            "discord": {
                "enabled": True,
                "severities": ["HIGH"],
                "destination_ref": managed.reference(DEPLOYMENT, "discord", "dummy"),
            },
        },
    }
    api.settings_table.put_item(Item=before)
    snapshot = success(call(runtime))
    assert snapshot["legacy_channels"] == ["webhook"]
    assert snapshot["global_enable_blocked"] is False
    assert snapshot["legacy_webhook_migration_required"] is has_targets
    assert "never-log-me" not in json.dumps(snapshot)
    for action, request in [("/setup", setup(rev=1)), ("/remove", body(124, 1, "discord"))]:
        result = call(runtime, action, request)
        if has_targets:
            assert result == (409, {"code": "notification_legacy_webhook_migration_required"})
        else:
            assert success(result)["state"] == "pending"
    assert api.settings_table.scan()["Items"] == [before]


@pytest.mark.parametrize(
    "overrides",
    [
        {"destination_ref": "***REDACTED***"},
        {"destination_ref": "ssm:/other-deployment"},
        {"enabled": "true"},
        {"severities": ["UNKNOWN"]},
        {"enabled": False, "webhook_url": URL},
    ],
)
def test_invalid_managed_channel_rejected_by_settings_editor(runtime, overrides):
    channel = {
        "enabled": True,
        "severities": ["CRITICAL"],
        "destination_ref": managed.reference(DEPLOYMENT, "slack", "dummy"),
        **overrides,
    }
    expected = (
        "channels.slack.enabled must be boolean"
        if overrides.get("enabled") == "true"
        else "Invalid notification destination"
    )
    with pytest.raises(ValueError, match=expected):
        api._normalize_settings_payload({"channels": {"slack": channel}}, setting_id="global")


@pytest.mark.parametrize("kind", ["rollback_success", "remediation_success"])
def test_specialized_notice_format_preserved(monkeypatch, kind):
    item = {"type": kind, "severity": "HIGH", "dry_run": True}
    sender = Mock(return_value=(200, b"ok"))
    monkeypatch.setattr(managed, "_post", sender)
    assert managed._deliver(DEPLOYMENT, "slack", {"webhook_url": URL}, item) == "accepted"
    sender.assert_called_once_with(
        URL, getattr(notifier, "build_" + kind + "_slack_payload")(item), {}
    )


def test_synthetic_test_sends_once_and_reports_unknown(runtime, monkeypatch):
    execute(runtime, success(call(runtime, "/setup", setup())), 300, True)
    client = boto3.client
    post = Mock(return_value=(200, b"ok"))
    monkeypatch.setattr(managed, "_post", post)
    monkeypatch.setenv("NOTIFICATION_TEST_FUNCTION", "notifier")
    monkeypatch.setattr(notifier, "SETTINGS_TABLE_NAME", api.settings_table.name)
    for field in ("account_id", "home_region", "stage"):
        monkeypatch.setenv(
            "OPENCDR_" + field.upper() if field != "stage" else "STAGE", DEPLOYMENT[field]
        )

    def invoke(**kwargs):
        request = json.loads(kwargs["Payload"])
        assert set(request) == {"notification_test"}
        result = notifier.lambda_handler(request, None)
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(result).encode())}

    mock = Mock()
    mock.invoke.side_effect = invoke
    monkeypatch.setattr(
        boto3, "client", lambda name, *a, **k: mock if name == "lambda" else client(name, *a, **k)
    )
    request = body(411, 1)
    assert success(call(runtime, "/test", request))["state"] == "accepted"
    assert success(call(runtime, "/test", request))["state"] == "accepted"
    assert mock.invoke.call_count == post.call_count == 1
    assert "notification test" in str(post.call_args)
    assert "never-log-me" not in json.dumps(success(call(runtime)))
    mock.invoke.side_effect = TimeoutError()
    assert success(call(runtime, "/test", body(412, 1)))["state"] == "unknown"
    assert success(call(runtime, "/test", body(412, 1)))["state"] == "unknown"
    assert mock.invoke.call_count == 2
    assert success(call(runtime))["channels"][0]["last_test"] == {
        "request_id": body(412)["request_id"],
        "state": "unknown",
    }


def test_severity_is_a_hard_filter(monkeypatch):
    cfg = {
        "channels": {
            "slack": {"enabled": True, "destination_ref": "ssm:test", "severities": ["HIGH"]}
        }
    }
    assert notifier._route_channels({"severity": "HIGH"}, cfg) == ["slack"]
    assert notifier._route_channels({"severity": "LOW"}, cfg) == []
    assert notifier._route_channels({"severity": "LOW"}, {**cfg, "routing": {"LOW": "slack"}}) == []
    monkeypatch.setattr(notifier, "DEFAULT_CHANNEL", "slack")
    assert notifier._route_channels({"severity": "UNKNOWN"}, cfg) == []
    cfg["channels"]["slack"]["severities"] = ["INFORMATIONAL"]
    assert notifier._route_channels({"severity": "INFO"}, cfg) == ["slack"]


@pytest.mark.parametrize(
    ("name", "config"),
    [
        ("slack", {"webhook_url": URL}),
        ("discord", {"webhook_url": "https://discord.com/api/webhooks/100/some-token"}),
        (
            "email",
            {
                "topic_arn": "arn:aws:sns:"
                + DEPLOYMENT["home_region"]
                + ":"
                + DEPLOYMENT["account_id"]
                + ":opencdr-"
                + DEPLOYMENT["stage"]
                + "-alerts"
            },
        ),
        (
            "jira",
            {
                "base_url": "https://qa.atlassian.net",
                "project_key": "ACME",
                "email": "admin@acme.com",
                "api_token": "test-jira-token",
            },
        ),
        ("webhook", {"webhook_url": "https://endpoint.example/opaque-token"}),
        ("securityhub", {}),
    ],
)
def test_channel_delivery(runtime, monkeypatch, name, config):
    request = setup(channel=name, config=config)
    proposal = success(call(runtime, "/setup", request))
    execute(runtime, proposal, 300, True)
    doc = api.settings_table.scan()["Items"][0]
    channel = doc["channels"][name]
    assert channel["destination_ref"] == managed.reference(
        DEPLOYMENT, name, managed.normalized(name, config, DEPLOYMENT)
    )
    assert managed.resolve(DEPLOYMENT, name, channel["destination_ref"]) == config
    assert "destination_ref" not in str(success(call(runtime)))
    assert not any(secret in json.dumps(success(call(runtime))) for secret in config.values())
    assert "ssm:" not in str(success(runtime(ADMIN, "GET", "/settings/global")))
    handler = Mock(return_value=(201, b'{"key":"QA-1"}') if name == "jira" else (200, b"ok"))
    monkeypatch.setattr(managed, "_post", handler)
    client = boto3.client
    provider = Mock()
    provider.publish.return_value = {"MessageId": "receipt"}
    provider.batch_import_findings.return_value = {"SuccessCount": 1}
    monkeypatch.setattr(
        boto3,
        "client",
        lambda service, *a, **k: (
            provider if service in {"securityhub", "sns"} else client(service, *a, **k)
        ),
    )
    monkeypatch.setattr(notifier, "_owner", lambda: DEPLOYMENT)
    monkeypatch.setattr(notifier, "load_global_settings", lambda **_: doc)

    def deliver(**fields):
        item = {
            "severity": "HIGH",
            "alert_id": "alert-1",
            "rule_id": "test",
            "timestamp": "2026-12-15T12:00:00Z",
            **fields,
        }
        return notifier.lambda_handler(
            {"Records": [{"messageId": "abc", "body": json.dumps(item)}]}, None
        )

    for blocked in [{"severity": "MEDIUM"}, {"source": "guardduty"}, {"notify": False}]:
        deliver(**blocked)
    assert not handler.called and not provider.method_calls
    assert deliver()["batchItemFailures"] == []
    if name == "securityhub":
        provider.batch_import_findings.assert_called_once()
    elif name == "email":
        provider.publish.assert_called_once()
    else:
        handler.assert_called_once()


def test_no_drift_or_unverified_secret_substitution(runtime, monkeypatch):
    proposal = success(call(runtime, "/setup", setup()))
    execute(runtime, proposal, 300, True)
    target = api.settings_table.scan()["Items"][0]["channels"][CHANNEL]
    boto3.client("ssm").put_parameter(
        Name=target["destination_ref"][4:],
        Value=json.dumps({"webhook_url": "https://hooks.slack.com/services/substituted"}),
        Type="SecureString",
        Overwrite=True,
    )
    post = Mock()
    monkeypatch.setattr(managed, "_post", post)
    assert managed.send(DEPLOYMENT, CHANNEL, target["destination_ref"], {}) == "failed"
    post.assert_not_called()


@pytest.mark.parametrize(
    "ip", ["127.0.0.1", "169.254.169.254", "::1", "10.1.2.3", "::ffff:127.0.0.1"]
)
def test_public_address_only(monkeypatch, ip):
    connect = Mock()
    monkeypatch.setattr(
        managed.socket, "getaddrinfo", lambda *a, **kw: [(None, None, None, None, (ip, 443))]
    )
    monkeypatch.setattr(managed.socket, "create_connection", connect)
    with pytest.raises(ValueError):
        managed._post("https://example.org/test", {}, {})
    connect.assert_not_called()


def test_infrastructure_scopes_test_invocation():
    from tests.test_core_management_contract import _yaml

    funcs = _yaml("serverless.yml")["functions"]
    for tier in ("Observer", "Operator", "Responder", "Administrator"):
        fn = funcs["management" + tier]
        if tier == "Administrator":
            assert fn["environment"]["NOTIFICATION_TEST_FUNCTION"] == {
                "GetAtt": "NotifierLambdaFunction.Arn"
            }
            assert {
                "Effect": "Allow",
                "Action": "lambda:InvokeFunction",
                "Resource": {"GetAtt": "NotifierLambdaFunction.Arn"},
            } in fn["iamRoleStatements"]
            assert not any(
                "sns:Publish" in statement["Action"] for statement in fn["iamRoleStatements"]
            )
        else:
            assert "NOTIFICATION_TEST_FUNCTION" not in fn["environment"]
            assert "NOTIFICATION#*" not in str(fn["iamRoleStatements"])
