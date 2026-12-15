import json

import boto3
import pytest

from src.handlers import api
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_detection_queries import journal as journal_fixture
from tests.handlers.test_iam_management import event

journal = journal_fixture
IDENTITY = {
    "userArn": "arn:aws:sts::111111111111:assumed-role/analyst/session",
    "caller": "AROAABCDEFGHIJKLMNOP:session",
}


@pytest.fixture
def case_api(journal, monkeypatch):
    client = journal[1]
    client.create_table(
        TableName="cases",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    boto3.client("s3").create_bucket(Bucket="case-evidence")
    monkeypatch.setenv("CASE_TABLE_NAME", "cases")
    monkeypatch.setenv("CASE_EVIDENCE_BUCKET", "case-evidence")
    for attr, key in [
        ("DEPLOYMENT_ACCOUNT_ID", "account_id"),
        ("DEPLOYMENT_HOME_REGION", "home_region"),
        ("DEPLOYMENT_STAGE", "stage"),
    ]:
        monkeypatch.setattr(api, attr, DEPLOYMENT[key])

    def call(tier, method, path, body=None, query=None):
        monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", tier)
        request = event(tier, method, path, body, qs=query)
        request["requestContext"]["identity"] = IDENTITY
        if tier == "legacy":
            request["path"] = path
            request["rawPath"] = path
        result = api.lambda_handler(request, None)
        return result["statusCode"], json.loads(result["body"])

    return call


def test_core_case_http_uses_verified_feed_snapshot_and_signer(case_api):
    code, access = case_api("observer", "GET", "/case-access")
    assert code == 200
    body = {
        "request_id": "a" * 32,
        "reason": "test",
        "title": "Case",
        "description": "",
        "severity": "high",
        "agent_ids": access["access"]["agent_ids"],
    }
    code, result = case_api("triage", "POST", "/cases", body)
    assert code == 200, result
    case = result["case"]
    assert case["created_by"] == "aws:111111111111:AROAABCDEFGHIJKLMNOP"
    code, result = case_api(
        "triage",
        "POST",
        "/cases/" + case["case_id"] + "/detections",
        {
            "request_id": "b" * 32,
            "reason": "verified signal",
            "expected_rev": 1,
            "agent_id": body["agent_ids"][0],
            "detection_id": "id-0",
        },
    )
    assert code == 200, result
    attachment = result["case"]["attachments"][0]
    code, evidence = case_api(
        "observer",
        "GET",
        "/cases/" + case["case_id"] + "/evidence",
        query={"attachment_id": attachment["attachment_id"]},
    )
    assert code == 200 and evidence["evidence"]["detection_id"] == "id-0"
    assert result["deployment"] == DEPLOYMENT


@pytest.mark.parametrize("tier", ["observer", "delivery", "legacy"])
def test_case_writes_reject_other_tiers(case_api, tier):
    code, _ = case_api(tier, "POST", "/cases", {})
    assert code == 403


def test_case_reads_reject_delivery_and_bad_queries(case_api):
    assert case_api("delivery", "GET", "/cases")[0] == 403
    assert case_api("observer", "GET", "/cases", query={"limit": "no"})[0] == 400
    assert case_api("observer", "GET", "/cases", query={"actor": "forged"})[0] == 400
    assert case_api("observer", "GET", "/cases")[0] == 200


def test_connector_entrypoint_is_separate_from_human_roles(case_api):
    from tests.management.test_case_integrations import binding, report

    code, access = case_api("observer", "GET", "/case-access")
    scope = access["access"]["agent_ids"]
    body = binding(agent_ids=scope)
    for tier in ["observer", "triage", "responder", "operator", "integration"]:
        assert case_api(tier, "PUT", "/case-integrations/siem", body)[0] == 403
    assert case_api("administrator", "PUT", "/case-integrations/siem", body)[0] == 200
    code, result = case_api(
        "triage",
        "POST",
        "/cases",
        {
            "request_id": "c" * 32,
            "reason": "test",
            "title": "Incident",
            "description": "",
            "severity": "high",
            "agent_ids": scope,
        },
    )
    assert code == 200
    path = "/cases/" + result["case"]["case_id"] + "/external-status"
    for tier in ["observer", "triage", "responder", "operator", "administrator", "legacy"]:
        assert case_api(tier, "POST", path, report())[0] == 403
    code, response = case_api("integration", "POST", path, report())
    assert code == 200, response
    assert "case" not in response  # Report acknowledgement discloses no case content.
    assert case_api("integration", "GET", "/cases")[0] == 403
    assert case_api("integration", "GET", "/status")[0] == 200
    code, result = case_api("observer", "GET", path.removesuffix("/external-status"))
    assert result["case"]["external_status"][0]["status"] == "active"


def test_outcomes_are_read_only_iam_and_remain_readable_without_detection_evidence(case_api):
    from src.infra.response_outcomes import Journal

    journal = Journal()
    row = journal.begin(
        "response", {"detection_id": "expired-detection", "response_module": "example"}, "message"
    )
    journal.transition(row, "skipped", "IR_NO_RESPONSE_MODULE")
    code, result = case_api(
        "observer", "GET", "/detections/outcomes", query={"detection_id": "expired-detection"}
    )
    assert code == 200 and result["items"][0]["state"] == "skipped"
    assert result["coverage"] == "worker_observations_only_no_historical_backfill"
    assert (
        case_api(
            "legacy", "GET", "/detections/outcomes", query={"detection_id": "expired-detection"}
        )[0]
        == 403
    )
    assert (
        case_api(
            "integration",
            "GET",
            "/detections/outcomes",
            query={"detection_id": "expired-detection"},
        )[0]
        == 403
    )
    assert case_api("administrator", "POST", "/detections/outcomes", {})[0] == 405
    assert (
        case_api(
            "observer",
            "GET",
            "/detections/outcomes/history",
            query={"detection_id": "different", "attempt_id": row["attempt_id"]},
        )[0]
        == 404
    )


def test_connector_status_requires_no_rule_configuration_permissions(case_api, monkeypatch):
    from unittest.mock import MagicMock

    monkeypatch.setenv("OPENCDR_REVISION_TRACKING", "true")
    status = MagicMock(side_effect=AssertionError("Connector must not read rule configuration"))
    monkeypatch.setattr(api, "_configuration_status", status)
    assert case_api("integration", "GET", "/status")[0] == 200
    status.assert_not_called()
    for path in ["/help", "/rules", "/detections", "/detections/outcomes", "/unknown-future-route"]:
        assert case_api("integration", "GET", path)[0] == 403


def test_routing_preview_resolves_owner_evidence_without_case_creation(case_api):
    from tests.management.test_case_routing import draft

    _, access = case_api("observer", "GET", "/case-access")
    scope = access["access"]["agent_ids"]
    payload = {
        "policy": {**draft(), "agent_ids": scope},
        "agent_id": scope[0],
        "detection_id": "id-0",
    }
    assert case_api("observer", "POST", "/cases/routing/preview", payload)[0] == 403
    code, result = case_api("triage", "POST", "/cases/routing/preview", payload)
    assert code == 200, result
    assert result["preview"]["action"] == "manual"
    assert result["preview"]["reason"] == "rule_version_unknown"
    assert result["preview"]["effective_policy_revision"] is None
    assert result["preview"]["owner"] == scope[0]
    assert case_api("observer", "GET", "/cases")[1]["items"] == []
