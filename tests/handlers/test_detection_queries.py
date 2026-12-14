import time
from decimal import Decimal

import boto3
import pytest
from moto import mock_aws

from src.handlers.detection_queries import handle
from src.infra.detection_feed import DetectionFeed
from src.management.detection_query import parameters

DEPLOYMENT = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"}


@pytest.fixture
def journal(monkeypatch):
    for key, value in {
        "AWS_DEFAULT_REGION": "us-east-1",
        "DETECTION_FEED_TABLE_NAME": "feed",
        "SIGNALS_TABLE_NAME": "signals",
        "OPENCDR_ACCOUNT_ID": "111111111111",
        "OPENCDR_HOME_REGION": "us-east-1",
        "STAGE": "dev",
    }.items():
        monkeypatch.setenv(key, value)
    with mock_aws():
        client = boto3.client("dynamodb")
        client.create_table(
            TableName="feed",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": k, "AttributeType": "N" if k == "sequence" else "S"}
                for k in ("pk", "sequence", "day", "order")
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sequence", "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "by-day",
                    "KeySchema": [
                        {"AttributeName": "day", "KeyType": "HASH"},
                        {"AttributeName": "order", "KeyType": "RANGE"},
                    ],
                    "Projection": {
                        "ProjectionType": "INCLUDE",
                        "NonKeyAttributes": [
                            "agent_id",
                            "account_id",
                            "region",
                            "stage",
                            "detection_id",
                            "kind",
                            "committed_at",
                            "revision",
                            "summary",
                            "expires_at",
                        ],
                    },
                }
            ],
        )
        client.create_table(
            TableName="signals",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": k, "AttributeType": "S"} for k in ("severity_bucket", "timestamp")
            ],
            KeySchema=[
                {"AttributeName": "severity_bucket", "KeyType": "HASH"},
                {"AttributeName": "timestamp", "KeyType": "RANGE"},
            ],
        )
        feed = DetectionFeed(client, "feed")
        for n in range(3):
            feed.commit_detection(
                "signals",
                {
                    "detection_id": f"id-{n}",
                    "severity_bucket": "HIGH#2020-01-01",
                    "timestamp": f"2020-01-01T00:00:00Z#{n}",
                    "severity": "HIGH",
                    "rule_id": "r1",
                    "raw_event": {"score": 1.0},
                    "item_type": "correlation" if n == 2 else "signal",
                    "expires_at": int(time.time()) + 90 * 86400,
                },
            )
        yield feed, client


def test_core_receipts_supply_query_index_and_exact_evidence(journal):
    code, page = handle("/detections", {"limit": "2"}, DEPLOYMENT)
    assert code == 200 and len(page["items"]) == 2 and page["has_more"]
    assert page["items"][0]["kind"] == "correlation"
    assert "raw_event" not in str(page)
    _, following = handle(
        "/detections", {"limit": "2", "next_token": page["next_token"]}, DEPLOYMENT
    )
    assert len(following["items"]) == 1 and not following["has_more"]
    with pytest.raises(ValueError, match="scoped"):
        parameters(
            {"limit": "2", "next_token": page["next_token"]},
            scope="fleet:111111111111:us-east-1:dev",
        )
    _, detail = handle("/detections/detail", {"detection_id": "id-1"}, DEPLOYMENT)
    assert detail["evidence"]["raw_event"]["score"] == Decimal("1")
    assert detail["item"]["detection_id"] == "id-1"
    with pytest.raises(ValueError):
        handle("/detections/detail", {"detection_id": "id-1", "agent_id": "another"}, DEPLOYMENT)


@pytest.mark.parametrize("path", ["/detections", "/detections/summary", "/detections/detail"])
def test_query_routes_refuse_unactivated_index(journal, monkeypatch, path):
    from src.infra.detection_feed import FeedStorageError

    monkeypatch.setenv("DETECTION_ACTIVATION_REQUIRED", "true")
    monkeypatch.setenv("DETECTION_RUNTIME_ID", "a" * 64)
    with pytest.raises(FeedStorageError) as error:
        handle(path, {"detection_id": "id-1"} if path.endswith("detail") else {}, DEPLOYMENT)
    assert error.value.code == "detection_activation_required" and error.value.status == 503


def test_summary_filters_and_source_expiry_are_explicit(journal):
    _, client = journal
    _, counts = handle("/detections/summary", {"kind": "signal"}, DEPLOYMENT)
    assert counts["total"] == 2 and counts["complete"]
    assert counts["coverage"]["history_complete"] is False
    client.delete_item(
        TableName="signals",
        Key={
            "severity_bucket": {"S": "HIGH#2020-01-01"},
            "timestamp": {"S": "2020-01-01T00:00:00Z#1"},
        },
    )
    code, detail = handle("/detections/detail", {"detection_id": "id-1"}, DEPLOYMENT)
    assert code == 410 and detail["code"] == "detection_evidence_expired"


@pytest.mark.parametrize(
    ("attribute", "value", "status", "error"),
    [
        ("expires_at", {"N": "1"}, 410, "detection_evidence_expired"),
        ("rule_id", {"S": "tampered"}, 502, "detection_evidence_integrity_failure"),
    ],
)
def test_retained_receipt_does_not_hide_expired_or_changed_evidence(
    journal, attribute, value, status, error
):
    _, client = journal
    client.update_item(
        TableName="signals",
        Key={
            "severity_bucket": {"S": "HIGH#2020-01-01"},
            "timestamp": {"S": "2020-01-01T00:00:00Z#1"},
        },
        UpdateExpression="SET #field = :value",
        ExpressionAttributeNames={"#field": attribute},
        ExpressionAttributeValues={":value": value},
    )
    code, detail = handle("/detections/detail", {"detection_id": "id-1"}, DEPLOYMENT)
    assert code == status and detail["code"] == error
