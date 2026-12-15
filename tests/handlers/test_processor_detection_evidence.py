from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

os.environ.setdefault("LOGS_TABLE_NAME", "test-logs-table")
os.environ.setdefault(
    "SIGNALS_WRITE_QUEUE_URL",
    "https://sqs.us-east-1.amazonaws.com/123456789012/test-signals-write-queue",
)
os.environ.setdefault("ALERTS_TABLE_NAME", "test-alerts-table")
os.environ.setdefault("OUTBOX_TABLE_NAME", "test-outbox-table")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from src.handlers import processor

ROOT = Path(__file__).parents[2]
EVENTS = ROOT / "support_files" / "test_events"
RULES = ROOT / "support_files" / "detection_rules" / "cloudtrail"
CASES = [
    ("019_rds_snapshot_public", "019_rds_snapshot_public"),
    ("012_cloudtrail_tampered", "012_cloudtrail_tampered"),
    ("013_guardduty_tampered", "013_guardduty_tampered"),
    ("014_config_recorder_stopped", "014_config_recorder_stopped"),
    ("015_security_hub_disabled", "015_security_hub_disabled"),
]


@pytest.fixture(autouse=True)
def clear_processor_caches():
    processor.RULES_CACHE = None
    processor.RULES_CACHE_LOADED_AT = 0
    processor.RULES_GENERATION = ""
    processor.LISTS_CACHE = None
    processor.LISTS_CACHE_LOADED_AT = 0
    processor.LISTS_GENERATION = ""
    yield
    processor.RULES_CACHE = None
    processor.LISTS_CACHE = None


def load(path: Path) -> dict:
    return json.loads(path.read_text())


@pytest.mark.parametrize(("rule_id", "event_stem"), CASES)
def test_matched_cloudtrail_detection_alert_preserves_analyst_evidence(
    rule_id: str, event_stem: str
):
    event = load(EVENTS / f"{event_stem}.json")
    rule = load(RULES / f"{rule_id}.json")
    aws = MagicMock()
    aws.sqs_send.return_value = "queued"
    context = MagicMock(aws_request_id="test-request")

    with (
        patch.object(processor, "AwsHandler", return_value=aws),
        patch.object(
            processor, "get_rule_catalog_metadata", return_value={"generation": "fixture"}
        ),
        patch.object(processor, "load_detection_rules", return_value=[rule]),
        patch.object(processor, "mark_rule_catalog_observed"),
        patch.object(processor, "load_detection_lists", return_value={}),
    ):
        result = processor.lambda_handler(event, context)

    assert result == {"status": "processed", "detections": 1, "stored": 1}
    signal = aws.sqs_send.call_args.kwargs["body"]
    alert = aws.put_alert_with_outbox.call_args.kwargs["alert_item"]
    assert signal["rule_id"] == rule_id
    assert alert["type"] == "signal"
    assert alert["rule_id"] == rule_id
    assert alert["event_id"] == signal["event_id"]
    assert alert["alert_id"] == signal["detection_id"]
    assert alert["cloud_account_id"] == "123456789012"
    assert alert["cloud_region"] == "us-east-1"
    assert alert["actor"]["user_name"] == "attacker"
    assert alert["network"]["source_ip"] == "203.0.113.2"
    assert alert["api"]["operation"]
    assert alert["raw_event"]["detail"]["eventID"] == signal["event_id"]
