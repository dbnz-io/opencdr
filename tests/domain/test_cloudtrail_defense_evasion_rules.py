from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.domain.detection_engine import rule_matches, run_detection
from src.domain.ocsf_min_parser import build_default_router

ROOT = Path(__file__).parents[2]
EVENTS = ROOT / "support_files" / "test_events"
RULES = ROOT / "support_files" / "detection_rules" / "cloudtrail"
CASES = [
    ("012_cloudtrail_tampered", "012_cloudtrail_tampered"),
    ("013_guardduty_tampered", "013_guardduty_tampered"),
    ("014_config_recorder_stopped", "014_config_recorder_stopped"),
    ("015_security_hub_disabled", "015_security_hub_disabled"),
]


def load(path: Path) -> dict:
    return json.loads(path.read_text())


@pytest.mark.parametrize(("rule_id", "event_stem"), CASES)
def test_successful_security_control_change_matches(rule_id: str, event_stem: str):
    event = build_default_router().parse(load(EVENTS / f"{event_stem}.json"))
    rule = load(RULES / f"{rule_id}.json")
    assert event is not None
    assert event.api.error_code is None
    assert rule_matches(event, rule)
    [signal] = run_detection(event, [rule])
    assert signal["rule_id"] == rule_id
    assert signal["event_id"]
    assert signal["cloud_account_id"] == "123456789012"
    assert signal["cloud_region"] == "us-east-1"
    assert signal["actor"]["user_name"] == "attacker"
    assert signal["network"]["source_ip"] == "203.0.113.2"
    assert signal["api"]["operation"]
    assert signal["raw_event"]["detail"]["eventID"] == signal["event_id"]


@pytest.mark.parametrize(("rule_id", "event_stem"), CASES)
def test_failed_security_control_change_does_not_match(rule_id: str, event_stem: str):
    envelope = load(EVENTS / f"{event_stem}.json")
    envelope["detail"]["errorCode"] = "AccessDenied"
    envelope["detail"]["errorMessage"] = "Not authorized"
    event = build_default_router().parse(envelope)
    rule = load(RULES / f"{rule_id}.json")
    assert event is not None
    assert event.api.error_code == "AccessDenied"
    assert not rule_matches(event, rule)
