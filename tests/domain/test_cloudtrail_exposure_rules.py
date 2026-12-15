from __future__ import annotations

import json
from pathlib import Path

from src.domain.detection_engine import rule_matches, run_detection
from src.domain.ocsf_min_parser import build_default_router

ROOT = Path(__file__).parents[2]
FIXTURE = ROOT / "support_files" / "test_events" / "019_rds_snapshot_public.json"
RULES = ROOT / "support_files" / "detection_rules" / "cloudtrail"
RULE = json.loads((RULES / "019_rds_snapshot_public.json").read_text())


def normalized(detail_changes: dict | None = None):
    event = json.loads(FIXTURE.read_text())
    if detail_changes:
        event["detail"].update(detail_changes)
    return build_default_router().parse(event)


def test_rds_public_snapshot_rule_matches_only_public_restore_grant():
    event = normalized()
    assert event is not None
    assert rule_matches(event, RULE)
    [signal] = run_detection(event, [RULE])
    assert signal["rule_id"] == "019_rds_snapshot_public"
    assert signal["event_id"] == "test-evt-019"
    assert signal["cloud_account_id"] == "123456789012"
    assert signal["cloud_region"] == "us-east-1"
    assert signal["actor"]["user_name"] == "attacker"
    assert signal["network"]["source_ip"] == "203.0.113.2"
    assert signal["api"]["operation"] == "ModifyDBSnapshotAttribute"
    assert signal["raw_event"]["detail"]["requestParameters"]["valuesToAdd"] == ["all"]


def test_rds_rule_ignores_private_account_restore_grant():
    event = normalized(
        {
            "requestParameters": {
                "dBSnapshotIdentifier": "prod-db-snapshot-2026",
                "attributeName": "restore",
                "valuesToAdd": ["123456789012"],
            }
        }
    )
    assert event is not None
    assert not rule_matches(event, RULE)


def test_rds_rule_ignores_other_attribute_and_public_grant_removal():
    other_attribute = normalized(
        {
            "requestParameters": {
                "dBSnapshotIdentifier": "prod-db-snapshot-2026",
                "attributeName": "someOtherAttribute",
                "valuesToAdd": ["all"],
            }
        }
    )
    removal = normalized(
        {
            "requestParameters": {
                "dBSnapshotIdentifier": "prod-db-snapshot-2026",
                "attributeName": "restore",
                "valuesToRemove": ["all"],
            }
        }
    )
    assert other_attribute is not None and not rule_matches(other_attribute, RULE)
    assert removal is not None and not rule_matches(removal, RULE)


def test_rds_rule_ignores_failed_api_call_and_missing_parameters():
    failed = normalized({"errorCode": "AccessDenied", "errorMessage": "denied"})
    missing = normalized({"requestParameters": {"dBSnapshotIdentifier": "prod-db-snapshot-2026"}})
    assert failed is not None and not rule_matches(failed, RULE)
    assert missing is not None and not rule_matches(missing, RULE)


def test_rds_rule_uses_exact_array_membership_and_excludes_cluster_snapshots():
    string_substring = normalized(
        {
            "requestParameters": {
                "dBSnapshotIdentifier": "prod-db-snapshot-2026",
                "attributeName": "restore",
                "valuesToAdd": ["not-all"],
            }
        }
    )
    wrong_case = normalized(
        {
            "requestParameters": {
                "dBSnapshotIdentifier": "prod-db-snapshot-2026",
                "attributeName": "restore",
                "valuesToAdd": ["ALL"],
            }
        }
    )
    cluster_snapshot = normalized(
        {
            "eventName": "ModifyDBClusterSnapshotAttribute",
            "eventSource": "rds.amazonaws.com",
            "requestParameters": {
                "dBClusterSnapshotIdentifier": "prod-cluster-snapshot",
                "attributeName": "restore",
                "valuesToAdd": ["all"],
            },
        }
    )
    assert string_substring is not None and not rule_matches(string_substring, RULE)
    assert wrong_case is not None and not rule_matches(wrong_case, RULE)
    assert cluster_snapshot is not None and not rule_matches(cluster_snapshot, RULE)


def test_five_rules_are_enabled_for_manual_review_only():
    names = [
        "012_cloudtrail_tampered",
        "013_guardduty_tampered",
        "014_config_recorder_stopped",
        "015_security_hub_disabled",
        "019_rds_snapshot_public",
    ]
    for name in names:
        rule = json.loads((RULES / f"{name}.json").read_text())
        assert rule["enabled"] is True
        assert rule["notify"] is True
        assert rule["response_mode"] == "unarmed"
        assert "response_actions" not in rule and not rule.get("response_module")
