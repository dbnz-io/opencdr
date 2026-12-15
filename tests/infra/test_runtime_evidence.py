from datetime import UTC, datetime
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from src.infra.detection_rules_repository import mark_rule_catalog_observed
from src.infra.runtime_evidence_reader import read_evidence
from src.infra.source_observations import record, sample
from src.management.runtime_evidence import fingerprint, rule_metadata

RULE = {
    "rule_id": "test",
    "rule_kind": "signal",
    "enabled": True,
    "conditions": [{"field": "activity_name", "op": "equals", "value": "DeleteTrail"}],
}
NOW = datetime(2026, 11, 20, 12, tzinfo=UTC)


def test_fingerprint_has_explicit_domain_and_excludes_only_root_annotations():
    expected = fingerprint(RULE)
    assert expected["domain"] == "opencdr.runtime-document/1"
    assert (
        fingerprint(
            {**RULE, "rev": Decimal(4), "release_id": "release", "content_fingerprint": "forged"}
        )
        == expected
    )
    assert fingerprint({**RULE, "enabled": False}) != expected
    assert fingerprint({**RULE, "conditions": [{"rev": 4}]}) != fingerprint(
        {**RULE, "conditions": [{}]}
    )
    assert fingerprint({**RULE, "version": 1}) == fingerprint({**RULE, "version": Decimal(1)})


def test_snapshots_are_bounded_and_do_not_claim_completeness():
    result = rule_metadata([{**RULE, "rule_id": str(i)} for i in range(51)])
    assert result["complete"] is False and len(result["rules"]) == 50


def envelope():
    return {
        "account": "123456789012",
        "region": "us-east-1",
        "source": "aws.cloudtrail",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventID": "secret-id",
            "eventTime": "2026-11-20T11:59:00Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "recipientAccountId": "123456789012",
            "awsRegion": "us-east-1",
            "userIdentity": {"secret": "never-copy"},
        },
    }


def test_source_sample_contains_no_event_values_and_does_not_claim_rule_health():
    result = sample(envelope(), outcome="parsed", now=NOW)
    assert result["source_event_at"] == "2026-11-20T11:59:00+00:00"
    assert result["missing_fields"] == [] and result["identity_matches"]
    assert result["required_rule_fields"] == "unknown" and result["period_counts"] is None
    assert "secret-id" not in str(result) and "never-copy" not in str(result)
    assert result["integration_id"] is None


@pytest.mark.parametrize("timestamp", [None, "bad", "2026-11-20T13:00:00Z", "2026-11-20T11:00:00"])
def test_missing_invalid_future_naive_source_times_remain_unknown(timestamp):
    event = envelope()
    event["detail"]["eventTime"] = timestamp
    assert sample(event, outcome="parsed", now=NOW)["source_event_at"] is None


def test_mismatch_and_missing_fields_are_preserved_not_green():
    event = envelope()
    event["detail"].pop("recipientAccountId")
    result = sample(event, outcome="parsed", now=NOW)
    assert not result["identity_matches"]
    assert "recipientAccountId" in result["missing_fields"]
    event["account"] = "invalid"
    assert sample(event, outcome="parsed", now=NOW) is None


def test_observability_failure_is_fail_open(monkeypatch):
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", "rules")
    aws = SimpleNamespace(_ddb=Mock())
    aws._ddb.put_item.side_effect = RuntimeError("offline")
    logger = Mock()
    record(aws, envelope(), outcome="failed", logger=logger)
    logger.warning.assert_called_once()


def test_cache_attestation_is_guarded_by_current_catalog_generation(monkeypatch):
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", "rules")
    aws = SimpleNamespace(_ddb=Mock())
    mark_rule_catalog_observed(aws, evaluator="signal", generation="old", rules=[RULE])
    args = aws._ddb.update_item.call_args_list[0].kwargs
    assert args["ConditionExpression"] == "generation = :generation"
    assert args["ExpressionAttributeValues"][":evidence"]["M"]["scope"] == {
        "S": "one_evaluator_cache_load"
    }
    aws._ddb.update_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem"
    )
    with pytest.raises(ClientError):
        mark_rule_catalog_observed(aws, evaluator="signal", generation="old", rules=[RULE])


def table():
    table = Mock()
    table.query.return_value = {"Items": []}
    table.get_item.return_value = {
        "Item": {
            "generation": "g",
            "signal_runtime_evidence": {
                "generation": "g",
                "observed_at": "2026-11-20T12:00:00Z",
                "scope": "one_evaluator_cache_load",
                **rule_metadata([RULE]),
            },
        }
    }
    return table


def test_stored_evidence_and_evaluator_scope_are_separate(monkeypatch):
    monkeypatch.setenv("OPENCDR_ACCOUNT_ID", "123456789012")
    result = read_evidence(
        table(),
        catalog={"generation": "g"},
        configuration=lambda: {"supported": True, "generation": "config", "writing": False},
        load_rules=lambda: [RULE],
    )
    assert result["stable"] and result["stored"]["complete"]
    assert result["evaluators"]["signal"]["current"]
    assert "correlation" not in result["evaluators"]
    assert result["deployment"]["account_id"] == "123456789012"


@pytest.mark.parametrize(
    "after",
    [
        {"supported": True, "generation": "changed"},
        {"supported": True, "generation": "config", "writing": True},
    ],
)
def test_concurrent_configuration_change_discards_evidence(after):
    config = Mock(side_effect=[{"supported": True, "generation": "config"}, after])
    result = read_evidence(
        table(), catalog={"generation": "g"}, configuration=config, load_rules=lambda: [RULE]
    )
    assert not result["stable"] and not result["stored"]["rules"] and not result["evaluators"]


def test_untracked_configuration_or_oversize_does_not_attest():
    result = read_evidence(
        table(),
        catalog={"generation": "g"},
        configuration=lambda: {"supported": False},
        load_rules=lambda: [RULE],
    )
    assert not result["stable"]

    def oversized():
        raise ValueError("review_dependency_bound_exceeded")

    result = read_evidence(
        table(),
        catalog={"generation": "g"},
        configuration=lambda: {"supported": True},
        load_rules=oversized,
    )
    assert not result["stable"]


def test_malformed_observation_cannot_interrupt_processor(monkeypatch):
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", "rules")
    logger = Mock()
    aws = SimpleNamespace(_ddb=Mock())
    record(aws, {"detail": {}, "detail-type": []}, outcome="unsupported", logger=logger)
    logger.warning.assert_called_once()
    aws._ddb.put_item.assert_not_called()


def test_management_category_must_be_observed_not_inferred_from_detection():
    event = envelope()
    assert sample(event, outcome="parsed", now=NOW)["source"] == "cloudtrail"
    event["detail"]["eventCategory"] = "Management"
    assert sample(event, outcome="parsed", now=NOW)["source"] == "cloudtrail-management"
    event["detail"]["eventCategory"] = "Data"
    assert sample(event, outcome="parsed", now=NOW)["source"] == "cloudtrail"
