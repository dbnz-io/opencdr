from __future__ import annotations

import pytest

from src.domain.rule_schema import validate_rule_document


def signal_rule(**changes):
    rule = {
        "rule_id": "console-login",
        "rule_kind": "signal",
        "enabled": True,
        "notify": True,
        "severity": "HIGH",
        "response_module": "",
        "conditions": [{"field": "activity_name", "op": "equals", "value": "ConsoleLogin"}],
    }
    rule.update(changes)
    return rule


def correlation_rule(**changes):
    rule = {
        "rule_id": "login-burst",
        "rule_kind": "correlation",
        "enabled": True,
        "notify": True,
        "severity": "HIGH",
        "response_module": "",
        "group_by": "actor.user_name",
        "threshold": 5,
        "time_window_seconds": 900,
        "signal_conditions": [{"field": "rule_id", "op": "equals", "value": "console-login"}],
    }
    rule.update(changes)
    return rule


@pytest.mark.parametrize(
    "rule",
    [
        signal_rule(),
        correlation_rule(),
        {
            "rule_id": "automation-identities",
            "rule_kind": "list",
            "values": ["ci-role"],
        },
    ],
)
def test_accepts_each_rule_kind(rule):
    validate_rule_document(rule)


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (signal_rule(enabled="true"), "enabled must be boolean"),
        (signal_rule(severity="urgent"), "severity must be one of"),
        (signal_rule(conditions=[]), "conditions must be a list and must not be empty"),
        (
            signal_rule(conditions=[{"field": "activity_name", "op": "unknown", "value": "x"}]),
            "op must be one of",
        ),
        (
            signal_rule(conditions=[{"field": "activity_name", "op": "matches", "value": "["}]),
            "not a valid regex",
        ),
        (signal_rule(response_module="typo"), "response_module must be one of"),
        (signal_rule(notify="yes"), "notify must be boolean"),
        (
            signal_rule(
                response_module="disable_user",
                conditions=[{"field": "source", "op": "equals", "value": "falco"}],
            ),
            "not supported for Falco/custom",
        ),
        (correlation_rule(threshold=0), "threshold must be between"),
        (correlation_rule(group_by="unknown.value"), "group_by root"),
        (correlation_rule(time_window_seconds=True), "time_window_seconds must be an integer"),
        (
            {"rule_id": "empty-list", "rule_kind": "list", "values": []},
            "values must be a non-empty list",
        ),
    ],
)
def test_rejects_invalid_complete_documents(rule, message):
    with pytest.raises(ValueError, match=message):
        validate_rule_document(rule)


def test_bounded_any_of_operator_accepts_or_of_non_nested_and_groups():
    rule = signal_rule(
        conditions=[
            {"field": "api.service", "op": "equals", "value": "cloudtrail.amazonaws.com"},
            {
                "op": "any_of",
                "value": [
                    [{"field": "activity_name", "op": "equals", "value": "StopLogging"}],
                    [
                        {"field": "activity_name", "op": "equals", "value": "UpdateTrail"},
                        {
                            "field": "raw_event.detail.requestParameters.enableLogFileValidation",
                            "op": "boolean_equals",
                            "value": False,
                        },
                    ],
                ],
            },
        ]
    )
    validate_rule_document(rule)


def test_any_of_rejects_empty_oversized_and_nested_groups():
    base = [{"field": "activity_name", "op": "equals", "value": "x"}]
    for groups, message in [
        ([], "non-empty list"),
        (
            [
                [
                    {
                        "op": "any_of",
                        "value": [[{"field": "activity_name", "op": "equals", "value": "x"}]],
                    }
                ]
            ],
            "cannot be nested",
        ),
        (
            [[{"field": "activity_name", "op": "equals", "value": "x"}] for _ in range(9)],
            "at most 8 groups",
        ),
        (
            [[{"field": "activity_name", "op": "equals", "value": "x"}] * 17],
            "at most 16 conditions",
        ),
    ]:
        with pytest.raises(ValueError, match=message):
            validate_rule_document(
                signal_rule(conditions=base + [{"op": "any_of", "value": groups}])
            )


def test_typed_condition_values_are_validated_strictly():
    with pytest.raises(ValueError, match="boolean"):
        validate_rule_document(
            signal_rule(
                conditions=[{"field": "raw_event.flag", "op": "boolean_equals", "value": "false"}]
            )
        )
    with pytest.raises(ValueError, match="finite scalar"):
        validate_rule_document(
            signal_rule(
                conditions=[{"field": "raw_event.values", "op": "array_contains", "value": ["all"]}]
            )
        )


def test_any_of_operator_is_supported_for_correlation_signal_conditions():
    validate_rule_document(
        correlation_rule(
            signal_conditions=[
                {"op": "any_of", "value": [[{"field": "rule_id", "op": "equals", "value": "x"}]]}
            ]
        )
    )


def test_correlation_group_cannot_bypass_custom_response_restriction():
    with pytest.raises(ValueError, match="Falco/custom"):
        validate_rule_document(
            correlation_rule(
                response_module="enable_cloudtrail_logging",
                signal_conditions=[
                    {
                        "op": "any_of",
                        "value": [[{"field": "source", "op": "equals", "value": "custom"}]],
                    }
                ],
            )
        )


def test_root_any_of_is_rejected_as_unsupported_syntax():
    with pytest.raises(ValueError, match="root field"):
        validate_rule_document(signal_rule(any_of=[]))
