from copy import deepcopy
from datetime import UTC, datetime

import pytest

from src.domain import detection_engine
from src.domain.correlation_engine import CorrelationEngine
from src.domain.detection_engine import evaluate_condition, run_detection
from src.domain.library_evaluator import manifest_contract_version, validate
from src.domain.ocsf_min_parser import NormalizedEvent
from src.domain.rule_management import evaluate_candidate, rule_contract, validate_candidate
from src.domain.rule_release import validate_manifest

LIST_ID = "critical-instances"
PATH = "raw_event.detail.requestParameters.instancesSet.items"
PREDICATE = {
    "op": "array_any_in_list",
    "field": PATH,
    "item_field": "instanceId",
    "list_id": LIST_ID,
}
RESOURCE_A = "i-0123456789abcdef0"
RESOURCE_B = "i-0abcdef0123456789"
NOW = datetime(2026, 12, 5, 15, 0, tzinfo=UTC)


def _lists(*, version=3, version_id="version-a", values=None, **overrides):
    return {
        LIST_ID: {
            "matcher": "exact",
            "value_type": "resource_id",
            "version": version,
            "version_id": version_id,
            "values": [RESOURCE_A, RESOURCE_B] if values is None else values,
            **overrides,
        }
    }


def _event(items):
    return NormalizedEvent(
        event_id="fixture-terminate",
        source="cloudtrail",
        time=NOW.isoformat(),
        category="compute",
        class_name="api_activity",
        activity_name="TerminateInstances",
        raw_event={
            "detail": {"requestParameters": {"instancesSet": {"items": items}}},
        },
    )


def _rule(*conditions, **fields):
    return {
        "rule_id": "context-batch",
        "rule_kind": "signal",
        "enabled": True,
        "notify": False,
        "severity": "HIGH",
        "contract_version": "3.2.0",
        "conditions": list(conditions),
        **fields,
    }


def _predicate_result(event, *, lists=None, context_lists=None, predicate=PREDICATE):
    evidence = []
    matched = evaluate_condition(
        event,
        predicate,
        _lists() if lists is None else lists,
        context_lists=context_lists,
        condition_evidence=evidence,
    )
    assert len(evidence) == 1
    return matched, evidence[0]


def test_batch_list_membership_reports_all_exact_matches_once_in_input_order():
    ordinary = {"instanceId": "i-unlisted"}
    observed = [
        ordinary,
        {"instanceId": RESOURCE_B},
        {"instanceId": RESOURCE_A},
        {"instanceId": RESOURCE_B},
    ]
    matched, evidence = _predicate_result(_event(observed))
    assert matched is True
    assert evidence["matched_items"] == [RESOURCE_B, RESOURCE_A]
    assert evidence["state"] == "match" and evidence["list_version"] == 3
    assert _predicate_result(_event([ordinary]))[1]["state"] == "no_match"
    assert _predicate_result(_event([{"instanceId": RESOURCE_A.upper()}]))[1]["state"] == "no_match"


@pytest.mark.parametrize(
    "event,catalog,reason",
    [
        ({"raw_event": {}}, _lists(), "collection_missing"),
        (_event([]), _lists(), "collection_empty"),
        (_event(None), _lists(), "collection_malformed"),
        (_event([{"instanceId": 1}]), _lists(values=["1"]), "collection_member_malformed"),
        (_event([{"instanceId": False}]), _lists(values=["False"]), "collection_member_malformed"),
        (_event([{"instanceId": "  "}]), _lists(), "collection_member_malformed"),
        (_event([{"instanceId": RESOURCE_A}]), {}, "list_unavailable"),
        (
            _event([{"instanceId": RESOURCE_A}]),
            _lists(value_type="string"),
            "invalid_list_snapshot",
        ),
        (_event([{"instanceId": RESOURCE_A}]), _lists(matcher="cidr"), "invalid_list_snapshot"),
        (_event([{"instanceId": RESOURCE_A}]), _lists(values=[False]), "invalid_list_snapshot"),
    ],
)
def test_incomplete_or_untyped_evaluation_fails_closed(event, catalog, reason):
    matched, evidence = _predicate_result(event, lists=catalog)
    assert not matched
    assert evidence["state"] == "unknown" and evidence["reason"] == reason


def test_capacity_and_budget_limits_are_explicit_and_fail_closed(monkeypatch):
    eligible = {"instanceId": RESOURCE_A}
    assert _predicate_result(_event([eligible] * 1000))[0]
    assert _predicate_result(_event([eligible] * 1001))[1]["reason"] == "collection_too_large"
    long_item = {"instanceId": "a" * 2048}
    matched, evidence = _predicate_result(_event([eligible] + [long_item] * 20))
    assert not matched and evidence["reason"] == "collection_bytes_exceeded"
    assert evidence["matched_items"] == [RESOURCE_A]
    times = iter([0, detection_engine._ARRAY_LIST_EVALUATION_SECONDS])
    monkeypatch.setattr(detection_engine, "monotonic", lambda: next(times))
    matched, evidence = _predicate_result(_event([eligible]))
    assert not matched and evidence["reason"] == "budget_exceeded"


def test_partial_known_matches_do_not_turn_malformed_collection_into_match():
    matched, evidence = _predicate_result(_event([{}, {"instanceId": RESOURCE_A}]))
    assert not matched and evidence["state"] == "unknown"
    assert evidence["matched_items"] == [RESOURCE_A]


def test_irrelevant_event_guard_short_circuits_missing_array_context():
    guard = {"field": "activity_name", "op": "equals", "value": "StopInstances"}
    evidence = []
    assert run_detection(_event([]), [_rule(guard, PREDICATE)], condition_evidence=evidence) == []
    assert evidence == []


@pytest.mark.parametrize("contract", [None, "3.0.0", "3.1.0"])
def test_persisted_rule_cannot_use_array_operator_without_current_contract(contract):
    evidence = []
    assert (
        run_detection(
            _event([{"instanceId": RESOURCE_A}]),
            [_rule(PREDICATE, contract_version=contract)],
            _lists(),
            condition_evidence=evidence,
        )
        == []
    )
    assert evidence[0]["reason"] == "operator_contract_unavailable"


def test_context_snapshot_overrides_stale_legacy_revision_and_is_retry_stable():
    event = _event([{"instanceId": RESOURCE_A}])
    rules = [_rule(PREDICATE, rev=9)]
    evidence = []
    assert (
        run_detection(event, rules, _lists(), context_lists={}, condition_evidence=evidence) == []
    )
    assert evidence[0]["reason"] == "list_unavailable" and evidence[0]["rule_revision"] == 9
    assert evidence[0]["rule_outcome"] == "unknown"

    context = _lists(version=4, version_id="native-version-b")
    latest = run_detection(event, rules, _lists(), context_lists=context)[0]
    assert latest["list_versions"] == {LIST_ID: 4}
    assert latest["condition_evidence"][0]["list_version_id"] == "native-version-b"
    assert (
        run_detection(event, rules, _lists(), context_lists=context)[0]["detection_id"]
        == latest["detection_id"]
    )
    recreated = _lists(version=4, version_id="native-version-c")
    assert (
        run_detection(event, rules, _lists(), context_lists=recreated)[0]["detection_id"]
        != latest["detection_id"]
    )


def test_cache_unavailable_affects_only_context_predicate_and_only_trusted_index_is_used():
    event = _event([{"instanceId": RESOURCE_A}])
    scalar = {"field": "activity_name", "op": "in_list", "list_id": "legacy"}
    legacy = {"legacy": {"matcher": "exact", "values": ["TerminateInstances"], "version": 1}}
    signal = run_detection(event, [_rule(scalar)], legacy, context_lists={})[0]
    assert signal["list_versions"] == {"legacy": 1}
    assert "condition_evidence" not in signal
    supplied = _lists(values=["i-unlisted"], value_index=frozenset({RESOURCE_A}))
    assert _predicate_result(event, lists=supplied)[1]["state"] == "no_match"


def test_contract_version_and_dependency_gate_include_nested_context_leaves():
    group = {"op": "any_of", "value": [[PREDICATE]]}
    rule = _rule(group)
    old = _rule(
        {"field": "activity_name", "op": "equals", "value": "TerminateInstances"},
        contract_version="3.0.0",
    )
    manifest = {"release_id": "context", "release_version": "inventory-v1", "rules": [rule]}
    assert rule_contract()["supported_contract_versions"] == ["3.0.0", "3.1.0", "3.2.0"]
    assert manifest_contract_version([old]) == "3.1.0"
    assert manifest_contract_version([rule]) == "3.2.0"
    assert not validate_manifest({**manifest, "contract_version": "3.1.0"})["valid"]
    assert validate_manifest({**manifest, "contract_version": "3.2.0"})["valid"]
    assert all(
        validate_manifest({**manifest, "rules": [old], "contract_version": contract})["valid"]
        for contract in ("3.0.0", "3.1.0")
    )
    bare_rule = {key: value for key, value in rule.items() if key != "contract_version"}
    assert not validate_candidate(bare_rule, available_lists={LIST_ID})["valid"]
    assert validate_manifest({**manifest, "rules": [bare_rule], "contract_version": "3.2.0"})[
        "valid"
    ]
    assert not validate_candidate(rule, available_lists=set())["valid"]
    assert not validate(rule, _lists(value_type="string"))["valid"]
    assert validate(rule, _lists())["valid"]


@pytest.mark.parametrize(
    "change",
    [
        {"field": PATH + ".0"},
        {"field": PATH + ".*"},
        {"item_field": "a.b"},
        {"list_id": "bad space"},
        {"value": RESOURCE_A},
    ],
)
def test_predicate_schema_prohibits_wildcards_indexing_nested_items_and_extra_fields(change):
    predicate = {**PREDICATE, **change}
    assert not validate_candidate(_rule(predicate))["valid"]
    assert _predicate_result(_event([]), predicate=predicate)[1]["reason"] == "invalid_condition"


def test_correlation_propagates_exact_context_evidence_and_unknown_does_not_count():
    event = _event([{"instanceId": RESOURCE_A}])
    signal = {**vars(event), "detection_id": "signal-a", "timestamp": NOW.isoformat()}

    class Repository:
        def query_signals(self, **kwargs):
            return [signal]

    engine = CorrelationEngine(repo=Repository())
    rule = _rule(
        rule_kind="correlation",
        group_by="source",
        threshold=1,
        signal_conditions=[{"op": "any_of", "value": [[deepcopy(PREDICATE)]]}],
    )
    evidence = []
    assert (
        engine.correlate(
            new_signal=signal,
            rules=[rule],
            now=NOW,
            lists=_lists(),
            context_lists={},
            condition_evidence=evidence,
        )
        == []
    )
    assert evidence[0]["rule_outcome"] == "unknown"
    evidence.clear()
    alerts = engine.correlate(
        new_signal=signal,
        rules=[rule],
        now=NOW,
        lists=_lists(),
        context_lists=_lists(version=4),
        condition_evidence=evidence,
    )
    assert len(alerts) == 1 and alerts[0]["list_versions"] == {LIST_ID: 4}
    assert alerts[0]["condition_evidence"][0]["matched_items"] == [RESOURCE_A]
    assert evidence[0]["rule_outcome"] == "match"


def test_combined_group_evidence_is_budgeted_for_signals_correlation_and_authoring():
    resource_ids = [f"i-{'a' * 950}{index:02d}" for index in range(32)]
    event = _event([{"instanceId": value} for value in resource_ids])
    signal = {**vars(event), "detection_id": "combined-evidence", "timestamp": NOW.isoformat()}
    context = {
        f"context-{index}": _lists(values=resource_ids, version_id=f"version-{index}")[LIST_ID]
        for index in range(3)
    }
    predicates = [{**PREDICATE, "list_id": list_id} for list_id in context]
    group = {"op": "any_of", "value": [predicates[:2]]}

    class Repository:
        def query_signals(self, **kwargs):
            return [signal]

    engine = CorrelationEngine(repo=Repository())
    fitting = _rule(group)
    excessive = _rule(group, predicates[2])
    outcomes = []
    for rule in (fitting, excessive):
        rows = []
        detection = run_detection(event, [rule], context_lists=context, condition_evidence=rows)
        outcomes.append((detection, rows))
        correlation = _rule(rule_kind="correlation", group_by="source", threshold=1)
        correlation["signal_conditions"] = rule["conditions"]
        correlation_rows = []
        alerts = engine.correlate(
            new_signal=signal,
            rules=[correlation],
            now=NOW,
            context_lists=context,
            condition_evidence=correlation_rows,
        )
        assert bool(alerts) == bool(detection)
        assert [row["rule_outcome"] for row in correlation_rows] == [
            row["rule_outcome"] for row in rows
        ]
        if alerts:
            assert [row["matched_items"] for row in alerts[0]["condition_evidence"]] == [
                resource_ids,
                resource_ids,
            ]

    (accepted, _), (blocked, diagnostic) = outcomes
    assert [row["matched_items"] for row in accepted[0]["condition_evidence"]] == [
        resource_ids,
        resource_ids,
    ]
    assert not blocked
    assert len(diagnostic) == 1
    assert diagnostic[0]["rule_outcome"] == "unknown"
    assert diagnostic[0]["reason"] == "rule_evidence_budget_exceeded"
    assert diagnostic[0]["matched_items"] == []
    assert run_detection(event, [excessive], context_lists=context) == []

    raw_event = {
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            **event.raw_event["detail"],
            "eventID": event.event_id,
            "eventTime": NOW.isoformat(),
            "eventName": "TerminateInstances",
            "eventSource": "ec2.amazonaws.com",
        },
    }
    review = evaluate_candidate(excessive, [raw_event], lists=context)
    assert review["valid"] and review["evaluated"] == 1 and not review["matches"]
    assert [row["reason"] for row in review["condition_evidence"]] == [
        "rule_evidence_budget_exceeded"
    ]


def test_correlation_witness_versions_share_the_output_budget(monkeypatch):
    monkeypatch.setattr(detection_engine, "MAX_RULE_CONTEXT_EVIDENCE_BYTES", 1000)
    event = _event([{"instanceId": RESOURCE_A}])
    context = {}
    groups = []
    recent = []
    for index in range(5):
        operation = f"activity-{index}"
        list_id = f"context-{index}-{'a' * 96}"
        context[list_id] = _lists(version_id=f"version-{index}-{'a' * 96}")[LIST_ID]
        groups.append(
            [
                {"field": "activity_name", "op": "equals", "value": operation},
                {**PREDICATE, "list_id": list_id},
            ]
        )
        recent.append(
            {
                **vars(event),
                "activity_name": operation,
                "detection_id": f"history-{index}",
                "timestamp": NOW.isoformat(),
            }
        )

    class Repository:
        def query_signals(self, **kwargs):
            return recent

    conditions = [{"op": "any_of", "value": groups}]
    rule = _rule(
        rule_kind="correlation", group_by="source", threshold=5, signal_conditions=conditions
    )
    assert all(
        detection_engine.evaluate_conditions(item, conditions, context_lists=context)
        for item in recent
    )
    evidence = []
    alerts = CorrelationEngine(repo=Repository()).correlate(
        new_signal=recent[0],
        rules=[rule],
        now=NOW,
        context_lists=context,
        condition_evidence=evidence,
    )
    assert alerts == []
    assert len(evidence) == 1
    assert evidence[0]["reason"] == "rule_evidence_budget_exceeded"
    assert evidence[0]["matched_items"] == []
    assert evidence[0]["rule_outcome"] == "unknown"
