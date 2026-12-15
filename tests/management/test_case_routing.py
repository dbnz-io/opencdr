"""Preview boundaries run against both independently packaged case owners."""

import copy
import importlib

import pytest

from tests.management.test_cases import cases as cases_fixture

cases = cases_fixture


def draft(**changes):
    return dict(
        policy_id="a" * 32,
        revision=1,
        enabled=True,
        mode="join",
        agent_ids=["a", "b"],
        rule={"kind": "signal", "rule_id": "r1", "content_sha256": "f" * 64},
        group_by=["severity"],
        window_seconds=300,
        closed_case="manual",
        **changes,
    )


@pytest.fixture
def routing(cases):
    module = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".case_routing")
    item = cases.resolver("a", "d1")["item"]
    item.update(occurred_at="2026-11-11T00:02:00Z")
    item["summary"]["content_fingerprint"] = "f" * 64
    return module, item, {"detection_id": "d1"}


def candidate(value, **changes):
    return {
        "case_id": "c" * 32,
        "rev": 3,
        "status": "open",
        "agent_ids": ["a"],
        "routing": {"owner": value["owner"], "group_sha256": value["group_sha256"]},
        **changes,
    }


def test_replay_late_arrival_and_fixed_window_are_stable(routing):
    mod, item, evidence = routing
    first = mod.plan("owner", draft(), item, evidence)
    assert first == mod.plan("owner", draft(), copy.deepcopy(item), copy.deepcopy(evidence))
    assert first["action"] == "create" and first["effective_policy_revision"] is None
    assert first["preview_only"] and first["side_effects"] is False
    second = copy.deepcopy(item)
    second.update(detection_id="d2", occurred_at="2026-11-11T00:04:59Z")
    assert (
        mod.plan("owner", draft(), second, {"detection_id": "d2"})["case_key"] == first["case_key"]
    )
    second["occurred_at"] = "2026-11-11T00:05:00Z"
    assert (
        mod.plan("owner", draft(), second, {"detection_id": "d2"})["case_key"] != first["case_key"]
    )
    assert mod.plan("owner", draft(), item, evidence, candidate(first))["action"] == "join"


@pytest.mark.parametrize(
    "key,value",
    [("agent_id", "b"), ("account_id", "222222222222"), ("region", "us-west-2"), ("stage", "prod")],
)
def test_scope_boundaries_never_join(routing, key, value):
    mod, item, evidence = routing
    first = mod.plan("owner", draft(), item, evidence)
    changed = {**item, key: value}
    other = mod.plan("owner", draft(), changed, evidence, candidate(first))
    assert other["action"] == "manual" and other["group_sha256"] != first["group_sha256"]
    assert mod.plan("other", draft(), item, evidence, candidate(first))["action"] == "manual"


@pytest.mark.parametrize("when", [None, {}, "bad", "2026-11-11T00:02:00", "1960-01-01T00:00:00Z"])
def test_unknown_event_time_is_explicit_manual(routing, when):
    mod, item, evidence = routing
    assert (
        mod.plan("owner", draft(), {**item, "occurred_at": when}, evidence)["reason"]
        == "event_time_unknown"
    )


def test_exact_rule_identity_and_group_values_required(routing):
    mod, item, evidence = routing
    for change, reason, action in [
        ({"content_fingerprint": None}, "rule_version_unknown", "manual"),
        ({"content_fingerprint": "e" * 64}, "rule_version_not_matched", "skip"),
        ({"rule_id": "other"}, "rule_version_not_matched", "skip"),
        ({"severity": None}, "group_value_unknown", "manual"),
    ]:
        altered = {**item, "summary": {**item["summary"], **change}}
        result = mod.plan("owner", draft(), altered, evidence)
        assert (result["reason"], result["action"]) == (reason, action)
    assert mod.plan("owner", {**draft(), "enabled": False}, item, evidence)["action"] == "skip"
    assert mod.plan("owner", {**draft(), "mode": "manual"}, item, evidence)["action"] == "manual"


@pytest.mark.parametrize(
    "mode,action", [("manual", "manual"), ("skip", "skip"), ("new_case", "create")]
)
def test_closed_cases_are_never_reopened(routing, mode, action):
    mod, item, evidence = routing
    policy = {**draft(), "closed_case": mode}
    first = mod.plan("owner", policy, item, evidence)
    closed = candidate(first, status="closed")
    result = mod.plan("owner", policy, item, evidence, closed)
    assert result["action"] == action and result["prior_case"]["expected_rev"] == 3
    assert "target_case" not in result
    if mode == "new_case":
        assert result["case_key"] != first["case_key"]
        assert result == mod.plan("owner", policy, item, evidence, closed)


def test_preview_cannot_write_or_hide_authority_revocation(cases, routing, monkeypatch):
    mod, item, evidence = routing
    cases.routing_owner = "owner"
    cases.resolver = lambda *_: {"item": item, "evidence": evidence}

    def forbidden(*args, **kwargs):
        raise AssertionError("Preview must not persist or invoke side effects")

    monkeypatch.setattr(cases.client, "transact_write_items", forbidden)
    monkeypatch.setattr(cases.client, "put_item", forbidden)
    monkeypatch.setattr(cases.s3, "put_object", forbidden)
    body = {"policy": draft(), "agent_id": "a", "detection_id": "d1"}
    assert mod.preview(cases, body)["preview"]["action"] == "create"
    calls = []

    def check():
        calls.append(True)
        if len(calls) == 2:
            raise mod.require.__globals__["ApprovalError"]("revoked", 403)

    monkeypatch.setattr(cases, "check_access", check)
    with pytest.raises(Exception, match="revoked"):
        mod.preview(cases, body)
    assert len(calls) == 2


def test_forged_scope_identity_and_fields_rejected_before_resolution(cases, routing):
    mod, item, evidence = routing
    cases.routing_owner = "owner"
    body = {"policy": draft(), "agent_id": "a", "detection_id": "d1"}
    calls = []
    cases.resolver = lambda *_: calls.append(True)
    for changed in [
        {**body, "agent_id": "outside"},
        {**body, "actor": "forged"},
        {**body, "policy": {**draft(), "agent_ids": ["a", "outside"]}},
    ]:
        with pytest.raises(Exception, match="routing"):
            mod.preview(cases, changed)
    assert calls == []
    cases.resolver = lambda *_: {"item": {**item, "detection_id": "other"}, "evidence": evidence}
    with pytest.raises(Exception, match="source_identity_mismatch"):
        mod.preview(cases, body)
    with pytest.raises(Exception, match="evidence_identity_mismatch"):
        mod.plan("owner", draft(), item, {"detection_id": "other"})
