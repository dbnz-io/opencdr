"""Real owner authority plus atomic routing/replay against both packages."""

import importlib
from copy import deepcopy

import boto3
import pytest

from tests.management.test_approval_authority import A, B
from tests.management.test_approval_authority import owner as owner_fixture
from tests.management.test_approvals import default_policy, request

owner = owner_fixture


@pytest.fixture
def automation(owner):
    mod, grants, reviews, grant, clock, _ = owner
    prefix = mod.__name__.rsplit(".", 1)[0]
    routing = importlib.import_module(prefix + ".routing_execution")
    store = importlib.import_module(prefix + ".case_store")
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="routing-evidence")
    events = {}

    def resolve(agent, identity):
        return deepcopy(
            events.get(
                (agent, identity),
                {
                    "item": {
                        "agent_id": agent,
                        "detection_id": identity,
                        "account_id": "111111111111",
                        "region": "us-east-1",
                        "stage": "dev",
                        "kind": "signal",
                        "occurred_at": "2026-11-11T00:02:00Z",
                        "summary": {
                            "severity": "HIGH",
                            "rule_id": "r1",
                            "content_fingerprint": "f" * 64,
                        },
                    },
                    "evidence": {"detection_id": identity, "message": "Owner-resolved fixture"},
                    "routing_eligibility": {"source": "live", "historical": False},
                },
            )
        )

    cases = store.Cases(
        reviews.client,
        reviews.table,
        s3,
        "routing-evidence",
        A,
        ["core-a", "core-b"],
        resolve,
        routing_owner=reviews.owner,
    )
    engine = routing.RoutingAutomation(cases, reviews, lambda rule: rule)
    reviews.configure(
        default_policy(reviewers=[B], operations=["configuration.write"]),
        expected_rev=1,
        **request(300),
    )
    selected = {
        "policy_id": "a" * 32,
        "revision": 1,
        "enabled": True,
        "mode": "join",
        "agent_ids": ["core-a", "core-b"],
        "rule": {"kind": "signal", "rule_id": "r1", "content_sha256": "f" * 64},
        "group_by": ["severity"],
        "window_seconds": 300,
        "closed_case": "new_case",
    }
    return engine, selected, events, owner


def activate(automation, selected=None, number=400):
    engine, policy, _, _ = automation
    selected = selected or policy
    prepared = engine.prepare({"kind": "routing.configure", "policy": selected})
    reviews = engine.reviews
    created = reviews.propose(
        prepared["plan"], material=prepared["material"], expires_at=4000, **request(number)
    )
    reviews.actor = B
    reviews.decide(
        created["approval_id"], expected_rev=1, mode="peer", approve=True, **request(number + 1)
    )
    reviews.actor = A
    result = engine.activate(created["approval_id"], request(number + 2, expected_rev=2))
    return created["approval_id"], result


def test_durable_join_deduplication_and_effective_revision(automation):
    engine, policy, _, _ = automation
    identity, active = activate(automation)
    assert active["activation"]["revision"] == 1
    assert engine.activate(identity, request(402, expected_rev=2))["idempotent"]
    first = engine.process(policy["policy_id"], "core-a", "d1")
    second = engine.process(policy["policy_id"], "core-a", "d2")
    assert first["outcome"]["action"] == "create" and second["outcome"]["action"] == "join"
    assert first["outcome"]["case_id"] == second["outcome"]["case_id"]
    assert engine.process(policy["policy_id"], "core-a", "d1")["idempotent"]
    case = engine.cases.case(first["outcome"]["case_id"])
    assert case["rev"] == 2 and len(case["attachments"]) == 2
    assert case["routing"]["effective_policy_revision"] == 1
    assert engine.cases.evidence(case["case_id"], case["attachments"][0]["attachment_id"])
    activate(automation, {**policy, "revision": 2}, number=410)
    assert engine.process(policy["policy_id"], "core-a", "d1")["idempotent"]
    assert engine.cases.case(case["case_id"])["rev"] == 2


def test_imports_missing_provenance_and_unknown_versions_create_no_case(automation):
    engine, policy, events, _ = automation
    activate(automation)
    for n, provenance in enumerate(
        [None, {"source": "import", "historical": True}, {"source": "live", "historical": True}]
    ):
        record = engine.cases.resolver("core-a", str(n))
        record["routing_eligibility"] = provenance
        events[("core-a", str(n))] = record
        result = engine.process(policy["policy_id"], "core-a", str(n))["outcome"]
        assert result["action"] == "manual" and result["external_effects"] is False
    record = engine.cases.resolver("core-a", "unknown")
    record["item"]["summary"].pop("content_fingerprint")
    events[("core-a", "unknown")] = record
    assert (
        engine.process(policy["policy_id"], "core-a", "unknown")["outcome"]["reason"]
        == "rule_version_unknown"
    )
    rows = engine.cases.client.scan(TableName=engine.cases.table)["Items"]
    assert not any(row["pk"].get("S") == "CASE" for row in rows)


def test_scope_time_windows_and_closed_cases_never_merge(automation):
    engine, policy, events, _ = automation
    activate(automation)
    first = engine.process(policy["policy_id"], "core-a", "d1")["outcome"]
    other = engine.process(policy["policy_id"], "core-b", "d1")["outcome"]
    assert first["case_id"] != other["case_id"]
    engine.cases.update(
        first["case_id"], request(500, expected_rev=1, changes={"status": "closed"})
    )
    successor = engine.process(policy["policy_id"], "core-a", "d2")["outcome"]
    assert successor["action"] == "create" and successor["case_id"] != first["case_id"]
    next_window = engine.cases.resolver("core-a", "d3")
    next_window["item"]["occurred_at"] = "2026-11-11T00:06:00Z"
    events[("core-a", "d3")] = next_window
    assert (
        engine.process(policy["policy_id"], "core-a", "d3")["outcome"]["case_id"]
        != successor["case_id"]
    )


def test_revoked_and_expired_authority_cannot_process(automation):
    engine, policy, _, owner = automation
    activate(automation)
    _, grants, _, grant, clock, _ = owner
    clock[0] = 4001
    with pytest.raises(Exception, match="expir"):
        engine.process(policy["policy_id"], "core-a", "d1")
    clock[0] = 1000
    grants.configure(A, {**grant, "enabled": False}, expected_rev=1, **request(600))
    with pytest.raises(Exception, match="revoked"):
        engine.process(policy["policy_id"], "core-a", "d1")


def test_revocation_during_evidence_staging_cannot_create_case(automation, monkeypatch):
    engine, policy, _, owner = automation
    activate(automation)
    _, grants, _, grant, _, _ = owner
    original = engine.cases.s3.put_object

    def revoke(**kwargs):
        original(**kwargs)
        grants.configure(A, {**grant, "enabled": False}, expected_rev=1, **request(601))

    monkeypatch.setattr(engine.cases.s3, "put_object", revoke)
    with pytest.raises(Exception, match="revoked"):
        engine.process(policy["policy_id"], "core-a", "d1")
    rows = engine.cases.client.scan(TableName=engine.cases.table)["Items"]
    assert not any(row["pk"].get("S") == "CASE" for row in rows)
