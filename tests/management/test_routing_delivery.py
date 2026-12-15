import importlib
from copy import deepcopy

import pytest

from tests.management.test_approvals import request
from tests.management.test_routing_execution import activate
from tests.management.test_routing_execution import automation as automation_fixture
from tests.management.test_routing_execution import owner as owner_fixture

owner, automation = owner_fixture, automation_fixture


class Feed:
    def __init__(self, engine):
        self.resolver = engine.cases.resolver
        self.entries = []
        self.reads = 0
        self.gap = False

    def start(self, names):
        return {name: {"sequence": len(self.entries)} for name in names}

    def read(self, name, position, limit):
        self.reads += 1
        if self.gap:
            raise RuntimeError("retention gap")
        after = position["sequence"]
        rows = deepcopy(self.entries[after : after + limit])
        return {
            "items": rows,
            "position": {"sequence": after + len(rows)},
            "has_more": after + len(rows) < len(self.entries),
            "fences": [],
        }

    def resolve(self, name, entry):
        value = self.resolver(name, entry["detection_id"])
        if entry.get("historical"):
            value["routing_eligibility"] = {"source": "import", "historical": True}
        return value


def run(engine, identity, n):
    module = importlib.import_module(engine.__module__.rsplit(".", 1)[0] + ".routing_delivery")
    return module.drain(engine, identity, request(n, expected_rev=2, agent_id="core-a"))


def test_restart_after_outcomes_before_ack_is_idempotent(automation, monkeypatch):
    engine, policy, _, _ = automation
    engine.feed = Feed(engine)
    identity, _ = activate(automation)
    engine.feed.entries = [
        {"detection_id": f"d-{n}", "change_type": "detection.created"} for n in range(3)
    ]
    real = engine.process
    calls = []

    def interrupted(*args):
        result = real(*args)
        calls.append(result)
        if len(calls) == 2:
            raise RuntimeError("lost process before ACK")
        return result

    monkeypatch.setattr(engine, "process", interrupted)
    with pytest.raises(RuntimeError, match="before ACK"):
        run(engine, identity, 500)
    monkeypatch.setattr(engine, "process", real)
    result = run(engine, identity, 500)
    assert result["delivery"]["consumed"] == 3
    row = engine.cases.case(calls[0]["outcome"]["case_id"])
    assert row["rev"] == 3 and len(row["attachments"]) == 3
    reads = engine.feed.reads
    assert run(engine, identity, 500)["idempotent"]
    assert engine.feed.reads == reads


def test_burst_over_200_is_bounded_and_imports_never_create_cases(automation):
    engine, policy, events, _ = automation
    engine.feed = Feed(engine)
    engine.feed.entries = [{"detection_id": "pre-cutover", "change_type": "detection.created"}]
    identity, _ = activate(automation)
    engine.feed.entries += [
        {"detection_id": f"import-{n}", "change_type": "detection.backfilled", "historical": True}
        for n in range(211)
    ]
    consumed = 0
    for n in range(11):
        result = run(engine, identity, 600 + n)["delivery"]
        assert result["consumed"] <= 20
        assert result["counts"]["create"] == result["counts"]["join"] == 0
        consumed += result["consumed"]
    assert consumed == 211 and not result["has_more"]
    assert not engine.reviews.get("ROUTING_OUTCOME#" + engine.reviews.namespace, "pre-cutover")


def test_gap_or_expired_authority_cannot_advance_checkpoint(automation):
    engine, _, _, owner_state = automation
    engine.feed = Feed(engine)
    identity, _ = activate(automation)
    engine.feed.gap = True
    with pytest.raises(RuntimeError, match="retention gap"):
        run(engine, identity, 800)
    partition = "ROUTING_DELIVERY#" + engine.reviews.namespace + "#" + identity
    assert engine.reviews.get(partition, "core-a") is None
    engine.feed.gap = False
    owner_state[4][0] = 5000
    with pytest.raises(Exception, match="expir"):
        run(engine, identity, 801)
    assert engine.reviews.get(partition, "core-a") is None
