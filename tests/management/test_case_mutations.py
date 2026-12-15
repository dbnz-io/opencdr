import importlib
from types import SimpleNamespace

import pytest

from tests.management.test_approval_authority import A, B
from tests.management.test_approvals import request
from tests.management.test_routing_execution import activate
from tests.management.test_routing_execution import automation as automation_fixture
from tests.management.test_routing_execution import owner as owner_fixture

owner, automation = owner_fixture, automation_fixture


def setup(automation, kind="case.merge"):
    engine, selected, _, _ = automation
    activate(automation, {**selected, "mode": "create"})
    cases = [
        engine.process(selected["policy_id"], "core-a", name)["outcome"]["case_id"]
        for name in ["one", "two"]
    ]
    prefix = engine.__module__.rsplit(".", 1)[0]
    compiler = importlib.import_module(prefix + ".case_mutations").CaseMutations(
        SimpleNamespace(engine=engine, reviews=engine.reviews)
    )
    operation = {
        "kind": kind,
        "source_case_id": cases[0],
        "target_case_id": cases[1],
        "source_rev": 1,
        "target_rev": 1,
    }
    prepared = compiler.prepare(operation)
    reviews = engine.reviews
    created = reviews.propose(
        prepared["plan"], material=prepared["material"], expires_at=4000, **request(900)
    )
    reviews.actor = B
    reviews.decide(
        created["approval_id"], expected_rev=1, mode="peer", approve=True, **request(901)
    )
    reviews.actor = A
    runner = importlib.import_module(prefix + ".mutation_execution").Mutations(
        reviews, compiler.compile, clock=reviews.clock
    )
    return engine, compiler, runner, created["approval_id"], cases


@pytest.mark.parametrize("kind", ["case.merge", "case.duplicate"])
def test_reviewed_relation_retains_history_and_never_replays_providers(automation, kind):
    engine, compiler, runner, identity, ids = setup(automation, kind)
    result = runner.execute(identity, request(902, expected_rev=2))
    assert (
        result["execution"]["history_preserved"]
        and result["execution"]["external_effects"] is False
    )
    source, target = [engine.cases.case(key) for key in ids]
    assert source["status"] == "closed" and source["rev"] == target["rev"] == 2
    assert source["attachments"] and target["related_cases"][0]["case_id"] == ids[0]
    assert compiler.verify(result["execution"])["stored_matches"]
    assert runner.execute(identity, request(902, expected_rev=2))["idempotent"]
    assert len(engine.cases.history(ids[0], {})["items"]) == 2
    if kind == "case.merge":
        assert len(target["attachments"]) == 2 and source["merged_into"] == ids[1]
        assert engine.cases.evidence(ids[1], source["attachments"][0]["attachment_id"])["evidence"]
        assert (
            engine.cases.active(
                {"agent_id": "core-a", "detection_id": "one", "agent_ids": "core-a"}
            )["case"]["case_id"]
            == ids[1]
        )
        with pytest.raises(Exception, match="merged_case_cannot_reopen"):
            engine.cases.update(ids[0], request(905, expected_rev=2, changes={"status": "open"}))
    else:
        assert len(target["attachments"]) == 1 and source["duplicate_of"] == ids[1]


def test_changed_case_invalidates_review_before_any_merge(automation):
    engine, compiler, runner, identity, ids = setup(automation)
    engine.cases.note(ids[0], request(910, expected_rev=1, text="New evidence requires re-review"))
    with pytest.raises(Exception, match="case_merge_revision_conflict"):
        runner.execute(identity, request(911, expected_rev=2))
    assert engine.cases.case(ids[0])["status"] == "open"
    assert len(engine.cases.case(ids[1])["attachments"]) == 1
