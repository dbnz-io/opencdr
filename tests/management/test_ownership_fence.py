"""Atomic migration ownership fences in both independently packaged stores."""

import importlib

import pytest

from tests.management.test_cases import cases as cases_fixture
from tests.management.test_cases import command, create_body

cases = cases_fixture


def state(store, value="frozen", revision=1):
    module = importlib.import_module(store.__module__)
    store.client.put_item(
        TableName=store.table,
        Item=module.wire(
            {
                "pk": "OWNERSHIP",
                "sk": "STATE",
                "schema": "opencdr.ownership/1",
                "state": value,
                "revision": revision,
            }
        ),
    )


def test_frozen_owner_blocks_new_and_existing_case_writes(cases):
    row = cases.create(create_body())["case"]
    state(cases)
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.create(create_body(99))
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.note(row["case_id"], command(1, text="late write"))
    assert cases.case(row["case_id"])["rev"] == 1
    assert len(cases.history(row["case_id"], {})["items"]) == 1


def test_retired_and_invalid_states_fail_closed(cases):
    for value in ["retired", "staging", "unknown"]:
        state(cases, value)
        with pytest.raises(Exception, match="owner_migration_fenced"):
            cases.create(create_body(99))
    state(cases, "active", revision=0)
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.create(create_body(99))


def test_freeze_racing_transaction_rejects_atomic_write(cases, monkeypatch):
    real = cases.client.transact_write_items

    def race(**kwargs):
        state(cases)
        return real(**kwargs)

    monkeypatch.setattr(cases.client, "transact_write_items", race)
    with pytest.raises(Exception, match="conflict"):
        cases.create(create_body())
    assert cases.listing({"agent_ids": "a"})["items"] == []


def test_active_epoch_change_racing_transaction_rejects_old_epoch(cases, monkeypatch):
    state(cases, "active", revision=2)
    real = cases.client.transact_write_items

    def race(**kwargs):
        state(cases, "active", revision=3)
        return real(**kwargs)

    monkeypatch.setattr(cases.client, "transact_write_items", race)
    with pytest.raises(Exception, match="conflict"):
        cases.create(create_body())


def test_normal_mutations_cannot_change_ownership(cases):
    with pytest.raises(Exception, match="requires_migration_controller"):
        cases.transact([cases.put({"pk": "OWNERSHIP", "sk": "STATE", "state": "active"})])


def test_frozen_completion_requires_matching_permanent_claim(cases):
    row = cases.create(create_body())["case"]
    state(cases)
    key = {"pk": "EFFECT#fixture", "sk": "CLAIM"}
    attempt = "a" * 32
    change = cases.put({"pk": "OUTCOME_EVENT#fixture", "sk": "terminal", "state": "succeeded"})
    with pytest.raises(Exception, match="conflict"):
        cases.complete_claim([change], key, attempt)
    assert cases.get("OUTCOME_EVENT#fixture", "terminal") is None
    module = importlib.import_module(cases.__module__)
    cases.client.put_item(TableName=cases.table, Item=module.wire({**key, "attempt_id": "b" * 32}))
    with pytest.raises(Exception, match="conflict"):
        cases.complete_claim([change], key, attempt)
    cases.client.put_item(TableName=cases.table, Item=module.wire({**key, "attempt_id": attempt}))
    cases.complete_claim([change], key, attempt)
    assert cases.get("OUTCOME_EVENT#fixture", "terminal")["state"] == "succeeded"
    assert cases.case(row["case_id"])["rev"] == 1


def test_retired_owner_cannot_complete_claim(cases):
    module = importlib.import_module(cases.__module__)
    key, attempt = {"pk": "EFFECT#fixture", "sk": "CLAIM"}, "a" * 32
    cases.client.put_item(TableName=cases.table, Item=module.wire({**key, "attempt_id": attempt}))
    state(cases, "retired")
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.complete_claim(
            [cases.put({"pk": "OUTCOME_EVENT#fixture", "sk": "terminal"})], key, attempt
        )


def family_state(cases, family, value="frozen"):
    module = importlib.import_module(cases.__module__)
    cases.client.put_item(
        TableName=cases.table,
        Item=module.wire(
            {
                "pk": "OWNERSHIP",
                "sk": family,
                "schema": "opencdr.ownership/1",
                "state": value,
                "revision": 1,
            }
        ),
    )


def test_case_family_fence_does_not_stop_account_execution_records(cases):
    family_state(cases, "cases")
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.create(create_body())
    cases.transact([cases.put({"pk": "OUTCOME#source", "sk": "attempt", "state": "accepted"})])
    cases.transact([cases.put({"pk": "REVIEW_POLICY", "sk": "account", "rev": 1})])
    assert cases.get("OUTCOME#source", "attempt")["state"] == "accepted"


def test_library_family_fence_does_not_stop_case_mutations(cases):
    family_state(cases, "library")
    assert cases.create(create_body())["case"]["rev"] == 1
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.transact([cases.put({"pk": "ITEM", "sk": "content"})])


def test_condition_only_family_participates_in_atomic_fence(cases):
    row = cases.create(create_body())["case"]
    family_state(cases, "cases")
    module = importlib.import_module(cases.__module__)
    with pytest.raises(Exception, match="owner_migration_fenced"):
        cases.transact(
            [
                {
                    "ConditionCheck": {
                        "TableName": cases.table,
                        "Key": module.wire({"pk": "CASE", "sk": row["case_id"]}),
                        "ConditionExpression": "attribute_exists(pk)",
                    }
                },
                cases.put({"pk": "ITEM", "sk": "tuning-content"}),
            ]
        )
    assert cases.get("ITEM", "tuning-content") is None


def test_family_freeze_racing_commit_blocks_all_case_rows(cases, monkeypatch):
    real = cases.client.transact_write_items

    def race(**kwargs):
        family_state(cases, "cases")
        return real(**kwargs)

    monkeypatch.setattr(cases.client, "transact_write_items", race)
    with pytest.raises(Exception, match="conflict"):
        cases.create(create_body())
    assert cases.listing({"agent_ids": "a"})["items"] == []


def test_normal_transactions_cannot_change_family_ownership(cases):
    with pytest.raises(Exception, match="requires_migration_controller"):
        cases.transact([cases.put({"pk": "OWNERSHIP", "sk": "cases", "state": "active"})])
