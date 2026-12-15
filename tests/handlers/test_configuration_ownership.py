"""A Core-local controller binding is reviewed, revisioned and transaction fenced."""

import time

import pytest

from src.handlers import api
from src.handlers.configuration_ownership import KEY
from tests.handlers.test_reviewed_mutations import B, approved, command, operation
from tests.handlers.test_reviewed_mutations import case_api as case_api_fixture
from tests.handlers.test_reviewed_mutations import journal as journal_fixture
from tests.handlers.test_reviewed_mutations import runtime as runtime_fixture

runtime, case_api, journal = runtime_fixture, case_api_fixture, journal_fixture


def transfer(call, bindings, revision=0, number=100):
    proposal = {"kind": "ownership.configure", "expected_rev": revision, "bindings": bindings}
    identity = approved(call, proposal, number=number, tier="administrator")
    status, value = call(
        "administrator",
        "POST",
        "/reviews/" + identity + "/execute",
        command(number + 2, expected_rev=2),
    )
    assert status == 200, value
    return identity, value


def rule_name():
    rule = operation()["manifest"]["rules"][0]
    return "rule:" + rule["rule_kind"] + ":" + rule["rule_id"]


def test_only_reviewed_admin_transfer_can_assign_a_controller(runtime):
    proposal = {
        "kind": "ownership.configure",
        "expected_rev": 0,
        "bindings": {rule_name(): {"mode": "central", "controller_actor": B}},
    }
    status, value = runtime(
        "operator",
        "POST",
        "/reviews",
        command(90, operation=proposal, expires_at=int(time.time()) + 1000),
    )
    assert status == 403 and value["code"] == "ownership_admin_required"
    identity, value = transfer(runtime, proposal["bindings"])
    assert value["execution"]["ownership_rev"] == 1
    assert runtime("administrator", "GET", "/reviews/" + identity + "/verification")[1][
        "stored_matches"
    ]
    status, value = runtime(
        "administrator",
        "POST",
        "/reviews",
        command(110, operation=operation(), expires_at=int(time.time()) + 1000),
    )
    assert status == 403 and value["code"] == "central_resource_controller_required", value
    status, value = runtime(
        "operator",
        "POST",
        "/reviews",
        command(111, operation=operation(), expires_at=int(time.time()) + 1000),
        actor=B,
    )
    assert status == 200, value


def test_transfer_invalidates_existing_approval_and_local_return_is_reviewed(runtime):
    identity = approved(runtime, operation())
    transfer(runtime, {rule_name(): {"mode": "central", "controller_actor": B}})
    assert (
        runtime(
            "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
        )[0]
        == 403
    )
    transfer(runtime, {rule_name(): {"mode": "local"}}, revision=1, number=120)
    assert (
        runtime(
            "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
        )[0]
        == 409
    )
    newer = approved(runtime, operation(), number=130)
    assert (
        runtime("operator", "POST", "/reviews/" + newer + "/execute", command(132, expected_rev=2))[
            0
        ]
        == 200
    )


def test_transfer_during_atomic_claim_prevents_mutation(runtime, monkeypatch):
    from src.handlers import reviewed_mutations

    identity = approved(runtime, operation())
    original = reviewed_mutations.client
    tripped = []

    def client():
        c = original()
        transaction = c.transact_write_items

        def raced(**kwargs):
            if not tripped:
                tripped.append(True)
                api.detection_rules_table.put_item(
                    Item={
                        **KEY,
                        "rev": 1,
                        "bindings": {rule_name(): {"mode": "central", "controller_actor": B}},
                        "updated_by": B,
                    }
                )
            return transaction(**kwargs)

        c.transact_write_items = raced
        return c

    monkeypatch.setattr(reviewed_mutations, "client", client)
    status, value = runtime(
        "operator", "POST", "/reviews/" + identity + "/execute", command(22, expected_rev=2)
    )
    assert status == 409, value
    rule = operation()["manifest"]["rules"][0]
    assert "Item" not in api.detection_rules_table.get_item(
        Key={"rule_kind": rule["rule_kind"], "rule_id": rule["rule_id"]}
    )


def test_central_correlation_controls_indirect_signal_edits(runtime):
    from tests.handlers.test_reviewed_mutations import operation

    base = operation()["manifest"]["rules"][0]
    # A broad central correlation consumes any signal, even without armed response.
    api.detection_rules_table.put_item(
        Item={
            "rule_kind": "correlation",
            "rule_id": "central-correlation",
            "rev": 1,
            "signal_conditions": [],
            "threshold": 1,
            "time_window_seconds": 300,
            "enabled": True,
        }
    )
    transfer(
        runtime,
        {"rule:correlation:central-correlation": {"mode": "central", "controller_actor": B}},
    )
    op = {
        "kind": "rule.write",
        "changes": [
            {
                "resource": "rule",
                "id": base["rule_id"],
                "rule_kind": "signal",
                "action": "put",
                "expected_rev": 0,
                "document": base,
            }
        ],
    }
    status, value = runtime(
        "operator",
        "POST",
        "/reviews",
        command(140, operation=op, expires_at=int(time.time()) + 1000),
    )
    assert status == 403 and value["code"] == "central_dependency_controller_required", value
    status, value = runtime("observer", "GET", "/configuration/ownership")
    assert (
        status == 200 and value["review_policy_owner"] == "core" and value["ownership"]["rev"] == 1
    ), value


@pytest.mark.parametrize(
    "resource,field",
    [
        ("rule", "enabled"),
        ("rule", "notify"),
        ("settings", "notifications_enabled"),
        ("integration", "enabled"),
        ("responder", "enabled"),
    ],
)
def test_runtime_flags_reject_truthy_strings_before_compilation(runtime, resource, field):
    op = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": resource,
                "id": "fixture",
                "action": "put",
                "expected_rev": 0,
                "document": {field: "false"},
            }
        ],
    }
    status, value = runtime(
        "administrator",
        "POST",
        "/reviews",
        command(160, operation=op, expires_at=int(time.time()) + 1000),
    )
    assert status == 400 and value["code"] == "runtime_flag_must_be_boolean", value
    status, value = runtime("observer", "GET", "/configuration/flags")
    assert status == 200 and value["infrastructure"]["polling_roles_can_deploy"] is False
