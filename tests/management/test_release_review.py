import copy

import pytest

from src.management.release_review import prepare


def manifest():
    return {
        "release_id": "reviewed",
        "release_version": 1,
        "contract_version": "3.1.0",
        "removal_policy": "ignore",
        "rules": [
            {
                "rule_kind": "signal",
                "rule_id": "s",
                "description": "Candidate",
                "enabled": False,
                "notify": False,
                "severity": "LOW",
                "conditions": [
                    {
                        "op": "any_of",
                        "value": [
                            [{"field": "actor.user_name", "op": "in_list", "list_id": "users"}]
                        ],
                    }
                ],
            }
        ],
    }


def build(operation=None, **overrides):
    return prepare(
        "owner",
        operation or {"kind": "release.apply", "manifest": manifest()},
        **{
            "observe": lambda: {"supported": True, "generation": "one", "writing": False},
            "load_rules": lambda: [],
            "load_list": lambda name: {"list_id": name, "rev": 1, "values": ["user"]},
            **overrides,
        },
    )


def test_owner_content_dependency_and_revision_binding():
    original = build()
    assert original["targets"][0]["expected_revisions"] == {"rule:signal:s": 0, "list:users": 1}
    assert original["targets"][0]["registration_rev"] == 0
    assert not original["response_required"]
    changed = build(load_list=lambda name: {"list_id": name, "rev": 1, "values": ["other"]})
    assert changed["dependencies_sha256"] != original["dependencies_sha256"]
    operation = {"kind": "release.apply", "manifest": manifest()}
    operation["manifest"]["rules"][0]["description"] = "different"
    assert build(operation)["content_sha256"] != original["content_sha256"]
    assert operation["manifest"]["rules"][0]["description"] == "different"


def test_armed_dependency_is_server_classified():
    old = [
        {
            "rule_kind": "correlation",
            "rule_id": "armed",
            "rev": 1,
            "response_module": "disable_user",
            "signal_conditions": [],
        }
    ]
    assert build(load_rules=lambda: old)["response_required"]
    for field in ["response_required", "dependencies_sha256", "targets"]:
        with pytest.raises(Exception, match="unsupported_review_operation"):
            build({"kind": "release.apply", "manifest": manifest(), field: False})


def test_changing_or_unknown_configuration_cannot_be_reviewed():
    observations = iter(
        [{"supported": True, "generation": "one"}, {"supported": True, "generation": "two"}]
    )
    with pytest.raises(Exception, match="configuration_changed"):
        build(observe=lambda: next(observations))
    for status in [{"supported": False}, {"supported": True, "writing": True}]:
        with pytest.raises(Exception, match="configuration_unstable"):
            build(observe=lambda status=status: status)
    with pytest.raises(Exception, match="revision_unknown"):
        build(load_rules=lambda: [{"rule_kind": "signal", "rule_id": "legacy"}])
    with pytest.raises(Exception, match="list_dependency_unavailable"):
        build(load_list=lambda _: None)
    with pytest.raises(Exception, match="identity_mismatch"):
        build(load_list=lambda _: {"list_id": "other", "rev": 1})


def test_exact_bounded_operation_and_no_execution_digest():
    operation = {"kind": "release.apply", "manifest": manifest()}
    before = copy.deepcopy(operation)
    build(operation)
    assert operation == before
    operation["manifest"]["expected_plan_digest"] = "f" * 64
    with pytest.raises(Exception, match="without_execution_digest"):
        build(operation)
    with pytest.raises(Exception, match="dependency_bound_exceeded"):
        build(load_rules=lambda: [{}] * 101)
