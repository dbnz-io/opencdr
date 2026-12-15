from src.domain.management_auth import response_effects


def signal(identity="s", **extra):
    return {"rule_kind": "signal", "rule_id": identity, "conditions": [{"list_id": "l"}], **extra}


def correlation(**extra):
    return {
        "rule_kind": "correlation",
        "rule_id": "c",
        "response_module": "disable_user",
        "signal_conditions": [{"field": "rule_id", "op": "equals", "value": "s"}],
        **extra,
    }


def change(kind="signal", identity="s", payload=None, action="update"):
    return {"rule_kind": kind, "rule_id": identity, "payload": payload, "action": action}


def test_signal_and_transitive_list_edits_require_response_authority():
    state = [signal(), correlation()]
    assert response_effects(state, [change()]) == [("correlation", "c")]
    assert response_effects(state, [change("list", "l")]) == [("correlation", "c")]
    assert response_effects(state, [change("list", "unrelated")]) == []
    assert response_effects(state, [change(identity="unrelated")]) == []
    assert response_effects([signal(), correlation(signal_conditions=[])], [change(identity="new")])


def test_old_dependencies_and_new_armed_state_are_both_considered():
    assert response_effects(
        [signal(), correlation()],
        [
            change(payload=signal(conditions=[])),
            change("correlation", "c", correlation(response_module="")),
        ],
    ) == [("correlation", "c")]
    assert response_effects(
        [signal()], [change("correlation", "c", correlation()), change("list", "l")]
    ) == [("correlation", "c")]
    assert response_effects([signal(), correlation()], [change(action="unchanged")]) == []


def test_only_exact_exclusion_can_exempt_signal_dependency():
    for op, value, expected in [
        ("in", ["s", "other"], True),
        ("in", ["other"], False),
        ("regex", "other.*", True),
        ("not_equals", "s", True),
    ]:
        rule = correlation(signal_conditions=[{"field": "rule_id", "op": op, "value": value}])
        assert bool(response_effects([signal(), rule], [change()])) is expected


def test_nested_any_of_list_reference_tracks_armed_correlation_dependency():
    nested_signal = signal(
        conditions=[
            {"field": "source", "op": "equals", "value": "aws"},
            {
                "op": "any_of",
                "value": [[{"field": "actor.user_name", "op": "in_list", "list_id": "l"}]],
            },
        ]
    )
    state = [nested_signal, correlation()]
    assert response_effects(state, [change("list", "l")]) == [("correlation", "c")]
