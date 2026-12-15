from src.domain.detection_engine import evaluate_condition, rule_matches, run_detection
from src.domain.ocsf_min_parser import Actor, ApiCall, Network, NormalizedEvent

# ----------------------------
# Helpers
# ----------------------------


def make_event(**overrides) -> NormalizedEvent:
    kwargs = dict(
        event_id="test-event-id",
        source="cloudtrail",
        time="2026-01-01T00:00:00Z",
        category="iam",
        class_name="api_activity",
        activity_name="CreateUser",
        actor=Actor(
            user_name="alice", account_id="123456789012", arn="arn:aws:iam::123456789012:user/alice"
        ),
        api=ApiCall(service="iam.amazonaws.com", operation="CreateUser", error_code=None),
        network=Network(source_ip="1.2.3.4"),
    )
    kwargs.update(overrides)
    return NormalizedEvent(**kwargs)


def make_rule(conditions, *, rule_id="r1", severity="HIGH", enabled=True, **kwargs) -> dict:
    return {
        "rule_id": rule_id,
        "enabled": enabled,
        "severity": severity,
        "conditions": conditions,
        **kwargs,
    }


# ----------------------------
# evaluate_condition — operators
# ----------------------------


class TestConditionOperators:
    def test_equals_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "equals", "value": "CreateUser"}
        )

    def test_equals_no_match(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "equals", "value": "DeleteUser"}
        )

    def test_not_equals_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "not_equals", "value": "DeleteUser"}
        )

    def test_not_equals_no_match(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "not_equals", "value": "CreateUser"}
        )

    def test_exists_field_present(self):
        assert evaluate_condition(make_event(), {"field": "actor.user_name", "op": "exists"})

    def test_exists_field_absent(self):
        event = make_event(actor=Actor(user_name=None))
        assert not evaluate_condition(event, {"field": "actor.user_name", "op": "exists"})

    def test_not_exists_field_absent(self):
        event = make_event(actor=Actor(user_name=None))
        assert evaluate_condition(event, {"field": "actor.user_name", "op": "not_exists"})

    def test_not_exists_field_present(self):
        assert not evaluate_condition(
            make_event(), {"field": "actor.user_name", "op": "not_exists"}
        )

    def test_list_conditions_fail_closed_when_list_is_missing(self):
        for op in ("in_list", "not_in_list"):
            assert not evaluate_condition(
                make_event(),
                {"field": "actor.user_name", "op": op, "list_id": "missing"},
                {},
            )

    def test_cidr_list_match(self):
        assert evaluate_condition(
            make_event(),
            {"field": "network.source_ip", "op": "in_list", "list_id": "corp"},
            {"corp": {"matcher": "cidr", "version": 4, "values": ["1.2.3.0/24"]}},
        )

    def test_in_match(self):
        cond = {"field": "activity_name", "op": "in", "value": ["CreateUser", "DeleteUser"]}
        assert evaluate_condition(make_event(), cond)

    def test_in_no_match(self):
        cond = {"field": "activity_name", "op": "in", "value": ["DeleteUser", "ListUsers"]}
        assert not evaluate_condition(make_event(), cond)

    def test_not_in_match(self):
        cond = {"field": "activity_name", "op": "not_in", "value": ["DeleteUser"]}
        assert evaluate_condition(make_event(), cond)

    def test_not_in_no_match(self):
        cond = {"field": "activity_name", "op": "not_in", "value": ["CreateUser"]}
        assert not evaluate_condition(make_event(), cond)

    def test_contains_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "contains", "value": "Create"}
        )

    def test_contains_no_match(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "contains", "value": "Delete"}
        )

    def test_prefix_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "prefix", "value": "Create"}
        )

    def test_prefix_no_match(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "prefix", "value": "Delete"}
        )

    def test_suffix_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "suffix", "value": "User"}
        )

    def test_suffix_no_match(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "suffix", "value": "Role"}
        )

    def test_matches_regex_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "matches", "value": r"^Create.*"}
        )

    def test_matches_regex_no_match(self):
        assert not evaluate_condition(
            make_event(activity_name="DeleteUser"),
            {"field": "activity_name", "op": "matches", "value": r"^Create.*"},
        )

    def test_nested_field_actor_user_name(self):
        assert evaluate_condition(
            make_event(), {"field": "actor.user_name", "op": "equals", "value": "alice"}
        )

    def test_nested_field_api_service(self):
        assert evaluate_condition(
            make_event(), {"field": "api.service", "op": "equals", "value": "iam.amazonaws.com"}
        )

    def test_nested_field_network_source_ip(self):
        assert evaluate_condition(
            make_event(), {"field": "network.source_ip", "op": "equals", "value": "1.2.3.4"}
        )

    def test_field_is_none_with_value_op_returns_false(self):
        event = make_event(actor=Actor(user_name=None))
        assert not evaluate_condition(
            event, {"field": "actor.user_name", "op": "equals", "value": "alice"}
        )

    def test_not_contains_match(self):
        assert evaluate_condition(
            make_event(), {"field": "activity_name", "op": "not_contains", "value": "Delete"}
        )

    def test_not_contains_no_match(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "not_contains", "value": "Create"}
        )

    def test_matches_bad_regex_returns_false(self):
        result = evaluate_condition(
            make_event(), {"field": "activity_name", "op": "matches", "value": "[invalid"}
        )
        assert result is False

    def test_wildcard_always_matches(self):
        assert evaluate_condition(make_event(), {"op": "wildcard"})

    def test_wildcard_matches_regardless_of_field_value(self):
        event = make_event(actor=Actor(user_name=None))
        assert evaluate_condition(event, {"op": "wildcard"})

    def test_unknown_operator_returns_false(self):
        assert not evaluate_condition(
            make_event(), {"field": "activity_name", "op": "gte", "value": "5"}
        )


# ----------------------------
# rule_matches
# ----------------------------


class TestRuleMatches:
    def test_all_conditions_match(self):
        rule = make_rule(
            [
                {"field": "activity_name", "op": "equals", "value": "CreateUser"},
                {"field": "actor.user_name", "op": "equals", "value": "alice"},
            ]
        )
        assert rule_matches(make_event(), rule)

    def test_one_condition_fails(self):
        rule = make_rule(
            [
                {"field": "activity_name", "op": "equals", "value": "CreateUser"},
                {"field": "actor.user_name", "op": "equals", "value": "bob"},  # alice != bob
            ]
        )
        assert not rule_matches(make_event(), rule)

    def test_empty_conditions_does_not_match(self):
        assert not rule_matches(make_event(), make_rule([]))

    def test_missing_conditions_key_does_not_match(self):
        assert not rule_matches(make_event(), {"rule_id": "r1", "enabled": True})

    def test_wildcard_condition_matches_everything(self):
        assert rule_matches(make_event(), make_rule([{"op": "wildcard"}]))


# ----------------------------
# run_detection
# ----------------------------


class TestRunDetection:
    def test_disabled_rule_is_skipped(self):
        rule = make_rule([{"field": "activity_name", "op": "exists"}], enabled=False)
        assert run_detection(make_event(), [rule]) == []

    def test_matching_rule_produces_detection(self):
        rule = make_rule([{"field": "activity_name", "op": "equals", "value": "CreateUser"}])
        detections = run_detection(make_event(), [rule])
        assert len(detections) == 1
        assert detections[0]["rule_id"] == "r1"
        assert detections[0]["severity"] == "HIGH"

    def test_non_matching_rule_produces_no_detection(self):
        rule = make_rule([{"field": "activity_name", "op": "equals", "value": "DeleteUser"}])
        assert run_detection(make_event(), [rule]) == []

    def test_multiple_matching_rules(self):
        rules = [
            make_rule([{"field": "activity_name", "op": "exists"}], rule_id="r1"),
            make_rule([{"field": "activity_name", "op": "exists"}], rule_id="r2"),
        ]
        detections = run_detection(make_event(), rules)
        assert len(detections) == 2
        assert {d["rule_id"] for d in detections} == {"r1", "r2"}

    def test_mixed_matching_and_non_matching_rules(self):
        rules = [
            make_rule(
                [{"field": "activity_name", "op": "equals", "value": "CreateUser"}], rule_id="r1"
            ),
            make_rule(
                [{"field": "activity_name", "op": "equals", "value": "DeleteUser"}], rule_id="r2"
            ),
        ]
        detections = run_detection(make_event(), rules)
        assert len(detections) == 1
        assert detections[0]["rule_id"] == "r1"

    def test_empty_rules_list(self):
        assert run_detection(make_event(), []) == []

    def test_detection_contains_event_context(self):
        rule = make_rule([{"field": "activity_name", "op": "exists"}])
        event = make_event()
        detection = run_detection(event, [rule])[0]

        assert detection["event_id"] == event.event_id
        assert detection["activity_name"] == "CreateUser"
        assert detection["category"] == "iam"
        assert detection["actor"]["user_name"] == "alice"
        assert "detection_id" in detection
        assert "timestamp" in detection

    def test_each_detection_has_unique_detection_id(self):
        rules = [
            make_rule([{"field": "activity_name", "op": "exists"}], rule_id="r1"),
            make_rule([{"field": "activity_name", "op": "exists"}], rule_id="r2"),
        ]
        detections = run_detection(make_event(), rules)
        ids = [d["detection_id"] for d in detections]
        assert len(set(ids)) == 2

    def test_native_retry_preserves_match_identity_but_records_new_processing_time(self):
        rule = make_rule([{"field": "activity_name", "op": "exists"}], rev=3)
        first = run_detection(make_event(), [rule])[0]
        second = run_detection(make_event(), [rule])[0]
        assert first["detection_id"] == second["detection_id"]
        assert first["identity_version"] == "opencdr.detection-id/1"
        assert first["event_time"] == "2026-01-01T00:00:00Z"
        assert first["timestamp"] != second["timestamp"]

    def test_source_scope_finding_update_and_rule_revision_distinguish_matches(self):
        rule = make_rule([{"field": "activity_name", "op": "exists"}], rev=3)
        identities = {
            run_detection(event, [candidate])[0]["detection_id"]
            for event, candidate in [
                (make_event(), rule),
                (make_event(cloud_account_id="222222222222"), rule),
                (make_event(cloud_region="us-west-2"), rule),
                (make_event(time="2026-01-02T00:00:00Z"), rule),
                (make_event(), {**rule, "rev": 4}),
            ]
        }
        assert len(identities) == 5

    def test_dependency_versions_and_portable_numeric_types_are_part_of_identity(self):
        from decimal import Decimal

        from src.domain.detection_engine import build_detection_event

        rule = make_rule([{"field": "activity_name", "op": "exists"}], rev=3)
        first = build_detection_event(make_event(), rule, list_versions={"allow": 1})
        replay = build_detection_event(
            make_event(), {**rule, "rev": Decimal("3")}, list_versions={"allow": Decimal("1")}
        )
        changed = build_detection_event(make_event(), rule, list_versions={"allow": 2})
        assert first["detection_id"] == replay["detection_id"]
        assert first["detection_id"] != changed["detection_id"]


def test_boolean_equals_requires_actual_boolean_type():
    event = {"raw_event": {"flag": False}}
    assert evaluate_condition(
        event, {"field": "raw_event.flag", "op": "boolean_equals", "value": False}
    )
    assert not evaluate_condition(
        event, {"field": "raw_event.flag", "op": "boolean_equals", "value": True}
    )
    assert not evaluate_condition(
        event, {"field": "raw_event.flag", "op": "boolean_equals", "value": "false"}
    )
    assert not evaluate_condition(
        {"raw_event": {"flag": "false"}},
        {"field": "raw_event.flag", "op": "boolean_equals", "value": False},
    )


def test_array_contains_uses_exact_scalar_membership_and_decimal_numbers():
    from decimal import Decimal

    condition = {"field": "raw_event.values", "op": "array_contains", "value": "all"}
    assert evaluate_condition({"raw_event": {"values": ["all"]}}, condition)
    assert not evaluate_condition({"raw_event": {"values": ["not-all"]}}, condition)
    assert not evaluate_condition({"raw_event": {"values": "all"}}, condition)
    assert not evaluate_condition(
        {"raw_event": {"values": [True]}},
        {"field": "raw_event.values", "op": "array_contains", "value": 1},
    )
    assert evaluate_condition(
        {"raw_event": {"values": [Decimal("2")]}},
        {"field": "raw_event.values", "op": "array_contains", "value": 2},
    )


def test_any_of_operator_is_or_of_bounded_and_groups():
    event = make_event(
        activity_name="UpdateTrail",
        api=ApiCall(service="cloudtrail.amazonaws.com"),
        raw_event={"detail": {"requestParameters": {"enableLogFileValidation": False}}},
    )
    rule = make_rule(
        [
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
    assert rule_matches(event, rule)
    benign = make_event(
        activity_name="UpdateTrail",
        api=ApiCall(service="cloudtrail.amazonaws.com"),
        raw_event={"detail": {"requestParameters": {"s3BucketName": "logs"}}},
    )
    assert not rule_matches(benign, rule)


def test_any_of_fails_closed_for_malformed_or_oversized_legacy_groups():
    event = make_event()
    base = [{"field": "api.service", "op": "equals", "value": "iam.amazonaws.com"}]
    nested = [{"field": "activity_name", "op": "equals", "value": "CreateUser"}]
    assert not rule_matches(
        event,
        make_rule(base + [{"op": "any_of", "value": [[{"op": "any_of", "value": [nested]}]]}]),
    )
    assert not rule_matches(event, make_rule(base + [{"op": "any_of", "value": [nested] * 9}]))
    assert not rule_matches(
        event,
        make_rule(
            base
            + [
                {
                    "op": "any_of",
                    "value": [
                        [{"field": "activity_name", "op": "equals", "value": "CreateUser"}] * 17
                    ],
                }
            ]
        ),
    )
