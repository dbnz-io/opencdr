"""The published correlation contract must match actual runtime behavior."""

from unittest.mock import patch

import pytest

from src.domain.correlation_engine import _evaluate_condition
from src.domain.detection_engine import evaluate_condition


@pytest.mark.parametrize(
    "op", ["not_prefix", "not_suffix", "not_contains", "not_matches", "wildcard"]
)
def test_correlation_implements_negative_and_wildcard_operators(op):
    signal = {"actor": {"user_name": "alice"}}
    condition = {"field": "actor.user_name", "op": op, "value": "svc"}
    assert evaluate_condition(signal, condition)
    assert _evaluate_condition(signal, condition)


@pytest.mark.parametrize("op", ["matches", "not_matches"])
def test_correlation_regex_timeout_is_not_a_match(op):
    with patch("src.domain.detection_engine.regex.search", side_effect=TimeoutError):
        assert not _evaluate_condition(
            {"rule_id": "a"}, {"field": "rule_id", "op": op, "value": "a"}
        )
