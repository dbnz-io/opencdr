"""Shared detection-rule schema validation.

The direct DynamoDB loader bypasses the API, so it must validate the same
closed sets and numeric bounds before writing a bundled rule.  Keep the
constants here so the API and offline loaders cannot drift apart.
"""

from __future__ import annotations

import math
import re
from decimal import Decimal
from typing import Any

from .response_actions import ALLOWED_RESPONSE_MODULES, validate_response_actions
from .rule_tags import normalize_rule_tags

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL", "UNKNOWN"}
ALLOWED_RULE_KINDS = {"signal", "correlation", "list"}
SUPPORTED_RULE_CONTRACT_VERSIONS = ("3.0.0", "3.1.0", "3.2.0")
RULE_CONTRACT_VERSION = SUPPORTED_RULE_CONTRACT_VERSIONS[-1]
ARRAY_ANY_IN_LIST_OP = "array_any_in_list"
MAX_ARRAY_LIST_ITEMS = 1000
MAX_ARRAY_LIST_BYTES = 32768
MAX_RULE_CONTEXT_EVIDENCE_BYTES = 65536
CONDITION_MINIMUM_VERSIONS = {
    "any_of": "3.1.0",
    "boolean_equals": "3.1.0",
    "array_contains": "3.1.0",
    ARRAY_ANY_IN_LIST_OP: "3.2.0",
}
ALLOWED_FIELD_ROOTS = frozenset(
    {
        "event_id",
        "source",
        "time",
        "category",
        "class_name",
        "activity_name",
        "severity",
        "actor",
        "api",
        "network",
        "resources",
        "cloud_provider",
        "cloud_account_id",
        "cloud_region",
        "gd_resource_type",
        "raw_event",
        "rule_id",
        "host",
        "process",
        "container",
        "kubernetes",
        "finding",
        "vendor",
        "integration_id",
        "provenance",
        "runtime_entity",
    }
)
ALLOWED_CONDITION_OPS = {
    "equals",
    "not_equals",
    "in",
    "not_in",
    "in_list",
    "not_in_list",
    "exists",
    "not_exists",
    "matches",
    "not_matches",
    "contains",
    "not_contains",
    "boolean_equals",
    "array_contains",
    ARRAY_ANY_IN_LIST_OP,
    "any_of",
    "prefix",
    "not_prefix",
    "suffix",
    "not_suffix",
    "wildcard",
}
NO_VALUE_CONDITION_OPS = {"exists", "not_exists", "wildcard"}
MAX_ANY_OF_GROUPS = 8
MAX_CONDITIONS_PER_GROUP = 16
MAX_ANY_OF_CONDITIONS = 64
LIST_CONDITION_OPS = frozenset({"in_list", "not_in_list", ARRAY_ANY_IN_LIST_OP})
REGEX_CONDITION_OPS = {"matches", "not_matches"}
MIN_THRESHOLD = 1
MAX_THRESHOLD = 1000
MIN_TIME_WINDOW_SECONDS = 1
MAX_TIME_WINDOW_SECONDS = 86400
_ARRAY_PATH_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,127}")


class UnsupportedConditionContract(ValueError):
    def __init__(self, op: str, minimum: str):
        self.minimum = minimum
        super().__init__(f"Condition operator {op} requires contract_version {minimum}")


def validate_array_list_condition(condition: dict[str, Any], path: str) -> None:
    from .detection_lists import valid_list_id

    if set(condition) != {"op", "field", "item_field", "list_id"}:
        raise ValueError(
            f"{path} array_any_in_list requires only op, field, item_field and list_id"
        )
    field = condition.get("field")
    segments = field.split(".") if isinstance(field, str) and len(field) <= 512 else []
    if (
        not 1 <= len(segments) <= 16
        or segments[0] not in ALLOWED_FIELD_ROOTS
        or not all(_ARRAY_PATH_KEY.fullmatch(segment) for segment in segments)
    ):
        raise ValueError(f"{path}.field must be an explicit dotted event dictionary path")
    item_field = condition.get("item_field")
    if not isinstance(item_field, str) or not _ARRAY_PATH_KEY.fullmatch(item_field):
        raise ValueError(f"{path}.item_field must be one literal field key")
    if not valid_list_id(condition.get("list_id")):
        raise ValueError(f"{path}.list_id must be 1-128 safe identifier characters")


def _require_nonempty_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{path} must be a non-empty string")
    return value


def _validate_conditions(
    value: Any, path: str, *, require_nonempty: bool, allow_any_of: bool = True
) -> None:
    if not isinstance(value, list) or (require_nonempty and not value):
        suffix = " and must not be empty" if require_nonempty else ""
        raise ValueError(f"{path} must be a list{suffix}")

    for index, condition in enumerate(value):
        condition_path = f"{path}[{index}]"
        if not isinstance(condition, dict):
            raise ValueError(f"{condition_path} must be an object")
        op = condition.get("op")
        if not isinstance(op, str) or op not in ALLOWED_CONDITION_OPS:
            raise ValueError(f"{condition_path}.op must be one of {sorted(ALLOWED_CONDITION_OPS)}")
        if op == "any_of":
            if not allow_any_of:
                raise ValueError(f"{condition_path}.op=any_of cannot be nested")
            if set(condition) != {"op", "value"}:
                raise ValueError(
                    f"{condition_path} any_of condition must contain only op and value"
                )
            _validate_any_of(condition["value"], f"{condition_path}.value")
            continue
        if op == ARRAY_ANY_IN_LIST_OP:
            validate_array_list_condition(condition, condition_path)
            continue

        field = _require_nonempty_string(condition.get("field"), f"{condition_path}.field")
        field_root = field.strip().split(".", 1)[0]
        if field_root not in ALLOWED_FIELD_ROOTS:
            raise ValueError(
                f"{condition_path}.field root {field_root!r} is not one of {sorted(ALLOWED_FIELD_ROOTS)}"
            )

        if op == "boolean_equals":
            if type(condition.get("value")) is not bool:
                raise ValueError(f"{condition_path}.value must be a boolean for op=boolean_equals")
        elif op == "array_contains":
            scalar = condition.get("value")
            if (
                type(scalar) not in (str, bool, int, float, Decimal)
                or (type(scalar) is float and not math.isfinite(scalar))
                or (isinstance(scalar, Decimal) and not scalar.is_finite())
            ):
                raise ValueError(
                    f"{condition_path}.value must be a finite scalar for op=array_contains"
                )
        elif op in {"in", "not_in"}:
            if not isinstance(condition.get("value"), list) or not condition["value"]:
                raise ValueError(f"{condition_path}.value must be a non-empty list for op={op}")
        elif op in LIST_CONDITION_OPS:
            _require_nonempty_string(condition.get("list_id"), f"{condition_path}.list_id")
        elif op not in NO_VALUE_CONDITION_OPS and condition.get("value") is None:
            raise ValueError(f"{condition_path}.value is required for op={op}")

        if op in REGEX_CONDITION_OPS:
            pattern = condition.get("value")
            if not isinstance(pattern, str):
                raise ValueError(f"{condition_path}.value must be a string for op={op}")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"{condition_path}.value is not a valid regex: {exc}") from exc


def _validate_any_of(value: Any, path: str) -> None:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{path} must be a non-empty list of condition groups")
    if len(value) > MAX_ANY_OF_GROUPS:
        raise ValueError(f"{path} must contain at most {MAX_ANY_OF_GROUPS} groups")
    total = 0
    for index, group in enumerate(value):
        group_path = f"{path}[{index}]"
        if not isinstance(group, list) or not group:
            raise ValueError(f"{group_path} must be a non-empty list of conditions")
        if len(group) > MAX_CONDITIONS_PER_GROUP:
            raise ValueError(
                f"{group_path} must contain at most {MAX_CONDITIONS_PER_GROUP} conditions"
            )
        total += len(group)
        _validate_conditions(group, group_path, require_nonempty=True, allow_any_of=False)
    if total > MAX_ANY_OF_CONDITIONS:
        raise ValueError(f"{path} must contain at most {MAX_ANY_OF_CONDITIONS} conditions in total")


def iter_rule_conditions(rule: dict[str, Any], *, include_groups: bool = False):
    """Yield supported leaf conditions, including leaves of any_of operators."""
    for key in ("conditions", "signal_conditions"):
        value = rule.get(key)
        if not isinstance(value, list):
            continue
        for condition in value:
            if not isinstance(condition, dict):
                continue
            if condition.get("op") == "any_of":
                if include_groups:
                    yield condition
                groups = condition.get("value")
                if isinstance(groups, list):
                    for group in groups:
                        if isinstance(group, list):
                            yield from (item for item in group if isinstance(item, dict))
            else:
                yield condition


def validate_execution_modes(payload: dict) -> None:
    for field, allowed in (
        ("evaluation_mode", {"analysis", "shadow", "production"}),
        ("response_mode", {"unarmed", "dry-run", "armed"}),
    ):
        if field in payload and (
            not isinstance(payload[field], str) or payload[field] not in allowed
        ):
            raise ValueError(f"{field} must be one of {sorted(allowed)}")


def validate_rule_document(payload: Any, *, contract_version: str | None = None) -> None:
    """Validate a complete rule document loaded from disk.

    This intentionally validates more strictly than an API update payload:
    bundled source files must be self-contained and correctly typed before a
    loader is allowed to write any part of the catalog to DynamoDB.
    """
    if not isinstance(payload, dict):
        raise ValueError("rule must be a JSON object")

    declared_version = payload.get("contract_version")
    for version in (declared_version, contract_version):
        if version is not None and version not in SUPPORTED_RULE_CONTRACT_VERSIONS:
            raise ValueError(
                f"contract_version must be one of {list(SUPPORTED_RULE_CONTRACT_VERSIONS)}"
            )
    for condition in iter_rule_conditions(payload, include_groups=True):
        op = condition.get("op")
        minimum = CONDITION_MINIMUM_VERSIONS.get(op) if isinstance(op, str) else None
        if minimum and (
            any(
                version < minimum
                for version in (declared_version, contract_version)
                if version is not None
            )
            or (
                op == ARRAY_ANY_IN_LIST_OP and declared_version is None and contract_version is None
            )
        ):
            raise UnsupportedConditionContract(op, minimum)

    if "any_of" in payload:
        raise ValueError("any_of must be a condition operator, not a root field")
    validate_execution_modes(payload)
    _require_nonempty_string(payload.get("rule_id"), "rule_id")
    rule_kind = payload.get("rule_kind")
    if rule_kind not in ALLOWED_RULE_KINDS:
        raise ValueError(f"rule_kind must be one of {sorted(ALLOWED_RULE_KINDS)}")

    if rule_kind == "list":
        values = payload.get("values")
        if not isinstance(values, list) or not values:
            raise ValueError("values must be a non-empty list for rule_kind=list")
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError("values must contain only non-empty strings")
        return

    if "tags" in payload:
        normalize_rule_tags(payload["tags"])

    if not isinstance(payload.get("enabled"), bool):
        raise ValueError("enabled must be boolean")
    if not isinstance(payload.get("notify"), bool):
        raise ValueError("notify must be boolean")

    severity = payload.get("severity")
    if not isinstance(severity, str) or severity.upper() not in ALLOWED_SEVERITIES:
        raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")

    response_module = payload.get("response_module", "")
    if not isinstance(response_module, str):
        raise ValueError("response_module must be a string")
    if response_module and response_module not in ALLOWED_RESPONSE_MODULES:
        raise ValueError(
            f"response_module must be one of {sorted(ALLOWED_RESPONSE_MODULES)} or empty"
        )
    response_actions = payload.get("response_actions", [])
    validate_response_actions(response_actions)
    if response_module and response_actions:
        raise ValueError("response_module and response_actions cannot both be configured")
    has_response = bool(response_module or response_actions)

    if rule_kind == "signal":
        _validate_conditions(payload.get("conditions"), "conditions", require_nonempty=True)
        if has_response and any(
            condition.get("field") == "integration_id"
            or (
                condition.get("field") == "source" and condition.get("value") in {"falco", "custom"}
            )
            for condition in iter_rule_conditions(payload)
        ):
            raise ValueError("AWS response modules are not supported for Falco/custom integrations")
        return

    group_by = _require_nonempty_string(payload.get("group_by"), "group_by")
    group_root = group_by.strip().split(".", 1)[0]
    if group_root not in ALLOWED_FIELD_ROOTS:
        raise ValueError(
            f"group_by root {group_root!r} is not one of {sorted(ALLOWED_FIELD_ROOTS)}"
        )
    threshold = payload.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError("threshold must be an integer")
    if not MIN_THRESHOLD <= threshold <= MAX_THRESHOLD:
        raise ValueError(f"threshold must be between {MIN_THRESHOLD} and {MAX_THRESHOLD}")

    window = payload.get("time_window_seconds")
    if isinstance(window, bool) or not isinstance(window, int):
        raise ValueError("time_window_seconds must be an integer")
    if not MIN_TIME_WINDOW_SECONDS <= window <= MAX_TIME_WINDOW_SECONDS:
        raise ValueError(
            f"time_window_seconds must be between {MIN_TIME_WINDOW_SECONDS} and {MAX_TIME_WINDOW_SECONDS}"
        )
    _validate_conditions(
        payload.get("signal_conditions"),
        "signal_conditions",
        require_nonempty=False,
    )
    if has_response and any(
        condition.get("field") == "integration_id"
        or (condition.get("field") == "source" and condition.get("value") in {"falco", "custom"})
        for condition in iter_rule_conditions(payload)
    ):
        raise ValueError("AWS response modules are not supported for Falco/custom integrations")
