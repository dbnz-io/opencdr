"""Versioned management contract and side-effect-free rule evaluation.

This module is deliberately pure: API, CLI, loaders and tests can share the
same contract without creating AWS clients or executing notification/response
pipelines.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

from .correlation_engine import CorrelationEngine, _get_field, parse_correlation_rule
from .detection_engine import rule_outcome
from .evaluation_budget import remaining
from .ocsf_min_parser import build_default_router
from .response_actions import (
    ALLOWED_RESPONSE_TARGET_ROOTS,
    MAX_RESPONSE_ACTIONS,
    RESPONSE_TARGET_CONTRACTS,
)
from .rule_schema import (
    ALLOWED_CONDITION_OPS,
    ALLOWED_FIELD_ROOTS,
    ALLOWED_RESPONSE_MODULES,
    ALLOWED_SEVERITIES,
    ARRAY_ANY_IN_LIST_OP,
    CONDITION_MINIMUM_VERSIONS,
    LIST_CONDITION_OPS,
    MAX_ANY_OF_CONDITIONS,
    MAX_ANY_OF_GROUPS,
    MAX_ARRAY_LIST_BYTES,
    MAX_ARRAY_LIST_ITEMS,
    MAX_CONDITIONS_PER_GROUP,
    MAX_RULE_CONTEXT_EVIDENCE_BYTES,
    MAX_THRESHOLD,
    MAX_TIME_WINDOW_SECONDS,
    MIN_THRESHOLD,
    MIN_TIME_WINDOW_SECONDS,
    SUPPORTED_RULE_CONTRACT_VERSIONS,
    UnsupportedConditionContract,
    iter_rule_conditions,
    validate_rule_document,
)
from .rule_schema import (
    RULE_CONTRACT_VERSION as RULE_CONTRACT_VERSION,
)
from .rule_tags import rule_tag_contract


def rule_contract() -> dict[str, Any]:
    return {
        "contract_version": RULE_CONTRACT_VERSION,
        "supported_contract_versions": list(SUPPORTED_RULE_CONTRACT_VERSIONS),
        "rule_kinds": ["correlation", "signal"],
        "legacy_read_only_rule_kinds": ["list"],
        "tags": rule_tag_contract(),
        "severities": sorted(ALLOWED_SEVERITIES),
        "field_roots": sorted(ALLOWED_FIELD_ROOTS),
        "condition_operators": sorted(ALLOWED_CONDITION_OPS),
        "condition_minimum_contract_versions": dict(CONDITION_MINIMUM_VERSIONS),
        "condition_groups": {
            "operator": "any_of",
            "semantics": "OR of non-nested AND groups",
            "maximum_groups": MAX_ANY_OF_GROUPS,
            "maximum_conditions_per_group": MAX_CONDITIONS_PER_GROUP,
            "maximum_conditions_total": MAX_ANY_OF_CONDITIONS,
        },
        "response_modules": sorted(ALLOWED_RESPONSE_MODULES),
        "response_actions": {
            "maximum": MAX_RESPONSE_ACTIONS,
            "target_field_roots": sorted(ALLOWED_RESPONSE_TARGET_ROOTS),
            "modules": RESPONSE_TARGET_CONTRACTS,
        },
        "bounds": {
            "threshold": {"minimum": MIN_THRESHOLD, "maximum": MAX_THRESHOLD},
            "time_window_seconds": {
                "minimum": MIN_TIME_WINDOW_SECONDS,
                "maximum": MAX_TIME_WINDOW_SECONDS,
            },
        },
        "condition_requirements": {
            "no_value": ["exists", "not_exists", "wildcard"],
            "list_reference": sorted(LIST_CONDITION_OPS),
            "multiple_values": ["in", "not_in"],
            ARRAY_ANY_IN_LIST_OP: {
                "keys": ["op", "field", "item_field", "list_id"],
                "maximum_items": MAX_ARRAY_LIST_ITEMS,
                "maximum_projected_bytes": MAX_ARRAY_LIST_BYTES,
                "maximum_rule_evidence_bytes": MAX_RULE_CONTEXT_EVIDENCE_BYTES,
                "matcher": "exact",
                "value_type": "resource_id",
            },
        },
        "evaluation_modes": ["analysis", "shadow", "production"],
        "response_modes": ["unarmed", "dry-run", "armed"],
    }


def validate_candidate(
    payload: Any, *, available_lists: set[str] | None = None, contract_version: str | None = None
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    try:
        validate_rule_document(payload, contract_version=contract_version)
    except UnsupportedConditionContract as exc:
        code = "operator_requires_" + exc.minimum.rsplit(".", 1)[0].replace(".", "_")
        errors.append({"code": code, "path": "contract_version", "message": str(exc)})
    except ValueError as exc:
        errors.append({"code": "invalid_rule", "path": _error_path(str(exc)), "message": str(exc)})

    if isinstance(payload, dict) and payload.get("rule_kind") == "list":
        errors.append(
            {
                "code": "lists_are_independent",
                "path": "rule_kind",
                "message": "lists must be managed through /lists, not the rule contract",
            }
        )

    if isinstance(payload, dict) and payload.get("rule_kind") != "list":
        references = sorted(
            {
                str(item.get("list_id"))
                for item in iter_rule_conditions(payload)
                if isinstance(item.get("op"), str)
                and item["op"] in LIST_CONDITION_OPS
                and item.get("list_id")
            }
        )
        if available_lists is not None:
            for list_id in references:
                if list_id not in available_lists:
                    errors.append(
                        {
                            "code": "missing_list",
                            "path": "conditions",
                            "message": f"Referenced list {list_id!r} is unavailable",
                        }
                    )
        elif references:
            warnings.append(
                {
                    "code": "unverified_list",
                    "path": "conditions",
                    "message": f"List dependencies were not supplied: {', '.join(references)}",
                }
            )

    return {
        "valid": not errors,
        "contract_version": RULE_CONTRACT_VERSION,
        "errors": errors,
        "warnings": warnings,
    }


def evaluate_candidate(
    payload: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    lists: dict[str, Any] | None = None,
    condition_evidence: list[dict] | None = None,
) -> dict[str, Any]:
    """Evaluate a candidate without notification, response, or persistence."""
    validation = validate_candidate(payload, available_lists=set((lists or {}).keys()))
    if not validation["valid"]:
        return {**validation, "matches": [], "evaluated": 0, "skipped": 0}

    rule = deepcopy(payload)
    # Candidate evaluation is explicit and side-effect free; disabled drafts
    # still need to be testable without first making them runtime-active.
    rule["enabled"] = True
    rule["notify"] = False
    rule.pop("response_module", None)
    rule.pop("response_actions", None)
    rule["evaluation_mode"] = "analysis"
    kind = rule["rule_kind"]
    if kind == "correlation":
        parsed = parse_correlation_rule(rule)
        repo = _SequenceRepository()
        engine = CorrelationEngine(repo=repo)
        correlation_matches: list[dict[str, Any]] = []
        correlation_evidence: list[dict] = []
        for index, signal in enumerate(events):
            remaining()
            candidate_signal = deepcopy(signal)
            candidate_signal.setdefault(
                "timestamp",
                (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=index)).isoformat(),
            )
            repo.signals.append(candidate_signal)
            rows: list[dict] = []
            for alert in engine.correlate(
                new_signal=candidate_signal,
                rules=[rule],
                lists=lists or {},
                now=_parse_candidate_time(candidate_signal["timestamp"]),
                condition_evidence=rows,
            ):
                correlation_matches.append(
                    {
                        "event_index": index,
                        "rule_id": rule["rule_id"],
                        "group_value": alert.get("group_value"),
                        "match_count": alert.get("match_count"),
                    }
                )
            correlation_evidence.extend({**row, "event_index": index} for row in rows)
        if condition_evidence is not None:
            condition_evidence.extend(correlation_evidence)
        return {
            **validation,
            "matches": correlation_matches,
            "evaluated": len(events),
            "skipped": 0,
            "correlation": asdict(parsed) if parsed else None,
            **({"condition_evidence": correlation_evidence} if correlation_evidence else {}),
        }

    router = build_default_router()
    matches: list[dict[str, Any]] = []
    evidence: list[dict] = []
    skipped = 0
    for index, event in enumerate(events):
        remaining()
        normalized = router.parse(event)
        if normalized is None:
            skipped += 1
            continue
        rows = []
        outcome = rule_outcome(normalized, rule, lists, condition_evidence=rows)
        evidence.extend(
            {
                **row,
                "event_index": index,
                "event_id": normalized.event_id,
                "rule_outcome": "unknown"
                if outcome is None
                else "match"
                if outcome
                else "no_match",
            }
            for row in rows
        )
        if outcome is True:
            matches.append(
                {"event_index": index, "event_id": normalized.event_id, "rule_id": rule["rule_id"]}
            )
    if condition_evidence is not None:
        condition_evidence.extend(evidence)
    return {
        **validation,
        "matches": matches,
        "evaluated": len(events) - skipped,
        "skipped": skipped,
        **({"condition_evidence": evidence} if evidence else {}),
    }


def _error_path(message: str) -> str:
    candidate = message.split(" must", 1)[0].split(" is ", 1)[0]
    return candidate if candidate and " " not in candidate else "rule"


def _parse_candidate_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


class _SequenceRepository:
    def __init__(self) -> None:
        self.signals: list[dict[str, Any]] = []

    def query_signals(
        self, *, since: Any, group_by_field: str, group_value: str, limit: int = 200
    ) -> list[dict[str, Any]]:
        return [
            item
            for item in self.signals
            if str(_get_field(item, group_by_field)) == group_value
            and _parse_candidate_time(item["timestamp"]) >= since
        ][-limit:]
