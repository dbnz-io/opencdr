from __future__ import annotations

import json
import logging
import math
import os
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from time import monotonic
from typing import Any

import regex

from .detection_lists import (
    MAX_LIST_VALUE_LENGTH,
    MAX_LIST_VALUES,
    context_list_identity,
    list_matches,
    referenced_list_versions,
)
from .evaluation_budget import remaining
from .ocsf_min_parser import NormalizedEvent
from .response_actions import resolve_response_actions
from .rule_schema import ARRAY_ANY_IN_LIST_OP, MAX_RULE_CONTEXT_EVIDENCE_BYTES

# Pure domain logic deliberately has no dependency on src/infra/ (no Logger
# instance threaded through get_field/evaluate_condition/rule_matches/
# run_detection). Stdlib logging reaches CloudWatch automatically under
# Lambda's default logging config without that coupling.
_log = logging.getLogger(__name__)

# ReDoS protection for rule-supplied `matches`/`not_matches` patterns.
#
# The processor evaluates every event against every enabled rule, so a single
# catastrophic-backtracking pattern (e.g. authored by an attacker who wants a
# customer blind) can stall detection account-wide. The `regex` module has a
# more backtracking-resistant engine than stdlib `re` AND accepts a per-call
# `timeout=`, which raises TimeoutError rather than hanging -- the hard bound.
# A subject-length cap is cheap defense-in-depth. On timeout / oversized input
# / invalid pattern the match is treated as "could not evaluate" -> the
# condition is not satisfied (no spurious detection), mirroring the prior
# re.error behaviour. Tunable per deployment without a code change.
_REGEX_TIMEOUT_SECONDS = float(os.getenv("REGEX_EVAL_TIMEOUT_SECONDS", "1.0"))
_REGEX_MAX_SUBJECT_LEN = int(os.getenv("REGEX_MAX_SUBJECT_LEN", "100000"))
_ARRAY_LIST_EVALUATION_SECONDS = 0.05


def _bounded_regex_search(pattern: str, subject: str, field, op) -> bool | None:
    """Return True/False for a match, or None if the pattern could not be
    safely evaluated (oversized subject, timeout, or invalid pattern).

    Never raises and never hangs -- the timeout bounds wall-time regardless of
    how pathological the pattern is.
    """
    if len(subject) > _REGEX_MAX_SUBJECT_LEN:
        _log.warning(
            "detection_engine: subject too long (%d > %d) for op=%s field=%r -- skipping regex",
            len(subject),
            _REGEX_MAX_SUBJECT_LEN,
            op,
            field,
        )
        return None
    try:
        return regex.search(pattern, subject, timeout=remaining(_REGEX_TIMEOUT_SECONDS)) is not None
    except TimeoutError:
        if remaining() is not None:
            raise
        _log.warning(
            "detection_engine: regex timed out after %ss for op=%s field=%r value=%r -- "
            "treating as no-match (possible ReDoS pattern)",
            _REGEX_TIMEOUT_SECONDS,
            op,
            field,
            pattern,
        )
        return None
    except (regex.error, TypeError) as exc:
        _log.warning(
            "detection_engine: regex failed for op=%s field=%r value=%r: %s",
            op,
            field,
            pattern,
            exc,
        )
        return None


# ----------------------------
# Field Resolver
# ----------------------------


def get_field(obj: Any, path: str):
    """
    Supports:
      actor.user_name
      network.source_ip
      api.operation

    Security: dotted paths are resolved by dict lookup where the current value
    is a dict, and by getattr otherwise. A real event field never starts with
    an underscore, so a path segment like "__class__"/"__globals__" is not a
    field lookup -- it is an attempt to walk out of the event object into
    Python internals (turning "can author a rule" into a memory-read
    primitive). Underscore-prefixed segments are refused on the getattr path
    and the field resolves to None. Dict-key access is left untouched (it
    cannot reach code objects), so arbitrary `raw_event.*` keys still work.
    """

    cur = obj

    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            if part.startswith("_"):
                _log.warning(
                    "detection_engine: refusing disallowed field segment %r in path %r "
                    "(underscore-prefixed attribute access is not permitted)",
                    part,
                    path,
                )
                return None
            cur = getattr(cur, part, None)

        if cur is None:
            return None

    return cur


# ----------------------------
# Condition Engine
# ----------------------------


def _strict_scalar_equal(left: Any, right: Any) -> bool:
    """Compare JSON/DynamoDB scalar values without bool/number coercion."""
    scalar_types = (str, bool, int, float, Decimal)
    if type(left) not in scalar_types or type(right) not in scalar_types:
        return False
    for value in (left, right):
        if type(value) is float and not math.isfinite(value):
            return False
        if isinstance(value, Decimal) and not value.is_finite():
            return False
    if type(left) is type(right):
        return left == right
    if type(left) is bool or type(right) is bool:
        return False
    if isinstance(left, (int, float, Decimal)) and isinstance(right, (int, float, Decimal)):
        return Decimal(str(left)) == Decimal(str(right))
    return False


def _array_list_evidence(event, cond, lists, context_lists, array_contract_supported):
    from .rule_schema import (
        MAX_ARRAY_LIST_BYTES,
        MAX_ARRAY_LIST_ITEMS,
        validate_array_list_condition,
    )

    row: dict[str, Any] = {
        "op": ARRAY_ANY_IN_LIST_OP,
        "state": "unknown",
        "matched_items": [],
    }
    for key in ("field", "item_field", "list_id"):
        value = cond.get(key)
        if isinstance(value, str) and len(value) <= 512:
            row[key] = value
    if not array_contract_supported:
        return {**row, "reason": "operator_contract_unavailable"}
    try:
        validate_array_list_condition(cond, "condition")
    except ValueError:
        return {**row, "reason": "invalid_condition"}
    observed = vars(event) if isinstance(event, NormalizedEvent) else event
    for segment in cond["field"].split("."):
        if not isinstance(observed, dict):
            return {**row, "reason": "collection_malformed"}
        if segment not in observed:
            return {**row, "reason": "collection_missing"}
        observed = observed[segment]
    if not isinstance(observed, list):
        return {**row, "reason": "collection_malformed"}
    if not observed:
        return {**row, "reason": "collection_empty"}
    if len(observed) > MAX_ARRAY_LIST_ITEMS:
        return {**row, "reason": "collection_too_large"}

    snapshot = (context_lists if context_lists is not None else lists or {}).get(cond["list_id"])
    if snapshot is None:
        return {**row, "reason": "list_unavailable"}
    if (
        not isinstance(snapshot, dict)
        or snapshot.get("matcher") != "exact"
        or snapshot.get("value_type") != "resource_id"
        or type(snapshot.get("version")) is not int
        or snapshot["version"] < 1
        or not isinstance(snapshot.get("values"), list)
        or not 1 <= len(snapshot["values"]) <= MAX_LIST_VALUES
    ):
        return {**row, "reason": "invalid_list_snapshot"}

    row["list_version"] = snapshot["version"]
    version_id = snapshot.get("version_id") if context_lists is not None else None
    if isinstance(version_id, str) and version_id.strip() and len(version_id) <= 128:
        row["list_version_id"] = version_id
    deadline = monotonic() + _ARRAY_LIST_EVALUATION_SECONDS

    def check_budget():
        remaining()
        if monotonic() >= deadline:
            raise TimeoutError

    def resource_id(value):
        return type(value) is str and len(value) <= MAX_LIST_VALUE_LENGTH and bool(value.strip())

    malformed = False
    try:
        check_budget()
        # Only the trusted runtime context loader may supply a prevalidated index.
        index = snapshot.get("value_index") if context_lists is not None else None
        if not isinstance(index, frozenset) or len(index) != len(snapshot["values"]):
            index = set()
            for value in snapshot["values"]:
                check_budget()
                if not resource_id(value):
                    return {**row, "reason": "invalid_list_snapshot"}
                index.add(value)
        matched = set()
        projected_bytes = 2  # JSON array delimiters.
        for item in observed:
            check_budget()
            value = item.get(cond["item_field"]) if isinstance(item, dict) else None
            if not resource_id(value):
                malformed = True
                continue
            try:
                projected_bytes += len(json.dumps(value, ensure_ascii=False).encode("utf-8")) + 1
            except UnicodeEncodeError:
                malformed = True
                continue
            if projected_bytes > MAX_ARRAY_LIST_BYTES:
                return {**row, "reason": "collection_bytes_exceeded"}
            if value in index and value not in matched:
                matched.add(value)
                row["matched_items"].append(value)
        check_budget()
    except TimeoutError:
        return {**row, "reason": "budget_exceeded"}
    if malformed:
        return {**row, "reason": "collection_member_malformed"}
    row["state"] = "match" if row["matched_items"] else "no_match"
    return row


def evaluate_condition(
    event: NormalizedEvent | dict[str, Any],
    cond: dict,
    lists: dict[str, Any] | None = None,
    *,
    context_lists: dict[str, Any] | None = None,
    condition_evidence: list[dict] | None = None,
) -> bool:
    return (
        evaluate_conditions(
            event,
            (cond,),
            lists,
            context_lists=context_lists,
            condition_evidence=condition_evidence,
        )
        is True
    )


def rule_evidence_budget_diagnostic() -> dict[str, Any]:
    return {
        "op": ARRAY_ANY_IN_LIST_OP,
        "state": "unknown",
        "reason": "rule_evidence_budget_exceeded",
        "matched_items": [],
    }


def context_evidence_fits(rows: list[dict], versions: dict[str, Any]) -> bool:
    if not rows and not versions:
        return True
    payload = {"condition_evidence": rows, "context_list_versions": versions}
    # Default JSON encoding emits ASCII and matches the outbox's escaping.
    size = 0
    for chunk in json.JSONEncoder().iterencode(payload):
        size += len(chunk)
        if size > MAX_RULE_CONTEXT_EVIDENCE_BYTES:
            return False
    return True


class _RuleEvidenceBudgetExceeded(Exception):
    pass


class _RuleEvidence:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.size = 2  # JSON array brackets.

    def append(self, row: dict) -> None:
        self.size += len(json.dumps(row)) + (2 if self.rows else 0)
        if self.size > MAX_RULE_CONTEXT_EVIDENCE_BYTES:
            raise _RuleEvidenceBudgetExceeded
        self.rows.append(row)


def _condition_result(
    event, cond, lists, context_lists, evidence, array_contract_supported
) -> bool | None:
    from .rule_schema import (
        MAX_ANY_OF_CONDITIONS,
        MAX_ANY_OF_GROUPS,
        MAX_CONDITIONS_PER_GROUP,
    )

    op = cond.get("op")
    if op == ARRAY_ANY_IN_LIST_OP:
        row = _array_list_evidence(event, cond, lists, context_lists, array_contract_supported)
        evidence.append(row)
        return None if row["state"] == "unknown" else row["state"] == "match"
    if op != "any_of":
        return _evaluate_scalar_condition(event, cond, lists)

    remaining()
    groups = cond.get("value")
    if not isinstance(groups, list) or not groups or len(groups) > MAX_ANY_OF_GROUPS:
        return False
    total = 0
    for group in groups:
        if (
            not isinstance(group, list)
            or not group
            or len(group) > MAX_CONDITIONS_PER_GROUP
            or any(not isinstance(item, dict) or item.get("op") == "any_of" for item in group)
        ):
            return False
        total += len(group)
        if total > MAX_ANY_OF_CONDITIONS:
            return False
    incomplete = False
    for group in groups:
        outcome = _conditions_result(
            event, group, lists, context_lists, evidence, array_contract_supported
        )
        if outcome is True:
            return True
        incomplete = incomplete or outcome is None
    return None if incomplete else False


def evaluate_conditions(
    event,
    conditions,
    lists=None,
    *,
    context_lists=None,
    condition_evidence=None,
    array_contract_supported=True,
):
    """Evaluate an AND group. None means a condition could not be established."""
    evidence = _RuleEvidence()
    try:
        outcome = _conditions_result(
            event, conditions, lists, context_lists, evidence, array_contract_supported
        )
        rows = evidence.rows
        if not context_evidence_fits(rows, context_list_identity(rows, {})):
            raise _RuleEvidenceBudgetExceeded
    except _RuleEvidenceBudgetExceeded:
        outcome = None
        rows = [rule_evidence_budget_diagnostic()]
    if condition_evidence is not None:
        condition_evidence.extend(rows)
    return outcome


def _conditions_result(event, conditions, lists, context_lists, evidence, array_contract_supported):
    incomplete = False
    for cond in conditions:
        outcome = _condition_result(
            event, cond, lists, context_lists, evidence, array_contract_supported
        )
        if outcome is False:
            return False
        incomplete = incomplete or outcome is None
    return None if incomplete else True


def _evaluate_scalar_condition(
    event: NormalizedEvent | dict[str, Any], cond: dict, lists: dict[str, Any] | None = None
) -> bool:
    remaining()
    field = cond.get("field")
    op = cond.get("op", "exists")
    value = cond.get("value")

    if op == "wildcard":
        return True

    observed = get_field(event, field)

    if op == "exists":
        return observed is not None

    if op == "not_exists":
        return observed is None

    if observed is None:
        return False

    if op == "boolean_equals":
        return type(observed) is bool and type(value) is bool and observed is value

    if op == "array_contains":
        if not isinstance(observed, list):
            return False
        return any(_strict_scalar_equal(item, value) for item in observed)

    observed = str(observed)

    if op == "equals":
        return observed == str(value)

    if op == "not_equals":
        return observed != str(value)

    def _as_list(v: Any) -> list[Any]:
        if v is None:
            return []
        if isinstance(v, list):
            return v
        return [v]

    if op == "in":
        return observed in [str(x) for x in _as_list(value)]
    if op == "not_in":
        return observed not in [str(x) for x in _as_list(value)]

    if op == "in_list":
        list_id = cond.get("list_id", "")
        snapshot = (lists or {}).get(list_id)
        return snapshot is not None and list_matches(observed, snapshot)

    if op == "not_in_list":
        list_id = cond.get("list_id", "")
        snapshot = (lists or {}).get(list_id)
        return snapshot is not None and not list_matches(observed, snapshot)

    if op == "contains":
        return str(value) in observed

    if op == "not_contains":
        return str(value) not in observed

    if op == "prefix":
        return observed.startswith(str(value))

    if op == "not_prefix":
        return not observed.startswith(str(value))

    if op == "suffix":
        return observed.endswith(str(value))

    if op == "not_suffix":
        return not observed.endswith(str(value))

    if op == "matches":
        # None (could-not-evaluate) -> condition not satisfied.
        return _bounded_regex_search(value, observed, field, op) is True

    if op == "not_matches":
        # None (could-not-evaluate) -> condition not satisfied (no spurious fire).
        return _bounded_regex_search(value, observed, field, op) is False

    _log.warning(
        "detection_engine: unknown condition operator op=%r field=%r -- treating as no-match",
        op,
        field,
    )
    return False


def rule_outcome(event, rule, lists=None, *, context_lists=None, condition_evidence=None):
    from .rule_schema import RULE_CONTRACT_VERSION

    conditions = rule.get("conditions", [])
    if not isinstance(conditions, list) or not conditions:
        return False
    if any(not isinstance(cond, dict) for cond in conditions):
        return False
    # evaluate_condition bounds and fails closed on malformed any_of groups,
    # including legacy stored documents that bypass current schema validation.
    return evaluate_conditions(
        event,
        conditions,
        lists,
        context_lists=context_lists,
        condition_evidence=condition_evidence,
        array_contract_supported=rule.get("contract_version") == RULE_CONTRACT_VERSION,
    )


def rule_matches(event: NormalizedEvent, rule: dict, lists: dict[str, Any] | None = None) -> bool:
    return rule_outcome(event, rule, lists) is True


# ----------------------------
# Detection Builder
# ----------------------------


def build_detection_event(
    normalized_event: NormalizedEvent,
    rule: dict,
    *,
    list_versions: list | dict | None = None,
    context_list_versions: dict[str, Any] | None = None,
) -> dict:

    now = datetime.now(UTC).isoformat()
    from .rule_release import canonical

    def number(value):
        if isinstance(value, Decimal):
            return int(value) if value == value.to_integral_value() else float(value)
        raise TypeError(f"Unsupported detection identity value: {type(value).__name__}")

    # EventBridge can retry an event after any downstream enqueue/commit. The
    # logical match identity must survive that retry and still distinguish two
    # rules (or versions/dependencies) matching the same source event. GuardDuty
    # finding updates share a finding ID, so source time is part of the identity.
    identity = json.dumps(
        {
            "contract": "opencdr.detection-id/1",
            "event": [
                normalized_event.source,
                normalized_event.cloud_account_id,
                normalized_event.cloud_region,
                normalized_event.event_id,
                normalized_event.time,
                normalized_event.integration_id,
            ],
            "rule": canonical(rule),
            "rule_revision": rule.get("rev"),
            "list_versions": list_versions or {},
            **({"context_lists": context_list_versions} if context_list_versions else {}),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=number,
    )

    severity = rule.get("severity", "LOW")

    detection = {
        # Required for DynamoDB signal table
        "detection_id": str(uuid.uuid5(uuid.NAMESPACE_URL, identity)),
        "identity_version": "opencdr.detection-id/1",
        "timestamp": now,
        "event_time": normalized_event.time,
        "severity": severity,
        "rule_id": rule.get("rule_id"),
        "rule_revision": rule.get("rev"),
        "rule_version": rule.get("rule_version") or rule.get("version"),
        "content_fingerprint": rule.get("content_fingerprint"),
        "release_id": rule.get("release_id"),
        "release_version": rule.get("release_version"),
        "evaluation_mode": rule.get("evaluation_mode", "production"),
        "response_mode": rule.get("response_mode", "armed"),
        "contract_version": rule.get("contract_version"),
        "notify": rule.get("notify", True),
        "response_module": rule.get("response_module"),
        "response_actions": rule.get("response_actions", []),
        "playbook": rule.get("playbook"),
        # normalized event context
        "event_id": normalized_event.event_id,
        "activity_name": normalized_event.activity_name,
        "category": normalized_event.category,
        "class_name": normalized_event.class_name,
        "source": normalized_event.source,
        "actor": normalized_event.actor.__dict__,
        "network": normalized_event.network.__dict__,
        "api": normalized_event.api.__dict__,
        "resources": [r.__dict__ for r in normalized_event.resources],
        "cloud_account_id": normalized_event.cloud_account_id,
        "cloud_region": normalized_event.cloud_region,
        "gd_resource_type": normalized_event.gd_resource_type,
        "raw_event": normalized_event.raw_event,
    }

    if normalized_event.integration_id:
        from .ingestion import CONTEXT_FIELDS
        from .ingestion import identity as ingestion_identity

        detection.update({key: getattr(normalized_event, key) for key in CONTEXT_FIELDS})
        entity = (
            normalized_event.container.get("id")
            or normalized_event.host.get("id")
            or normalized_event.host.get("name")
        )
        if entity:
            detection["runtime_entity"] = (
                normalized_event.integration_id
                + ":"
                + ingestion_identity(normalized_event.host.get("name"), entity)
            )
        detection.update(
            integration_id=normalized_event.integration_id,
            provenance=normalized_event.provenance,
            event_time=normalized_event.time,
            cloud_provider=normalized_event.cloud_provider,
            response_module=None,
            response_actions=[],
            playbook=None,
        )

    # Denormalized mirror of actor.user_name for gsi_signal_actor_user_name
    # (serverless.yml) -- GSI keys must be top-level scalars, not nested
    # inside a map. Only set when present so the GSI stays sparse: a signal
    # with no actor.user_name simply doesn't appear in it, same as it
    # couldn't be grouped by that field for correlation anyway.
    if normalized_event.actor.user_name:
        detection["actor_user_name"] = normalized_event.actor.user_name

    if detection.get("response_actions"):
        detection["resolved_response_actions"] = resolve_response_actions(
            detection, detection["response_actions"]
        )

    from .execution_policy import apply_execution_policy

    return apply_execution_policy(detection)


# ----------------------------
# Detection Pipeline
# ----------------------------


def run_detection(
    normalized_event: NormalizedEvent,
    rules: list[dict],
    lists: dict[str, Any] | None = None,
    *,
    context_lists: dict[str, Any] | None = None,
    condition_evidence: list[dict] | None = None,
) -> list[dict]:

    detections: list[dict] = []

    for rule in rules:
        if not rule.get("enabled", True):
            continue

        rows: list[dict] = []
        outcome = rule_outcome(
            normalized_event, rule, lists, context_lists=context_lists, condition_evidence=rows
        )
        if condition_evidence is not None:
            condition_evidence.extend(
                {
                    **row,
                    "rule_id": rule.get("rule_id"),
                    "rule_revision": rule.get("rev"),
                    "rule_outcome": "unknown"
                    if outcome is None
                    else "match"
                    if outcome
                    else "no_match",
                }
                for row in rows
            )
        if outcome is not True:
            continue

        legacy_versions = referenced_list_versions(rule, lists or {}, context_evidence=[])
        context_versions = context_list_identity(rows, legacy_versions)
        list_versions = {
            **legacy_versions,
            **{key: value["version"] for key, value in context_versions.items()},
        }
        detection = build_detection_event(
            normalized_event,
            rule,
            list_versions=list_versions,
            context_list_versions=context_versions,
        )
        if list_versions:
            detection["list_versions"] = list_versions
        if context_versions:
            detection["context_list_versions"] = context_versions
        if rows:
            detection["condition_evidence"] = rows
        detections.append(detection)

    return detections
