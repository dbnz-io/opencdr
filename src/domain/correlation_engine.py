# src/domain/correlation/correlation_engine.py
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from .detection_engine import (
    context_evidence_fits,
    evaluate_condition,
    evaluate_conditions,
    rule_evidence_budget_diagnostic,
)
from .detection_lists import context_list_identity, referenced_list_versions
from .response_actions import resolve_response_actions
from .rule_schema import RULE_CONTRACT_VERSION

# -------------------------------------------------------------------
# Repository contract (implemented by your infra layer / aws_handler)
# -------------------------------------------------------------------


class SignalsRepository(Protocol):
    """
    Correlation engine depends on an abstract repo so it stays testable and
    independent from DynamoDB specifics.

    You will implement this in infra/ (likely backed by DynamoDB):
      - query_signals(...) should return signals as dicts with at least:
          - timestamp (ISO8601 string)
          - rule_id
          - event_id
          - actor / network / api / etc (whatever you stored as the signal)
    """

    # codeql[py/ineffectual-statement] -- `...` is the standard Protocol
    # method-stub body (PEP 544); this checker doesn't special-case it.
    def query_signals(
        self,
        *,
        since: datetime,
        group_by_field: str,
        group_value: str,
        limit: int = 200,
    ) -> list[dict[str, Any]]: ...


# -------------------------------------------------------------------
# Helpers (shared condition semantics with your detection engine)
# -------------------------------------------------------------------


def _get_field(obj: Any, path: str) -> Any:
    """
    Supports dicts and objects. Example:
      actor.user_name
      network.source_ip
      api.operation
      severity
      rule_id
    """
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
        if cur is None:
            return None
    return cur


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _parse_iso(ts: str) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    # Accept "Z" (Zulu) and standard ISO8601
    t = ts.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(t)
    except Exception:
        return None


def _evaluate_condition(
    signal: dict[str, Any], cond: dict[str, Any], lists: dict[str, Any] | None = None
) -> bool:
    """Use the signal evaluator's operators, list semantics and bounded regex."""
    return evaluate_condition(signal, _normalized_condition(cond), lists=lists)


def _normalized_condition(cond):
    condition = {**cond, "op": (cond.get("op") or "exists").lower()}
    # Preserve the missing-field behavior of the correlation contract.
    condition["field"] = condition.get("field") or ""
    return condition


def _all_conditions_match(
    signal: dict[str, Any], conditions: list[dict[str, Any]], lists: dict[str, Any] | None = None
) -> bool:
    if not conditions:
        return True
    for c in conditions:
        if not _evaluate_condition(signal, c, lists):
            return False
    return True


def _hash_id(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update((p or "").encode("utf-8"))
        h.update(b"|")
    return h.hexdigest()[:32]


# -------------------------------------------------------------------
# Correlation rule model
# -------------------------------------------------------------------


@dataclass(frozen=True)
class CorrelationRule:
    """
    Minimal correlation rule (count-based) for MVP.

    Example:
      {
        "rule_id": "C001_consolelogin_fail_burst",
        "enabled": true,
        "severity": "HIGH",
        "group_by": "actor.user_name",
        "time_window_seconds": 300,
        "threshold": 5,
        "signal_conditions": [
          {"field": "activity_name", "op": "equals", "value": "ConsoleLogin"},
          {"field": "api.error_code", "op": "exists"}
        ],
        "notify": true,
        "response_module": ""
      }
    """

    rule_id: str
    enabled: bool = True
    severity: str = "MEDIUM"
    group_by: str = "actor.user_name"
    time_window_seconds: int = 300
    threshold: int = 5
    signal_conditions: list[dict[str, Any]] = None

    notify: bool = True
    response_module: str = ""
    response_actions: list[dict[str, Any]] | None = None
    playbook: str = ""
    rule_version: int | None = None
    content_fingerprint: str = ""
    release_id: str = ""
    release_version: int | None = None
    response_mode: str = "armed"
    evaluation_mode: str = "production"
    contract_version: str = ""


def parse_correlation_rule(rule: dict[str, Any]) -> CorrelationRule | None:
    if not isinstance(rule, dict):
        return None

    rule_id = rule.get("rule_id")
    if not rule_id or not isinstance(rule_id, str):
        return None

    return CorrelationRule(
        rule_id=rule_id,
        enabled=bool(rule.get("enabled", True)),
        severity=str(rule.get("severity", "MEDIUM")),
        group_by=str(rule.get("group_by", "actor.user_name")),
        time_window_seconds=int(rule.get("time_window_seconds", 300)),
        threshold=int(rule.get("threshold", 5)),
        signal_conditions=list(rule.get("signal_conditions") or []),
        notify=bool(rule.get("notify", True)),
        response_module=str(rule.get("response_module", "") or ""),
        response_actions=list(rule.get("response_actions") or []),
        playbook=str(rule.get("playbook", "") or ""),
        rule_version=rule.get("rule_version") or rule.get("version"),
        content_fingerprint=str(rule.get("content_fingerprint", "") or ""),
        release_id=str(rule.get("release_id", "") or ""),
        release_version=rule.get("release_version"),
        response_mode=str(rule.get("response_mode", "armed")),
        evaluation_mode=str(rule.get("evaluation_mode", "production") or "production"),
        contract_version=str(rule.get("contract_version", "") or ""),
    )


# -------------------------------------------------------------------
# Engine
# -------------------------------------------------------------------


class CorrelationEngine:
    """
    Streaming-friendly correlation:
    - invoked per NEW signal
    - for each rule:
        - if the new signal matches rule's signal_conditions
        - group_value = signal[group_by]
        - fetch recent signals for that group within window
        - count matches; if >= threshold => emit alert
    """

    def __init__(self, *, repo: SignalsRepository) -> None:
        self.repo = repo

    def correlate(
        self,
        *,
        new_signal: dict[str, Any],
        rules: list[dict[str, Any]],
        now: datetime | None = None,
        lists: dict[str, Any] | None = None,
        context_lists: dict[str, Any] | None = None,
        condition_evidence: list[dict] | None = None,
    ) -> list[dict[str, Any]]:
        if (
            new_signal.get("evaluation_mode", "production") != "production"
            or (new_signal.get("provenance") or {}).get("mode") == "analysis"
        ):
            return []
        now = now or datetime.now(UTC)
        alerts: list[dict[str, Any]] = []

        def report(rows, signal, outcome):
            if condition_evidence is not None:
                condition_evidence.extend(
                    {
                        **row,
                        "rule_id": rule.rule_id,
                        "rule_revision": raw_rule.get("rev"),
                        "signal_id": signal.get("detection_id") or signal.get("event_id"),
                        "rule_outcome": outcome,
                    }
                    for row in rows
                )

        for raw_rule in rules:
            rule = parse_correlation_rule(raw_rule)
            if not rule or not rule.enabled:
                continue

            integration = new_signal.get("integration_id")
            if integration:
                # Runtime/custom correlation must explicitly bind the integration
                # and group by a scoped entity, never a host's generic user name.
                if not any(
                    c.get("field") == "integration_id"
                    and c.get("op") == "equals"
                    and c.get("value") == integration
                    for c in rule.signal_conditions
                ):
                    continue
                if rule.group_by != "runtime_entity":
                    continue

            conditions = [_normalized_condition(cond) for cond in rule.signal_conditions]
            trigger_evidence: list[dict] = []
            # Gate 1: does the incoming signal itself match the rule conditions?
            trigger = evaluate_conditions(
                new_signal,
                conditions,
                lists,
                context_lists=context_lists,
                condition_evidence=trigger_evidence,
                array_contract_supported=rule.contract_version == RULE_CONTRACT_VERSION,
            )
            if trigger is not True:
                report(trigger_evidence, new_signal, "unknown" if trigger is None else "no_match")
                continue

            # Determine group value (e.g., actor.user_name)
            group_value = _get_field(new_signal, rule.group_by)
            if group_value is None or (isinstance(group_value, str) and not group_value.strip()):
                report(trigger_evidence, new_signal, "match")
                # If you can't group, you can't correlate safely
                continue

            group_value = str(group_value)

            window_start = now - timedelta(seconds=rule.time_window_seconds)

            # Pull recent signals for this group (repo should query efficiently)
            recent = self.repo.query_signals(
                since=window_start,
                group_by_field=rule.group_by,
                group_value=group_value,
                limit=max(rule.threshold * 5, 100),  # small safety margin
            )

            # Keep only those that match rule conditions (AND)
            matched = []
            context_versions = context_list_identity(trigger_evidence, {})
            unknown_candidate = None
            unknown_count = 0
            for signal in recent:
                if (
                    signal.get("integration_id") != integration
                    or signal.get("evaluation_mode", "production") != "production"
                    or (signal.get("provenance") or {}).get("mode") == "analysis"
                ):
                    continue
                evidence: list[dict] = []
                outcome = evaluate_conditions(
                    signal,
                    conditions,
                    lists,
                    context_lists=context_lists,
                    condition_evidence=evidence,
                    array_contract_supported=rule.contract_version == RULE_CONTRACT_VERSION,
                )
                if outcome is True:
                    matched.append(signal)
                    context_versions.update(context_list_identity(evidence, {}))
                elif outcome is None:
                    unknown_count += 1
                    if unknown_candidate is None:
                        unknown_candidate = (signal, evidence)

            enough_matches = len(matched) >= rule.threshold
            if enough_matches and not context_evidence_fits(trigger_evidence, context_versions):
                report([rule_evidence_budget_diagnostic()], new_signal, "unknown")
                continue

            report(trigger_evidence, new_signal, "match")
            if not enough_matches:
                if (
                    condition_evidence is not None
                    and unknown_candidate is not None
                    and len(matched) + unknown_count >= rule.threshold
                ):
                    signal, evidence = unknown_candidate
                    report(
                        (row for row in evidence if row["state"] == "unknown"), signal, "unknown"
                    )
                continue

            # Build alert
            trigger_time = _parse_iso(str(new_signal.get("timestamp") or "")) or now
            if trigger_time.tzinfo is None:
                trigger_time = trigger_time.replace(tzinfo=UTC)
            alerts.append(
                self._build_alert(
                    rule=rule,
                    now=now,
                    trigger_time=trigger_time,
                    group_value=group_value,
                    matched_signals=matched,
                    lists=lists or {},
                    context_list_versions=context_versions,
                    condition_evidence=trigger_evidence,
                )
            )

        return alerts

    def _build_alert(
        self,
        *,
        rule: CorrelationRule,
        now: datetime,
        trigger_time: datetime,
        group_value: str,
        matched_signals: list[dict[str, Any]],
        lists: dict[str, Any],
        context_list_versions: dict[str, Any] | None = None,
        condition_evidence: list[dict] | None = None,
    ) -> dict[str, Any]:
        # Key the window from the triggering signal's event time, not processing
        # time. A retry on the other side of an aligned wall-clock boundary must
        # retain the same logical identity and be rejected by the conditional
        # alert write.
        bucket = int(
            trigger_time.timestamp() // max(getattr(rule, "time_window_seconds", 300) or 300, 1)
        )
        list_versions = referenced_list_versions(
            {"signal_conditions": rule.signal_conditions}, lists, context_evidence=[]
        )
        context_versions = {
            key: {
                **value,
                **(
                    {"legacy_version": list_versions[key]}
                    if key in list_versions and list_versions[key] != value["version"]
                    else {}
                ),
            }
            for key, value in (context_list_versions or {}).items()
        }
        alert_key = _hash_id(
            str(getattr(rule, "rule_id", "") or ""),
            str(getattr(rule, "group_by", "") or ""),
            str(group_value or ""),
            str(bucket),
            *(
                [json.dumps(context_versions, sort_keys=True, separators=(",", ":"))]
                if context_versions
                else []
            ),
        )

        def _s(d: Any, default: str = "") -> str:
            """Safe stringify (never None)."""
            try:
                if d is None:
                    return default
                return str(d)
            except Exception:
                return default

        def _d(obj: Any) -> dict[str, Any]:
            """Safe dict."""
            return obj if isinstance(obj, dict) else {}

        def _l(obj: Any) -> list[Any]:
            """Safe list."""
            return obj if isinstance(obj, list) else []

        def _signal_snapshot(s_any: Any) -> dict[str, Any]:
            """
            Compact, responder/notifier-friendly snapshot.
            Always safe: missing keys/types won't crash.
            """
            s = _d(s_any)
            network = _d(s.get("network"))
            actor = _d(s.get("actor"))
            api = _d(s.get("api"))
            raw = _d(s.get("raw_event"))
            raw_detail = _d(raw.get("detail"))

            return {
                # IDs / linkage
                "event_id": _s(s.get("event_id")),
                "detection_id": _s(s.get("detection_id")),
                "rule_id": _s(s.get("rule_id")),
                "timestamp": _s(s.get("timestamp")),
                # normalized context
                "source": _s(s.get("source")),
                **(
                    {
                        key: s.get(key, {})
                        for key in (
                            "integration_id",
                            "host",
                            "process",
                            "container",
                            "kubernetes",
                            "finding",
                            "provenance",
                        )
                    }
                    if s.get("integration_id")
                    else {}
                ),
                "severity": _s(s.get("severity")),
                "category": _s(s.get("category")),
                "class_name": _s(s.get("class_name")),
                "activity_name": _s(s.get("activity_name")),
                "cloud_account_id": _s(s.get("cloud_account_id")),
                "cloud_region": _s(s.get("cloud_region")),
                # principal + network + api (trimmed)
                "actor": {
                    "type": _s(actor.get("type")),
                    "user_name": _s(actor.get("user_name")),
                    "user_id": _s(actor.get("user_id")),
                    "account_id": _s(actor.get("account_id")),
                    "arn": _s(actor.get("arn")),
                    "session_arn": _s(actor.get("session_arn")),
                },
                "network": {
                    "source_ip": _s(network.get("source_ip")),
                    "user_agent": _s(network.get("user_agent")),
                },
                "api": {
                    "service": _s(api.get("service")),
                    "operation": _s(api.get("operation")),
                    "region": _s(api.get("region")),
                    "http_status": _s(api.get("http_status")),
                    "error_code": _s(api.get("error_code")),
                    "error_message": _s(api.get("error_message")),
                },
                # resources trimmed (avoid huge payload)
                "resources": _l(s.get("resources"))[:5],
                # minimal raw event hints (optional, but very useful)
                "raw_event_min": {
                    "id": _s(raw.get("id")),
                    "source": _s(raw.get("source")),
                    "detail-type": _s(raw.get("detail-type")),
                    "time": _s(raw.get("time")),
                    "region": _s(raw.get("region")),
                    "account": _s(raw.get("account")),
                    "detail": {
                        "eventSource": _s(raw_detail.get("eventSource")),
                        "eventName": _s(raw_detail.get("eventName")),
                        "eventID": _s(raw_detail.get("eventID")),
                        "requestID": _s(raw_detail.get("requestID")),
                        "sourceIPAddress": _s(raw_detail.get("sourceIPAddress")),
                        "userAgent": _s(raw_detail.get("userAgent")),
                        # keep requestParameters (can be big; if you hit 400KB, trim it)
                        "requestParameters": raw_detail.get("requestParameters", {}),
                        # Response targets such as a newly-created access key
                        # live here.  Keep the object so explicit correlation
                        # action mappings can address it deterministically.
                        "responseElements": raw_detail.get("responseElements", {}),
                    },
                },
            }

        # Pick a "primary" signal: newest by timestamp (ISO strings sort lexicographically)
        primary: dict[str, Any] = {}
        if matched_signals:
            try:
                primary = sorted(
                    [s for s in matched_signals if isinstance(s, dict)],
                    key=lambda x: _s(x.get("timestamp")),
                    reverse=True,
                )[0]
            except Exception:
                primary = _d(matched_signals[0])

        # Lightweight refs (bounded)
        max_refs = 25
        refs: list[dict[str, Any]] = []
        for s_any in matched_signals[:max_refs]:
            s = _d(s_any)
            refs.append(
                {
                    "event_id": _s(s.get("event_id")),
                    "detection_id": _s(s.get("detection_id")),
                    "rule_id": _s(s.get("rule_id")),
                    "timestamp": _s(s.get("timestamp")),
                }
            )

        # Small snapshot list (bounded)
        max_summaries = 10
        summaries = [_signal_snapshot(s) for s in matched_signals[:max_summaries]]

        alert = {
            "alert_id": str(uuid.uuid4()),
            "alert_key": alert_key,
            "timestamp": now.isoformat(),
            "rule_id": _s(getattr(rule, "rule_id", "")),
            "rule_version": getattr(rule, "rule_version", None),
            "content_fingerprint": _s(getattr(rule, "content_fingerprint", "")),
            "release_id": _s(getattr(rule, "release_id", "")),
            "release_version": getattr(rule, "release_version", None),
            "response_mode": rule.response_mode,
            "evaluation_mode": _s(getattr(rule, "evaluation_mode", "production")),
            "contract_version": _s(getattr(rule, "contract_version", "")),
            "severity": _s(getattr(rule, "severity", "UNKNOWN")),
            "notify": bool(getattr(rule, "notify", True)),
            "response_module": _s(getattr(rule, "response_module", "")),
            "response_actions": list(getattr(rule, "response_actions", None) or []),
            "playbook": _s(getattr(rule, "playbook", "")),
            "type": "correlation",
            "group_by": _s(getattr(rule, "group_by", "")),
            "group_value": _s(group_value),
            "time_window_seconds": int(getattr(rule, "time_window_seconds", 300) or 300),
            "threshold": int(getattr(rule, "threshold", 1) or 1),
            "match_count": len(matched_signals),
            "signal_refs": refs,
            "primary_signal": _signal_snapshot(primary),
            "signals_summary": summaries,
        }
        if alert["response_actions"]:
            alert["resolved_response_actions"] = resolve_response_actions(
                alert, alert["response_actions"]
            )
        list_versions.update({key: value["version"] for key, value in context_versions.items()})
        if list_versions:
            alert["list_versions"] = list_versions
        if context_versions:
            alert["context_list_versions"] = context_versions
        if condition_evidence:
            alert["condition_evidence"] = condition_evidence
        from .execution_policy import apply_execution_policy

        return apply_execution_policy(alert)
