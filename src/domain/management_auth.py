"""Permissions for IAM management entry points, selected by deployment configuration.

API Gateway verifies SigV4 before invoking these functions. Clients never choose
their permissions through JSON fields or forwarded identity headers.
"""

import os

from .rule_schema import iter_rule_conditions

ACCESS_SCOPES = {
    "integration": frozenset({"external_status"}),
    "delivery": frozenset({"read", "delivery"}),
    "observer": frozenset({"read"}),
    "triage": frozenset({"read", "triage"}),
    "operator": frozenset({"read", "rules", "settings", "triage"}),
    "responder": frozenset({"read", "rules", "settings", "responses", "ir_actions", "triage"}),
    "administrator": frozenset(
        {"read", "rules", "settings", "responses", "ir_actions", "triage", "ir_roles"}
    ),
}


def access_mode() -> str:
    return os.environ.get("OPENCDR_MANAGEMENT_ACCESS", "legacy")


def normalize_iam_event(event: dict) -> dict:
    access = access_mode()
    prefix = f"/management/{access}"
    identity = (event.get("requestContext") or {}).get("identity") or {}
    path = event.get("path") or ""
    if (
        access not in ACCESS_SCOPES
        or not identity.get("userArn")
        or not path.startswith(prefix + "/")
    ):
        raise PermissionError("A signed IAM management request is required")
    return {**event, "path": path[len(prefix) :], "rawPath": path[len(prefix) :]}


def armed(rule: dict | None) -> bool:
    return bool(
        isinstance(rule, dict) and (rule.get("response_module") or rule.get("response_actions"))
    )


def response_effects(existing, changes, *, protected=armed):
    """Conservatively classify direct and indirect armed effects in both states.

    Correlations without a provably excluding rule-ID predicate may consume any
    changed signal. Disabling/deleting a dependency still changes armed behavior.
    This is a classifier, not an approval or an execution authorization.
    """
    current = {(r.get("rule_kind"), r.get("rule_id")): r for r in existing}
    after = dict(current)
    affected = set()
    touched = set()
    for change in changes:
        if change["action"] == "unchanged":
            continue
        key = (change["rule_kind"], change["rule_id"])
        touched.add(key)
        previous, proposed = current.get(key), change.get("payload")
        if protected(previous) or protected(proposed):
            affected.add(key)
        if proposed is None:
            after.pop(key, None)
        else:
            after[key] = proposed

    def references(rule, list_ids):
        return any(c.get("list_id") in list_ids for c in iter_rule_conditions(rule))

    def may_consume(rule, signal_id):
        # Signal conditions are ANDed. A supported exact exclusion proves this
        # signal cannot participate; regex/list/negative predicates remain broad.
        for condition in rule.get("signal_conditions") or []:
            if not isinstance(condition, dict) or condition.get("field") != "rule_id":
                continue
            if condition.get("op") == "equals" and isinstance(condition.get("value"), str):
                if condition["value"] != signal_id:
                    return False
            if condition.get("op") == "in" and isinstance(condition.get("value"), list):
                if signal_id not in condition["value"]:
                    return False
        return True

    lists = {identity for kind, identity in touched if kind == "list"}
    for state in (current, after):
        signals = {identity for kind, identity in touched if kind == "signal"}
        signals.update(
            identity
            for (kind, identity), rule in state.items()
            if kind == "signal" and references(rule, lists)
        )
        for key, rule in state.items():
            if not protected(rule):
                continue
            if references(rule, lists) or (
                key[0] == "correlation" and any(may_consume(rule, identity) for identity in signals)
            ):
                affected.add(key)
    return sorted(affected, key=lambda key: tuple(str(v) for v in key))
