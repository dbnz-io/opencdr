"""Authorize one exact, response-free change to the original Core rule catalog."""

import os

from ..management.approval_contract import require
from ..management.case_contract import CaseError, identifier
from ..management.case_store import Cases, digest, wire
from . import (
    configuration_ownership,
    detection_packages,
    notification_authority,
    reviewed_mutations,
)


def _validate(data, operation, rows):
    from . import api

    require(
        isinstance(operation, dict)
        and set(operation) == {"kind", "changes"}
        and operation["kind"] == "package.apply"
        and isinstance(operation["changes"], list)
        and 1 <= len(operation["changes"]) <= 50,
        "invalid_rule_change",
    )
    known = {r["rule_id"]: detection_packages._document(r) for r in data["rules"]}
    current = {(r["rule_kind"], r["rule_id"]): r for r in rows}
    require(current, "use_initial_package_setup", 409)
    seen = set()
    for change in operation["changes"]:
        require(
            isinstance(change, dict)
            and set(change) == {"id", "action", "resource", "rule_kind", "document", "expected_rev"}
            and change["action"] == "put"
            and change["resource"] == "rule"
            and change["rule_kind"] == "signal"
            and type(change["expected_rev"]) is int
            and isinstance(change["id"], str)
            and change["id"] in known
            and change["id"] not in seen,
            "invalid_rule_change",
        )
        key = change["id"]
        seen.add(key)
        previous = current.get(("signal", key))
        require(
            int((previous or {}).get("rev", 0)) == change["expected_rev"],
            "rule_revision_changed",
            409,
        )
        desired = change["document"]
        require(
            isinstance(desired, dict)
            and type(desired.get("notify")) is bool
            and type(desired.get("enabled")) is bool,
            "invalid_rule_change",
        )
        # Accept only the installed, reviewed signal and its two Boolean switches.
        # Never replace a user-authored rule that happens to have a packaged ID.
        canonical = api._normalize_rule_payload(known[key], force_rule_id=key)

        def base(rule):
            return {
                k: v
                for k, v in rule.items()
                if k not in detection_packages.AUDIT_FIELDS | {"enabled", "notify"}
            }

        require(
            not (set(desired) & detection_packages.AUDIT_FIELDS)
            and digest(base(desired)) in {digest(base(known[key])), digest(base(canonical))}
            and (not previous or digest(base(previous)) == digest(base(canonical))),
            "rule_change_requires_owner",
            403,
        )


def setup(data, body, query, owner, actor):
    from . import api

    require(
        not query
        and isinstance(body, dict)
        and set(body) == {"operation", "request_id", "expected_rev"}
        and type(body["expected_rev"]) is int
        and body["expected_rev"] > 0,
        "invalid_rule_change",
    )
    identifier(body["request_id"])
    require(
        actor.startswith(f"aws:{owner['account_id']}:"),
        "rule_change_requires_local_administrator",
        403,
    )
    scope = ":".join(owner[key] for key in ("account_id", "home_region", "stage"))
    table = os.getenv("CASE_TABLE_NAME")
    require(bool(table), "review_capability_unavailable", 503)
    store = Cases(reviewed_mutations.client(), table, None, "", actor, [], None)
    key = {
        "pk": "DETECTION_PACKAGE_SETUP#" + digest(scope) + "#" + digest(actor),
        "sk": body["request_id"],
    }
    request_hash = digest(body)

    def replay():
        prior = store.get(**key)
        if prior is None:
            return None
        require(prior["request_sha256"] == request_hash, "rule_change_request_conflict", 409)
        return {**prior["result"], "idempotent": True}

    previous = replay()
    if previous is not None:
        return 200, previous
    authority = notification_authority.current(store, scope, actor)
    mode, row, grant = authority
    require(
        mode in {"package-only", "notification-only"}
        and detection_packages.PACKAGE_CONTENT_PIN in grant
        and row["rev"] == body["expected_rev"],
        "rule_change_requires_owner",
        403,
    )
    require(configuration_ownership.current()[1] is None, "rule_change_requires_owner", 403)
    rows, generation = detection_packages._stable_rules()
    operation = body["operation"]
    _validate(data, operation, rows)
    prepared = reviewed_mutations.prepare(owner, operation, actor)
    dependencies = prepared["material"]["dependencies"]
    require(
        prepared["plan"]["response_required"] is False
        and dependencies["generation"] == generation
        and generation != "initial",
        "rule_change_requires_owner",
        409,
    )
    change = {
        "rule_change_content_sha256": digest(operation),
        "rule_change_dependencies_sha256": digest(dependencies),
    }
    _, new_grant, actions = notification_authority.extend(
        store, scope, actor, authority, rule_change=change
    )
    result = {
        "actor": actor,
        "content_sha256": digest(operation),
        "revision": new_grant["revision"],
        "expires_at": new_grant["rule_change_expires_at"],
        "request_id": body["request_id"],
    }
    rule_table = api.detection_rules_table.name
    actions.extend(
        [
            store.put({**key, "request_sha256": request_hash, "result": result}),
            {
                "ConditionCheck": {
                    "TableName": rule_table,
                    "Key": wire(configuration_ownership.KEY),
                    **configuration_ownership.guard(None),
                }
            },
            {
                "ConditionCheck": {
                    "TableName": rule_table,
                    "Key": wire({"rule_kind": "_meta", "rule_id": "management"}),
                    "ConditionExpression": "generation = :prior AND (attribute_not_exists(inflight) OR size(inflight) = :zero)",
                    "ExpressionAttributeValues": wire({":prior": generation, ":zero": 0}),
                }
            },
        ]
    )
    try:
        store.transact(actions)
    except CaseError:
        previous = replay()
        if previous is not None:
            return 200, previous
        raise
    return 200, {**result, "idempotent": False}
