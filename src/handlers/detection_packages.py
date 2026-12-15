"""Expose embedded startup detection packages through Core's native review system."""

import hashlib
import json
import os
import re
import time
from functools import cache
from pathlib import Path

from ..domain.management_auth import access_mode, armed
from ..domain.rule_schema import (
    LIST_CONDITION_OPS,
    SUPPORTED_RULE_CONTRACT_VERSIONS,
    iter_rule_conditions,
    validate_rule_document,
)
from ..management.approval_contract import policy as review_policy
from ..management.approval_contract import require, text
from ..management.case_contract import CaseError, iam_principal, identifier
from ..management.case_store import Cases, digest, wire
from ..management.delegation import CURRENT
from .detection_package_authority import PACKAGE_CONTENT_PIN

SCHEMA = "opencdr.detection-packages/v1"
CATALOG = Path(__file__).resolve().parents[1] / "domain" / "detection_packages.json"
CATALOG_ERROR = "detection_package_catalog_invalid"
PACKAGE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
HASH = re.compile(r"[a-f0-9]{64}")
AUDIT_FIELDS = {"rev", "created_by", "updated_by", "updated_at", "timestamp"}
SETUP_LIFETIME_SECONDS = 1800


def _hash(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate detection package field")
    return result


def _document(entry):
    raw = entry["source_json"]
    rule = json.loads(raw, object_pairs_hook=_unique_pairs)
    require(isinstance(rule, dict), CATALOG_ERROR, 503)
    # The pinned source retains its original attribution. Only the owner
    # executor may set the stored record's created_by actor.
    rule.pop("created_by", None)
    validate_rule_document(rule)
    require(
        rule["rule_id"] == entry["rule_id"]
        and rule["rule_kind"] == "signal"
        and not armed(rule)
        and not any(
            condition.get("op") in LIST_CONDITION_OPS for condition in iter_rule_conditions(rule)
        )
        and not (AUDIT_FIELDS & rule.keys()),
        CATALOG_ERROR,
        503,
    )
    return rule


@cache
def catalog():
    """Read the immutable runtime asset. Older packages may ship without it."""
    try:
        with CATALOG.open("rb") as file:
            raw = file.read(1_000_001)
    except FileNotFoundError:
        return {"catalog": {}, "profiles": [], "rules": []}
    except OSError:
        raise CaseError(CATALOG_ERROR, 503) from None
    try:
        require(len(raw) <= 1_000_000, CATALOG_ERROR, 503)
        data = json.loads(raw, object_pairs_hook=_unique_pairs)
        require(
            isinstance(data, dict)
            and data.get("schema") == SCHEMA
            and _hash(data.get("sha256"))
            and digest({key: value for key, value in data.items() if key != "sha256"})
            == data["sha256"],
            CATALOG_ERROR,
            503,
        )
        pins, profiles, rules = (data[key] for key in ("catalog", "profiles", "rules"))
        require(
            isinstance(pins, dict)
            and pins.get("minimum_rule_contract") in SUPPORTED_RULE_CONTRACT_VERSIONS
            and isinstance(profiles, list)
            and 1 <= len(profiles) <= 16
            and isinstance(rules, list)
            and 1 <= len(rules) <= 50,
            CATALOG_ERROR,
            503,
        )
        rule_ids, profile_ids = set(), set()
        for entry in rules:
            rule = _document(entry)
            require(
                rule["rule_id"] not in rule_ids
                and entry.get("source_sha256")
                == hashlib.sha256(entry["source_json"].encode()).hexdigest()
                and entry.get("native_document_sha256") == digest(rule)
                and entry.get("document", rule) == rule,
                CATALOG_ERROR,
                503,
            )
            rule_ids.add(rule["rule_id"])
        for profile in profiles:
            name, selected = profile["id"], profile["rule_ids"]
            require(
                isinstance(name, str)
                and PACKAGE_ID.fullmatch(name)
                and name not in profile_ids
                and isinstance(profile.get("title"), str)
                and 1 <= len(profile["title"]) <= 120
                and isinstance(profile.get("version"), str)
                and 1 <= len(profile["version"]) <= 128
                and _hash(profile.get("sha256"))
                and isinstance(selected, list)
                and type(profile.get("rule_count")) is int
                and 1 <= len(selected) == profile["rule_count"] <= 50
                and len(set(selected)) == len(selected)
                and set(selected) <= rule_ids,
                CATALOG_ERROR,
                503,
            )
            profile_ids.add(name)
        return data
    except (OSError, TypeError, KeyError, ValueError, AttributeError, RecursionError):
        raise CaseError(CATALOG_ERROR, 503) from None


def _review_documents(data, profile):
    source = {entry["rule_id"]: entry for entry in data["rules"]}
    return [_document(source[name]) for name in profile["rule_ids"]]


def _stable_rules():
    from . import api

    before = api._configuration_status()
    require(
        before.get("supported") and not before.get("writing"),
        "detection_package_readback_unstable",
        409,
    )
    try:
        rows = api._all_stored_rules(max_items=90)
    except ValueError:
        raise CaseError("detection_package_readback_unavailable", 409) from None
    after = api._configuration_status()
    require(
        after.get("supported")
        and not after.get("writing")
        and after.get("generation") == before.get("generation"),
        "detection_package_readback_unstable",
        409,
    )
    return rows, before["generation"]


def _review_setup(owner, actor=None):
    """Report whether native review setup exists without changing policy or grants."""
    from .reviewed_mutations import client

    table = os.getenv("CASE_TABLE_NAME")
    if not table:
        return "unavailable"
    scope = ":".join(owner[key] for key in ("account_id", "home_region", "stage"))
    reader = Cases(client(), table, None, "", "", [], None)
    if actor:
        from .notification_authority import current

        mode, _, grant = current(reader, scope, actor)
        if mode == "notification-only" and PACKAGE_CONTENT_PIN not in grant:
            return mode
    policy = reader.get("REVIEW_POLICY", scope)
    grants = reader.get("REVIEW_GRANT#" + digest(scope), "EPOCH")
    if policy is None and grants is None:
        return "empty"
    return "configured" if policy is not None and grants is not None else "incomplete"


def _rule_digest(rule):
    return digest({key: value for key, value in rule.items() if key not in AUDIT_FIELDS})


def _inventory(data):
    from . import api

    if not data["profiles"]:
        return []
    rows, _ = _stable_rules()
    current = {(row["rule_kind"], row["rule_id"]): _rule_digest(row) for row in rows}
    packages = []
    for profile in data["profiles"]:
        rules = _review_documents(data, profile)
        state = "available"
        if current:
            expected = {}
            for rule in rules:
                desired = api._normalize_rule_payload(rule, force_rule_id=rule["rule_id"])
                expected[("signal", rule["rule_id"])] = _rule_digest(desired)
            state = "stored" if current == expected else "conflict"
        packages.append(
            {
                **{key: profile[key] for key in ("id", "title", "version", "rule_count", "sha256")},
                "state": state,
                "enabled_rule_count": sum(rule["enabled"] for rule in rules),
                "notify_rule_count": sum(rule["notify"] for rule in rules),
            }
        )
    return packages


def _select_package(data, body, query, *, extra_fields):
    require(
        not query
        and isinstance(body, dict)
        and set(body) == {"package_id", "manifest_sha256", "request_id", "reason", *extra_fields}
        and isinstance(body["package_id"], str)
        and PACKAGE_ID.fullmatch(body["package_id"])
        and _hash(body["manifest_sha256"]),
        "invalid_detection_package_request",
    )
    identifier(body["request_id"])
    text(body["reason"], 1000)
    profile = next((p for p in data["profiles"] if p["id"] == body["package_id"]), None)
    require(profile is not None, "detection_package_not_found", 404)
    require(profile["sha256"] == body["manifest_sha256"], "detection_package_manifest_changed", 409)
    return profile


def _setup_effect(owner, actor):
    return {
        "target_id": ":".join(owner[key] for key in ("account_id", "home_region", "stage")),
        "grant_lifetime_seconds": SETUP_LIFETIME_SECONDS,
        "permissions": ["approve", "mutate", "read"],
        "operations": ["package.apply"],
        "selected_package_only": True,
        "reviewers": [actor],
        "allow_self_if_sole": True,
        "emergency_actors": [],
    }


def _setup_review(data, body, query, owner, actor):
    """First-time approval setup, with native records and a single absence-fenced transaction."""
    from . import api, configuration_ownership, reviewed_mutations

    require(
        actor.startswith(f"aws:{owner['account_id']}:"),
        "detection_package_setup_requires_local_administrator",
        403,
    )
    profile = _select_package(data, body, query, extra_fields=())
    table = os.getenv("CASE_TABLE_NAME")
    require(bool(table), "review_capability_unavailable", 503)
    effect = _setup_effect(owner, actor)
    scope = effect["target_id"]
    namespace, subject = digest(scope), digest(actor)
    grant_partition = "REVIEW_GRANT#" + namespace
    store = Cases(reviewed_mutations.client(), table, None, "", actor, [], None)
    request_key = {
        "pk": "DETECTION_PACKAGE_SETUP#" + namespace + "#" + subject,
        "sk": body["request_id"],
    }
    request_hash = digest(body)

    def previous_result():
        prior = store.get(**request_key)
        if prior is None:
            return None
        require(
            prior["request_sha256"] == request_hash,
            "detection_package_setup_request_conflict",
            409,
        )
        return {**prior["result"], "idempotent": True}

    previous = previous_result()
    if previous is not None:
        return 200, previous

    from .notification_authority import current, extend

    prior = current(store, scope, actor)
    require(
        prior[0] == "empty"
        or (prior[0] == "notification-only" and PACKAGE_CONTENT_PIN not in prior[2]),
        "detection_package_review_setup_exists",
        409,
    )
    rows, generation = _stable_rules()
    require(not rows, "detection_package_requires_empty_core", 409)
    _, ownership = configuration_ownership.current()
    require(ownership is None, "detection_package_ownership_already_configured", 409)
    now = int(time.time())
    policy = review_policy(
        {
            **{
                key: effect[key]
                for key in ("reviewers", "allow_self_if_sole", "emergency_actors", "operations")
            },
            "max_lifetime_seconds": effect["grant_lifetime_seconds"],
        }
    )
    policy_row = {
        "owner": scope,
        "rev": 1,
        "policy": policy,
        "policy_sha256": digest(policy),
        "updated_by": actor,
        "updated_at": now,
    }
    grant = {
        "owner": scope,
        "actor": actor,
        "revision": 1,
        "enabled": True,
        "expires_at": now + effect["grant_lifetime_seconds"],
        "permissions": effect["permissions"],
        "target_ids": [scope],
        "operations": effect["operations"],
        "package_id": profile["id"],
        "package_manifest_sha256": profile["sha256"],
        PACKAGE_CONTENT_PIN: digest(_operation(data, profile)),
        "updated_by": actor,
        "updated_at": now,
    }
    result = {"actor": actor, "policy": policy_row, "grant": grant}
    generation_guard = "attribute_not_exists(generation)"
    values = {":zero": 0}
    if generation != "initial":
        generation_guard = "generation = :previous"
        values[":previous"] = generation
    rule_table = api.detection_rules_table.name
    actions = [
        store.put({"pk": grant_partition, "sk": "EPOCH", "owner": scope, "revision": 1}),
        store.put({"pk": grant_partition, "sk": actor, **grant}),
        store.put({"pk": "REVIEW_POLICY", "sk": scope, **policy_row}),
        store.put({"pk": "REVIEW_POLICY_VERSION#" + namespace, "sk": f"{1:016d}", **policy_row}),
        store.put(
            {
                "pk": "REVIEW_GRANT_AUDIT#" + namespace + "#" + subject,
                "sk": f"{1:016d}",
                "owner": scope,
                "actor": actor,
                "reason": body["reason"],
                "at": now,
                "before": None,
                "after": grant,
            }
        ),
        store.put(
            {
                "pk": "REVIEW_AUDIT#" + namespace + "#policy",
                "sk": f"{1:016d}",
                "owner": scope,
                "actor": actor,
                "at": now,
                "event": "policy_configured",
                "reason": body["reason"],
                "detail": {
                    "policy_sha256": policy_row["policy_sha256"],
                    "package_id": profile["id"],
                },
            }
        ),
    ]
    guards = [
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
                "ConditionExpression": generation_guard
                + " AND (attribute_not_exists(inflight) OR size(inflight) = :zero)",
                "ExpressionAttributeValues": wire(values),
            }
        },
    ]
    if prior[0] == "notification-only":
        policy_row, grant, grants = extend(
            store,
            scope,
            actor,
            prior,
            package={
                k: grant[k] for k in ("package_id", "package_manifest_sha256", PACKAGE_CONTENT_PIN)
            },
        )
        result = {"actor": actor, "policy": policy_row, "grant": grant}
        actions = grants
    try:
        store.transact(
            [
                *actions,
                store.put({**request_key, "request_sha256": request_hash, "result": result}),
                *guards,
            ]
        )
    except CaseError as error:
        previous = previous_result()
        if previous is not None:
            return 200, previous
        if error.code != "case_revision_or_active_link_conflict":
            raise
        raise CaseError("detection_package_review_setup_conflict", 409) from None
    return 200, {**result, "idempotent": False}


def _operation(data, profile):
    return {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "rule",
                "id": rule["rule_id"],
                "action": "put",
                "expected_rev": 0,
                "rule_kind": "signal",
                "document": rule,
            }
            for rule in _review_documents(data, profile)
        ],
    }


def _propose(data, body, query, identity, owner, actor):
    from . import approvals, reviewed_mutations

    profile = _select_package(data, body, query, extra_fields=("expires_at",))

    def prepare(selected_operation):
        compiled = reviewed_mutations.compile_operation(owner, selected_operation, actor)
        require(
            not compiled["material"]["dependencies"]["rules"],
            "detection_package_requires_empty_core",
            409,
        )
        require(
            compiled["plan"]["response_required"] is False,
            "detection_package_response_forbidden",
            409,
        )
        return {field: compiled[field] for field in ("plan", "material")}

    status, payload = approvals.handle(
        "POST",
        "/reviews",
        {
            "operation": _operation(data, profile),
            **{key: body[key] for key in ("expires_at", "request_id", "reason")},
        },
        {},
        identity,
        owner,
        prepare=prepare,
    )
    return status, payload


def handle(method, path, body, query, identity, owner):
    from .reviewed_mutations import enforced

    try:
        require(
            access_mode() == "administrator" and CURRENT.get() is None,
            "detection_packages_require_direct_iam_administrator",
            403,
        )
        actor = iam_principal(identity)
        require(enforced(), "reviewed_execution_not_enabled", 503)
        data = catalog()
        if path == "/detection-packages/change-setup":
            from .rule_change_setup import setup

            require(method == "POST", "method_not_allowed", 405)
            status, payload = setup(data, body, query, owner, actor)
        elif path == "/detection-packages/setup":
            require(method == "POST", "method_not_allowed", 405)
            status, payload = _setup_review(data, body, query, owner, actor)
        elif method == "GET":
            require(not body and not query, "invalid_detection_package_request")
            packages = _inventory(data)
            review_setup = _review_setup(owner, actor)
            effect = None
            if (
                review_setup in {"empty", "notification-only"}
                and actor.startswith(f"aws:{owner['account_id']}:")
                and any(package["state"] == "available" for package in packages)
            ):
                from .configuration_ownership import current

                if current()[1] is None:
                    effect = _setup_effect(owner, actor)
            status, payload = (
                200,
                {
                    "schema": SCHEMA,
                    "catalog": data.get("catalog", {}),
                    "actor": actor,
                    "review_setup": review_setup,
                    "review_setup_effect": effect,
                    "packages": packages,
                },
            )
        elif method == "POST":
            status, payload = _propose(data, body, query, identity, owner, actor)
        else:
            raise CaseError("method_not_allowed", 405)
        return status, {**payload, "deployment": owner}
    except CaseError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return 400, {"code": "invalid_detection_package_request"}
