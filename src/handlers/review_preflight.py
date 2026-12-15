"""Read-only exact rule-operation classification; a proof never grants authority.

The trusted compiler builds in-memory writes and fences but this adapter never
submits them or stores a preflight. A proposal compares this observation against
its freshly compiled material before the existing owner review store persists it.
"""

import time

from ..management.approval_contract import integer, require
from ..management.case_store import digest
from ..management.delegation import CURRENT
from ..management.detection_query import canonical

VERSION = "1.0.0"
FIELDS = {
    "schema_version",
    "report_only",
    "complete",
    "owner",
    "actor",
    "operation_sha256",
    "plan",
    "plan_sha256",
    "material_sha256",
    "generation",
    "response_required",
    "required_access",
    "issued_at",
    "expires_at",
    "deployment",
    "evidence_sha256",
}


def rule_operation(operation):
    require(isinstance(operation, dict), "invalid_review_preflight_operation")
    kind = operation.get("kind")
    require(kind in {"release.apply", "package.apply"}, "unsupported_review_preflight_operation")
    if kind == "release.apply":
        require(set(operation) == {"kind", "manifest"}, "invalid_review_preflight_operation")
    else:
        require(
            set(operation) == {"kind", "changes"}
            and isinstance(operation["changes"], list)
            and 1 <= len(operation["changes"]) <= 50,
            "invalid_review_preflight_operation",
        )
        require(
            all(
                isinstance(c, dict) and c.get("resource") in {"rule", "list"}
                for c in operation["changes"]
            ),
            "unsupported_review_preflight_resource",
        )
    require(len(canonical(operation).encode()) <= 131072, "review_preflight_operation_limit", 413)


def observed(owner, operation, prepared, reviews):
    rule_operation(operation)
    require(
        isinstance(prepared, dict)
        and isinstance(prepared.get("plan"), dict)
        and isinstance(prepared.get("material"), dict),
        "review_preflight_material_required",
    )
    fixed, material = prepared["plan"], prepared["material"]
    scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))
    require(
        fixed.get("operation") == operation["kind"]
        and len(fixed.get("targets", [])) == 1
        and fixed["targets"][0]["target_id"] == scope,
        "review_preflight_owner_mismatch",
        409,
    )
    require(type(fixed.get("response_required")) is bool, "invalid_review_preflight_plan")
    generation = material.get("dependencies", {}).get("generation")
    require(
        isinstance(generation, str) and 0 < len(generation) <= 128,
        "review_preflight_generation_unavailable",
        409,
    )
    reviews.authority.begin()
    require(reviews.visible({"plan": fixed}), "review_preflight_not_found", 404)
    reviews.authority.fences()
    reviews.check_access()
    issued = int(time.time())
    expires = min(issued + 60, CURRENT.get().expires_at) if CURRENT.get() else issued + 60
    require(expires > issued, "review_preflight_expired", 409)
    proof = {
        "schema_version": VERSION,
        "report_only": True,
        "complete": True,
        "owner": scope,
        "actor": reviews.actor,
        "operation_sha256": digest(operation),
        "plan": fixed,
        "plan_sha256": digest(fixed),
        "material_sha256": digest(material),
        "generation": generation,
        "response_required": fixed["response_required"],
        "required_access": "responder" if fixed["response_required"] else "operator",
        "issued_at": issued,
        "expires_at": expires,
        "deployment": owner,
    }
    return {**proof, "evidence_sha256": digest(proof)}


def inspect(owner, operation, reviews):
    from . import reviewed_mutations

    rule_operation(operation)
    compiled = reviewed_mutations.compile_operation(
        owner, operation, reviews.actor, _read_only=True
    )
    return observed(owner, operation, compiled, reviews)


def inspect_context_list_scope(owner, body, reviews):
    from ..management.context_list_scope import project, requested_scope
    from . import reviewed_mutations

    require(
        isinstance(body, dict)
        and set(body) == {"operation", "recipient_account_id", "event_region"},
        "invalid_context_list_scope_request",
    )
    operation = body["operation"]
    rule_operation(operation)
    scope = requested_scope(operation, body["recipient_account_id"], body["event_region"])
    owner_id = ":".join(owner[key] for key in ("account_id", "home_region", "stage"))

    # Establish native visibility before the compiler reads revision or dependency data.
    reviews.authority.begin()
    require(
        reviews.visible(
            {"plan": {"operation": "package.apply", "targets": [{"target_id": owner_id}]}}
        ),
        "review_preflight_not_found",
        404,
    )
    reviews.check_access()
    require(
        scope["recipient_account_id"] == owner["account_id"], "context_list_scope_unavailable", 409
    )

    try:
        compiled = reviewed_mutations.compile_operation(
            owner, operation, reviews.actor, _read_only=True, _context_list_scope=True
        )
        dependencies = compiled["material"]["dependencies"]
        projection = project(scope, dependencies)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        require(False, "context_list_scope_unavailable", 409)
    require(
        compiled["plan"]["dependencies_sha256"] == digest(dependencies),
        "context_list_scope_unavailable",
        409,
    )
    preflight = observed(owner, operation, compiled, reviews)
    report = {
        "schema_version": VERSION,
        "report_only": True,
        "complete": True,
        "scope": scope,
        **projection,
        "preflight": preflight,
        "dependencies_sha256": preflight["plan"]["dependencies_sha256"],
        "deployment": owner,
    }
    return {**report, "evidence_sha256": digest(report)}


def validate(owner, operation, prepared, proof, reviews):
    require(isinstance(proof, dict) and set(proof) == FIELDS, "invalid_review_preflight_proof")
    unsigned = {k: v for k, v in proof.items() if k != "evidence_sha256"}
    require(proof["evidence_sha256"] == digest(unsigned), "review_preflight_checksum_changed", 409)
    integer(proof["issued_at"], 1)
    integer(proof["expires_at"], 1)
    now = int(time.time())
    require(
        proof["issued_at"] <= now < proof["expires_at"]
        and 0 < proof["expires_at"] - proof["issued_at"] <= 60,
        "review_preflight_expired",
        409,
    )
    fresh = observed(owner, operation, prepared, reviews)
    ignored = {"issued_at", "expires_at", "evidence_sha256"}
    require(
        digest({k: v for k, v in proof.items() if k not in ignored})
        == digest({k: v for k, v in fresh.items() if k not in ignored}),
        "review_preflight_evidence_changed",
        409,
    )


def resource_selectors(body):
    import re

    require(
        isinstance(body, dict)
        and set(body) == {"resources"}
        and isinstance(body["resources"], list)
        and 1 <= len(body["resources"]) <= 50,
        "invalid_review_resources_request",
    )
    seen, result = set(), []
    for selector in body["resources"]:
        require(isinstance(selector, dict), "invalid_review_resource_selector")
        kind = selector.get("resource")
        fields = {"resource", "id"} | ({"rule_kind"} if kind == "rule" else set())
        require(
            kind in {"rule", "list"}
            and set(selector) == fields
            and isinstance(selector.get("id"), str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}", selector["id"]),
            "invalid_review_resource_selector",
        )
        require(
            kind != "rule" or selector.get("rule_kind") in {"signal", "correlation"},
            "invalid_review_resource_selector",
        )
        key = (kind, selector.get("rule_kind", ""), selector["id"])
        require(key not in seen, "duplicate_review_resource_selector")
        seen.add(key)
        result.append(dict(selector))
    return sorted(result, key=lambda v: (v["resource"], v.get("rule_kind", ""), v["id"]))


def resources(owner, body, reviews):
    from botocore.exceptions import BotoCoreError, ClientError

    from ..infra.detection_rules_repository import unpack_rule_body
    from . import api

    selectors = resource_selectors(body)
    scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))
    reviews.authority.begin()
    require(
        reviews.visible(
            {"plan": {"operation": "package.apply", "targets": [{"target_id": scope}]}}
        ),
        "review_resources_not_found",
        404,
    )
    reviews.check_access()
    before = api._configuration_status()
    require(
        before.get("supported")
        and not before.get("writing")
        and isinstance(before.get("generation"), str),
        "review_resources_unstable",
        409,
    )
    result = []
    for selector in selectors:
        kind, name = selector["resource"], selector["id"]
        table = api.detection_rules_table if kind == "rule" else api.detection_lists_table
        key = (
            {"rule_kind": selector["rule_kind"], "rule_id": name}
            if kind == "rule"
            else {"list_id": name, "item_key": "META"}
        )
        try:
            row = table.get_item(Key=key, ConsistentRead=True).get("Item")
            legacy = None
            if row is None and kind == "list":
                legacy = api.detection_rules_table.get_item(
                    Key={"rule_kind": "list", "rule_id": name}, ConsistentRead=True
                ).get("Item")
        except (BotoCoreError, ClientError):
            require(False, "review_resource_unavailable", 503)
        if row is None and legacy is not None:
            require(
                isinstance(legacy, dict)
                and legacy.get("rule_kind") == "list"
                and legacy.get("rule_id") == name,
                "review_resource_identity_changed",
                409,
            )
            # The evaluator can still consume this legacy namespace. Its revision
            # cannot be used as a CAS revision for a dedicated-list META record.
            result.append(
                {
                    **selector,
                    "exists": True,
                    "revision_known": False,
                    "rev": None,
                    "stored_sha256": digest(legacy),
                    "content_sha256": None,
                }
            )
            continue
        if row is None:
            result.append(
                {
                    **selector,
                    "exists": False,
                    "revision_known": True,
                    "rev": 0,
                    "stored_sha256": None,
                    "content_sha256": None,
                }
            )
            continue
        require(
            isinstance(row, dict) and all(row.get(k) == v for k, v in key.items()),
            "review_resource_identity_changed",
            409,
        )
        revision = row.get("rev")
        try:
            known = (
                revision is not None
                and type(revision) is not bool
                and revision == int(revision)
                and 1 <= int(revision) <= 9007199254740991
            )
        except (TypeError, ValueError, OverflowError):
            known = False
        document_hash = (
            digest(unpack_rule_body(row)) if kind == "rule" else row.get("document_sha256")
        )
        if document_hash is not None:
            import re

            if not isinstance(document_hash, str) or not re.fullmatch(
                r"[a-f0-9]{64}", document_hash
            ):
                document_hash = None
        result.append(
            {
                **selector,
                "exists": True,
                "revision_known": bool(known),
                "rev": int(revision) if known else None,
                "stored_sha256": digest(row),
                "content_sha256": document_hash,
            }
        )
    after = api._configuration_status()
    require(
        after.get("supported")
        and not after.get("writing")
        and after.get("generation") == before["generation"],
        "review_resources_unstable",
        409,
    )
    reviews.authority.fences()
    reviews.check_access()
    issued = int(time.time())
    expires = min(issued + 60, CURRENT.get().expires_at) if CURRENT.get() else issued + 60
    require(expires > issued, "review_preflight_expired", 409)
    proof = {
        "schema_version": VERSION,
        "report_only": True,
        "complete": True,
        "stable": True,
        "owner": scope,
        "actor": reviews.actor,
        "generation": before["generation"],
        "issued_at": issued,
        "expires_at": expires,
        "deployment": owner,
        "resources": result,
    }
    return {**proof, "evidence_sha256": digest(proof)}
