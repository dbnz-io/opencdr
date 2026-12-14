"""Trusted Core release-to-review adapter. This does not execute a release."""

from ..domain.management_auth import response_effects
from ..domain.rule_release import plan_release, validate_manifest
from ..domain.rule_schema import ARRAY_ANY_IN_LIST_OP, LIST_CONDITION_OPS, iter_rule_conditions
from .approval_contract import integer, plan, require
from .case_store import digest


def prepare(owner, operation, *, observe, load_rules, load_list, with_material=False):
    require(
        isinstance(operation, dict)
        and set(operation) == {"kind", "manifest"}
        and operation["kind"] == "release.apply",
        "unsupported_review_operation",
    )
    manifest = operation["manifest"]
    require(
        isinstance(manifest, dict) and "expected_plan_digest" not in manifest,
        "review_requires_manifest_without_execution_digest",
    )
    require(validate_manifest(manifest)["valid"], "invalid_review_manifest")
    before = observe()
    require(
        before.get("supported") and not before.get("writing"), "review_configuration_unstable", 409
    )
    existing = load_rules()
    require(len(existing) <= 100, "review_dependency_bound_exceeded", 413)
    changes = plan_release(existing, manifest)
    revisions = {}
    for row in existing:
        # Never reinterpret a legacy unknown revision as a verified zero.
        require(row.get("rev") is not None, "review_revision_unknown", 409)
        revision = int(row["rev"])
        require(row["rev"] == revision, "review_revision_unknown", 409)
        integer(revision, 1)
        revisions["rule:" + row["rule_kind"] + ":" + row["rule_id"]] = revision
    for change in changes:
        revisions.setdefault("rule:" + change["rule_kind"] + ":" + change["rule_id"], 0)
    references = set()
    context_references = set()
    for row in existing + [c["payload"] for c in changes if c.get("payload")]:
        for condition in iter_rule_conditions(row):
            if condition.get("op") in LIST_CONDITION_OPS and condition.get("list_id"):
                references.add(condition["list_id"])
                if condition["op"] == ARRAY_ANY_IN_LIST_OP:
                    context_references.add(condition["list_id"])
    require(len(revisions) + len(references) <= 100, "review_dependency_bound_exceeded", 413)
    lists = {}
    for name in sorted(references):
        value = load_list(name)
        require(
            isinstance(value, dict) and value.get("rev") is not None,
            "review_list_dependency_unavailable",
            409,
        )
        require(value.get("list_id") == name, "review_dependency_identity_mismatch", 502)
        if name in context_references:
            require(
                value.get("matcher") == "exact" and value.get("value_type") == "resource_id",
                "review_list_dependency_incompatible",
                409,
            )
        revision = int(value["rev"])
        require(value["rev"] == revision and revision >= 1, "review_revision_unknown", 409)
        revisions["list:" + name] = revision
        lists[name] = value
    after = observe()
    require(
        after.get("supported")
        and not after.get("writing")
        and after.get("generation") == before.get("generation"),
        "review_configuration_changed",
        409,
    )
    snapshot = {
        "rules": sorted(existing, key=lambda row: (row["rule_kind"], row["rule_id"])),
        "lists": lists,
        "generation": before["generation"],
    }
    fixed = plan(
        {
            "operation": "release.apply",
            "content_sha256": digest(manifest),
            "dependencies_sha256": digest(snapshot),
            "targets": [
                {
                    "target_id": owner,
                    "registration_rev": 0,
                    "snapshot_sha256": digest({"owner": owner, **snapshot}),
                    "expected_revisions": revisions,
                }
            ],
            "response_required": bool(response_effects(existing, changes)),
        }
    )

    return (
        {"plan": fixed, "material": {"content": manifest, "dependencies": snapshot}}
        if with_material
        else fixed
    )
