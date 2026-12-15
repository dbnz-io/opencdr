"""Trusted compiler for atomic reviewed Core management changes."""

import hashlib
import json
import os
import re
import uuid
from copy import deepcopy
from datetime import UTC, datetime

import boto3
from botocore.config import Config

from ..domain.detection_lists import validate_list_document
from ..domain.management_auth import ACCESS_SCOPES, access_mode, response_effects
from ..domain.rule_release import plan_release
from ..domain.rule_schema import ARRAY_ANY_IN_LIST_OP, LIST_CONDITION_OPS, iter_rule_conditions
from ..domain.settings_secrets import is_ssm_ref, iter_secret_locations
from ..management.approval_contract import integer, plan, require, text
from ..management.case_store import decode, digest, wire
from ..management.release_review import prepare as prepare_release


def enforced():
    # Deployment-only flag; requests and registry policy cannot disable it.
    return os.getenv("OPENCDR_REVIEW_ENFORCEMENT", "false") == "true"


def protected(method, path):
    if method == "GET":
        return False
    if path in {"/rules/validate", "/rules/evaluate", "/rule-releases/plan"}:
        return False
    if re.fullmatch(r"/integrations/[^/]+/preview", path) and method == "POST":
        return False
    return any(
        path == p or path.startswith(p + "/")
        for p in [
            "/rules",
            "/lists",
            "/rule-releases",
            "/settings",
            "/ir-roles",
            "/integrations",
            "/ir-actions",
        ]
    )


def client():
    return boto3.client(
        "dynamodb",
        config=Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1}),
    )


def compile_operation(owner, operation, actor, *, _read_only=False, _context_list_scope=False):
    from ..management.configuration_flags import validate
    from . import configuration_ownership

    if isinstance(operation, dict):
        manifest = operation.get("manifest")
        if operation.get("kind") == "release.apply" and isinstance(manifest, dict):
            for rule in (
                manifest.get("rules", []) if isinstance(manifest.get("rules"), list) else []
            ):
                validate("rule", rule)
        changes = operation.get("changes")
        for change in changes if isinstance(changes, list) else []:
            if isinstance(change, dict):
                validate(change.get("resource"), change.get("document"))

    if isinstance(operation, dict) and operation.get("kind") == "ownership.configure":
        return configuration_ownership.compile_policy(owner, operation, actor)
    table, ownership = configuration_ownership.current()
    prepared = _compile_operation(
        owner, operation, actor, _read_only=_read_only, _context_list_scope=_context_list_scope
    )
    if prepared.get("result", {}).get("kind") == "reviewed_job":
        return prepared
    return configuration_ownership.fence(prepared, table, ownership, actor)


def _compile_operation(owner, operation, actor, *, _read_only=False, _context_list_scope=False):
    from ..domain.ingestion import validate_config
    from ..infra.parser_runtime import allowed_parser_arns, verify_permission
    from ..management.case_contract import CaseError
    from . import api

    if isinstance(operation, dict) and operation.get("kind") in {
        "response.rollback",
        "ingestion.replay",
    }:
        from .reviewed_jobs import compile_for_api

        return compile_for_api(owner, operation)

    now = datetime.now(UTC).isoformat()
    rules_table = api.detection_rules_table
    scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))
    required_scopes = set()
    staging, writes, resources, observed, effects = [], {}, {}, {}, []

    def target(table, key):
        return (table.name, json.dumps(key, sort_keys=True))

    def remember(table, key, row):
        t = target(table, key)
        if row is not None:
            require(
                row.get("rev") is not None
                and type(row["rev"]) is not bool
                and row["rev"] == int(row["rev"])
                and int(row["rev"]) > 0,
                "review_revision_unknown",
                409,
            )
        observed[t] = (table, key, row)
        return row

    def read(table, key):
        return remember(table, key, table.get_item(Key=key, ConsistentRead=True).get("Item"))

    def guard(table, key, row):
        if row is None:
            return {
                "ConditionExpression": "attribute_not_exists(#pk)",
                "ExpressionAttributeNames": {"#pk": next(iter(key))},
            }
        return {
            "ConditionExpression": "rev = :rev",
            "ExpressionAttributeValues": wire({":rev": int(row["rev"])}),
        }

    def put(table, key, row, previous):
        t = target(table, key)
        require(t not in writes, "duplicate_mutation_resource")
        document = {
            **row,
            **key,
            "rev": int((previous or {}).get("rev", 0)) + 1,
            "updated_by": actor,
            "updated_at": now,
        }
        if "created_by" in document or previous is None:
            document["created_by"] = (previous or {}).get("created_by", actor)
        writes[t] = {
            "Put": {"TableName": table.name, "Item": wire(document), **guard(table, key, previous)}
        }
        return document

    def delete(table, key, previous):
        require(previous is not None, "mutation_resource_not_found", 404)
        t = target(table, key)
        require(t not in writes, "duplicate_mutation_resource")
        writes[t] = {
            "Delete": {"TableName": table.name, "Key": wire(key), **guard(table, key, previous)}
        }

    def load_list(name):
        table = api.detection_lists_table
        meta = read(table, {"list_id": name, "item_key": "META"})
        return {**meta, "values": api._active_list_values(meta)} if meta else None

    before = api._configuration_status()
    require(
        before.get("supported") and not before.get("writing"), "review_configuration_unstable", 409
    )
    # Observe rules inside the generation bracket (the initial value is not used).
    if _context_list_scope:
        from ..management.context_list_scope import decode_scoped_rule

        require(_read_only, "context_list_scope_unavailable", 409)
        rule_rows = api._all_stored_rules(max_items=90, decode_rule=decode_scoped_rule)
    else:
        rule_rows = api._all_stored_rules(max_items=90)
    after_rules = {(r["rule_kind"], r["rule_id"]): r for r in rule_rows}
    for row in rule_rows:
        remember(rules_table, {"rule_kind": row["rule_kind"], "rule_id": row["rule_id"]}, row)
    require(isinstance(operation, dict), "invalid_review_operation")
    if operation.get("kind") == "release.apply":
        prepared = prepare_release(
            scope,
            operation,
            observe=api._configuration_status,
            load_rules=lambda: rule_rows,
            load_list=load_list,
            with_material=True,
        )
        changes = plan_release(rule_rows, operation["manifest"])
        required_scopes.add("rules")
        for change in changes:
            key = {"rule_kind": change["rule_kind"], "rule_id": change["rule_id"]}
            previous = after_rules.get((key["rule_kind"], key["rule_id"]))
            remember(rules_table, key, previous)
            if change["action"] == "unchanged":
                continue
            if change["action"] == "delete":
                delete(rules_table, key, previous)
                after_rules.pop((key["rule_kind"], key["rule_id"]), None)
            else:
                normalized = api._normalize_rule_payload(
                    change["payload"], force_rule_id=key["rule_id"], actor=actor
                )
                after_rules[(key["rule_kind"], key["rule_id"])] = put(
                    rules_table, key, normalized, previous
                )
        effects = changes
    else:
        require(
            set(operation) == {"kind", "changes"}
            and operation["kind"]
            in {"rule.write", "list.write", "configuration.write", "package.apply"},
            "unsupported_review_operation",
        )
        changes = operation["changes"]
        require(isinstance(changes, list) and 1 <= len(changes) <= 50, "invalid_mutation_changes")
        for change in changes:
            require(isinstance(change, dict), "invalid_mutation_change")
            required = {"resource", "id", "action", "expected_rev"}
            require(change.get("action") in {"put", "delete"}, "invalid_mutation_action")
            if change["action"] == "put":
                required.add("document")
            if change.get("resource") == "rule":
                required.add("rule_kind")
            require(set(change) == required, "invalid_mutation_change")
            integer(change["expected_rev"])
            name = text(change["id"], 128)
            resource = change["resource"]
            expected_kind = (
                "rule.write"
                if resource == "rule"
                else "list.write"
                if resource == "list"
                else "configuration.write"
            )
            require(
                operation["kind"] in {expected_kind, "package.apply"}, "mutation_operation_mismatch"
            )
            document = deepcopy(change.get("document"))
            if change["action"] == "put":
                require(isinstance(document, dict), "invalid_mutation_document")
            if resource == "rule":
                require(change["rule_kind"] in {"signal", "correlation"}, "legacy_rules_read_only")
                table, key = rules_table, {"rule_kind": change["rule_kind"], "rule_id": name}
                required_scopes.add("rules")
            elif resource == "list":
                table, key = api.detection_lists_table, {"list_id": name, "item_key": "META"}
                required_scopes.add("rules")
            elif resource == "settings":
                table, key = api.settings_table, {"setting_id": name}
                required_scopes.add("settings")
            elif resource == "responder":
                table, key = api.ir_account_roles_table, {"aws_account_id": name}
                required_scopes.update({"ir_roles", "responses"})
            elif resource == "integration":
                require(bool(os.getenv("INGESTION_TABLE_NAME")), "ingestion_unavailable", 503)
                table = boto3.resource("dynamodb").Table(os.environ["INGESTION_TABLE_NAME"])
                key = {"pk": "INTEGRATION#" + name, "sk": "CONFIG"}
                required_scopes.add("settings")
            else:
                raise CaseError("unsupported_mutation_resource")
            previous = read(table, key)
            if resource == "list" and change["action"] == "put" and previous is None:
                legacy_key = {"rule_kind": "list", "rule_id": name}
                legacy = rules_table.get_item(Key=legacy_key, ConsistentRead=True).get("Item")
                require(legacy is None, "review_legacy_list_migration_required", 409)
                # A concurrent legacy loader must not race this create-only put.
                # Retain an absence fence without treating legacy revisions as
                # revisions in the dedicated list namespace.
                remember(rules_table, legacy_key, None)
            if resource == "settings" and previous:
                for container, field, _ in iter_secret_locations(previous.get("channels")):
                    value = container.get(field)
                    require(
                        not value or (isinstance(value, str) and is_ssm_ref(value)),
                        "legacy_secret_reference_migration_required",
                        409,
                    )
            require(
                change["expected_rev"] == int((previous or {}).get("rev", 0)),
                "mutation_revision_conflict",
                409,
            )
            resources[
                resource
                + ":"
                + (change.get("rule_kind", "") + ":" if resource == "rule" else "")
                + name
            ] = previous
            if change["action"] == "delete":
                delete(table, key, previous)
                if resource == "rule":
                    after_rules.pop((change["rule_kind"], name), None)
            elif resource == "rule":
                require(
                    document.get("rule_kind") == change["rule_kind"], "mutation_rule_kind_mismatch"
                )
                normalized = api._normalize_rule_payload(document, force_rule_id=name, actor=actor)
                after_rules[(change["rule_kind"], name)] = put(table, key, normalized, previous)
            elif resource == "list":
                normalized = validate_list_document(document, force_list_id=name)
                version = digest({"owner": scope, "document": normalized})
                for value in normalized["values"]:
                    entry = {
                        "list_id": name,
                        "item_key": "VERSION#"
                        + version
                        + "#VALUE#"
                        + hashlib.sha256(value.encode()).hexdigest(),
                        "value": value,
                    }
                    entry_key = {k: entry[k] for k in ["list_id", "item_key"]}
                    staging.append(
                        {
                            "key": wire(entry_key),
                            "put": {
                                "TableName": table.name,
                                "Item": wire(entry),
                                "ConditionExpression": "attribute_not_exists(list_id)",
                            },
                        }
                    )
                meta = {k: v for k, v in normalized.items() if k != "values"}
                put(
                    table,
                    key,
                    {
                        **meta,
                        "item_type": "METADATA",
                        "active_version": int((previous or {}).get("active_version", 0)) + 1,
                        "active_version_id": version,
                        "entry_count": len(normalized["values"]),
                    },
                    previous,
                )
            elif resource == "settings":
                for container, field, _ in iter_secret_locations(document.get("channels")):
                    value = container.get(field)
                    require(
                        not value or (isinstance(value, str) and is_ssm_ref(value)),
                        "review_requires_secret_references",
                    )
                # Validated references prevent this legacy normalizer's externalization path.
                put(
                    table,
                    key,
                    api._normalize_settings_payload(document, setting_id=name, actor=actor),
                    previous,
                )
            elif resource == "responder":
                put(
                    table,
                    key,
                    api._normalize_ir_role_payload(document, force_account_id=name, actor=actor),
                    previous,
                )
            else:
                normalized = validate_config(
                    document, name, os.environ["INGESTION_BUCKET"], allowed_parser_arns()
                )
                verify_permission(normalized)
                put(table, key, normalized, previous)
            if resource in {"rule", "list"}:
                effects.append(
                    {
                        "rule_kind": change.get("rule_kind", "list"),
                        "rule_id": name,
                        "action": "delete" if change["action"] == "delete" else "update",
                        "payload": document,
                    }
                )
        # Pin all referenced lists; both old and new armed behavior matter.
        lists = {}
        for row in rule_rows + list(after_rules.values()):
            for condition in iter_rule_conditions(row):
                if condition.get("op") in LIST_CONDITION_OPS and condition.get("list_id"):
                    name = condition["list_id"]
                    if name not in lists:
                        lists[name] = load_list(name)
        # Every final rule reference must exist in the same committed package.
        # Deleting a referenced list is allowed only when its users are removed
        # or changed in that package as well.
        for row in after_rules.values():
            for condition in iter_rule_conditions(row):
                if condition.get("op") not in LIST_CONDITION_OPS:
                    continue
                name = condition.get("list_id")
                mutation = writes.get(
                    target(api.detection_lists_table, {"list_id": name, "item_key": "META"})
                )
                exists = "Put" in mutation if mutation else lists.get(name) is not None
                require(exists, "mutation_list_dependency_missing", 409)
                if condition.get("op") == ARRAY_ANY_IN_LIST_OP:
                    snapshot = decode(mutation["Put"]["Item"]) if mutation else lists[name]
                    require(
                        snapshot.get("matcher") == "exact"
                        and snapshot.get("value_type") == "resource_id",
                        "mutation_list_dependency_incompatible",
                        409,
                    )
        dependencies = {
            "generation": before["generation"],
            "rules": rule_rows,
            "lists": lists,
            "resources": resources,
        }
        revisions = {
            table.name + ":" + digest(key)[:24]: int((old or {}).get("rev", 0))
            for table, key, old in observed.values()
        }
        prepared = {
            "plan": plan(
                {
                    "operation": operation["kind"],
                    "content_sha256": digest(operation),
                    "dependencies_sha256": digest(dependencies),
                    "targets": [
                        {
                            "target_id": scope,
                            "registration_rev": 0,
                            "snapshot_sha256": digest({"owner": scope, **dependencies}),
                            "expected_revisions": revisions,
                        }
                    ],
                    "response_required": bool(response_effects(rule_rows, effects))
                    or "responses" in required_scopes,
                }
            ),
            "material": {"content": operation, "dependencies": dependencies},
        }
    after = api._configuration_status()
    require(
        after.get("supported")
        and not after.get("writing")
        and before["generation"] == after.get("generation"),
        "review_configuration_changed",
        409,
    )
    if prepared["plan"]["response_required"]:
        required_scopes.add("responses")
    require(
        (required_scopes - ({"responses"} if _read_only else set()))
        <= ACCESS_SCOPES.get(access_mode(), set()),
        "mutation_iam_access_required",
        403,
    )
    fences = [
        {"ConditionCheck": {"TableName": table.name, "Key": wire(key), **guard(table, key, old)}}
        for t, (table, key, old) in observed.items()
        if t not in writes
    ]
    generation = uuid.uuid4().hex
    condition = (
        "generation = :old"
        if before["generation"] != "initial"
        else "attribute_not_exists(generation)"
    )
    values = {":new": generation, ":at": now}
    if before["generation"] != "initial":
        values[":old"] = before["generation"]
    mutations = [
        *writes.values(),
        {
            "Update": {
                "TableName": rules_table.name,
                "Key": wire({"rule_kind": "_meta", "rule_id": "management"}),
                "UpdateExpression": "SET generation = :new, updated_at = :at",
                "ConditionExpression": condition,
                "ExpressionAttributeValues": wire(values),
            }
        },
    ]
    if effects:
        authored = sorted(
            (api._canonical_rule(row) for row in after_rules.values()),
            key=lambda r: (str(r.get("rule_kind")), str(r.get("rule_id"))),
        )
        stored_digest = hashlib.sha256(
            json.dumps(authored, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
        mutations.append(
            {
                "Update": {
                    "TableName": rules_table.name,
                    "Key": wire({"rule_kind": "_meta", "rule_id": "catalog"}),
                    "UpdateExpression": "SET generation = :g, stored_digest = :d, updated_at = :at",
                    "ExpressionAttributeValues": wire(
                        {":g": generation, ":d": stored_digest, ":at": now}
                    ),
                }
            }
        )
    require(len(mutations) + len(fences) <= 90, "mutation_transaction_limit", 413)
    names = {
        api.detection_rules_table.name: "rule",
        api.detection_lists_table.name: "list",
        api.settings_table.name: "settings",
        api.ir_account_roles_table.name: "responder",
        os.getenv("INGESTION_TABLE_NAME"): "integration",
    }
    checks = []
    for t, mutation in writes.items():
        table_name, key_json = t
        document = decode(mutation["Put"]["Item"]) if "Put" in mutation else None
        checks.append(
            {
                "resource": names[table_name],
                "key": json.loads(key_json),
                "sha256": digest(document) if document is not None else None,
            }
        )
    return {
        **prepared,
        "writes": mutations,
        "fences": fences,
        "staging": staging,
        "ownership_effects": effects,
        "result": {
            "configuration_generation": generation,
            "resource_count": len(writes),
            "resources": checks,
        },
    }


def prepare(owner, operation, actor=None):
    from ..management.delegation import delegated_actor

    # Actual actor is applied by execution. Proposal normalization never grants authority.
    result = compile_operation(owner, operation, actor or delegated_actor() or "review-proposal")
    return {k: result[k] for k in ["plan", "material"]}


def verify(reviews, approval_id):
    """Compare stored post-state separately from evaluator activation."""
    from . import api

    reviews.detail_visible(approval_id)
    row = reviews.get("REVIEW_EXECUTION#" + reviews.namespace + "#" + approval_id, "META")
    require(row is not None, "review_execution_not_found", 404)
    if row.get("kind") == "configuration_ownership":
        from .configuration_ownership import current

        _, ownership = current()
        reviews.authority.fences()
        reviews.check_access()
        return {
            "approval_id": approval_id,
            "request_id": row["request_id"],
            "stored_matches": digest(ownership) == row["ownership_sha256"],
            "runtime_activation": "not_applicable",
        }
    tables = {
        "rule": api.detection_rules_table,
        "list": api.detection_lists_table,
        "settings": api.settings_table,
        "responder": api.ir_account_roles_table,
    }
    if os.getenv("INGESTION_TABLE_NAME"):
        tables["integration"] = boto3.resource("dynamodb").Table(os.environ["INGESTION_TABLE_NAME"])
    before = api._configuration_status()
    matches = []
    for check in row["resources"]:
        current = (
            tables[check["resource"]].get_item(Key=check["key"], ConsistentRead=True).get("Item")
        )
        matches.append(
            {
                "resource": check["resource"],
                "key": check["key"],
                "matches": (digest(current) if current is not None else None) == check["sha256"],
            }
        )
    after = api._configuration_status()
    stable = (
        before.get("supported")
        and after.get("supported")
        and not before.get("writing")
        and not after.get("writing")
        and before["generation"] == after["generation"]
    )
    runtime = json.loads(api._handle_rule_runtime_status()["body"])
    reviews.authority.fences()
    reviews.check_access()
    return {
        "approval_id": approval_id,
        "request_id": row["request_id"],
        "stored_matches": all(m["matches"] for m in matches) if stable else None,
        "checks": matches,
        "configuration_stable": bool(stable),
        "runtime_activation": "verified"
        if stable
        and all(m["matches"] for m in matches)
        and runtime.get("status") == "verified"
        and runtime.get("generation") == row["configuration_generation"]
        else "not_verified",
    }
