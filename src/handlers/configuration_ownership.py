"""Core-owned resource control; Fleet coordinates but never replaces Core policy.

An absent binding is local. Central bindings name a stable authenticated owner
principal; neither a caller-supplied origin nor a SaaS role confers control.
"""

import json
import re
from copy import deepcopy

from ..domain.management_auth import access_mode
from ..management.approval_contract import actor, integer, plan, require
from ..management.case_store import decode, digest, wire

KEY = {"rule_kind": "_meta", "rule_id": "ownership"}


def current():
    from . import api

    table = api.detection_rules_table
    row = table.get_item(Key=KEY, ConsistentRead=True).get("Item")
    return table, json.loads(json.dumps(row, default=int)) if row else None


def guard(row):
    return (
        {
            "ConditionExpression": "rev = :rev",
            "ExpressionAttributeValues": wire({":rev": row["rev"]}),
        }
        if row
        else {"ConditionExpression": "attribute_not_exists(rule_kind)"}
    )


def compile_policy(owner, operation, principal):
    require(access_mode() == "administrator", "ownership_admin_required", 403)
    require(
        isinstance(operation, dict)
        and set(operation) == {"kind", "expected_rev", "bindings"}
        and operation["kind"] == "ownership.configure",
        "invalid_ownership_operation",
    )
    integer(operation["expected_rev"])
    bindings = operation["bindings"]
    require(isinstance(bindings, dict) and len(bindings) <= 100, "invalid_ownership_bindings")
    for resource, value in bindings.items():
        require(
            isinstance(resource, str)
            and re.fullmatch(
                r"(?:rule:(?:signal|correlation):|list:|settings:|integration:|responder:)[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}",
                resource,
            ),
            "invalid_ownership_resource",
        )
        require(isinstance(value, dict), "invalid_ownership_binding")
        if value.get("mode") == "local":
            require(set(value) == {"mode"}, "invalid_ownership_binding")
        else:
            require(
                set(value) == {"mode", "controller_actor"} and value["mode"] == "central",
                "invalid_ownership_binding",
            )
            actor(value["controller_actor"])
    table, previous = current()
    revision = int((previous or {}).get("rev", 0))
    require(operation["expected_rev"] == revision, "ownership_revision_conflict", 409)
    scope = ":".join(owner[k] for k in ["account_id", "home_region", "stage"])
    dependencies = {"previous": previous}
    row = {**KEY, "rev": revision + 1, "bindings": bindings, "updated_by": principal}
    fixed = plan(
        {
            "operation": "configuration.write",
            "content_sha256": digest(operation),
            "dependencies_sha256": digest(dependencies),
            "response_required": False,
            "targets": [
                {
                    "target_id": scope,
                    "registration_rev": 0,
                    "snapshot_sha256": digest({"owner": scope, **dependencies}),
                    "expected_revisions": {"ownership": revision},
                }
            ],
        }
    )
    return {
        "plan": fixed,
        "material": {"content": operation, "dependencies": dependencies},
        "writes": [{"Put": {"TableName": table.name, "Item": wire(row), **guard(previous)}}],
        "fences": [],
        "result": {
            "kind": "configuration_ownership",
            "ownership_rev": revision + 1,
            "ownership_sha256": digest(row),
            "runtime_activation": "not_applicable",
        },
    }


def resource_key(table_name, key):
    import os

    from . import api

    if table_name == api.detection_rules_table.name and key.get("rule_kind") in {
        "signal",
        "correlation",
    }:
        return "rule:" + key["rule_kind"] + ":" + key["rule_id"]
    if table_name == api.detection_lists_table.name and key.get("item_key") == "META":
        return "list:" + key["list_id"]
    if table_name == api.settings_table.name:
        return "settings:" + key["setting_id"]
    if table_name == api.ir_account_roles_table.name:
        return "responder:" + key["aws_account_id"]
    if table_name == os.getenv("INGESTION_TABLE_NAME") and key.get("sk") == "CONFIG":
        return "integration:" + key["pk"].removeprefix("INTEGRATION#")
    return None


def fence(prepared, table, row, principal):
    value = deepcopy(prepared)
    for operation in value["writes"]:
        action = next(iter(operation.values()))
        key = decode(action.get("Item", action.get("Key")))
        resource = resource_key(action["TableName"], key)
        binding = ((row or {}).get("bindings") or {}).get(resource, {"mode": "local"})
        require(
            binding["mode"] == "local" or binding["controller_actor"] == principal,
            "central_resource_controller_required",
            403,
        )
    # Dependency edits also alter centrally controlled rules. Reuse the same
    # conservative signal/list/correlation graph used for response authority.
    from ..domain.management_auth import response_effects

    bindings = (row or {}).get("bindings", {})

    def centrally_controlled(rule):
        return bool(
            rule
            and bindings.get(
                "rule:" + str(rule.get("rule_kind")) + ":" + str(rule.get("rule_id")), {}
            ).get("mode")
            == "central"
        )

    for kind, identity in response_effects(
        value["material"]["dependencies"].get("rules", []),
        value.pop("ownership_effects", []),
        protected=centrally_controlled,
    ):
        require(
            bindings["rule:" + kind + ":" + identity]["controller_actor"] == principal,
            "central_dependency_controller_required",
            403,
        )
    # Bind the whole ownership revision: a transfer cannot leave an old proposal
    # or in-flight transaction authorized under a superseded control assignment.
    value["material"]["dependencies"]["ownership"] = row
    value["plan"]["dependencies_sha256"] = digest(value["material"]["dependencies"])
    for target in value["plan"]["targets"]:
        target["expected_revisions"]["ownership"] = int((row or {}).get("rev", 0))
        target["snapshot_sha256"] = digest(
            {"snapshot": target["snapshot_sha256"], "ownership": row}
        )
    value["fences"].append(
        {"ConditionCheck": {"TableName": table.name, "Key": wire(KEY), **guard(row)}}
    )
    return value
