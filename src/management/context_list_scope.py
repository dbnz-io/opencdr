"""Bounded projection of compiler evidence for one Context list.

The caller supplies the material from its existing read-only preflight. The
projection cannot establish routing, workspace reservations, or write authority.
"""

import json
import re
from decimal import Decimal

from ..domain.detection_lists import MAX_LIST_VALUES
from ..domain.management_auth import response_effects
from ..domain.rule_schema import LIST_CONDITION_OPS, iter_rule_conditions, validate_rule_document
from ..infra.detection_rules_repository import unpack_rule_body
from .case_store import digest
from .detection_query import canonical
from .library_contract import document as library_document

LIST_ID = "aws-context-v1-critical-ec2-ids"
RULE_ID = "aws_context_critical_ec2_stop_or_termination_requested"
ACCOUNT_GUARD = "aws-context-v1-account"
REGION_GUARD = "aws-context-v1-region"
_CONDITIONS = [
    {"field": "source", "op": "equals", "value": "cloudtrail"},
    {"field": "raw_event.detail.recipientAccountId", "op": "in_list", "list_id": ACCOUNT_GUARD},
    {"field": "raw_event.detail.awsRegion", "op": "in_list", "list_id": REGION_GUARD},
    {"field": "api.service", "op": "equals", "value": "ec2.amazonaws.com"},
    {"field": "activity_name", "op": "in", "value": ["StopInstances", "TerminateInstances"]},
    {
        "field": "raw_event.detail.requestParameters.instancesSet.items",
        "op": "array_any_in_list",
        "list_id": LIST_ID,
        "item_field": "instanceId",
    },
]
_EC2_ID = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
_REGION = re.compile(r"(?!cn-)[a-z]{2}-[a-z]+-[1-9][0-9]*")
_MAX_SAFE_INTEGER = 9_007_199_254_740_991


def _known_revision(value):
    return (
        type(value) in {int, Decimal}
        and (type(value) is int or value.is_finite())
        and 0 < value <= _MAX_SAFE_INTEGER
        and value == int(value)
    )


def decode_scoped_rule(stored):
    """Accept the ordinary runtime document only with its persisted CAS revision."""
    rule = unpack_rule_body(stored)
    physical_revision = stored.get("rev")
    decoded_revision = rule.get("rev")
    if not (
        _known_revision(physical_revision)
        and _known_revision(decoded_revision)
        and physical_revision == decoded_revision
    ):
        raise ValueError("Context runtime rule revision unavailable")
    return rule


def requested_scope(operation, recipient_account_id, event_region):
    """Return the one exact operation scope or reject an unsupported request."""
    if not (
        isinstance(recipient_account_id, str)
        and re.fullmatch(r"[0-9]{12}", recipient_account_id)
        and isinstance(event_region, str)
        and len(event_region) <= 32
        and _REGION.fullmatch(event_region)
        and isinstance(operation, dict)
        and set(operation) == {"kind", "changes"}
        and operation["kind"] == "package.apply"
        and isinstance(operation["changes"], list)
        and len(operation["changes"]) == 1
    ):
        raise ValueError("invalid Context list scope request")

    change = operation["changes"][0]
    if not (
        isinstance(change, dict)
        and set(change) == {"resource", "id", "action", "expected_rev", "document"}
        and change["resource"] == "list"
        and change["id"] == LIST_ID
        and change["action"] == "put"
        and type(change["expected_rev"]) is int
        and 0 <= change["expected_rev"] <= _MAX_SAFE_INTEGER
        and isinstance(change["document"], dict)
    ):
        raise ValueError("invalid Context list change")
    document = change["document"]
    values = document.get("values")
    if not (
        set(document) <= {"list_id", "matcher", "value_type", "values", "description", "labels"}
        and document.get("list_id", LIST_ID) == LIST_ID
        and document.get("matcher") == "exact"
        and document.get("value_type") == "resource_id"
        and isinstance(values, list)
        and 1 <= len(values) <= MAX_LIST_VALUES
        and all(isinstance(value, str) and _EC2_ID.fullmatch(value) for value in values)
        and len(set(values)) == len(values)
    ):
        raise ValueError("invalid Context list document")
    # The reviewed operation can omit list_id. The retained Library document
    # cannot, so apply its exact serialized-size limit to that full document.
    library_document({**document, "list_id": LIST_ID}, {"kind": "list", "runtime_id": LIST_ID})
    return {
        "list_id": LIST_ID,
        "recipient_account_id": recipient_account_id,
        "event_region": event_region,
        "base_revision": change["expected_rev"],
    }


def _consumers(rules):
    consumers = []
    identities = set()
    for row in rules:
        # DynamoDB deserializes numbers as Decimal. The rule validator accepts
        # the same integer JSON representation used by the native digests.
        rule = json.loads(canonical(row))
        validate_rule_document(rule)
        identity = (rule["rule_kind"], rule["rule_id"])
        if (
            identity in identities
            or "rule_body" in rule
            or not _known_revision(rule.get("rev"))
            or (identity[0] == "signal" and rule.get("signal_conditions", []) != [])
            or (identity[0] == "correlation" and rule.get("conditions", []) != [])
            or (identity[0] == "list" and identity[1] in {LIST_ID, ACCOUNT_GUARD, REGION_GUARD})
        ):
            raise ValueError("ambiguous runtime rule inventory")
        identities.add(identity)
        if identity[0] != "list" and any(
            condition.get("op") in LIST_CONDITION_OPS and condition.get("list_id") == LIST_ID
            for condition in iter_rule_conditions(rule)
        ):
            consumers.append(rule)
    return consumers


def _matches_profile(conditions):
    # Core's stored representation adds an unused value:null for in_list.
    normalized = []
    for condition in conditions:
        if condition["op"] == "in_list" and condition.get("value") is None:
            condition = {key: value for key, value in condition.items() if key != "value"}
        normalized.append(condition)
    return normalized == _CONDITIONS


def _guard(snapshot, list_id, value_type, value):
    if not (
        isinstance(snapshot, dict)
        and snapshot.get("list_id") == list_id
        and snapshot.get("matcher") == "exact"
        and snapshot.get("value_type") == value_type
        and _known_revision(snapshot.get("rev"))
        and _known_revision(snapshot.get("active_version"))
        and _known_revision(snapshot.get("entry_count"))
        and snapshot["entry_count"] == 1
        and isinstance(snapshot.get("active_version_id"), str)
        and snapshot["active_version_id"]
        and snapshot.get("values") == [value]
    ):
        raise ValueError("Context guard observation unavailable")
    return {
        "list_id": list_id,
        "rev": int(snapshot["rev"]),
        "active_version": int(snapshot["active_version"]),
        "sha256": digest(snapshot),
    }


def project(scope, dependencies):
    """Classify a complete stable compiler snapshot without further reads."""
    rules, lists, resources = (dependencies[key] for key in ("rules", "lists", "resources"))
    target_key = "list:" + LIST_ID
    if not (
        isinstance(rules, list)
        and len(rules) <= 90
        and isinstance(lists, dict)
        and isinstance(resources, dict)
        and target_key in resources
    ):
        raise ValueError("Context compiler observation unavailable")
    existing = resources[target_key]
    if scope["base_revision"] == 0:
        if existing is not None:
            raise ValueError("Context list absence unavailable")
    elif not (
        isinstance(existing, dict)
        and existing.get("list_id") == LIST_ID
        and existing.get("matcher") == "exact"
        and existing.get("value_type") == "resource_id"
        and _known_revision(existing.get("rev"))
        and existing["rev"] == scope["base_revision"]
    ):
        raise ValueError("Context list revision unavailable")

    consumers = _consumers(rules)
    if not consumers and existing is None:
        return {"state": "unbound_create", "consumer": None, "guards": []}
    if len(consumers) != 1:
        raise ValueError("Context list consumer unavailable")
    consumer = consumers[0]
    if not (
        consumer["rule_id"] == RULE_ID
        and consumer["rule_kind"] == "signal"
        and consumer.get("contract_version") == "3.2.0"
        and _matches_profile(consumer["conditions"])
    ):
        raise ValueError("Context list consumer unavailable")
    if response_effects(
        rules,
        [{"rule_kind": "list", "rule_id": LIST_ID, "action": "update"}],
        protected=lambda rule: bool(rule and rule["rule_kind"] == "correlation"),
    ):
        raise ValueError("Context correlation scope unavailable")
    return {
        "state": "scoped",
        "consumer": {"rule_id": RULE_ID, "rev": consumer["rev"], "sha256": digest(consumer)},
        "guards": [
            _guard(
                lists.get(ACCOUNT_GUARD),
                ACCOUNT_GUARD,
                "aws_account_id",
                scope["recipient_account_id"],
            ),
            _guard(lists.get(REGION_GUARD), REGION_GUARD, "string", scope["event_region"]),
        ],
    }
