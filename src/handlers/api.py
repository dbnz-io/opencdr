# src/handlers/api.py
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import time
import uuid
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import regex
from boto3.dynamodb.conditions import Attr, Key

from ..domain.detection_lists import validate_list_document
from ..domain.management_auth import ACCESS_SCOPES, access_mode, armed, normalize_iam_event
from ..domain.response_actions import validate_response_actions
from ..domain.rule_management import (
    RULE_CONTRACT_VERSION,
    evaluate_candidate,
    rule_contract,
    validate_candidate,
)
from ..domain.rule_release import plan_digest, plan_release, validate_manifest
from ..domain.rule_schema import (
    ALLOWED_CONDITION_OPS,
    ALLOWED_FIELD_ROOTS,
    ALLOWED_RESPONSE_MODULES,
    ALLOWED_RULE_KINDS,
    ALLOWED_SEVERITIES,
    MAX_THRESHOLD,
    MAX_TIME_WINDOW_SECONDS,
    MIN_THRESHOLD,
    MIN_TIME_WINDOW_SECONDS,
    SUPPORTED_RULE_CONTRACT_VERSIONS,
)
from ..domain.rule_schema import (
    LIST_CONDITION_OPS as _LIST_CONDITION_OPS,
)
from ..domain.rule_schema import (
    NO_VALUE_CONDITION_OPS as _NO_VALUE_CONDITION_OPS,
)
from ..domain.rule_schema import (
    REGEX_CONDITION_OPS as _REGEX_CONDITION_OPS,
)
from ..domain.rule_tags import (
    normalize_rule_tags,
    parse_rule_tag_selection,
    rule_matches_tag_filter,
)
from ..domain.settings_secrets import (
    SECRET_CHANNEL_FIELDS,
    is_ssm_ref,
    iter_secret_locations,
    ssm_param_name,
    ssm_ref,
    ssm_ref_param_name,
)
from ..infra.detection_feed import DetectionFeed, FeedStorageError, RetentionGap, payload_bucket
from ..infra.detection_rules_repository import unpack_rule_body
from ..infra.metrics import emit_metric
from ..infra.xray_setup import patch_boto3

patch_boto3()

_log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Env / DynamoDB tables
# ---------------------------------------------------------------------------

LAMBDA_NAME = os.getenv("LAMBDA_NAME", "opencdr-api")

SIGNALS_TABLE_NAME = os.getenv("SIGNALS_TABLE_NAME", "")
ALERTS_TABLE_NAME = os.getenv("ALERTS_TABLE_NAME", "")
LOGS_TABLE_NAME = os.getenv("LOGS_TABLE_NAME", "")
DETECTION_RULES_TABLE_NAME = os.getenv("DETECTION_RULES_TABLE_NAME", "")
DETECTION_LISTS_TABLE_NAME = os.getenv("DETECTION_LISTS_TABLE_NAME", "")
SETTINGS_TABLE_NAME = os.getenv("SETTINGS_TABLE_NAME", "")
IR_ACCOUNT_ROLES_TABLE_NAME = os.getenv("IR_ACCOUNT_ROLES_TABLE_NAME", "")
IR_ACTIONS_TABLE_NAME = os.getenv("IR_ACTIONS_TABLE_NAME", "")
IR_ROLLBACK_QUEUE_URL = os.getenv("IR_ROLLBACK_QUEUE_URL", "")

ddb = boto3.resource("dynamodb")
ssm = boto3.client("ssm")
apigateway = boto3.client("apigateway")
sqs = boto3.client("sqs")

signals_table = ddb.Table(SIGNALS_TABLE_NAME)
alerts_table = ddb.Table(ALERTS_TABLE_NAME)
logs_table = ddb.Table(LOGS_TABLE_NAME)
detection_rules_table = ddb.Table(DETECTION_RULES_TABLE_NAME)
detection_lists_table = ddb.Table(DETECTION_LISTS_TABLE_NAME)
settings_table = ddb.Table(SETTINGS_TABLE_NAME)
ir_account_roles_table = ddb.Table(IR_ACCOUNT_ROLES_TABLE_NAME)
ir_actions_table = ddb.Table(IR_ACTIONS_TABLE_NAME)


# ---------------------------------------------------------------------------
# Constants / Validation
# ---------------------------------------------------------------------------

SERVICE = os.getenv("SERVICE_NAME", "OPENCDR-API")
PRODUCT = os.getenv("OPENCDR_PRODUCT", "OpenCDR Core")
CORE_VERSION = os.getenv("OPENCDR_CORE_VERSION", "0.0.0-unknown")
MANAGEMENT_CONTRACT_VERSION = os.getenv("OPENCDR_MANAGEMENT_CONTRACT_VERSION", "2.1.0")
SECURITY_PROFILE = os.getenv("OPENCDR_SECURITY_PROFILE", "standard")
DEPLOYMENT_STAGE = os.getenv("STAGE", "dev")
DEPLOYMENT_ACCOUNT_ID = os.getenv("OPENCDR_ACCOUNT_ID", "")
DEPLOYMENT_HOME_REGION = os.getenv("OPENCDR_HOME_REGION", os.getenv("AWS_REGION", ""))


def _optional_boolean(name: str) -> bool | None:
    value = os.getenv(name)
    return value == "true" if value in ("true", "false") else None


def _strict_rule_validation() -> bool:
    """Whether write-time rule validation rejects (vs. warns) on soft failures.

    Read per-call (not at import) so it can be toggled per deployment via the
    STRICT_RULE_VALIDATION env var without a code change, and exercised in
    tests. Default off -- warn-and-allow -- for backward compatibility.
    """
    return os.getenv("STRICT_RULE_VALIDATION", "").strip().lower() in ("1", "true", "yes", "on")


# arn:aws:iam::<12-digit-account>:role/<path/name> -- used to enforce that an
# IR-role mapping's ARN names the same account the mapping is keyed on.
_IR_ROLE_ARN_RE = re.compile(r"^arn:aws:iam::(\d{12}):role/.+$")

# Best-effort detector for the commonest catastrophic-backtracking shape: a
# quantified group whose body also contains a quantifier, e.g. (a+)+, (a*)*,
# (x+x+)+. Deliberately conservative (a denylist is never complete -- the
# runtime timeout in detection_engine is the real guarantee); used only for a
# write-time advisory warning (reject under STRICT_RULE_VALIDATION).
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*]")

# Same hand-synced-and-tested pattern as ALLOWED_RESPONSE_MODULES above, this
# time mirroring responder.ROLLBACK_UNDO_MODULE.keys() -- the subset of
# response modules dredge can actually undo (see dredge/aws_ir/response.py's
# "Rollback / undo actions" section and docs/incident-response.md#rollback).
# tests/handlers/test_api.py asserts this equals that dict's keys exactly.
ROLLBACK_ELIGIBLE_MODULES = {
    "disable_access_key",
    "revoke_active_sessions",
    "deauthorize_security_group_rules",
    "block_s3_public_access",
    "block_s3_bucket_public_access",
    "block_s3_object_public_access",
    "disable_lambda_function",
    "disable_secrets_manager_secret",
    "disable_user",
    "disable_role",
    "quarantine_s3_bucket",
    "isolate_ec2_instances",
    "revoke_rds_snapshot_public_access",
    "delete_inline_policy",
}

# GET /signals?severity=.. / GET /logs?service=.. now query a day-bucketed
# key (see src/infra/partition_keys.py), one Query per day in range --
# bounds how wide a single request's fan-out can get.
MAX_DATE_RANGE_DAYS = 31

# Partitions GET /rules queries when no ?rule_kind filter is given.
# Deliberately excludes legacy rule_kind=list records. They remain readable
# only for migration; current reusable lists live behind /lists.
_DEFAULT_RULE_LISTING_KINDS = {"signal", "correlation"}

# ---------------------------------------------------------------------------
# API key route scoping
#
# One API key used to control everything (read, rule mutation, settings,
# IR-role assignment) -- see docs/api-reference.md's "API key scopes"
# section. A key's scopes are encoded in its API Gateway key *name*
# (serverless.yml), dash-suffixed: "<...>-api-key-settings" -> {"settings"}.
# The bare, pre-existing key name ("<...>-api-key", no suffix) maps to all
# scopes -- back-compat for the key already deployed/distributed before
# scoping existed.
# ---------------------------------------------------------------------------

# "ir_roles"/"ir_actions" use an underscore, not a dash, deliberately:
# key-name suffixes are dash-joined ("-settings-rules"), so a dash-containing
# scope name would collide with the separator and never parse back out
# correctly.
ALL_SCOPES = frozenset({"read", "rules", "settings", "ir_roles", "ir_actions"})

# Matches serverless.yml's `${self:service}-${self:provider.stage}-api-key`
# ("opencdr" is a hardcoded literal in serverless.yml's top-level `service:`,
# not parameterized -- STAGE is the only piece that varies at deploy time).
_API_KEY_NAME_PREFIX = f"opencdr-{os.getenv('STAGE', 'dev')}-api-key"
_KEY_SCOPE_CACHE_TTL_SECONDS = int(os.getenv("API_KEY_SCOPE_CACHE_TTL_SECONDS", "300"))
_key_scope_cache: dict[str, tuple[frozenset[str], float]] = {}


# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------


def _caller_scopes(event: dict) -> frozenset:
    mode = access_mode()
    return (
        ACCESS_SCOPES.get(mode, frozenset())
        if mode != "legacy"
        else _get_key_scopes(_get_api_key_id(event))
    )


def _response_sensitive(path: str, body: dict, qs: dict) -> bool:
    from ..domain.management_auth import response_effects

    if path.startswith("/rule-releases/"):
        if not validate_manifest(body)["valid"]:
            raise ValueError("Invalid rule release manifest")
        existing = _all_stored_rules()
        return bool(response_effects(existing, plan_release(existing, body)))
    if path == "/rules" or path.startswith("/rules/"):
        if armed(body):
            return True
        kind = body.get("rule_kind") or qs.get("rule_kind", "signal")
        identity = path.split("/")[2] if path.startswith("/rules/") else body.get("rule_id")
        if path.startswith("/rules/"):
            current = detection_rules_table.get_item(
                Key={"rule_kind": kind, "rule_id": identity}, ConsistentRead=True
            ).get("Item")
            if current and armed(unpack_rule_body(current)):
                return True
        return bool(
            response_effects(
                _all_stored_rules(),
                [{"rule_kind": kind, "rule_id": identity, "action": "update", "payload": body}],
            )
        )
    if path == "/lists" or path.startswith("/lists/"):
        identity = path.split("/")[2] if path.startswith("/lists/") else body.get("list_id")
        return bool(
            response_effects(
                _all_stored_rules(),
                [{"rule_kind": "list", "rule_id": identity, "action": "update", "payload": body}],
            )
        )
    return False


def _configuration_status() -> dict:
    if os.getenv("OPENCDR_REVISION_TRACKING") != "true":
        return {"supported": False}
    item = (
        detection_rules_table.get_item(
            Key={"rule_kind": "_meta", "rule_id": "management"}, ConsistentRead=True
        ).get("Item")
        or {}
    )
    active = any(float(expiry) > time.time() for expiry in item.get("inflight", {}).values())
    return {
        "supported": True,
        "generation": item.get("generation", "initial"),
        "writing": active,
        "updated_at": item.get("updated_at"),
    }


def _configuration_write(token: str, *, complete: bool = False) -> None:
    key = {"rule_kind": "_meta", "rule_id": "management"}
    if not complete:
        # Initialize the map separately; conditional creation never resets an epoch.
        try:
            detection_rules_table.put_item(
                Item={**key, "inflight": {}}, ConditionExpression=Attr("rule_id").not_exists()
            )
        except Exception as error:
            if "ConditionalCheckFailed" not in repr(error):
                raise
    expression = "SET generation = :generation, updated_at = :now"
    values: dict[str, Any] = {
        ":generation": str(uuid.uuid4()),
        ":now": datetime.now(UTC).isoformat(),
    }
    if complete:
        expression += " REMOVE inflight.#token"
    else:
        expression += ", inflight.#token = :expires"
        values[":expires"] = int(time.time()) + 60
    detection_rules_table.update_item(
        Key=key,
        UpdateExpression=expression,
        ExpressionAttributeNames={"#token": token},
        ExpressionAttributeValues=values,
    )


def lambda_handler(event, context):
    mode = access_mode()
    if mode != "legacy":
        try:
            event = normalize_iam_event(event)
            method, path = _get_http_method(event), _get_path(event)
            if os.getenv("CASE_TABLE_NAME") and mode in {
                "observer",
                "triage",
                "operator",
                "responder",
                "administrator",
            }:
                from ..management.case_contract import CaseError
                from ..management.delegation import require_assertion

                try:
                    require_assertion(
                        boto3.client("dynamodb"),
                        os.environ["CASE_TABLE_NAME"],
                        event.get("requestContext", {}).get("identity", {}),
                        method,
                        path,
                    )
                except CaseError as error:
                    return _response(error.status, {"code": error.code})
            if path == "/delegated" or path.startswith("/identity/"):
                from .identity import handle

                return handle(
                    event,
                    context,
                    mode=mode,
                    owner={
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                        "stage": DEPLOYMENT_STAGE,
                    },
                    callback=lambda_handler,
                )
            if mode == "delivery" and not (
                method == "GET"
                and path in {"/status", "/detections/feed"}
                or path.startswith("/detections/consumers/")
                and method in {"GET", "POST"}
            ):
                return _response(
                    403, {"message": "Delivery access is limited to its own feed receipts"}
                )
            scopes = _caller_scopes(event)
            required = _required_scope_for(method, path)
            if required and required not in scopes:
                return _response(403, {"message": "IAM entry point does not permit this operation"})
            if method != "GET":
                body = _parse_json_body(event)
                if not isinstance(body, dict):
                    raise ValueError("Request body must be an object")
                qs = event.get("queryStringParameters") or {}
                preview = path in {"/rules/validate", "/rules/evaluate", "/rule-releases/plan"}
                if (
                    not preview
                    and "responses" not in scopes
                    and _response_sensitive(path, body, qs)
                ):
                    return _response(
                        403, {"message": "Response authority is required for this change"}
                    )
                if method in {"PUT", "DELETE"} and "expected_rev" not in (
                    qs if method == "DELETE" else body
                ):
                    return _response(428, {"message": "expected_rev is required"})
                if path == "/rule-releases/apply" and not body.get("expected_plan_digest"):
                    return _response(
                        428, {"message": "Review a plan and supply expected_plan_digest"}
                    )
        except PermissionError as error:
            return _response(403, {"message": str(error)})
        except (ValueError, TypeError) as error:
            return _response(400, {"message": str(error)})
    elif os.getenv("OPENCDR_LEGACY_API_ENABLED", "true") != "true":
        return _response(
            403, {"message": "Legacy API keys are disabled; use IAM management access"}
        )
    path, method = _get_path(event), _get_http_method(event)
    from .reviewed_mutations import enforced, protected

    if enforced() and protected(method, path):
        return _response(
            428,
            {
                "code": "reviewed_execution_required",
                "message": "Propose and approve the exact operation, then execute its review.",
            },
        )
    track = (
        os.getenv("OPENCDR_REVISION_TRACKING") == "true"
        and method != "GET"
        and path not in {"/rules/validate", "/rules/evaluate", "/rule-releases/plan"}
        and any(
            path == prefix or path.startswith(prefix + "/")
            for prefix in (
                "/rules",
                "/lists",
                "/settings",
                "/ir-roles",
                "/integrations",
                "/rule-releases",
            )
        )
    )
    if not track or (_required_scope_for(method, path) not in _caller_scopes(event)):
        return _dispatch(event, context)
    token = uuid.uuid4().hex
    _configuration_write(token)
    try:
        return _dispatch(event, context)
    finally:
        _configuration_write(token, complete=True)


def _dispatch(event, context):
    request_id = getattr(context, "aws_request_id", None)

    method = _get_http_method(event)
    path = _get_path(event)
    qs = event.get("queryStringParameters") or {}
    path_params = event.get("pathParameters") or {}

    if access_mode() == "integration" and not (
        (method == "GET" and path == "/status")
        or (method == "POST" and re.fullmatch(r"/cases/[a-f0-9]{32}/external-status", path))
        or (
            method == "POST"
            and re.fullmatch(
                r"/cases/[a-f0-9]{32}/provider-effects/[a-f0-9]{32}/(?:claim|complete)", path
            )
        )
    ):
        return _response(403, {"code": "connector_report_only"})
    required_scope = _required_scope_for(method, path)
    if required_scope and required_scope not in _caller_scopes(event):
        return _response(
            403,
            {
                "message": f"API key missing required scope: {required_scope}",
                "request_id": request_id,
            },
        )

    try:
        if path == "/configuration/flags":
            from ..management.configuration_flags import catalog

            if method != "GET" or qs:
                return _response(405, {"code": "method_not_allowed"})
            if access_mode() not in {"observer", "operator", "responder", "administrator"}:
                return _response(403, {"code": "flags_require_iam"})
            return _response(
                200,
                {
                    **catalog(),
                    "deployment": {
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                        "stage": DEPLOYMENT_STAGE,
                    },
                },
                compact=True,
            )
        if path == "/configuration/ownership":
            from .configuration_ownership import current

            if access_mode() not in {"observer", "operator", "responder", "administrator"}:
                return _response(403, {"code": "ownership_requires_iam"})
            if method != "GET" or qs:
                return _response(405, {"code": "method_not_allowed"})
            _, ownership = current()
            return _response(
                200,
                {
                    "ownership": {
                        key: value
                        for key, value in (ownership or {"rev": 0, "bindings": {}}).items()
                        if key not in {"rule_kind", "rule_id"}
                    },
                    "default_mode": "local",
                    "review_policy_owner": "core",
                    "deployment": {
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                        "stage": DEPLOYMENT_STAGE,
                    },
                },
                compact=True,
            )
        if path == "/configuration/inventory":
            from ..management.case_contract import CaseError
            from .configuration_inventory import inventory

            if access_mode() not in {"observer", "operator", "responder", "administrator"}:
                return _response(403, {"code": "configuration_inventory_requires_iam"})
            if method != "GET":
                return _response(405, {"code": "method_not_allowed"})
            owner = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            try:
                return _response(
                    200,
                    {
                        **inventory(qs, owner, settings_table, _configuration_status),
                        "deployment": owner,
                    },
                    compact=True,
                )
            except CaseError as error:
                return _response(error.status, {"code": error.code})
        if path == "/notifications" or path.startswith("/notifications/"):
            from .notifications import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event),
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
                {
                    "account_id": DEPLOYMENT_ACCOUNT_ID,
                    "home_region": DEPLOYMENT_HOME_REGION,
                    "stage": DEPLOYMENT_STAGE,
                },
            )
            return _response(code, payload, compact=True)
        if path in {
            "/detection-packages",
            "/detection-packages/setup",
            "/detection-packages/change-setup",
        }:
            from .detection_packages import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event),
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
                {
                    "account_id": DEPLOYMENT_ACCOUNT_ID,
                    "home_region": DEPLOYMENT_HOME_REGION,
                    "stage": DEPLOYMENT_STAGE,
                },
            )
            return _response(code, payload, compact=True)
        if path in {"/review-policy", "/reviews"} or path.startswith(
            ("/review-grants/", "/reviews/")
        ):
            from .approvals import handle

            owner = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method in {"POST", "PUT"} else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
                owner,
            )
            return _response(code, {**payload, "deployment": owner}, compact=True)
        if path.startswith("/library/"):
            from .library import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method in {"POST", "PUT"} else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
            )
            return _response(
                code,
                {
                    **payload,
                    "deployment": {
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                        "stage": DEPLOYMENT_STAGE,
                    },
                },
                compact=True,
            )
        if path in {"/cases", "/case-access"} or path.startswith(
            ("/cases/", "/case-integrations/")
        ):
            from .cases import handle

            owner = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method in {"PUT", "POST"} else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
                owner,
            )
            return _response(code, {**payload, "deployment": owner}, compact=True)
        if path in {"/detections/outcomes", "/detections/outcomes/history"}:
            if access_mode() == "legacy":
                return _response(403, {"code": "outcomes_require_iam"})
            if method != "GET":
                return _response(405, {"code": "method_not_allowed"})
            from ..infra.response_outcomes import handle

            code, payload = handle(path, qs)
            return _response(
                code,
                {
                    **payload,
                    "deployment": {
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                        "stage": DEPLOYMENT_STAGE,
                    },
                },
                compact=True,
            )
        if path in {"/detections/handling", "/detections/handling/history"}:
            if access_mode() == "legacy":
                return _response(403, {"code": "handling_requires_iam"})
            from .detection_handling import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method == "PUT" else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
            )
            payload["deployment"] = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            return _response(code, payload, compact=True)
        if path == "/detections/storage" or path.startswith("/detections/recoveries/"):
            if access_mode() == "legacy" or (method != "GET" and access_mode() != "administrator"):
                return _response(403, {"code": "feed_recovery_administrator_required"})
            from .detection_recovery import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method == "POST" else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
            )
            payload["deployment"] = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            return _response(code, payload, compact=True)
        if path.startswith("/detections/handoffs/"):
            if access_mode() == "legacy" or (method != "GET" and access_mode() != "administrator"):
                return _response(403, {"code": "handoff_administrator_required"})
            from .detection_handoffs import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method == "POST" else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
            )
            payload["deployment"] = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            return _response(code, payload, compact=True)
        if path.startswith("/detections/backfills/"):
            if access_mode() == "legacy" or (method != "GET" and access_mode() != "administrator"):
                return _response(403, {"code": "backfill_administrator_required"})
            from .detection_backfill import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method == "POST" else {},
                qs,
                {
                    "account_id": DEPLOYMENT_ACCOUNT_ID,
                    "home_region": DEPLOYMENT_HOME_REGION,
                    "stage": DEPLOYMENT_STAGE,
                },
                (event.get("requestContext") or {}).get("identity") or {},
            )
            return _response(code, payload, compact=True)
        if path.startswith("/detections/consumers/"):
            if access_mode() != "delivery":
                return _response(403, {"code": "delivery_access_required"})
            from .detection_consumers import handle

            code, payload = handle(
                method,
                path,
                _parse_json_body(event) if method == "POST" else {},
                qs,
                (event.get("requestContext") or {}).get("identity") or {},
            )
            payload["deployment"] = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            return _response(code, payload, compact=True)
        if path == "/integrations" or path.startswith("/integrations/"):
            from .integration_api import handle

            code, payload = handle(
                method, path, _parse_json_body(event) if method in {"POST", "PUT"} else {}, qs
            )
            return _response(code, payload)
        # ------------------------------------------------------------------
        # /status
        # ------------------------------------------------------------------
        if path == "/detections/feed" and method == "GET":
            if access_mode() == "legacy":
                return _response(
                    403, {"message": "The detection feed requires IAM management access"}
                )
            table = os.getenv("DETECTION_FEED_TABLE_NAME")
            if not table:
                return _response(
                    503,
                    {
                        "code": "capability_unavailable",
                        "message": "Detection feed is not installed",
                    },
                )
            feed = DetectionFeed(
                boto3.client("dynamodb"),
                table,
                s3=boto3.client("s3"),
                bucket=payload_bucket(),
                retention_days=int(os.getenv("DETECTION_FEED_RETENTION_DAYS", "7")),
            )
            try:
                page = feed.page(
                    cursor=qs.get("cursor"),
                    limit=int(qs.get("limit", "100")),
                    start=qs.get("start", "earliest"),
                )
            except RetentionGap as gap:
                emit_metric("DetectionFeedRetentionGaps")
                return _response(
                    410,
                    {"code": "retention_gap", "message": str(gap), "head_cursor": gap.head_cursor},
                )
            page["deployment"] = {
                "account_id": DEPLOYMENT_ACCOUNT_ID,
                "home_region": DEPLOYMENT_HOME_REGION,
                "stage": DEPLOYMENT_STAGE,
            }
            emit_metric("DetectionFeedRecordsRead", len(page["items"]))
            return _response(200, page, compact=True)
        if path in {"/detections", "/detections/summary", "/detections/detail"} and method == "GET":
            if not os.getenv("OPENCDR_MANAGEMENT_ACCESS"):
                return _response(
                    403, {"message": "Detection queries require IAM management access"}
                )
            from .detection_queries import handle

            code, result = handle(
                path,
                qs,
                {
                    "account_id": DEPLOYMENT_ACCOUNT_ID,
                    "home_region": DEPLOYMENT_HOME_REGION,
                    "stage": DEPLOYMENT_STAGE,
                },
            )
            emit_metric("DetectionIndexQueries", result.get("index_queries", 0))
            emit_metric("DetectionIndexRecordsEvaluated", result.get("evaluated_records", 0))
            return _response(code, result, compact=True)
        if path == "/status" and method == "GET":
            return _response(
                200,
                {
                    "status": "ok",
                    "product": PRODUCT,
                    "service": SERVICE,
                    "core_version": CORE_VERSION,
                    "management_contract_version": MANAGEMENT_CONTRACT_VERSION,
                    "security_profile": SECURITY_PROFILE,
                    "features": {
                        "archive_enabled": _optional_boolean("OPENCDR_ARCHIVE_ENABLED"),
                        "xray_enabled": _optional_boolean("OPENCDR_XRAY_ENABLED"),
                    },
                    "configuration": {"supported": False}
                    if access_mode() == "integration"
                    else _configuration_status(),
                    "management_api": {
                        "auth_mode": access_mode(),
                        "quota_applies": access_mode() == "legacy",
                        "monthly_quota": int(os.environ["OPENCDR_MANAGEMENT_MONTHLY_QUOTA"])
                        if os.getenv("OPENCDR_MANAGEMENT_MONTHLY_QUOTA", "").isdigit()
                        else None,
                    },
                    "deployment": {
                        "stage": DEPLOYMENT_STAGE,
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                    },
                    "capabilities": {
                        "account_local": True,
                        "configuration_flags": "1.0.0",
                        "configuration_ownership": "1.0.0",
                        "case_extensions": "1.0.0" if os.getenv("CASE_TABLE_NAME") else False,
                        "provider_effect_claims": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME")
                        else False,
                        "case_merge": "1.0.0" if os.getenv("CASE_TABLE_NAME") else False,
                        "case_tuning": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME")
                        and os.getenv("LIBRARY_TABLE_NAME")
                        and os.getenv("LIBRARY_BUCKET")
                        else False,
                        "routing_delivery": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME") and os.getenv("DETECTION_FEED_TABLE_NAME")
                        else False,
                        "routing_scheduler": False,
                        "multi_region_forwarding": True,
                        "configuration_bundles": True,
                        "alert_schema": "opencdr.alert/1.0.0",
                        "rule_contract": RULE_CONTRACT_VERSION,
                        "supported_rule_contract_versions": list(SUPPORTED_RULE_CONTRACT_VERSIONS),
                        "immutable_rule_releases": True,
                        "reusable_detection_lists": True,
                        "runtime_rule_verification": True,
                        "rule_changes": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME")
                        and os.getenv("OPENCDR_REVIEW_ENFORCEMENT") == "true"
                        and os.getenv("OPENCDR_REVISION_TRACKING") == "true"
                        and access_mode() == "administrator"
                        else False,
                        "notifications": "1.0.0"
                        if os.getenv("NOTIFICATION_TEST_FUNCTION")
                        and os.getenv("OPENCDR_REVIEW_ENFORCEMENT") == "true"
                        else False,
                        "detection_engineering_evidence": "1.0.0",
                        "ir_role_revision_guards": True,
                        "reviewed_rule_releases": True,
                        "guarded_deletes": True,
                        "iam_management": True,
                        "review_preflight": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME")
                        and os.getenv("OPENCDR_REVIEW_ENFORCEMENT") == "true"
                        and os.getenv("OPENCDR_REVISION_TRACKING") == "true"
                        else False,
                        "context_list_scope": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME")
                        and os.getenv("OPENCDR_REVIEW_ENFORCEMENT") == "true"
                        and os.getenv("OPENCDR_REVISION_TRACKING") == "true"
                        else False,
                        "reviewed_mutations": "1.0.0"
                        if os.getenv("OPENCDR_REVIEW_ENFORCEMENT") == "true"
                        and os.getenv("OPENCDR_REVISION_TRACKING") == "true"
                        else False,
                        "configuration_inventory": "1.0.0"
                        if os.getenv("OPENCDR_REVISION_TRACKING") == "true"
                        and os.getenv("INGESTION_TABLE_NAME")
                        else False,
                        "response_authority": True,
                        "stable_detection_identity": "opencdr.detection-id/1",
                        "detection_backfill": "1.0.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else None,
                        "detection_feed_recovery": "1.0.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else None,
                        "detection_activation": "1.0.0"
                        if os.getenv("DETECTION_ACTIVATION_REQUIRED") == "true"
                        else None,
                        "detection_consumer_handoff": "1.0.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else False,
                        "detection_consumers": "1.0.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else None,
                        "detection_queries": "1.0.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else None,
                        "response_outcomes": "1.0.0" if os.getenv("CASE_TABLE_NAME") else None,
                        "trusted_identity": "1.0.0" if os.getenv("CASE_TABLE_NAME") else None,
                        "case_external_status": "1.0.0" if os.getenv("CASE_TABLE_NAME") else None,
                        "active_case_lookup": "1.0.0" if os.getenv("CASE_TABLE_NAME") else None,
                        "library_quality": "1.0.0"
                        if os.getenv("LIBRARY_TABLE_NAME") and os.getenv("LIBRARY_BUCKET")
                        else None,
                        "content_library": "1.0.0"
                        if os.getenv("LIBRARY_TABLE_NAME") and os.getenv("LIBRARY_BUCKET")
                        else None,
                        "library_rule_tags": "1.0.0"
                        if os.getenv("LIBRARY_TABLE_NAME") and os.getenv("LIBRARY_BUCKET")
                        else None,
                        "library_release_snapshots": "1.0.0"
                        if os.getenv("LIBRARY_TABLE_NAME") and os.getenv("LIBRARY_BUCKET")
                        else None,
                        "operational_cases": "1.0.0"
                        if os.getenv("CASE_TABLE_NAME") and os.getenv("CASE_EVIDENCE_BUCKET")
                        else None,
                        "detection_handling": "1.0.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else None,
                        "detection_feed": "1.2.0"
                        if os.getenv("DETECTION_FEED_TABLE_NAME")
                        else None,
                    },
                    "lambda_name": LAMBDA_NAME,
                    "time": datetime.now(UTC).isoformat(),
                    "request_id": request_id,
                },
            )

        # ------------------------------------------------------------------
        # /Docs
        # ------------------------------------------------------------------
        if path == "/help" and method == "GET":
            return _response(200, _help_payload())

        # ------------------------------------------------------------------
        # /signals (list) + optional GSI queries
        #
        # Base table:
        #   PK: severity
        #   SK: timestamp
        #
        # GSIs:
        #   gsi_signal_event_id:    PK=event_id,  SK=timestamp
        #   gsi_signal_category_id: PK=category,  SK=timestamp
        # ------------------------------------------------------------------
        if path == "/signals" and method == "GET":
            return _handle_list_signals(qs)

        # Aggregate counts by severity for a date range -- a dashboard's
        # "signals today / this week / this month" widget has no cheap way
        # to get this from the paginated list endpoint above. An exact
        # match, same as "/signals" itself, so it's not a prefix/ordering
        # concern the way "/rules/{id}" is below -- placed here since it's
        # a sibling concern of the route right above it.
        if path == "/signals/stats" and method == "GET":
            return _handle_signal_stats(qs)

        # ------------------------------------------------------------------
        # /logs (list) + optional GSI queries
        #
        # Base table:
        #   PK: service
        #   SK: timestamp
        #
        # GSIs:
        #   gsi_logs_event_id: PK=event_id,   SK=timestamp
        #   gsi_activity_name: PK=event_name, SK=timestamp
        # ------------------------------------------------------------------
        if path == "/logs" and method == "GET":
            return _handle_list_logs(qs)

        # Reusable detection lists are independent, versioned resources.
        if path == "/lists" and method == "GET":
            return _handle_list_detection_lists(qs)
        if path == "/lists" and method == "POST":
            return _handle_put_detection_list(
                None, _parse_json_body(event), _get_api_key_id(event), create_only=True
            )
        if path.startswith("/lists/"):
            list_id = path_params.get("list_id") or path.split("/", 2)[2]
            if method == "GET":
                return _handle_get_detection_list(list_id)
            if method == "PUT":
                return _handle_put_detection_list(
                    list_id, _parse_json_body(event), _get_api_key_id(event)
                )
            if method == "DELETE":
                return _handle_delete_detection_list(list_id, qs)

        # ------------------------------------------------------------------
        # /rules (list/create; legacy rule_kind=list records are read-only)
        #
        # Table:
        #   PK: rule_kind (signal|correlation|list)
        #   SK: rule_id
        #
        # serverless.yml wires GET/POST /rules and GET/PUT/DELETE
        # /rules/{rule_id} -- every method these handlers support is a real,
        # exposed route, not just a subset.
        # ------------------------------------------------------------------
        if path == "/rules/schema" and method == "GET":
            schema = rule_contract()
            if access_mode() != "legacy":
                schema = {
                    **schema,
                    "deployment": {
                        "account_id": DEPLOYMENT_ACCOUNT_ID,
                        "home_region": DEPLOYMENT_HOME_REGION,
                        "stage": DEPLOYMENT_STAGE,
                    },
                }
            return _response(200, schema)

        if path == "/rules/validate" and method == "POST":
            body = _parse_json_body(event)
            rule = body.get("rule", body)
            available_lists = body.get("available_lists")
            parsed_lists = (
                set(str(item) for item in available_lists)
                if isinstance(available_lists, list)
                else None
            )
            return _response(200, validate_candidate(rule, available_lists=parsed_lists))

        if path == "/rules/evaluate" and method == "POST":
            body = _parse_json_body(event)
            rule = body.get("rule")
            events = body.get("events", [])
            lists = body.get("lists", {})
            if not isinstance(rule, dict):
                raise ValueError("rule must be an object")
            if not isinstance(events, list) or not all(isinstance(item, dict) for item in events):
                raise ValueError("events must be a list of objects")
            if not isinstance(lists, dict):
                raise ValueError("lists must be an object of list_id to values or list snapshots")
            parsed_evaluation_lists: dict[str, Any] = {}
            for list_id, value in lists.items():
                if not isinstance(list_id, str):
                    raise ValueError("lists keys must be list IDs")
                if isinstance(value, list):
                    parsed_evaluation_lists[list_id] = value
                elif isinstance(value, dict):
                    snapshot = validate_list_document(value, force_list_id=list_id)
                    if "version" in value:
                        version = value["version"]
                        if type(version) is not int or not 1 <= version <= 9007199254740991:
                            raise ValueError("list snapshot version must be a positive integer")
                        snapshot["version"] = version
                    parsed_evaluation_lists[list_id] = snapshot
                else:
                    raise ValueError(
                        "lists values must be arrays or objects with matcher and values"
                    )
            if len(events) > 500:
                raise ValueError("events must contain at most 500 records")
            return _response(200, evaluate_candidate(rule, events, lists=parsed_evaluation_lists))

        if path == "/rules/runtime-status" and method == "GET":
            return _handle_rule_runtime_status()

        if path == "/rules/metrics" and method == "GET":
            return _handle_rule_metrics(qs)

        if path == "/rule-releases/plan" and method == "POST":
            return _handle_plan_rule_release(_parse_json_body(event))

        if path == "/rule-releases/apply" and method == "POST":
            return _handle_apply_rule_release(_parse_json_body(event), _get_api_key_id(event))

        if path == "/rules" and method == "GET":
            return _handle_list_rules(qs)

        if path == "/rules" and method == "POST":
            body = _parse_json_body(event)
            return _handle_create_rule(body, _get_api_key_id(event))

        # /rules/{rule_id}
        if path.startswith("/rules/"):
            rule_id = (
                path_params.get("rule_id") or path.split("/")[2]
                if len(path.split("/")) > 2
                else None
            )
            if not rule_id:
                return _response(400, {"message": "Missing rule_id in path"})

            if method == "GET":
                return _handle_get_rule(rule_id, qs)
            if method == "PUT":
                body = _parse_json_body(event)
                return _handle_update_rule(rule_id, body, _get_api_key_id(event))
            if method == "DELETE":
                return _handle_delete_rule(rule_id, qs)

        # ------------------------------------------------------------------
        # /settings (global + by id)
        # ------------------------------------------------------------------
        if path == "/settings" and method == "GET":
            return _handle_get_settings("global")

        if path == "/settings" and method == "POST":
            body = _parse_json_body(event)
            return _handle_create_settings("global", body, _get_api_key_id(event))

        if path.startswith("/settings/"):
            setting_id = (
                path_params.get("setting_id") or path.split("/")[2]
                if len(path.split("/")) > 2
                else None
            )
            if not setting_id:
                return _response(400, {"message": "Missing setting_id in path"})

            if method == "GET":
                return _handle_get_settings(setting_id)
            if method == "PUT":
                body = _parse_json_body(event)
                return _handle_upsert_settings(setting_id, body, _get_api_key_id(event))
            if method == "DELETE":
                return _handle_delete_settings(setting_id, qs)

        # ------------------------------------------------------------------
        # /ir-roles (which IAM role the responder assumes, per AWS account)
        # ------------------------------------------------------------------
        if path == "/ir-roles" and method == "GET":
            return _handle_list_ir_roles(qs)

        if path == "/ir-roles" and method == "POST":
            body = _parse_json_body(event)
            return _handle_create_ir_role(body, _get_api_key_id(event))

        if path.startswith("/ir-roles/"):
            account_id = (
                path_params.get("aws_account_id") or path.split("/")[2]
                if len(path.split("/")) > 2
                else None
            )
            if not account_id:
                return _response(400, {"message": "Missing aws_account_id in path"})

            if method == "GET":
                return _handle_get_ir_role(account_id)
            if method == "PUT":
                body = _parse_json_body(event)
                return _handle_upsert_ir_role(account_id, body, _get_api_key_id(event))
            if method == "DELETE":
                return _handle_delete_ir_role(account_id, qs)

        # ------------------------------------------------------------------
        # /ir-actions (executed IR actions + rollback)
        # ------------------------------------------------------------------
        if path == "/ir-actions" and method == "GET":
            return _handle_list_ir_actions(qs)

        if path.startswith("/ir-actions/"):
            parts = path.split("/")
            detection_id = path_params.get("detection_id") or (parts[2] if len(parts) > 2 else None)
            if not detection_id:
                return _response(400, {"message": "Missing detection_id in path"})
            is_rollback_route = len(parts) > 3 and parts[3] == "rollback"

            if method == "GET" and not is_rollback_route:
                return _handle_get_ir_action(detection_id)
            if method == "POST" and is_rollback_route:
                body = _parse_json_body(event)
                return _handle_rollback_ir_action(detection_id, body, _get_api_key_id(event))

        return _response(404, {"message": f"Route {method} {path} not found"})

    except FeedStorageError as error:
        return _response(error.status, {"code": error.code})
    except OptimisticLockError:
        return _response(409, {"message": "Resource revision changed; no delete performed"})
    except ValueError as ve:
        return _response(400, {"message": str(ve), "request_id": request_id})
    except Exception:
        _log.exception("Unhandled API request failure", extra={"request_id": request_id})
        return _response(
            500,
            {"message": "Internal server error", "request_id": request_id},
        )


# ---------------------------------------------------------------------------
# Routing helpers
# ---------------------------------------------------------------------------


def _get_http_method(event: dict) -> str:
    if "httpMethod" in event:
        return str(event["httpMethod"]).upper()
    rc = event.get("requestContext") or {}
    http = rc.get("http") or {}
    return str(http.get("method", "GET")).upper()


def _get_path(event: dict) -> str:
    if "path" in event:
        return str(event["path"])
    return str(event.get("rawPath", "/"))


def _required_scope_for(method: str, path: str) -> str | None:
    """Which scope a route needs, or None if any valid key may call it."""
    if path == "/notifications" or path.startswith("/notifications/"):
        return "read" if method == "GET" else "settings"
    if path in {"/configuration/inventory", "/configuration/ownership", "/configuration/flags"}:
        return "read" if method == "GET" else "settings"
    if path in ("/status", "/help"):
        return None
    if path == "/review-policy" or path.startswith("/review-grants/"):
        return "read" if method == "GET" else "ir_roles"
    if path in {
        "/reviews",
        "/detection-packages",
        "/detection-packages/setup",
        "/detection-packages/change-setup",
    } or path.startswith("/reviews/"):
        return "read" if method == "GET" else "rules"
    if path.startswith("/library/"):
        return "read" if method == "GET" else "rules"
    if path.startswith("/case-integrations/"):
        return "ir_roles"
    if re.fullmatch(r"/cases/[a-f0-9]{32}/provider-effects/[a-f0-9]{32}/(?:claim|complete)", path):
        return "external_status"
    if path.startswith("/cases/") and path.endswith("/external-status"):
        return "external_status"
    if path in {"/cases", "/case-access"} or path.startswith("/cases/"):
        return "read" if method == "GET" else "triage"
    if path in {"/detections/outcomes", "/detections/outcomes/history"}:
        return "read"
    if path in {"/detections/handling", "/detections/handling/history"}:
        return "read" if method == "GET" else "triage"
    if path.startswith("/detections/consumers/"):
        return "delivery"
    if path == "/detections/storage" or path.startswith("/detections/recoveries/"):
        return "read" if method == "GET" else "ir_roles"
    if path.startswith("/detections/handoffs/"):
        return "read" if method == "GET" else "ir_roles"
    if path.startswith("/detections/backfills/"):
        return "read" if method == "GET" else "ir_roles"
    if path == "/rules" or path.startswith("/rules/"):
        return "read" if method == "GET" else "rules"
    if path == "/lists" or path.startswith("/lists/"):
        return "read" if method == "GET" else "rules"
    if path.startswith("/rule-releases/"):
        return "rules"
    if path == "/integrations" or path.startswith("/integrations/"):
        return "read" if method == "GET" else "settings"
    if path == "/settings" or path.startswith("/settings/"):
        return "read" if method == "GET" else "settings"
    if path == "/ir-roles" or path.startswith("/ir-roles/"):
        return "read" if method == "GET" else "ir_roles"
    if path == "/ir-actions" or path.startswith("/ir-actions/"):
        return "read" if method == "GET" else "ir_actions"
    if path in (
        "/signals",
        "/signals/stats",
        "/logs",
        "/detections/feed",
        "/detections",
        "/detections/detail",
        "/detections/summary",
    ):
        return "read"
    return None  # unrecognized route -- falls through to the 404 below


def _get_api_key_id(event: dict) -> str | None:
    rc = event.get("requestContext") or {}
    identity = rc.get("identity") or {}
    return (
        identity.get("userArn") if access_mode() != "legacy" else identity.get("apiKeyId")
    ) or None


def _scopes_from_key_name(name: str) -> frozenset[str]:
    if name == _API_KEY_NAME_PREFIX:
        # Bare key, no suffix -- back-compat, full access. DEPRECATED: it grants
        # every scope by having no discriminator, so it is neither narrowable
        # nor individually attributable. Callers should migrate to a named key
        # (e.g. the `-console-...` key in serverless.yml). Logged with a stable
        # marker so a deployment can alarm on continued use and gate the bare
        # key's removal (planned for a future major) on this going quiet.
        _log.warning(
            "DEPRECATED_BARE_API_KEY_USED: the unsuffixed API key grants all scopes; "
            "migrate to a named scoped key (see serverless.yml apiKeys / docs security)"
        )
        return ALL_SCOPES
    prefix = _API_KEY_NAME_PREFIX + "-"
    if not name.startswith(prefix):
        return frozenset()  # unrecognized key name -- fail closed
    tokens = frozenset(name[len(prefix) :].split("-"))
    return tokens & ALL_SCOPES


def _get_key_scopes(api_key_id: str | None) -> frozenset[str]:
    if not api_key_id:
        return frozenset()

    now = time.time()
    cached = _key_scope_cache.get(api_key_id)
    if cached is not None and (now - cached[1]) < _KEY_SCOPE_CACHE_TTL_SECONDS:
        return cached[0]

    try:
        name = apigateway.get_api_key(apiKey=api_key_id).get("name", "")
    except Exception:
        return frozenset()  # fail closed -- don't cache a transient failure

    scopes = _scopes_from_key_name(name)
    _key_scope_cache[api_key_id] = (scopes, now)
    return scopes


def _parse_json_body(event: dict) -> dict:
    body = event.get("body")
    if not body:
        return {}
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")
    try:
        out = json.loads(body)
    except json.JSONDecodeError as err:
        raise ValueError("Request body is not valid JSON") from err
    if not isinstance(out, dict):
        raise ValueError("Request body must be a JSON object")
    return out


# ---------------------------------------------------------------------------
# Cursor pagination helpers
# ---------------------------------------------------------------------------


def _decode_next_token(token: str | None) -> dict | None:
    if not token:
        return None
    try:
        decoded = base64.urlsafe_b64decode(token.encode()).decode()
        obj = json.loads(decoded)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _encode_next_token(last_evaluated_key: dict | None) -> str | None:
    if not last_evaluated_key:
        return None
    return base64.urlsafe_b64encode(json.dumps(last_evaluated_key).encode()).decode()


# ---------------------------------------------------------------------------
# Optimistic concurrency (lost-update protection)
#
# Config docs (rules, settings) are read-modify-write from clients (CLI/MCP):
# GET -> edit locally -> PUT the whole item. Two writers that both read the
# same version and PUT would silently clobber each other. To make that safe
# without pessimistic locking, guarded writes carry an `expected_rev`: the rev
# the client based its edit on. The put is conditional on the stored rev still
# equalling it (or being absent, for the first guarded write), and the item is
# written with rev = expected_rev + 1. A mismatch -> 409, and the client
# re-reads and retries (compare-and-set). Writers that send no expected_rev
# keep the previous unconditional behaviour (deliberate clobber / bulk load),
# so this is fully backward-compatible.
# ---------------------------------------------------------------------------


class OptimisticLockError(Exception):
    """Raised when a guarded put's expected_rev no longer matches the stored rev."""


def _pop_expected_rev(body: dict) -> int | None:
    """Extract and validate an optional `expected_rev` from a request body.

    Popped (not just read) so it is never persisted as a document field.
    """
    if not isinstance(body, dict) or "expected_rev" not in body:
        return None
    raw = body.pop("expected_rev")
    if isinstance(raw, bool) or not isinstance(raw, (str, int)) or not str(raw).isdigit():
        raise ValueError("expected_rev must be a non-negative integer")
    try:
        rev = int(raw)
    except (TypeError, ValueError) as err:
        raise ValueError("expected_rev must be an integer") from err
    if rev < 0:
        raise ValueError("expected_rev must be >= 0")
    return rev


def _put_with_rev(table, item: dict, expected_rev: int | None) -> dict:
    """Put `item`, guarded by optimistic concurrency when expected_rev is given.

    Returns the item actually written (including the bumped `rev` when
    guarded). Raises OptimisticLockError on a version conflict.
    """
    if expected_rev is None:
        # Legacy callers still advance the revision: an unguarded legacy write
        # must not erase the concurrency fence used by migrating IAM clients.
        fields = (
            ("rule_kind", "rule_id")
            if "rule_kind" in item
            else ("setting_id",)
            if "setting_id" in item
            else ("aws_account_id",)
        )
        current = table.get_item(
            Key={field: item[field] for field in fields}, ConsistentRead=True
        ).get("Item")
        expected_rev = int(current.get("rev") or 0) if isinstance(current, dict) else 0
    written = {**item, "rev": expected_rev + 1}
    condition = Attr("rev").not_exists() if expected_rev == 0 else Attr("rev").eq(expected_rev)
    try:
        table.put_item(Item=written, ConditionExpression=condition)
    except Exception as e:  # noqa: BLE001 -- narrow to the conditional-check case, re-raise the rest
        if "ConditionalCheckFailed" in repr(e):
            raise OptimisticLockError from e
        raise
    return written


def _delete_with_rev(table, key: dict, qs: dict | None) -> None:
    expected = _pop_expected_rev(dict(qs or {}))
    kwargs = {"Key": key}
    if expected is not None:
        kwargs["ConditionExpression"] = (
            Attr("rev").not_exists() if expected == 0 else Attr("rev").eq(expected)
        )
    try:
        table.delete_item(**kwargs)
    except Exception as error:
        if "ConditionalCheckFailed" in repr(error):
            raise OptimisticLockError from error
        raise


def _parse_order(qs: dict[str, str]) -> str:
    order = (qs.get("order") or "desc").lower()
    return order if order in ("asc", "desc") else "desc"


def _parse_limit(qs: dict[str, str], *, default: int = 20, max_limit: int = 200) -> int:
    try:
        n = int(qs.get("page_size") or qs.get("limit") or default)
    except (TypeError, ValueError):
        n = default
    if n < 1:
        n = default
    if n > max_limit:
        n = max_limit
    return n


def _parse_date_range(qs: dict[str, str]) -> tuple[str, str]:
    """
    (date_from, date_to) as "YYYY-MM-DD" strings, UTC, inclusive.
    Defaults to the last 7 days if neither is given -- GET /signals and
    GET /logs's severity/service selectors now query a day-bucketed key
    (see src/infra/partition_keys.py) and can no longer browse unbounded
    history. Raises ValueError on anything malformed, backwards, or
    wider than MAX_DATE_RANGE_DAYS.
    """

    def _parse_day(raw: str):
        try:
            return datetime.strptime(raw, "%Y-%m-%d").date()
        except (TypeError, ValueError):
            raise ValueError(f"Invalid date (expected YYYY-MM-DD): {raw!r}") from None

    today = datetime.now(UTC).date()
    raw_from, raw_to = qs.get("date_from"), qs.get("date_to")

    date_to = _parse_day(raw_to) if raw_to else today
    date_from = _parse_day(raw_from) if raw_from else date_to - timedelta(days=6)

    if date_from > date_to:
        raise ValueError("date_from must be <= date_to")
    if (date_to - date_from).days + 1 > MAX_DATE_RANGE_DAYS:
        raise ValueError(f"date range too wide -- max {MAX_DATE_RANGE_DAYS} days")

    return date_from.strftime("%Y-%m-%d"), date_to.strftime("%Y-%m-%d")


def _date_range_days(date_from: str, date_to: str, *, descending: bool) -> list[str]:
    """["YYYY-MM-DD", ...] for every day in [date_from, date_to], ordered
    newest-first if descending else oldest-first -- matches the
    requested `order` so merge-pagination renders in the right sequence.
    Empty if date_from > date_to (e.g. after cutover-date clamping)."""
    start = datetime.strptime(date_from, "%Y-%m-%d").date()
    end = datetime.strptime(date_to, "%Y-%m-%d").date()
    days = []
    d = start
    while d <= end:
        days.append(d.strftime("%Y-%m-%d"))
        d += timedelta(days=1)
    if descending:
        days.reverse()
    return days


def _query_bucketed_range(
    table,
    hash_attr: str,
    hash_prefix: str,
    days: list[str],
    *,
    scan_forward: bool,
    limit: int,
    cursor: dict[str, Any] | None,
) -> tuple[list[Any], dict[str, Any], bool]:
    """
    Merge-paginate a day-bucketed base-table key (severity_bucket /
    service_bucket) across `days` (already ordered to match the request's
    `order`), draining day N before touching day N+1 within a single
    page. Unlike _list_rules_all_partitions (which caps each partition
    independently and concatenates in a fixed order -- fine for a
    static, order-agnostic rules catalog), /signals and /logs are
    chronological feeds: a burst spanning a UTC-midnight boundary must
    still render in strict order under a strict page_size, not "up to
    len(days) * page_size". Cursor semantics otherwise match
    _list_rules_all_partitions's house style: a day mapped to None was
    already exhausted on a prior page (skip, don't requery); a day
    missing from the cursor hasn't been touched yet (start fresh).
    """
    incoming = cursor or {}
    merged: list[Any] = []
    outgoing: dict[str, Any] = {}
    remaining = limit

    for day in days:
        if remaining <= 0:
            if day in incoming:
                outgoing[day] = incoming[day]  # preserve untouched state
            continue
        if day in incoming and incoming[day] is None:
            outgoing[day] = None  # exhausted on a prior page
            continue

        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key(hash_attr).eq(f"{hash_prefix}#{day}"),
            "ScanIndexForward": scan_forward,
            "Limit": remaining,
        }
        day_esk = incoming.get(day)
        if day_esk:
            kwargs["ExclusiveStartKey"] = day_esk

        resp = table.query(**kwargs)
        items = resp.get("Items", [])
        merged.extend(items)
        remaining -= len(items)
        day_lek = resp.get("LastEvaluatedKey")
        outgoing[day] = day_lek

        if day_lek is not None:
            # This day isn't exhausted (DynamoDB's own ~1MB per-response
            # cap can return fewer than `Limit` items with a non-null
            # LastEvaluatedKey) -- stop the page here rather than
            # advancing to an older/newer day out of chronological
            # order. One query call per day per page, same convention
            # as this file's other per-partition queries (see
            # _list_rules_all_partitions): a call might not fill the
            # remaining budget; the client's next_token continues from
            # here rather than looping server-side to force a full page.
            break

    # A page can end exactly at a day's last item. Unvisited days still
    # require a continuation even when every visited day is exhausted.
    has_next = any(day not in outgoing or outgoing[day] is not None for day in days)
    return merged, outgoing, has_next


# ---------------------------------------------------------------------------
# Responses
# ---------------------------------------------------------------------------


def _to_json_safe(x: Any) -> Any:
    """
    Keep it simple: DynamoDB resource API already returns plain Python types
    for common attrs. If you ever get Decimals, convert them.
    """
    try:
        from decimal import Decimal
    except Exception:
        Decimal = None  # type: ignore

    if Decimal is not None and isinstance(x, Decimal):
        # prefer int if whole, else float
        if x % 1 == 0:
            return int(x)
        return float(x)
    if isinstance(x, dict):
        return {k: _to_json_safe(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_to_json_safe(v) for v in x]
    return x


def _response(status: int, body: Any, *, compact: bool = False) -> dict:
    safe_body = _to_json_safe(body)
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(safe_body, separators=(",", ":") if compact else None),
    }


# ---------------------------------------------------------------------------
# /signals
# ---------------------------------------------------------------------------


def _handle_list_signals(qs: dict[str, str]) -> dict:
    """
    GET /signals

    Supported query shapes (efficient queries with correct pagination):
      1) By severity (base table, day-bucketed under the hood):
         ?severity=HIGH&date_from=2026-08-01&date_to=2026-08-12&order=desc&page_size=20&next_token=...
         date_from/date_to default to the last 7 days if omitted, max
         range MAX_DATE_RANGE_DAYS.

      2) By event_id (GSI: gsi_signal_event_id):
         ?event_id=...&order=desc&page_size=20&next_token=...

      3) By category (GSI: gsi_signal_category_id):
         ?category=...&order=desc&page_size=20&next_token=...

    Exactly one of severity|event_id|category|integration_id is required.
    """
    severity = qs.get("severity")
    event_id = qs.get("event_id")
    category = qs.get("category")

    integration_id = qs.get("integration_id")
    provided = [x for x in (severity, event_id, category, integration_id) if x]
    if len(provided) != 1:
        raise ValueError("Provide exactly one of: severity, event_id, category, integration_id")

    order = _parse_order(qs)
    scan_forward = order == "asc"
    limit = _parse_limit(qs, default=20, max_limit=200)
    esk = _decode_next_token(qs.get("next_token"))

    if severity:
        sev = str(severity).upper()
        if sev not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")

        date_from, date_to = _parse_date_range(qs)
        days = _date_range_days(date_from, date_to, descending=not scan_forward)
        merged, outgoing, has_next = _query_bucketed_range(
            signals_table,
            "severity_bucket",
            sev,
            days,
            scan_forward=scan_forward,
            limit=limit,
            cursor=esk,
        )

        return _response(
            200,
            {
                "query": {"severity": sev, "date_from": date_from, "date_to": date_to},
                "order": order,
                "page_size": limit,
                "items": merged,
                "next_token": _encode_next_token(outgoing) if has_next else None,
                "has_next": has_next,
            },
        )

    if event_id or integration_id:
        index = "gsi_signal_integration" if integration_id else "gsi_signal_event_id"
        field = "integration_id" if integration_id else "event_id"
        value = integration_id or event_id
        kwargs = {
            "IndexName": index,
            "KeyConditionExpression": Key(field).eq(value),
            "ScanIndexForward": scan_forward,
            "Limit": limit,
        }
        if esk:
            kwargs["ExclusiveStartKey"] = esk
        resp = signals_table.query(**kwargs)

        lek = resp.get("LastEvaluatedKey")
        return _response(
            200,
            {
                "query": {field: value, "index": index},
                "order": order,
                "page_size": limit,
                "items": resp.get("Items", []),
                "next_token": _encode_next_token(lek),
                "has_next": lek is not None,
            },
        )

    # category
    kwargs = {
        "IndexName": "gsi_signal_category_id",
        "KeyConditionExpression": Key("category").eq(category),
        "ScanIndexForward": scan_forward,
        "Limit": limit,
    }
    if esk:
        kwargs["ExclusiveStartKey"] = esk
    resp = signals_table.query(**kwargs)

    lek = resp.get("LastEvaluatedKey")
    return _response(
        200,
        {
            "query": {"category": category, "index": "gsi_signal_category_id"},
            "order": order,
            "page_size": limit,
            "items": resp.get("Items", []),
            "next_token": _encode_next_token(lek),
            "has_next": lek is not None,
        },
    )


def _count_signals_for_day(severity: str, day: str) -> int:
    """
    Select=COUNT against one severity_bucket partition ("SEVERITY#DAY").
    Paginates on LastEvaluatedKey rather than trusting a single response's
    Count -- DynamoDB caps a single Query response at ~1MB regardless of
    Select=COUNT, so a genuinely high-volume day would otherwise silently
    under-count instead of erroring, which is worse for a stats endpoint
    than the extra round trips this costs on the rare day that needs them.
    """
    total = 0
    kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("severity_bucket").eq(f"{severity}#{day}"),
        "Select": "COUNT",
    }
    while True:
        resp = signals_table.query(**kwargs)
        total += resp.get("Count", 0)
        lek = resp.get("LastEvaluatedKey")
        if not lek:
            return total
        kwargs["ExclusiveStartKey"] = lek


def _handle_signal_stats(qs: dict[str, str]) -> dict:
    """
    GET /signals/stats

    Signal counts by severity for a date range (defaults to the last 7
    days, same as GET /signals -- see _parse_date_range). One
    Select=COUNT query per (severity, day): severity_bucket's partition
    key already encodes both severity and day together
    ("CRITICAL#2026-08-17"), so there's no single key shape that could
    answer "how many, across N days" in one call -- same day-fan-out
    shape /signals' own severity queries already use (_query_bucketed_range),
    just without a page-size cap since a count, unlike a page of items,
    has no natural stopping point short of the full range. Sequential, not
    threaded: the api Lambda's 25s timeout already has headroom sized for
    a worst-case MAX_DATE_RANGE_DAYS fan-out (see serverless.yml), and
    threaded boto3 calls from worker threads outside the main invocation's
    X-Ray context would log spuriously (context_missing="LOG_ERROR" in
    xray_setup.py) for every single one of up to 31*6=186 calls.
    """
    date_from, date_to = _parse_date_range(qs)
    days = _date_range_days(date_from, date_to, descending=False)

    counts = {sev: 0 for sev in ALLOWED_SEVERITIES}
    for sev in ALLOWED_SEVERITIES:
        for day in days:
            counts[sev] += _count_signals_for_day(sev, day)

    return _response(
        200,
        {
            "date_from": date_from,
            "date_to": date_to,
            "counts": counts,
            "total": sum(counts.values()),
        },
    )


def _handle_rule_metrics(qs: dict[str, str]) -> dict:
    """Return bounded aggregates only; raw customer evidence never leaves Core."""
    date_from, date_to = _parse_date_range(qs)
    days = _date_range_days(date_from, date_to, descending=False)
    groups: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    detection_groups: dict[str, tuple[str, str, str, str, str]] = {}
    partial = False
    for severity in ALLOWED_SEVERITIES:
        items, _cursor, has_next = _query_bucketed_range(
            signals_table,
            "severity_bucket",
            severity,
            days,
            scan_forward=True,
            limit=1000,
            cursor=None,
        )
        partial = partial or has_next
        for item in items:
            rule_id = str(item.get("rule_id") or "unknown")
            rule_version = str(item.get("rule_version") or "legacy")
            release_id = str(item.get("release_id") or "legacy")
            evaluation_mode = str(item.get("evaluation_mode") or "production")
            if qs.get("rule_id") and qs["rule_id"] != rule_id:
                continue
            if qs.get("rule_version") and qs["rule_version"] != rule_version:
                continue
            if qs.get("release_id") and qs["release_id"] != release_id:
                continue
            key = (rule_id, rule_version, release_id, severity, evaluation_mode)
            aggregate = groups.setdefault(
                key,
                {
                    "rule_id": rule_id,
                    "rule_version": rule_version,
                    "release_id": release_id,
                    "severity": severity,
                    "evaluation_mode": evaluation_mode,
                    "detections": 0,
                    "notification_requested": 0,
                    "response_requested": 0,
                    "response_succeeded": 0,
                    "response_outcome_unknown": 0,
                },
            )
            aggregate["detections"] += 1
            aggregate["notification_requested"] += 1 if item.get("notify") is not False else 0
            aggregate["response_requested"] += (
                1 if item.get("response_module") or item.get("response_actions") else 0
            )
            if item.get("detection_id"):
                detection_groups[str(item["detection_id"])] = key
    # IR action records exist only after a rollback-eligible response succeeds.
    # Requested responses with no matching record remain explicitly unknown;
    # they are never guessed as failed.
    succeeded: set[str] = set()
    scan_kwargs: dict[str, Any] = {"ProjectionExpression": "detection_id", "Limit": 1000}
    for _page in range(5):
        response = ir_actions_table.scan(**scan_kwargs)
        actions = response.get("Items", []) if isinstance(response, dict) else []
        if isinstance(actions, list):
            succeeded.update(
                str(item["detection_id"])
                for item in actions
                if isinstance(item, dict) and item.get("detection_id") in detection_groups
            )
        token = response.get("LastEvaluatedKey") if isinstance(response, dict) else None
        if not isinstance(token, dict) or not token:
            break
        scan_kwargs["ExclusiveStartKey"] = token
    for detection_id in succeeded:
        groups[detection_groups[detection_id]]["response_succeeded"] += 1
    for aggregate in groups.values():
        aggregate["response_outcome_unknown"] = max(
            0, aggregate["response_requested"] - aggregate["response_succeeded"]
        )
    return _response(
        200,
        {
            "date_from": date_from,
            "date_to": date_to,
            "partial": partial,
            "privacy": "aggregate-only",
            "groups": sorted(
                groups.values(),
                key=lambda item: (item["rule_id"], str(item["rule_version"]), item["severity"]),
            ),
        },
    )


# ---------------------------------------------------------------------------
# /logs
# ---------------------------------------------------------------------------


def _handle_list_logs(qs: dict[str, str]) -> dict:
    """
    GET /logs

    Supported query shapes (efficient queries with correct pagination):
      1) By service (base table, day-bucketed under the hood):
         ?service=OPENCDR-API&date_from=2026-08-01&date_to=2026-08-12&order=desc&page_size=20&next_token=...
         date_from/date_to default to the last 7 days if omitted, max
         range MAX_DATE_RANGE_DAYS.

      2) By event_id (GSI: gsi_logs_event_id):
         ?event_id=...&order=desc&page_size=20&next_token=...

      3) By event_name (GSI: gsi_activity_name):
         ?event_name=ConsoleLogin&order=desc&page_size=20&next_token=...

    Exactly one of service|event_id|event_name is required.
    """
    service_name = qs.get("service")
    event_id = qs.get("event_id")
    event_name = qs.get("event_name")

    provided = [x for x in (service_name, event_id, event_name) if x]
    if len(provided) != 1:
        raise ValueError("Provide exactly one of: service, event_id, event_name")

    order = _parse_order(qs)
    scan_forward = order == "asc"
    limit = _parse_limit(qs, default=20, max_limit=200)
    esk = _decode_next_token(qs.get("next_token"))

    if service_name:
        date_from, date_to = _parse_date_range(qs)
        days = _date_range_days(date_from, date_to, descending=not scan_forward)
        merged, outgoing, has_next = _query_bucketed_range(
            logs_table,
            "service_bucket",
            service_name,
            days,
            scan_forward=scan_forward,
            limit=limit,
            cursor=esk,
        )

        return _response(
            200,
            {
                "query": {"service": service_name, "date_from": date_from, "date_to": date_to},
                "order": order,
                "page_size": limit,
                "items": merged,
                "next_token": _encode_next_token(outgoing) if has_next else None,
                "has_next": has_next,
            },
        )

    if event_id:
        kwargs = {
            "IndexName": "gsi_logs_event_id",
            "KeyConditionExpression": Key("event_id").eq(event_id),
            "ScanIndexForward": scan_forward,
            "Limit": limit,
        }
        if esk:
            kwargs["ExclusiveStartKey"] = esk
        resp = logs_table.query(**kwargs)
        lek = resp.get("LastEvaluatedKey")
        return _response(
            200,
            {
                "query": {"event_id": event_id, "index": "gsi_logs_event_id"},
                "order": order,
                "page_size": limit,
                "items": resp.get("Items", []),
                "next_token": _encode_next_token(lek),
                "has_next": lek is not None,
            },
        )

    # event_name
    kwargs = {
        "IndexName": "gsi_activity_name",
        "KeyConditionExpression": Key("event_name").eq(event_name),
        "ScanIndexForward": scan_forward,
        "Limit": limit,
    }
    if esk:
        kwargs["ExclusiveStartKey"] = esk
    resp = logs_table.query(**kwargs)
    lek = resp.get("LastEvaluatedKey")
    return _response(
        200,
        {
            "query": {"event_name": event_name, "index": "gsi_activity_name"},
            "order": order,
            "page_size": limit,
            "items": resp.get("Items", []),
            "next_token": _encode_next_token(lek),
            "has_next": lek is not None,
        },
    )


# ---------------------------------------------------------------------------
# /rules (new DB model: PK rule_kind, SK rule_id)
# ---------------------------------------------------------------------------

_RULE_OBSERVATION_FIELDS = {"rev", "timestamp", "created_by", "updated_by", "expected_rev"}


def _canonical_rule(value: Any) -> Any:
    if isinstance(value, list):
        return [_canonical_rule(item) for item in value]
    if isinstance(value, dict):
        return {
            key: _canonical_rule(value[key])
            for key in sorted(value)
            if key not in _RULE_OBSERVATION_FIELDS
        }
    return value


def _rule_catalog_digest() -> str:
    items: list[dict[str, Any]] = []
    for kind in sorted(ALLOWED_RULE_KINDS):
        response = detection_rules_table.query(
            KeyConditionExpression=Key("rule_kind").eq(kind), ConsistentRead=True
        )
        page_items = response.get("Items", []) if isinstance(response, dict) else []
        if isinstance(page_items, list):
            items.extend(unpack_rule_body(item) for item in page_items if isinstance(item, dict))
        last_evaluated_key = (
            response.get("LastEvaluatedKey") if isinstance(response, dict) else None
        )
        while isinstance(last_evaluated_key, dict) and last_evaluated_key:
            response = detection_rules_table.query(
                KeyConditionExpression=Key("rule_kind").eq(kind),
                ConsistentRead=True,
                ExclusiveStartKey=last_evaluated_key,
            )
            page_items = response.get("Items", []) if isinstance(response, dict) else []
            if isinstance(page_items, list):
                items.extend(
                    unpack_rule_body(item) for item in page_items if isinstance(item, dict)
                )
            last_evaluated_key = (
                response.get("LastEvaluatedKey") if isinstance(response, dict) else None
            )
    authored = sorted(
        (_canonical_rule(item) for item in items),
        key=lambda item: (str(item.get("rule_kind")), str(item.get("rule_id"))),
    )
    return hashlib.sha256(
        json.dumps(authored, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def _bump_rule_catalog() -> dict[str, Any]:
    generation = str(uuid.uuid4())
    digest = _rule_catalog_digest()
    now = datetime.now(UTC).isoformat()
    detection_rules_table.update_item(
        Key={"rule_kind": "_meta", "rule_id": "catalog"},
        UpdateExpression="SET generation = :generation, stored_digest = :digest, updated_at = :updated",
        ExpressionAttributeValues={":generation": generation, ":digest": digest, ":updated": now},
    )
    return {"generation": generation, "stored_digest": digest, "updated_at": now}


def _handle_rule_runtime_status() -> dict:
    response = detection_rules_table.get_item(
        Key={"rule_kind": "_meta", "rule_id": "catalog"}, ConsistentRead=True
    )
    item = response.get("Item") or {}
    stored_digest = str(item.get("stored_digest") or _rule_catalog_digest())
    generation = str(item.get("generation") or "")
    signal_generation = str(item.get("signal_observed_generation") or "")
    correlation_generation = str(item.get("correlation_observed_generation") or "")
    from ..infra.runtime_evidence_reader import read_evidence

    evidence = read_evidence(
        detection_rules_table,
        catalog=item,
        configuration=_configuration_status,
        load_rules=lambda: _all_stored_rules(max_items=100),
    )
    return _response(
        200,
        {
            "contract_version": MANAGEMENT_CONTRACT_VERSION,
            "evidence": evidence,
            "status_scope": "catalog_generation_observation",
            "status_limitation": "Aggregate generation observation only; not per-rule activation, all-worker convergence or successful matching",
            "generation": generation,
            "stored_digest": stored_digest,
            "signal_evaluator": {
                "generation": signal_generation,
                "observed_at": item.get("signal_observed_at"),
                "current": bool(generation and signal_generation == generation),
            },
            "correlation_evaluator": {
                "generation": correlation_generation,
                "observed_at": item.get("correlation_observed_at"),
                "current": bool(generation and correlation_generation == generation),
            },
            "status": "verified"
            if generation
            and signal_generation == generation
            and correlation_generation == generation
            else "propagating",
        },
    )


def _all_stored_rules(*, max_items=None, decode_rule=unpack_rule_body) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for kind in sorted(ALLOWED_RULE_KINDS):
        response = detection_rules_table.query(
            KeyConditionExpression=Key("rule_kind").eq(kind),
            ConsistentRead=True,
            **({"Limit": max_items + 1 - len(items)} if max_items is not None else {}),
        )
        items.extend(decode_rule(item) for item in response.get("Items", []))
        if max_items is not None and len(items) > max_items:
            raise ValueError("review_dependency_bound_exceeded")
        while response.get("LastEvaluatedKey"):
            response = detection_rules_table.query(
                KeyConditionExpression=Key("rule_kind").eq(kind),
                ConsistentRead=True,
                ExclusiveStartKey=response["LastEvaluatedKey"],
                **({"Limit": max_items + 1 - len(items)} if max_items is not None else {}),
            )
            items.extend(decode_rule(item) for item in response.get("Items", []))
            if max_items is not None and len(items) > max_items:
                raise ValueError("review_dependency_bound_exceeded")
    return items


def _prepare_release_review(owner, operation):
    from ..management.release_review import prepare

    def load_list(name):
        meta = detection_lists_table.get_item(
            Key={"list_id": name, "item_key": "META"}, ConsistentRead=True
        ).get("Item")
        return {**meta, "values": _active_list_values(meta)} if meta else None

    return prepare(
        ":".join(owner[k] for k in ("account_id", "home_region", "stage")),
        operation,
        observe=_configuration_status,
        load_rules=lambda: _all_stored_rules(max_items=100),
        load_list=load_list,
        with_material=True,
    )


def _handle_plan_rule_release(manifest: dict[str, Any]) -> dict:
    validation = validate_manifest(manifest)
    if not validation["valid"]:
        return _response(400, validation)
    existing = _all_stored_rules()
    operations = plan_release(existing, manifest)
    return _response(
        200,
        {
            **validation,
            "release_id": manifest["release_id"],
            "release_version": manifest["release_version"],
            "plan_digest": plan_digest(existing, manifest),
            "operations": [
                {key: value for key, value in item.items() if key != "payload"}
                for item in operations
            ],
            "counts": {
                action: sum(item["action"] == action for item in operations)
                for action in ("create", "update", "disable", "delete", "unchanged")
            },
        },
    )


def _handle_apply_rule_release(manifest: dict[str, Any], api_key_id: str | None) -> dict:
    validation = validate_manifest(manifest)
    if not validation["valid"]:
        return _response(400, validation)
    existing = _all_stored_rules()
    expected_plan = manifest.get("expected_plan_digest")
    if expected_plan is not None and expected_plan != plan_digest(existing, manifest):
        return _response(
            409, {"message": "Reviewed plan is stale; review a new plan", "completed": []}
        )
    operations = plan_release(existing, manifest)
    completed: list[dict[str, Any]] = []
    try:
        for operation in operations:
            action = operation["action"]
            key = {"rule_kind": operation["rule_kind"], "rule_id": operation["rule_id"]}
            if action == "unchanged":
                completed.append({**key, "action": action})
                continue
            if action == "delete":
                expected = operation.get("expected_rev")
                kwargs: dict[str, Any] = {"Key": key}
                if expected is not None:
                    kwargs.update(
                        {"ConditionExpression": Attr("rev").eq(expected), "ReturnValues": "ALL_OLD"}
                    )
                else:
                    kwargs["ConditionExpression"] = Attr("rev").not_exists()
                detection_rules_table.delete_item(**kwargs)
            else:
                normalized = _normalize_rule_payload(
                    operation["payload"], force_rule_id=operation["rule_id"], actor=api_key_id
                )
                _put_with_rev(detection_rules_table, normalized, operation.get("expected_rev") or 0)
            completed.append({**key, "action": action})
    except Exception as exc:
        if "ConditionalCheckFailed" in repr(exc) or isinstance(exc, OptimisticLockError):
            if completed:
                _bump_rule_catalog()
            return _response(
                409,
                {
                    **validation,
                    "message": "Release conflicted with a concurrent rule change",
                    "completed": completed,
                },
            )
        # A later failure does not undo earlier writes. Return evidence, not an opaque 500.
        if completed:
            _bump_rule_catalog()
        return _response(
            503,
            {
                "message": "Release interrupted; inspect state before retrying",
                "completed": completed,
                "outcome": "partial_or_unknown",
            },
        )
    catalog = _bump_rule_catalog()
    return _response(
        200,
        {
            **validation,
            "release_id": manifest["release_id"],
            "release_version": manifest["release_version"],
            "completed": completed,
            "catalog": catalog,
            "status": "propagating",
        },
    )


def _public_list_metadata(item: dict[str, Any]) -> dict[str, Any]:
    return {
        key: item[key]
        for key in (
            "list_id",
            "matcher",
            "value_type",
            "description",
            "labels",
            "active_version",
            "entry_count",
            "rev",
            "created_at",
            "created_by",
            "updated_at",
            "updated_by",
        )
        if key in item
    }


def _active_list_values(meta: dict[str, Any]) -> list[str]:
    token = str(meta.get("active_version_id") or "")
    if not token:
        return []
    prefix = f"VERSION#{token}#VALUE#"
    values: list[str] = []
    kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("list_id").eq(str(meta["list_id"]))
        & Key("item_key").begins_with(prefix),
        "ConsistentRead": True,
    }
    while True:
        response = detection_lists_table.query(**kwargs)
        values.extend(str(item["value"]) for item in response.get("Items", []))
        cursor = response.get("LastEvaluatedKey")
        if not cursor:
            break
        kwargs["ExclusiveStartKey"] = cursor
    return sorted(values)


def _handle_list_detection_lists(qs: dict[str, str]) -> dict:
    limit = _parse_limit(qs, default=50, max_limit=200)
    kwargs: dict[str, Any] = {
        "IndexName": "gsi_list_metadata",
        "KeyConditionExpression": Key("item_type").eq("METADATA"),
        "Limit": limit,
    }
    cursor = _decode_next_token(qs.get("next_token"))
    if cursor:
        kwargs["ExclusiveStartKey"] = cursor
    response = detection_lists_table.query(**kwargs)
    return _response(
        200,
        {
            "items": [_public_list_metadata(item) for item in response.get("Items", [])],
            "next_token": _encode_next_token(response.get("LastEvaluatedKey")),
        },
    )


def _handle_get_detection_list(list_id: str) -> dict:
    response = detection_lists_table.get_item(
        Key={"list_id": list_id, "item_key": "META"}, ConsistentRead=True
    )
    meta = response.get("Item")
    if not meta:
        return _response(404, {"message": "List not found"})
    return _response(200, {**_public_list_metadata(meta), "values": _active_list_values(meta)})


def _handle_put_detection_list(
    list_id: str | None,
    body: dict[str, Any],
    api_key_id: str | None,
    *,
    create_only: bool = False,
) -> dict:
    document = validate_list_document(body, force_list_id=list_id)
    list_id = document["list_id"]
    current = detection_lists_table.get_item(
        Key={"list_id": list_id, "item_key": "META"}, ConsistentRead=True
    ).get("Item")
    if create_only and current:
        return _response(409, {"message": "List already exists", "current_rev": current.get("rev")})

    expected_rev = _pop_expected_rev(document)
    if current and expected_rev is None:
        raise ValueError("expected_rev is required when updating an existing list")
    if current and expected_rev != int(current.get("rev", 0)):
        return _response(
            409, {"message": "Revision conflict", "current_rev": current.get("rev", 0)}
        )

    now = datetime.now(UTC).isoformat()
    version_token = str(uuid.uuid4())
    next_version = int((current or {}).get("active_version", 0)) + 1
    with detection_lists_table.batch_writer() as batch:
        for value in document["values"]:
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
            batch.put_item(
                Item={
                    "list_id": list_id,
                    "item_key": f"VERSION#{version_token}#VALUE#{digest}",
                    "version": next_version,
                    "value": value,
                }
            )

    meta = {
        "list_id": list_id,
        "item_key": "META",
        "item_type": "METADATA",
        "matcher": document["matcher"],
        "value_type": document["value_type"],
        "description": document["description"],
        "labels": document["labels"],
        "active_version": next_version,
        "active_version_id": version_token,
        "entry_count": len(document["values"]),
        "rev": int((current or {}).get("rev", 0)) + 1,
        "created_at": (current or {}).get("created_at", now),
        "created_by": (current or {}).get("created_by", api_key_id or "unknown"),
        "updated_at": now,
        "updated_by": api_key_id or "unknown",
    }
    try:
        if current:
            detection_lists_table.put_item(
                Item=meta,
                ConditionExpression=Attr("rev").eq(expected_rev),
            )
        else:
            detection_lists_table.put_item(
                Item=meta,
                ConditionExpression=Attr("list_id").not_exists(),
            )
    except Exception as exc:
        if "ConditionalCheckFailed" in repr(exc):
            return _response(409, {"message": "Revision conflict"})
        raise
    return _response(
        201 if current is None else 200,
        {**_public_list_metadata(meta), "values": document["values"]},
    )


def _handle_delete_detection_list(list_id: str, qs: dict | None = None) -> dict:
    meta_key = {"list_id": list_id, "item_key": "META"}
    meta = detection_lists_table.get_item(Key=meta_key, ConsistentRead=True).get("Item")
    if not meta:
        return _response(404, {"message": "List not found"})
    # Capture immutable value keys before deleting metadata. A concurrent update
    # conflicts; a later recreation uses fresh UUIDs and cannot be cleaned up here.
    keys: list[dict[str, str]] = []
    query = {"KeyConditionExpression": Key("list_id").eq(list_id), "ConsistentRead": True}
    while True:
        response = detection_lists_table.query(**query)
        keys.extend(
            {"list_id": list_id, "item_key": item["item_key"]}
            for item in response.get("Items", [])
            if item["item_key"] != "META"
        )
        if not response.get("LastEvaluatedKey"):
            break
        query["ExclusiveStartKey"] = response["LastEvaluatedKey"]
    guard = dict(qs or {})
    guard.setdefault("expected_rev", int(meta.get("rev", 0)))
    _delete_with_rev(detection_lists_table, meta_key, guard)
    with detection_lists_table.batch_writer() as batch:
        for key in keys:
            batch.delete_item(Key=key)
    return _response(200, {"deleted": True, "list_id": list_id})


def _handle_list_rules(qs: dict[str, str]) -> dict:
    """
    GET /rules

    Efficient listing is by rule_kind partition:
      ?rule_kind=signal|correlation|list&order=asc|desc&page_size=50&next_token=...

    If rule_kind is omitted, every partition in _DEFAULT_RULE_LISTING_KINDS
    is queried directly (never a Scan) and merged -- see
    _list_rules_all_partitions. This excludes legacy "list" records by
    default; pass ?rule_kind=list when inventorying data for migration.
    """
    rule_kind = qs.get("rule_kind")
    order = _parse_order(qs)
    scan_forward = order == "asc"
    limit = _parse_limit(qs, default=20, max_limit=200)
    esk = _decode_next_token(qs.get("next_token"))
    tags, untagged = parse_rule_tag_selection(qs.get("tags"), qs.get("untagged"))
    tag_query = {"tags": tags} if tags else {"untagged": True} if untagged else {}

    if rule_kind:
        rk = str(rule_kind).lower()
        if rk not in ALLOWED_RULE_KINDS:
            raise ValueError(f"rule_kind must be one of {sorted(ALLOWED_RULE_KINDS)}")

        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("rule_kind").eq(rk),
            "ScanIndexForward": scan_forward,  # asc/desc by rule_id (sort key)
            "Limit": limit,
        }
        if esk:
            kwargs["ExclusiveStartKey"] = esk

        resp = detection_rules_table.query(**kwargs)
        lek = resp.get("LastEvaluatedKey")
        return _response(
            200,
            {
                "query": {"rule_kind": rk, **tag_query},
                "order": order,
                "page_size": limit,
                "items": _matching_rule_items(resp, tags, untagged=untagged),
                "next_token": _encode_next_token(lek),
                "has_next": lek is not None,
                "notes": "Ordered by rule_id (sort key). If you want time-ordering, add a timestamp GSI.",
            },
        )

    return _list_rules_all_partitions(
        order=order,
        scan_forward=scan_forward,
        limit=limit,
        cursor=esk,
        tags=tags,
        untagged=untagged,
        tag_query=tag_query,
    )


def _matching_rule_items(
    page: dict[str, Any], tags: dict[str, list[str]], *, untagged: bool
) -> list[dict[str, Any]]:
    rules = map(unpack_rule_body, page.get("Items", []))
    return [rule for rule in rules if rule_matches_tag_filter(rule, tags, untagged=untagged)]


def _list_rules_all_partitions(
    *,
    order: str,
    scan_forward: bool,
    limit: int,
    cursor: dict[str, Any] | None,
    tags: dict[str, list[str]],
    untagged: bool,
    tag_query: dict[str, Any],
) -> dict:
    """
    GET /rules with no rule_kind filter.

    There are only as many partitions as _DEFAULT_RULE_LISTING_KINDS, so
    query each directly instead of scanning the whole table. Paginates via
    a compound cursor -- {rule_kind: ExclusiveStartKey_or_None} -- rather
    than a single ExclusiveStartKey: None means that partition was already
    exhausted on a previous page and is skipped; a missing key means start
    that partition from the beginning.

    Each queried partition is capped at `limit` independently, so the
    merged response can return up to len(_DEFAULT_RULE_LISTING_KINDS) *
    limit items -- not truncated to a single global page_size. Getting a
    strict global cap exactly right across independently-paged partitions
    needs a synthetic ExclusiveStartKey built from the last included item,
    not just DynamoDB's own LastEvaluatedKey -- real extra complexity not
    justified for a table that's realistically a few hundred rows at most,
    authored by hand rather than generated by traffic.
    """
    incoming_cursor = cursor or {}
    partitions = sorted(_DEFAULT_RULE_LISTING_KINDS)

    merged_items: list[Any] = []
    outgoing_cursor: dict[str, Any] = {}

    for rk in partitions:
        if rk in incoming_cursor and incoming_cursor[rk] is None:
            # Already exhausted on a previous page -- don't requery it.
            outgoing_cursor[rk] = None
            continue

        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("rule_kind").eq(rk),
            "ScanIndexForward": scan_forward,
            "Limit": limit,
        }
        partition_esk = incoming_cursor.get(rk)
        if partition_esk:
            kwargs["ExclusiveStartKey"] = partition_esk

        resp = detection_rules_table.query(**kwargs)
        merged_items.extend(_matching_rule_items(resp, tags, untagged=untagged))
        outgoing_cursor[rk] = resp.get("LastEvaluatedKey")

    has_next = any(v is not None for v in outgoing_cursor.values())

    return _response(
        200,
        {
            "query": {"queried_partitions": partitions, **tag_query},
            "order": order,
            "page_size": limit,
            "items": merged_items,
            "next_token": _encode_next_token(outgoing_cursor) if has_next else None,
            "has_next": has_next,
            "notes": (
                f"No rule_kind provided: queried every partition ({', '.join(partitions)}) "
                "directly instead of scanning. Each partition is capped at page_size "
                "independently, so this can return up to "
                f"{len(partitions)} x page_size items, not a single global page_size cap."
            ),
        },
    )


def _handle_get_rule(rule_id: str, qs: dict[str, str]) -> dict:
    """
    GET /rules/{rule_id}

    Requires rule_kind (because PK is rule_kind):
      /rules/{rule_id}?rule_kind=signal
    """
    rule_kind = qs.get("rule_kind")
    if not rule_kind:
        raise ValueError("rule_kind query parameter is required for GET /rules/{rule_id}")
    rk = str(rule_kind).lower()
    if rk not in ALLOWED_RULE_KINDS:
        raise ValueError(f"rule_kind must be one of {sorted(ALLOWED_RULE_KINDS)}")

    resp = detection_rules_table.get_item(Key={"rule_kind": rk, "rule_id": rule_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": "Rule not found", "rule_kind": rk, "rule_id": rule_id})
    return _response(200, unpack_rule_body(item))


def _handle_create_rule(body: dict, api_key_id: str | None = None) -> dict:
    """
    POST /rules

    Creates a new rule item with key (rule_kind, rule_id).
    If rule_id omitted, generates UUID.

    Uses a conditional put to prevent overwriting.
    """
    if str(body.get("rule_kind") or "").lower() == "list":
        raise ValueError("rule_kind=list is read-only legacy data; use POST /lists")
    normalized = _normalize_rule_payload(body, force_rule_id=None, actor=api_key_id)

    try:
        detection_rules_table.put_item(
            Item=normalized,
            ConditionExpression="attribute_not_exists(rule_kind) AND attribute_not_exists(rule_id)",
        )
    except Exception as e:
        if "ConditionalCheckFailed" in repr(e):
            return _response(
                409,
                {
                    "message": "Rule already exists (rule_kind + rule_id)",
                    "key": {"rule_kind": normalized["rule_kind"], "rule_id": normalized["rule_id"]},
                },
            )
        raise

    catalog = _bump_rule_catalog()
    return _response(201, {**normalized, "catalog_generation": catalog["generation"]})


def _handle_update_rule(rule_id: str, body: dict, api_key_id: str | None = None) -> dict:
    """
    PUT /rules/{rule_id}?rule_kind=signal|correlation

    Overwrites the existing item (upsert), preserving the key. Supports
    optional optimistic concurrency: pass `expected_rev` (the rev you read)
    to make the write conditional -- a stale rev yields 409 instead of
    silently clobbering a concurrent edit. Omit it for an unconditional
    upsert.
    """
    if str(body.get("rule_kind") or "").lower() == "list":
        raise ValueError("rule_kind=list is read-only legacy data; use PUT /lists/{list_id}")
    expected_rev = _pop_expected_rev(body)
    # must keep key stable
    normalized = _normalize_rule_payload(body, force_rule_id=rule_id, actor=api_key_id)

    try:
        written = _put_with_rev(detection_rules_table, normalized, expected_rev)
    except OptimisticLockError:
        return _response(
            409,
            {
                "message": "Rule was modified concurrently (rev mismatch) -- re-read and retry",
                "rule_id": rule_id,
            },
        )
    catalog = _bump_rule_catalog()
    return _response(200, {**written, "catalog_generation": catalog["generation"]})


def _handle_delete_rule(rule_id: str, qs: dict[str, str]) -> dict:
    """
    DELETE /rules/{rule_id}?rule_kind=signal|correlation
    """
    rule_kind = qs.get("rule_kind")
    if not rule_kind:
        raise ValueError("rule_kind query parameter is required for DELETE /rules/{rule_id}")
    rk = str(rule_kind).lower()
    if rk not in ALLOWED_RULE_KINDS:
        raise ValueError(f"rule_kind must be one of {sorted(ALLOWED_RULE_KINDS)}")

    # fetch for response
    resp = detection_rules_table.get_item(Key={"rule_kind": rk, "rule_id": rule_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": "Rule not found", "rule_kind": rk, "rule_id": rule_id})

    _delete_with_rev(detection_rules_table, {"rule_kind": rk, "rule_id": rule_id}, qs)
    catalog = _bump_rule_catalog()
    return _response(
        200,
        {
            "message": "Rule deleted",
            "rule": unpack_rule_body(item),
            "catalog_generation": catalog["generation"],
        },
    )


def _normalize_rule_payload(
    payload: dict, *, force_rule_id: str | None, actor: str | None = None
) -> dict:
    """
    Normalizes to your current OpenCDR rule table key shape:
      PK: rule_kind
      SK: rule_id

    Keeps your earlier “conditions” style compatible with your engine,
    but does NOT assume a timestamp sort key for versioning.
    """
    if not isinstance(payload, dict):
        raise ValueError("Rule payload must be a JSON object")

    data = dict(payload)

    from ..domain.rule_schema import validate_execution_modes

    validate_execution_modes(data)
    # rule_kind (required)
    rk = str(data.get("rule_kind") or "").lower()
    if rk not in ALLOWED_RULE_KINDS:
        raise ValueError(f"rule_kind is required and must be one of {sorted(ALLOWED_RULE_KINDS)}")
    data["rule_kind"] = rk

    # rule_id
    if force_rule_id:
        data["rule_id"] = force_rule_id
    else:
        data["rule_id"] = str(data.get("rule_id") or uuid.uuid4())

    # Audit metadata. `updated_by` is set from the server-authenticated caller
    # identity (the API key id), NOT from the request body -- a client cannot
    # forge who made the change. Any body-supplied created_by/updated_by is
    # discarded. Falls back to "api" when no key id is resolvable (e.g. local
    # tests / unauthenticated invocations).
    actor_id = actor or "api"
    data.pop("updated_by", None)
    body_created_by = data.pop("created_by", None)
    data.setdefault("created_by", body_created_by if isinstance(body_created_by, str) else actor_id)
    data["updated_by"] = actor_id

    # timestamp is useful for audit (even if not key)
    data["timestamp"] = datetime.now(UTC).isoformat()

    # rule_kind="list" is a different shape entirely -- a static value list
    # referenced by other rules' in_list/not_in_list conditions (list_id ==
    # this rule's rule_id), not a detection rule with conditions/severity/
    # enabled semantics. Previously only loadable via load_rules.sh,
    # bypassing this validation entirely (INFORME-AUTOR-ES.md §3.1).
    if rk == "list":
        values = data.get("values")
        if not isinstance(values, list) or not values:
            raise ValueError("values must be a non-empty list for rule_kind=list")
        return {
            **data,
            "rule_kind": "list",
            "rule_id": data["rule_id"],
            "values": [str(v) for v in values],
        }

    if "tags" in data:
        data["tags"] = normalize_rule_tags(data["tags"])

    # enabled / notify defaults
    if "enabled" not in data:
        data["enabled"] = True
    else:
        data["enabled"] = bool(data["enabled"])

    if "notify" not in data:
        data["notify"] = True
    elif not isinstance(data["notify"], bool):
        raise ValueError("notify must be boolean")

    # severity for signal rules (recommended)
    if "severity" in data and data["severity"] is not None:
        sev = str(data["severity"]).upper()
        if sev not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}")
        data["severity"] = sev

    # response_module -- empty/absent is valid (visibility-only rule); a
    # non-empty value must be a real, registered handler. Previously
    # unvalidated: a typo was silently accepted here and only surfaced much
    # later as IR_UNKNOWN_RESPONSE_MODULE in responder's logs, if anyone
    # happened to notice -- exactly the kind of setup mistake this exists
    # to catch immediately instead.
    response_module = data.get("response_module")
    if response_module:
        if response_module not in ALLOWED_RESPONSE_MODULES:
            raise ValueError(
                f"response_module must be one of {sorted(ALLOWED_RESPONSE_MODULES)} or empty"
            )

    response_actions = data.get("response_actions", [])
    validate_response_actions(response_actions)
    if response_module and response_actions:
        raise ValueError("response_module and response_actions cannot both be configured")

    from ..domain.rule_schema import (
        ARRAY_ANY_IN_LIST_OP,
        _validate_conditions,
        iter_rule_conditions,
        validate_rule_document,
    )

    if "any_of" in data:
        raise ValueError("Use the bounded any_of condition operator, not a root field")
    # New operators are always strictly validated, including their branches.
    # Existing legacy field-root behavior remains unchanged for older operators.
    for key in ("conditions", "signal_conditions"):
        for condition in data.get(key) or []:
            if isinstance(condition, dict) and condition.get("op") in {
                "any_of",
                "boolean_equals",
                "array_contains",
                ARRAY_ANY_IN_LIST_OP,
            }:
                _validate_conditions([condition], key, require_nonempty=True)

    if response_module or response_actions:
        source_conditions = []
        for field in ("conditions", "signal_conditions"):
            values = data.get(field) or []
            if not isinstance(values, list):
                raise ValueError(f"{field} must be a list")
            source_conditions.extend(values)
        if any(
            isinstance(c, dict)
            and (
                c.get("field") == "integration_id"
                or (c.get("field") == "source" and c.get("value") in ("falco", "custom"))
            )
            for c in iter_rule_conditions(data)
        ):
            raise ValueError("AWS response modules are not supported for Falco/custom integrations")

    # conditions: accept either your newer list-of-conditions (field/op/value) or older formats
    conditions = data.get("conditions")
    if conditions is None:
        conditions = []
    if not isinstance(conditions, list):
        raise ValueError("conditions must be a list")

    norm_conditions = []
    for i, c in enumerate(conditions):
        if not isinstance(c, dict):
            raise ValueError(f"conditions[{i}] must be an object")

        if c.get("op") in ("any_of", ARRAY_ANY_IN_LIST_OP):
            norm_conditions.append(c)
            continue

        # Accept canonical OpenCDR condition schema from your examples:
        #   { "field": "...", "op": "...", "value": ... }
        field = c.get("field")
        op = c.get("op")
        value = c.get("value")

        if not isinstance(field, str) or not field.strip():
            raise ValueError(f"conditions[{i}].field must be a non-empty string")

        # Field-root allowlist (see ALLOWED_FIELD_ROOTS). The runtime engine
        # already refuses underscore-prefixed getattr traversal; this is the
        # write-time half -- a soft signal by default (so a customer rule with
        # an unrecognized root is logged, not rejected), a hard reject under
        # STRICT_RULE_VALIDATION.
        field_root = field.strip().split(".", 1)[0]
        if field_root not in ALLOWED_FIELD_ROOTS:
            if _strict_rule_validation():
                raise ValueError(
                    f"conditions[{i}].field root {field_root!r} is not an allowed field root "
                    f"(one of {sorted(ALLOWED_FIELD_ROOTS)})"
                )
            _log.warning(
                "api: rule condition[%d] uses unrecognized field root %r (path=%r) -- "
                "allowed under STRICT_RULE_VALIDATION=off, but it cannot match a real event",
                i,
                field_root,
                field,
            )

        if not isinstance(op, str) or op not in ALLOWED_CONDITION_OPS:
            raise ValueError(f"conditions[{i}].op must be one of {sorted(ALLOWED_CONDITION_OPS)}")

        # value can be str/bool/number/list depending on op
        list_id = c.get("list_id")
        if op in {"in", "not_in"}:
            if not isinstance(value, list) or not value:
                raise ValueError(f"conditions[{i}].value must be a non-empty list for op={op}")
        elif op in _LIST_CONDITION_OPS:
            # References a reusable /lists resource by id rather than an
            # inline value -- detection_engine.evaluate_condition looks it
            # up as lists[list_id], not conditions[i].value.
            if not isinstance(list_id, str) or not list_id.strip():
                raise ValueError(f"conditions[{i}].list_id is required for op={op}")
        elif op in _NO_VALUE_CONDITION_OPS:
            # allow value omitted or any
            pass
        else:
            if value is None:
                raise ValueError(f"conditions[{i}].value is required for op={op}")

        if op in _REGEX_CONDITION_OPS:
            # Validate with the SAME engine the detection engine runs (`regex`,
            # a superset of stdlib `re`), so a pattern accepted here can't be
            # rejected at runtime or vice-versa.
            try:
                regex.compile(value)
            except (regex.error, TypeError) as exc:
                raise ValueError(f"conditions[{i}].value is not a valid regex: {exc}") from exc

            # ReDoS advisory. The runtime timeout (detection_engine) is the hard
            # guarantee; this is an early, best-effort heads-up about the most
            # common catastrophic-backtracking shape -- a quantified group whose
            # body is itself quantified, e.g. (a+)+ / (a*)* / (a+)*. Warn by
            # default (never reject a customer's existing rule mid-release);
            # reject only under STRICT_RULE_VALIDATION, mirroring field roots.
            if _NESTED_QUANTIFIER_RE.search(value):
                if _strict_rule_validation():
                    raise ValueError(
                        f"conditions[{i}].value has a nested quantifier "
                        f"(catastrophic-backtracking risk): {value!r}"
                    )
                _log.warning(
                    "api: rule condition[%d] regex %r has a nested quantifier "
                    "(ReDoS risk) -- allowed under STRICT_RULE_VALIDATION=off; the "
                    "detection engine bounds evaluation time regardless",
                    i,
                    value,
                )

        norm_condition = {"field": field, "op": op, "value": value}
        if op in _LIST_CONDITION_OPS:
            norm_condition["list_id"] = list_id
        norm_conditions.append(norm_condition)

    data["conditions"] = norm_conditions

    # Correlation-specific sanity bounds -- catches an obviously-wrong
    # threshold/time_window_seconds at rule-creation time instead of
    # letting it reach the correlation engine unchecked.
    if rk == "correlation":
        if "threshold" in data and data["threshold"] is not None:
            try:
                threshold = int(data["threshold"])
            except (TypeError, ValueError) as exc:
                raise ValueError("threshold must be an integer") from exc
            if not (MIN_THRESHOLD <= threshold <= MAX_THRESHOLD):
                raise ValueError(f"threshold must be between {MIN_THRESHOLD} and {MAX_THRESHOLD}")
            data["threshold"] = threshold

        if "time_window_seconds" in data and data["time_window_seconds"] is not None:
            try:
                time_window_seconds = int(data["time_window_seconds"])
            except (TypeError, ValueError) as exc:
                raise ValueError("time_window_seconds must be an integer") from exc
            if not (MIN_TIME_WINDOW_SECONDS <= time_window_seconds <= MAX_TIME_WINDOW_SECONDS):
                raise ValueError(
                    f"time_window_seconds must be between {MIN_TIME_WINDOW_SECONDS} and {MAX_TIME_WINDOW_SECONDS}"
                )
            data["time_window_seconds"] = time_window_seconds

    # Keep payload clean-ish (optional)
    # data.pop("targets", None)
    # data.pop("ips", None)

    if any(c.get("op") == ARRAY_ANY_IN_LIST_OP for c in iter_rule_conditions(data)):
        validate_rule_document(data)
    return data


# ---------------------------------------------------------------------------
# /settings
# ---------------------------------------------------------------------------

_REDACTED = "***REDACTED***"


def _mask_secret(value: Any) -> Any:
    """Redact a secret value, preserving enough shape to show it's set."""
    if not isinstance(value, str) or not value:
        return value
    return _REDACTED


def _redact_settings(item: dict) -> dict:
    """
    Return a copy of a settings item with plaintext integration secrets
    (Slack/Discord webhook URLs, Jira API tokens, custom webhook headers)
    masked. Never mutates the input or the DynamoDB item.
    """
    redacted = dict(item)
    channels = redacted.get("channels")
    if not isinstance(channels, dict):
        return redacted

    new_channels = {
        name: dict(cfg) if isinstance(cfg, dict) else cfg for name, cfg in channels.items()
    }

    for cfg in new_channels.values():
        if isinstance(cfg, dict) and "destination_ref" in cfg:
            cfg["destination_ref"] = _REDACTED
    for channel_name, field_name in SECRET_CHANNEL_FIELDS:
        cfg = new_channels.get(channel_name)
        if isinstance(cfg, dict) and field_name in cfg:
            cfg[field_name] = _mask_secret(cfg[field_name])

    webhook_cfg = new_channels.get("webhook")
    if isinstance(webhook_cfg, dict) and isinstance(webhook_cfg.get("targets"), list):
        new_targets = []
        for target in webhook_cfg["targets"]:
            if not isinstance(target, dict):
                new_targets.append(target)
                continue
            new_target = dict(target)
            headers = new_target.get("headers")
            if isinstance(headers, dict):
                new_target["headers"] = {k: _mask_secret(v) for k, v in headers.items()}
            new_targets.append(new_target)
        webhook_cfg = dict(webhook_cfg)
        webhook_cfg["targets"] = new_targets
        new_channels["webhook"] = webhook_cfg

    redacted["channels"] = new_channels
    return redacted


def _handle_get_settings(setting_id: str) -> dict:
    resp = settings_table.get_item(Key={"setting_id": setting_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": f"Settings {setting_id} not found"})
    return _response(200, _redact_settings(item))


def _handle_create_settings(setting_id: str, body: dict, api_key_id: str | None = None) -> dict:
    normalized = _normalize_settings_payload(body, setting_id=setting_id, actor=api_key_id)

    try:
        settings_table.put_item(
            Item=normalized,
            ConditionExpression="attribute_not_exists(setting_id)",
        )
    except Exception as e:
        if "ConditionalCheckFailed" in repr(e):
            return _response(409, {"message": f"Settings {setting_id} already exists"})
        raise

    return _response(201, normalized)


def _handle_upsert_settings(setting_id: str, body: dict, api_key_id: str | None = None) -> dict:
    """
    PUT /settings/{setting_id}

    Supports optional optimistic concurrency via `expected_rev` -- since the
    settings write is a read-modify-write from the client, a stale rev yields
    409 rather than silently overwriting a concurrent change. Omit it for an
    unconditional upsert.
    """
    expected_rev = _pop_expected_rev(body)
    normalized = _normalize_settings_payload(body, setting_id=setting_id, actor=api_key_id)
    try:
        written = _put_with_rev(settings_table, normalized, expected_rev)
    except OptimisticLockError:
        return _response(
            409,
            {
                "message": "Settings were modified concurrently (rev mismatch) -- re-read and retry",
                "setting_id": setting_id,
            },
        )
    return _response(200, written)


def _handle_delete_settings(setting_id: str, qs: dict | None = None) -> dict:
    resp = settings_table.get_item(Key={"setting_id": setting_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": f"Settings {setting_id} not found"})
    _delete_with_rev(settings_table, {"setting_id": setting_id}, qs)
    _delete_secret_refs(item)
    return _response(200, {"message": "Settings deleted", "settings": item})


def _resolve_redacted_secrets(data: dict, *, setting_id: str) -> None:
    """
    GET always masks secrets to _REDACTED (_mask_secret above), so any
    client that fetches settings, merges in a change, and writes the
    whole document back (scripts/opencdr.py's settings set, and any
    well-behaved UI) will resubmit that sentinel string for every
    untouched secret field -- without this, _externalize_secrets would
    treat "***REDACTED***" as a brand new real secret and write it to
    SSM verbatim, silently corrupting a previously-configured
    integration on any write that so much as touches a sibling field.
    Treat _REDACTED as "leave unchanged": replace it with whatever's
    actually stored today (almost always an existing ssm: ref, which
    _externalize_secrets then correctly leaves alone) before
    externalizing anything.
    """
    locations = iter_secret_locations(data.get("channels"))
    if not any(container.get(key) == _REDACTED for container, key, _ in locations):
        return  # avoid a GetItem when nothing needs resolving

    existing_item = settings_table.get_item(Key={"setting_id": setting_id}).get("Item") or {}
    existing_values = {
        path_parts: container.get(key)
        for container, key, path_parts in iter_secret_locations(existing_item.get("channels"))
    }
    for container, key, path_parts in locations:
        if container.get(key) == _REDACTED:
            container[key] = existing_values.get(path_parts, "")


def _externalize_secrets(data: dict, *, setting_id: str) -> None:
    """
    Replaces real secret values under data["channels"] with `ssm:`
    references, writing the real values to SSM Parameter Store
    (SecureString) under a unique immutable name as a side effect. Failed
    document writes can leave unreferenced versions; do not delete them after
    an ambiguous timeout because the document write may have committed.
    A value that's empty or already an
    `ssm:` reference (unchanged from a prior read/write) is left alone.
    """
    for container, key, path_parts in iter_secret_locations(data.get("channels")):
        value = container.get(key)
        if isinstance(value, str) and value and not is_ssm_ref(value):
            # Immutable per-write names keep rejected/concurrent updates from
            # changing a secret referenced by the currently committed document.
            param_name = ssm_param_name(setting_id, *path_parts, "versions", uuid.uuid4().hex)
            ssm.put_parameter(Name=param_name, Value=value, Type="SecureString", Overwrite=False)
            container[key] = ssm_ref(param_name)


def _delete_secret_refs(item: dict) -> None:
    """Best-effort cleanup of SSM parameters referenced by a deleted
    settings item -- the DynamoDB row is already gone by the time this
    runs, so a failure here is logged-and-swallowed, not raised."""
    names = [
        ssm_ref_param_name(container[key])
        for container, key, _ in iter_secret_locations(item.get("channels"))
        if is_ssm_ref(container.get(key))
    ]
    if not names:
        return
    try:
        for i in range(0, len(names), 10):
            ssm.delete_parameters(Names=names[i : i + 10])
    except Exception as e:
        # Genuinely swallowed (see docstring), but was previously silent
        # about it too -- this file doesn't use the shared Logger other
        # handlers do, so a plain print is what actually reaches
        # CloudWatch here, not a new logging pattern for this one path.
        print(f"WARN: failed to delete SSM parameter(s) {names}: {e!r}")


def _normalize_settings_payload(
    payload: dict, *, setting_id: str, actor: str | None = None
) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Settings payload must be a JSON object")

    data = deepcopy(payload)
    data["setting_id"] = setting_id
    data["timestamp"] = datetime.now(UTC).isoformat()
    # Server-controlled audit attribution -- never trust a body-supplied actor.
    data.pop("updated_by", None)
    data["updated_by"] = actor or "api"

    if "notifications_enabled" not in data:
        data["notifications_enabled"] = True
    else:
        data["notifications_enabled"] = bool(data["notifications_enabled"])

    channels = data.get("channels") or {}
    if not isinstance(channels, dict):
        raise ValueError("channels must be an object")

    # optional shape checks
    for name in ("discord", "slack", "email", "webhook"):
        if name not in channels:
            continue
        ch = channels[name]
        if not isinstance(ch, dict):
            raise ValueError(f"channels.{name} must be an object")
        if "enabled" in ch and not isinstance(ch["enabled"], bool):
            raise ValueError(f"channels.{name}.enabled must be boolean")

    for name, cfg in channels.items():
        if isinstance(cfg, dict) and "destination_ref" in cfg:
            from ..notifier.managed import validate_channel

            if setting_id != "global":
                raise ValueError("Notification destinations require global settings")
            validate_channel({"stage": DEPLOYMENT_STAGE}, name, cfg)

    data["channels"] = channels
    _resolve_redacted_secrets(data, setting_id=setting_id)
    _externalize_secrets(data, setting_id=setting_id)
    return data


# ---------------------------------------------------------------------------
# /ir-roles
# ---------------------------------------------------------------------------
#
# Maps an AWS account to the IAM role the responder assumes when acting on a
# detection from that account (src/handlers/responder.py _resolve_role_arn).
# An account with no row here falls back to OPENCDR_IR_ROLE_ARN -- this
# table is how additional (non-home) accounts get onboarded for multi-
# account incident response. NOTE: a write here directly controls which AWS
# role the responder may assume -- treat it as at least as sensitive as the
# settings endpoint's integration secrets.


def _handle_list_ir_roles(qs: dict[str, str]) -> dict:
    """
    GET /ir-roles

    This table is admin-sized (one row per onboarded AWS account), so an
    unfiltered Scan is fine here -- unlike /rules or /signals, there's no
    natural partition-key filter to query on instead.
    """
    limit = _parse_limit(qs, default=20, max_limit=200)
    esk = _decode_next_token(qs.get("next_token"))

    scan_kwargs: dict[str, Any] = {"Limit": limit}
    if esk:
        scan_kwargs["ExclusiveStartKey"] = esk

    resp = ir_account_roles_table.scan(**scan_kwargs)
    lek = resp.get("LastEvaluatedKey")
    return _response(
        200,
        {
            "page_size": limit,
            "items": resp.get("Items", []),
            "next_token": _encode_next_token(lek),
            "has_next": lek is not None,
        },
    )


def _handle_get_ir_role(account_id: str) -> dict:
    resp = ir_account_roles_table.get_item(Key={"aws_account_id": account_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": f"No IR role mapping for account {account_id}"})
    return _response(200, item)


def _handle_create_ir_role(body: dict, api_key_id: str | None = None) -> dict:
    normalized = _normalize_ir_role_payload(body, force_account_id=None, actor=api_key_id)

    try:
        ir_account_roles_table.put_item(
            Item=normalized,
            ConditionExpression="attribute_not_exists(aws_account_id)",
        )
    except Exception as e:
        if "ConditionalCheckFailed" in repr(e):
            return _response(
                409,
                {
                    "message": f"IR role mapping already exists for account {normalized['aws_account_id']}"
                },
            )
        raise

    return _response(201, normalized)


def _handle_upsert_ir_role(account_id: str, body: dict, api_key_id: str | None = None) -> dict:
    expected_rev = _pop_expected_rev(body)
    normalized = _normalize_ir_role_payload(body, force_account_id=account_id, actor=api_key_id)
    try:
        written = _put_with_rev(ir_account_roles_table, normalized, expected_rev)
    except OptimisticLockError:
        return _response(409, {"message": "IR role was modified concurrently (rev mismatch)"})
    return _response(200, written)


def _handle_delete_ir_role(account_id: str, qs: dict | None = None) -> dict:
    resp = ir_account_roles_table.get_item(Key={"aws_account_id": account_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": f"No IR role mapping for account {account_id}"})
    _delete_with_rev(ir_account_roles_table, {"aws_account_id": account_id}, qs)
    return _response(200, {"message": "IR role mapping deleted", "ir_role": item})


def _normalize_ir_role_payload(
    payload: dict, *, force_account_id: str | None, actor: str | None = None
) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("IR role payload must be a JSON object")

    data = dict(payload)
    # Server-controlled audit attribution -- never trust a body-supplied actor.
    data.pop("updated_by", None)
    data["updated_by"] = actor or "api"

    account_id = force_account_id or data.get("aws_account_id")
    if not account_id or not isinstance(account_id, str):
        raise ValueError("aws_account_id is required")
    if not account_id.isdigit() or len(account_id) != 12:
        raise ValueError("aws_account_id must be a 12-digit AWS account ID")
    data["aws_account_id"] = account_id

    role_arn = data.get("role_arn")
    if not role_arn or not isinstance(role_arn, str) or not role_arn.startswith("arn:aws:iam::"):
        raise ValueError("role_arn is required and must be an IAM role ARN (arn:aws:iam::...)")

    # The account embedded in the role ARN must match aws_account_id. Without
    # this, a caller could map account A to a role in an unrelated account B
    # (arn:aws:iam::B:role/...), turning the responder into a confused deputy
    # that assumes a role in an account this mapping does not name. Tenant
    # ownership of the account is a separate, still-open backend concern (see
    # the MCP hardening report) -- this only closes the ARN/account mismatch.
    arn_match = _IR_ROLE_ARN_RE.match(role_arn)
    if not arn_match:
        raise ValueError(
            "role_arn must be an IAM role ARN of the form arn:aws:iam::<account>:role/<name>"
        )
    if arn_match.group(1) != account_id:
        raise ValueError(
            "role_arn account does not match aws_account_id -- cross-account role mapping refused"
        )

    if "enabled" not in data:
        data["enabled"] = True
    elif not isinstance(data["enabled"], bool):
        raise ValueError("enabled must be boolean")

    data["updated_at"] = datetime.now(UTC).isoformat()
    return data


def _handle_list_ir_actions(qs: dict[str, str]) -> dict:
    """
    GET /ir-actions

    Same reasoning as _handle_list_ir_roles: admin-sized table (one row per
    executed rollback-eligible IR action, 90-day TTL -- see responder.py's
    ttl_expires_at usage), so an unfiltered Scan is fine here.
    """
    limit = _parse_limit(qs, default=20, max_limit=200)
    esk = _decode_next_token(qs.get("next_token"))

    scan_kwargs: dict[str, Any] = {"Limit": limit}
    if esk:
        scan_kwargs["ExclusiveStartKey"] = esk

    resp = ir_actions_table.scan(**scan_kwargs)
    lek = resp.get("LastEvaluatedKey")
    return _response(
        200,
        {
            "page_size": limit,
            "items": resp.get("Items", []),
            "next_token": _encode_next_token(lek),
            "has_next": lek is not None,
        },
    )


def _handle_get_ir_action(detection_id: str) -> dict:
    resp = ir_actions_table.get_item(Key={"detection_id": detection_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": f"No IR action recorded for detection {detection_id}"})
    return _response(200, item)


def _handle_rollback_ir_action(
    detection_id: str, body: dict | None = None, api_key_id: str | None = None
) -> dict:
    """
    POST /ir-actions/{detection_id}/rollback

    Does not call dredge directly -- enqueues onto ir-rollback-queue and
    lets rollbackHandler (src/handlers/ir_rollback.py) execute it, same
    async/decoupled shape as the original action pipeline (processor ->
    outbox -> responder), which gets the rate-limit/dry-run safety wiring
    for free by going through the same kind of consumer instead of a
    synchronous call from this Lambda.

    Sets rollback_status="pending" here, before the message is even
    consumed -- so a client polling GET /ir-actions/{id} right after this
    202 sees "pending" immediately, not "not started" for however long the
    queue takes to drain. rollbackHandler transitions pending ->
    succeeded/failed once it actually runs. See docs/incident-response.md#rollback.
    """
    resp = ir_actions_table.get_item(Key={"detection_id": detection_id})
    item = resp.get("Item")
    if not item:
        return _response(404, {"message": f"No IR action recorded for detection {detection_id}"})

    if not item.get("rollback_supported"):
        return _response(
            400,
            {
                "message": f"Rollback is not supported for this action (response_module={item.get('response_module')})"
            },
        )

    if item.get("rolled_back"):
        return _response(409, {"message": "This action has already been rolled back"})

    if item.get("rollback_status") == "pending":
        return _response(409, {"message": "A rollback for this action is already in progress"})

    if not IR_ROLLBACK_QUEUE_URL:
        return _response(500, {"message": "IR_ROLLBACK_QUEUE_URL not configured"})

    sqs.send_message(
        QueueUrl=IR_ROLLBACK_QUEUE_URL, MessageBody=json.dumps({"detection_id": detection_id})
    )

    # Audit metadata for the rollback request. The actor identity is taken
    # from the authenticated API key id (server-controlled), NOT from the
    # request body -- a caller cannot forge who they are. `interface`/`reason`
    # are client-supplied context only. `reason` is length-capped so a client
    # can't stuff an unbounded blob into the item.
    body = body or {}
    reason = body.get("reason")
    interface = body.get("interface")
    now_iso = datetime.now(UTC).isoformat()
    set_parts = [
        "rollback_status = :status",
        "rollback_updated_at = :ts",
        "rollback_requested_at = :ts",
    ]
    values: dict[str, Any] = {":status": "pending", ":ts": now_iso}
    if api_key_id:
        set_parts.append("rollback_requested_by = :actor")
        values[":actor"] = api_key_id
    if isinstance(interface, str) and interface:
        set_parts.append("rollback_requested_via = :iface")
        values[":iface"] = interface[:64]
    if isinstance(reason, str) and reason.strip():
        set_parts.append("rollback_reason = :reason")
        values[":reason"] = reason.strip()[:1024]

    try:
        ir_actions_table.update_item(
            Key={"detection_id": detection_id},
            UpdateExpression="SET " + ", ".join(set_parts) + " REMOVE rollback_error",
            ExpressionAttributeValues=values,
        )
    except Exception:
        # Best-effort -- the rollback is already enqueued and will run
        # regardless; a client that polls before rollbackHandler picks it
        # up just sees the pre-existing status for a bit longer.
        pass

    return _response(202, {"message": "Rollback enqueued", "detection_id": detection_id})


# ---------------------------------------------------------------------------
# Docs
# ---------------------------------------------------------------------------


def _help_payload() -> dict:
    return {
        "service": SERVICE,
        "lambda_name": LAMBDA_NAME,
        "endpoints": {
            "/integrations": {
                "method": "GET",
                "description": "Parser catalog and ingestion bucket",
            },
            "/integrations/{id}": {
                "methods": ["GET", "PUT"],
                "notes": "settings scope for updates; expected_rev required",
            },
            "/integrations/{id}/preview": {
                "method": "POST",
                "notes": "Executes parser with one sample; settings scope",
            },
            "/integrations/{id}/jobs": {"method": "GET"},
            "/integrations/{id}/jobs/{job_id}": {"method": "GET"},
            "/integrations/{id}/jobs/{job_id}/replay": {
                "method": "POST",
                "notes": "Analysis only; settings scope",
            },
            "/status": {"method": "GET"},
            "/help": {"method": "GET"},
            "/lists": {
                "methods": ["GET", "POST"],
                "description": "List or create reusable, versioned exact/CIDR detection lists.",
                "required_fields": ["list_id", "matcher", "values"],
                "optional_metadata": ["value_type", "description", "labels"],
            },
            "/lists/{list_id}": {
                "methods": ["GET", "PUT", "DELETE"],
                "notes": "PUT requires matcher and values; existing-list updates also require expected_rev from GET. Every update activates a new immutable value snapshot. DELETE removes all versions.",
            },
            "/detections/feed": {
                "method": "GET",
                "description": "IAM-only durable signals and correlations in commit order. Browsing does not acknowledge receipt.",
                "query_params": {
                    "limit": "1..100 (default 100).",
                    "cursor": "Opaque position from this deployment's previous feed page.",
                    "start": "earliest (default) or latest. Cannot combine latest with cursor.",
                },
                "notes": "410 retention_gap requires explicit reviewed reconciliation after retained-source backfill. Feed 1.1 marks historical entries; history completeness is not guaranteed.",
            },
            "/library/items/{content_id}/tests": {
                "methods": ["POST", "GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/items/{content_id}/tests/{record_id}": {
                "methods": ["GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/items/{content_id}/imports": {
                "methods": ["POST"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/items/{content_id}/runtime-imports": {
                "methods": ["POST"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/releases/{release_id}/compilations": {
                "methods": ["POST", "GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/releases/{release_id}/compilations/{record_id}": {
                "methods": ["GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/releases/{release_id}/mappings": {
                "methods": ["POST", "GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/releases/{release_id}/mappings/{record_id}": {
                "methods": ["GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/items/{content_id}/runtime-source": {
                "methods": ["GET"],
                "notes": "Native authoring evidence/import/compile capability; see docs/p3-authoring.md. No runtime promotion.",
            },
            "/library/items": {
                "methods": ["GET", "POST"],
                "notes": "IAM owner-wide draft library; create needs kind, runtime_id, title, description, request_id and reason. GET uses limit 1..50 and after. Saving does not activate or validate runtime content.",
            },
            "/library/items/{content_id}": {
                "methods": ["GET", "PUT"],
                "notes": "PUT title, description, archived with expected_rev, request_id and reason. Immutable runtime identity. Archive preserves versions and frozen snapshots.",
            },
            "/library/items/{content_id}/versions": {
                "methods": ["GET", "POST"],
                "notes": "POST document (64 KiB maximum), dependencies [{content_id,version,artifact_sha256}], declared provenance, expected_rev, request_id, reason. Immutable drafts remain validation_state=not_run. GET paginates with numeric after.",
            },
            "/library/items/{content_id}/versions/{version}": {
                "methods": ["GET"],
                "notes": "Read immutable metadata; append /artifact for the checksum-verified document and declared provenance.",
            },
            "/library/items/{content_id}/history": {
                "methods": ["GET"],
                "notes": "Retained signer/reason/revision audit; numeric after pagination.",
            },
            "/library/releases": {
                "methods": ["GET", "POST"],
                "notes": "Freeze title, description, pinned items, request_id, reason. Resolves at most 25 dependency items. A frozen snapshot is unvalidated, unapproved and undeployed.",
            },
            "/library/releases/{release_id}": {
                "methods": ["GET"],
                "notes": "Immutable snapshot metadata; append /artifact for its checksum-verified manifest. No apply or delete route.",
            },
            "/configuration/inventory": {
                "methods": ["GET"],
                "notes": "IAM metadata enumeration; kind settings|integrations, page_size 1..100, next_token. One bounded metadata scan per page, generation-bound cursor; empty pages may continue. No secret values. Not a snapshot.",
            },
            "/reviews/preflight": {
                "methods": ["POST"],
                "notes": "Versioned read-only rule review classification: {operation} accepts exact release.apply or rule/list package.apply. Operator IAM plus current owner read/review scope. Returns owner/actor-bound plan, opaque native content/material digests, generation, required_access and response_required, valid at most 60 seconds. Stores no preflight or review and executes no writes. Optional /reviews POST preflight must match fresh normal compilation; response grants and peer approval remain separate.",
            },
            "/reviews/resources": {
                "methods": ["POST"],
                "notes": "Versioned read-only exact revision lookup: resources contains 1..50 unique rule(signal|correlation)/list selectors. Owner/actor/generation bound; verified absence is exists=false/revision_known=true/rev=0. Existing unknown revisions return rev=null; denied, unreadable or changing observations return no partial result. No rule documents or list values are returned. Preflight and proposal CAS remain mandatory.",
            },
            "/reviews/context-list-scope": {
                "methods": ["POST"],
                "notes": "Read-only scope evidence for one critical EC2 Context list put. Submit operation, recipient_account_id and event_region. Requires current owner visibility and review access. Returns a narrow projection bound to the same native v1 preflight; no proposal, raw rule or list snapshot, or scope reservation.",
            },
            "/reviews": {
                "methods": ["GET", "POST"],
                "notes": "Owner review registry only. GET limit 1..50/after, current grant scope, empty pages may continue. Core POST compiled operation release.apply or typed rule.write/list.write/configuration.write/package.apply, expires_at, request_id, reason; owner resolves exact revisions/dependencies and retains checksum-bound review material. Does not execute a release.",
            },
            "/reviews/{approval_id}": {
                "methods": ["GET"],
                "notes": "Scoped immutable review binding, material and current state. /decisions POST expected_rev/request_id/reason/mode/approve; /withdrawals POST expected_rev/request_id/reason. Decisions are not execution authorization.",
            },
            "/reviews/{approval_id}/execute": {
                "methods": ["POST"],
                "notes": "Enforced Core configuration only: expected_rev, request_id, reason, optional not_after that only shortens authority. Atomic mutation plus retained receipt. No blind replay or implicit evaluator activation.",
            },
            "/reviews/{approval_id}/execution": {
                "methods": ["GET"],
                "notes": "Scoped durable execution receipt or null. Absence alone does not prove an uncertain external request was never sent.",
            },
            "/reviews/{approval_id}/verification": {
                "methods": ["GET"],
                "notes": "Fresh stored-state comparison and separate evaluator activation observation. No mutation or replay.",
            },
            "/review-policy": {
                "methods": ["GET", "PUT"],
                "notes": "Direct IAM administrator plus owner policy_admin grant. PUT policy, expected_rev, request_id, reason. Registry policy; end-to-end mutation/job enforcement remains under implementation.",
            },
            "/review-grants/{principal}": {
                "methods": ["GET", "PUT"],
                "notes": "Direct IAM administrator only. PUT grant, expected_rev, request_id, reason; targets must belong to this owner. Delegated callers cannot grant authority.",
            },
            "/cases/routing/preview": {
                "methods": ["POST"],
                "notes": "IAM triage. Exact body policy, agent_id, detection_id, optional case_id. Owner-resolved evidence and case; no writes or providers. Draft manual/create/join policy, bounded event-time windows, owner/account grouping. Unknown exact rule fingerprint remains manual; effective_policy_revision is null.",
            },
            "/cases": {
                "methods": ["GET", "POST"],
                "description": "IAM operational cases; standalone Core authority. Explicit immutable agent_ids on create, reason and stable request_id. List pagination limit/cursor/status/agent_ids.",
            },
            "/cases/{case_id}": {
                "methods": ["GET", "PUT"],
                "description": "Triage updates require expected_rev/request_id/reason/changes. Status tracks SIEM work; it never executes an investigation or response.",
            },
            "/cases/{case_id}/notes": {
                "methods": ["POST"],
                "description": "Append immutable note with expected_rev/request_id/reason/text.",
            },
            "/cases/{case_id}/detections": {
                "methods": ["POST"],
                "description": "Attach verified indexed evidence using agent_id and detection_id plus expected_rev/request_id/reason.",
            },
            "/cases/{case_id}/detections/detach": {
                "methods": ["POST"],
                "description": "Detach attachment_id with expected_rev/request_id/reason; retained snapshot survives.",
            },
            "/cases/{case_id}/history": {
                "methods": ["GET"],
                "description": "Append-only case audit using after/limit.",
            },
            "/cases/{case_id}/evidence": {
                "methods": ["GET"],
                "description": "Hash-verified retained snapshot selected by attachment_id.",
            },
            "/case-access": {
                "methods": ["GET"],
                "description": "Canonical AWS signer and fixed standalone deployment case scope.",
            },
            "/detections/handling": {
                "methods": ["GET", "PUT"],
                "description": "Core-owned handling; IAM triage edits require expected_rev, request_id, reason and changes. Manual SIEM status remains separate.",
            },
            "/detections/handling/history": {
                "methods": ["GET"],
                "description": "Immutable handling history for detection_id, with after/limit pagination.",
            },
            "/detections/storage": {
                "method": "GET",
                "description": "Inspect physical feed binding and exact storage review digest.",
            },
            "/detections/recoveries/{recovery_id}": {
                "methods": ["GET", "POST"],
                "description": "Administrator plans a new feed generation using storage_digest, reason and accept_unrecoverable=true. Planning does not rotate storage.",
            },
            "/detections/recoveries/{recovery_id}/apply": {
                "method": "POST",
                "description": "Administrator applies the exact plan_digest. Retains rows and records a new generation; consumers need separately reviewed replay.",
            },
            "/detections/consumers/{consumer_id}/recover": {
                "method": "POST",
                "description": "IAM delivery as the reviewed target_owner creates a fresh recovery-{request_id} consumer from a completed current-generation backfill. Explicitly accepts unavailable history; never rewinds the old consumer.",
            },
            "/detections/handoffs/{handoff_id}": {
                "methods": ["GET", "POST"],
                "description": "Read a handoff plan/receipt; administrator creates a plan binding the old/new immutable principals and unchanged durable checkpoint.",
            },
            "/detections/consumers/{consumer_id}/handoff": {
                "methods": ["POST"],
                "description": "Only the reviewed target's IAM delivery identity can accept. Atomically retires the old consumer without acknowledging or resetting progress.",
                "body": {"handoff_id": "reviewed plan ID", "plan_digest": "reviewed SHA-256"},
            },
            "/detections/backfills/{job_id}": {
                "methods": ["GET", "POST"],
                "description": "Inspect or plan a retained-source backfill. POST requires IAM administrator and reason; GET returns plan_digest and rev.",
            },
            "/detections/backfills/{job_id}/step": {
                "method": "POST",
                "required_fields": ["expected_rev", "plan_digest"],
                "notes": "Administrator only. Bounded source scan, limit 1–25. Historical events never evaluate rules or replay responses; completed is not complete history.",
            },
            "/detections/backfills/{job_id}/results": {
                "method": "GET",
                "notes": "Bounded outcome and finding pages, after/limit pagination; no source payloads.",
            },
            "/detections/consumers/{consumer_id}/reconcile": {
                "method": "POST",
                "required_fields": [
                    "expected_rev",
                    "backfill_job_id",
                    "plan_digest",
                    "reason",
                    "accept_unrecoverable",
                    "request_id",
                ],
                "notes": "Delivery owner only. Explicitly accepts unavailable history and resumes at completed backfill start; immutable reconciliation audit.",
            },
            "/detections/consumers/{consumer_id}/reconciliations": {
                "method": "GET",
                "notes": "Delivery owner only. Bounded audit pages with after/limit; does not acknowledge.",
            },
            "/detections/consumers/{consumer_id}": {
                "methods": ["GET", "POST"],
                "description": "Dedicated IAM delivery access only. Inspect or register a principal-owned consumer; registration never resets state.",
            },
            "/detections/consumers/{consumer_id}/read": {
                "method": "POST",
                "required_fields": ["expected_rev"],
                "notes": "Creates or replays one outstanding receipt. Optional receipt_id acknowledges the prior durably stored page. Empty polls do not create receipts.",
            },
            "/detections/consumers/{consumer_id}/ack": {
                "method": "POST",
                "required_fields": ["expected_rev", "receipt_id"],
                "notes": "Acknowledge only after durable consumer persistence. On uncertain outcomes inspect status; no reset or retention changes.",
            },
            "/signals": {
                "method": "GET",
                "description": "List signals using base table or GSIs with cursor pagination.",
                "query_params": {
                    "severity": "Query base table by severity (day-bucketed PK). One of CRITICAL,HIGH,MEDIUM,LOW,INFO,INFORMATIONAL.",
                    "integration_id": "Query GSI gsi_signal_integration by integration_id.",
                    "event_id": "Query GSI gsi_signal_event_id by event_id (PK).",
                    "category": "Query GSI gsi_signal_category_id by category (PK).",
                    "date_from": "YYYY-MM-DD, UTC, inclusive. Only applies to the severity selector. Defaults to 6 days before date_to/today.",
                    "date_to": "YYYY-MM-DD, UTC, inclusive. Only applies to the severity selector. Defaults to today.",
                    "order": "asc|desc (default desc). Orders by timestamp sort key.",
                    "page_size": "1..200 (default 20).",
                    "next_token": "Opaque cursor from previous response.",
                },
                "notes": "Exactly one of severity|event_id|category|integration_id is required. severity queries default to the last 7 days -- see date_from/date_to.",
            },
            "/signals/stats": {
                "method": "GET",
                "description": "Signal counts by severity for a date range -- for a dashboard widget, not a substitute for /signals' paginated item listing.",
                "query_params": {
                    "date_from": "YYYY-MM-DD, UTC, inclusive. Defaults to 6 days before date_to/today.",
                    "date_to": "YYYY-MM-DD, UTC, inclusive. Defaults to today.",
                },
                "notes": f"Defaults to the last 7 days if neither date is given, max range {MAX_DATE_RANGE_DAYS} days (same bound as /signals). Response: {{date_from, date_to, counts: {{<severity>: <count>, ...}}, total}}.",
            },
            "/logs": {
                "method": "GET",
                "description": "List logs using base table or GSIs with cursor pagination.",
                "query_params": {
                    "service": "Query base table by service (day-bucketed PK).",
                    "event_id": "Query GSI gsi_logs_event_id by event_id (PK).",
                    "event_name": "Query GSI gsi_activity_name by event_name (PK).",
                    "date_from": "YYYY-MM-DD, UTC, inclusive. Only applies to the service selector. Defaults to 6 days before date_to/today.",
                    "date_to": "YYYY-MM-DD, UTC, inclusive. Only applies to the service selector. Defaults to today.",
                    "order": "asc|desc (default desc). Orders by timestamp sort key.",
                    "page_size": "1..200 (default 20).",
                    "next_token": "Opaque cursor from previous response.",
                },
                "notes": "Exactly one of service|event_id|event_name is required. service queries default to the last 7 days -- see date_from/date_to.",
            },
            "/rules": {
                "methods": ["GET", "POST"],
                "description": "Signal/correlation rules live in DynamoDB keyed by (rule_kind, rule_id). Legacy list records are readable only for migration.",
                "query_params": {
                    "rule_kind": "Optional for GET. One of signal|correlation|list; list is legacy read-only. If omitted, signal and correlation partitions "
                    "is queried directly (never a table scan) and merged -- page_size then caps "
                    "each partition independently, so a response can hold more than page_size items.",
                    "order": "asc|desc affects rule_id ordering within a kind (sort key is rule_id).",
                    "page_size": "1..200 (default 20).",
                    "next_token": "Opaque cursor from previous response.",
                },
                "condition_field_roots": sorted(ALLOWED_FIELD_ROOTS),
                "condition_field_roots_note": "The first dot-segment of a condition `field` should "
                "be one of these. Nested access continues under the root (e.g. actor.user_name, "
                "raw_event.<any-key>). Underscore-prefixed segments are refused by the engine.",
            },
            "/rules/{rule_id}": {
                "methods": ["GET", "PUT", "DELETE"],
                "query_params": {
                    "rule_kind": "Required for GET/DELETE. PUT takes signal|correlation rule_kind from the body.",
                },
            },
            "/rules/schema": {
                "methods": ["GET"],
                "notes": "Versioned detection-content authoring contract.",
            },
            "/rules/validate": {
                "methods": ["POST"],
                "notes": "Side-effect-free structured candidate validation.",
            },
            "/rules/evaluate": {
                "methods": ["POST"],
                "notes": "Analysis-only fixture evaluation; never notifies, responds, or persists fixtures.",
            },
            "/rules/metrics": {
                "methods": ["GET"],
                "notes": "Aggregate-only performance grouped by exact rule/release provenance.",
            },
            "/rules/runtime-status": {
                "methods": ["GET"],
                "notes": "Aggregate catalog generation plus bounded runtime-content fingerprints, one-cache-load observations and source metadata samples; not all-worker activation or collection health.",
            },
            "/rule-releases/plan": {
                "methods": ["POST"],
                "notes": "Preview exact immutable-manifest convergence.",
            },
            "/rule-releases/apply": {
                "methods": ["POST"],
                "notes": "Idempotent revision-guarded apply; lists precede dependent rules.",
            },
            "/notifications": {
                "methods": ["GET"],
                "notes": "Direct IAM administrator. Lists reviewed channels and current revision. No credentials.",
            },
            "/notifications/setup": {
                "methods": ["POST"],
                "notes": "Prepare a reviewed channel change with a staged SecureString. Approval and execution remain separate.",
            },
            "/notifications/remove": {
                "methods": ["POST"],
                "notes": "Propose removing one channel from future delivery.",
            },
            "/notifications/test": {
                "methods": ["POST"],
                "notes": "Attempt one synthetic test for an existing destination. Check the receipt on a lost response.",
            },
            "/settings": {
                "methods": ["GET", "POST"],
                "notes": "GET/POST global settings (setting_id=global).",
            },
            "/settings/{setting_id}": {"methods": ["GET", "PUT", "DELETE"]},
            "/ir-roles": {
                "methods": ["GET", "POST"],
                "notes": "Maps an AWS account to the IAM role the responder assumes for detections "
                "from that account. An account with no entry falls back to OPENCDR_IR_ROLE_ARN.",
            },
            "/ir-roles/{aws_account_id}": {"methods": ["GET", "PUT", "DELETE"]},
            "/ir-actions": {
                "methods": ["GET"],
                "notes": "One row per executed, rollback-eligible IR action (see ROLLBACK_ELIGIBLE_MODULES). "
                "rollback_supported=false means the action ran but its prior state couldn't be captured "
                "(rollback not possible for that specific occurrence, still recorded for audit).",
            },
            "/ir-actions/{detection_id}": {
                "methods": ["GET"],
                "notes": "Once a rollback has been attempted, also carries rollback_status "
                "(pending/succeeded/failed), rollback_error, and rollback_updated_at. "
                "rolled_back mirrors rollback_status == succeeded for back-compat.",
            },
            "/ir-actions/{detection_id}/rollback": {
                "methods": ["POST"],
                "notes": "Enqueues the rollback for async execution (mirrors the original action's "
                "processor -> outbox -> responder pipeline) -- returns 202, not the rollback result, "
                "and sets rollback_status=pending. 400 if rollback_supported is false; 409 only if "
                "already pending -- a previously failed rollback can be retried.",
            },
        },
        "schema_notes": [
            "Signals table is time-ordered by timestamp sort key for base queries and GSIs.",
            "Core runtime endpoints manage active state. The optional owner-local /library APIs retain immutable draft authoring versions and frozen release snapshots independently; approval, evaluation evidence and deployment orchestration remain separate capabilities. Saving library content never activates it.",
        ],
    }
