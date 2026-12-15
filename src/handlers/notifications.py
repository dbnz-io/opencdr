"""Administrator notification setup, reviewed writes and single-attempt synthetic tests."""

import json
import os
import time
from copy import deepcopy

import boto3
from botocore.exceptions import ClientError

from ..domain.management_auth import access_mode
from ..management.approval_contract import integer, require
from ..management.case_contract import CaseError, iam_principal, identifier
from ..management.case_store import Cases, digest, wire
from ..management.delegation import CURRENT
from ..management.detection_query import canonical
from ..notifier import managed
from . import approvals, notification_authority, reviewed_mutations
from .detection_package_authority import PackageReviews


def _settings():
    from . import api

    row = api.settings_table.get_item(Key={"setting_id": "global"}, ConsistentRead=True).get("Item")
    if not row:
        return {"channels": {}, "rev": 0}
    require(
        "rev" in row and isinstance(row.get("channels", {}), dict),
        "notification_settings_invalid",
        409,
    )
    data = json.loads(canonical(row))
    integer(data["rev"], 1)
    data.setdefault("channels", {})
    require(
        type(data.get("notifications_enabled", False)) is bool, "notification_settings_invalid", 409
    )
    for name, cfg in data["channels"].items():
        if isinstance(cfg, dict) and "destination_ref" in cfg:
            managed.validate_channel({"stage": api.DEPLOYMENT_STAGE}, name, cfg)
    return data


def _condition(revision):
    from . import api

    guard = {"ConditionExpression": "attribute_not_exists(setting_id)"}
    if revision:
        guard = {
            "ConditionExpression": "rev = :rev",
            "ExpressionAttributeValues": wire({":rev": revision}),
        }
    return {
        "ConditionCheck": {
            "TableName": api.settings_table.name,
            "Key": wire({"setting_id": "global"}),
            **guard,
        }
    }


def _global_enable_blocked(doc):
    return doc.get("notifications_enabled") is not True and any(
        isinstance(channel, dict) and channel.get("enabled") for channel in doc["channels"].values()
    )


def _legacy_webhook_migration_required(doc):
    # The review contains all settings. Never copy a legacy URL into it.
    webhook = doc["channels"].get("webhook") or {}
    return not isinstance(webhook, dict) or bool(webhook.get("targets"))


def _snapshot(store, doc, setup):
    enabled = doc.get("notifications_enabled", False)
    channels = []
    legacy = []
    for name in managed.CHANNELS:
        channel = doc["channels"].get(name, {})
        if not isinstance(channel, dict) or not channel.get("destination_ref"):
            if channel:
                legacy.append(name)
            continue
        row = {
            "channel": name,
            "severities": channel["severities"],
            "enabled": channel.get("enabled") is True,
        }
        last = store.get("NOTIFICATION#LAST", name)
        if last and last["destination"] == digest(channel) and last["revision"] == doc["rev"]:
            receipt = store.get("NOTIFICATION#TEST", last["request_id"])
            if receipt:
                row["last_test"] = {"request_id": last["request_id"], "state": receipt["outcome"]}
        channels.append(row)
    return {
        "version": 1,
        "revision": doc["rev"],
        "supported": list(managed.CHANNELS),
        "review_setup": setup,
        "channels": channels,
        "legacy_channels": legacy,
        "global_enable_blocked": _global_enable_blocked(doc),
        "legacy_webhook_migration_required": _legacy_webhook_migration_required(doc),
        "custom_routing": bool(doc.get("routing")),
        "notifications_enabled": enabled,
    }


def _stage(ref, raw):
    """Never overwrite a reference currently used by another saved revision."""
    client = boto3.client("ssm", config=managed.ONCE)
    try:
        client.put_parameter(Name=ref[4:], Value=raw, Type="SecureString", Overwrite=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterAlreadyExists":
            raise
        row = client.get_parameter(Name=ref[4:], WithDecryption=True)["Parameter"]
        require(
            row["Type"] == "SecureString" and row["Value"] == raw,
            "notification_secret_conflict",
            409,
        )


def _operation(owner, doc, body, setup):
    name = body["channel"]
    channels = deepcopy(doc["channels"])
    previous = channels.get(name)
    require(
        not previous or isinstance(previous, dict) and previous.get("destination_ref"),
        "notification_legacy_channel",
        409,
    )
    raw = None
    if setup:
        selected = body["severities"]
        require(
            isinstance(selected, list)
            and 1 <= len(selected) <= len(managed.SEVERITIES)
            and all(s in managed.SEVERITIES for s in selected)
            and len(selected) == len(set(selected)),
            "invalid_notification_severities",
        )
        require(not _global_enable_blocked(doc), "notification_global_disabled", 409)
        raw = managed.normalized(name, body["config"], owner)
        channels[name] = {
            "enabled": True,
            "severities": selected,
            "destination_ref": managed.reference(owner, name, raw),
        }
    else:
        require(previous, "notification_channel_not_found", 404)
        del channels[name]
    updated = {**doc, "channels": channels}
    updated["notifications_enabled"] = True if setup else doc.get("notifications_enabled", False)
    require(
        not _legacy_webhook_migration_required(doc),
        "notification_legacy_webhook_migration_required",
        409,
    )
    operation = {
        "kind": "configuration.write",
        "changes": [
            {
                "resource": "settings",
                "id": "global",
                "action": "put",
                "expected_rev": doc["rev"],
                "document": updated,
            }
        ],
    }
    return operation, raw


def _propose(store, owner, identity, doc, prior, body, setup):
    operation, raw = _operation(owner, doc, body, setup)
    pin = digest(operation)
    request_id = body["request_id"]
    key = {"pk": "NOTIFICATION#CHANGE#" + digest(store.actor), "sk": request_id}
    request_hash = digest([body, setup])
    previous = store.get(**key)
    if previous:
        require(
            previous["request_hash"] == request_hash and previous["pin"] == pin,
            "notification_request_conflict",
            409,
        )
        expires = int(previous["expires_at"])
    else:
        mode, policy, grant = prior
        bootstrap = body.get("bootstrap", False)
        require(type(bootstrap) is bool, "invalid_notification_request")
        require(mode != "blocked", "notification_review_unavailable", 403)
        now = int(time.time())
        if mode in notification_authority.BOOTSTRAPS:
            require(bootstrap, "notification_bootstrap_required", 428)
            _, _, actions = notification_authority.extend(
                store, store.owner, store.actor, prior, notification=pin
            )
            expires = now + notification_authority.TTL
        else:
            require(not bootstrap, "notification_existing_policy", 409)
            store.authority.begin()
            store.authority_for(
                store.actor, "mutate", [store.owner], operation="configuration.write"
            )
            actions = [store.policy_check(policy), *store.authority.fences()]
            expires = min(
                grant["expires_at"],
                now + int(policy["policy"]["max_lifetime_seconds"]),
                now + notification_authority.TTL,
            )
        # Validate against the actual settings, policy, generation and resource owner
        # before staging anything. Execution repeats the checks inside native reviews.
        compiled = reviewed_mutations.compile_operation(owner, operation, store.actor)
        require(not compiled["plan"]["response_required"], "notification_response_forbidden", 409)
        # Use Cases directly here: the bootstrap establishes its first authority epoch.
        Cases.transact(
            store,
            [
                *actions,
                _condition(doc["rev"]),
                store.put({**key, "request_hash": request_hash, "expires_at": expires, "pin": pin}),
            ],
        )
    if raw:
        channel = operation["changes"][0]["document"]["channels"][body["channel"]]
        _stage(channel["destination_ref"], raw)
    status, payload = approvals.handle(
        "POST",
        "/reviews",
        {
            "operation": operation,
            "request_id": request_id,
            "expires_at": expires,
            "reason": ("Configure " if setup else "Remove ") + body["channel"] + " notifications",
        },
        {},
        identity,
        owner,
    )
    if status != 200:
        raise CaseError(payload["code"], status)
    review = payload["review"]
    _, fixed = store.review(review["approval_id"])
    require(fixed["plan"]["content_sha256"] == pin, "notification_review_conflict", 409)
    store.authority.begin()
    with store.authority.for_plan(fixed["plan"], fixed["material"]):
        current = store.policy_row()
        self_approval = current["policy"]["allow_self_if_sole"] and store.eligible_reviewers(
            current, [store.owner], operation="configuration.write"
        ) == [store.actor]
    store.authority.fences()
    return {
        "state": "pending",
        "revision": doc["rev"],
        "approval_id": review["approval_id"],
        "actor": store.actor,
        "can_self_approve": self_approval,
        "review_revision": int(review["rev"]),
        "content_sha256": pin,
    }


def _test(store, doc, body):
    name = body["channel"]
    target = doc["channels"].get(name)
    require(
        target and target.get("destination_ref") and target.get("enabled") is True,
        "notification_channel_not_found",
        404,
    )
    rid = body["request_id"]
    key = {"pk": "NOTIFICATION#TEST", "sk": rid}
    request_hash = digest([body, store.actor])
    existing = store.get(**key)
    result = {"revision": doc["rev"], "request_id": rid}
    if existing:
        require(existing["request_hash"] == request_hash, "notification_request_conflict", 409)
        return {**result, "state": existing["outcome"]}
    receipt = {
        **key,
        "request_hash": request_hash,
        "actor": store.actor,
        "channel": name,
        "at": int(time.time()),
        "outcome": "unknown",
    }
    Cases.transact(
        store,
        [
            _condition(doc["rev"]),
            store.put(receipt),
            {
                "Put": {
                    "TableName": store.table,
                    "Item": wire(
                        {
                            "pk": "NOTIFICATION#LAST",
                            "sk": name,
                            "request_id": rid,
                            "destination": digest(target),
                            "revision": doc["rev"],
                        }
                    ),
                }
            },
        ],
    )
    try:
        response = boto3.client("lambda", config=managed.ONCE).invoke(
            FunctionName=os.environ["NOTIFICATION_TEST_FUNCTION"],
            InvocationType="RequestResponse",
            Payload=json.dumps({"notification_test": body}).encode(),
        )
        if response.get("StatusCode") == 200 and not response.get("FunctionError"):
            outcome = json.loads(response["Payload"].read())["state"]
            if outcome in {"accepted", "failed"}:
                Cases.transact(
                    store,
                    [
                        store.put(
                            {**receipt, "outcome": outcome},
                            "request_hash = :hash AND outcome = :unknown",
                            {":hash": request_hash, ":unknown": "unknown"},
                        )
                    ],
                )
                return {**result, "state": outcome}
    except Exception:
        pass  # The durable unknown result prevents an automatic second delivery.
    return {**result, "state": "unknown"}


def handle(method, path, body, query, identity, owner):
    try:
        require(
            access_mode() == "administrator" and CURRENT.get() is None,
            "notifications_require_direct_iam_administrator",
            403,
        )
        actor = iam_principal(identity)
        require(
            reviewed_mutations.enforced()
            and os.getenv("OPENCDR_REVISION_TRACKING") == "true"
            and os.getenv("CASE_TABLE_NAME"),
            "notification_reviews_unavailable",
            503,
        )
        scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))
        store = PackageReviews(
            reviewed_mutations.client(), os.environ["CASE_TABLE_NAME"], scope, actor
        )
        doc = _settings()
        prior = notification_authority.current(store, scope, actor)
        require(not query and isinstance(body, dict), "invalid_notification_request")
        if method == "GET" and path == "/notifications" and not body:
            payload = _snapshot(store, doc, prior[0])
        else:
            require(
                method == "POST"
                and path
                in {"/notifications/setup", "/notifications/remove", "/notifications/test"},
                "invalid_notification_route",
                405,
            )
            fields = {"channel", "request_id", "expected_rev"}
            setup = path == "/notifications/setup"
            if setup:
                fields.update(("severities", "config"))
            if path != "/notifications/test" and "bootstrap" in body:
                fields.add("bootstrap")
            require(
                set(body) == fields and body["channel"] in managed.CHANNELS,
                "invalid_notification_request",
            )
            identifier(body["request_id"])
            require(
                integer(body["expected_rev"]) == doc["rev"], "notification_revision_conflict", 409
            )
            payload = (
                _test(store, doc, body)
                if path == "/notifications/test"
                else _propose(store, owner, identity, doc, prior, body, setup)
            )
        return 200, {**payload, "deployment": owner}
    except CaseError as exc:
        return exc.status, {"code": exc.code}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return 400, {"code": "invalid_notification_request"}
    except Exception:
        return 503, {"code": "notification_outcome_unconfirmed"}
