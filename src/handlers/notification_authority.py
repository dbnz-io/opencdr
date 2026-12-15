"""Bootstrap one exact reviewed notification change without making a general settings grant."""

import json
import time

from ..management.approval_contract import policy, require
from ..management.case_store import digest
from ..management.detection_query import canonical
from .detection_package_authority import NOTIFICATION_PIN, PACKAGE_CONTENT_PIN

TTL = 1800
BOOTSTRAPS = {"empty", "notification-only", "package-only"}


def _policy(actor, operations):
    return policy(
        {
            "operations": operations,
            "reviewers": [actor],
            "allow_self_if_sole": True,
            "emergency_actors": [],
            "max_lifetime_seconds": TTL,
        }
    )


def current(store, scope, actor):
    """Only the original local administrator may extend an untouched wizard policy."""
    partition = "REVIEW_GRANT#" + digest(scope)
    epoch, row, grant = json.loads(
        canonical(
            [
                store.get(partition, "EPOCH"),
                store.get("REVIEW_POLICY", scope),
                store.get(partition, actor),
            ]
        )
    )
    if not any([epoch, row, grant]):
        return (
            ("empty" if actor.startswith("aws:" + scope.split(":")[0] + ":") else "blocked"),
            row,
            grant,
        )
    if not epoch or not row:
        return "blocked", row, grant
    if not grant or not (PACKAGE_CONTENT_PIN in grant or NOTIFICATION_PIN in grant):
        return (
            (
                "configured"
                if "configuration.write" in row["policy"]["operations"]
                and grant
                and "configuration.write" in grant["operations"]
                and grant["enabled"] is True
                and grant["expires_at"] > time.time()
                and "mutate" in grant["permissions"]
                and scope in grant["target_ids"]
                else "blocked"
            ),
            row,
            grant,
        )
    names = ["package.apply"] if PACKAGE_CONTENT_PIN in grant else []
    permissions = ["approve", "mutate", "read"] if names else []
    operations = names + (["configuration.write"] if NOTIFICATION_PIN in grant else [])
    expected = _policy(actor, operations)
    original = (
        actor.startswith("aws:" + scope.split(":")[0] + ":")
        and row["owner"] == grant["owner"] == epoch["owner"] == scope
        and row["updated_by"] == grant["updated_by"] == grant["actor"] == actor
        and row["rev"] == grant["revision"] == epoch["revision"]
        and row["policy"] == expected
        and row["policy_sha256"] == digest(expected)
        and grant["enabled"] is True
        and grant["permissions"] == permissions
        and grant["operations"] == names
        and grant["target_ids"] == [scope]
    )
    return (
        ("notification-only" if NOTIFICATION_PIN in grant else "package-only")
        if original
        else "blocked",
        row,
        grant,
    )


def extend(store, scope, actor, prior, *, notification=None, package=None, rule_change=None):
    """Return fenced writes to compose into a single authority + request transaction."""
    mode, old_row, old_grant = prior
    require(
        mode in BOOTSTRAPS and actor.startswith("aws:" + scope.split(":")[0] + ":"),
        "notification_bootstrap_unavailable",
        403,
    )
    require(
        sum(x is not None for x in (notification, package, rule_change)) == 1, "invalid_bootstrap"
    )
    version = old_row["rev"] + 1 if old_row else 1
    namespace = digest(scope)
    now = int(time.time())
    grant = {
        "owner": scope,
        "actor": actor,
        "target_ids": [scope],
        "enabled": True,
        "expires_at": now + TTL,
        "operations": [],
        "permissions": [],
        **{k: v for k, v in (old_grant or {}).items() if k not in {"pk", "sk"}},
        "revision": version,
        "updated_at": now,
        "updated_by": actor,
    }
    if package:
        require(
            mode == "notification-only" and PACKAGE_CONTENT_PIN not in grant,
            "detection_package_review_setup_exists",
            409,
        )
        grant.update(package)
        grant.update(
            operations=["package.apply"],
            permissions=["approve", "mutate", "read"],
            expires_at=now + TTL,
        )
        reason = "Authorize the selected detection package only"
    elif rule_change is not None:
        require(
            PACKAGE_CONTENT_PIN in grant
            and set(rule_change)
            == {"rule_change_content_sha256", "rule_change_dependencies_sha256"},
            "invalid_rule_change_grant",
        )
        grant.update(**rule_change, rule_change_expires_at=now + TTL)
        reason = "Authorize only this reviewed rule change"
    else:
        grant.update({NOTIFICATION_PIN: notification, "notification_expires_at": now + TTL})
        reason = "Authorize the selected notification change only"
    # Raw grant never authorizes configuration.write. Only the exact digest bound
    # to a native review can acquire that operation under PackageReviews.
    rules = _policy(
        actor, grant["operations"] + (["configuration.write"] if NOTIFICATION_PIN in grant else [])
    )
    row = {
        "owner": scope,
        "rev": version,
        "updated_by": actor,
        "updated_at": now,
        "policy": rules,
        "policy_sha256": digest(rules),
    }
    partition = "REVIEW_GRANT#" + namespace

    def replace(item, field):
        if version == 1:
            return store.put(item)
        return store.put(item, field + " = :prior", {":prior": version - 1})

    return (
        row,
        grant,
        [
            replace(
                {"pk": partition, "sk": "EPOCH", "owner": scope, "revision": version}, "revision"
            ),
            replace({"pk": partition, "sk": actor, **grant}, "revision"),
            replace({"pk": "REVIEW_POLICY", "sk": scope, **row}, "rev"),
            store.put({"pk": "REVIEW_POLICY_VERSION#" + namespace, "sk": f"{version:016d}", **row}),
            store.put(
                {
                    "pk": "REVIEW_GRANT_AUDIT#" + namespace + "#" + digest(actor),
                    "sk": f"{version:016d}",
                    "owner": scope,
                    "actor": actor,
                    "reason": reason,
                    "at": now,
                    "before": old_grant,
                    "after": grant,
                }
            ),
            store.put(
                {
                    "pk": "REVIEW_AUDIT#" + namespace + "#policy",
                    "sk": f"{version:016d}",
                    "owner": scope,
                    "actor": actor,
                    "reason": reason,
                    "at": now,
                    "event": "policy_configured",
                    "detail": {"policy_sha256": row["policy_sha256"]},
                }
            ),
        ],
    )
