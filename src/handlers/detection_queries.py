"""IAM-only indexed reads of receipted detections; browsing never acknowledges delivery."""

import hashlib
import os
import time

import boto3

from ..infra.detection_feed import DetectionFeed
from ..management.detection_query import (
    VERSION,
    canonical,
    hydrate_handling,
    public_record,
    query_index,
)


def handle(path, query, deployment):
    name = os.getenv("DETECTION_FEED_TABLE_NAME")
    if not name:
        return 503, {"code": "capability_unavailable"}
    feed = DetectionFeed(boto3.client("dynamodb"), name)
    feed.require_active()
    table = boto3.resource("dynamodb").Table(name)
    scope = ":".join((deployment["account_id"], deployment["home_region"], deployment["stage"]))
    coverage = {
        "mode": "core",
        "history_complete": False,
        "history_reason": "historical_completeness_unverified",
        "source": "local_index",
        "stale": False,
    }
    if path == "/detections/detail":
        if set(query) - {"agent_id", "detection_id"} or (
            query.get("agent_id") and query["agent_id"] != scope
        ):
            raise ValueError("Detection identity does not belong to this deployment")
        identity = query.get("detection_id", "")
        if not isinstance(identity, str) or not 1 <= len(identity) <= 512:
            raise ValueError("Detection identity is required")
        row = table.get_item(
            Key={"pk": "identity#" + hashlib.sha256(identity.encode()).hexdigest(), "sequence": 0},
            ConsistentRead=True,
        ).get("Item")
        if not row or int(row["expires_at"]) <= time.time():
            return 404, {"code": "detection_not_found"}
        if "source_key" not in row:
            return 409, {"code": "detection_index_backfill_required"}
        payload = (
            boto3.resource("dynamodb")
            .Table(os.environ["SIGNALS_TABLE_NAME"])
            .get_item(Key=row["source_key"], ConsistentRead=True)
            .get("Item")
        )
        if not payload or int(payload.get("expires_at", 0)) <= time.time():
            return 410, {"code": "detection_evidence_expired"}
        if hashlib.sha256(canonical(payload).encode()).hexdigest() != row["payload_sha256"]:
            return 502, {"code": "detection_evidence_integrity_failure"}
        feed.require_active()
        return 200, {
            "schema_version": VERSION,
            "item": public_record(row),
            "evidence": payload,
            "coverage": coverage,
            "deployment": deployment,
        }
    result = query_index(
        table,
        query,
        scope="core:" + scope,
        summary=path == "/detections/summary",
        hydrate=lambda rows: hydrate_handling(table, rows, "sequence"),
    )
    result.update(coverage=coverage, deployment=deployment, time_basis="committed_at")
    feed.require_active()
    return 200, result
