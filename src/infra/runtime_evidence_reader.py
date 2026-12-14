"""Bounded strong reads, fenced against concurrent configuration publication."""

from __future__ import annotations

import os
from datetime import UTC, datetime

from boto3.dynamodb.conditions import Key

from ..management.runtime_evidence import rule_metadata


def read_evidence(table, *, catalog: dict, configuration, load_rules) -> dict:
    now = datetime.now(UTC).isoformat()
    result = {
        "schema_version": "1.0.0",
        "observed_at": now,
        "deployment": {
            "account_id": os.getenv("OPENCDR_ACCOUNT_ID", ""),
            "home_region": os.getenv("OPENCDR_HOME_REGION", os.getenv("AWS_REGION", "")),
            "stage": os.getenv("STAGE", ""),
        },
        "generation": catalog.get("generation"),
        "stable": False,
        "stored": {"complete": False, "rules": []},
        "evaluators": {},
        "sources": [],
        "sources_complete": False,
    }
    before = configuration()
    if not before.get("supported") or before.get("writing") or not catalog.get("generation"):
        return result
    try:
        result["stored"] = rule_metadata(
            [r for r in load_rules() if r.get("rule_kind") in {"signal", "correlation"}]
        )
        source_page = table.query(
            KeyConditionExpression=Key("rule_kind").eq("_source_observation"),
            ConsistentRead=True,
            Limit=20,
        )
        result["sources"] = [
            {k: v for k, v in row.items() if k not in {"rule_kind", "rule_id"}}
            for row in source_page.get("Items", [])
        ]
        result["sources_complete"] = not bool(source_page.get("LastEvaluatedKey"))
        after = configuration()
        latest = (
            table.get_item(
                Key={"rule_kind": "_meta", "rule_id": "catalog"}, ConsistentRead=True
            ).get("Item")
            or {}
        )
        stable = (
            after.get("supported")
            and not after.get("writing")
            and before.get("generation") == after.get("generation")
            and catalog.get("generation") == latest.get("generation")
        )
        if not stable:
            result.update(
                stored={"complete": False, "rules": []}, sources=[], sources_complete=False
            )
            return result
        result["stable"] = True
        for kind in ("signal", "correlation"):
            observed = latest.get(kind + "_runtime_evidence")
            if isinstance(observed, dict):
                result["evaluators"][kind] = {
                    **observed,
                    "current": observed.get("generation") == latest.get("generation"),
                }
    except (TypeError, ValueError):
        result.update(stored={"complete": False, "rules": []}, sources=[], sources_complete=False)
    from ..management.detection_query import canonical

    if len(canonical(result).encode()) > 56000:
        result.update(
            stable=False,
            stored={"complete": False, "rules": []},
            evaluators={},
            sources=[],
            sources_complete=False,
        )
    return result
