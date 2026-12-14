"""Bounded metadata enumeration of existing settings and integration bindings.

Legacy tables have no complete inventory index. Each request performs one bounded
strongly consistent metadata scan. A changing configuration generation invalidates
pagination; no secret fields, source records or job payloads are returned.
"""

import base64
import json
import os

import boto3
from boto3.dynamodb.conditions import Attr

from ..management.case_contract import CaseError
from ..management.detection_query import canonical


def inventory(query, owner, settings, observe):
    if not isinstance(query, dict) or set(query) - {"kind", "page_size", "next_token"}:
        raise CaseError("invalid_configuration_inventory_query")
    kind = query.get("kind")
    if kind not in {"settings", "integrations"}:
        raise CaseError("configuration_inventory_kind_required")
    raw = query.get("page_size", "50")
    if not isinstance(raw, str) or not raw.isdigit() or not 1 <= int(raw) <= 100:
        raise CaseError("invalid_configuration_inventory_page_size")
    before = observe()
    if not before.get("supported") or before.get("writing"):
        raise CaseError("configuration_inventory_unstable", 409)
    generation = str(before["generation"])
    context = {"owner": owner, "kind": kind, "generation": generation}
    args = {"Limit": int(raw), "ConsistentRead": True, "ReturnConsumedCapacity": "TOTAL"}
    fields = {"setting_id"} if kind == "settings" else {"pk", "sk"}
    token = query.get("next_token")
    if token:
        try:
            if not isinstance(token, str) or len(token) > 4096:
                raise ValueError()
            decoded = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
            if (
                set(decoded) != {"context", "key"}
                or decoded["context"] != context
                or set(decoded["key"]) != fields
                or any(not isinstance(v, str) or len(v) > 1024 for v in decoded["key"].values())
            ):
                raise ValueError()
            args["ExclusiveStartKey"] = decoded["key"]
        except (ValueError, TypeError, KeyError):
            raise CaseError("configuration_inventory_cursor_changed", 409) from None
    if kind == "settings":
        table = settings
        args.update(ProjectionExpression="setting_id, rev")
    else:
        table_name = os.getenv("INGESTION_TABLE_NAME")
        if not table_name:
            raise CaseError("configuration_inventory_integration_unavailable", 503)
        table = boto3.resource("dynamodb", region_name=owner["home_region"]).Table(table_name)
        args.update(
            ProjectionExpression="pk, sk, rev, integration_id",
            FilterExpression=Attr("sk").eq("CONFIG") & Attr("pk").begins_with("INTEGRATION#"),
        )
    page = table.scan(**args)
    after = observe()
    if (
        after.get("writing")
        or str(after.get("generation")) != generation
        or not after.get("supported")
    ):
        raise CaseError("configuration_changed_during_inventory", 409)
    items = []
    for row in page.get("Items", []):
        name = row["setting_id"] if kind == "settings" else row["pk"].removeprefix("INTEGRATION#")
        if kind == "integrations" and row.get("integration_id", name) != name:
            raise CaseError("configuration_inventory_identity_mismatch", 502)
        rev = row.get("rev")
        items.append(
            {"resource_id": name, "kind": kind, "rev": rev, "revision_known": rev is not None}
        )
    key = page.get("LastEvaluatedKey")
    next_token = (
        base64.urlsafe_b64encode(canonical({"context": context, "key": key}).encode())
        .decode()
        .rstrip("=")
        if key
        else None
    )
    return {
        "items": items,
        "next_token": next_token,
        "generation": generation,
        "kind": kind,
        "complete": not bool(key),
        "enumeration": "bounded_metadata_scan",
        "examined": page.get("ScannedCount", 0),
        "read_units": page.get("ConsumedCapacity", {}).get("CapacityUnits"),
        "snapshot": False,
    }
