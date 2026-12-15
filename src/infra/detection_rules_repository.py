# src/infra/detection_rules_repository.py
from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from typing import Any

from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

from .aws_handler import AwsHandler
from .logger import Logger

_deser = TypeDeserializer()
_CATALOG_KEY = {"rule_kind": {"S": "_meta"}, "rule_id": {"S": "catalog"}}


def unpack_rule_body(raw: dict[str, Any]) -> dict[str, Any]:
    """
    Expand a stored rule item that carries its real content as a JSON
    string under rule_body rather than as top-level attributes.

    scripts/load_rules.sh (PK=rule_kind/SK=rule_id) writes rules this way --
    everything a caller needs (conditions, enabled, severity, ...) lives
    inside rule_body, not at this top level. Parse it back out rather than
    returning the item as-is: this is the exact class of bug already found
    once for the detection engine's own read path (every rule's conditions
    silently evaluated as [] and no rule could ever match, found via the
    post-deploy integrity check, Phase 5) -- src/handlers/api.py's /rules
    endpoints read the same table directly via a boto3 resource Table
    (already-plain dicts, not DynamoDB's low-level AttributeValue map, so
    this takes a plain dict rather than doing TypeDeserializer's job) and
    had the identical gap: nothing unpacked rule_body there either, so
    GET /rules on a load_rules.sh-loaded rule returned just
    {rule_kind, rule_id, rule_body: "<json>"} -- blank description/severity/
    conditions/enabled to every caller (CLI, MCP, any UI), even though the
    engine itself matched the rule correctly the whole time.

    rule_kind/rule_id from the actual table keys win over any copy embedded
    in rule_body, since those are structurally guaranteed correct. A rule
    with no rule_body (created/edited through this API's own POST/PUT,
    which write flat) passes through unchanged.
    """
    rule_body = raw.get("rule_body")
    if isinstance(rule_body, str):
        try:
            parsed = json.loads(rule_body)
        except (json.JSONDecodeError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            return {**parsed, "rule_kind": raw.get("rule_kind"), "rule_id": raw.get("rule_id")}

    return raw


def _unmarshal_item(item: dict[str, Any]) -> dict[str, Any]:
    # DynamoDB AttributeValue map -> plain python dict
    raw = {k: _deser.deserialize(v) for k, v in (item or {}).items()}
    return unpack_rule_body(raw)


def get_rule_catalog_metadata(aws: AwsHandler) -> dict[str, Any]:
    table_name = os.environ.get("DETECTION_RULES_TABLE_NAME", "")
    if not table_name:
        return {}
    response = aws._ddb.get_item(TableName=table_name, Key=_CATALOG_KEY, ConsistentRead=True)
    item = response.get("Item")
    return _unmarshal_item(item) if item else {}


def mark_rule_catalog_observed(
    aws: AwsHandler, *, evaluator: str, generation: str, rules: list[dict] | None = None
) -> None:
    if evaluator not in {"signal", "correlation"}:
        raise ValueError("evaluator must be signal or correlation")
    table_name = os.environ.get("DETECTION_RULES_TABLE_NAME", "")
    if not table_name or not generation:
        return
    # Observations describe one cache load, never all workers or successful matches.
    # The generation guard prevents a load racing a catalog publication from
    # attesting the newer generation. A mismatched snapshot remains unknown.
    if rules is not None:
        from ..management.runtime_evidence import rule_metadata

        observed = datetime.now(UTC).isoformat()
        snapshot = {
            **rule_metadata(rules),
            "generation": generation,
            "observed_at": observed,
            "scope": "one_evaluator_cache_load",
        }
        aws._ddb.update_item(
            TableName=table_name,
            Key=_CATALOG_KEY,
            UpdateExpression=f"SET {evaluator}_runtime_evidence = :evidence",
            ConditionExpression="generation = :generation",
            ExpressionAttributeValues={
                ":evidence": TypeSerializer().serialize(snapshot),
                ":generation": {"S": generation},
            },
        )
    aws._ddb.update_item(
        TableName=table_name,
        Key=_CATALOG_KEY,
        UpdateExpression=f"SET {evaluator}_observed_generation = :generation, {evaluator}_observed_at = :observed",
        ConditionExpression="generation = :generation",
        ExpressionAttributeValues={
            ":generation": {"S": generation},
            ":observed": {"S": datetime.now(UTC).isoformat()},
        },
    )


def load_detection_rules(
    aws: AwsHandler,
    logger: Logger,
    *,
    rule_kind: str,
    include_disabled: bool = False,
) -> list[dict[str, Any]]:
    """
    Load rules using the new schema:
      PK = rule_kind
      SK = rule_id

    Returns plain JSON dict rules (NOT DynamoDB typed attributes).
    """
    table_name = os.environ.get("DETECTION_RULES_TABLE_NAME", "")
    if not table_name:
        logger.error(
            event_name="RULES_TABLE_MISSING",
            event_type="SYSTEM",
            message="DETECTION_RULES_TABLE_NAME env var is not set",
        )
        return []

    if not rule_kind:
        logger.error(
            event_name="RULES_KIND_MISSING",
            event_type="SYSTEM",
            message="rule_kind was not provided to load_detection_rules",
        )
        return []

    rules: list[dict[str, Any]] = []
    last_evaluated_key: dict[str, Any] | None = None

    # NOTE: we must use ExpressionAttributeNames because "rule_kind" is safe,
    # but doing it consistently avoids surprises if you rename later.
    expr_attr_names = {"#pk": "rule_kind"}
    expr_attr_values = {":rk": {"S": str(rule_kind)}}

    try:
        while True:
            kwargs: dict[str, Any] = {
                "TableName": table_name,
                "ConsistentRead": True,
                "KeyConditionExpression": "#pk = :rk",
                "ExpressionAttributeNames": expr_attr_names,
                "ExpressionAttributeValues": expr_attr_values,
            }
            if last_evaluated_key:
                kwargs["ExclusiveStartKey"] = last_evaluated_key

            resp = aws._ddb.query(**kwargs)
            for it in resp.get("Items", []) or []:
                rules.append(_unmarshal_item(it))

            last_evaluated_key = resp.get("LastEvaluatedKey")
            if not last_evaluated_key:
                break

    except ClientError as e:
        logger.error(
            event_name="RULES_QUERY_FAILED",
            event_type="SYSTEM",
            message="Failed to query detection rules table",
            details={"rule_kind": rule_kind, "error_code": e.response.get("Error", {}).get("Code")},
        )
        raise
    except Exception as e:
        logger.error(
            event_name="RULES_QUERY_FAILED",
            event_type="SYSTEM",
            message="Failed to query detection rules table",
            details={"rule_kind": rule_kind, "error": str(e)},
        )
        raise

    enabled = [r for r in rules if bool(r.get("enabled", True))]

    logger.info(
        event_name="LOAD_RULES_OK",
        event_type="SYSTEM",
        message="Loaded rules",
        details={"rule_kind": rule_kind, "total": len(rules), "enabled": len(enabled)},
    )

    return rules if include_disabled else enabled
