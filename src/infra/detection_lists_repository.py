"""Read active, versioned detection-list snapshots from DynamoDB."""

from __future__ import annotations

import os
from typing import Any

from boto3.dynamodb.types import TypeDeserializer
from botocore.exceptions import BotoCoreError, ClientError

from ..domain.detection_lists import MAX_LIST_VALUE_LENGTH, MAX_LIST_VALUES
from ..domain.rule_schema import iter_rule_conditions
from .aws_handler import AwsHandler
from .detection_rules_repository import load_detection_rules
from .logger import Logger

_deser = TypeDeserializer()


def _plain(item: dict[str, Any]) -> dict[str, Any]:
    return {key: _deser.deserialize(value) for key, value in item.items()}


def _version_values(
    aws: AwsHandler, table: str, list_id: str, version_id: str, *, expected: int | None = None
) -> list[Any]:
    values: list[Any] = []
    cursor = None
    while True:
        kwargs: dict[str, Any] = {
            "TableName": table,
            "KeyConditionExpression": "list_id = :list_id AND begins_with(item_key, :prefix)",
            "ExpressionAttributeValues": {
                ":list_id": {"S": list_id},
                ":prefix": {"S": f"VERSION#{version_id}#VALUE#"},
            },
            "ConsistentRead": True,
        }
        if expected is not None:
            kwargs["Limit"] = expected + 1 - len(values)
        if cursor:
            kwargs["ExclusiveStartKey"] = cursor
        response = aws._ddb.query(**kwargs)
        values.extend(_plain(item).get("value") for item in response.get("Items", []))
        cursor = response.get("LastEvaluatedKey")
        if not cursor or (expected is not None and len(values) > expected):
            return values


def refresh_context_lists(
    aws: AwsHandler,
    logger: Logger,
    rules: list[dict[str, Any]],
    previous: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Use current native pointers for new collection conditions, with no stale fallback."""
    table = os.environ.get("DETECTION_LISTS_TABLE_NAME", "")
    if not table:
        return {}
    list_ids = {
        condition["list_id"]
        for rule in rules
        if rule.get("enabled", True)
        for condition in iter_rule_conditions(rule)
        if condition.get("op") == "array_any_in_list" and isinstance(condition.get("list_id"), str)
    }
    current: dict[str, dict[str, Any]] = {}
    for list_id in sorted(list_ids):
        try:
            pointer = aws._ddb.get_item(
                TableName=table,
                Key={"list_id": {"S": list_id}, "item_key": {"S": "META"}},
                ConsistentRead=True,
            )
            meta = _plain(pointer.get("Item") or {})
            version_id = meta.get("active_version_id")
            version = meta.get("active_version")
            count = meta.get("entry_count")
            if (
                meta.get("list_id") != list_id
                or meta.get("matcher") != "exact"
                or not isinstance(meta.get("value_type"), str)
                or not isinstance(version_id, str)
                or not version_id
                or version is None
                or int(version) != version
                or int(version) < 1
                or count is None
                or int(count) != count
                or not 1 <= int(count) <= MAX_LIST_VALUES
            ):
                continue
            cached = previous.get(list_id)
            if (
                cached
                and cached["version_id"] == version_id
                and cached["version"] == int(version)
                and cached["value_type"] == meta["value_type"]
                and len(cached["values"]) == int(count)
            ):
                current[list_id] = cached
                continue
            values = _version_values(aws, table, list_id, version_id, expected=int(count))
            if len(values) != int(count) or any(
                not isinstance(value, str) or not value or len(value) > MAX_LIST_VALUE_LENGTH
                for value in values
            ):
                continue
            index = frozenset(values)
            if len(index) != len(values):
                continue
            current[list_id] = {
                "matcher": "exact",
                "value_type": meta["value_type"],
                "version": int(version),
                "version_id": version_id,
                "values": values,
                "value_index": index,
            }
        except (BotoCoreError, ClientError, TypeError, ValueError, OverflowError):
            logger.warning(
                event_name="CONTEXT_LIST_UNAVAILABLE",
                event_type="SYSTEM",
                message="Could not verify the active context list snapshot",
                details={"list_id": list_id},
            )
    return current


def load_detection_lists(
    aws: AwsHandler, logger: Logger, *, legacy_fallback: bool = True
) -> dict[str, dict[str, Any]]:
    """Return active snapshots keyed by list ID.

    The new table is authoritative when it contains any metadata records.
    Legacy rule_kind=list rows are read only while the migration fallback is
    enabled and the dedicated table has no lists yet.
    """
    table_name = os.environ.get("DETECTION_LISTS_TABLE_NAME", "")
    snapshots: dict[str, dict[str, Any]] = {}
    dedicated_metadata_found = False
    if table_name:
        try:
            metadata: list[dict[str, Any]] = []
            cursor = None
            while True:
                kwargs: dict[str, Any] = {
                    "TableName": table_name,
                    "IndexName": "gsi_list_metadata",
                    "KeyConditionExpression": "item_type = :metadata",
                    "ExpressionAttributeValues": {":metadata": {"S": "METADATA"}},
                }
                if cursor:
                    kwargs["ExclusiveStartKey"] = cursor
                response = aws._ddb.query(**kwargs)
                metadata.extend(_plain(item) for item in response.get("Items", []))
                cursor = response.get("LastEvaluatedKey")
                if not cursor:
                    break

            dedicated_metadata_found = bool(metadata)

            for meta in metadata:
                version_id = str(meta.get("active_version_id") or "")
                if not version_id:
                    continue
                values = _version_values(aws, table_name, str(meta["list_id"]), version_id)
                if not values:
                    logger.error(
                        event_name="LIST_ACTIVE_VERSION_EMPTY",
                        event_type="SYSTEM",
                        message="Ignoring a list whose active version has no values",
                        details={"list_id": str(meta["list_id"])},
                    )
                    continue
                snapshots[str(meta["list_id"])] = {
                    "matcher": str(meta.get("matcher") or "exact"),
                    "value_type": str(meta.get("value_type") or "string"),
                    "version": int(meta.get("active_version") or 1),
                    "values": [str(value) for value in values],
                }
        except ClientError as exc:
            logger.error(
                event_name="LISTS_QUERY_FAILED",
                event_type="SYSTEM",
                message="Failed to load dedicated detection lists",
                details={"error_code": exc.response.get("Error", {}).get("Code")},
            )
            raise

    if dedicated_metadata_found or snapshots or not legacy_fallback:
        return snapshots

    legacy = load_detection_rules(aws, logger, rule_kind="list")
    if legacy:
        logger.warning(
            event_name="LEGACY_LISTS_FALLBACK",
            event_type="SYSTEM",
            message="Using rule_kind=list rows; migrate them to the dedicated lists table",
        )
    return {
        str(item["rule_id"]): {
            "matcher": "exact",
            "value_type": "string",
            "version": int(item.get("version") or 1),
            "values": list(item.get("values") or []),
        }
        for item in legacy
    }
