"""Metadata samples from processor invocations, not collection health or event counts.

Retries are samples too. No payload/actor/parameter values are retained here.
A successful parse does not prove that all required fields or traffic arrived.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import ClientError

PARSER_SHA256 = hashlib.sha256(
    (Path(__file__).parents[1] / "domain/ocsf_min_parser.py").read_bytes()
).hexdigest()
REQUIRED = {
    "cloudtrail": (
        "eventID",
        "eventTime",
        "eventSource",
        "eventName",
        "recipientAccountId",
        "awsRegion",
        "userIdentity",
    ),
    "guardduty": ("id", "updatedAt", "type", "accountId", "region", "resource"),
}


def sample(event: dict, *, outcome: str, now: datetime | None = None) -> dict | None:
    now = now or datetime.now(UTC)
    detail = event.get("detail")
    if not isinstance(detail, dict) or outcome not in {"parsed", "failed", "unsupported"}:
        return None
    kind = event.get("detail-type")
    source = (
        "cloudtrail"
        if kind in {"AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"}
        else "guardduty"
        if kind == "GuardDuty Finding" and event.get("source") == "aws.guardduty"
        else None
    )
    account, region = event.get("account"), event.get("region")
    if (
        not source
        or not isinstance(account, str)
        or not re.fullmatch(r"[0-9]{12}", account)
        or not isinstance(region, str)
        or not re.fullmatch(r"[a-z]{2}(?:-gov)?-[a-z]+-[0-9]", region)
    ):
        return None
    time_field = "eventTime" if source == "cloudtrail" else "updatedAt"
    timestamp = detail.get(time_field)
    source_at = None
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if dt.tzinfo and dt <= now:
            source_at = dt.astimezone(UTC).isoformat()
    except (AttributeError, TypeError, ValueError):
        pass
    present = [name for name in REQUIRED[source] if detail.get(name) not in (None, "", {}, [])]
    account_field, region_field = (
        ("recipientAccountId", "awsRegion") if source == "cloudtrail" else ("accountId", "region")
    )
    identity_matches = detail.get(account_field) == account and detail.get(region_field) == region
    evidence_source = (
        "guardduty-findings"
        if source == "guardduty"
        else "cloudtrail-management"
        if detail.get("eventCategory") == "Management"
        or detail.get("managementEvent") is True
        or kind == "AWS Console Sign In via CloudTrail"
        else "cloudtrail"
    )
    return {
        "rule_kind": "_source_observation",
        "rule_id": f"{evidence_source}:{account}:{region}:{outcome}",
        "source": evidence_source,
        "account_id": account,
        "region": region,
        "integration_id": None,
        "outcome": outcome,
        "observed_at": now.isoformat(),
        "source_event_at": source_at,
        "parser_id": "ocsf_min_parser",
        "parser_sha256": PARSER_SHA256,
        "scope": "latest_processor_invocation_sample",
        "identity_matches": identity_matches,
        "present_fields": present,
        "missing_fields": [name for name in REQUIRED[source] if name not in present],
        "required_rule_fields": "unknown",
        "period_counts": None,
    }


def record(aws, event: dict, *, outcome: str, logger) -> None:
    table = os.getenv("DETECTION_RULES_TABLE_NAME")
    if not table:
        return
    try:
        row = sample(event, outcome=outcome)
        if row is None:
            return
        ser = TypeSerializer()
        aws._ddb.put_item(
            TableName=table,
            Item={k: ser.serialize(v) for k, v in row.items()},
            ConditionExpression="attribute_not_exists(observed_at) OR observed_at < :now",
            ExpressionAttributeValues={":now": {"S": row["observed_at"]}},
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            logger.warning(
                event_name="SOURCE_EVIDENCE_UNAVAILABLE",
                event_type="SYSTEM",
                message="Source evidence write failed",
            )
    except Exception:
        logger.warning(
            event_name="SOURCE_EVIDENCE_UNAVAILABLE",
            event_type="SYSTEM",
            message="Source evidence write failed",
        )
