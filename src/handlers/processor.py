# src/handlers/processor.py
from __future__ import annotations

import os
import time
from typing import Any

from ..domain.detection_engine import run_detection
from ..domain.ocsf_min_parser import build_default_router
from ..infra.aws_handler import AwsHandler
from ..infra.detection_lists_repository import load_detection_lists, refresh_context_lists
from ..infra.detection_rules_repository import (
    get_rule_catalog_metadata,
    load_detection_rules,
    mark_rule_catalog_observed,
)
from ..infra.logger import Logger
from ..infra.source_observations import record as record_source_observation
from ..infra.xray_setup import patch_boto3

patch_boto3()

# signals-table-v2 writes go through signal_writer.py (SQS-buffered, see
# serverless.yml's SIGNALS TABLE V2 comment) instead of a direct PutItem
# here -- signals-table's low-cardinality severity key can hit a
# per-partition throughput ceiling under a burst.
SIGNALS_WRITE_QUEUE_URL = os.environ["SIGNALS_WRITE_QUEUE_URL"]
ALERTS_TABLE_NAME = os.getenv("ALERTS_TABLE_NAME", "")
OUTBOX_TABLE_NAME = os.getenv("OUTBOX_TABLE_NAME", "")

# Rule/list cache TTL (warm Lambda reuse) -- same pattern as notifier.py's
# settings cache (SETTINGS_TTL_SECONDS).
RULES_TTL_SECONDS = int(os.getenv("PROCESSOR_RULES_TTL_SECONDS", "60"))

# ----------------------------
# Globals (cold start cache)
# ----------------------------
RULES_CACHE = None
RULES_CACHE_LOADED_AT = 0.0
LISTS_CACHE = None
LISTS_CACHE_LOADED_AT = 0.0
RULES_GENERATION = ""
LISTS_GENERATION = ""
CONTEXT_LISTS_CACHE: dict[str, dict[str, Any]] = {}
router = build_default_router()


def get_rules(aws: AwsHandler, ocdr_logger: Logger):
    """
    Load rules once per Lambda container, refreshed every RULES_TTL_SECONDS.
    """
    global RULES_CACHE, RULES_CACHE_LOADED_AT, RULES_GENERATION
    now = time.time()
    catalog = get_rule_catalog_metadata(aws)
    generation = str(catalog.get("generation") or "")
    if (
        RULES_CACHE is None
        or generation != RULES_GENERATION
        or (now - RULES_CACHE_LOADED_AT) >= RULES_TTL_SECONDS
    ):
        ocdr_logger.info(
            event_name="RULES_CACHE_MISS",
            event_type="SYSTEM",
            message="Loading detection rules",
        )
        RULES_CACHE = load_detection_rules(aws, ocdr_logger, rule_kind="signal")
        RULES_CACHE_LOADED_AT = now
        RULES_GENERATION = generation
        try:
            mark_rule_catalog_observed(
                aws, evaluator="signal", generation=generation, rules=RULES_CACHE
            )
        except Exception:
            # Evidence failure must not interrupt evaluation. Missing/stale proof
            # remains visible and cannot be upgraded by a successful status read.
            ocdr_logger.warning(
                event_name="RUNTIME_EVIDENCE_UNAVAILABLE",
                event_type="SYSTEM",
                message="Evaluator cache evidence could not be recorded",
            )

    return RULES_CACHE


def get_lists(aws: AwsHandler, ocdr_logger: Logger) -> dict[str, dict]:
    """
    Load lists once per Lambda container, refreshed every RULES_TTL_SECONDS.
    Returns active matcher/version/value snapshots keyed by list_id.
    """
    global LISTS_CACHE, LISTS_CACHE_LOADED_AT, LISTS_GENERATION
    now = time.time()
    catalog = get_rule_catalog_metadata(aws)
    generation = str(catalog.get("generation") or "")
    if (
        LISTS_CACHE is None
        or generation != LISTS_GENERATION
        or (now - LISTS_CACHE_LOADED_AT) >= RULES_TTL_SECONDS
    ):
        ocdr_logger.info(
            event_name="LISTS_CACHE_MISS",
            event_type="SYSTEM",
            message="Loading detection lists",
        )
        try:
            loaded = load_detection_lists(aws, ocdr_logger)
        except Exception:
            if LISTS_CACHE is None:
                raise
            ocdr_logger.warning(
                event_name="LISTS_STALE_CACHE_USED",
                event_type="SYSTEM",
                message="List refresh failed; using the last successful snapshot",
            )
        else:
            LISTS_CACHE = loaded
            LISTS_CACHE_LOADED_AT = now
            LISTS_GENERATION = generation

    return LISTS_CACHE


# ----------------------------
# Lambda Handler
# ----------------------------


def lambda_handler(event, context):
    global CONTEXT_LISTS_CACHE
    request_id = context.aws_request_id if context else None

    # Start logger without event_id first (because parse can fail)
    base_logger = Logger(
        service=os.getenv("SERVICE_NAME", "OPENCDR"),
        source="ocdr.processor",
        request_id=request_id,
    )

    try:
        normalized = router.parse(event)
    except Exception as e:
        try:
            record_source_observation(
                AwsHandler(logger=base_logger), event, outcome="failed", logger=base_logger
            )
        except Exception:
            pass  # Preserve the original parse error even if evidence setup fails.
        base_logger.exception(
            event_name="PARSE_FAIL",
            error=e,
            details={
                "eventbridge_id": event.get("id"),
                "detail_type": event.get("detail-type"),
                "source": event.get("source"),
            },
        )
        raise

    event_id = getattr(normalized, "event_id", None)
    ocdr_logger = base_logger.bind(event_id=event_id)

    ocdr_logger.info(
        event_name="PROCESSOR_START",
        message="Processor received event",
        event_type="PROCESSING",
    )

    aws = AwsHandler(logger=ocdr_logger)
    record_source_observation(
        aws, event, outcome="parsed" if normalized else "unsupported", logger=ocdr_logger
    )

    # ----------------------------
    # 1. Parse → NormalizedEvent
    # ----------------------------

    if not normalized:
        ocdr_logger.info(
            event_name="EVENT_NOT_SUPPORTED",
            event_type="PROCESSING",
            message="No parser matched event",
        )
        return {"status": "ignored"}

    # ----------------------------
    # 2. Load rules
    # ----------------------------

    rules = get_rules(aws, ocdr_logger)

    if not rules:
        ocdr_logger.warning(
            event_name="NO_RULES",
            event_type="SYSTEM",
            message="No detection rules loaded",
        )
        return {"status": "no_rules"}

    # ----------------------------
    # 3. Run detection engine
    # ----------------------------

    lists = get_lists(aws, ocdr_logger)
    CONTEXT_LISTS_CACHE = refresh_context_lists(aws, ocdr_logger, rules, CONTEXT_LISTS_CACHE)
    condition_evidence: list[dict] = []
    detections = run_detection(
        normalized,
        rules,
        lists=lists,
        context_lists=CONTEXT_LISTS_CACHE,
        condition_evidence=condition_evidence,
    )
    incomplete = [item for item in condition_evidence if item.get("rule_outcome") == "unknown"]
    if incomplete:
        ocdr_logger.warning(
            event_name="CONTEXT_EVALUATION_INCOMPLETE",
            event_type="PROCESSING",
            message="One or more context rules could not be evaluated",
            details={
                "condition_count": len(incomplete),
                "conditions": [
                    {"rule_id": item["rule_id"], "reason": item.get("reason")}
                    for item in incomplete[:20]
                ],
            },
        )

    if not detections:
        if incomplete:
            return {"status": "context_evaluation_incomplete"}
        ocdr_logger.info(
            event_name="NO_DETECTION",
            event_type="PROCESSING",
            message="No rules matched",
        )
        return {"status": "no_detection"}

    # ----------------------------
    # 4. Store signals (idempotent)
    # ----------------------------

    stored = 0

    for detection in detections:
        try:
            aws.sqs_send(
                queue_url=SIGNALS_WRITE_QUEUE_URL,
                body=detection,
                success_event_name="SIGNAL_ENQUEUED",
                failure_event_name="SIGNAL_ENQUEUE_FAIL",
            )
            # "Enqueued for storage", not "inserted" -- the real write
            # (and the accurate SignalsCreated metric, since only it
            # knows the true insert-vs-duplicate outcome) now happens in
            # signal_writer.py. Proceeding straight to alert/outbox on a
            # successful enqueue must also happen on retries: the first
            # invocation may have stopped before writing the alert/outbox.
            # Stable match IDs and conditional alert/outbox commits suppress
            # duplicate notification/response effects independently of SQS.
            stored += 1

        except Exception as e:
            ocdr_logger.error(
                event_name="SIGNAL_ENQUEUE_ERROR",
                event_type="STORAGE",
                message="Failed enqueueing detection signal for storage",
                details={
                    "error": str(e),
                    "detection_id": detection.get("detection_id"),
                },
            )
            raise

        if not detection.get("notify"):
            continue

        # Build a notifier-friendly alert item from the signal detection
        alert_item = {
            "alert_key": detection["detection_id"],
            "alert_id": detection["detection_id"],
            "detection_id": detection["detection_id"],
            "identity_version": detection.get("identity_version"),
            "event_time": detection.get("event_time"),
            "timestamp": detection["timestamp"],
            "rule_id": detection.get("rule_id", ""),
            "rule_revision": detection.get("rule_revision"),
            "rule_version": detection.get("rule_version"),
            "content_fingerprint": detection.get("content_fingerprint"),
            "release_id": detection.get("release_id"),
            "release_version": detection.get("release_version"),
            "severity": detection.get("severity", "UNKNOWN"),
            "notify": True,
            "response_module": detection.get("response_module", "") or "",
            "response_actions": detection.get("response_actions", []),
            "resolved_response_actions": detection.get("resolved_response_actions", []),
            "playbook": detection.get("playbook", "") or "",
            "type": "signal",
            "match_count": 1,
            "event_id": detection.get("event_id", ""),
            "activity_name": detection.get("activity_name", ""),
            "actor": detection.get("actor", {}),
            "network": detection.get("network", {}),
            "api": detection.get("api", {}),
            "cloud_account_id": detection.get("cloud_account_id", ""),
            "cloud_region": detection.get("cloud_region", ""),
            "source": detection.get("source", ""),
            "gd_resource_type": detection.get("gd_resource_type", ""),
            "resources": detection.get("resources", []),
            "raw_event": detection.get("raw_event", {}),
        }
        if detection.get("list_versions"):
            alert_item["list_versions"] = detection["list_versions"]
        if detection.get("context_list_versions"):
            alert_item["context_list_versions"] = detection["context_list_versions"]
        if detection.get("condition_evidence"):
            alert_item["condition_evidence"] = detection["condition_evidence"]

        if ALERTS_TABLE_NAME and OUTBOX_TABLE_NAME:
            # The stable outbox ID prevents another alert row with a later
            # processing timestamp. Failures reach the source retry/DLQ path.
            aws.put_alert_with_outbox(
                alerts_table=ALERTS_TABLE_NAME,
                outbox_table=OUTBOX_TABLE_NAME,
                alert_item=alert_item,
                payload=alert_item,
                destinations=["notifications", "responses"],
            )
            continue

        # Compatibility for partial local fixtures. Deployed stacks configure
        # both tables and always use the atomic path above.
        if ALERTS_TABLE_NAME:
            try:
                alert_inserted = aws.put_alert_if_not_exists(
                    table_name=ALERTS_TABLE_NAME,
                    alert_item=alert_item,
                )
            except Exception as e:
                ocdr_logger.error(
                    event_name="ALERT_STORE_ERROR",
                    event_type="STORAGE",
                    message="Failed storing signal alert",
                    details={"error": str(e), "detection_id": detection.get("detection_id")},
                )
                alert_inserted = False
        else:
            alert_inserted = True  # no alerts table configured; still try outbox

        if alert_inserted and OUTBOX_TABLE_NAME:
            try:
                aws.put_outbox_record(
                    table_name=OUTBOX_TABLE_NAME,
                    payload=alert_item,
                    destinations=["notifications", "responses"],
                )
            except Exception as e:
                ocdr_logger.error(
                    event_name="OUTBOX_WRITE_ERROR",
                    event_type="STORAGE",
                    message="Failed writing signal to outbox",
                    details={"error": str(e), "detection_id": detection.get("detection_id")},
                )

    ocdr_logger.info(
        event_name="PROCESSOR_COMPLETE",
        event_type="PROCESSING",
        message="Processor finished",
        details={
            "detections": len(detections),
            "stored": stored,
        },
    )

    return {
        "status": "processed",
        "detections": len(detections),
        "stored": stored,
    }
