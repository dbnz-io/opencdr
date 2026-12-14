"""Dedicated IAM delivery routes. No body/header can select another principal."""

import os
import re

import boto3

from ..infra.detection_consumers import ConsumerError, DetectionConsumers, principal
from ..infra.detection_feed import DetectionFeed, FeedStorageError, RetentionGap, payload_bucket


def handle(method, path, body, query, identity):
    match = re.fullmatch(
        r"/detections/consumers/([A-Za-z0-9_-]{1,80})(?:/(read|ack|reconcile|reconciliations|handoff|recover))?",
        path,
    )
    if not match or (query and match[2] != "reconciliations") or not isinstance(body, dict):
        return 400, {"code": "invalid_consumer_request"}
    table = os.getenv("DETECTION_FEED_TABLE_NAME")
    if not table:
        return 503, {"code": "capability_unavailable"}
    try:
        owner = principal(identity)
        consumers = DetectionConsumers(
            DetectionFeed(
                boto3.client("dynamodb"),
                table,
                s3=boto3.client("s3"),
                bucket=payload_bucket(),
                retention_days=int(os.getenv("DETECTION_FEED_RETENTION_DAYS", "7")),
            ),
            owner,
            match[1],
        )
        action = match[2]
        if method == "GET" and action == "reconciliations":
            return 200, consumers.reconciliations(query)
        if method == "GET" and not action:
            return 200, consumers.view()
        if method == "POST":
            if action == "recover":
                from ..infra.detection_recovery import recover_consumer

                return 200, recover_consumer(consumers, body)
            if action == "handoff":
                from ..infra.detection_handoffs import DetectionHandoffs

                if set(body) != {"handoff_id", "plan_digest"}:
                    raise ConsumerError("invalid_handoff_acceptance", 400)
                return 200, DetectionHandoffs(consumers.feed, body["handoff_id"]).accept(
                    owner, match[1], body["plan_digest"]
                )
            if action == "reconcile":
                return 200, consumers.reconcile(body)
            if action == "read":
                return 200, consumers.read(body)
            if action == "ack":
                return 200, consumers.acknowledge(body)
            if not action:
                return 200, consumers.register(body)
        return 405, {"code": "method_not_allowed"}
    except FeedStorageError as error:
        return error.status, {"code": error.code}
    except ConsumerError as error:
        return error.status, {"code": error.code}
    except RetentionGap as error:
        return 410, {"code": "retention_gap", "head_cursor": error.head_cursor}
    except ValueError:
        return 400, {"code": "invalid_consumer_request"}
