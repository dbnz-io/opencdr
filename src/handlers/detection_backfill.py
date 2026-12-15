import os
import re

import boto3

from ..infra.detection_backfill import DetectionBackfill
from ..infra.detection_consumers import ConsumerError, principal
from ..infra.detection_feed import DetectionFeed, FeedStorageError, payload_bucket


def handle(method, path, body, query, deployment, identity):
    match = re.fullmatch(r"/detections/backfills/([A-Za-z0-9_-]{1,80})(?:/(step|results))?", path)
    if not match or not isinstance(body, dict):
        return 400, {"code": "invalid_backfill_request"}
    table, source = os.getenv("DETECTION_FEED_TABLE_NAME"), os.getenv("SIGNALS_TABLE_NAME")
    if not table or not source:
        return 503, {"code": "capability_unavailable"}
    try:
        job = DetectionBackfill(
            DetectionFeed(
                boto3.client("dynamodb"),
                table,
                s3=boto3.client("s3"),
                bucket=payload_bucket(),
                retention_days=int(os.getenv("DETECTION_FEED_RETENTION_DAYS", "7")),
            ),
            source,
            deployment,
            match[1],
        )
        if method == "GET" and match[2] == "results":
            return 200, job.results(query)
        if query:
            raise ConsumerError("invalid_backfill_request", 400)
        if method == "GET" and not match[2]:
            return 200, job.view()
        if method == "POST" and not match[2]:
            return 200, job.create(body, principal(identity))
        if method == "POST" and match[2] == "step":
            principal(identity)
            return 200, job.step(body)
        return 405, {"code": "method_not_allowed"}
    except FeedStorageError as error:
        return error.status, {"code": error.code}
    except ConsumerError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError):
        return 400, {"code": "invalid_backfill_request"}
