import os

import boto3

from ..infra.detection_consumers import ConsumerError, principal
from ..infra.detection_feed import DetectionFeed, FeedStorageError, payload_bucket
from ..infra.detection_handling import DetectionHandling
from ..management.delegation import delegated_actor


def handle(method, path, body, query, identity):
    table, source = os.getenv("DETECTION_FEED_TABLE_NAME"), os.getenv("SIGNALS_TABLE_NAME")
    if not table or not source:
        return 503, {"code": "capability_unavailable"}
    if path not in {"/detections/handling", "/detections/handling/history"}:
        return 404, {"code": "not_found"}
    query = dict(query)
    detection_id = query.pop("detection_id", None)
    try:
        handling = DetectionHandling(
            DetectionFeed(
                boto3.client("dynamodb"),
                table,
                s3=boto3.client("s3"),
                bucket=payload_bucket(),
                retention_days=int(os.getenv("DETECTION_FEED_RETENTION_DAYS", "7")),
            ),
            source,
            detection_id,
        )
        if method == "GET" and path.endswith("/history"):
            return 200, handling.history(query)
        if query or path.endswith("/history"):
            return 400, {"code": "invalid_handling_request"}
        if method == "GET":
            return 200, handling.read()
        if method == "PUT":
            return 200, handling.update(body, delegated_actor() or principal(identity))
        return 405, {"code": "method_not_allowed"}
    except ConsumerError as error:
        return error.status, {"code": error.code}
    except FeedStorageError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError):
        return 400, {"code": "invalid_handling_request"}
