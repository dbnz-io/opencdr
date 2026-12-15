import os
import re

import boto3

from ..infra.detection_consumers import ConsumerError, principal
from ..infra.detection_feed import DetectionFeed, FeedStorageError
from ..infra.detection_recovery import FeedRecovery, storage_context


def handle(method, path, body, query, identity):
    table = os.getenv("DETECTION_FEED_TABLE_NAME")
    if not table:
        return 503, {"code": "capability_unavailable"}
    if query or not isinstance(body, dict):
        return 400, {"code": "invalid_feed_recovery_request"}
    try:
        feed = DetectionFeed(boto3.client("dynamodb"), table)
        if path == "/detections/storage" and method == "GET":
            return 200, storage_context(feed)
        match = re.fullmatch(r"/detections/recoveries/([A-Za-z0-9_-]{1,80})(?:/(apply))?", path)
        if not match:
            return 400, {"code": "invalid_feed_recovery_request"}
        recovery = FeedRecovery(feed, match[1])
        if method == "GET" and not match[2]:
            return 200, recovery.view()
        if method == "POST":
            return 200, (recovery.apply if match[2] else recovery.create)(body, principal(identity))
        return 405, {"code": "method_not_allowed"}
    except ConsumerError as error:
        return error.status, {"code": error.code}
    except FeedStorageError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError):
        return 400, {"code": "invalid_feed_recovery_request"}
