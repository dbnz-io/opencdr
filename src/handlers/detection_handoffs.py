import os
import re

import boto3

from ..infra.detection_consumers import ConsumerError, principal
from ..infra.detection_feed import DetectionFeed, FeedStorageError
from ..infra.detection_handoffs import DetectionHandoffs


def handle(method, path, body, query, identity):
    match = re.fullmatch(r"/detections/handoffs/([A-Za-z0-9_-]{1,80})", path)
    if not match or query or not isinstance(body, dict):
        return 400, {"code": "invalid_handoff_request"}
    table = os.getenv("DETECTION_FEED_TABLE_NAME")
    if not table:
        return 503, {"code": "capability_unavailable"}
    try:
        handoff = DetectionHandoffs(DetectionFeed(boto3.client("dynamodb"), table), match[1])
        if method == "GET":
            return 200, handoff.view()
        if method == "POST":
            return 200, handoff.create(body, principal(identity))
        return 405, {"code": "method_not_allowed"}
    except FeedStorageError as error:
        return error.status, {"code": error.code}
    except ConsumerError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError):
        return 400, {"code": "invalid_handoff_request"}
