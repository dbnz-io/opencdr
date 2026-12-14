"""Core routing consumes the existing active journal, never a recent-event query."""

import os

import boto3

from ..infra.detection_feed import DetectionFeed, _cursor, _encode
from ..management.approval_contract import require
from ..management.detection_query import index_record, public_record


class RoutingFeed:
    def __init__(self, reviews):
        from ..infra.detection_feed import payload_bucket

        self.reviews = reviews
        self.feed = DetectionFeed(
            reviews.client,
            os.environ["DETECTION_FEED_TABLE_NAME"],
            s3=boto3.client("s3"),
            bucket=payload_bucket(),
        )
        account, region, stage = reviews.owner.split(":")
        self.owner = {"account_id": account, "home_region": region, "stage": stage}

    def start(self, names):
        require(names == [self.reviews.owner], "routing_feed_scope_mismatch", 403)
        head = self.feed.require_active()
        require(head is not None, "routing_feed_not_initialized", 409)
        return {
            names[0]: {
                "table": self.feed.table_name,
                "cursor": _cursor(head["epoch"], int(head["last_sequence"])),
            }
        }

    def read(self, name, position, limit):
        require(
            name == self.reviews.owner and position["table"] == self.feed.table_name,
            "routing_feed_binding_changed",
            409,
        )
        head = self.feed.require_active()
        page = self.feed.page(cursor=position["cursor"], limit=limit)
        fence = {
            "TableName": self.feed.table_name,
            "Key": _encode({"pk": "detections", "sequence": 0}),
            "ConditionExpression": "epoch = :epoch",
            "ExpressionAttributeValues": _encode({":epoch": head["epoch"]}),
        }
        if os.getenv("DETECTION_ACTIVATION_REQUIRED") == "true":
            fence["ConditionExpression"] += (
                " AND activation.runtime_sha256 = :runtime AND activation.epoch = :epoch"
            )
            fence["ExpressionAttributeValues"][":runtime"] = {
                "S": os.getenv("DETECTION_RUNTIME_ID", "")
            }
        return {
            "items": page["items"],
            "position": {**position, "cursor": page["next_cursor"]},
            "has_more": page["has_more"],
            "fences": [{"ConditionCheck": fence}],
        }

    def resolve(self, name, entry):
        item = public_record(
            index_record(
                name,
                self.owner,
                entry["payload"],
                entry["committed_at"],
                entry["revision"],
                entry.get("expires_at", 0),
            )
        )
        return {
            "item": item,
            "evidence": entry["payload"],
            "routing_eligibility": {
                "source": "live"
                if entry["payload"].get("_opencdr_delivery")
                == {"schema": "1.0.0", "origin": "live"}
                and entry["change_type"] == "detection.created"
                else "ineligible",
                "historical": entry["change_type"] != "detection.created",
            },
        }
