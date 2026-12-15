"""Standalone Core routing policy owner adapter."""

import os

import boto3

from ..domain.rule_release import canonical
from ..management.routing_api import OwnerRouting


def service(reviews):
    from .routing_feed import RoutingFeed

    return OwnerRouting(
        reviews,
        [reviews.owner],
        boto3.client("s3"),
        os.environ["CASE_EVIDENCE_BUCKET"],
        os.environ["LIBRARY_TABLE_NAME"],
        os.environ["LIBRARY_BUCKET"],
        canonical,
        feed=RoutingFeed(reviews) if os.getenv("DETECTION_FEED_TABLE_NAME") else None,
    )
