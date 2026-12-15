"""Core authenticated API exposes version-pinned owner configuration only."""

import hashlib
import json
import os

import boto3

from src.domain.rule_release import canonical
from src.management.library_store import Library
from tests.handlers.test_reviewed_mutations import SCOPE, A, approved, command
from tests.handlers.test_reviewed_mutations import case_api as case_api_fixture
from tests.handlers.test_reviewed_mutations import journal as journal_fixture
from tests.handlers.test_reviewed_mutations import runtime as runtime_fixture
from tests.management.test_library import create, reference, version_body

runtime, case_api, journal = runtime_fixture, case_api_fixture, journal_fixture


def test_http_pinned_routing_activation_and_retry(runtime, monkeypatch):
    monkeypatch.setenv("LIBRARY_TABLE_NAME", os.environ["CASE_TABLE_NAME"])
    monkeypatch.setenv("LIBRARY_BUCKET", os.environ["CASE_EVIDENCE_BUCKET"])
    library = Library(
        boto3.client("dynamodb"),
        os.environ["CASE_TABLE_NAME"],
        boto3.client("s3"),
        os.environ["CASE_EVIDENCE_BUCKET"],
        A,
    )
    head = create(library, name="r1", number=700)
    body = version_body(head, number=701)
    row = library.save_version(head["content_id"], body)["version"]
    fingerprint = hashlib.sha256(
        json.dumps(
            canonical(body["document"]), sort_keys=True, separators=(",", ":"), default=str
        ).encode()
    ).hexdigest()
    operation = {
        "kind": "routing.configure",
        "source": reference(row),
        "policy": {
            "policy_id": "c" * 32,
            "revision": 1,
            "enabled": True,
            "mode": "join",
            "agent_ids": [SCOPE],
            "rule": {"kind": "signal", "rule_id": "r1", "content_sha256": fingerprint},
            "group_by": ["severity"],
            "window_seconds": 300,
            "closed_case": "new_case",
        },
    }
    identity = approved(runtime, operation, number=710)
    status, result = runtime(
        "operator", "POST", "/reviews/" + identity + "/activate", command(712, expected_rev=2)
    )
    assert status == 200 and result["worker_connected"] is True, result
    assert runtime(
        "operator", "POST", "/reviews/" + identity + "/activate", command(712, expected_rev=2)
    )[1]["idempotent"]
    assert (
        runtime("operator", "GET", "/reviews/" + identity + "/activation")[1]["authority_expired"]
        is False
    )
    assert (
        runtime(
            "observer", "POST", "/reviews/" + identity + "/activate", command(712, expected_rev=2)
        )[0]
        == 403
    )

    status, delivered = runtime(
        "operator",
        "POST",
        "/reviews/" + identity + "/drain",
        command(713, expected_rev=2, agent_id=SCOPE),
    )
    assert status == 200 and delivered["delivery"]["consumed"] == 0, delivered
    assert runtime(
        "operator",
        "POST",
        "/reviews/" + identity + "/drain",
        command(713, expected_rev=2, agent_id=SCOPE),
    )[1]["idempotent"]

    from src.infra.detection_feed import DetectionFeed

    feed = DetectionFeed(boto3.client("dynamodb"), "feed")
    feed.commit_detection(
        "signals",
        {
            "detection_id": "live-routing",
            "severity_bucket": "HIGH#2026-11-11",
            "timestamp": "2026-11-11T00:01:00Z",
            "event_time": "2026-11-11T00:01:00Z",
            "rule_id": "r1",
            "severity": "HIGH",
            "content_fingerprint": fingerprint,
            "evaluation_mode": "production",
        },
    )
    status, delivered = runtime(
        "operator",
        "POST",
        "/reviews/" + identity + "/drain",
        command(714, expected_rev=2, agent_id=SCOPE),
    )
    assert status == 200 and delivered["delivery"]["counts"]["create"] == 1, delivered
    assert runtime(
        "operator",
        "POST",
        "/reviews/" + identity + "/drain",
        command(714, expected_rev=2, agent_id=SCOPE),
    )[1]["idempotent"]
