import time
from unittest.mock import MagicMock

import boto3
import pytest
from moto import mock_aws

from src.infra.detection_backfill import DetectionBackfill
from src.infra.detection_consumers import ConsumerError, DetectionConsumers
from src.infra.detection_feed import DetectionFeed, RetentionGap, _decode, _encode

DEPLOYMENT = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"}


@pytest.fixture
def history(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        ddb = boto3.client("dynamodb")
        ddb.create_table(
            TableName="feed",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": k, "AttributeType": "N" if k == "sequence" else "S"}
                for k in ("pk", "sequence", "day", "order")
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sequence", "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "by-day",
                    "KeySchema": [
                        {"AttributeName": "day", "KeyType": "HASH"},
                        {"AttributeName": "order", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        ddb.create_table(
            TableName="signals",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": k, "AttributeType": "S"} for k in ("severity_bucket", "timestamp")
            ],
            KeySchema=[
                {"AttributeName": "severity_bucket", "KeyType": "HASH"},
                {"AttributeName": "timestamp", "KeyType": "RANGE"},
            ],
        )
        feed = DetectionFeed(ddb, "feed")
        job = DetectionBackfill(feed, "signals", DEPLOYMENT, "repair")

        def add(identity, **extra):
            item = {
                "severity_bucket": "HIGH#2020-01-01",
                "timestamp": identity,
                "detection_id": identity,
                "item_type": "signal",
                "expires_at": int(time.time()) + 86400,
                "raw_event": {"score": 1},
                **extra,
            }
            ddb.put_item(TableName="signals", Item=_encode(item))
            return item

        yield ddb, feed, job, add


def run(job, state=None, limit=2):
    state = state or job.create({"reason": "repair retained history"}, "actor")
    for _ in range(20):
        state = job.step(
            {"expected_rev": int(state["rev"]), "plan_digest": state["plan_digest"], "limit": limit}
        )
        if state["state"] == "completed":
            return state
    raise AssertionError("backfill did not finish")


def test_history_preserves_source_and_ids_and_never_uses_live_created_events(history):
    ddb, feed, job, add = history
    original = [add("old-signal"), add("old-correlation", item_type="correlation")]
    state = run(job, limit=1)
    assert state["counts"]["published"] == 2 and state["retained_source_scan_complete"]
    assert state["history_complete"] is False
    assert [_decode(row) for row in ddb.scan(TableName="signals")["Items"]] == sorted(
        original, key=lambda x: x["timestamp"]
    )
    page = feed.page()
    assert page["schema_version"] == "1.2.0"
    assert {e["detection_id"] for e in page["items"]} == {"old-signal", "old-correlation"}
    assert {e["change_type"] for e in page["items"]} == {"detection.backfilled"}
    assert all(e["original_commit_time_known"] is False for e in page["items"])
    assert ddb.scan(TableName="feed", IndexName="by-day")["Count"] == 2
    assert job.results({"limit": "1"})["next_after"]
    assert len(job.results({"after": job.results({"limit": "1"})["next_after"]})["items"]) == 1


def test_expired_invalid_and_duplicate_identity_are_reported_without_inventing_ids(history):
    _, feed, job, add = history
    add("expired", expires_at=1)
    add("missing-id", detection_id=None)
    add("first", detection_id="duplicate")
    add("second", detection_id="duplicate")
    state = run(job)
    assert state["counts"] == {"published": 1, "expired": 1, "invalid": 1, "conflict": 1}
    assert len(feed.page()["items"]) == 1
    assert len(job.results({})["items"]) == 4


def test_failed_page_checkpoint_resumes_without_duplicate_publication(history, monkeypatch):
    ddb, feed, job, add = history
    add("one")
    state = job.create({"reason": "repair"}, "actor")
    original = ddb.put_item

    def fail_checkpoint(**kwargs):
        if kwargs["Item"].get("state", {}).get("S") == "completed":
            raise RuntimeError("checkpoint unavailable")
        return original(**kwargs)

    monkeypatch.setattr(ddb, "put_item", fail_checkpoint)
    with pytest.raises(RuntimeError):
        run(job, state)
    assert len(feed.page()["items"]) == 1
    monkeypatch.setattr(ddb, "put_item", original)
    ddb.update_item(
        TableName="feed",
        Key=_encode(job.key),
        UpdateExpression="SET lease_until = :old",
        ExpressionAttributeValues=_encode({":old": 0}),
    )
    assert run(job, state)["counts"]["published"] == 1
    assert len(feed.page()["items"]) == 1


def test_backfill_requires_exact_plan_revision_and_active_index(history, monkeypatch):
    ddb, _, job, _ = history
    describe = ddb.describe_table
    monkeypatch.setattr(
        ddb, "describe_table", MagicMock(return_value={"Table": {"GlobalSecondaryIndexes": []}})
    )
    with pytest.raises(ConsumerError, match="index_not_ready"):
        job.create({"reason": "repair"}, "actor")
    monkeypatch.setattr(ddb, "describe_table", describe)
    state = job.create({"reason": "repair"}, "actor")
    for change in ({"expected_rev": 2}, {"plan_digest": "bad"}, {"expected_rev": True}):
        with pytest.raises(ConsumerError):
            job.step({"expected_rev": 1, "plan_digest": state["plan_digest"], **change})
    with pytest.raises(ConsumerError, match="plan_conflict"):
        job.create({"reason": "different"}, "actor")


def test_live_and_repeated_backfills_split_pages_without_skipping_identity(history):
    ddb, feed, job, add = history
    item = add("repeat")
    ddb.delete_item(
        TableName="signals", Key=_encode({k: item[k] for k in ("severity_bucket", "timestamp")})
    )
    feed.commit_detection("signals", item)
    run(job)
    second = DetectionBackfill(feed, "signals", DEPLOYMENT, "second")
    run(second)
    cursor, entries = None, []
    for _ in range(3):
        page = feed.page(cursor=cursor)
        assert len(page["items"]) == 1
        entries.extend(page["items"])
        cursor = page["next_cursor"]
    assert [e["sequence"] for e in entries] == [1, 2, 3]
    assert entries[0]["change_type"] == "detection.created"
    assert [e["change_type"] for e in entries[1:]] == ["detection.backfilled"] * 2
    assert all(e["indexed_committed_at"] == entries[0]["committed_at"] for e in entries[1:])
    assert not page["has_more"]


def test_source_race_is_a_finding_and_does_not_publish_changed_evidence(history, monkeypatch):
    ddb, feed, job, add = history
    add("raced")
    original = job.publish

    def mutate_source(*args):
        add("raced", raw_event={"score": 2})
        return original(*args)

    monkeypatch.setattr(job, "publish", mutate_source)
    assert run(job)["counts"]["conflict"] == 1
    assert not feed.page()["items"]
    assert job.results({})["items"][0]["reason"] == "source_changed_during_backfill"


def test_public_backfill_feed_and_job_match_versioned_schemas(history):
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    from src.infra.serialization import json_default

    _, feed, job, add = history
    add("contract")
    state = run(job)
    page = {**feed.page(), "deployment": DEPLOYMENT}
    for name, value in [("detection-backfill", state), ("detection-feed", page)]:
        schema = json.loads(
            (Path(__file__).parents[2] / f"management/schemas/{name}.schema.json").read_text()
        )
        Draft202012Validator(schema).validate(json.loads(json.dumps(value, default=json_default)))


def test_explicit_gap_reconciliation_replays_retained_history_and_preserves_audit(history):
    ddb, feed, job, add = history
    item = add("old")
    # Simulate a historical journal prefix whose payload has expired, with retained source.
    head = feed._head(initialize=True)
    ddb.update_item(
        TableName="feed",
        Key=_encode({"pk": "detections", "sequence": 0}),
        UpdateExpression="SET last_sequence = :n",
        ExpressionAttributeValues=_encode({":n": 2}),
    )
    consumer = DetectionConsumers(feed, "owner", "fleet")
    consumer.register({})
    with pytest.raises(RetentionGap):
        consumer.read({"expected_rev": 1})
    state = run(job)
    body = {
        "expected_rev": 1,
        "backfill_job_id": "repair",
        "plan_digest": state["plan_digest"],
        "reason": "recover retained rows; missing old history accepted",
        "accept_unrecoverable": True,
        "request_id": "a" * 32,
    }
    with pytest.raises(ConsumerError):
        consumer.reconcile({**body, "accept_unrecoverable": False})
    result = consumer.reconcile(body)
    assert result["acknowledged_sequence"] == 2
    assert result["last_reconciliation"]["missing_history_count"] is None
    assert not result["last_reconciliation"]["history_complete"]
    assert consumer.reconcile(body)["rev"] == result["rev"]
    page = consumer.read({"expected_rev": int(result["rev"])})
    assert page["items"][0]["payload"] == item and page["items"][0]["sequence"] == 3
    assert len(consumer.reconciliations({})["items"]) == 1
    with pytest.raises(ConsumerError, match="reconciliation_conflict"):
        consumer.reconcile({**body, "reason": "changed"})
    second = consumer.reconcile(
        {**body, "expected_rev": int(consumer.view()["rev"]), "request_id": "b" * 32}
    )
    with pytest.raises(ConsumerError, match="superseded"):
        consumer.reconcile({**body, "expected_rev": int(second["rev"])})
    assert len(consumer.reconciliations({})["items"]) == 2
    assert head["epoch"] == feed._head()["epoch"]
