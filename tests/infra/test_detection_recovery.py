from copy import deepcopy
from unittest.mock import Mock

import pytest

from src.infra.detection_backfill import DetectionBackfill
from src.infra.detection_consumers import ConsumerError, DetectionConsumers
from src.infra.detection_feed import FeedStorageError, RetentionGap, _decode, _encode
from src.infra.detection_recovery import FeedRecovery, recover_consumer, storage_context

from .test_detection_backfill import DEPLOYMENT, run
from .test_detection_backfill import history as history

OWNER = "aws:111111111111:AROAABCDEFGHIJKLMNOP"


def plan_rotation(feed, name="restore"):
    recovery = FeedRecovery(feed, name)
    body = {
        "storage_digest": storage_context(feed)["storage_digest"],
        "reason": "Restored storage reviewed; original writers paused",
        "accept_unrecoverable": True,
    }
    return recovery, recovery.create(body, OWNER), body


def replay_body(feed, job):
    return {
        "backfill_job_id": job["job_id"],
        "plan_digest": job["plan_digest"],
        "target_epoch": feed._head()["epoch"],
        "target_owner": OWNER,
        "previous_checkpoint": {
            "cursor": "declared-old-cursor",
            "sequence": 42,
            "receipt_id": "a" * 32,
            "principal": OWNER,
        },
        "request_id": "b" * 32,
        "reason": "Unavailable history explicitly accepted",
        "accept_unrecoverable": True,
    }


def test_storage_guard_detects_restored_metadata_before_read_or_new_write(history, monkeypatch):
    ddb, feed, job, add = history
    add("one")
    run(job)
    old = feed._head()
    original = ddb.describe_table

    def changed(**kwargs):
        result = original(**kwargs)
        result["Table"]["TableId"] = "restored-physical-table"
        return result

    monkeypatch.setattr(ddb, "describe_table", changed)
    assert storage_context(feed)["binding_state"] == "recovery_required"
    with pytest.raises(FeedStorageError, match="storage_recovery_required"):
        feed.page()
    with pytest.raises(FeedStorageError, match="storage_recovery_required"):
        feed.commit_detection(
            "signals", {"detection_id": "new", "severity_bucket": "HIGH", "timestamp": "new"}
        )
    assert feed._raw_head() == old


def test_rotation_preserves_rows_invalidates_old_receipts_and_requires_explicit_replay(history):
    ddb, feed, job, add = history
    add("one")
    run(job)
    old_consumer = DetectionConsumers(feed, OWNER, "original")
    old_consumer.register({})
    pending = old_consumer.read({"expected_rev": 1})["consumer"]
    old_rows = ddb.query(
        TableName="feed",
        KeyConditionExpression="pk = :pk AND #s > :zero",
        ExpressionAttributeNames={"#s": "sequence"},
        ExpressionAttributeValues=_encode({":pk": "detections", ":zero": 0}),
    )["Items"]
    recovery, plan, body = plan_rotation(feed)
    assert recovery.create(body, OWNER) == plan
    assert old_consumer.view() == pending  # planning does not rotate
    applied = recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
    assert applied["state"] == "applied" and applied["start_sequence"] == 1
    assert recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER) == applied
    assert feed._head()["last_sequence"] == 1
    for raw in old_rows:
        row = _decode(raw)
        assert (
            ddb.get_item(
                TableName="feed", Key=_encode({"pk": row["pk"], "sequence": row["sequence"]})
            )["Item"]
            == raw
        )
    with pytest.raises(ConsumerError, match="incarnation_changed"):
        old_consumer.acknowledge(
            {"expected_rev": 2, "receipt_id": pending["pending"]["receipt_id"]}
        )
    with pytest.raises(RetentionGap):
        feed.page()
    replay = run(DetectionBackfill(feed, "signals", DEPLOYMENT, "new-history"))
    body = replay_body(feed, replay)
    consumer = DetectionConsumers(feed, OWNER, "recovery-" + body["request_id"])
    result = recover_consumer(consumer, body)
    assert result["acknowledged_sequence"] == 1 and "pending" not in result
    assert result["last_recovery"]["previous_checkpoint_verified"] is False
    assert result["last_recovery"]["history_complete"] is False
    page = consumer.read({"expected_rev": 1})
    assert [row["detection_id"] for row in page["items"]] == ["one"]
    assert recover_consumer(consumer, body)["pending"] == page["consumer"]["pending"]
    assert feed._raw_head()["last_sequence"] == 2


@pytest.mark.parametrize("change", ["digest", "head", "table", "race"])
def test_recovery_plan_drift_never_partially_rotates(history, monkeypatch, change):
    ddb, feed, _, _ = history
    feed._head(initialize=True)
    recovery, plan, _ = plan_rotation(feed)
    before = feed._raw_head()
    request = {"plan_digest": plan["plan_digest"]}
    if change == "digest":
        request["plan_digest"] = "f" * 64
    elif change == "table":
        monkeypatch.setattr(feed, "storage_identity", lambda: "other")
    else:

        def advance():
            ddb.update_item(
                TableName="feed",
                Key=_encode({"pk": "detections", "sequence": 0}),
                UpdateExpression="SET last_sequence = :next",
                ExpressionAttributeValues=_encode({":next": 1}),
            )

        if change == "head":
            advance()
        else:
            original = ddb.transact_write_items

            def race(**kwargs):
                advance()
                return original(**kwargs)

            monkeypatch.setattr(ddb, "transact_write_items", race)
    with pytest.raises(ConsumerError):
        recovery.apply(request, OWNER)
    assert feed._raw_head()["epoch"] == before["epoch"]
    assert recovery.view()["state"] == "planned"


def test_uncertain_rotation_and_replay_resume_without_reexecuting(history, monkeypatch):
    ddb, feed, job, add = history
    add("one")
    run(job)
    recovery, plan, _ = plan_rotation(feed)
    transaction = ddb.transact_write_items

    def lost(**kwargs):
        transaction(**kwargs)
        raise OSError("lost response")

    monkeypatch.setattr(ddb, "transact_write_items", lost)
    with pytest.raises(OSError):
        recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
    monkeypatch.setattr(
        ddb, "transact_write_items", Mock(side_effect=AssertionError("must not repeat"))
    )
    assert recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)["state"] == "applied"
    monkeypatch.setattr(ddb, "transact_write_items", transaction)
    job = run(DetectionBackfill(feed, "signals", DEPLOYMENT, "replay"))
    body = replay_body(feed, job)
    consumer = DetectionConsumers(feed, OWNER, "recovery-" + body["request_id"])
    monkeypatch.setattr(ddb, "transact_write_items", lost)
    with pytest.raises(OSError):
        recover_consumer(consumer, body)
    monkeypatch.setattr(
        ddb, "transact_write_items", Mock(side_effect=AssertionError("must not repeat"))
    )
    assert recover_consumer(consumer, body)["rev"] == 1


@pytest.mark.parametrize("existing_revision", [False, True])
@pytest.mark.parametrize("operation", ["activation", "pause", "deployment"])
def test_rotation_cannot_erase_a_concurrent_activation_or_deployment(
    history, monkeypatch, existing_revision, operation
):
    ddb, feed, _, _ = history
    feed._head(initialize=True)
    if existing_revision:
        ddb.update_item(
            TableName="feed",
            Key=_encode({"pk": "detections", "sequence": 0}),
            UpdateExpression="SET activation_revision = :r",
            ExpressionAttributeValues=_encode({":r": 3}),
        )
    recovery, plan, _ = plan_rotation(feed)
    original = ddb.transact_write_items
    concurrent = dict(feed._raw_head(), activation_revision=4)
    if operation == "activation":
        concurrent["activation"] = {"runtime_sha256": "a" * 64}
    elif operation == "deployment":
        concurrent["deployment_pending"] = "reviewed-change-set"

    def race(**kwargs):
        ddb.put_item(TableName="feed", Item=_encode(concurrent))
        return original(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", race)
    with pytest.raises(ConsumerError, match="feed_recovery_state_conflict"):
        recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
    assert feed._raw_head() == concurrent
    assert recovery.view()["state"] == "planned"


def test_rotation_preserves_an_existing_reviewed_deployment_barrier(history):
    ddb, feed, _, _ = history
    feed._head(initialize=True)
    ddb.update_item(
        TableName="feed",
        Key=_encode({"pk": "detections", "sequence": 0}),
        UpdateExpression="SET activation_revision = :r, deployment_pending = :pending",
        ExpressionAttributeValues=_encode({":r": 5, ":pending": "reviewed-change-set"}),
    )
    recovery, plan, _ = plan_rotation(feed)
    recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
    assert feed._raw_head()["deployment_pending"] == "reviewed-change-set"
    assert feed._raw_head()["activation_revision"] == 6


@pytest.mark.parametrize(
    "change", ["owner", "epoch", "digest", "checkpoint", "acceptance", "namespace"]
)
def test_invalid_replay_cannot_create_or_reset_a_consumer(history, change):
    ddb, feed, job, add = history
    add("one")
    body = replay_body(feed, run(job))
    if change == "owner":
        body["target_owner"] = "aws:111111111111:AROAQRSTUVWXYZABCDEF"
    elif change == "epoch":
        body["target_epoch"] = "0" * 32
    elif change == "digest":
        body["plan_digest"] = "f" * 64
    elif change == "checkpoint":
        body["previous_checkpoint"]["sequence"] = True
    elif change == "acceptance":
        body["accept_unrecoverable"] = False
    consumer = DetectionConsumers(
        feed, OWNER, "old" if change == "namespace" else "recovery-" + body["request_id"]
    )
    with pytest.raises(ConsumerError):
        recover_consumer(consumer, body)
    assert "Item" not in ddb.get_item(TableName="feed", Key=_encode(consumer.key))


def test_legacy_unbound_head_requires_rotation_and_repeated_plan_cannot_reset(history):
    ddb, feed, job, add = history
    add("one")
    run(job)
    old = feed._head()
    legacy = deepcopy(old)
    del legacy["table_id"]
    ddb.put_item(TableName="feed", Item=_encode(legacy))
    with pytest.raises(FeedStorageError):
        feed._head()
    recovery, plan, _ = plan_rotation(feed)
    recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
    second, other, _ = plan_rotation(feed, "second")
    second.apply({"plan_digest": other["plan_digest"]}, OWNER)
    with pytest.raises(ConsumerError, match="superseded"):
        recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)


def test_missing_physical_identity_fails_closed(history, monkeypatch):
    ddb, feed, _, _ = history
    monkeypatch.setattr(ddb, "describe_table", lambda **kw: {"Table": {"TableStatus": "ACTIVE"}})
    with pytest.raises(FeedStorageError, match="identity_unavailable"):
        feed._head(initialize=True)


def test_inflight_ack_cannot_commit_after_feed_rotation(history, monkeypatch):
    ddb, feed, job, add = history
    add("one")
    run(job)
    consumer = DetectionConsumers(feed, OWNER, "original")
    consumer.register({})
    pending = consumer.read({"expected_rev": 1})["consumer"]
    recovery, plan, _ = plan_rotation(feed)
    save = consumer._save

    def rotate_before_save(previous, row):
        recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
        return save(previous, row)

    monkeypatch.setattr(consumer, "_save", rotate_before_save)
    with pytest.raises(ConsumerError, match="revision_conflict"):
        consumer.acknowledge({"expected_rev": 2, "receipt_id": pending["pending"]["receipt_id"]})
    old = _decode(ddb.get_item(TableName="feed", Key=_encode(consumer.key))["Item"])
    assert old["acknowledged_sequence"] == 0 and old["pending"] == pending["pending"]


def test_recovery_contracts_validate_actual_context_plan_and_consumer(history):
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    from src.infra.serialization import json_default

    _, feed, job, add = history
    add("one")
    run(job)
    recovery, plan, _ = plan_rotation(feed)
    applied = recovery.apply({"plan_digest": plan["plan_digest"]}, OWNER)
    schemas = Path(__file__).resolve().parents[2] / "management/schemas"
    validator = Draft202012Validator(
        json.loads((schemas / "detection-recovery.schema.json").read_text())
    )
    for value in (storage_context(feed), plan, applied):
        validator.validate(json.loads(json.dumps(value, default=json_default)))
    job = run(DetectionBackfill(feed, "signals", DEPLOYMENT, "replay"))
    body = replay_body(feed, job)
    consumer = DetectionConsumers(feed, OWNER, "recovery-" + body["request_id"])
    result = recover_consumer(consumer, body)
    validator = Draft202012Validator(
        json.loads((schemas / "detection-consumer.schema.json").read_text())
    )
    validator.validate(json.loads(json.dumps(result, default=json_default)))
    page = consumer.read({"expected_rev": 1})
    page["deployment"] = DEPLOYMENT
    validator.validate(json.loads(json.dumps(page, default=json_default)))
