import pytest

from src.infra.detection_consumers import ConsumerError, DetectionConsumers
from src.infra.detection_feed import FeedStorageError, _encode

from .test_detection_backfill import history as history
from .test_detection_backfill import run
from .test_detection_feed import signal
from .test_detection_feed import storage as storage
from .test_detection_recovery import plan_rotation


def activate(feed, monkeypatch):
    monkeypatch.setenv("DETECTION_ACTIVATION_REQUIRED", "true")
    monkeypatch.setenv("DETECTION_RUNTIME_ID", "a" * 64)
    head = feed._head(initialize=True)
    feed.ddb.update_item(
        TableName=feed.table_name,
        Key=_encode({"pk": "detections", "sequence": 0}),
        UpdateExpression="SET activation = :a, activation_revision = :rev",
        ExpressionAttributeValues=_encode(
            {
                ":a": {
                    "runtime_sha256": "a" * 64,
                    "epoch": head["epoch"],
                    "table_id": head["table_id"],
                },
                ":rev": 1,
            }
        ),
    )


def pause(feed):
    feed.ddb.update_item(
        TableName=feed.table_name,
        Key=_encode({"pk": "detections", "sequence": 0}),
        UpdateExpression="REMOVE activation",
    )


def test_paused_reads_do_not_stop_atomic_signal_or_correlation_commits(storage, monkeypatch):
    _, _, feed = storage
    monkeypatch.setenv("DETECTION_ACTIVATION_REQUIRED", "true")
    monkeypatch.setenv("DETECTION_RUNTIME_ID", "a" * 64)
    with pytest.raises(FeedStorageError) as error:
        feed.page()
    assert error.value.status == 503
    feed.commit_detection("signals", signal("one"))
    feed.commit_detection("signals", signal("two", kind="correlation"))
    with pytest.raises(FeedStorageError, match="activation_required"):
        feed.page()
    activate(feed, monkeypatch)
    assert {r["kind"] for r in feed.page()["items"]} == {"signal", "correlation"}
    monkeypatch.setenv("DETECTION_RUNTIME_ID", "b" * 64)
    with pytest.raises(FeedStorageError, match="activation_required"):
        feed.page()


def test_pause_between_receipt_check_and_ack_cannot_advance_consumer(storage, monkeypatch):
    ddb, _, feed = storage
    feed.commit_detection("signals", signal())
    activate(feed, monkeypatch)
    consumer = DetectionConsumers(feed, "owner", "fleet")
    consumer.register({})
    receipt = consumer.read({"expected_rev": 1})["consumer"]["pending"]["receipt_id"]
    transact = ddb.transact_write_items

    def race(**kwargs):
        pause(feed)
        return transact(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", race)
    with pytest.raises(ConsumerError, match="revision_conflict"):
        consumer.acknowledge({"expected_rev": 2, "receipt_id": receipt})
    assert consumer._load()["acknowledged_sequence"] == 0
    assert consumer._load()["pending"]["receipt_id"] == receipt


def test_rotation_revokes_activation_even_when_storage_name_is_unchanged(history, monkeypatch):
    _, feed, job, add = history
    add("one")
    run(job)
    activate(feed, monkeypatch)
    recovery, plan, _ = plan_rotation(feed)
    recovery.apply({"plan_digest": plan["plan_digest"]}, "operator")
    assert "activation" not in feed._head()
    assert feed._head()["activation_revision"] == 2
    with pytest.raises(FeedStorageError, match="activation_required"):
        feed.page()


def test_backfill_is_available_while_paused_and_detects_source_replacement(history, monkeypatch):
    ddb, feed, job, add = history
    monkeypatch.setenv("DETECTION_ACTIVATION_REQUIRED", "true")
    add("one")
    state = run(job)
    assert state["feed_table_id"] == feed.storage_identity()
    describe = ddb.describe_table

    def replaced(**kwargs):
        result = describe(**kwargs)
        if kwargs["TableName"] == "signals":
            result["Table"]["TableId"] = "restored-source"
        return result

    monkeypatch.setattr(ddb, "describe_table", replaced)
    with pytest.raises(ConsumerError, match="backfill_storage_changed"):
        job.step({"expected_rev": int(state["rev"]), "plan_digest": state["plan_digest"]})
