from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src.infra.aws_handler import AwsHandler
from src.infra.detection_consumers import ConsumerError, DetectionConsumers, principal
from src.infra.detection_feed import DetectionFeed, RetentionGap


@pytest.fixture
def storage(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        for name, pk, sk, sk_type in [
            ("feed", "pk", "sequence", "N"),
            ("signals", "severity_bucket", "timestamp", "S"),
        ]:
            ddb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                AttributeDefinitions=[
                    {"AttributeName": pk, "AttributeType": "S"},
                    {"AttributeName": sk, "AttributeType": sk_type},
                ],
                KeySchema=[
                    {"AttributeName": pk, "KeyType": "HASH"},
                    {"AttributeName": sk, "KeyType": "RANGE"},
                ],
            )
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="feed-payloads")
        yield ddb, s3, DetectionFeed(ddb, "feed", s3=s3, bucket="feed-payloads")


def signal(identity="one", *, when="2026-01-01T00:00:00Z", kind="signal"):
    return {
        "severity_bucket": "HIGH#2026-01-01",
        "timestamp": f"{when}#{identity}",
        "detection_id": identity,
        "rule_id": "rule1",
        "severity": "HIGH",
        "item_type": kind,
    }


def test_restored_payload_binding_keeps_raw_ingestion_bucket_separate(storage, monkeypatch):
    from src.infra.detection_feed import payload_bucket

    ddb, s3, _ = storage
    s3.create_bucket(Bucket="raw-ingestion")
    s3.put_object(Bucket="raw-ingestion", Key="source/raw.json", Body=b"retained source")
    monkeypatch.setenv("INGESTION_BUCKET", "raw-ingestion")
    monkeypatch.delenv("DETECTION_PAYLOAD_BUCKET", raising=False)
    assert payload_bucket() == "raw-ingestion"  # Existing installations remain compatible.
    monkeypatch.setenv("DETECTION_PAYLOAD_BUCKET", "feed-payloads")
    monkeypatch.setenv("DETECTION_FEED_TABLE_NAME", "feed")
    writer = AwsHandler(logger=MagicMock())
    writer._ddb, writer._s3 = ddb, s3
    assert writer.put_signal_if_not_exists(
        table_name="signals", signal_item={**signal(), "raw_event": "x" * 210_000}
    )
    reader = DetectionFeed(ddb, "feed", s3=s3, bucket=payload_bucket())
    assert reader.page()["items"][0]["payload"]["raw_event"] == "x" * 210_000
    assert [r["Key"] for r in s3.list_objects_v2(Bucket="raw-ingestion")["Contents"]] == [
        "source/raw.json"
    ]
    assert s3.list_objects_v2(Bucket="feed-payloads")["KeyCount"] == 1


def test_consumers_are_independent_and_browsing_cannot_acknowledge(storage):
    _, _, feed = storage
    feed.commit_detection("signals", signal())
    one, two = [
        DetectionConsumers(feed, "aws:111111111111:AROAABCDEFGHIJKLMNOP", name)
        for name in ("one", "two")
    ]
    one.register({})
    two.register({})
    page = one.read({"expected_rev": 1, "limit": 1})
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    from src.infra.serialization import json_default

    schema = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / "management/schemas/detection-consumer.schema.json"
        ).read_text()
    )
    wire = json.loads(json.dumps(page, default=json_default))
    wire["deployment"] = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "dev"}
    Draft202012Validator(schema).validate(wire)
    receipt = page["consumer"]["pending"]["receipt_id"]
    feed.page(cursor=page["next_cursor"])
    assert one.view()["acknowledged_sequence"] == two.view()["acknowledged_sequence"] == 0
    assert one.read({"expected_rev": 2})["consumer"]["pending"]["receipt_id"] == receipt
    with pytest.raises(ConsumerError, match="receipt_conflict"):
        two.acknowledge({"expected_rev": 1, "receipt_id": receipt})
    body = {"expected_rev": 2, "receipt_id": receipt}
    assert one.acknowledge(body)["acknowledged_sequence"] == 1
    assert one.acknowledge(body)["rev"] == 3
    assert two.view()["lag_records"] == 1


@pytest.mark.parametrize(
    "body",
    [
        {"expected_rev": True},
        {"expected_rev": 1, "owner": "other"},
        {"expected_rev": 1, "limit": 0},
    ],
)
def test_invalid_receipt_requests_do_not_change_state(storage, body):
    _, _, feed = storage
    consumer = DetectionConsumers(feed, "owner", "test")
    consumer.register({})
    with pytest.raises(ConsumerError, match="invalid_consumer_request"):
        consumer.read(body)
    assert consumer.view()["rev"] == 1


def test_consumer_principal_uses_unique_role_id_across_sessions():
    identity = {
        "userArn": "arn:aws:sts::111111111111:assumed-role/reader/session-a",
        "caller": "AROAABCDEFGHIJKLMNOP:session-a",
    }
    same = {
        "userArn": identity["userArn"].replace("session-a", "session-b"),
        "caller": identity["caller"].replace("session-a", "session-b"),
    }
    assert principal(identity) == principal(same)
    assert principal({**same, "caller": "AROAQRSTUVWXYZABCDEF:session-b"}) != principal(identity)
    for invalid in (
        {},
        {"userArn": identity["userArn"]},
        {**identity, "caller": "unverified"},
        {**identity, "userArn": "arn:aws:iam::111111111111:root"},
    ):
        with pytest.raises(ConsumerError, match="identity_unavailable"):
            principal(invalid)


def test_consumer_name_does_not_grant_access_to_another_principal(storage):
    _, _, feed = storage
    one = DetectionConsumers(feed, "owner-one", "fleet")
    one.register({})
    other = DetectionConsumers(feed, "owner-two", "fleet")
    with pytest.raises(ConsumerError, match="not_found"):
        other.view()
    other.register({})
    assert one.key != other.key


def test_ack_and_next_page_are_one_revision_and_idle_poll_does_not_write(storage, monkeypatch):
    ddb, _, feed = storage
    for n in range(2):
        feed.commit_detection("signals", signal(str(n)))
    consumer = DetectionConsumers(feed, "owner", "fleet")
    consumer.register({})
    first = consumer.read({"expected_rev": 1, "limit": 1})
    second = consumer.read(
        {"expected_rev": 2, "receipt_id": first["consumer"]["pending"]["receipt_id"], "limit": 1}
    )
    assert second["items"][0]["sequence"] == 2
    assert second["consumer"]["rev"] == 3
    assert second["consumer"]["acknowledged_sequence"] == 1
    idle = consumer.read(
        {"expected_rev": 3, "receipt_id": second["consumer"]["pending"]["receipt_id"]}
    )
    assert not idle["items"] and "pending" not in idle["consumer"]
    monkeypatch.setattr(ddb, "put_item", MagicMock(side_effect=AssertionError("idle write")))
    assert consumer.read({"expected_rev": 4})["consumer"]["rev"] == 4


def test_unknown_read_result_replays_pending_page_without_skipping(storage, monkeypatch):
    ddb, _, feed = storage
    feed.commit_detection("signals", signal())
    consumer = DetectionConsumers(feed, "owner", "fleet")
    consumer.register({})
    original = ddb.transact_write_items

    def commit_then_fail(**kwargs):
        original(**kwargs)
        raise RuntimeError("lost HTTP response")

    monkeypatch.setattr(ddb, "transact_write_items", commit_then_fail)
    with pytest.raises(RuntimeError):
        consumer.read({"expected_rev": 1})
    monkeypatch.setattr(ddb, "transact_write_items", original)
    with pytest.raises(ConsumerError, match="revision_conflict"):
        consumer.read({"expected_rev": 1})
    recovered = consumer.read({"expected_rev": int(consumer.view()["rev"])})
    assert [x["detection_id"] for x in recovered["items"]] == ["one"]
    assert consumer.view()["acknowledged_sequence"] == 0


def test_declared_checkpoint_registration_is_idempotent_and_never_resets(storage):
    _, _, feed = storage
    feed.commit_detection("signals", signal())
    cursor = feed.page()["next_cursor"]
    consumer = DetectionConsumers(feed, "owner", "fleet")
    body = {"initial_cursor": cursor, "checkpoint_sha256": "a" * 64}
    state = consumer.register(body)
    assert state["acknowledged_sequence"] == 1 and state["initialization"] == "declared_checkpoint"
    assert not state["history_complete"]
    assert consumer.register(body) == state
    with pytest.raises(ConsumerError, match="registration_conflict"):
        consumer.register({})


def test_pending_ack_survives_retention_but_next_missing_page_reports_gap(storage):
    ddb, _, feed = storage
    for n in range(2):
        feed.commit_detection("signals", signal(str(n)))
    consumer = DetectionConsumers(feed, "owner", "fleet")
    consumer.register({})
    page = consumer.read({"expected_rev": 1, "limit": 1})
    for n in range(1, 3):
        ddb.delete_item(
            TableName="feed", Key={"pk": {"S": "detections"}, "sequence": {"N": str(n)}}
        )
    with pytest.raises(RetentionGap):
        consumer.read({"expected_rev": 2, "receipt_id": page["consumer"]["pending"]["receipt_id"]})
    assert consumer.view()["acknowledged_sequence"] == 1
    with pytest.raises(RetentionGap):
        consumer.read({"expected_rev": 3})


def test_consumer_fences_competing_writers_and_feed_replacement(storage, monkeypatch):
    ddb, _, feed = storage
    feed.commit_detection("signals", signal())
    consumer = DetectionConsumers(feed, "owner", "fleet")
    consumer.register({})
    original = consumer._save

    def competing(previous, row):
        original(previous, row)
        return original(previous, row)

    monkeypatch.setattr(consumer, "_save", competing)
    with pytest.raises(ConsumerError, match="revision_conflict"):
        consumer.read({"expected_rev": 1})
    ddb.update_item(
        TableName="feed",
        Key={"pk": {"S": "detections"}, "sequence": {"N": "0"}},
        UpdateExpression="SET epoch = :new",
        ExpressionAttributeValues={":new": {"S": "another"}},
    )
    with pytest.raises(ConsumerError, match="incarnation_changed"):
        consumer.view()


def test_restored_feed_head_cannot_hide_an_ahead_consumer(storage):
    ddb, _, feed = storage
    feed.commit_detection("signals", signal())
    consumer = DetectionConsumers(feed, "owner", "test")
    consumer.register({})
    consumer.read({"expected_rev": 1})
    ddb.update_item(
        TableName="feed",
        Key={"pk": {"S": "detections"}, "sequence": {"N": "0"}},
        UpdateExpression="SET last_sequence = :old",
        ExpressionAttributeValues={":old": {"N": "0"}},
    )
    with pytest.raises(ConsumerError, match="checkpoint_ahead"):
        consumer.view()


def test_commit_is_atomic_and_retries_do_not_duplicate(storage):
    ddb, _, feed = storage
    assert feed.commit_detection("signals", signal())
    assert not feed.commit_detection("signals", signal())
    page = feed.page()
    assert [entry["sequence"] for entry in page["items"]] == [1]
    assert ddb.scan(TableName="signals")["Count"] == 1
    assert not feed.page(cursor=page["next_cursor"])["items"]


def test_late_arrivals_use_commit_order_for_both_detection_kinds(storage):
    _, _, feed = storage
    feed.commit_detection("signals", signal("new", when="2026-01-05T00:00:00Z"))
    cursor = feed.page()["next_cursor"]
    feed.commit_detection("signals", signal("late", kind="correlation"))
    entry = feed.page(cursor=cursor)["items"][0]
    assert entry["detection_id"] == "late"
    assert entry["kind"] == "correlation"
    assert entry["sequence"] == 2


def test_pages_are_contiguous_and_do_not_mutate_progress(storage):
    _, _, feed = storage
    for index in range(5):
        feed.commit_detection("signals", signal(str(index)))
    first = feed.page(limit=2)
    assert first == feed.page(limit=2)
    second = feed.page(cursor=first["next_cursor"], limit=2)
    last = feed.page(cursor=second["next_cursor"], limit=2)
    assert [item["sequence"] for page in [first, second, last] for item in page["items"]] == [
        1,
        2,
        3,
        4,
        5,
    ]
    assert first["has_more"] and second["has_more"] and not last["has_more"]


def test_failed_transaction_advances_neither_source_nor_checkpoint(storage, monkeypatch):
    ddb, _, feed = storage

    def unavailable(**kwargs):
        raise ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException"}}, "TransactWriteItems"
        )

    monkeypatch.setattr(ddb, "transact_write_items", unavailable)
    with pytest.raises(ClientError):
        feed.commit_detection("signals", signal())
    assert ddb.scan(TableName="signals")["Count"] == 0
    assert feed.page()["items"] == []
    assert int(feed._head()["last_sequence"]) == 0


def test_concurrent_writer_is_retried_without_sequence_holes(storage, monkeypatch):
    ddb, _, feed = storage
    original = ddb.transact_write_items
    pending = True

    def interleaved(**kwargs):
        nonlocal pending
        if pending:
            pending = False
            feed.commit_detection("signals", signal("other"))
        return original(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", interleaved)
    assert feed.commit_detection("signals", signal("one"))
    assert [item["detection_id"] for item in feed.page()["items"]] == ["other", "one"]


@pytest.mark.parametrize("expired", [False, True])
def test_missing_or_expired_replay_is_explicit_even_before_ttl_purge(storage, expired):
    ddb, _, feed = storage
    feed.commit_detection("signals", signal())
    feed.commit_detection("signals", signal("two"))
    key = {"pk": {"S": "detections"}, "sequence": {"N": "1"}}
    if expired:
        ddb.update_item(
            TableName="feed",
            Key=key,
            UpdateExpression="SET expires_at = :expired",
            ExpressionAttributeValues={":expired": {"N": "1"}},
        )
    else:
        ddb.delete_item(TableName="feed", Key=key)
    with pytest.raises(RetentionGap) as gap:
        feed.page()
    # Reset is an explicit caller choice, never a silent cursor advancement.
    assert feed.page(start="latest")["next_cursor"] == gap.value.head_cursor


def test_feed_incarnation_rejects_a_cursor_from_another_table(storage):
    ddb, _, feed = storage
    feed.commit_detection("signals", signal())
    cursor = feed.page()["next_cursor"]
    ddb.update_item(
        TableName="feed",
        Key={"pk": {"S": "detections"}, "sequence": {"N": "0"}},
        UpdateExpression="SET epoch = :new",
        ExpressionAttributeValues={":new": {"S": "another-installation"}},
    )
    with pytest.raises(ValueError, match="deployment"):
        feed.page(cursor=cursor)


@pytest.mark.parametrize("cursor", ["bad", "e30", "a" * 513])
def test_malformed_cursors_are_rejected(storage, cursor):
    _, _, feed = storage
    feed.commit_detection("signals", signal())
    with pytest.raises(ValueError):
        feed.page(cursor=cursor)


def test_large_payload_is_stored_before_commit_and_integrity_checked(storage):
    _, s3, feed = storage
    payload = {**signal(), "raw_event": {"data": "x" * 210_000}}
    assert feed.commit_detection("signals", payload)
    assert feed.page()["items"][0]["payload"] == {
        **payload,
        "_opencdr_delivery": {"schema": "1.0.0", "origin": "ineligible"},
    }
    key = s3.list_objects_v2(Bucket="feed-payloads")["Contents"][0]["Key"]
    s3.put_object(Bucket="feed-payloads", Key=key, Body=b"{}")
    with pytest.raises(RuntimeError, match="integrity"):
        feed.page()


def test_payload_failure_cannot_commit_source_or_delivery(storage, monkeypatch):
    ddb, s3, feed = storage

    def fail(**kwargs):
        raise RuntimeError("storage unavailable")

    monkeypatch.setattr(s3, "put_object", fail)
    with pytest.raises(RuntimeError):
        feed.commit_detection("signals", {**signal(), "raw_event": "x" * 210_000})
    assert ddb.scan(TableName="signals")["Count"] == 0
    assert feed.page()["next_cursor"] is None


def test_source_writer_integrates_feed_and_preserves_original_identity(storage, monkeypatch):
    ddb, s3, feed = storage
    monkeypatch.setenv("DETECTION_FEED_TABLE_NAME", "feed")
    monkeypatch.setenv("INGESTION_BUCKET", "feed-payloads")
    aws = AwsHandler(logger=MagicMock())
    aws._ddb, aws._s3 = ddb, s3
    item = signal()
    assert aws.put_signal_if_not_exists(table_name="signals", signal_item=item)
    assert not aws.put_signal_if_not_exists(table_name="signals", signal_item=item)
    assert feed.page()["items"][0]["detection_id"] == item["detection_id"]


def test_source_key_collision_is_not_treated_as_a_legitimate_duplicate(storage):
    _, _, feed = storage
    feed.commit_detection("signals", signal())
    with pytest.raises(ValueError, match="Different detections"):
        feed.commit_detection("signals", {**signal(), "detection_id": "different"})
    assert len(feed.page()["items"]) == 1


def test_native_reprocessing_is_deduplicated_even_with_a_later_storage_timestamp(storage):
    ddb, _, feed = storage
    assert feed.commit_detection("signals", signal("stable-id"))
    assert not feed.commit_detection("signals", signal("stable-id", when="2026-01-02T00:00:00Z"))
    assert ddb.scan(TableName="signals")["Count"] == 1
    assert len(feed.page()["items"]) == 1


def test_concurrent_retries_of_same_identity_create_one_record_and_sequence(storage, monkeypatch):
    ddb, _, feed = storage
    original = ddb.transact_write_items
    pending = True

    def interleaved(**kwargs):
        nonlocal pending
        if pending:
            pending = False
            assert feed.commit_detection("signals", signal("same", when="2026-01-02T00:00:00Z"))
        return original(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", interleaved)
    assert not feed.commit_detection("signals", signal("same"))
    assert ddb.scan(TableName="signals")["Count"] == 1
    assert int(feed._head()["last_sequence"]) == 1


def test_identity_receipt_lives_through_source_retention_not_only_replay(storage):
    import time

    from src.infra.detection_feed import _decode, _encode

    ddb, _, feed = storage
    expires = int(time.time()) + 90 * 86400
    feed.commit_detection("signals", {**signal("same"), "expires_at": expires})
    item = ddb.get_item(TableName="feed", Key=_encode(feed._identity_key("same")))["Item"]
    assert int(_decode(item)["expires_at"]) == expires


@pytest.mark.parametrize("code", ["TransactionConflict", "ValidationError", "AccessDenied"])
def test_transaction_conflict_retries_with_bounded_jitter_only(storage, monkeypatch, code):
    ddb, _, feed = storage
    original = ddb.transact_write_items
    calls, sleeps = [], []

    def contested(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise ClientError(
                {
                    "Error": {"Code": "TransactionCanceledException"},
                    "CancellationReasons": [{"Code": code}],
                },
                "TransactWriteItems",
            )
        return original(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", contested)
    monkeypatch.setattr("src.infra.detection_feed.time.sleep", sleeps.append)
    if code == "TransactionConflict":
        assert feed.commit_detection("signals", signal())
        assert len(calls) == 2 and len(sleeps) == 1 and 0 <= sleeps[0] <= 0.02
        assert len(feed.page()["items"]) == 1
    else:
        with pytest.raises(ClientError):
            feed.commit_detection("signals", signal())
        assert len(calls) == 1 and not sleeps
        assert ddb.scan(TableName="signals")["Count"] == 0


def test_persistent_contention_exhausts_bounded_retry_without_partial_commit(storage, monkeypatch):
    ddb, _, feed = storage
    failure = ClientError(
        {
            "Error": {"Code": "TransactionCanceledException"},
            "CancellationReasons": [{"Code": "TransactionConflict"}],
        },
        "TransactWriteItems",
    )
    transaction = MagicMock(side_effect=failure)
    sleeps = []
    monkeypatch.setattr(ddb, "transact_write_items", transaction)
    monkeypatch.setattr("src.infra.detection_feed.time.sleep", sleeps.append)
    with pytest.raises(RuntimeError, match="busy"):
        feed.commit_detection("signals", signal())
    assert transaction.call_count == 6 and len(sleeps) == 5 and sum(sleeps) <= 0.55
    assert ddb.scan(TableName="signals")["Count"] == 0
    assert feed.page()["items"] == []


def test_only_trusted_live_writer_marks_automation_provenance(storage):
    _, _, feed = storage
    for n, mode in enumerate([None, "shadow", "production"]):
        item = {**signal(str(n)), "_opencdr_delivery": {"schema": "1.0.0", "origin": "live"}}
        if mode:
            item["evaluation_mode"] = mode
        feed.commit_detection("signals", item)
    entries = feed.page()["items"]
    assert [row["payload"]["_opencdr_delivery"]["origin"] for row in entries] == [
        "ineligible",
        "ineligible",
        "live",
    ]
