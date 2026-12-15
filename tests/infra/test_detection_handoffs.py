import json
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from jsonschema import Draft202012Validator
from moto import mock_aws

from src.infra.detection_consumers import ConsumerError, DetectionConsumers
from src.infra.detection_feed import DetectionFeed, _decode, _encode
from src.infra.detection_handoffs import DetectionHandoffs
from src.infra.serialization import json_default

OLD = "aws:111111111111:AROAABCDEFGHIJKLMNOP"
NEW = "aws:111111111111:AROAQRSTUVWXYZABCDEF"


@pytest.fixture
def system(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        ddb = boto3.client("dynamodb")
        for name, pk, sk, kind in [
            ("feed", "pk", "sequence", "N"),
            ("signals", "severity_bucket", "timestamp", "S"),
        ]:
            ddb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                AttributeDefinitions=[
                    {"AttributeName": pk, "AttributeType": "S"},
                    {"AttributeName": sk, "AttributeType": kind},
                ],
                KeySchema=[
                    {"AttributeName": pk, "KeyType": "HASH"},
                    {"AttributeName": sk, "KeyType": "RANGE"},
                ],
            )
        feed = DetectionFeed(ddb, "feed")
        feed.commit_detection(
            "signals",
            {
                "severity_bucket": "HIGH#2026-11-10",
                "timestamp": "one",
                "detection_id": "one",
                "item_type": "signal",
            },
        )
        old = DetectionConsumers(feed, OLD, "fleet")
        old.register({})
        row = old.read({"expected_rev": 1})["consumer"]
        body = {
            "consumer_id": "fleet",
            "previous_owner": OLD,
            "target_owner": NEW,
            "reason": "worker role recreated",
            "checkpoint": {
                "cursor": row["pending"]["to_cursor"],
                "sequence": 1,
                "receipt_id": row["pending"]["receipt_id"],
            },
        }
        yield ddb, old, DetectionHandoffs(feed, "replace-worker"), body


def test_handoff_preserves_pending_receipt_and_retires_old_owner_atomically(system):
    ddb, old, handoff, body = system
    before = old.view()
    plan = handoff.create(body, "admin")
    assert handoff.create(body, "admin") == plan
    assert old.view() == before
    result = handoff.accept(NEW, "fleet", plan["plan_digest"])
    assert result["consumer"]["pending"] == before["pending"]
    assert result["consumer"]["acknowledged_sequence"] == 0
    assert result["consumer"]["principal"] == NEW
    for action in [
        lambda: old.register({}),
        old.view,
        lambda: old.read({"expected_rev": 2}),
        lambda: old.acknowledge(
            {"expected_rev": 2, "receipt_id": body["checkpoint"]["receipt_id"]}
        ),
    ]:
        with pytest.raises(ConsumerError, match="consumer_retired"):
            action()
    target = DetectionConsumers(old.feed, NEW, "fleet")
    target.acknowledge({"expected_rev": 1, "receipt_id": body["checkpoint"]["receipt_id"]})
    assert (
        handoff.accept(NEW, "fleet", plan["plan_digest"])["consumer"]["acknowledged_sequence"] == 1
    )
    raw = _decode(ddb.get_item(TableName="feed", Key=_encode(old.key))["Item"])
    assert raw["retired"]["handoff_id"] == handoff.name
    assert raw["acknowledged_sequence"] == 0  # retirement never invents an ACK
    schema = json.loads(
        (
            Path(__file__).resolve().parents[2] / "management/schemas/detection-handoff.schema.json"
        ).read_text()
    )
    Draft202012Validator(schema).validate(
        json.loads(json.dumps(result["handoff"], default=json_default))
    )


@pytest.mark.parametrize(
    "change", ["owner", "consumer", "digest", "revision", "incarnation", "target", "checkpoint"]
)
def test_invalid_or_stale_handoff_keeps_original_owner(system, change):
    ddb, old, handoff, body = system
    if change == "checkpoint":
        body["checkpoint"]["receipt_id"] = "f" * 32
        with pytest.raises(ConsumerError, match="checkpoint_conflict"):
            handoff.create(body, "admin")
        return
    plan = handoff.create(body, "admin")
    owner, name, digest = NEW, "fleet", plan["plan_digest"]
    if change == "owner":
        owner = OLD
    elif change == "consumer":
        name = "other"
    elif change == "digest":
        digest = "f" * 64
    elif change == "revision":
        old.acknowledge({"expected_rev": 2, "receipt_id": body["checkpoint"]["receipt_id"]})
    elif change == "incarnation":
        ddb.update_item(
            TableName="feed",
            Key=_encode({"pk": "detections", "sequence": 0}),
            UpdateExpression="SET epoch = :epoch",
            ExpressionAttributeValues=_encode({":epoch": "replacement"}),
        )
    elif change == "target":
        DetectionConsumers(old.feed, NEW, "fleet").register({})
    with pytest.raises(ConsumerError):
        handoff.accept(owner, name, digest)
    source = _decode(ddb.get_item(TableName="feed", Key=_encode(old.key))["Item"])
    assert "retired" not in source
    assert handoff.view()["state"] == "planned"


def test_uncertain_commit_resumes_without_reexecuting_handoff(system, monkeypatch):
    ddb, old, handoff, body = system
    plan = handoff.create(body, "admin")
    transaction = ddb.transact_write_items

    def lost(**kwargs):
        transaction(**kwargs)
        raise OSError("response lost after commit")

    monkeypatch.setattr(ddb, "transact_write_items", lost)
    with pytest.raises(OSError):
        handoff.accept(NEW, "fleet", plan["plan_digest"])
    retry = Mock(side_effect=AssertionError("must not reexecute"))
    monkeypatch.setattr(ddb, "transact_write_items", retry)
    assert handoff.accept(NEW, "fleet", plan["plan_digest"])["handoff"]["state"] == "accepted"
    retry.assert_not_called()


def test_new_handoff_cannot_reuse_prior_plan_id_or_recreate_retired_owner(system):
    _, old, handoff, body = system
    plan = handoff.create(body, "admin")
    with pytest.raises(ConsumerError, match="request_conflict"):
        handoff.create({**body, "reason": "different"}, "admin")
    handoff.accept(NEW, "fleet", plan["plan_digest"])
    reverse = DetectionHandoffs(old.feed, "reverse")
    with pytest.raises(ConsumerError, match="target_exists"):
        reverse.create({**body, "previous_owner": NEW, "target_owner": OLD}, "admin")


def test_feed_replacement_between_read_and_transaction_cannot_partially_transfer(
    system, monkeypatch
):
    ddb, old, handoff, body = system
    plan = handoff.create(body, "admin")
    transaction = ddb.transact_write_items

    def replaced(**kwargs):
        ddb.update_item(
            TableName="feed",
            Key=_encode({"pk": "detections", "sequence": 0}),
            UpdateExpression="SET epoch = :epoch",
            ExpressionAttributeValues=_encode({":epoch": "new-feed"}),
        )
        return transaction(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", replaced)
    with pytest.raises(ConsumerError, match="handoff_state_conflict"):
        handoff.accept(NEW, "fleet", plan["plan_digest"])
    source = _decode(ddb.get_item(TableName="feed", Key=_encode(old.key))["Item"])
    assert "retired" not in source
    target = DetectionConsumers(old.feed, NEW, old.name)
    assert "Item" not in ddb.get_item(TableName="feed", Key=_encode(target.key))
    assert handoff.view()["state"] == "planned"
