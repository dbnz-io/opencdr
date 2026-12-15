from unittest.mock import Mock

from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import ClientError

from src.infra.detection_lists_repository import refresh_context_lists

SERIALIZER = TypeSerializer()
LIST_ID = "protected-instances"
CONDITION = {
    "op": "array_any_in_list",
    "field": "raw_event.detail.requestParameters.instancesSet.items",
    "item_field": "instanceId",
    "list_id": LIST_ID,
}


def item(**values):
    return {name: SERIALIZER.serialize(value) for name, value in values.items()}


def pointer(version, token, count=1):
    return {
        "Item": item(
            list_id=LIST_ID,
            item_key="META",
            active_version=version,
            active_version_id=token,
            entry_count=count,
            matcher="exact",
            value_type="resource_id",
        )
    }


def test_warm_signal_and_correlation_share_exact_snapshot_rules(monkeypatch):
    monkeypatch.setenv("DETECTION_LISTS_TABLE_NAME", "test-lists")
    aws, logger = Mock(), Mock()
    aws._ddb.get_item.side_effect = [
        pointer(3, "v3"),
        pointer(3, "v3"),
        pointer(4, "v4"),
        pointer(4, "v4"),
        ClientError({"Error": {"Code": "ThrottlingException"}}, "GetItem"),
        pointer(4, "v4"),
        pointer(1, "recreated-v1"),
    ]
    aws._ddb.query.side_effect = [
        {"Items": [item(value="i-v3")]},
        {"Items": []},
        {"Items": [item(value="i-v4")]},
        {"Items": [item(value="i-recreated")]},
    ]
    rules = [{"conditions": [{"op": "any_of", "value": [[CONDITION]]}]}]

    v3 = refresh_context_lists(aws, logger, rules, {})
    assert v3[LIST_ID]["value_index"] == {"i-v3"}
    assert refresh_context_lists(aws, logger, rules, v3)[LIST_ID] is v3[LIST_ID]
    assert refresh_context_lists(aws, logger, rules, v3) == {}  # new pointer, incomplete values
    v4 = refresh_context_lists(aws, logger, rules, v3)
    assert v4[LIST_ID]["version"] == 4
    assert v4[LIST_ID]["values"] == ["i-v4"]
    assert (
        refresh_context_lists(aws, logger, rules, v4) == {}
    )  # outage never reuses a stale pointer
    assert refresh_context_lists(aws, logger, rules, v4)[LIST_ID] is v4[LIST_ID]
    recreated = refresh_context_lists(aws, logger, rules, v4)
    assert recreated[LIST_ID]["version_id"] == "recreated-v1"
    assert all(call.kwargs["ConsistentRead"] for call in aws._ddb.get_item.call_args_list)
    assert all("IndexName" not in call.kwargs for call in aws._ddb.query.call_args_list)
    assert aws._ddb.query.call_count == 4


def test_disabled_and_scalar_only_rules_need_no_context_reads(monkeypatch):
    monkeypatch.setenv("DETECTION_LISTS_TABLE_NAME", "test-lists")
    aws = Mock()
    rules = [
        {"enabled": False, "conditions": [CONDITION]},
        {"signal_conditions": [{"op": "in_list", "field": "actor.arn", "list_id": LIST_ID}]},
    ]
    assert refresh_context_lists(aws, Mock(), rules, {}) == {}
    aws._ddb.get_item.assert_not_called()


def test_processor_records_actual_collection_match_snapshot_and_retry_identity(monkeypatch):
    monkeypatch.setenv("SIGNALS_WRITE_QUEUE_URL", "https://example.invalid/test-queue")
    from src.handlers import processor

    protected = "i-00000000000000002"
    event = {
        "detail-type": "AWS API Call via CloudTrail",
        "time": "2026-12-05T00:00:00Z",
        "detail": {
            "eventSource": "ec2.amazonaws.com",
            "eventName": "TerminateInstances",
            "eventTime": "2026-12-05T00:00:00Z",
            "eventID": "synthetic-context-event",
            "requestParameters": {
                "instancesSet": {
                    "items": [
                        {"instanceId": "i-00000000000000001"},
                        {"instanceId": protected},
                    ]
                }
            },
        },
    }
    rules = [
        {
            "rule_kind": "signal",
            "rule_id": "critical-context",
            "rev": 3,
            "enabled": True,
            "notify": True,
            "conditions": [CONDITION],
            "contract_version": "3.2.0",
        }
    ]
    aws = Mock()
    monkeypatch.setenv("DETECTION_LISTS_TABLE_NAME", "test-lists")
    monkeypatch.setattr(processor, "AwsHandler", Mock(return_value=aws))
    monkeypatch.setattr(processor, "Logger", Mock())
    monkeypatch.setattr(processor, "get_rules", Mock(return_value=rules))
    monkeypatch.setattr(processor, "get_lists", Mock(return_value={}))
    monkeypatch.setattr(processor, "record_source_observation", Mock())
    monkeypatch.setattr(processor, "CONTEXT_LISTS_CACHE", {})
    monkeypatch.setattr(processor, "ALERTS_TABLE_NAME", "test-alerts")
    monkeypatch.setattr(processor, "OUTBOX_TABLE_NAME", "test-outbox")
    aws._ddb.get_item.side_effect = [
        pointer(1, "original"),
        pointer(1, "original"),
        pointer(1, "recreated"),
        {},
    ]
    aws._ddb.query.side_effect = [
        {"Items": [item(value=protected)]},
        {"Items": [item(value=protected)]},
    ]

    for _ in range(3):
        assert processor.lambda_handler(event, None)["detections"] == 1
    assert processor.lambda_handler(event, None)["status"] == "context_evaluation_incomplete"
    signals = [call.kwargs["body"] for call in aws.sqs_send.call_args_list]
    assert len(signals) == 3
    assert signals[0]["detection_id"] == signals[1]["detection_id"]
    assert signals[0]["detection_id"] != signals[2]["detection_id"]
    evidence = signals[2]["condition_evidence"][0]
    assert evidence["matched_items"] == [protected]
    assert evidence["list_version_id"] == "recreated"
    assert aws.put_alert_with_outbox.call_args.kwargs["alert_item"]["condition_evidence"] == [
        evidence
    ]
