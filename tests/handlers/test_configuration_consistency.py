import json
from unittest.mock import MagicMock

import boto3
import pytest
from moto import mock_aws

from src.domain.rule_release import plan_digest
from src.handlers import api, responder


@pytest.fixture
def tables(monkeypatch):
    monkeypatch.setenv("OPENCDR_REVISION_TRACKING", "true")
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        result = {}
        for name, fields in {
            "rules": ("rule_kind", "rule_id"),
            "lists": ("list_id", "item_key"),
        }.items():
            result[name] = ddb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": field, "KeyType": kind}
                    for field, kind in zip(fields, ("HASH", "RANGE"), strict=True)
                ],
                AttributeDefinitions=[
                    {"AttributeName": field, "AttributeType": "S"} for field in fields
                ],
            )
        monkeypatch.setattr(api, "detection_rules_table", result["rules"])
        monkeypatch.setattr(api, "detection_lists_table", result["lists"])
        yield result


def test_generation_tracks_overlapping_writers_and_preserves_remaining_lease(tables):
    initial = api._configuration_status()
    api._configuration_write("first")
    first = api._configuration_status()
    api._configuration_write("second")
    api._configuration_write("first", complete=True)
    overlap = api._configuration_status()
    assert overlap["writing"]
    api._configuration_write("second", complete=True)
    finished = api._configuration_status()
    assert not finished["writing"]
    assert len({report["generation"] for report in (initial, first, overlap, finished)}) == 4


def test_recreated_list_values_survive_cleanup_of_deleted_revision(tables, monkeypatch):
    table = tables["lists"]
    table.put_item(Item={"list_id": "users", "item_key": "META", "rev": 1})
    table.put_item(Item={"list_id": "users", "item_key": "VALUE#old"})
    guarded_delete = api._delete_with_rev

    def recreate(table, key, qs):
        guarded_delete(table, key, qs)
        table.put_item(Item={**key, "rev": 1, "active_version": "new"})
        table.put_item(Item={"list_id": "users", "item_key": "VALUE#new"})

    monkeypatch.setattr(api, "_delete_with_rev", recreate)
    assert api._handle_delete_detection_list("users", {"expected_rev": "1"})["statusCode"] == 200
    items = {item["item_key"] for item in table.scan()["Items"]}
    assert items == {"META", "VALUE#new"}


def test_stale_review_cannot_write_any_rule(monkeypatch):
    manifest = {"release_id": "review", "rules": []}
    old = [{"rule_kind": "signal", "rule_id": "existing", "rev": 1}]
    manifest["expected_plan_digest"] = plan_digest(old, manifest)
    monkeypatch.setattr(api, "validate_manifest", lambda _: {"valid": True})
    monkeypatch.setattr(api, "_all_stored_rules", lambda: [{**old[0], "rev": 2}])
    table = MagicMock()
    monkeypatch.setattr(api, "detection_rules_table", table)
    response = api._handle_apply_rule_release(manifest, "reviewer")
    assert response["statusCode"] == 409
    assert json.loads(response["body"])["completed"] == []
    table.put_item.assert_not_called()
    table.delete_item.assert_not_called()


@pytest.mark.parametrize(
    "policy",
    [
        {"evaluation_mode": "shadow"},
        {"evaluation_mode": "analysis"},
        {"response_mode": "unarmed"},
        {"provenance": {"mode": "analysis"}},
    ],
)
def test_responder_independently_rejects_non_executable_events(monkeypatch, policy):
    executor = MagicMock()
    monkeypatch.setattr(responder, "_get_dredge", executor)
    responder._process_record(
        {"body": json.dumps({"response_module": "disable_user", **policy})},
        "request",
        "receipt",
        MagicMock(),
    )
    executor.assert_not_called()
