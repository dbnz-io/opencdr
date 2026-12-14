import json

import boto3
import pytest
from moto import mock_aws

from src.handlers.configuration_inventory import inventory

OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "test"}


@pytest.fixture
def catalog(monkeypatch):
    with mock_aws():
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
        ddb = boto3.resource("dynamodb", region_name=OWNER["home_region"])
        tables = {}
        for name, fields in [("settings", ["setting_id"]), ("ingestion", ["pk", "sk"])]:
            tables[name] = ddb.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in fields],
                KeySchema=[
                    {"AttributeName": k, "KeyType": t}
                    for k, t in zip(fields, ["HASH", "RANGE"], strict=False)
                ],
            )
        monkeypatch.setenv("INGESTION_TABLE_NAME", "ingestion")
        for n in range(4):
            tables["settings"].put_item(
                Item={
                    "setting_id": f"profile-{n}",
                    "rev": n + 1,
                    "channels": {"token": "secret"},
                    "custom": "not public",
                }
            )
        tables["settings"].put_item(Item={"setting_id": "legacy", "channels": {"token": "secret"}})
        tables["ingestion"].put_item(
            Item={
                "pk": "INTEGRATION#unlisted",
                "sk": "CONFIG",
                "integration_id": "unlisted",
                "rev": 7,
                "credential": "secret",
            }
        )
        for n in range(4):
            tables["ingestion"].put_item(
                Item={"pk": "INTEGRATION#unlisted", "sk": f"JOB#{n}", "payload": "secret job"}
            )
        yield tables, lambda: {"supported": True, "generation": "fixed", "writing": False}


@pytest.mark.parametrize("kind", ["settings", "integrations"])
def test_inventory_walks_bounded_metadata_pages_and_never_returns_secrets(catalog, kind):
    tables, observe = catalog
    items = []
    query = {"kind": kind, "page_size": "2"}
    calls = 0
    while True:
        page = inventory(query, OWNER, tables["settings"], observe)
        calls += 1
        assert page["examined"] <= 2 and "secret" not in json.dumps(page, default=str)
        items += page["items"]
        if not page["next_token"]:
            break
        query["next_token"] = page["next_token"]
        assert calls < 10
    assert calls >= 3
    if kind == "settings":
        assert {x["resource_id"] for x in items} == {"legacy", *[f"profile-{n}" for n in range(4)]}
        assert next(x for x in items if x["resource_id"] == "legacy")["rev"] is None
    else:
        assert items == [
            {"resource_id": "unlisted", "kind": "integrations", "rev": 7, "revision_known": True}
        ]


def test_inventory_cursor_binds_deployment_kind_and_configuration_generation(catalog):
    tables, observe = catalog
    query = {"kind": "settings", "page_size": "1"}
    cursor = inventory(query, OWNER, tables["settings"], observe)["next_token"]
    for owner, kind, generation in [
        ({**OWNER, "stage": "other"}, "settings", "fixed"),
        (OWNER, "integrations", "fixed"),
        (OWNER, "settings", "new"),
    ]:
        with pytest.raises(Exception, match="cursor_changed"):
            inventory(
                {**query, "kind": kind, "next_token": cursor},
                owner,
                tables["settings"],
                lambda generation=generation: {
                    "supported": True,
                    "generation": generation,
                    "writing": False,
                },
            )


def test_writes_racing_inventory_invalidate_the_page(catalog):
    tables, _ = catalog
    calls = iter(
        [
            {"supported": True, "generation": "fixed", "writing": False},
            {"supported": True, "generation": "new", "writing": False},
        ]
    )
    with pytest.raises(Exception, match="changed_during_inventory"):
        inventory({"kind": "settings"}, OWNER, tables["settings"], lambda: next(calls))


@pytest.mark.parametrize(
    "query",
    [
        {},
        {"kind": "settings", "page_size": "101"},
        {"kind": "settings", "page_size": "0"},
        {"kind": "settings", "actor": "fake"},
    ],
)
def test_invalid_inventory_requests_are_rejected(catalog, query):
    tables, observe = catalog
    with pytest.raises(Exception, match="configuration_inventory"):
        inventory(query, OWNER, tables["settings"], observe)
