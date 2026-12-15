"""Native archive/materialization with real shared stores in Moto, not live cutover."""

import importlib
import sys
from pathlib import Path

from tests.management.test_cases import cases as cases_fixture
from tests.management.test_cases import command, create_body

cases = cases_fixture


def modules():
    root = Path(__file__).resolve().parents[3]
    sys.path.insert(0, str(root / "opencdr-deploy/src"))
    from opencdr_deploy import case_archive, migration_archive, native_import

    return case_archive, migration_archive, native_import


def snapshot(store, directory):
    adapter, archive, _ = modules()
    items = store.client.scan(TableName=store.table, ConsistentRead=True)["Items"]
    objects = {}
    for item in items:
        row = adapter.decoded(item)
        if row["pk"] == "CASE":
            for attachment in row["attachments"]:
                key = attachment["evidence_key"]
                response = store.s3.get_object(Bucket=store.bucket, Key=key)
                objects[key] = response["Body"].read()
                response["Body"].close()
    source = adapter.native_source({"owner": "moto-fixture", "table": store.table}, items, objects)
    return archive.export(source, directory)["manifest_sha256"]


def materialize_fixture(store, preview):
    # Test-only direct writes; this does not represent Deploy cutover authority.
    # No production controller invokes this helper.
    _, _, native = modules()
    for obj in preview["objects"]:
        store.s3.put_object(
            Bucket=store.bucket, Key=obj["key"], Body=native.base64.b64decode(obj["body_base64"])
        )
    for row in preview["rows"]:
        store.client.put_item(TableName=store.table, Item=row["item"])


def test_both_packaged_stores_keep_active_links_evidence_and_new_writes_on_reverse(cases, tmp_path):
    _, _, native = modules()
    source = cases.create(create_body())["case"]
    identity = source["case_id"]
    source = cases.attach(identity, command(1, agent_id="a", detection_id="retained"))["case"]
    digest = snapshot(cases, tmp_path / "forward")
    preview = native.prepare(tmp_path / "forward", digest, {"a": "fleet-member"})
    table, bucket = "migration-target", "migration-target-evidence"
    cases.client.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ["pk", "sk"]],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    cases.s3.create_bucket(Bucket=bucket)
    target_name = (
        "opencdr_fleet._contracts.case_store"
        if cases.__module__.startswith("src.")
        else "src.management.case_store"
    )
    destination = importlib.import_module(target_name).Cases(
        cases.client,
        table,
        cases.s3,
        bucket,
        "aws:222222222222:AROAABCDEFGHIJKLMNOP",
        ["fleet-member"],
        cases.resolver,
    )
    materialize_fixture(destination, preview)
    active = destination.active(
        {"agent_ids": "fleet-member", "agent_id": "fleet-member", "detection_id": "retained"}
    )["case"]
    assert active["case_id"] == identity
    original_evidence = cases.evidence(identity, source["attachments"][0]["attachment_id"])
    transferred_evidence = destination.evidence(identity, active["attachments"][0]["attachment_id"])
    assert transferred_evidence["evidence"] == original_evidence["evidence"]
    assert transferred_evidence["case_id"] == original_evidence["case_id"]
    assert transferred_evidence["attachment"] == {
        **original_evidence["attachment"],
        "agent_id": "fleet-member",
        "attachment_id": preview["attachment_map"][
            original_evidence["attachment"]["attachment_id"]
        ],
    }
    changed = destination.note(identity, command(2, text="new destination work"))["case"]
    assert changed["rev"] == 3 and cases.case(identity)["rev"] == 2
    reverse_digest = snapshot(destination, tmp_path / "reverse")
    reverse = native.prepare(tmp_path / "reverse", reverse_digest, {"fleet-member": "a"})
    materialize_fixture(cases, reverse)
    recovered = cases.active({"agent_ids": "a", "agent_id": "a", "detection_id": "retained"})[
        "case"
    ]
    assert recovered["rev"] == 3
    history = cases.history(identity, {})["items"]
    assert any(
        r["actor"] == destination.actor and r["detail"].get("text") == "new destination work"
        for r in history
    )
    assert (
        cases.note(identity, command(3, text="source resumed after rehearsal"))["case"]["rev"] == 4
    )
