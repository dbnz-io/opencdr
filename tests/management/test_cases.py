"""Behavioral tests of both independently packaged case implementations."""

import copy
import importlib
import os
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

ACTOR = "aws:111111111111:AROAABCDEFGHIJKLMNOP"


def command(rev=0, **fields):
    return {
        "expected_rev": rev,
        "request_id": f"{rev:032x}",
        "reason": "Reviewed evidence",
        **fields,
    }


def create_body(number=10, scope=None):
    return {
        "request_id": f"{number:032x}",
        "reason": "Triage",
        "title": "Linked detections",
        "description": "Operational tracking",
        "severity": "high",
        "agent_ids": scope or ["a"],
    }


@pytest.fixture(params=["src.management", "opencdr_fleet._contracts"])
def cases(request, monkeypatch):
    fleet_root = os.getenv("OPENCDR_FLEET_ROOT")
    fleet_source = (
        Path(fleet_root)
        if fleet_root
        else Path(__file__).resolve().parents[3] / "opencdr-fleet-manager"
    ) / "src"
    sys.path.insert(0, str(fleet_source))
    if request.param.startswith("opencdr_fleet") and not fleet_source.exists():
        if fleet_root:
            pytest.fail("OPENCDR_FLEET_ROOT must name an available Fleet source checkout")
        pytest.skip(
            "Optional cross-repository contract parity; Core behavior is tested independently"
        )
    mod = importlib.import_module(request.param + ".case_store")
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(key, value)
    with mock_aws():
        client, s3 = boto3.client("dynamodb"), boto3.client("s3")
        client.create_table(
            TableName="cases",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
        )
        s3.create_bucket(Bucket="case-evidence")

        def resolve(agent, identity):
            return {
                "item": {
                    "agent_id": agent,
                    "detection_id": identity,
                    "account_id": "111111111111",
                    "region": "us-east-1",
                    "stage": "test",
                    "kind": "signal",
                    "summary": {"severity": "HIGH", "rule_id": "r1"},
                },
                "evidence": {"detection_id": identity, "message": "verified", "expires_at": 1},
            }

        yield mod.Cases(client, "cases", s3, "case-evidence", ACTOR, ["a", "b"], resolve)


def error(cases, match):
    return pytest.raises(importlib.import_module(cases.__module__).CaseError, match=match)


def test_create_retry_revision_and_immutable_audit(cases):
    first = cases.create(create_body())["case"]
    assert first["rev"] == 1 and first["status"] == "open"
    updated = cases.update(
        first["case_id"], command(1, changes={"status": "investigating", "assigned_to": "user1"})
    )["case"]
    assert updated["rev"] == 2
    assert cases.create(create_body()) == {"case": first, "idempotent": True}
    assert cases.update(
        first["case_id"], command(1, changes={"status": "investigating", "assigned_to": "user1"})
    )["idempotent"]
    with error(cases, "request_conflict"):
        cases.update(first["case_id"], command(1, changes={"status": "closed"}))
    with error(cases, "revision_conflict"):
        cases.update(
            first["case_id"], {**command(1, changes={"status": "closed"}), "request_id": "f" * 32}
        )
    audit = cases.history(first["case_id"], {"limit": "1"})
    assert audit["next_after"] == "1"
    assert cases.history(first["case_id"], {"after": "1"})["items"][0]["actor"] == ACTOR
    assert cases.case(first["case_id"])["rev"] == 2


def test_closed_case_releases_links_and_reopen_is_atomic(cases):
    a = cases.create(create_body())["case"]
    b = cases.create(create_body(11))["case"]
    attached = cases.attach(a["case_id"], command(1, agent_id="a", detection_id="same"))["case"]
    assert "evidence_key" not in attached["attachments"][0]
    with error(cases, "active_link_conflict"):
        cases.attach(b["case_id"], command(1, agent_id="a", detection_id="same"))
    assert (
        cases.case(b["case_id"])["rev"] == 1 and len(cases.history(b["case_id"], {})["items"]) == 1
    )
    cases.update(a["case_id"], command(2, changes={"status": "closed"}))
    cases.attach(b["case_id"], command(1, agent_id="a", detection_id="same"))
    with error(cases, "active_link_conflict"):
        cases.update(a["case_id"], command(3, changes={"status": "open"}))
    assert cases.case(a["case_id"])["status"] == "closed"
    cases.update(b["case_id"], command(2, changes={"status": "closed"}))
    cases.update(a["case_id"], command(3, changes={"status": "contained"}))
    assert cases.case(a["case_id"])["status"] == "contained"


def test_retained_evidence_survives_source_expiry_detach_and_reattach(cases):
    case = cases.create(create_body())["case"]
    attached = cases.attach(case["case_id"], command(1, agent_id="a", detection_id="expired"))[
        "case"
    ]
    aid = attached["attachments"][0]["attachment_id"]

    def expired(*args):
        raise AssertionError("Must use retained snapshot")

    cases.resolver = expired
    assert cases.evidence(case["case_id"], aid)["evidence"]["message"] == "verified"
    cases.detach(case["case_id"], command(2, attachment_id=aid))
    assert cases.evidence(case["case_id"], aid)["attachment"]["attached"] is False
    cases.attach(case["case_id"], command(3, agent_id="a", detection_id="expired"))
    assert cases.evidence(case["case_id"], aid)["attachment"]["attached"] is True
    assert all("expires_at" not in row for row in cases.client.scan(TableName="cases")["Items"])


def test_corrupt_retained_evidence_blocks_read_and_reattach(cases):
    case = cases.create(create_body())["case"]
    cases.attach(case["case_id"], command(1, agent_id="a", detection_id="d"))
    attachment = cases.case(case["case_id"])["attachments"][0]
    cases.detach(case["case_id"], command(2, attachment_id=attachment["attachment_id"]))
    cases.s3.put_object(Bucket=cases.bucket, Key=attachment["evidence_key"], Body=b"corruption")
    with error(cases, "integrity_failure"):
        cases.evidence(case["case_id"], attachment["attachment_id"])
    with error(cases, "integrity_failure"):
        cases.attach(case["case_id"], command(3, agent_id="a", detection_id="d"))
    assert cases.case(case["case_id"])["rev"] == 3


def test_identical_detection_ids_in_different_accounts(cases):
    case = cases.create(create_body(scope=["a", "b"]))["case"]
    cases.attach(case["case_id"], command(1, agent_id="a", detection_id="same"))
    result = cases.attach(case["case_id"], command(2, agent_id="b", detection_id="same"))["case"]
    assert len({a["attachment_id"] for a in result["attachments"]}) == 2


def test_scope_protects_case_metadata_notes_evidence_receipts(cases):
    case = cases.create(create_body(scope=["a", "b"]))["case"]
    cases.note(case["case_id"], command(1, text="Sensitive note"))
    assert cases.listing({"agent_ids": "a"})["items"] == []
    cases.allowed = frozenset(["a"])
    assert cases.listing({})["page_count"] == 0
    for read in [
        lambda: cases.case(case["case_id"]),
        lambda: cases.history(case["case_id"], {}),
        lambda: cases.evidence(case["case_id"], "any"),
        lambda: cases.note(case["case_id"], command(1, text="Sensitive note")),
    ]:
        with error(cases, "case_not_found"):
            read()
    with error(cases, "scope_forbidden"):
        cases.create(create_body(scope=["a", "b"]))


def test_cursor_binds_scope_and_rechecks_visibility(cases):
    for n in range(6):
        cases.create(create_body(n + 10, scope=["a"] if n % 2 else ["a", "b"]))
    page = cases.listing({"agent_ids": "a", "limit": "1"})
    seen = list(page["items"])
    while page["next_cursor"]:
        with error(cases, "invalid_case_cursor"):
            cases.listing({"agent_ids": "b", "limit": "1", "cursor": page["next_cursor"]})
        page = cases.listing({"agent_ids": "a", "limit": "1", "cursor": page["next_cursor"]})
        seen.extend(page["items"])
    assert len(seen) == 3 and all(row["agent_ids"] == ["a"] for row in seen)


def test_grant_revocation_fences_transaction_and_retry(cases, monkeypatch):
    Access = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".case_api").Access
    access = Access(cases.client, cases.table, ACTOR, lambda _: None)
    grant = {**command(), "principal": ACTOR, "agent_ids": ["a"]}
    access.update(grant)
    assert access.update(grant)["idempotent"]
    cases.grant_rev = 1
    cases.allowed = frozenset(["a"])
    case = cases.create(create_body())["case"]
    original = cases.transact

    def revoke(operations):
        access.update({**command(1), "principal": ACTOR, "agent_ids": []})
        return original(operations)

    monkeypatch.setattr(cases, "transact", revoke)
    with error(cases, "access_changed"):
        cases.note(case["case_id"], command(1, text="late write"))
    assert cases.case(case["case_id"])["rev"] == 1
    with error(cases, "access_changed"):
        cases.create(create_body())
    assert len(cases.history(case["case_id"], {})["items"]) == 1


@pytest.mark.parametrize(
    "patch",
    [
        {"status": []},
        {"severity": "low"},
        {"agent_ids": ["b"]},
        {"title": ""},
        {"assigned_to": False},
    ],
)
def test_invalid_changes_do_not_commit(cases, patch):
    case = cases.create(create_body())["case"]
    before = copy.deepcopy(cases.client.scan(TableName="cases")["Items"])
    with error(cases, "invalid_case"):
        cases.update(case["case_id"], command(1, changes=patch))
    assert cases.client.scan(TableName="cases")["Items"] == before


def test_caller_cannot_supply_actor_or_unverified_snapshot(cases):
    with error(cases, "invalid_case_request"):
        cases.create({**create_body(), "actor": "forged"})
    case = cases.create(create_body())["case"]
    with error(cases, "invalid_case_request"):
        cases.attach(
            case["case_id"], command(1, agent_id="a", detection_id="d", evidence={"forged": True})
        )
    original = cases.resolver
    cases.resolver = lambda a, d: {**original(a, d), "evidence": {"detection_id": "other"}}
    with error(cases, "identity_mismatch"):
        cases.attach(case["case_id"], command(1, agent_id="a", detection_id="d"))
    assert cases.case(case["case_id"])["rev"] == 1


def test_interleaved_case_edit_cancels_entire_attachment_commit(cases, monkeypatch):
    case = cases.create(create_body())["case"]
    original = cases.transact
    concurrent = type(cases)(
        cases.client,
        cases.table,
        cases.s3,
        cases.bucket,
        cases.actor,
        cases.allowed,
        cases.resolver,
    )

    def race(operations):
        concurrent.note(
            case["case_id"], {**command(1, text="Won the race"), "request_id": "f" * 32}
        )
        return original(operations)

    monkeypatch.setattr(cases, "transact", race)
    with error(cases, "active_link_conflict"):
        cases.attach(case["case_id"], command(1, agent_id="a", detection_id="d"))
    state = cases.case(case["case_id"])
    assert state["rev"] == 2 and state["attachments"] == []
    assert [r["kind"] for r in cases.history(case["case_id"], {})["items"]] == ["created", "note"]
    assert not any(
        row["pk"]["S"].startswith(("LINK#", "REQUEST#" + case["case_id"]))
        and row.get("sk", {}).get("S") == f"{1:032x}"
        for row in cases.client.scan(TableName=cases.table)["Items"]
    )


def test_public_case_matches_versioned_schema(cases):
    import json

    from jsonschema import Draft202012Validator

    mod = importlib.import_module(cases.__module__)
    value = cases.create(create_body())["case"]
    value = cases.attach(value["case_id"], command(1, agent_id="a", detection_id="d"))["case"]
    schema = json.loads(
        (
            Path(__file__).resolve().parents[2] / "management/schemas/operational-case.schema.json"
        ).read_text()
    )
    Draft202012Validator(schema).validate(json.loads(mod.canonical(value)))
