"""Exact owner-local revision reads distinguish absence from unavailable state."""

import time

import pytest
from botocore.client import BaseClient
from botocore.exceptions import ClientError

from src.handlers import api
from src.management.case_store import digest
from src.management.delegation import operation_permission
from tests.handlers.test_review_preflight import indirect, preview, propose
from tests.handlers.test_reviewed_mutations import SCOPE, A, approved, command
from tests.handlers.test_reviewed_mutations import case_api as case_api
from tests.handlers.test_reviewed_mutations import journal as journal
from tests.handlers.test_reviewed_mutations import runtime as runtime


def lookup(runtime, selectors):
    return runtime("operator", "POST", "/reviews/resources", {"resources": selectors})


def test_bounded_exact_resources_read_no_mutations_and_no_secret_documents(runtime, monkeypatch):
    operation = indirect(runtime)
    selectors = [
        {"resource": "list", "id": "users"},
        {"resource": "rule", "rule_kind": "correlation", "id": "armed"},
        {"resource": "rule", "rule_kind": "signal", "id": "absent"},
    ]
    original = BaseClient._make_api_call

    def reads_only(self, name, params):
        assert name not in {
            "PutItem",
            "UpdateItem",
            "DeleteItem",
            "TransactWriteItems",
            "PutObject",
            "SendMessage",
            "Publish",
            "Invoke",
        }
        return original(self, name, params)

    with monkeypatch.context() as isolated:
        isolated.setattr(BaseClient, "_make_api_call", reads_only)
        code, report = lookup(runtime, selectors)
    assert code == 200, report
    assert report["stable"] and report["complete"] and report["report_only"]
    assert report["owner"] == SCOPE and report["actor"] == A and report["generation"]
    assert report["expires_at"] - report["issued_at"] <= 60
    assert (
        digest({k: v for k, v in report.items() if k != "evidence_sha256"})
        == report["evidence_sha256"]
    )
    rows = {row["id"]: row for row in report["resources"]}
    assert set(rows) == {"users", "armed", "absent"}
    assert rows["users"]["exists"] and rows["users"]["revision_known"] and rows["users"]["rev"] == 1
    assert rows["armed"]["stored_sha256"] and rows["armed"]["content_sha256"]
    assert (
        rows["absent"]["exists"] is False
        and rows["absent"]["revision_known"]
        and rows["absent"]["rev"] == 0
    )
    assert all("document" not in row and "values" not in row for row in report["resources"])
    assert operation_permission("POST", "/reviews/resources") == "review"
    proof = preview(runtime, operation)
    assert proof["generation"] == report["generation"]


@pytest.mark.parametrize("rev", [None, 0, True, "unknown", -1, 9007199254740992])
def test_present_unknown_revision_never_becomes_create_only_zero(runtime, rev):
    row = {"rule_kind": "signal", "rule_id": "legacy", "description": "Existing opaque rule"}
    if rev is not None:
        row["rev"] = rev
    api.detection_rules_table.put_item(Item=row)
    code, report = lookup(runtime, [{"resource": "rule", "rule_kind": "signal", "id": "legacy"}])
    assert code == 200, report
    resource = report["resources"][0]
    assert (
        resource["exists"] is True
        and resource["revision_known"] is False
        and resource["rev"] is None
    )


@pytest.mark.parametrize("resource", ["rule", "list"])
def test_unreadable_target_returns_unavailable_not_absent(runtime, monkeypatch, resource):
    original = api.detection_rules_table.get_item

    def unreadable(**kwargs):
        if kwargs["Key"].get("rule_id") == "secret":
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "Denied"}}, "GetItem"
            )
        return original(**kwargs)

    monkeypatch.setattr(api.detection_rules_table, "get_item", unreadable)
    selector = (
        {"resource": "rule", "rule_kind": "signal", "id": "secret"}
        if resource == "rule"
        else {"resource": "list", "id": "secret"}
    )
    code, result = lookup(runtime, [selector])
    assert code == 503 and result["code"] == "review_resource_unavailable"
    assert "resources" not in result


def test_changed_generation_discards_whole_resource_observation(runtime, monkeypatch):
    observations = iter(
        [
            {"supported": True, "generation": "one", "writing": False},
            {"supported": True, "generation": "two", "writing": False},
        ]
    )
    monkeypatch.setattr(api, "_configuration_status", lambda: next(observations))
    code, result = lookup(runtime, [{"resource": "list", "id": "absent"}])
    assert (
        code == 409 and result["code"] == "review_resources_unstable" and "resources" not in result
    )


@pytest.mark.parametrize(
    "selectors",
    [
        [],
        [{"resource": "settings", "id": "global"}],
        [{"resource": "rule", "rule_kind": "list", "id": "legacy"}],
        [{"resource": "list", "id": "users"}] * 2,
        [{"resource": "list", "id": "../unsafe"}],
        [{"resource": "list", "id": "users", "rev": 0}],
        [{"resource": "list", "id": str(n)} for n in range(51)],
    ],
)
def test_invalid_duplicate_and_over_bound_selectors_rejected(runtime, selectors):
    assert lookup(runtime, selectors)[0] == 400


def test_owner_scope_denial_happens_before_target_reads(runtime, monkeypatch):
    # Remove the caller's entire owner visibility grant; target IDs remain private.
    code, _ = runtime(
        "administrator",
        "PUT",
        "/review-grants/" + A,
        command(
            700,
            expected_rev=1,
            grant={
                "enabled": False,
                "expires_at": int(time.time()) + 3600,
                "permissions": ["read"],
                "target_ids": [SCOPE],
                "operations": ["package.apply"],
            },
        ),
    )
    assert code == 200
    monkeypatch.setattr(
        api.detection_rules_table,
        "get_item",
        lambda **kwargs: pytest.fail("Denied reader must not read any target"),
    )
    code, result = lookup(runtime, [{"resource": "rule", "rule_kind": "signal", "id": "hidden"}])
    assert code == 404 and result["code"] == "review_resources_not_found"
    assert "resources" not in result


def test_verified_absence_then_concurrent_create_fails_native_preflight_cas(runtime):
    selector = {"resource": "list", "id": "race"}
    code, report = lookup(runtime, [selector])
    assert code == 200 and report["resources"][0]["rev"] == 0
    operation = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "race",
                "action": "put",
                "expected_rev": 0,
                "document": {"matcher": "exact", "values": ["a"]},
            }
        ],
    }
    identity = approved(runtime, operation, number=710)
    assert (
        runtime("operator", "POST", f"/reviews/{identity}/execute", command(712, expected_rev=2))[0]
        == 200
    )
    code, result = runtime("operator", "POST", "/reviews/preflight", {"operation": operation})
    assert code == 409 and result["code"] == "mutation_revision_conflict"


def test_lookup_then_preflight_then_dependency_change_rejects_proposal(runtime):
    operation = indirect(runtime)
    code, report = lookup(runtime, [{"resource": "list", "id": "users"}])
    assert code == 200
    operation["changes"][0]["expected_rev"] = report["resources"][0]["rev"]
    proof = preview(runtime, operation)
    api.detection_rules_table.update_item(
        Key={"rule_kind": "correlation", "rule_id": "armed"},
        UpdateExpression="SET rev = :v",
        ExpressionAttributeValues={":v": 2},
    )
    code, rejected = propose(runtime, operation, proof)
    assert code == 409 and rejected["code"] == "review_preflight_evidence_changed"


def legacy_loader_fixture(monkeypatch):
    """Exercise the real loader against Moto storage, including its metadata GSI."""
    from types import SimpleNamespace

    import boto3

    client = boto3.client("dynamodb")
    client.update_table(
        TableName=api.detection_lists_table.name,
        AttributeDefinitions=[
            {"AttributeName": "item_type", "AttributeType": "S"},
            {"AttributeName": "list_id", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexUpdates=[
            {
                "Create": {
                    "IndexName": "gsi_list_metadata",
                    "KeySchema": [
                        {"AttributeName": "item_type", "KeyType": "HASH"},
                        {"AttributeName": "list_id", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            }
        ],
    )
    monkeypatch.setenv("DETECTION_LISTS_TABLE_NAME", api.detection_lists_table.name)
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", api.detection_rules_table.name)
    return SimpleNamespace(_ddb=client)


@pytest.mark.parametrize("legacy_revision", [None, 99])
def test_active_legacy_list_is_not_reported_as_absent_or_a_dedicated_revision(
    runtime, monkeypatch, legacy_revision
):
    from unittest.mock import MagicMock

    from src.infra.detection_lists_repository import load_detection_lists

    aws = legacy_loader_fixture(monkeypatch)
    legacy = {"rule_kind": "list", "rule_id": "legacy-users", "version": 42, "values": ["alice"]}
    if legacy_revision is not None:
        legacy["rev"] = legacy_revision
    api.detection_rules_table.put_item(Item=legacy)
    active = load_detection_lists(aws, MagicMock())
    assert active["legacy-users"]["values"] == ["alice"]
    assert active["legacy-users"]["version"] == 42
    assert api.detection_lists_table.scan()["Items"] == []
    code, report = lookup(
        runtime,
        [{"resource": "list", "id": "legacy-users"}, {"resource": "list", "id": "missing-both"}],
    )
    assert code == 200, report
    rows = {row["id"]: row for row in report["resources"]}
    assert rows["legacy-users"] == {
        "resource": "list",
        "id": "legacy-users",
        "exists": True,
        "revision_known": False,
        "rev": None,
        "stored_sha256": digest(legacy),
        "content_sha256": None,
    }
    assert (
        rows["missing-both"]["exists"] is False
        and rows["missing-both"]["revision_known"] is True
        and rows["missing-both"]["rev"] == 0
    )
    operation = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "legacy-users",
                "action": "put",
                "expected_rev": 0,
                "document": {"matcher": "exact", "values": ["replacement"]},
            }
        ],
    }
    code, rejected = runtime("operator", "POST", "/reviews/preflight", {"operation": operation})
    expected_error = (
        "review_revision_unknown"
        if legacy_revision is None
        else "review_legacy_list_migration_required"
    )
    assert code == 409 and rejected["code"] == expected_error
    # Legacy callers cannot bypass the observation gate by guessing revision zero.
    code, rejected = runtime(
        "operator",
        "POST",
        "/reviews",
        command(800, operation=operation, expires_at=int(time.time()) + 1000),
    )
    assert code == 409 and rejected["code"] == expected_error
    assert runtime("observer", "GET", "/reviews")[1]["items"] == []
    assert api.detection_lists_table.scan()["Items"] == []
    assert load_detection_lists(aws, MagicMock()) == active


def test_dedicated_metadata_remains_authoritative_when_legacy_row_also_exists(runtime):
    api.detection_rules_table.put_item(
        Item={"rule_kind": "list", "rule_id": "users", "rev": 99, "values": ["legacy"]}
    )
    metadata = {
        "list_id": "users",
        "item_key": "META",
        "rev": 3,
        "matcher": "exact",
        "active_version_id": "dedicated",
    }
    api.detection_lists_table.put_item(Item=metadata)
    code, report = lookup(runtime, [{"resource": "list", "id": "users"}])
    assert code == 200, report
    assert (
        report["resources"][0]["exists"] is True
        and report["resources"][0]["revision_known"] is True
    )
    assert report["resources"][0]["rev"] == 3
    assert report["resources"][0]["stored_sha256"] == digest(metadata)


def test_first_different_dedicated_list_cannot_drop_a_referenced_legacy_correlation_list(
    runtime, monkeypatch
):
    from unittest.mock import MagicMock

    from src.infra.detection_lists_repository import load_detection_lists

    aws = legacy_loader_fixture(monkeypatch)
    api.detection_rules_table.put_item(
        Item={"rule_kind": "list", "rule_id": "legacy-users", "rev": 1, "values": ["alice"]}
    )
    api.detection_rules_table.put_item(
        Item={
            "rule_kind": "correlation",
            "rule_id": "legacy-correlation",
            "rev": 1,
            "description": "Existing correlation references legacy fallback",
            "enabled": True,
            "notify": False,
            "severity": "HIGH",
            "response_module": "",
            "group_by": "actor.user_name",
            "threshold": 2,
            "time_window_seconds": 300,
            "signal_conditions": [
                {"field": "actor.user_name", "op": "in_list", "list_id": "legacy-users"}
            ],
        }
    )
    before = load_detection_lists(aws, MagicMock())
    assert before["legacy-users"]["values"] == ["alice"]
    code, report = lookup(runtime, [{"resource": "list", "id": "different-new-list"}])
    assert code == 200 and report["resources"][0]["rev"] == 0
    operation = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "different-new-list",
                "action": "put",
                "expected_rev": 0,
                "document": {"matcher": "exact", "values": ["new"]},
            }
        ],
    }
    for path, body in [
        ("/reviews/preflight", {"operation": operation}),
        ("/reviews", command(810, operation=operation, expires_at=int(time.time()) + 1000)),
    ]:
        code, rejected = runtime("operator", "POST", path, body)
        assert code == 409 and rejected["code"] == "mutation_list_dependency_missing", rejected
    assert api.detection_lists_table.scan()["Items"] == []
    assert load_detection_lists(aws, MagicMock()) == before


def test_concurrent_legacy_creation_is_fenced_before_dedicated_commit(runtime, monkeypatch):
    operation = {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "list",
                "id": "race-legacy",
                "action": "put",
                "expected_rev": 0,
                "document": {"matcher": "exact", "values": ["new"]},
            }
        ],
    }
    identity = approved(runtime, operation, number=820)
    original = BaseClient._make_api_call
    injected = False

    def create_legacy_before_commit(self, name, params):
        nonlocal injected
        if (
            name == "TransactWriteItems"
            and not injected
            and any(
                action.get("Put", {}).get("TableName") == api.detection_lists_table.name
                for action in params["TransactItems"]
            )
        ):
            injected = True
            api.detection_rules_table.put_item(
                Item={"rule_kind": "list", "rule_id": "race-legacy", "values": ["concurrent"]}
            )
        return original(self, name, params)

    monkeypatch.setattr(BaseClient, "_make_api_call", create_legacy_before_commit)
    code, rejected = runtime(
        "operator", "POST", f"/reviews/{identity}/execute", command(822, expected_rev=2)
    )
    assert injected and code == 409 and rejected["code"] == "reviewed_mutation_conflict", rejected
    assert "Item" not in api.detection_lists_table.get_item(
        Key={"list_id": "race-legacy", "item_key": "META"}
    )
    assert runtime("observer", "GET", f"/reviews/{identity}/execution")[1]["execution"] is None


def test_legacy_metadata_still_reports_unknown_even_when_other_dedicated_metadata_suppresses_fallback(
    runtime, monkeypatch
):
    from unittest.mock import MagicMock

    from src.infra.detection_lists_repository import load_detection_lists

    aws = legacy_loader_fixture(monkeypatch)
    legacy = {"rule_kind": "list", "rule_id": "legacy-users", "rev": 9, "values": ["alice"]}
    api.detection_rules_table.put_item(Item=legacy)
    api.detection_lists_table.put_item(
        Item={
            "list_id": "other",
            "item_key": "META",
            "item_type": "METADATA",
            "rev": 1,
            "active_version_id": "v1",
            "matcher": "exact",
            "value_type": "string",
        }
    )
    api.detection_lists_table.put_item(
        Item={"list_id": "other", "item_key": "VERSION#v1#VALUE#bob", "value": "bob"}
    )
    assert "legacy-users" not in load_detection_lists(aws, MagicMock())
    code, report = lookup(runtime, [{"resource": "list", "id": "legacy-users"}])
    assert code == 200
    row = report["resources"][0]
    assert row["exists"] is True and row["revision_known"] is False and row["rev"] is None
    assert row["stored_sha256"] == digest(legacy) and row["content_sha256"] is None
