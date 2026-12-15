"""Exercise packaged detections through Core's native IAM review and storage paths."""

import hashlib
import json
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.handlers import api
from src.infra.detection_rules_repository import (
    load_detection_rules,
    mark_rule_catalog_observed,
    unpack_rule_body,
)
from src.management.delegation import using
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_iam_management import event
from tests.handlers.test_reviewed_mutations import SCOPE, A, B, command
from tests.handlers.test_reviewed_mutations import case_api as case_api_fixture
from tests.handlers.test_reviewed_mutations import journal as journal_fixture
from tests.handlers.test_reviewed_mutations import runtime as runtime_fixture

case_api, journal, runtime = case_api_fixture, journal_fixture, runtime_fixture

ROUTE = "/detection-packages"
SETUP = ROUTE + "/setup"
PACKAGE_ID = "aws-core-essentials"
PACKAGE_PIN = "a" * 64
NO_GRANT = "aws:111111111111:AROABCDEFGHIJKLMNOPQ"


@pytest.fixture
def packaged_rules(monkeypatch):
    from src.handlers import detection_packages

    documents = [
        {
            "rule_kind": "signal",
            "rule_id": name,
            "description": f"Packaged fixture for {action}",
            "enabled": action == "ConsoleLogin",
            "notify": action == "ConsoleLogin",
            "severity": "LOW",
            "conditions": [{"field": "activity_name", "op": "equals", "value": action}],
            "response_actions": [],
        }
        for name, action in (
            ("package_fixture_signin", "ConsoleLogin"),
            ("package_fixture_bucket", "CreateBucket"),
        )
    ]
    profile = {
        "id": PACKAGE_ID,
        "title": "AWS Core essentials",
        "version": "1.0.0",
        "rule_ids": [document["rule_id"] for document in documents],
        "rule_count": len(documents),
        "sha256": PACKAGE_PIN,
    }
    rules = []
    for document in documents:
        source = json.dumps(document, separators=(",", ":"), sort_keys=True)
        rules.append(
            {
                "rule_id": document["rule_id"],
                "source_json": source,
                "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            }
        )
    monkeypatch.setattr(
        detection_packages, "catalog", lambda: {"profiles": [profile], "rules": rules}
    )
    return documents


def _request(number=101, **updates):
    return command(
        number,
        **{
            "package_id": PACKAGE_ID,
            "manifest_sha256": PACKAGE_PIN,
            "expires_at": int(time.time()) + 1200,
            **updates,
        },
    )


def _setup_request(number=110, **updates):
    return command(number, **{"package_id": PACKAGE_ID, "manifest_sha256": PACKAGE_PIN, **updates})


def _native_package_operation(documents):
    return {
        "kind": "package.apply",
        "changes": [
            {
                "resource": "rule",
                "id": document["rule_id"],
                "action": "put",
                "expected_rev": 0,
                "rule_kind": document["rule_kind"],
                "document": document,
            }
            for document in documents
        ],
    }


def _package(runtime, expected_state, rule_count, *, review_setup="configured"):
    code, response = runtime("administrator", "GET", ROUTE)
    assert code == 200, response
    assert response == {
        "schema": "opencdr.detection-packages/v1",
        "deployment": DEPLOYMENT,
        "catalog": {},
        "actor": A,
        "review_setup": review_setup,
        "review_setup_effect": (
            {
                "target_id": SCOPE,
                "grant_lifetime_seconds": 1800,
                "permissions": ["approve", "mutate", "read"],
                "operations": ["package.apply"],
                "selected_package_only": True,
                "reviewers": [A],
                "allow_self_if_sole": True,
                "emergency_actors": [],
            }
            if review_setup == "empty" and expected_state == "available"
            else None
        ),
        "packages": [
            {
                "id": PACKAGE_ID,
                "title": "AWS Core essentials",
                "version": "1.0.0",
                "rule_count": rule_count,
                "enabled_rule_count": 1,
                "notify_rule_count": 1,
                "sha256": PACKAGE_PIN,
                "state": expected_state,
            }
        ],
    }


def _propose(runtime, request=None):
    code, response = runtime("administrator", "POST", ROUTE, request or _request())
    assert code == 200, response
    review = response["review"]
    assert review["state"] == "pending" and review["rev"] == 1
    return review["approval_id"]


def _approve(runtime, review_path):
    code, response = runtime(
        "operator",
        "POST",
        review_path + "/decisions",
        command(103, expected_rev=1, approve=True, mode="peer"),
        actor=B,
    )
    assert code == 200 and response["review"]["state"] == "approved", response


def _rule_rows():
    return [
        unpack_rule_body(row)
        for row in api.detection_rules_table.scan()["Items"]
        if row["rule_kind"] == "signal"
    ]


@pytest.mark.parametrize(
    "tier", ["observer", "triage", "operator", "responder", "delivery", "legacy"]
)
def test_detection_package_endpoint_rejects_other_access_tiers(runtime, packaged_rules, tier):
    assert runtime(tier, "GET", ROUTE)[0] == 403
    assert runtime(tier, "POST", ROUTE, _request())[0] == 403
    assert runtime(tier, "POST", SETUP, _setup_request())[0] == 403
    assert _rule_rows() == []


def test_detection_package_endpoint_requires_iam_and_native_review_grant(
    runtime, packaged_rules, monkeypatch
):
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "administrator")
    request = event("administrator", "GET", ROUTE)
    request["requestContext"] = {}
    assert api.lambda_handler(request, None)["statusCode"] == 403
    with using(object()):
        assert runtime("administrator", "GET", ROUTE)[0] == 403
        assert runtime("administrator", "POST", ROUTE, _request())[0] == 403

    code, response = runtime("administrator", "POST", ROUTE, _request(), actor=NO_GRANT)
    assert code == 403 and response["code"] == "approval_authority_unavailable", response
    assert runtime("observer", "GET", "/reviews")[1]["items"] == []
    assert _rule_rows() == []


@pytest.fixture
def empty_review_table(runtime, journal, monkeypatch):
    table = "empty-workspace-cases"
    journal[1].create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in ("pk", "sk")],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    monkeypatch.setenv("CASE_TABLE_NAME", table)
    return table


def test_empty_review_registry_is_reported_without_bootstrapping_authority(
    runtime, packaged_rules, journal, empty_review_table
):
    _package(runtime, "available", len(packaged_rules), review_setup="empty")
    code, response = runtime("administrator", "POST", ROUTE, _request())
    assert code == 403 and response["code"] == "approval_authority_not_configured", response
    assert journal[1].scan(TableName=empty_review_table)["Items"] == []
    assert _rule_rows() == []


def test_package_setup_is_atomic_scoped_and_accepts_only_the_original_request(
    runtime, packaged_rules, journal, empty_review_table
):
    request = _setup_request()
    start = int(time.time())
    code, result = runtime("administrator", "POST", SETUP, request)
    end = int(time.time())
    assert code == 200 and result["idempotent"] is False, result
    assert result["deployment"] == DEPLOYMENT and result["actor"] == A
    code, policy_result = runtime("administrator", "GET", "/review-policy")
    assert code == 200 and policy_result["policy"] == result["policy"], policy_result
    policy = policy_result["policy"]
    assert policy["rev"] == 1
    assert policy["policy"]["reviewers"] == [A]
    assert policy["policy"]["allow_self_if_sole"] is True
    assert policy["policy"]["emergency_actors"] == []
    assert policy["policy"]["operations"] == ["package.apply"]
    code, grant_result = runtime("administrator", "GET", f"/review-grants/{A}")
    assert code == 200 and grant_result["grant"] == result["grant"], grant_result
    grant = grant_result["grant"]
    assert grant["revision"] == 1 and grant["enabled"] is True
    assert grant["owner"] == SCOPE and grant["target_ids"] == [SCOPE]
    assert grant["actor"] == A and grant["operations"] == ["package.apply"]
    assert grant["package_id"] == PACKAGE_ID
    assert grant["package_manifest_sha256"] == PACKAGE_PIN
    assert len(grant["package_content_sha256"]) == 64
    assert int(grant["package_content_sha256"], 16) >= 0
    assert set(grant["permissions"]) == {"read", "mutate", "approve"}
    assert start + 1800 <= grant["expires_at"] <= end + 1800
    assert runtime("administrator", "GET", f"/review-grants/{B}")[1]["grant"] == {"revision": 0}
    original = journal[1].scan(TableName=empty_review_table)["Items"]
    assert runtime("administrator", "POST", SETUP, request) == (200, {**result, "idempotent": True})
    assert runtime("administrator", "POST", SETUP, _setup_request(111))[0] == 409
    assert (
        runtime("administrator", "POST", SETUP, {**request, "reason": "Changed reason"})[0] == 409
    )
    assert journal[1].scan(TableName=empty_review_table)["Items"] == original
    _package(runtime, "available", len(packaged_rules))
    assert _rule_rows() == []

    modified = {**packaged_rules[0], "description": "Caller-supplied changed content"}
    code, denied = runtime(
        "administrator",
        "POST",
        "/reviews",
        command(
            115,
            expires_at=int(time.time()) + 1200,
            operation=_native_package_operation([modified, *packaged_rules[1:]]),
        ),
    )
    assert code == 403 and denied["code"] == "approval_permission_denied", denied
    assert runtime("observer", "GET", "/reviews")[1]["items"] == []
    assert _rule_rows() == []

    review_path = f"/reviews/{_propose(runtime)}"
    assert (
        runtime("administrator", "POST", review_path + "/execute", command(112, expected_rev=1))[0]
        == 403
    )
    assert _rule_rows() == []
    code, approved = runtime(
        "administrator",
        "POST",
        review_path + "/decisions",
        command(113, expected_rev=1, approve=True, mode="self_exception"),
    )
    assert code == 200 and approved["review"]["state"] == "approved", approved
    assert _rule_rows() == []
    code, executed = runtime(
        "administrator", "POST", review_path + "/execute", command(114, expected_rev=2)
    )
    assert code == 200 and executed["execution"]["stored"], executed
    assert executed["execution"]["runtime_activation"] == "not_verified"
    _package(runtime, "stored", len(packaged_rules))


def test_bootstrap_grant_cannot_propose_exact_package_after_an_unrelated_rule_exists(
    runtime, packaged_rules, empty_review_table
):
    code, setup = runtime("administrator", "POST", SETUP, _setup_request())
    assert code == 200, setup
    operation = _native_package_operation(packaged_rules)
    existing = {**packaged_rules[0], "rule_id": "unrelated_rule", "rev": 1}
    api.detection_rules_table.put_item(Item=existing)

    code, denied = runtime(
        "administrator",
        "POST",
        "/reviews",
        command(116, expires_at=int(time.time()) + 1200, operation=operation),
    )
    assert code == 403 and denied["code"] == "approval_permission_denied", denied
    code, denied = runtime("administrator", "POST", ROUTE, _request())
    assert code == 409 and denied["code"] == "detection_package_requires_empty_core", denied
    assert runtime("observer", "GET", "/reviews")[1]["items"] == []
    assert _rule_rows() == [existing]


def test_package_setup_requires_direct_administrator_in_the_target_account(
    runtime, packaged_rules, journal, empty_review_table, monkeypatch
):
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "administrator")
    request = event("administrator", "POST", SETUP, _setup_request())
    caller = {
        "userArn": "arn:aws:sts::222222222222:assumed-role/external/session",
        "caller": A.rsplit(":", 1)[1] + ":session",
    }
    request["requestContext"]["identity"] = caller
    assert api.lambda_handler(request, None)["statusCode"] == 403
    inventory = event("administrator", "GET", ROUTE)
    inventory["requestContext"]["identity"] = caller
    response = api.lambda_handler(inventory, None)
    assert response["statusCode"] == 200
    assert json.loads(response["body"])["review_setup_effect"] is None
    with using(object()):
        assert runtime("administrator", "POST", SETUP, _setup_request())[0] == 403
    assert journal[1].scan(TableName=empty_review_table)["Items"] == []
    assert _rule_rows() == []


def test_competing_native_grant_fences_atomic_package_setup(
    runtime, packaged_rules, journal, empty_review_table, monkeypatch
):
    from src.handlers import reviewed_mutations

    ddb = journal[1]
    actual_transaction = ddb.transact_write_items
    competing_rows = None
    attempted = False

    def racing_transaction(**kwargs):
        nonlocal attempted, competing_rows
        if not attempted:
            attempted = True
            code, response = runtime(
                "administrator",
                "PUT",
                f"/review-grants/{B}",
                command(
                    119,
                    expected_rev=0,
                    grant={
                        "enabled": True,
                        "expires_at": int(time.time()) + 900,
                        "permissions": ["read"],
                        "target_ids": [SCOPE],
                        "operations": ["package.apply"],
                    },
                ),
                actor=B,
            )
            assert code == 200, response
            competing_rows = ddb.scan(TableName=empty_review_table)["Items"]
        return actual_transaction(**kwargs)

    monkeypatch.setattr(ddb, "transact_write_items", racing_transaction)
    monkeypatch.setattr(reviewed_mutations, "client", lambda: ddb)
    code, response = runtime("administrator", "POST", SETUP, _setup_request())
    assert code == 409 and attempted, response
    assert competing_rows and ddb.scan(TableName=empty_review_table)["Items"] == competing_rows
    assert runtime("administrator", "GET", "/review-policy")[1]["policy"] == {"rev": 0}
    assert runtime("administrator", "GET", f"/review-grants/{A}")[1]["grant"] == {"revision": 0}
    _package(runtime, "available", len(packaged_rules), review_setup="incomplete")
    assert _rule_rows() == []


@pytest.mark.parametrize(
    ("changes", "expected_status"),
    [
        ({"manifest_sha256": "f" * 64}, 409),
        ({"package_id": "unknown-package"}, 404),
        ({"rules": [{"rule_id": "caller-selected"}]}, 400),
        ({"operation": {"kind": "package.apply", "changes": []}}, 400),
        ({"deployment": {"account_id": "222222222222"}}, 400),
    ],
)
def test_detection_package_rejects_unknown_or_caller_supplied_content(
    runtime, packaged_rules, changes, expected_status
):
    code, response = runtime("administrator", "POST", ROUTE, _request(**changes))
    assert code == expected_status, response
    _package(runtime, "available", len(packaged_rules))
    assert runtime("observer", "GET", "/reviews")[1]["items"] == []
    assert _rule_rows() == []


def test_detection_package_refuses_embedded_response_rules(runtime, packaged_rules):
    from src.handlers import detection_packages

    data = detection_packages.catalog()
    entry = data["rules"][0]
    document = json.loads(entry["source_json"])
    document["response_module"] = "disable_user"
    entry["source_json"] = json.dumps(document)

    code, response = runtime("administrator", "POST", ROUTE, _request())
    assert code == 503 and response["code"] == "detection_package_catalog_invalid", response
    assert runtime("observer", "GET", "/reviews")[1]["items"] == []
    assert _rule_rows() == []


def test_detection_package_follows_native_review_execution_and_readback(
    runtime, packaged_rules, journal, monkeypatch
):
    _package(runtime, "available", len(packaged_rules))
    request = _request()
    identity = _propose(runtime, request)
    assert _propose(runtime, request) == identity
    review_path = f"/reviews/{identity}"
    code, response = runtime("administrator", "GET", review_path)
    assert code == 200, response
    binding = response["binding"]
    assert binding["plan"]["operation"] == "package.apply"
    assert binding["plan"]["response_required"] is False
    assert [target["target_id"] for target in binding["plan"]["targets"]] == [SCOPE]
    material = binding["material"]["content"]
    assert {
        (
            change["id"],
            change["resource"],
            change["rule_kind"],
            change["action"],
            change["expected_rev"],
        )
        for change in material["changes"]
    } == {(rule["rule_id"], "rule", "signal", "put", 0) for rule in packaged_rules}
    assert _rule_rows() == []
    _package(runtime, "available", len(packaged_rules))

    code, result = runtime(
        "operator", "POST", review_path + "/execute", command(102, expected_rev=1)
    )
    assert code in {403, 409}, result
    assert _rule_rows() == []
    _approve(runtime, review_path)
    assert _rule_rows() == []

    execute = command(104, expected_rev=2)
    code, result = runtime("operator", "POST", review_path + "/execute", execute)
    assert code == 200, result
    assert (
        result["execution"]["stored"]
        and result["execution"]["runtime_activation"] == "not_verified"
    )
    assert runtime("operator", "POST", review_path + "/execute", execute)[1]["idempotent"]
    stored_by_id = {row["rule_id"]: row for row in _rule_rows()}
    assert set(stored_by_id) == {rule["rule_id"] for rule in packaged_rules}
    for expected in packaged_rules:
        actual = stored_by_id[expected["rule_id"]]
        assert actual["rev"] == 1 and actual["updated_by"] == A
        assert actual["conditions"] == expected["conditions"]
        assert actual["description"] == expected["description"]
        assert not actual.get("response_actions") and not actual.get("response_module")
    _package(runtime, "stored", len(packaged_rules))

    code, observed = runtime("observer", "GET", review_path + "/verification")
    assert code == 200 and observed["stored_matches"], observed
    assert observed["runtime_activation"] == "not_verified"
    generation = result["execution"]["configuration_generation"]
    monkeypatch.setenv("DETECTION_RULES_TABLE_NAME", api.detection_rules_table.name)
    repository = SimpleNamespace(_ddb=journal[1])
    for evaluator in ("signal", "correlation"):
        rules = load_detection_rules(repository, Mock(), rule_kind=evaluator)
        mark_rule_catalog_observed(
            repository, evaluator=evaluator, generation=generation, rules=rules
        )
    code, observed = runtime("observer", "GET", review_path + "/verification")
    assert code == 200 and observed["runtime_activation"] == "verified", observed


def test_detection_package_conflict_before_or_after_approval_cannot_overwrite(
    runtime, packaged_rules
):
    identity = _propose(runtime)
    review_path = f"/reviews/{identity}"
    _approve(runtime, review_path)
    existing = {**packaged_rules[0], "description": "Existing customized rule", "rev": 6}
    api.detection_rules_table.put_item(Item=existing)
    _package(runtime, "conflict", len(packaged_rules))

    code, response = runtime("administrator", "POST", ROUTE, _request(number=105))
    assert code == 409, response
    code, response = runtime(
        "operator", "POST", review_path + "/execute", command(104, expected_rev=2)
    )
    assert code == 409, response
    assert _rule_rows() == [existing]
    assert runtime("observer", "GET", review_path + "/execution")[1]["execution"] is None


def test_embedded_extended_package_stores_all_26_rules_in_one_native_transaction(
    runtime, journal, monkeypatch
):
    from src.handlers import detection_packages, reviewed_mutations

    data = detection_packages.catalog()
    profile = next(profile for profile in data["profiles"] if profile["id"] == "aws-extended")
    rule_ids = set(profile["rule_ids"])
    assert len(rule_ids) == 26
    request = _request(package_id=profile["id"], manifest_sha256=profile["sha256"])
    review_path = f"/reviews/{_propose(runtime, request)}"
    code, pending = runtime("administrator", "GET", review_path)
    assert code == 200, pending
    binding = pending["binding"]
    assert binding["plan"]["response_required"] is False
    changes = binding["material"]["content"]["changes"]
    assert len(changes) == 26
    assert {change["id"] for change in changes} == rule_ids
    assert all(
        change["resource"] == "rule"
        and change["rule_kind"] == "signal"
        and change["expected_rev"] == 0
        and not change["document"].get("response_module")
        and not change["document"].get("response_actions")
        for change in changes
    )
    _approve(runtime, review_path)
    assert _rule_rows() == []
    ddb = journal[1]
    transact = ddb.transact_write_items
    transactions = []

    def observe_transaction(**request):
        transactions.append(
            {
                put["Item"]["rule_id"]["S"]
                for item in request["TransactItems"]
                if (put := item.get("Put"))
                and put["TableName"] == api.detection_rules_table.name
                and put["Item"]["rule_kind"]["S"] == "signal"
            }
        )
        return transact(**request)

    monkeypatch.setattr(ddb, "transact_write_items", observe_transaction)
    monkeypatch.setattr(reviewed_mutations, "client", lambda: ddb)
    code, result = runtime(
        "operator", "POST", review_path + "/execute", command(104, expected_rev=2)
    )
    assert code == 200, result
    assert transactions == [rule_ids]
    assert result["execution"]["stored"] and result["execution"]["resource_count"] == 26
    assert result["execution"]["runtime_activation"] == "not_verified"

    stored = _rule_rows()
    assert len(stored) == 26 and {rule["rule_id"] for rule in stored} == rule_ids
    assert all(
        not rule.get("response_module") and not rule.get("response_actions") for rule in stored
    )
    code, inventory = runtime("administrator", "GET", ROUTE)
    assert code == 200, inventory
    record = next(package for package in inventory["packages"] if package["id"] == profile["id"])
    assert record["state"] == "stored" and record["rule_count"] == 26
