"""P4 internal-store security tests. These do not claim HTTP/worker enforcement."""

import importlib
import sys
from copy import deepcopy
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from src.management.approval_contract import ApprovalError, plan, policy
from src.management.approval_store import Reviews

A = "human:" + "a" * 64
B = "human:" + "b" * 64
C = "human:" + "c" * 64
OWNER = "850695279560:us-east-1:p0-verify"


def request(number, **values):
    return {"request_id": f"{number:032x}", "reason": "Explicit review fixture", **values}


def default_policy(**overrides):
    return {
        "reviewers": [A, B],
        "allow_self_if_sole": False,
        "emergency_actors": [],
        "max_lifetime_seconds": 3600,
        "operations": ["release.apply", "response.execute"],
        **overrides,
    }


def proposal(**overrides):
    return {
        "operation": "release.apply",
        "content_sha256": "1" * 64,
        "dependencies_sha256": "2" * 64,
        "response_required": False,
        "targets": [
            {
                "target_id": "core-a",
                "registration_rev": 4,
                "snapshot_sha256": "3" * 64,
                "expected_revisions": {"rules": 8, "lists": 2},
            }
        ],
        **overrides,
    }


@pytest.fixture(params=["src.management", "opencdr_fleet._contracts"])
def approval_backend(request, monkeypatch):
    if request.param.startswith("opencdr_fleet"):
        monkeypatch.syspath_prepend(str(Path(__file__).parents[3] / "opencdr-fleet-manager/src"))
    contract = importlib.import_module(request.param + ".approval_contract")
    module = importlib.import_module(request.param + ".approval_store")
    for name, value in {
        "ApprovalError": contract.ApprovalError,
        "plan": contract.plan,
        "policy": contract.policy,
        "Reviews": module.Reviews,
    }.items():
        monkeypatch.setattr(sys.modules[__name__], name, value)


@pytest.fixture
def reviews(monkeypatch, approval_backend):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        client = boto3.client("dynamodb")
        client.create_table(
            TableName="reviews",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ["pk", "sk"]],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
        )
        clock = [1000]
        auth = {
            a: {
                "actor": a,
                "enabled": True,
                "revision": 1,
                "expires_at": 10000,
                "permissions": ["mutate", "approve", "policy_admin", "response", "emergency"],
                "operations": [
                    "rule.write",
                    "list.write",
                    "release.apply",
                    "configuration.write",
                    "response.execute",
                ],
                "target_ids": ["core-a", "core-b"],
            }
            for a in [A, B, C]
        }
        store = Reviews(client, "reviews", OWNER, A, auth.get, clock=lambda: clock[0])
        store.configure(default_policy(), expected_rev=0, **request(1))
        yield store, auth, clock


def approved(reviews, value=None):
    store, _, _ = reviews
    value = value or proposal()
    item = store.propose(value, expires_at=4000, **request(2))
    store.actor = B
    result = store.decide(
        item["approval_id"], expected_rev=1, mode="peer", approve=True, **request(3)
    )
    store.actor = A
    return result, value


def test_exact_binding_and_retained_receipts_survive_new_store(reviews):
    store, auth, clock = reviews
    approved_row, value = approved(reviews)
    result = store.authorize(approved_row["approval_id"], value)
    assert result["preflight_only"] is True and len(result["fences"]) == 2
    fresh = Reviews(store.client, store.table, OWNER, A, auth.get, clock=lambda: clock[0])
    assert fresh.authorize(approved_row["approval_id"], value) == result
    fresh.actor = B
    assert fresh.decide(
        approved_row["approval_id"], expected_rev=1, mode="peer", approve=True, **request(3)
    )["idempotent"]
    assert not any(
        "expires_at" in row
        for row in store.client.scan(TableName=store.table)["Items"]
        if row["pk"]["S"].startswith("REVIEW_AUDIT")
    )


@pytest.mark.parametrize(
    "change",
    ["content", "dependency", "registration", "resource", "snapshot", "target", "response"],
)
def test_content_target_revision_or_authority_drift_invalidates_approval(reviews, change):
    store, _, _ = reviews
    row, value = approved(reviews)
    altered = deepcopy(value)
    if change == "content":
        altered["content_sha256"] = "4" * 64
    if change == "dependency":
        altered["dependencies_sha256"] = "4" * 64
    if change == "registration":
        altered["targets"][0]["registration_rev"] += 1
    if change == "resource":
        altered["targets"][0]["expected_revisions"]["lists"] += 1
    if change == "snapshot":
        altered["targets"][0]["snapshot_sha256"] = "4" * 64
    if change == "target":
        altered["targets"][0]["target_id"] = "core-b"
    if change == "response":
        altered["response_required"] = True
    with pytest.raises(ApprovalError, match="approval_plan_changed"):
        store.authorize(row["approval_id"], altered)


def test_policy_update_invalidates_previous_approval_and_keeps_immutable_policy_version(reviews):
    store, _, _ = reviews
    row, value = approved(reviews)
    original = store.get("REVIEW_POLICY_VERSION#" + store.namespace, "0000000000000001")
    store.configure(default_policy(max_lifetime_seconds=600), expected_rev=1, **request(4))
    assert store.get("REVIEW_POLICY_VERSION#" + store.namespace, "0000000000000001") == original
    with pytest.raises(ApprovalError, match="approval_policy_changed"):
        store.authorize(row["approval_id"], value)


@pytest.mark.parametrize("who", [A, B])
@pytest.mark.parametrize("change", ["revoke", "revision", "expire", "scope", "permission"])
def test_revoked_or_changed_queued_authority_is_rejected(reviews, who, change):
    store, auth, clock = reviews
    row, value = approved(reviews)
    if change == "revoke":
        auth[who]["enabled"] = False
    if change == "revision":
        auth[who]["revision"] += 1
    if change == "expire":
        clock[0] = auth[who]["expires_at"]
    if change == "scope":
        auth[who]["target_ids"] = []
    if change == "permission":
        auth[who]["permissions"] = []
    with pytest.raises(ApprovalError):
        store.authorize(row["approval_id"], value)


def test_expired_plan_cannot_be_decided_or_executed(reviews):
    store, _, clock = reviews
    item = store.propose(proposal(), expires_at=1100, **request(2))
    clock[0] = 1100
    store.actor = B
    with pytest.raises(ApprovalError, match="approval_expired"):
        store.decide(item["approval_id"], expected_rev=1, mode="peer", approve=True, **request(3))


def test_self_approval_requires_explicit_exception_and_no_other_eligible_reviewer(reviews):
    store, auth, _ = reviews
    store.configure(default_policy(allow_self_if_sole=True), expected_rev=1, **request(5))
    item = store.propose(proposal(), expires_at=4000, **request(2))
    with pytest.raises(ApprovalError, match="approval_requires_other_reviewer"):
        store.decide(
            item["approval_id"], expected_rev=1, mode="self_exception", approve=True, **request(3)
        )
    auth[B]["enabled"] = False
    with pytest.raises(ApprovalError, match="approval_requires_other_reviewer"):
        store.decide(item["approval_id"], expected_rev=1, mode="peer", approve=True, **request(3))
    row = store.decide(
        item["approval_id"], expected_rev=1, mode="self_exception", approve=True, **request(3)
    )
    assert row["decision"]["self_approved"] and row["decision"]["mode"] == "self_exception"
    assert store.authorize(item["approval_id"], proposal())["preflight_only"]
    auth[B]["enabled"] = True
    with pytest.raises(ApprovalError, match="self_exception_no_longer_valid"):
        store.authorize(item["approval_id"], proposal())


def test_emergency_is_explicit_configured_audited_and_revocable(reviews):
    store, auth, _ = reviews
    item = store.propose(proposal(), expires_at=4000, **request(2))
    with pytest.raises(ApprovalError, match="emergency_not_configured"):
        store.decide(
            item["approval_id"], expected_rev=1, mode="emergency", approve=True, **request(3)
        )
    store.configure(default_policy(emergency_actors=[A]), expected_rev=1, **request(4))
    item = store.propose(proposal(), expires_at=4000, **request(5))
    row = store.decide(
        item["approval_id"], expected_rev=1, mode="emergency", approve=True, **request(6)
    )
    assert row["decision"]["mode"] == "emergency" and row["decision"]["reason"]
    auth[A]["permissions"].remove("emergency")
    with pytest.raises(ApprovalError, match="permission_denied"):
        store.authorize(item["approval_id"], proposal())


def test_request_identity_reuse_with_changed_payload_fails(reviews):
    store, _, _ = reviews
    first = store.propose(proposal(), expires_at=4000, **request(2))
    assert store.propose(proposal(), expires_at=4000, **request(2))["idempotent"]
    with pytest.raises(ApprovalError, match="request_conflict"):
        store.propose(proposal(content_sha256="5" * 64), expires_at=4000, **request(2))
    assert store.review(first["approval_id"])[0]["state"] == "pending"


def test_concurrent_decision_and_wrong_owner_cannot_replace_approval(reviews):
    store, auth, clock = reviews
    row, value = approved(reviews)
    store.actor = C
    with pytest.raises(ApprovalError, match="already_decided"):
        store.decide(row["approval_id"], expected_rev=1, mode="peer", approve=False, **request(4))
    foreign = Reviews(
        store.client,
        store.table,
        "735252692417:us-east-1:p1-verify",
        A,
        auth.get,
        clock=lambda: clock[0],
    )
    with pytest.raises(ApprovalError, match="not_found"):
        foreign.review(row["approval_id"])


def test_response_authority_required_for_proposer_reviewer_and_executor(reviews):
    store, auth, _ = reviews
    value = proposal(response_required=True)
    auth[A]["permissions"].remove("response")
    with pytest.raises(ApprovalError, match="permission_denied"):
        store.propose(value, expires_at=4000, **request(2))
    auth[A]["permissions"].append("response")
    item = store.propose(value, expires_at=4000, **request(2))
    store.actor = B
    auth[B]["permissions"].remove("response")
    with pytest.raises(ApprovalError, match="permission_denied"):
        store.decide(item["approval_id"], expected_rev=1, mode="peer", approve=True, **request(3))
    auth[B]["permissions"].append("response")
    store.decide(item["approval_id"], expected_rev=1, mode="peer", approve=True, **request(3))
    store.actor = C
    auth[C]["permissions"].remove("response")
    with pytest.raises(ApprovalError, match="permission_denied"):
        store.authorize(item["approval_id"], value)


def test_executor_authority_shortens_the_queued_deadline(reviews):
    store, auth, _ = reviews
    row, value = approved(reviews)
    store.actor = C
    auth[C]["expires_at"] = 1100
    assert store.authorize(row["approval_id"], value)["expires_at"] == 1100


def test_policy_and_decision_fences_fail_after_review_state_changes(reviews):
    store, _, _ = reviews
    row, value = approved(reviews)
    checked = store.authorize(row["approval_id"], value)
    store.configure(default_policy(max_lifetime_seconds=600), expected_rev=1, **request(4))
    with pytest.raises(Exception) as failure:
        store.client.transact_write_items(
            TransactItems=checked["fences"] + [store.put({"pk": "CLAIM", "sk": "job"})]
        )
    assert failure.value.response["Error"]["Code"] == "TransactionCanceledException"
    assert store.get("CLAIM", "job") is None


def test_rejected_decision_never_authorizes_execution(reviews):
    store, _, _ = reviews
    item = store.propose(proposal(), expires_at=4000, **request(2))
    store.actor = B
    store.decide(item["approval_id"], expected_rev=1, mode="peer", approve=False, **request(3))
    with pytest.raises(ApprovalError, match="not_approved"):
        store.authorize(item["approval_id"], proposal())


@pytest.mark.parametrize("value", [True, -1, 59, 86401, "3600"])
def test_policy_lifetime_is_bounded_strict_integer(value):
    with pytest.raises(ApprovalError):
        policy(default_policy(max_lifetime_seconds=value))


def test_client_identity_claim_and_unbounded_targets_are_rejected():
    with pytest.raises(ApprovalError):
        plan({**proposal(), "proposer": A})
    with pytest.raises(ApprovalError):
        plan(proposal(targets=proposal()["targets"] * 101))
    with pytest.raises(ApprovalError):
        plan(proposal(operation="response.execute", response_required=False))


def test_withdrawal_preserves_decision_and_blocks_previously_checked_claim(reviews):
    from botocore.exceptions import ClientError

    store, _, _ = reviews
    row, value = approved(reviews)
    checked = store.authorize(row["approval_id"], value)
    decision = store.review(row["approval_id"])[0]["decision"]
    result = store.withdraw(row["approval_id"], expected_rev=2, **request(6))
    assert result["state"] == "withdrawn" and result["decision"] == decision
    assert store.withdraw(row["approval_id"], expected_rev=2, **request(6))["idempotent"]
    with pytest.raises(ApprovalError, match="not_approved"):
        store.authorize(row["approval_id"], value)
    with pytest.raises(ClientError):
        store.client.transact_write_items(
            TransactItems=checked["fences"] + [store.put({"pk": "CLAIM", "sk": "withdrawn"})]
        )
    assert store.get("CLAIM", "withdrawn") is None


def test_other_reviewer_cannot_withdraw_without_policy_authority(reviews):
    store, auth, _ = reviews
    row, _ = approved(reviews)
    store.actor = B
    auth[B]["permissions"].remove("policy_admin")
    with pytest.raises(ApprovalError, match="permission_denied"):
        store.withdraw(row["approval_id"], expected_rev=2, **request(6))


def test_malformed_decision_mode_is_a_contract_error(reviews):
    store, _, _ = reviews
    row = store.propose(proposal(), expires_at=4000, **request(2))
    store.actor = B
    with pytest.raises(ApprovalError, match="invalid_approval_decision"):
        store.decide(row["approval_id"], expected_rev=1, mode=[], approve=True, **request(3))


def test_self_exception_counts_only_reviewers_eligible_for_response_effects(reviews):
    store, auth, _ = reviews
    store.configure(default_policy(allow_self_if_sole=True), expected_rev=1, **request(5))
    value = proposal(response_required=True)
    item = store.propose(value, expires_at=4000, **request(2))
    auth[B]["permissions"].remove("response")
    result = store.decide(
        item["approval_id"], expected_rev=1, mode="self_exception", approve=True, **request(3)
    )
    assert result["decision"]["self_approved"]
    assert store.authorize(item["approval_id"], value)["preflight_only"]
    auth[B]["permissions"].append("response")
    auth[B]["revision"] += 1
    with pytest.raises(ApprovalError, match="self_exception_no_longer_valid"):
        store.authorize(item["approval_id"], value)


@pytest.mark.parametrize("who", [A, B, C])
def test_operation_scope_is_enforced_for_each_execution_identity(reviews, who):
    store, auth, _ = reviews
    row, value = approved(reviews)
    store.actor = C
    auth[who]["operations"] = ["rule.write"]
    with pytest.raises(ApprovalError, match="operation_scope_denied"):
        store.authorize(row["approval_id"], value)


def test_rule_only_authority_cannot_propose_configuration(reviews):
    store, auth, _ = reviews
    store.configure(
        default_policy(operations=["configuration.write"]), expected_rev=1, **request(4)
    )
    auth[A]["operations"] = ["rule.write", "list.write"]
    with pytest.raises(ApprovalError, match="operation_scope_denied"):
        store.propose(proposal(operation="configuration.write"), expires_at=4000, **request(2))
