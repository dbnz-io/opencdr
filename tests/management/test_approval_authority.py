"""Authoritative owner-grant race tests; HTTP and cross-account wiring remain P4."""

import importlib
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src.management.delegation import actor_id
from tests.management.test_approvals import OWNER, default_policy, proposal
from tests.management.test_approvals import request as command

A = actor_id("approval-fixture", "org-a", "user-a")
B = actor_id("approval-fixture", "org-a", "user-b")


@pytest.fixture(params=["src.management", "opencdr_fleet._contracts"])
def owner(request, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[3] / "opencdr-fleet-manager/src"))
    mod = importlib.import_module(request.param + ".approval_authority")
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName="owner",
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ["pk", "sk"]],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
        )
        identities = importlib.import_module(request.param + ".identity_store").Identities(
            client, "owner", "aws:111111111111:AIDAADMINISTRATOR00", lambda _: None
        )
        identities.update(
            "issuer",
            "approval-fixture",
            {
                "tenant": "org-a",
                "principals": ["aws:111111111111:AIDAADMINISTRATOR00"],
                "enabled": True,
                "expected_rev": 0,
                **command(200),
            },
        )
        for number, subject in enumerate(["user-a", "user-b"], 201):
            identities.update(
                "subject",
                actor_id("approval-fixture", "org-a", subject),
                {
                    "issuer": "approval-fixture",
                    "tenant": "org-a",
                    "subject": subject,
                    "permissions": ["library"],
                    "agent_ids": ["core-a", "core-b"],
                    "enabled": True,
                    "expected_rev": 0,
                    **command(number),
                },
            )
        clock, admin = [1000], [True]
        grants = mod.ApprovalGrants(
            client, "owner", OWNER, A, lambda actor: admin[0], clock=lambda: clock[0]
        )
        value = {
            "enabled": True,
            "expires_at": 10000,
            "permissions": ["policy_admin", "approve", "mutate", "response", "emergency"],
            "operations": [
                "rule.write",
                "list.write",
                "release.apply",
                "configuration.write",
                "response.execute",
            ],
            "target_ids": ["core-a", "core-b"],
        }
        grants.configure(A, value, expected_rev=0, **command(100))
        grants.configure(B, value, expected_rev=0, **command(101))
        authority = mod.OwnerAuthority(client, "owner", OWNER, clock=lambda: clock[0])
        reviews = mod.FencedReviews(client, "owner", OWNER, A, authority, clock=lambda: clock[0])
        reviews.configure(
            default_policy(allow_self_if_sole=True, reviewers=[A, B]), expected_rev=0, **command(1)
        )
        yield mod, grants, reviews, value, clock, admin


def approve(owner):
    _, _, reviews, _, _, _ = owner
    row = reviews.propose(proposal(), expires_at=4000, **command(2))
    reviews.actor = B
    reviews.decide(row["approval_id"], expected_rev=1, mode="peer", approve=True, **command(3))
    reviews.actor = A
    return row["approval_id"]


def test_owner_grants_are_revisioned_audited_and_retryable(owner):
    _, grants, _, value, _, admin = owner
    first = grants.configure(A, value, expected_rev=0, **command(100))
    assert first["idempotent"] and first["grant"]["revision"] == 1
    assert len(grants.client.scan(TableName="owner")["Items"]) > 4
    with pytest.raises(Exception, match="request_conflict"):
        grants.configure(A, {**value, "enabled": False}, expected_rev=0, **command(100))
    admin[0] = False
    with pytest.raises(Exception, match="admin_required"):
        grants.configure(A, value, expected_rev=0, **command(100))


def test_revocation_invalidates_a_previously_read_job_claim(owner):
    _, grants, reviews, value, _, _ = owner
    approval = approve(owner)
    checked = reviews.authorize(approval, proposal())
    assert checked["preflight_only"] and len(checked["fences"]) == 4
    grants.configure(B, {**value, "enabled": False}, expected_rev=1, **command(102))
    with pytest.raises(ClientError):
        grants.client.transact_write_items(
            TransactItems=checked["fences"] + [grants.put({"pk": "CLAIM", "sk": "revoked"})]
        )
    assert grants.get("CLAIM", "revoked") is None
    with pytest.raises(Exception, match="revoked"):
        reviews.authorize(approval, proposal())


def test_revocation_racing_decision_cannot_create_a_receipt(owner, monkeypatch):
    _, grants, reviews, value, _, _ = owner
    row = reviews.propose(proposal(), expires_at=4000, **command(2))
    reviews.actor = B
    original = grants.client.transact_write_items

    def raced(**kwargs):
        monkeypatch.setattr(grants.client, "transact_write_items", original)
        grants.configure(B, {**value, "enabled": False}, expected_rev=1, **command(102))
        return original(**kwargs)

    monkeypatch.setattr(grants.client, "transact_write_items", raced)
    with pytest.raises(Exception, match="revision_conflict"):
        reviews.decide(row["approval_id"], expected_rev=1, mode="peer", approve=True, **command(3))
    assert reviews.review(row["approval_id"])[0]["state"] == "pending"
    assert reviews.retry("decide", f"{3:032x}", {}) is None


def test_newly_eligible_peer_racing_self_exception_is_fenced(owner, monkeypatch):
    _, grants, reviews, value, _, _ = owner
    grants.configure(B, {**value, "enabled": False}, expected_rev=1, **command(102))
    row = reviews.propose(proposal(), expires_at=4000, **command(2))
    original = grants.client.transact_write_items

    def raced(**kwargs):
        monkeypatch.setattr(grants.client, "transact_write_items", original)
        grants.configure(B, value, expected_rev=2, **command(103))
        return original(**kwargs)

    monkeypatch.setattr(grants.client, "transact_write_items", raced)
    with pytest.raises(Exception, match="revision_conflict"):
        reviews.decide(
            row["approval_id"], expected_rev=1, mode="self_exception", approve=True, **command(3)
        )
    with pytest.raises(Exception, match="other_reviewer"):
        reviews.decide(
            row["approval_id"], expected_rev=1, mode="self_exception", approve=True, **command(3)
        )


def test_expired_ineligible_peer_does_not_block_explicit_self_exception(owner):
    _, grants, reviews, value, clock, _ = owner
    grants.configure(B, {**value, "expires_at": 1001}, expected_rev=1, **command(102))
    clock[0] = 1002
    row = reviews.propose(proposal(), expires_at=4000, **command(2))
    decided = reviews.decide(
        row["approval_id"], expected_rev=1, mode="self_exception", approve=True, **command(3)
    )
    assert decided["state"] == "approved"
    assert len(reviews.authorize(row["approval_id"], proposal())["fences"]) == 4


def test_authority_owner_and_missing_epoch_fail_closed(owner):
    mod, grants, _, _, clock, _ = owner
    other = mod.OwnerAuthority(grants.client, "owner", "different-owner", clock=lambda: clock[0])
    with pytest.raises(Exception, match="owner_authority_required"):
        mod.FencedReviews(grants.client, "owner", OWNER, A, other)
    with pytest.raises(Exception, match="not_configured"):
        other.begin()


def test_concurrent_same_request_returns_the_one_durable_grant_receipt(owner, monkeypatch):
    _, grants, _, value, _, _ = owner
    original = grants.client.transact_write_items
    inner = []

    def raced(**kwargs):
        monkeypatch.setattr(grants.client, "transact_write_items", original)
        inner.append(
            grants.configure(A, {**value, "enabled": False}, expected_rev=1, **command(102))
        )
        return original(**kwargs)

    monkeypatch.setattr(grants.client, "transact_write_items", raced)
    result = grants.configure(A, {**value, "enabled": False}, expected_rev=1, **command(102))
    assert result["idempotent"] and result["grant"] == inner[0]["grant"]
    assert grants.get(grants.partition, "EPOCH")["revision"] == 3


def test_authority_expiry_before_commit_cannot_create_the_plan(owner, monkeypatch):
    _, grants, reviews, _, clock, _ = owner
    before = grants.client.scan(TableName="owner")["Items"]
    original = reviews.authority.fences

    def expired():
        clock[0] = 10001
        return original()

    monkeypatch.setattr(reviews.authority, "fences", expired)
    with pytest.raises(Exception, match="expired"):
        reviews.propose(proposal(), expires_at=4000, **command(2))
    assert grants.client.scan(TableName="owner")["Items"] == before


def change_identity(owner, *, kind="subject", enabled=False, targets=None, request_number=210):
    mod, grants, _, _, _, _ = owner
    identities = importlib.import_module(mod.__package__ + ".identity_store").Identities(
        grants.client, "owner", "aws:111111111111:AIDAADMINISTRATOR00", lambda _: None
    )
    name = B if kind == "subject" else "approval-fixture"
    old = identities.get(kind, name)
    keys = (
        ("issuer", "tenant", "subject", "permissions", "agent_ids")
        if kind == "subject"
        else ("tenant", "principals")
    )
    body = {k: old[k] for k in keys}
    if targets is not None:
        body["agent_ids"] = targets
    return identities.update(
        kind,
        name,
        {
            **body,
            "enabled": enabled,
            "expected_rev": int(old["rev"]),
            **command(request_number),
        },
    )


@pytest.mark.parametrize("kind", ["subject", "issuer"])
def test_identity_revocation_fences_previously_read_job_authority(owner, kind):
    _, grants, reviews, _, _, _ = owner
    approval = approve(owner)
    checked = reviews.authorize(approval, proposal())
    change_identity(owner, kind=kind)
    with pytest.raises(ClientError):
        grants.client.transact_write_items(
            TransactItems=checked["fences"]
            + [grants.put({"pk": "CLAIM", "sk": "identity-revoked"})]
        )
    assert grants.get("CLAIM", "identity-revoked") is None
    with pytest.raises(Exception, match="revoked"):
        reviews.authorize(approval, proposal())


def test_identity_scope_is_intersected_with_approval_grant(owner):
    _, _, reviews, _, _, _ = owner
    approval = approve(owner)
    change_identity(owner, enabled=True, targets=["core-b"])
    with pytest.raises(Exception, match="target_scope_denied"):
        reviews.authorize(approval, proposal())


def test_identity_revision_change_invalidates_retained_reviewer_binding(owner):
    _, _, reviews, _, _, _ = owner
    approval = approve(owner)
    change_identity(owner, enabled=True)
    with pytest.raises(Exception, match="reviewer_authority_changed"):
        reviews.authorize(approval, proposal())


def test_identity_revocation_racing_decision_cannot_commit(owner, monkeypatch):
    _, grants, reviews, _, _, _ = owner
    row = reviews.propose(proposal(), expires_at=4000, **command(2))
    reviews.actor = B
    original = grants.client.transact_write_items

    def raced(**kwargs):
        monkeypatch.setattr(grants.client, "transact_write_items", original)
        change_identity(owner)
        return original(**kwargs)

    monkeypatch.setattr(grants.client, "transact_write_items", raced)
    with pytest.raises(Exception, match="revision_conflict"):
        reviews.decide(row["approval_id"], expected_rev=1, mode="peer", approve=True, **command(3))
    assert reviews.review(row["approval_id"])[0]["state"] == "pending"


def test_reenabled_identity_racing_sole_reviewer_exception_is_fenced(owner, monkeypatch):
    _, grants, reviews, _, _, _ = owner
    change_identity(owner)
    row = reviews.propose(proposal(), expires_at=4000, **command(2))
    original = grants.client.transact_write_items

    def raced(**kwargs):
        monkeypatch.setattr(grants.client, "transact_write_items", original)
        change_identity(owner, enabled=True, request_number=211)
        return original(**kwargs)

    monkeypatch.setattr(grants.client, "transact_write_items", raced)
    with pytest.raises(Exception, match="revision_conflict"):
        reviews.decide(
            row["approval_id"], expected_rev=1, mode="self_exception", approve=True, **command(3)
        )
    with pytest.raises(Exception, match="other_reviewer"):
        reviews.decide(
            row["approval_id"], expected_rev=1, mode="self_exception", approve=True, **command(3)
        )


def test_missing_identity_epoch_fails_closed_for_human_approvals(owner):
    mod, grants, reviews, _, _, _ = owner
    grants.client.delete_item(
        TableName="owner", Key=mod.wire({"pk": "IDENTITY_AUTHORITY", "sk": "EPOCH"})
    )
    with pytest.raises(Exception, match="identity_epoch_required"):
        reviews.propose(proposal(), expires_at=4000, **command(2))


def test_authority_adapter_rejects_other_table_or_client(owner):
    mod, grants, _, _, clock, _ = owner
    authority = mod.OwnerAuthority(grants.client, "other-table", OWNER, clock=lambda: clock[0])
    with pytest.raises(Exception, match="owner_authority_required"):
        mod.FencedReviews(grants.client, "owner", OWNER, A, authority)
    authority = mod.OwnerAuthority(object(), "owner", OWNER, clock=lambda: clock[0])
    with pytest.raises(Exception, match="owner_authority_required"):
        mod.FencedReviews(grants.client, "owner", OWNER, A, authority)


def test_read_grant_views_bound_review_without_mutation_authority(owner):
    _, grants, reviews, value, clock, _ = owner
    error = importlib.import_module(
        type(reviews).__module__.rsplit(".", 1)[0] + ".approval_contract"
    ).ApprovalError
    approval = approve(owner)
    grants.configure(A, {**value, "permissions": ["read"]}, expected_rev=1, **command(300))
    assert reviews.detail_visible(approval)["review"]["approval_id"] == approval
    assert [row["approval_id"] for row in reviews.list_visible({})["items"]] == [approval]
    for permission in ["mutate", "approve", "response", "policy_admin", "emergency"]:
        reviews.authority.begin()
        with pytest.raises(error):
            reviews.authority_for(A, permission, ["core-a"], operation="release.apply")
    with pytest.raises(error):
        reviews.propose(proposal(), expires_at=4000, **command(301))
    with pytest.raises(error):
        reviews.authorize(approval, proposal())
    grants.configure(
        A,
        {**value, "permissions": ["read"], "target_ids": ["core-b"]},
        expected_rev=2,
        **command(302),
    )
    with pytest.raises(error, match="approval_not_found"):
        reviews.detail_visible(approval)
    grants.configure(
        A,
        {**value, "permissions": ["read"], "operations": ["configuration.write"]},
        expected_rev=3,
        **command(303),
    )
    assert reviews.list_visible({})["items"] == []
    grants.configure(
        A, {**value, "permissions": ["read"], "expires_at": 1001}, expected_rev=4, **command(304)
    )
    clock[0] = 1002
    assert reviews.list_visible({})["items"] == []
