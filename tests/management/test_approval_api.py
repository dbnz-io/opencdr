"""Owner API security and bounded reads, using each pinned implementation."""

import importlib
import time
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from tests.management.test_approvals import proposal

A = "aws:111111111111:AROAABCDEFGHIJKLMNOP"
B = "aws:111111111111:AROAQRSTUVWXYZABCDEF"
IDENTITIES = {
    A: {
        "userArn": "arn:aws:sts::111111111111:assumed-role/admin/session",
        "caller": "AROAABCDEFGHIJKLMNOP:session",
    },
    B: {
        "userArn": "arn:aws:sts::111111111111:assumed-role/peer/session",
        "caller": "AROAQRSTUVWXYZABCDEF:session",
    },
}
OWNER = "111111111111:us-east-1:test"


def cmd(number, **kwargs):
    return {"request_id": f"{number:032x}", "reason": "Explicit owner review", **kwargs}


@pytest.fixture(params=["src.management", "opencdr_fleet._contracts"])
def service(request, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[3] / "opencdr-fleet-manager/src"))
    module = importlib.import_module(request.param + ".approval_api")
    contract = importlib.import_module(request.param + ".approval_contract")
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

        def registry(target):
            contract.require(target in {"core-a", "core-b"}, "unknown_target", 403)

        def api(actor=A, tier="administrator", owner=OWNER, prepare=lambda operation: proposal()):
            return module.ReviewAPI(
                client, "owner", owner, IDENTITIES[actor], tier, registry, prepare=prepare
            )

        grant = {
            "enabled": True,
            "expires_at": int(time.time()) + 3600,
            "permissions": ["mutate", "approve", "policy_admin", "response"],
            "operations": ["release.apply", "configuration.write"],
            "target_ids": ["core-a", "core-b"],
        }
        for number, actor in enumerate([A, B], 1):
            api().dispatch(
                "PUT", "/review-grants/" + actor, cmd(number, expected_rev=0, grant=grant), {}
            )
        policy = {
            "reviewers": [A, B],
            "allow_self_if_sole": False,
            "emergency_actors": [],
            "max_lifetime_seconds": 3600,
            "operations": ["release.apply", "configuration.write"],
        }
        api().dispatch("PUT", "/review-policy", cmd(3, expected_rev=0, policy=policy), {})
        yield api, grant, client


def propose(api, number=4):
    return api().dispatch(
        "POST",
        "/reviews",
        cmd(
            number,
            operation={"kind": "trusted-adapter-fixture"},
            expires_at=int(time.time()) + 1000,
        ),
        {},
    )["review"]


@pytest.mark.parametrize("tier", ["observer", "triage", "operator", "responder"])
def test_only_direct_admin_can_read_or_modify_grants_and_policy(service, tier):
    api, grant, _ = service
    for method, path, body in [
        ("GET", "/review-grants/" + A, {}),
        ("PUT", "/review-grants/" + A, cmd(5, expected_rev=1, grant=grant)),
        ("GET", "/review-policy", {}),
    ]:
        with pytest.raises(Exception, match="admin|write_access"):
            api(tier=tier).dispatch(method, path, body, {})


def test_grant_admin_rejects_targets_not_owned_here_and_body_actor_claims(service):
    api, grant, _ = service
    with pytest.raises(Exception, match="unknown_target"):
        api().dispatch(
            "PUT",
            "/review-grants/" + A,
            cmd(5, expected_rev=1, grant={**grant, "target_ids": ["outside"]}),
            {},
        )
    with pytest.raises(Exception, match="invalid_review_request"):
        api().dispatch(
            "PUT", "/review-grants/" + A, cmd(5, expected_rev=1, grant=grant, actor=B), {}
        )


def test_proposal_requires_owner_adapter_not_client_plan_claims(service):
    api, _, _ = service
    with pytest.raises(Exception, match="adapter_unavailable"):
        api(prepare=None).dispatch(
            "POST", "/reviews", cmd(4, operation={}, expires_at=int(time.time()) + 100), {}
        )
    with pytest.raises(Exception, match="invalid_review_request"):
        api().dispatch(
            "POST", "/reviews", cmd(4, plan=proposal(), expires_at=int(time.time()) + 100), {}
        )


def test_decision_retry_withdrawal_and_public_read_share_durable_state(service):
    api, _, _ = service
    row = propose(api)
    path = "/reviews/" + row["approval_id"]
    decision = cmd(5, expected_rev=1, mode="peer", approve=True)
    decided = api(B, "operator").dispatch("POST", path + "/decisions", decision, {})["review"]
    assert decided["state"] == "approved" and decided["decision"]["reviewer"] == B
    assert api(B, "operator").dispatch("POST", path + "/decisions", decision, {})["review"][
        "idempotent"
    ]
    assert api(A, "observer").dispatch("GET", path, {}, {})["review"]["state"] == "approved"
    api().dispatch("POST", path + "/withdrawals", cmd(6, expected_rev=2), {})
    page = api(B, "observer").dispatch("GET", "/reviews", {}, {})
    assert len(page["items"]) == 1 and page["items"][0]["state"] == "withdrawn"
    assert (
        api().reviews.get(
            "REVIEW#" + api().reviews.namespace + "#" + row["approval_id"], "DECISION"
        )["reviewer"]
        == B
    )


def test_inbox_is_bounded_scoped_and_cursors_bind_actor_and_owner(service, monkeypatch):
    api, grant, client = service
    for n in range(10, 15):
        propose(api, n)
    original = client.query
    calls = []

    def bounded(**kwargs):
        calls.append(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(client, "query", bounded)
    monkeypatch.setattr(client, "scan", lambda **kwargs: pytest.fail("Review inbox must not scan"))
    page = api(B).dispatch("GET", "/reviews", {}, {"limit": "2"})
    assert len(page["items"]) == page["examined"] == 2 and page["next_after"]
    assert len(calls) == 1 and calls[0]["Limit"] == 2 and calls[0]["ConsistentRead"]
    with pytest.raises(Exception, match="invalid_review_cursor"):
        api(A).dispatch("GET", "/reviews", {}, {"after": page["next_after"]})
    api().dispatch(
        "PUT",
        "/review-grants/" + B,
        cmd(20, expected_rev=1, grant={**grant, "target_ids": ["core-b"]}),
        {},
    )
    changed = api(B).dispatch("GET", "/reviews", {}, {"limit": "2", "after": page["next_after"]})
    assert changed["items"] == [] and changed["next_after"]
    with pytest.raises(Exception, match="not_found"):
        api(B).dispatch("GET", "/reviews/" + page["items"][0]["approval_id"], {}, {})


def test_authority_change_during_inbox_read_fails_closed(service, monkeypatch):
    api, grant, client = service
    propose(api)
    original = client.query

    def revoke(**kwargs):
        result = original(**kwargs)
        api().dispatch(
            "PUT",
            "/review-grants/" + B,
            cmd(20, expected_rev=1, grant={**grant, "enabled": False}),
            {},
        )
        return result

    monkeypatch.setattr(client, "query", revoke)
    with pytest.raises(Exception, match="authority_changed"):
        api(B).dispatch("GET", "/reviews", {}, {})


def test_response_decision_cannot_escalate_operator_iam_tier(service):
    api, _, _ = service
    row = api(prepare=lambda operation: proposal(response_required=True)).dispatch(
        "POST", "/reviews", cmd(4, operation={}, expires_at=int(time.time()) + 100), {}
    )["review"]
    with pytest.raises(Exception, match="response_access_required"):
        api(B, "operator").dispatch(
            "POST",
            "/reviews/" + row["approval_id"] + "/decisions",
            cmd(5, expected_rev=1, mode="peer", approve=True),
            {},
        )


def test_retained_material_is_checked_and_bound_to_review(service):
    api, _, client = service
    from src.management.case_store import digest

    material = {"content": {"rules": []}, "dependencies": {"observed": []}}
    fixed = {
        **proposal(),
        "content_sha256": digest(material["content"]),
        "dependencies_sha256": digest(material["dependencies"]),
    }
    service_api = api(prepare=lambda _: {"plan": fixed, "material": material})
    body = cmd(500, operation={"kind": "owner"}, expires_at=int(time.time()) + 900)
    result = service_api.dispatch("POST", "/reviews", body, {})["review"]
    detail = api().dispatch("GET", "/reviews/" + result["approval_id"], {}, {})
    assert detail["binding"]["material"] == material
    material["content"] = {"changed": True}
    with pytest.raises(Exception, match="material_checksum_mismatch"):
        service_api.dispatch("POST", "/reviews", {**body, "request_id": "f" * 32}, {})
    key = {
        "pk": "REVIEW#" + service_api.reviews.namespace + "#" + result["approval_id"],
        "sk": "PLAN",
    }
    from boto3.dynamodb.types import TypeSerializer

    serializer = TypeSerializer()
    client.update_item(
        TableName="owner",
        Key={k: serializer.serialize(v) for k, v in key.items()},
        UpdateExpression="SET binding.material.content = :v",
        ExpressionAttributeValues={":v": serializer.serialize({"tampered": True})},
    )
    with pytest.raises(Exception, match="checksum_mismatch"):
        api().dispatch("GET", "/reviews/" + result["approval_id"], {}, {})
