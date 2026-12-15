import importlib
import time
import uuid

import pytest

from tests.management.test_cases import cases as cases_fixture
from tests.management.test_cases import command, create_body

cases = cases_fixture


def setup(cases):
    mod = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".provider_effects")
    head = cases.create(create_body())["case"]
    principal = "aws:111111111111:AROAABCDEFGHIJKLMNOP"
    cases.client.put_item(
        TableName=cases.table,
        Item=mod.wire(
            {
                "pk": "INTEGRATION",
                "sk": "provider",
                "enabled": True,
                "rev": 1,
                "principal": principal,
                "agent_ids": ["a"],
            }
        ),
    )
    body = command(
        1,
        request_id=uuid.uuid4().hex,
        integration_id="provider",
        provider="ipinfo",
        input_sha256="a" * 64,
        credential_revision=str(uuid.uuid4()),
        expires_at=int(time.time()) + 600,
    )
    delegation = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".delegation")
    issuer = {"pk": "IDENTITY_ISSUER", "sk": "saas"}
    subject = {"pk": "IDENTITY_SUBJECT", "sk": cases.actor}
    for key in [issuer, subject]:
        cases.client.put_item(
            TableName=cases.table, Item=mod.wire({**key, "rev": 1, "enabled": True})
        )
    authority = delegation.Authority(
        client=cases.client,
        table=cases.table,
        actor=cases.actor,
        issuer_key=issuer,
        subject_key=subject,
        issuer_revision=1,
        subject_revision=1,
        expires_at=int(time.time()) + 600,
        agents=frozenset(["a"]),
        permissions=frozenset(["execute"]),
        transport_principal=principal,
        claim={"issuer": "saas", "tenant": "fixture", "subject": "user"},
    )
    token = mod.CURRENT.set(authority)
    try:
        mod.ProviderEffects(cases).create(head["case_id"], body)
    finally:
        mod.CURRENT.reset(token)
    return mod, head["case_id"], body, principal


def test_permanent_claim_never_authorizes_a_second_send(cases):
    mod, cid, body, principal = setup(cases)
    claim = {
        "attempt_id": uuid.uuid4().hex,
        "input_sha256": body["input_sha256"],
        "credential_revision": body["credential_revision"],
    }

    def call():
        return mod.connector(
            cases.client, cases.table, principal, cid, body["request_id"], "claim", claim
        )

    assert call()["dispatch_authorized"] is True
    assert call()["dispatch_authorized"] is False
    with pytest.raises(Exception, match="already_claimed"):
        mod.connector(
            cases.client,
            cases.table,
            principal,
            cid,
            body["request_id"],
            "claim",
            {**claim, "attempt_id": uuid.uuid4().hex},
        )
    with pytest.raises(Exception, match="not_found"):
        mod.connector(cases.client, cases.table, "foreign", cid, body["request_id"], "claim", claim)


def test_changed_binding_denies_unclaimed_effect(cases):
    mod, cid, body, principal = setup(cases)
    cases.client.update_item(
        TableName=cases.table,
        Key=mod.wire({"pk": "INTEGRATION", "sk": "provider"}),
        UpdateExpression="SET enabled=:off",
        ExpressionAttributeValues=mod.wire({":off": False}),
    )
    with pytest.raises(Exception, match="access_changed"):
        mod.connector(
            cases.client,
            cases.table,
            principal,
            cid,
            body["request_id"],
            "claim",
            {
                "attempt_id": uuid.uuid4().hex,
                "input_sha256": body["input_sha256"],
                "credential_revision": body["credential_revision"],
            },
        )


def test_result_is_immutable_bound_to_original_claim_and_readable(cases):
    mod, cid, body, principal = setup(cases)
    attempt = uuid.uuid4().hex
    mod.connector(
        cases.client,
        cases.table,
        principal,
        cid,
        body["request_id"],
        "claim",
        {
            "attempt_id": attempt,
            "input_sha256": body["input_sha256"],
            "credential_revision": body["credential_revision"],
        },
    )
    raw = '{"providerContacted":true,"result":{"result":null,"status":"not_found"},"state":"completed"}'
    result = {
        "attempt_id": attempt,
        "state": "completed",
        "result_sha256": mod.hashlib.sha256(raw.encode()).hexdigest(),
        "provider_contacted": True,
        "result_json": raw,
    }

    def call(value):
        return mod.connector(
            cases.client, cases.table, principal, cid, body["request_id"], "complete", value
        )

    assert call(result)["idempotent"] is False
    assert call(result)["idempotent"] is True
    assert (
        mod.ProviderEffects(cases).read(cid, body["request_id"])["result"]["provider_result"][
            "status"
        ]
        == "not_found"
    )
    with pytest.raises(Exception, match="invalid_provider_result"):
        call({**result, "result_json": "{}"})
