import copy
import importlib
import time

import pytest

from tests.management.test_cases import ACTOR, command, create_body
from tests.management.test_cases import cases as cases_fixture

cases = cases_fixture
OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "test"}


@pytest.fixture
def setup(cases):
    package = cases.__module__.rsplit(".", 1)[0]
    module = importlib.import_module(package + ".delegation")
    identities = importlib.import_module(package + ".identity_store").Identities(
        cases.client, cases.table, ACTOR, lambda name: None
    )
    issuer = {**command(), "tenant": "org-a", "principals": [ACTOR], "enabled": True}
    identities.update("issuer", "saas", issuer)
    actor = module.actor_id("saas", "org-a", "user-a")
    grant = {
        **command(),
        "issuer": "saas",
        "tenant": "org-a",
        "subject": "user-a",
        "agent_ids": ["a"],
        "permissions": ["read", "triage", "library"],
        "enabled": True,
    }
    identities.update("subject", actor, grant)
    now = int(time.time())
    envelope = {
        "identity": {
            "issuer": "saas",
            "tenant": "org-a",
            "subject": "user-a",
            "audience": OWNER,
            "issued_at": now,
            "expires_at": now + 60,
        },
        "operation": {
            "method": "POST",
            "path": "/cases",
            "query": {},
            "body": create_body(scope=["a"]),
        },
    }
    return module, identities, envelope, grant


def authorize(cases, setup, envelope=None, principal=ACTOR):
    module, _, original, _ = setup
    return module.authorize(
        cases.client, cases.table, envelope or original, owner=OWNER, transport_principal=principal
    )


def test_signed_issuer_still_needs_an_owner_local_subject_grant(cases, setup):
    module, _, envelope, _ = setup
    authority = authorize(cases, setup)
    assert authority.actor == module.actor_id("saas", "org-a", "user-a")
    assert authority.transport_principal == ACTOR
    assert authority.agents == {"a"}
    with pytest.raises(Exception, match="delegation_forbidden"):
        authorize(cases, setup, principal="aws:111111111111:AROAREPLACEDPRINCIPAL")
    forged = copy.deepcopy(envelope)
    forged["identity"]["subject"] = "user-b"
    with pytest.raises(Exception, match="delegation_forbidden"):
        authorize(cases, setup, forged)


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("tenant", "org-b", "forbidden"),
        ("audience", {**OWNER, "stage": "other"}, "wrong_audience"),
        ("issued_at", 1, "expired"),
        ("expires_at", 1, "expired"),
        ("issued_at", True, "invalid_delegation"),
    ],
)
def test_wrong_tenant_audience_revision_and_expired_authority_fail(
    cases, setup, field, value, code
):
    envelope = copy.deepcopy(setup[2])
    envelope["identity"][field] = value
    with pytest.raises(Exception, match=code):
        authorize(cases, setup, envelope)


def test_future_or_long_lived_assertion_is_not_queued_authority(cases, setup):
    envelope = copy.deepcopy(setup[2])
    envelope["identity"]["expires_at"] += 1
    with pytest.raises(Exception, match="expired"):
        authorize(cases, setup, envelope)
    envelope["identity"]["issued_at"] += 61
    envelope["identity"]["expires_at"] += 120
    with pytest.raises(Exception, match="expired"):
        authorize(cases, setup, envelope)


@pytest.mark.parametrize(
    "path",
    [
        "/delegated",
        "/rule-releases/apply",
        "/ir-actions/x/rollback",
        "/v1/rollouts",
        "/identity/issuers/saas",
        "/detections/consumers/a/ack",
    ],
)
def test_delegation_cannot_authorize_infrastructure_jobs_response_or_its_own_grants(
    cases, setup, path
):
    envelope = copy.deepcopy(setup[2])
    envelope["operation"]["path"] = path
    with pytest.raises(Exception, match="operation_not_supported"):
        authorize(cases, setup, envelope)


def test_query_scope_is_intersected_without_leaking_other_accounts(cases, setup):
    module = setup[0]
    authority = authorize(cases, setup)
    operation = {"method": "GET", "path": "/v1/detections", "query": {}, "body": {}}
    assert module.scope_operation(authority, operation)["query"] == {"agent_ids": "a"}
    for op in [
        {**operation, "query": {"agent_ids": "a,b"}},
        {**operation, "path": "/v1/detections/detail", "query": {"agent_id": "b"}},
        {**operation, "path": "/v1/agents/b/detections/handling"},
        {**setup[2]["operation"], "body": create_body(scope=["a", "b"])},
    ]:
        with pytest.raises(Exception, match="account_scope_denied"):
            module.scope_operation(authority, op)


def test_permission_revocation_and_issuer_revocation_take_effect_without_cache(cases, setup):
    module, identities, _, grant = setup
    authority = authorize(cases, setup)
    identities.update("subject", authority.actor, {**grant, **command(1), "permissions": ["read"]})
    with pytest.raises(Exception, match="revoked"):
        authority.fresh()
    envelope = copy.deepcopy(setup[2])
    with pytest.raises(Exception, match="permission_denied"):
        authorize(cases, setup, envelope)
    envelope["operation"] = {"method": "GET", "path": "/detections", "query": {}, "body": {}}
    authority = authorize(cases, setup, envelope)
    identities.update(
        "issuer", "saas", {**command(1), "tenant": "org-a", "principals": [ACTOR], "enabled": False}
    )
    with pytest.raises(Exception, match="revoked"):
        authority.fresh()


def test_actor_context_is_reset_and_case_commit_audits_the_human(cases, setup):
    module = setup[0]
    authority = authorize(cases, setup)
    contract = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".case_contract")
    with module.using(authority):
        assert contract.principal({}) == authority.actor
        cases.actor = authority.actor
        row = cases.create(create_body())["case"]
        event = cases.history(row["case_id"], {})["items"][0]
        assert event["actor"] == authority.actor
        assert event["detail"]["identity"]["transport_principal"] == ACTOR
    assert module.CURRENT.get() is None
    with pytest.raises(Exception, match="iam_identity_required"):
        contract.principal({"actor": authority.actor})


def test_revocation_racing_commit_is_fenced_atomically(cases, setup, monkeypatch):
    module, identities, _, grant = setup
    authority = authorize(cases, setup)
    original = cases.client.transact_write_items

    def raced(**kwargs):
        monkeypatch.setattr(cases.client, "transact_write_items", original)
        # A separate administrator revokes after request validation and fencing reads.
        with module.using(None):
            identities.update("subject", authority.actor, {**grant, **command(1), "enabled": False})
        return original(**kwargs)

    monkeypatch.setattr(cases.client, "transact_write_items", raced)
    cases.actor = authority.actor
    with module.using(authority), pytest.raises(Exception, match="conflict|revoked"):
        cases.create(create_body())
    assert (
        cases.client.scan(
            TableName=cases.table,
            FilterExpression="pk = :pk",
            ExpressionAttributeValues=module.wire({":pk": "CASE"}),
        )["Items"]
        == []
    )


def test_grant_retry_is_idempotent_and_tenant_binding_cannot_be_retargeted(cases, setup):
    module, identities, _, grant = setup
    actor = module.actor_id("saas", "org-a", "user-a")
    assert identities.update("subject", actor, grant)["idempotent"]
    with pytest.raises(Exception, match="immutable"):
        identities.update(
            "issuer",
            "saas",
            {**command(1), "tenant": "org-b", "principals": [ACTOR], "enabled": True},
        )


@pytest.mark.parametrize("suffix", ["", "/history"])
def test_fleet_outcomes_are_read_only_scoped_and_revocable(cases, setup, suffix):
    module, identities, _, grant = setup
    envelope = copy.deepcopy(setup[2])
    operation = {
        "method": "GET",
        "path": "/v1/agents/a/detections/outcomes" + suffix,
        "query": {"detection_id": "fixture"},
        "body": {},
    }
    envelope["operation"] = operation
    authority = authorize(cases, setup, envelope)
    assert module.scope_operation(authority, operation) == operation
    with pytest.raises(Exception, match="account_scope_denied"):
        module.scope_operation(
            authority, {**operation, "path": operation["path"].replace("/a/", "/b/")}
        )
    envelope["operation"] = {**operation, "method": "PUT"}
    with pytest.raises(Exception, match="operation_not_supported"):
        authorize(cases, setup, envelope)
    identities.update("subject", authority.actor, {**grant, **command(1), "enabled": False})
    with pytest.raises(Exception, match="revoked"):
        authority.fresh()


@pytest.mark.parametrize(
    "path",
    ["/library/items/" + "a" * 32 + suffix for suffix in ["/tests", "/imports", "/runtime-imports"]]
    + ["/library/releases/" + "a" * 32 + suffix for suffix in ["/compilations", "/mappings"]],
)
def test_quality_operations_require_library_authority(cases, setup, path):
    module, identities, original, grant = setup
    envelope = copy.deepcopy(original)
    envelope["operation"].update(path=path, body={})
    assert authorize(cases, setup, envelope).actor
    actor = module.actor_id("saas", "org-a", "user-a")
    identities.update(
        "subject",
        actor,
        {**grant, "expected_rev": 1, "request_id": "f" * 32, "permissions": ["read", "triage"]},
    )
    with pytest.raises(Exception, match="permission_denied"):
        authorize(cases, setup, envelope)


def test_review_is_separate_permission_and_routing_preview_uses_triage(cases, setup):
    module, identities, envelope, grant = setup
    operation = {"method": "POST", "path": "/cases/routing/preview", "query": {}, "body": {}}
    assert module.operation_permission(operation["method"], operation["path"]) == "triage"
    for method, path in [
        ("GET", "/reviews"),
        ("GET", "/reviews/" + "a" * 32),
        ("POST", "/reviews/" + "a" * 32 + "/decisions"),
    ]:
        op = {**operation, "method": method, "path": path}
        assert module.operation_permission(op["method"], op["path"]) == "review"
        with pytest.raises(Exception, match="permission"):
            authorize(cases, setup, {**envelope, "operation": op})
    actor = module.actor_id("saas", "org-a", "user-a")
    identities.update("subject", actor, {**grant, **command(1), "permissions": ["review"]})
    assert (
        authorize(
            cases,
            setup,
            {**envelope, "operation": {**operation, "method": "GET", "path": "/reviews"}},
        ).actor
        == actor
    )
    with pytest.raises(Exception, match="permission"):
        authorize(cases, setup, {**envelope, "operation": operation})


def test_reviewed_jobs_require_separate_execute_permission(cases):
    import importlib

    module = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".delegation")
    rollout = "/v1/rollouts/operator-" + "a" * 32
    assert module.operation_permission("POST", "/reviews/" + "a" * 32 + "/execute") == "execute"
    assert module.operation_permission("POST", rollout + "/apply") == "execute"
    assert module.operation_permission("POST", rollout + "/reconcile/member-a") == "execute"
    assert module.operation_permission("GET", rollout + "/results/member-a") == "review"
    assert module.operation_permission("POST", rollout + "/drift") == "review"


@pytest.mark.parametrize("suffix", ["", "/configuration", "/detections/status"])
def test_inventory_delegation_cannot_cross_account_scope(cases, setup, suffix):
    module, _, original, _ = setup
    envelope = copy.deepcopy(original)
    envelope["operation"] = {
        "method": "GET",
        "path": "/v1/agents/a" + suffix,
        "query": {},
        "body": {},
    }
    authority = authorize(cases, setup, envelope)
    assert module.scope_operation(authority, envelope["operation"])
    envelope["operation"]["path"] = "/v1/agents/b" + suffix
    with pytest.raises(Exception, match="account_scope_denied"):
        module.scope_operation(authority, envelope["operation"])
