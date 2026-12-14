import importlib
from datetime import UTC, datetime, timedelta

from tests.management.test_cases import ACTOR, command, create_body, error
from tests.management.test_cases import cases as cases_fixture

cases = cases_fixture


def bridge(cases, actor=ACTOR):
    module = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".case_integrations")
    return module.Integrations(cases.client, cases.table, actor, lambda agent: None)


def binding(rev=0, **overrides):
    return {
        **command(rev),
        "principal": ACTOR,
        "agent_ids": ["a", "b"],
        "enabled": True,
        "incident_origin": "https://siem.example.test",
        "max_age_seconds": 3600,
        **overrides,
    }


def report(sequence=1, **overrides):
    return {
        "request_id": f"{sequence + 100:032x}",
        "reason": "Scheduled connector read",
        "integration_id": "siem",
        "incident_id": "INC-1",
        "sequence": sequence,
        "result": "ok",
        "url": "https://siem.example.test/incidents/1",
        "status": "active",
        "source_updated_at": "2026-01-01T00:00:00Z",
        **overrides,
    }


def test_active_lookup_preserves_full_scope_and_follows_links(cases):
    row = cases.create(create_body(scope=["a", "b"]))["case"]
    linked = cases.attach(row["case_id"], command(1, agent_id="a", detection_id="d"))["case"]
    query = {"agent_id": "a", "detection_id": "d", "agent_ids": "a,b"}
    assert cases.active(query)["case"]["case_id"] == row["case_id"]
    with error(cases, "case_not_found"):
        cases.active({**query, "agent_ids": "a"})
    cases.allowed = frozenset(["a"])
    with error(cases, "case_not_found"):
        cases.active({**query, "agent_ids": "a"})
    cases.allowed = frozenset(["a", "b"])
    cases.detach(
        row["case_id"], command(2, attachment_id=linked["attachments"][0]["attachment_id"])
    )
    with error(cases, "case_not_found"):
        cases.active(query)
    cases.attach(row["case_id"], command(3, agent_id="a", detection_id="d"))
    cases.update(row["case_id"], command(4, changes={"status": "closed"}))
    with error(cases, "case_not_found"):
        cases.active(query)
    cases.update(row["case_id"], command(5, changes={"status": "open"}))
    assert cases.active(query)["case"]["rev"] == 6


def test_connector_reports_are_audited_idempotent_and_do_not_edit_local_status(cases):
    store = bridge(cases)
    store.update("siem", binding())
    assert store.update("siem", binding())["idempotent"]
    row = cases.create(create_body())["case"]
    result = store.report(row["case_id"], report())
    assert result == {"case_id": row["case_id"], "rev": 2, "idempotent": False}
    assert store.report(row["case_id"], report())["idempotent"]
    current = cases.view(cases.case(row["case_id"]))
    assert current["status"] == "open" and current["attachments"] == []
    assert current["external_status"][0]["sync_state"] == "current"
    assert current["external_status"][0]["provenance"] == "authenticated_connector"
    event = cases.history(row["case_id"], {})["items"][-1]
    assert event["actor"] == ACTOR and event["kind"] == "external_status"
    assert event["detail"]["reported_status"] == "active"
    with error(cases, "request_conflict"):
        store.report(row["case_id"], report(status="closed"))
    with error(cases, "sequence_conflict"):
        store.report(row["case_id"], report(request_id="e" * 32))
    with error(cases, "source_time_regression"):
        store.report(row["case_id"], report(2, source_updated_at="2025-01-01T00:00:00Z"))
    assert cases.case(row["case_id"])["rev"] == 2


def test_connector_error_stale_disabled_and_revoked_identity_are_distinct(cases):
    store = bridge(cases)
    store.update("siem", binding())
    row = cases.create(create_body())["case"]
    store.report(row["case_id"], report())
    failure = {
        k: v for k, v in report(2).items() if k not in {"url", "status", "source_updated_at"}
    }
    store.report(row["case_id"], {**failure, "result": "error", "error_code": "unavailable"})
    current = cases.view(cases.case(row["case_id"]))["external_status"][0]
    assert current["status"] == "active" and current["sync_state"] == "error"
    assert current["last_success_at"] < current["last_attempt_at"]
    store.report(row["case_id"], report(3))
    old = cases.case(row["case_id"])
    old["external_status"][0]["last_success_at"] = (
        datetime.now(UTC) - timedelta(days=1)
    ).isoformat()
    assert cases.view(old)["external_status"][0]["sync_state"] == "stale"
    store.update("siem", binding(1, enabled=False))
    assert cases.view(cases.case(row["case_id"]))["external_status"][0]["sync_state"] == "disabled"
    with error(cases, "connector_forbidden"):
        store.report(row["case_id"], report(3))  # Receipt cannot bypass revocation.


def test_connector_requires_exact_principal_full_scope_and_origin(cases):
    store = bridge(cases)
    store.update("siem", binding(agent_ids=["a"]))
    row = cases.create(create_body(scope=["a", "b"]))["case"]
    with error(cases, "case_not_found"):
        store.report(row["case_id"], report())
    row = cases.create(create_body(12))["case"]
    with error(cases, "connector_forbidden"):
        bridge(cases, "aws:111111111111:AROAOTHERIDENTITYXX").report(row["case_id"], report())
    for url in [
        "https://evil.test/x",
        "https://siem.example.test@evil.test/x",
        "http://siem.example.test/x",
        "https://siem.example.test:8443/x",
    ]:
        with error(cases, "incident"):
            store.report(row["case_id"], report(url=url))
    with error(cases, "invalid_case_request"):
        store.report(row["case_id"], report(provenance="verified_vendor"))
    with error(cases, "invalid_incident_timestamp"):
        store.report(row["case_id"], report(source_updated_at="2099-01-01T00:00:00Z"))


def test_connector_revocation_between_read_and_commit_fences_entire_write(cases, monkeypatch):
    store = bridge(cases)
    store.update("siem", binding())
    row = cases.create(create_body())["case"]
    cls = type(cases)
    transact = cls.transact
    changed = False

    def revoke(self, writes):
        nonlocal changed
        if self.integration_fence and not changed:
            changed = True
            store.update("siem", binding(1, enabled=False))
        return transact(self, writes)

    monkeypatch.setattr(cls, "transact", revoke)
    with error(cases, "connector_access_changed"):
        store.report(row["case_id"], report())
    assert cases.case(row["case_id"])["rev"] == 1
    assert len(cases.history(row["case_id"], {})["items"]) == 1


def test_human_edit_cannot_forge_external_status(cases):
    row = cases.create(create_body())["case"]
    with error(cases, "invalid_case_changes"):
        cases.update(row["case_id"], command(1, changes={"external_status": [report()]}))
