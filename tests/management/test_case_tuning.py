import importlib

import pytest

from tests.management.test_approvals import request
from tests.management.test_routing_execution import activate
from tests.management.test_routing_execution import automation as automation_fixture
from tests.management.test_routing_execution import owner as owner_fixture

owner, automation = owner_fixture, automation_fixture


def test_tuning_draft_is_disabled_and_atomic_with_case_history(automation):
    engine, policy, events, _ = automation
    prefix = engine.__module__.rsplit(".", 1)[0]
    tuning = importlib.import_module(prefix + ".case_tuning")
    store = importlib.import_module(prefix + ".case_store")
    library = tuning.TuningLibrary(
        engine.cases, engine.cases.table, engine.cases.bucket, lambda doc: doc
    )
    head = library.__class__.__bases__[0](
        engine.cases.client,
        engine.cases.table,
        engine.cases.s3,
        engine.cases.bucket,
        engine.cases.actor,
    )
    item = head.create(
        request(1000, kind="signal", runtime_id="r1", title="Exact source", description="")
    )["item"]
    document = {
        "rule_id": "r1",
        "rule_kind": "signal",
        "enabled": True,
        "notify": True,
        "conditions": [],
    }
    version = head.save_version(
        item["content_id"],
        request(
            1001,
            expected_rev=1,
            document=document,
            dependencies=[],
            provenance={"kind": "authored"},
        ),
    )["version"]
    reference = {k: version[k] for k in ["content_id", "version", "artifact_sha256"]}
    activate(automation)
    captured = engine.cases.resolver("core-a", "tuning-source")
    captured["evidence"].update(rule_id="r1", content_fingerprint=store.digest(document))
    events[("core-a", "tuning-source")] = captured
    case_id = engine.process(policy["policy_id"], "core-a", "tuning-source")["outcome"]["case_id"]
    case = engine.cases.case(case_id)
    body = request(
        1002,
        expected_rev=2,
        case_rev=1,
        attachment_id=case["attachments"][0]["attachment_id"],
        source=reference,
        document={**document, "description": "Tuned from case"},
    )
    result = library.draft(case_id, body)
    assert result["draft_enabled"] is False and result["runtime_changed"] is False
    artifact = library.artifact(
        library.check_reference({k: result["version"][k] for k in reference})
    )
    assert artifact["document"]["enabled"] is artifact["document"]["notify"] is False
    assert artifact["provenance"]["verification"] == "verified_case_snapshot"
    assert artifact["source_document"] == document
    assert engine.cases.history(case_id, {})["items"][-1]["kind"] == "tuning_draft"
    assert library.draft(case_id, body)["idempotent"]
    assert library.item(item["content_id"])["latest_version"] == 2
    bad = {**body, "request_id": "f" * 32}
    with pytest.raises(Exception, match="case_revision_conflict"):
        library.draft(case_id, bad)
