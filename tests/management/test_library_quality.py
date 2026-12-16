import importlib
import json
from pathlib import Path

import pytest

from tests.domain.test_rule_management import signal_rule
from tests.management.test_cases import cases as cases
from tests.management.test_library import create, failure, reference, version_body
from tests.management.test_library import library as library


def setup(library):
    package = "src.domain" if library.__module__.startswith("src.") else "opencdr_fleet._evaluator"
    library.evaluator = importlib.import_module(package + ".library_evaluator")
    head = create(library, "console_login")
    saved = library.save_version(head["content_id"], version_body(head, document=signal_rule()))
    event = json.loads(
        (
            Path(__file__).parents[2] / "support_files/test_events/001_console_login_no_mfa.json"
        ).read_text()
    )
    return head, saved, event


def test_native_result_is_immutable_bound_and_retryable(library):
    head, saved, event = setup(library)
    body = {
        "request_id": "a" * 32,
        "reason": "native fixture",
        "reference": reference(saved["version"]),
        "events": [event],
        "expected_matches": [0],
    }
    first = library.test_version(head["content_id"], body)
    assert first["record"]["disposition"] == "passed"
    assert library.test_version(head["content_id"], body)["idempotent"]
    result = library.quality_read("TEST#" + head["content_id"], first["record"]["test_id"])
    assert result["artifact"]["operational_effects"] is False
    assert result["artifact"]["fixture"]["events"] == [event]
    assert result["artifact"]["evaluator"]["sources"]["rule_management"]
    assert result["freshness"]["latest_version"] and result["freshness"]["evaluator_current"]
    library.save_version(
        head["content_id"],
        version_body(saved["item"], 12, document=signal_rule(description="changed")),
    )
    old = library.quality_read("TEST#" + head["content_id"], first["record"]["test_id"])
    assert old["artifact"] == result["artifact"] and not old["freshness"]["latest_version"]
    with failure(library, "request_conflict"):
        library.test_version(head["content_id"], {**body, "expected_matches": []})


def test_failed_expectation_is_not_reported_passed(library):
    head, saved, event = setup(library)
    result = library.test_version(
        head["content_id"],
        {
            "request_id": "b" * 32,
            "reason": "negative fixture",
            "reference": reference(saved["version"]),
            "events": [event],
            "expected_matches": [],
        },
    )
    assert result["record"]["disposition"] == "failed"


def test_compile_resolves_list_dependencies_without_changing_runtime_manifest(library):
    head, saved, event = setup(library)
    lst = create(library, "admins", "list", 2)
    list_version = library.save_version(lst["content_id"], version_body(lst, 11))
    saved = library.save_version(
        head["content_id"],
        version_body(
            saved["item"],
            12,
            document=signal_rule(
                conditions=[{"field": "actor.user_name", "op": "in_list", "list_id": "admins"}]
            ),
            dependencies=[reference(list_version["version"])],
        ),
    )
    frozen = library.freeze(
        {
            "request_id": "c" * 32,
            "reason": "freeze",
            "title": "Pinned",
            "description": "",
            "items": [reference(saved["version"])],
        }
    )["release"]
    compiled = library.compile_release(
        frozen["release_id"],
        {"request_id": "d" * 32, "reason": "compile", "artifact_sha256": frozen["artifact_sha256"]},
    )["record"]
    artifact = library.quality_read("COMPILE#" + frozen["release_id"], compiled["compilation_id"])[
        "artifact"
    ]
    assert artifact["valid"] and artifact["lists"][0]["list_id"] == "admins"
    assert artifact["rule_manifest"]["rules"][0]["rule_kind"] == "signal"
    assert len(artifact["rule_manifest"]["rules"]) == 1 and "lists" not in artifact["rule_manifest"]
    assert artifact["runtime_state"] == {"desired": None, "stored": None, "active": None}
    assert artifact["deployment_state"] == "not_requested"
    assert library.item(head["content_id"])["rev"] == 3


def test_missing_native_list_is_compile_error(library):
    head, saved, event = setup(library)
    saved = library.save_version(
        head["content_id"],
        version_body(
            saved["item"],
            12,
            document=signal_rule(
                conditions=[{"field": "actor.user_name", "op": "in_list", "list_id": "missing"}]
            ),
        ),
    )
    release = library.freeze(
        {
            "request_id": "c" * 32,
            "reason": "freeze",
            "title": "Incomplete",
            "description": "",
            "items": [reference(saved["version"])],
        }
    )["release"]
    record = library.compile_release(
        release["release_id"],
        {
            "request_id": "d" * 32,
            "reason": "compile",
            "artifact_sha256": release["artifact_sha256"],
        },
    )["record"]
    artifact = library.quality_read("COMPILE#" + release["release_id"], record["compilation_id"])[
        "artifact"
    ]
    assert not artifact["valid"] and any(e["code"] == "missing_list" for e in artifact["errors"])


def test_native_evaluation_budget_is_request_local(library, monkeypatch):
    setup(library)
    module = importlib.import_module(library.evaluator.__package__ + ".evaluation_budget")
    with pytest.raises(TimeoutError), module.budget(-1):
        module.remaining()
    assert module.remaining() is None


def test_artifact_digest_mismatch_blocks_test(library):
    head, saved, event = setup(library)
    with failure(library, "reference_digest_mismatch"):
        library.test_version(
            head["content_id"],
            {
                "request_id": "b" * 32,
                "reason": "test",
                "reference": {**reference(saved["version"]), "artifact_sha256": "0" * 64},
                "events": [event],
                "expected_matches": [0],
            },
        )


def test_legacy_mapping_verifies_content_without_claiming_activation(library):
    head, saved, _ = setup(library)
    frozen = library.freeze(
        {
            "request_id": "c" * 32,
            "reason": "freeze",
            "title": "Pinned",
            "description": "",
            "items": [reference(saved["version"])],
        }
    )["release"]
    compiled = library.compile_release(
        frozen["release_id"],
        {"request_id": "d" * 32, "reason": "compile", "artifact_sha256": frozen["artifact_sha256"]},
    )["record"]
    legacy = {
        "release_id": "legacy-package",
        "release_version": "v1",
        "contract_version": "3.0.0",
        "rules": [signal_rule()],
    }
    body = {
        "request_id": "e" * 32,
        "reason": "migration",
        "compilation_id": compiled["compilation_id"],
        "legacy_manifest": legacy,
        "manifest_digest": library.evaluator.manifest_digest(legacy),
    }
    result = library.map_legacy_release(frozen["release_id"], body)["record"]
    artifact = library.quality_read("MAPPING#" + frozen["release_id"], result["mapping_id"])[
        "artifact"
    ]
    assert artifact["verification"] == "content_equivalence"
    assert artifact["runtime_state"]["active"] is None
    changed = {**legacy, "rules": [signal_rule(severity="LOW")]}
    with failure(library, "legacy_content_mismatch"):
        library.map_legacy_release(
            frozen["release_id"],
            {
                **body,
                "request_id": "f" * 32,
                "legacy_manifest": changed,
                "manifest_digest": library.evaluator.manifest_digest(changed),
            },
        )


def test_verified_import_fetches_pinned_bytes_and_retry_does_not_refetch(library, monkeypatch):
    head = create(library, "console_login")
    mod = importlib.import_module(library.__module__.rsplit(".", 1)[0] + ".library_imports")
    calls = []

    def fetch(origin):
        calls.append(origin)
        return signal_rule()

    monkeypatch.setattr(mod, "fetch_git", fetch)
    origin = {
        "kind": "git-import",
        "repository": "https://github.com/opencdr-io/opencdr-detection-rules",
        "commit": "a" * 40,
        "path": "rules/rule.json",
        "upstream_sha256": "b" * 64,
    }
    body = {
        "request_id": "b" * 32,
        "reason": "verified upstream",
        "expected_rev": 1,
        "dependencies": [],
        "provenance": origin,
    }
    result = library.import_version(head["content_id"], body)
    assert result["version"]["provenance"]["verification"] == "verified_git"
    assert library.import_version(head["content_id"], body)["idempotent"] and len(calls) == 1
    assert result["version"]["provenance"]["upstream_sha256"] == origin["upstream_sha256"]
    with failure(library, "invalid_library_provenance"):
        library.save_version(
            head["content_id"],
            version_body(result["item"], 12, provenance=result["version"]["provenance"]),
        )


def test_runtime_import_retains_verified_source_and_rejects_changed_hash(library):
    head = create(library, "console_login")
    from src.management.case_store import digest

    source = {**signal_rule(), "rev": 7, "release_id": "old-release"}
    calls = []

    def read(head, owner, revision):
        calls.append((owner, revision))
        return {"document": source, "observed_at": "2026-11-10T23:00:00+00:00"}

    library.runtime_reader = read
    body = {
        "request_id": "b" * 32,
        "reason": "preserve runtime observation",
        "expected_rev": 1,
        "dependencies": [],
        "source_deployment": "core-a",
        "source_revision": "7",
        "source_sha256": digest(source),
    }
    with failure(library, "runtime_source_changed"):
        library.import_runtime_version(head["content_id"], {**body, "source_sha256": "0" * 64})
    result = library.import_runtime_version(head["content_id"], body)
    artifact = library.artifact(library.version(head["content_id"], 1))
    assert artifact["source_document"] == source
    assert "rev" not in artifact["document"] and "release_id" not in artifact["document"]
    assert result["version"]["provenance"]["verification"] == "verified_snapshot"
    assert library.import_runtime_version(head["content_id"], body)["idempotent"]
    assert len(calls) == 2


def test_timeout_is_retained_as_incomplete_not_a_negative_match(library, monkeypatch):
    head, saved, event = setup(library)

    def timed_out(*args):
        raise TimeoutError("budget")

    monkeypatch.setattr(library.evaluator, "evaluate", timed_out)
    result = library.test_version(
        head["content_id"],
        {
            "request_id": "b" * 32,
            "reason": "bounded",
            "reference": reference(saved["version"]),
            "events": [event],
            "expected_matches": [],
        },
    )
    assert result["record"]["disposition"] == "timeout"


def test_git_fetch_checks_raw_bytes_and_disallows_arbitrary_hosts(library, monkeypatch):
    import hashlib
    from io import BytesIO

    mod = importlib.import_module(library.__module__.rsplit(".", 1)[0] + ".library_imports")
    raw = json.dumps(signal_rule()).encode()
    calls = []

    class Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, timeout))
            return BytesIO(raw)

    monkeypatch.setattr(mod, "build_opener", lambda *args: Opener())
    origin = {
        "kind": "git-import",
        "repository": "https://github.com/opencdr-io/opencdr-detection-rules",
        "commit": "a" * 40,
        "path": "rules/rule.json",
        "upstream_sha256": hashlib.sha256(raw).hexdigest(),
    }
    assert mod.fetch_git(origin) == signal_rule()
    assert calls[0][0].startswith(
        "https://raw.githubusercontent.com/opencdr-io/opencdr-detection-rules/" + "a" * 40 + "/"
    )
    with failure(library, "upstream_digest_mismatch"):
        mod.fetch_git({**origin, "upstream_sha256": "0" * 64})
    with failure(library, "requires_github"):
        mod.fetch_git({**origin, "repository": "https://169.254.169.254/latest"})
    assert len(calls) == 2


@pytest.mark.parametrize("cases", ["opencdr_fleet._contracts"], indirect=True)
def test_fleet_runtime_import_reads_only_verified_scoped_snapshot(library, monkeypatch):
    assert library.__module__.startswith("opencdr_fleet")
    import hashlib
    import time
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from opencdr_fleet._contracts.delegation import CURRENT
    from opencdr_fleet.library import runtime_source

    source = signal_rule()
    raw = json.dumps(source)
    generation = "d" * 32
    state = {
        "snapshot_generation": generation,
        "snapshot_registration_rev": 2,
        "configuration_verified_at": "2026-11-10T23:00:00+00:00",
    }
    store = MagicMock()
    store.get_agent.return_value = {"rev": 2}
    store.view_status.return_value = {"configuration_stale": False, "observation": state}
    store.get_status.return_value = state

    def read(**kwargs):
        if kwargs["Key"]["sk"].startswith("META#"):
            return {
                "Item": {
                    "parts": 1,
                    "expires_at": int(time.time()) + 60,
                    "sha256": hashlib.sha256(raw.encode()).hexdigest(),
                }
            }
        return {"Item": {"payload": raw}}

    store.cache.get_item.side_effect = read
    head = {"kind": "signal", "runtime_id": "console_login"}
    token = CURRENT.set(SimpleNamespace(agents={"core-a"}))
    try:
        assert runtime_source(store, head, "core-a", generation)["document"] == source
        with failure(library, "forbidden"):
            runtime_source(store, head, "core-b", generation)
        store.view_status.return_value = {"configuration_stale": True, "observation": state}
        with failure(library, "snapshot_stale"):
            runtime_source(store, head, "core-a", generation)
    finally:
        CURRENT.reset(token)


@pytest.mark.parametrize("cases", ["src.management"], indirect=True)
def test_core_runtime_import_requires_local_owner_and_exact_revision(library, monkeypatch):
    assert library.__module__.startswith("src.")
    from unittest.mock import MagicMock

    from src.handlers import api
    from src.handlers.library import runtime_source

    monkeypatch.setenv("OPENCDR_ACCOUNT_ID", "111111111111")
    monkeypatch.setenv("OPENCDR_HOME_REGION", "us-east-1")
    monkeypatch.setenv("STAGE", "test")
    source = {**signal_rule(), "rev": 3}
    table = MagicMock()
    table.get_item.return_value = {"Item": source}
    monkeypatch.setattr(api, "detection_rules_table", table)
    head = {"kind": "signal", "runtime_id": "console_login"}
    owner = "111111111111:us-east-1:test"
    assert runtime_source(head, owner, "3")["document"] == source
    assert table.get_item.call_args.kwargs["ConsistentRead"]
    with failure(library, "source_changed"):
        runtime_source(head, owner, "2")
    with failure(library, "forbidden"):
        runtime_source(head, "another-owner", "3")


def test_native_correlation_match_loads_execution_policy_in_both_packages(library):
    setup(library)
    head = create(library, "native_correlation", "correlation", 100)
    document = {
        "rule_id": head["runtime_id"],
        "rule_kind": "correlation",
        "description": "Native closure",
        "enabled": False,
        "notify": False,
        "severity": "LOW",
        "response_module": "",
        "group_by": "actor.user_name",
        "threshold": 2,
        "time_window_seconds": 300,
        "signal_conditions": [{"field": "activity_name", "op": "equals", "value": "AssumeRole"}],
    }
    saved = library.save_version(head["content_id"], version_body(head, 101, document=document))
    events = [
        {
            "event_id": str(i),
            "timestamp": f"2026-11-11T00:00:0{i}+00:00",
            "activity_name": "AssumeRole",
            "actor": {"user_name": "fixture"},
        }
        for i in range(2)
    ]
    test = library.test_version(
        head["content_id"],
        {
            "request_id": "9" * 32,
            "reason": "Exercise lazy native dependency",
            "reference": reference(saved["version"]),
            "events": events,
            "expected_matches": [1],
        },
    )
    assert test["record"]["disposition"] == "passed"
    artifact = library.quality_read("TEST#" + head["content_id"], test["record"]["test_id"])[
        "artifact"
    ]
    assert {"execution_policy", "ingestion"} <= set(artifact["evaluator"]["sources"])
