"""Integrity and native validation of the embedded reviewed detection packages."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from src.domain.response_actions import ALLOWED_RESPONSE_MODULES
from src.domain.rule_schema import (
    LIST_CONDITION_OPS,
    iter_rule_conditions,
    validate_rule_document,
)
from src.management.case_store import digest

ROOT = Path(__file__).parents[2]
ARTIFACT = ROOT / "src/domain/detection_packages.json"
SPEC = importlib.util.spec_from_file_location(
    "package_exporter", ROOT / "scripts/export_detection_packages.py"
)
EXPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORTER)


@pytest.fixture(scope="module")
def bundle():
    return json.loads(ARTIFACT.read_text())


def test_embedded_packages_have_exact_content_pins_and_native_compatible_rules(bundle):
    assert bundle["schema"] == EXPORTER.SCHEMA
    assert bundle["catalog"]["release_id"] == EXPORTER.RELEASE_ID
    assert bundle["catalog"]["metadata_commit"] == EXPORTER.METADATA_COMMIT
    assert bundle["catalog"]["source_commit"] == EXPORTER.SOURCE_COMMIT
    assert bundle["catalog"]["minimum_rule_contract"] == "3.2.0"
    assert bundle["sha256"] == digest({k: v for k, v in bundle.items() if k != "sha256"})
    assert len(bundle["rules"]) == 26
    for entry in bundle["rules"]:
        raw = entry["source_json"].encode()
        original = json.loads(raw)
        document = dict(original)
        document.pop("created_by", None)
        validate_rule_document(document)
        assert hashlib.sha256(raw).hexdigest() == entry["source_sha256"]
        assert digest(document) == entry["native_document_sha256"]
        assert document == entry["document"]
        assert document["rule_id"] == entry["rule_id"]
        assert document["version"] == entry["source_version"]
        assert document["rule_kind"] == "signal" and document["enabled"] is True
        assert isinstance(document["notify"], bool)
        assert not document.get("response_module") and not document.get("response_actions")
        assert not any(c.get("op") in LIST_CONDITION_OPS for c in iter_rule_conditions(document))
        assert Path(entry["path"]).parts[0] in {"cloudtrail", "guardduty"}


def test_projection_removes_only_root_created_by_and_keeps_original_source(bundle):
    for entry in bundle["rules"]:
        release, review = _pin(entry)
        raw = entry["source_json"].encode()
        original = json.loads(raw)
        result = EXPORTER.native_rule(release, raw, review)
        expected = copy.deepcopy(original)
        expected.pop("created_by", None)
        assert result["source_json"].encode() == raw
        assert result["document"] == expected
        assert set(original) - set(result["document"]) <= {"created_by"}
        for key in ("enabled", "notify", "conditions", "response_actions", "response_module"):
            assert result["document"].get(key) == original.get(key)
    nested = {"created_by": "source-author", "nested": {"created_by": "retain", "rev": 7}}
    assert EXPORTER.native_document(json.dumps(nested)) == {"nested": nested["nested"]}


@pytest.mark.parametrize("field", ["rev", "timestamp", "updated_by", "updated_at"])
def test_projection_rejects_other_root_audit_fields(bundle, field):
    entry = copy.deepcopy(bundle["rules"][0])
    release, review = _pin(entry)
    document = json.loads(entry["source_json"])
    document[field] = 1 if field == "rev" else "forged-audit"
    raw = json.dumps(document).encode()
    release["sha256"] = review["source_sha256"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        EXPORTER.native_rule(release, raw, review)


def test_profiles_are_cumulative_and_bind_rules_effects_and_requirements(bundle):
    profiles = {p["id"]: p for p in bundle["profiles"]}
    assert {name: p["rule_count"] for name, p in profiles.items()} == EXPORTER.PROFILES
    rows = {r["rule_id"]: r for r in bundle["rules"]}
    assert len(rows) == 26
    previous = set()
    for name in EXPORTER.PROFILES:
        profile = profiles[name]
        selected = profile["rule_ids"]
        assert selected == sorted(set(selected))
        assert previous <= set(selected)
        previous = set(selected)
        assert profile["sha256"] == digest({k: v for k, v in profile.items() if k != "sha256"})
        assert {r["rule_id"] for r in profile["telemetry_requirements"]} == set(selected)
        assert profile["program_pins"]
        for pin in profile["rule_pins"]:
            assert pin["source_sha256"] == rows[pin["rule_id"]]["source_sha256"]
            assert pin["source_version"] == rows[pin["rule_id"]]["source_version"]
            assert pin["native_document_sha256"] == rows[pin["rule_id"]]["native_document_sha256"]
    assert previous == set(rows)
    assert not (
        {"008", "019", "020", "021", "022", "023", "029", "030", "032"} & {r[:3] for r in rows}
    )


def _pin(entry):
    document = entry["document"]
    release = {
        "id": entry["rule_id"],
        "kind": "signal",
        "scope": "default",
        "quality_status": "validated-content",
        "response_review_required": False,
        "dependency_review": {"references": [], "dynamic_signal_selection": []},
        "source_enabled": True,
        "source_notify": document["notify"],
        "path": entry["path"],
        "sha256": entry["source_sha256"],
        "version": entry["source_version"],
        "tags": document.get("tags"),
    }
    review = {
        "rule_id": release["id"],
        "assessment_complete": True,
        "quality_status": "validated-content",
        "version": release["version"],
        "source_path": release["path"],
        "source_sha256": release["sha256"],
    }
    return release, review


@pytest.mark.parametrize(
    "fault", ["raw", "identity", "quality", "notification", "dependency", "response"]
)
def test_export_refuses_content_drift_and_effect_or_dependency_expansion(bundle, fault):
    entry = copy.deepcopy(bundle["rules"][0])
    release, review = _pin(entry)
    raw = entry["source_json"].encode()
    if fault == "raw":
        raw += b" "
    elif fault == "identity":
        release["version"] += 1
    elif fault == "quality":
        review["assessment_complete"] = False
    elif fault == "notification":
        release["source_notify"] = not release["source_notify"]
    elif fault == "dependency":
        release["dependency_review"]["references"] = [
            {"kind": "list", "runtime_id": "customer-list"}
        ]
    else:
        document = entry["document"]
        document["response_module"] = min(ALLOWED_RESPONSE_MODULES)
        validate_rule_document(document)
        raw = json.dumps(document).encode()
        release["sha256"] = review["source_sha256"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        EXPORTER.native_rule(release, raw, review)


@pytest.mark.parametrize("raw", ['{"a":1,"a":2}', '{"value":NaN}', '{"value":Infinity}'])
def test_catalog_decoder_rejects_ambiguous_or_nonfinite_json(raw):
    with pytest.raises(ValueError):
        EXPORTER.decode(raw)


def test_check_mode_never_changes_output(tmp_path):
    output = tmp_path / "packages.json"
    output.write_bytes(b"prior")
    EXPORTER.write_output(output, b"prior", check=True)
    with pytest.raises(ValueError, match="stale"):
        EXPORTER.write_output(output, b"new", check=True)
    assert output.read_bytes() == b"prior"
    missing = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="stale"):
        EXPORTER.write_output(missing, b"new", check=True)
    assert not missing.exists()


def test_committed_package_file_matches_canonical_export_bytes(bundle):
    assert EXPORTER.encoded(bundle) == ARTIFACT.read_bytes()


def test_native_digest_matches_core_for_unicode_and_integer_floats():
    value = {"label": "例え", "threshold": 1.0, "nested": [2.0, {"x": "é"}]}
    assert EXPORTER.digest(value) == digest(value)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/tmp/rule.json",
        "../rule.json",
        "cloudtrail/../rule.json",
        "cloudtrail\\rule.json",
        "cloudtrail/rule.txt",
    ],
)
def test_git_reader_rejects_unsafe_paths_without_invoking_git(tmp_path, monkeypatch, path):
    source = EXPORTER.GitCatalog(tmp_path)

    def unexpected(*_):
        pytest.fail("Unsafe path reached Git")

    monkeypatch.setattr(source, "git", unexpected)
    with pytest.raises(ValueError, match="Unsafe"):
        source.blob(EXPORTER.SOURCE_COMMIT, path)


@pytest.mark.parametrize("mode", [b"120000", b"100755", b"040000"])
def test_git_reader_refuses_nonregular_or_executable_objects(tmp_path, monkeypatch, mode):
    source = EXPORTER.GitCatalog(tmp_path)

    def listing(*arguments):
        assert arguments[0] == "ls-tree"
        return mode + b" blob " + b"a" * 40 + b"\tcloudtrail/rule.json\0"

    monkeypatch.setattr(source, "git", listing)
    with pytest.raises(ValueError, match="regular"):
        source.blob(EXPORTER.SOURCE_COMMIT, "cloudtrail/rule.json")


def test_git_reader_disables_replacements_and_ambient_git_overrides(tmp_path, monkeypatch):
    source = EXPORTER.GitCatalog(tmp_path)
    monkeypatch.setenv("GIT_DIR", "/unrelated/repository")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.worktree")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "/unrelated/worktree")

    def execute(command, *, env, stderr):
        assert command[:4] == ["git", "--no-replace-objects", "-C", str(tmp_path)]
        assert not any(key.startswith("GIT_") for key in env)
        return b"read-only-result"

    monkeypatch.setattr(EXPORTER.subprocess, "check_output", execute)
    assert source.git("rev-parse", "HEAD") == b"read-only-result"


def test_check_mode_refuses_symlink_without_changing_destination(tmp_path):
    destination = tmp_path / "original.json"
    destination.write_bytes(b"original")
    link = tmp_path / "packages.json"
    link.symlink_to(destination)
    with pytest.raises(ValueError, match="symlink"):
        EXPORTER.write_output(link, b"new", check=True)
    assert destination.read_bytes() == b"original"
