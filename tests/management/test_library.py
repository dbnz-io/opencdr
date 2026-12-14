import importlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from tests.management.test_cases import cases as case_fixture

cases = case_fixture


@pytest.fixture
def library(cases):
    module = importlib.import_module(cases.__module__.rsplit(".", 1)[0] + ".library_store")
    return module.Library(cases.client, cases.table, cases.s3, cases.bucket, cases.actor)


def create(library, name="rule", kind="signal", number=1):
    return library.create(
        {
            "request_id": f"{number:032x}",
            "reason": "Save authoring draft",
            "kind": kind,
            "runtime_id": name,
            "title": name,
            "description": "",
        }
    )["item"]


def version_body(head, number=10, **fields):
    payload = (
        {"list_id": head["runtime_id"], "matcher": "exact", "values": ["a"]}
        if head["kind"] == "list"
        else {
            "rule_id": head["runtime_id"],
            "rule_kind": head["kind"],
            "conditions": [],
            "response_module": "disable_user",
        }
    )
    return {
        "expected_rev": int(head["rev"]),
        "request_id": f"{number:032x}",
        "reason": "Reviewed authored content",
        "document": payload,
        "dependencies": [],
        "provenance": {"kind": "authored"},
        **fields,
    }


def reference(row):
    return {k: row[k] for k in ("content_id", "version", "artifact_sha256")}


def failure(library, code):
    return pytest.raises(importlib.import_module(library.__module__).LibraryError, match=code)


def test_versions_are_immutable_audited_and_never_claim_runtime_validation(library):
    head = create(library)
    body = version_body(head)
    saved = library.save_version(head["content_id"], body)
    assert saved["item"]["rev"] == 2 and saved["version"]["validation_state"] == "not_run"
    assert library.save_version(head["content_id"], body) == {**saved, "idempotent": True}
    changed = {**body, "document": {**body["document"], "conditions": [{"field": "x"}]}}
    with failure(library, "request_conflict"):
        library.save_version(head["content_id"], changed)
    next_version = library.save_version(
        head["content_id"], version_body(saved["item"], 11, document=changed["document"])
    )
    old = library.version(head["content_id"], 1)
    assert library.artifact(old)["document"] == body["document"]
    assert (
        next_version["version"]["version"] == 2
        and next_version["version"]["artifact_sha256"] != old["artifact_sha256"]
    )
    audit = library.listing("AUDIT#" + head["content_id"], {}, numeric=True)["items"]
    assert [event["kind"] for event in audit] == ["created", "version_saved", "version_saved"]
    assert all(event["actor"] == library.actor for event in audit)
    assert (
        library.artifact(old)["document"]["response_module"] == "disable_user"
    )  # Saved, never dispatched.
    assert all(
        "expires_at" not in row for row in library.client.scan(TableName=library.table)["Items"]
    )


def test_published_schema_validates_records_and_rejects_activation_claims(library):
    from src.management.detection_query import canonical

    schema = json.loads(
        (
            Path(__file__).resolve().parents[2] / "management/schemas/content-library.schema.json"
        ).read_text()
    )
    validator = Draft202012Validator(schema)
    head = create(library)
    saved = library.save_version(head["content_id"], version_body(head))
    frozen = library.freeze(
        {
            "request_id": "f" * 32,
            "reason": "freeze",
            "title": "Draft",
            "description": "",
            "items": [reference(saved["version"])],
        }
    )
    for row in [
        head,
        saved["item"],
        saved["version"],
        library.artifact(library.version(head["content_id"], 1)),
        frozen["release"],
        library.artifact(library.required("RELEASE", frozen["release"]["release_id"])),
    ]:
        validator.validate(json.loads(canonical(row)))
    assert not validator.is_valid({**saved["version"], "validation_state": "passed"})
    assert not validator.is_valid({**frozen["release"], "deployment_state": "active"})


def test_unique_runtime_identity_and_archive_preserve_old_versions(library):
    head = create(library)
    saved = library.save_version(head["content_id"], version_body(head))
    with failure(library, "identity_conflict"):
        create(library, number=2)
    body = {
        "expected_rev": 2,
        "request_id": "c" * 32,
        "reason": "Retire authoring item",
        "title": "Retired",
        "description": "",
        "archived": True,
    }
    updated = library.update(head["content_id"], body)["item"]
    assert library.artifact(library.version(head["content_id"], 1))["document"]["rule_id"] == "rule"
    with failure(library, "archived"):
        library.save_version(head["content_id"], version_body(updated, 12))
    assert saved["version"]["version"] == 1
    with failure(library, "revision_conflict"):
        library.update(head["content_id"], {**body, "request_id": "d" * 32})


def test_dependency_closure_is_pinned_and_frozen_after_future_edits(library):
    lst = create(library, "allowed", "list")
    one = library.save_version(lst["content_id"], version_body(lst))
    rule = create(library, number=2)
    rule_version = library.save_version(
        rule["content_id"], version_body(rule, 11, dependencies=[reference(one["version"])])
    )
    body = {
        "request_id": "c" * 32,
        "reason": "Freeze draft",
        "title": "Candidate",
        "description": "",
        "items": [reference(rule_version["version"])],
    }
    frozen = library.freeze(body)
    release = library.required("RELEASE", frozen["release"]["release_id"])
    manifest = library.artifact(release)
    assert (
        len(manifest["items"]) == 2
        and manifest["validation_state"] == "not_run"
        and manifest["deployment_state"] == "not_requested"
    )
    library.save_version(
        lst["content_id"],
        version_body(one["item"], 12, document={"list_id": "allowed", "values": ["changed"]}),
    )
    assert library.artifact(release) == manifest
    assert library.freeze(body)["idempotent"]


def test_conflicting_dependency_versions_and_missing_pins_block_freeze(library):
    lst = create(library, "allowed", "list")
    one = library.save_version(lst["content_id"], version_body(lst))
    two = library.save_version(lst["content_id"], version_body(one["item"], 11))
    rule = create(library, number=2)
    saved = library.save_version(
        rule["content_id"], version_body(rule, 12, dependencies=[reference(one["version"])])
    )
    body = {
        "request_id": "f" * 32,
        "reason": "Freeze",
        "title": "Candidate",
        "description": "",
        "items": [reference(saved["version"]), reference(two["version"])],
    }
    with failure(library, "version_conflict"):
        library.freeze(body)
    bad = {**reference(one["version"]), "artifact_sha256": "0" * 64}
    with failure(library, "digest_mismatch"):
        library.save_version(
            rule["content_id"], version_body(saved["item"], 13, dependencies=[bad])
        )


def test_artifact_corruption_is_never_silently_returned_or_overwritten(library):
    head = create(library)
    saved = library.save_version(head["content_id"], version_body(head))
    row = library.version(head["content_id"], 1)
    library.s3.put_object(Bucket=library.bucket, Key=row["artifact_key"], Body=b'{"tampered":true}')
    with failure(library, "integrity_failure"):
        library.artifact(row)
    with failure(library, "integrity_failure"):
        library.freeze(
            {
                "request_id": "e" * 32,
                "reason": "Freeze",
                "title": "Candidate",
                "description": "",
                "items": [reference(saved["version"])],
            }
        )
    library.s3.delete_object(Bucket=library.bucket, Key=row["artifact_key"])
    with failure(library, "artifact_unavailable"):
        library.artifact(row)


def test_revision_race_commits_only_one_version_and_receipt(library, monkeypatch):
    head = create(library)
    original = library.transact
    other = type(library)(library.client, library.table, library.s3, library.bucket, library.actor)

    def race(writes):
        other.save_version(head["content_id"], version_body(head, 11))
        return original(writes)

    monkeypatch.setattr(library, "transact", race)
    with failure(library, "revision_or_identity_conflict"):
        library.save_version(head["content_id"], version_body(head))
    assert library.item(head["content_id"])["latest_version"] == 1
    assert len(library.listing("VERSION#" + head["content_id"], {}, numeric=True)["items"]) == 1
    assert library.receipt("version:" + head["content_id"], version_body(head)) is None


def test_import_provenance_is_declared_not_forged_verification(library):
    head = create(library)
    provenance = {
        "kind": "git-import",
        "repository": "https://github.com/example/rules",
        "commit": "a" * 40,
        "path": "rules/test.json",
        "upstream_sha256": "b" * 64,
    }
    body = version_body(head, provenance=provenance)
    saved = library.save_version(head["content_id"], body)["version"]
    assert saved["provenance"]["verification"] == "caller_declared"
    for delta in [
        {"verification": "verified"},
        {"commit": "main"},
        {"repository": "https://user:secret@example.test/rules"},
        {"path": "../secret"},
    ]:
        with failure(library, "library"):
            library.save_version(
                head["content_id"],
                version_body({**head, "rev": 2}, 11, provenance={**provenance, **delta}),
            )


def test_pagination_and_body_bounds_preserve_only_public_metadata(library):
    head = create(library)
    library.save_version(head["content_id"], version_body(head))
    library.save_version(head["content_id"], version_body({**head, "rev": 2}, 11))
    page = library.listing("VERSION#" + head["content_id"], {"limit": "1"}, numeric=True)
    assert page["next_after"] == "1" and "artifact_key" not in page["items"][0]
    assert "document" not in page["items"][0]
    assert (
        library.listing("VERSION#" + head["content_id"], {"after": "1"}, numeric=True)["items"][0][
            "version"
        ]
        == 2
    )
    with failure(library, "document_too_large"):
        library.save_version(
            head["content_id"],
            version_body(
                {**head, "rev": 3},
                12,
                document={"rule_id": "rule", "rule_kind": "signal", "description": "x" * 66000},
            ),
        )
    with failure(library, "invalid_library_request"):
        library.create({"actor": "forged"})
    with failure(library, "operational_metadata"):
        library.save_version(
            head["content_id"],
            version_body(
                {**head, "rev": 3},
                13,
                document={"rule_id": "rule", "rule_kind": "signal", "case_id": "private"},
            ),
        )
