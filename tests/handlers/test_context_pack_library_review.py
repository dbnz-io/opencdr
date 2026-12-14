"""Test authored context through native Library and review with offline synthetic events.

Core CI uses a self-contained synthetic package with fictional accounts and
resources. Set OPENCDR_CONTEXT_PACK_ROOT to also test the reviewed catalog pack
with its own materializer. Both exercise actual Core handlers and Moto stores.
"""

import importlib.util
import itertools
import json
import os
import time
from datetime import date
from pathlib import Path

import pytest
from botocore.client import BaseClient

from src.domain.rule_schema import LIST_CONDITION_OPS, iter_rule_conditions
from src.handlers import api
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_reviewed_mutations import case_api as case_api
from tests.handlers.test_reviewed_mutations import journal as journal
from tests.handlers.test_reviewed_mutations import runtime as runtime

CONTEXT_PACKAGE_FIXTURES = [pytest.param(None, id="synthetic")]
if materializer_root := os.environ.get("OPENCDR_CONTEXT_PACK_ROOT"):
    CONTEXT_PACKAGE_FIXTURES.append(pytest.param(Path(materializer_root), id="materializer"))


@pytest.fixture(params=CONTEXT_PACKAGE_FIXTURES)
def context_package(request, tmp_path):
    if request.param is None:
        fixture = Path(__file__).with_name("fixtures") / "context_package.synthetic.json"
        package = json.loads(fixture.read_text())
        return package, "fixture_context_ec2"

    context_pack_root = request.param.resolve()
    materializer_path = context_pack_root / "materialize.py"
    assert materializer_path.is_file(), "OPENCDR_CONTEXT_PACK_ROOT must name a Context pack"
    module_spec = importlib.util.spec_from_file_location(
        "native_context_pack_materializer", materializer_path
    )
    materializer = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(materializer)
    inventory = json.loads(
        (context_pack_root / "examples/context-inventory.synthetic.json").read_text()
    )
    old_account = inventory["account_id"]
    # Adapt synthetic account ownership to this fixture's actual native owner;
    # never rewrite any of the five source rule documents.
    inventory = json.loads(json.dumps(inventory).replace(old_account, DEPLOYMENT["account_id"]))
    inventory_path = tmp_path / "context-inventory.synthetic.json"
    inventory_path.write_text(json.dumps(inventory))
    files = materializer.build_pack(inventory_path, fixture=True, today=date(2026, 12, 5))
    fixtures = json.loads(
        (context_pack_root / "fixtures/cloudtrail-context.json")
        .read_text()
        .replace(old_account, DEPLOYMENT["account_id"])
    )
    lists, rules = [], []
    for name, raw in files.items():
        if name.startswith("lists/"):
            lists.append(json.loads(raw))
        elif name.startswith("cloudtrail/"):
            assert raw == (context_pack_root / name).read_bytes()
            rules.append(json.loads(raw))

    return (
        {"lists": lists, "rules": rules, "events": fixtures},
        "aws_context_critical_ec2_stop_or_termination_requested",
    )


def test_materialized_context_uses_native_library_quality_and_exact_review(
    runtime, monkeypatch, context_package
):
    package, unknown_rule_id = context_package
    lists = {row["list_id"]: row for row in package["lists"]}
    rules = {row["rule_id"]: row for row in package["rules"]}
    fixtures = package["events"]
    assert len(lists) == len(package["lists"]) == 7
    assert len(rules) == len(package["rules"]) == 5
    assert len(fixtures) == 23
    assert unknown_rule_id in rules
    assert {rule_id for row in fixtures for rule_id in row["expected_rule_ids"]} == set(rules)

    monkeypatch.setenv("LIBRARY_TABLE_NAME", "cases")
    monkeypatch.setenv("LIBRARY_BUCKET", "case-evidence")
    numbers = itertools.count(1000)

    def command(**values):
        return {
            "request_id": f"{next(numbers):032x}",
            "reason": "Native authored context fixture",
            **values,
        }

    def ok(method, path, body=None, tier="operator"):
        code, result = runtime(tier, method, path, body)
        assert code == 200, result
        return result

    def ref(version):
        return {key: version[key] for key in ("content_id", "version", "artifact_sha256")}

    def save(document, kind, dependencies):
        identity = document["list_id" if kind == "list" else "rule_id"]
        head = ok(
            "POST",
            "/library/items",
            command(
                kind=kind,
                runtime_id=identity,
                title=identity,
                description="Native pack integration fixture",
            ),
        )["item"]
        body = command(
            expected_rev=head["rev"],
            document=document,
            dependencies=dependencies,
            provenance={"kind": "authored"},
        )
        saved = ok("POST", f"/library/items/{head['content_id']}/versions", body)
        assert saved["version"]["validation_state"] == "not_run"
        retained = ok(
            "GET", f"/library/items/{head['content_id']}/versions/1/artifact", tier="observer"
        )
        assert retained["artifact"]["document"] == document
        assert retained["artifact"]["provenance"] == {
            "kind": "authored",
            "verification": "caller_declared",
        }
        return saved["version"]

    list_versions = {
        identity: save(document, "list", []) for identity, document in sorted(lists.items())
    }
    rule_versions = {}
    for identity, document in sorted(rules.items()):
        dependencies = sorted(
            {
                condition["list_id"]
                for condition in iter_rule_conditions(document)
                if condition["op"] in LIST_CONDITION_OPS
            }
        )
        rule_versions[identity] = save(
            document, "signal", [ref(list_versions[name]) for name in dependencies]
        )

    # Preserve every realistic positive/negative fixture, including unknown
    # collection semantics. Unknown is not a benign no-match or passing test.
    unknown_names = {"ec2-malformed-collection"}
    unknown_indices = {index for index, row in enumerate(fixtures) if row["case"] in unknown_names}
    assert len(unknown_indices) == 1
    events = [row["event"] for row in fixtures]
    for identity, version in rule_versions.items():
        body = command(
            reference=ref(version),
            events=events,
            expected_matches=[
                index for index, row in enumerate(fixtures) if identity in row["expected_rule_ids"]
            ],
        )
        tested = ok("POST", f"/library/items/{version['content_id']}/tests", body)
        evidence = ok(
            "GET",
            f"/library/items/{version['content_id']}/tests/{tested['record']['test_id']}",
            tier="observer",
        )
        assert evidence["artifact"]["operational_effects"] is False
        assert evidence["artifact"]["fixture"]["events"] == events
        if identity == unknown_rule_id:
            assert tested["record"]["disposition"] == "failed"
            unknown = {
                row["event_index"]
                for row in evidence["artifact"]["result"]["condition_evidence"]
                if row.get("rule_outcome") == "unknown"
            }
            assert unknown == unknown_indices
        else:
            assert tested["record"]["disposition"] == "passed"

    known = [row for index, row in enumerate(fixtures) if index not in unknown_indices]
    for identity, version in rule_versions.items():
        tested = ok(
            "POST",
            f"/library/items/{version['content_id']}/tests",
            command(
                reference=ref(version),
                events=[row["event"] for row in known],
                expected_matches=[
                    index for index, row in enumerate(known) if identity in row["expected_rule_ids"]
                ],
            ),
        )
        assert tested["record"]["disposition"] == "passed"

    frozen = ok(
        "POST",
        "/library/releases",
        command(
            title="Native context fixture",
            description="Authored; no Git provenance claim",
            items=[ref(version) for version in rule_versions.values()],
        ),
    )["release"]
    frozen_content = ok(
        "GET", f"/library/releases/{frozen['release_id']}/artifact", tier="observer"
    )["manifest"]
    assert len(frozen_content["roots"]) == 5 and len(frozen_content["items"]) == 12
    frozen_refs = {
        (row["content_id"], int(row["version"]), row["artifact_sha256"])
        for row in frozen_content["items"]
    }
    assert frozen_refs == {
        (row["content_id"], int(row["version"]), row["artifact_sha256"])
        for row in [*list_versions.values(), *rule_versions.values()]
    }
    record = ok(
        "POST",
        f"/library/releases/{frozen['release_id']}/compilations",
        command(
            artifact_sha256=frozen["artifact_sha256"],
        ),
    )["record"]
    compiled = ok(
        "GET",
        f"/library/releases/{frozen['release_id']}/compilations/{record['compilation_id']}",
        tier="observer",
    )["artifact"]
    assert compiled["valid"] and compiled["rule_manifest"]["contract_version"] == "3.2.0"
    assert len(compiled["rule_manifest"]["rules"]) == 5 and len(compiled["lists"]) == 7
    assert compiled["runtime_state"] == {"desired": None, "stored": None, "active": None}
    assert compiled["deployment_state"] == "not_requested"
    changes = [
        {
            "resource": "list",
            "id": row["list_id"],
            "action": "put",
            "expected_rev": 0,
            "document": {key: value for key, value in row.items() if key != "list_id"},
        }
        for row in compiled["lists"]
    ] + [
        {
            "resource": "rule",
            "id": row["rule_id"],
            "rule_kind": row["rule_kind"],
            "action": "put",
            "expected_rev": 0,
            "document": row,
        }
        for row in compiled["rule_manifest"]["rules"]
    ]
    operation = {"kind": "package.apply", "changes": changes}
    original_call = BaseClient._make_api_call

    def only_reads(client, name, values):
        assert name not in {
            "PutItem",
            "UpdateItem",
            "DeleteItem",
            "TransactWriteItems",
            "PutObject",
            "SendMessage",
            "Publish",
            "Invoke",
        }
        return original_call(client, name, values)

    with monkeypatch.context() as preview_only:
        preview_only.setattr(BaseClient, "_make_api_call", only_reads)
        proof = ok("POST", "/reviews/preflight", {"operation": operation})
    assert proof["report_only"] is True and proof["complete"] is True
    assert proof["required_access"] == "operator" and proof["response_required"] is False
    revisions = proof["plan"]["targets"][0]["expected_revisions"]
    assert len(revisions) >= 12 and all(value == 0 for value in revisions.values())
    proposed = ok(
        "POST",
        "/reviews",
        command(
            operation=operation,
            preflight=proof,
            expires_at=int(time.time()) + 900,
        ),
    )
    assert proposed["review"]["state"] == "pending"
    # A review proposal is not permission to apply it and changes no runtime
    # rule/list. Library test and compilation records remain separate evidence.
    assert not [
        row
        for row in api.detection_rules_table.scan()["Items"]
        if row["rule_kind"] in {"signal", "correlation"}
    ]
    assert api.detection_lists_table.scan()["Items"] == []
