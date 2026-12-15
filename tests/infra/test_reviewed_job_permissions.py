"""Workers may update only their receipt partitions, never review or routing grants."""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def template(root):
    return yaml.load((root / "serverless.yml").read_text(), Loader=yaml.BaseLoader)


def case_writes(statements):
    return [
        s
        for s in statements
        if s.get("Resource") == "CaseTable.Arn"
        and any(
            a in {"dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"}
            for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])
        )
    ]


def prefixes(statement):
    return set(
        statement.get("Condition", {})
        .get("ForAllValues:StringLike", {})
        .get("dynamodb:LeadingKeys", [])
    )


def test_workers_cannot_modify_review_policy_grants_or_routing():
    t = template(ROOT)
    rollback = t["functions"]["rollbackHandler"]["iamRoleStatements"]
    ingestion = t["resources"]["Resources"]["IngestionWorkerRole"]["Properties"]["Policies"]
    ingestion = [s for p in ingestion for s in p["PolicyDocument"]["Statement"]]
    for statements in [rollback, ingestion]:
        writes = case_writes(statements)
        assert writes
        for statement in writes:
            if "dynamodb:UpdateItem" in statement["Action"]:
                assert prefixes(statement) == {"REVIEW_EXECUTION#*"}
            assert prefixes(statement) and prefixes(statement) <= {
                "REVIEW_EXECUTION#*",
                "REPLAY_EFFECT#*",
                "OUTCOME#*",
                "OUTCOME_EVENT#*",
                "EFFECT#*",
            }


def test_management_writers_can_commit_receipts_and_pinned_activation():
    for root in [ROOT, ROOT.parent / "opencdr-fleet-manager"]:
        t = template(root)
        for name in ["managementOperator", "managementResponder", "managementAdministrator"]:
            writes = case_writes(t["functions"][name]["iamRoleStatements"])
            allowed = set().union(*(prefixes(s) for s in writes))
            assert {"REVIEW_EXECUTION#*", "ROUTING#*", "ROUTING_ACTIVATION#*"} <= allowed, (
                root,
                name,
            )


def test_job_and_group_contracts_match_packaged_core_schema():
    core = yaml.safe_load((ROOT / "openapi.yml").read_text())
    assert json.loads((ROOT / "src/openapi/swagger.json").read_text()) == core
    assert "202" in core["paths"]["/reviews/{approval_id}/execute"]["post"]["responses"]
    for route in ["activate", "activation", "cancel"]:
        assert "/reviews/{approval_id}/" + route in core["paths"]
    fleet = yaml.safe_load((ROOT.parent / "opencdr-fleet-manager/openapi.yml").read_text())
    for path in [
        "/v1/groups",
        "/v1/groups/{group_id}",
        "/v1/groups/{group_id}/resolve",
        "/v1/reviews/{approval_id}/execute",
        "/v1/reviews/{approval_id}/activate",
    ]:
        assert path in fleet["paths"]


def test_only_core_administrator_can_write_package_setup_receipts():
    functions = template(ROOT)["functions"]
    writers = {
        name
        for name, config in functions.items()
        if any(
            "DETECTION_PACKAGE_SETUP#*" in prefixes(statement)
            for statement in case_writes(config.get("iamRoleStatements", []))
        )
    }
    assert writers == {"managementAdministrator"}
