"""Deployment and management-contract guards for OpenCDR Core."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]


class _Loader(yaml.SafeLoader):
    pass


def _intrinsic(loader, tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {tag_suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {tag_suffix: loader.construct_sequence(node)}
    return {tag_suffix: loader.construct_mapping(node)}


_Loader.add_multi_constructor("!", _intrinsic)


def _yaml(path: str) -> dict:
    return yaml.load((ROOT / path).read_text(), Loader=_Loader)


def test_release_manifest_matches_deployment_contract_versions():
    manifest = json.loads((ROOT / "management/release-manifest.json").read_text())
    schema = json.loads((ROOT / "management/schemas/release-manifest.schema.json").read_text())
    Draft202012Validator(schema).validate(manifest)
    serverless = _yaml("serverless.yml")
    defaults = serverless["params"]["default"]

    assert manifest["product"] == "OpenCDR Core"
    assert manifest["release_version"] == defaults["coreVersion"]
    assert manifest["management_contract_version"] == defaults["managementContractVersion"]
    assert re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", manifest["release_version"])

    for contract_path in manifest["contracts"].values():
        if contract_path.startswith("management/"):
            assert (ROOT / contract_path).is_file(), contract_path

    outputs = serverless["resources"]["Outputs"]
    assert outputs["CoreProduct"]["Value"] == "OpenCDR Core"
    assert "CoreVersion" in outputs
    assert "ManagementContractVersion" in outputs
    assert "CoreSecurityProfile" in outputs
    assert outputs["ArchiveEnabled"]["Value"] == "${param:archiveEnabled}"
    assert outputs["XRayEnabled"]["Value"] == "${param:xrayEnabled}"
    assert "CoreAccountId" in outputs
    assert "CoreHomeRegion" in outputs


def test_backfill_transaction_permissions_are_limited_to_administrator():
    functions = _yaml("serverless.yml")["functions"]
    for profile in ("Observer", "Operator", "Responder", "Administrator"):
        statements = functions["management" + profile]["iamRoleStatements"]
        source_guards = [s for s in statements if s["Resource"] == {"GetAtt": "SignalsTableV2.Arn"}]
        assert bool(source_guards) == (profile == "Administrator")
        if profile == "Administrator":
            assert source_guards == [
                {
                    "Effect": "Allow",
                    "Action": ["dynamodb:ConditionCheckItem", "dynamodb:DescribeTable"],
                    "Resource": {"GetAtt": "SignalsTableV2.Arn"},
                }
            ]
            feed = next(
                s
                for s in statements
                if s["Resource"] == {"GetAtt": "DetectionFeedTable.Arn"}
                and "dynamodb:PutItem" in s["Action"]
            )
            assert {
                "dynamodb:ConditionCheckItem",
                "dynamodb:DescribeTable",
                "dynamodb:Query",
                "dynamodb:UpdateItem",
            } <= set(feed["Action"])
    delivery = functions["managementDelivery"]["iamRoleStatements"]
    put = next(s for s in delivery if s["Action"] == "dynamodb:PutItem")
    assert put["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == [
        "consumer#*",
        "handoff#*",
        "detections",
    ]


def test_public_access_block_uses_iam_permissions_not_sdk_operation_names():
    role = _yaml("serverless.yml")["resources"]["Resources"]["OpencdrIrRole"]
    statements = role["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    actions = {action for row in statements for action in row["Action"]}
    # AWS's Get/Put/DeletePublicAccessBlock SDK operations map to these four
    # IAM permissions; delete uses the same IAM permission as put.
    assert {
        "s3:GetAccountPublicAccessBlock",
        "s3:PutAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "s3:PutBucketPublicAccessBlock",
    } <= actions
    assert not any(a.startswith("s3control:") for a in actions)
    assert not {"s3:GetPublicAccessBlock", "s3:DeletePublicAccessBlock"} & actions


def test_contract_schemas_are_versioned_json_schema_documents():
    for path in sorted((ROOT / "management/schemas").glob("*.schema.json")):
        schema = json.loads(path.read_text())
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        version = schema["$id"].rsplit("/", 1)[-1]
        assert version.count(".") == 2 and all(part.isdigit() for part in version.split("."))
        assert schema["type"] == "object"
        Draft202012Validator.check_schema(schema)


def test_detection_feed_has_atomic_writer_and_payload_permissions():
    config = _yaml("serverless.yml")
    table = config["resources"]["Resources"]["DetectionFeedTable"]["Properties"]
    assert table["KeySchema"] == [
        {"AttributeName": "pk", "KeyType": "HASH"},
        {"AttributeName": "sequence", "KeyType": "RANGE"},
    ]
    assert table["TimeToLiveSpecification"]["AttributeName"] == "expires_at"
    writer = config["functions"]["signalWriter"]["iamRoleStatements"]
    feed_grants = [
        statement
        for statement in writer
        if statement["Resource"] == {"GetAtt": "DetectionFeedTable.Arn"}
    ]
    assert set(feed_grants[0]["Action"]) == {
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DescribeTable",
        "dynamodb:Query",
    }
    for access in ["Observer", "Operator", "Responder", "Administrator"]:
        statements = config["functions"][f"management{access}"]["iamRoleStatements"]
        assert any(
            statement["Action"] == ["s3:GetObject"]
            and statement["Resource"] == {"Sub": "${IngestionBucket.Arn}/detection-feed/*"}
            for statement in statements
        )
    notifications = config["resources"]["Resources"]["IngestionBucket"]["Properties"][
        "NotificationConfiguration"
    ]
    assert notifications["QueueConfigurations"][0]["Filter"]["S3Key"]["Rules"] == [
        {"Name": "prefix", "Value": "ingest/"}
    ]


def test_delivery_iam_only_writes_receipts_handoffs_and_initial_feed_head():
    function = _yaml("serverless.yml")["functions"]["managementDelivery"]
    assert function["environment"]["OPENCDR_MANAGEMENT_ACCESS"] == "delivery"
    assert function["events"][0]["http"]["authorizer"] == "aws_iam"
    writes = [s for s in function["iamRoleStatements"] if "dynamodb:PutItem" in s["Action"]]
    assert len(writes) == 1
    assert writes[0]["Resource"] == {"GetAtt": "DetectionFeedTable.Arn"}
    assert writes[0]["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == [
        "consumer#*",
        "handoff#*",
        "detections",
    ]
    assert "dynamodb:DeleteItem" not in str(function["iamRoleStatements"])
    for name in (
        "managementDelivery",
        "managementObserver",
        "managementOperator",
        "managementResponder",
        "managementAdministrator",
    ):
        statements = _yaml("serverless.yml")["functions"][name]["iamRoleStatements"]
        assert any(
            "dynamodb:DescribeTable" in s["Action"]
            and s["Resource"] == {"GetAtt": "DetectionFeedTable.Arn"}
            for s in statements
        )

    checks = [
        s for s in function["iamRoleStatements"] if s["Action"] == "dynamodb:ConditionCheckItem"
    ]
    assert len(checks) == 1
    assert checks[0]["Resource"] == {"GetAtt": "DetectionFeedTable.Arn"}
    assert checks[0]["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == [
        "detections"
    ]


def test_management_polling_quota_and_flags_are_wired_to_api_status_environment():
    serverless = _yaml("serverless.yml")
    assert serverless["params"]["default"]["managementMonthlyRequestQuota"] == "10000"
    plan = serverless["provider"]["apiGateway"]["usagePlan"][0]["opencdrPlan"]
    assert plan["quota"]["limit"] == "${param:managementMonthlyRequestQuota}"
    environment = serverless["functions"]["api"]["environment"]
    assert (
        environment["OPENCDR_MANAGEMENT_MONTHLY_QUOTA"] == "${param:managementMonthlyRequestQuota}"
    )
    assert environment["OPENCDR_ARCHIVE_ENABLED"] == "${param:archiveEnabled}"
    assert environment["OPENCDR_XRAY_ENABLED"] == "${param:xrayEnabled}"


def test_management_contract_examples_validate():
    pairs = (
        ("configuration-bundle.schema.json", "configuration-bundle.example.json"),
        ("alert.schema.json", "alert.example.json"),
    )
    for schema_name, example_name in pairs:
        schema = json.loads((ROOT / "management/schemas" / schema_name).read_text())
        example = json.loads((ROOT / "management/examples" / example_name).read_text())
        Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(
            example
        )


def test_standalone_cloudformation_descriptions_fit_aws_limit():
    for path in (
        "region-forwarding/cross-region-forwarder.yaml",
        "org-forwarding/account-event-forwarder.yaml",
    ):
        description = _yaml(path)["Description"]
        assert len(description) <= 1024, f"{path} Description is {len(description)} characters"


def test_regional_collector_has_retry_dlq_and_scoped_queue_policy():
    resources = _yaml("region-forwarding/cross-region-forwarder.yaml")["Resources"]
    queue = resources["ForwardingDeadLetterQueue"]["Properties"]
    target = resources["ForwardingRule"]["Properties"]["Targets"][0]
    policy = resources["ForwardingDeadLetterQueuePolicy"]["Properties"]["PolicyDocument"][
        "Statement"
    ][0]

    assert queue["MessageRetentionPeriod"] == 1209600
    assert queue["SqsManagedSseEnabled"] is True
    assert target["RetryPolicy"] == {
        "MaximumEventAgeInSeconds": 86400,
        "MaximumRetryAttempts": 185,
    }
    assert "DeadLetterConfig" in target
    assert policy["Principal"] == {"Service": "events.amazonaws.com"}
    assert "aws:SourceArn" in policy["Condition"]["ArnEquals"]
    assert (
        resources["ForwardingFailedInvocationsAlarm"]["Properties"]["MetricName"]
        == "FailedInvocations"
    )
    assert (
        resources["ForwardingDeadLetterQueueAlarm"]["Properties"]["MetricName"]
        == "ApproximateNumberOfMessagesVisible"
    )


def test_regional_forwarder_role_trust_is_source_scoped():
    resources = _yaml("serverless.yml")["resources"]["Resources"]
    trust = resources["RegionForwarderRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][
        0
    ]
    condition = trust["Condition"]
    assert "aws:SourceAccount" in condition["StringEquals"]
    assert "aws:SourceArn" in condition["ArnLike"]


def test_forwarder_patterns_cover_the_home_processor_patterns():
    serverless = _yaml("serverless.yml")
    processor_patterns = [
        event["eventBridge"]["pattern"]
        for event in serverless["functions"]["processor"]["events"]
        if "eventBridge" in event
    ]
    # Compare whole clauses so source/type pairings and bounded detail filters survive forwarding.
    # The processor uses a separate GuardDuty finding rule, while the forwarders combine it
    # with the CloudTrail clauses on a single rule.
    expected_branches = sorted(
        json.dumps(branch, sort_keys=True)
        for pattern in processor_patterns
        for branch in pattern.get("$or", [pattern])
    )

    for path in (
        "region-forwarding/cross-region-forwarder.yaml",
        "org-forwarding/account-event-forwarder.yaml",
    ):
        pattern = _yaml(path)["Resources"]["ForwardingRule"]["Properties"]["EventPattern"]
        assert set(pattern) == {"$or"}
        assert sorted(json.dumps(branch, sort_keys=True) for branch in pattern["$or"]) == (
            expected_branches
        )


def test_triage_policy_has_only_handling_case_writes_and_local_query_hydration():
    config = _yaml("serverless.yml")
    role = config["functions"]["managementTriage"]
    assert role["environment"]["OPENCDR_MANAGEMENT_ACCESS"] == "triage"
    for statement in role["iamRoleStatements"]:
        actions = statement["Action"]
        actions = [actions] if isinstance(actions, str) else actions
        if "dynamodb:DeleteItem" in actions:
            assert statement["Resource"] == {"GetAtt": "CaseTable.Arn"}
            assert statement["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == [
                "LINK#*"
            ]
        assert "lambda:InvokeFunction" not in actions
        if "dynamodb:PutItem" in actions or "dynamodb:UpdateItem" in actions:
            keys = set(statement["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"])
            if statement["Resource"] == {"GetAtt": "CaseTable.Arn"}:
                assert actions == ["dynamodb:PutItem"]
                assert keys == {"CASE", "EXTENSION#*", "AUDIT#*", "REQUEST#*", "LINK#*"}
            else:
                assert statement["Resource"] == {"GetAtt": "DetectionFeedTable.Arn"}
                assert keys == {"handling#*", "handling-request#*", "identity#*", "detections"}
    for name in (
        "managementObserver",
        "managementTriage",
        "managementOperator",
        "managementResponder",
        "managementAdministrator",
    ):
        assert "dynamodb:BatchGetItem" in str(config["functions"][name]["iamRoleStatements"])


def test_shared_contract_inventory_matches_current_canonical_bytes():
    import hashlib

    pin = json.loads((ROOT / "management/shared-contracts.json").read_text())
    for key, expected in pin.items():
        if key == "evaluator_sources":
            for name, checksum in expected.items():
                assert (
                    hashlib.sha256((ROOT / "src/domain" / f"{name}.py").read_bytes()).hexdigest()
                    == checksum
                )
        elif key == "sha256" or key.endswith("_sha256"):
            name = {"sha256": "detection_query", "handling_sha256": "detection_handling"}.get(
                key, key.removesuffix("_sha256")
            )
            assert (
                hashlib.sha256((ROOT / "src/management" / f"{name}.py").read_bytes()).hexdigest()
                == expected
            )
