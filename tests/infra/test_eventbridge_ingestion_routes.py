"""Exercise the CloudTrail receiver and forwarding patterns without AWS."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from moto.events.models import EventPattern

ROOT = Path(__file__).resolve().parents[2]
API_CALL = "AWS API Call via CloudTrail"
SIGN_IN = "AWS Console Sign In via CloudTrail"
FINDING = "GuardDuty Finding"
ALL_MANAGEMENT = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
FORWARDERS = (
    "org-forwarding/account-event-forwarder.yaml",
    "region-forwarding/cross-region-forwarder.yaml",
)


class CloudFormationLoader(yaml.SafeLoader):
    pass


def _intrinsic(loader, tag, node):
    if isinstance(node, yaml.ScalarNode):
        return {tag: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {tag: loader.construct_sequence(node)}
    return {tag: loader.construct_mapping(node)}


CloudFormationLoader.add_multi_constructor("!", _intrinsic)


def _read(path):
    return yaml.load((ROOT / path).read_text(), Loader=CloudFormationLoader)


@pytest.fixture(scope="module")
def processor_rules():
    return [
        event["eventBridge"]["pattern"]
        for event in _read("serverless.yml")["functions"]["processor"]["events"]
    ]


@pytest.fixture(scope="module")
def forwarding_rules():
    return [_read(path)["Resources"]["ForwardingRule"]["Properties"] for path in FORWARDERS]


def test_forwarding_and_receiving_share_the_cloudtrail_filter(processor_rules, forwarding_rules):
    findings, cloudtrail = processor_rules
    assert findings == {"source": ["aws.guardduty"], "detail-type": [FINDING]}
    for rule in forwarding_rules:
        assert rule["EventBusName"] == "default"
        assert rule["State"] == ALL_MANAGEMENT
        pattern = rule["EventPattern"]
        assert set(pattern) == set(cloudtrail) == {"$or"}
        assert pattern["$or"] == [findings, *cloudtrail["$or"]]
    for pattern in [cloudtrail, *(rule["EventPattern"] for rule in forwarding_rules)]:
        assert len(json.dumps(pattern).encode()) <= 2048
        assert len(json.dumps(pattern, separators=(",", ":")).encode()) <= 2048
    account, region = forwarding_rules
    assert account["Targets"] == [
        {
            "Id": "CentralSecurityAccountBus",
            "Arn": {"Ref": "CentralEventBusArn"},
            "RoleArn": {"GetAtt": "AccountForwarderRole.Arn"},
        }
    ]
    assert region["Targets"] == [
        {
            "Id": "HomeRegionBus",
            "Arn": {"Ref": "HomeEventBusArn"},
            "RoleArn": {"Ref": "HomeForwarderRoleArn"},
            "RetryPolicy": {"MaximumEventAgeInSeconds": 86400, "MaximumRetryAttempts": 185},
            "DeadLetterConfig": {"Arn": {"GetAtt": "ForwardingDeadLetterQueue.Arn"}},
        }
    ]
    assert (
        f'"$rule_state" == "{ALL_MANAGEMENT}"'
        in (ROOT / "scripts/setup_region_forwarding.sh").read_text()
    )


def _api(service, name, *, actor="IAMUser", category="Management", read_only=True):
    detail = {
        "eventSource": service + ".amazonaws.com",
        "eventName": name,
        "eventCategory": category,
        "userIdentity": {"type": actor},
    }
    if read_only is not None:
        detail["readOnly"] = read_only
    return {"source": "aws." + service, "detail-type": API_CALL, "detail": detail}


@pytest.mark.parametrize(
    ("event", "accepted"),
    [
        pytest.param(
            _api("guardduty", "DeleteDetector", read_only=False), True, id="guardduty-write"
        ),
        pytest.param(
            _api("guardduty", "DisassociateFromAdministratorAccount", read_only=False),
            True,
            id="guardduty-admin",
        ),
        pytest.param(_api("guardduty", "GetDetector"), False, id="unrelated-guardduty-read"),
        pytest.param(_api("dynamodb", "ExportTableToPointInTime"), True, id="dynamodb-export"),
        pytest.param(_api("dynamodb", "Scan", category="Data"), True, id="dynamodb-scan"),
        pytest.param(_api("dynamodb", "Scan"), False, id="ddb-scan-management"),
        pytest.param(
            _api("dynamodb", "PutItem", category="Data", read_only=False),
            False,
            id="ddb-unrelated-data-write",
        ),
        pytest.param(
            _api("dynamodb", "GetItem", category="Data"), False, id="ddb-unrelated-data-read"
        ),
        pytest.param(_api("dynamodb", "DescribeTable"), False, id="ddb-unrelated-management-read"),
        pytest.param(_api("secretsmanager", "GetSecretValue"), True, id="secrets-read"),
        pytest.param(_api("secretsmanager", "BatchGetSecretValue"), True, id="secrets-batch-read"),
        pytest.param(_api("ssm", "GetParameter"), True, id="ssm-read"),
        pytest.param(_api("ssm", "GetParametersByPath"), True, id="ssm-path-read"),
        pytest.param(_api("ssm", "DescribeParameters"), False, id="ssm-unrelated-read"),
        pytest.param(_api("ec2", "DescribeInstances"), False, id="routine-read"),
        pytest.param(_api("ec2", "DescribeInstances", actor="Root"), True, id="root-read"),
        pytest.param(_api("ec2", "RunInstances", read_only=False), True, id="legacy-write"),
        pytest.param(
            _api("iam", "CreateUser", read_only=None), True, id="legacy-missing-read-flag"
        ),
        pytest.param(_api("s3", "GetObject", category="Data"), True, id="legacy-data"),
        pytest.param(_api("kms", "GetKeyPolicy", actor="Root"), False, id="unselected-source"),
        pytest.param(_api("kms", "DisableKey", read_only=False), False, id="unselected-write"),
        pytest.param(
            {
                "source": "aws.guardduty",
                "detail-type": API_CALL,
                "detail": {"eventSource": "s3.amazonaws.com", "eventName": "DeleteDetector"},
            },
            False,
            id="mismatched-guardduty-api",
        ),
        pytest.param(
            {"source": "aws.guardduty", "detail-type": FINDING, "detail": {}},
            True,
            id="guardduty-finding",
        ),
        pytest.param(
            {"source": "aws.s3", "detail-type": FINDING, "detail": {}},
            False,
            id="wrong-finding-source",
        ),
        pytest.param(
            {"source": "aws.signin", "detail-type": SIGN_IN, "detail": {}}, True, id="console-login"
        ),
    ],
)
def test_events_match_consistently_on_the_receiver_and_forwarders(
    processor_rules, forwarding_rules, event, accepted
):
    assert (
        any(EventPattern(None, rule).matches_event(event) for rule in processor_rules) is accepted
    )
    for rule in forwarding_rules:
        assert EventPattern(None, rule["EventPattern"]).matches_event(event) is accepted


@pytest.mark.parametrize(
    ("stage", "logical_id"),
    [
        ("dev", "Opencdrdevprocessorrule2EventBridgeRule"),
        ("review-us-east-2", "Opencdrreviewuseast2processorrule2EventBridgeRule"),
    ],
)
def test_serverless_state_extension_keeps_the_generated_receiver_identity(stage, logical_id):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required to exercise the Serverless variable resolver")
    config = _read("serverless.yml")
    assert config["resources"]["extensions"] == "${file(./scripts/eventbridge-extensions.cjs)}"
    values = {
        "self:service": config["service"],
        "self:provider.stage": stage,
        "self:functions.processor.events": config["functions"]["processor"]["events"],
    }
    runner = """
const resolve = require('./scripts/eventbridge-extensions.cjs');
const config = JSON.parse(process.argv[1]);
resolve({ resolveVariable: async (key) => config[key] })
  .then((result) => process.stdout.write(JSON.stringify(result)));
"""
    result = subprocess.run(
        [node, "-e", runner, json.dumps(values)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(result.stdout) == {logical_id: {"Properties": {"State": ALL_MANAGEMENT}}}
