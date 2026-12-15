from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class Loader(yaml.SafeLoader):
    pass


def intrinsic(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node)
    else:
        value = loader.construct_mapping(node)
    return {suffix: value}


Loader.add_multi_constructor("!", intrinsic)


def test_p4_identity_epoch_writer_is_limited_to_identity_administrators():
    for path, allowed in [
        (ROOT / "serverless.yml", {"managementAdministrator"}),
    ]:
        template = yaml.load(path.read_text(), Loader=Loader)
        found = set()
        for name, function in template["functions"].items():
            for statement in function.get("iamRoleStatements", []):
                actions = (
                    statement["Action"]
                    if isinstance(statement["Action"], list)
                    else [statement["Action"]]
                )
                if "IDENTITY_AUTHORITY" not in str(statement) or not set(actions) & {
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem",
                }:
                    continue
                found.add(name)
                assert statement["Action"] == "dynamodb:UpdateItem"
                assert statement["Resource"] == {"GetAtt": "CaseTable.Arn"}
                assert statement["Condition"] == {
                    "ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["IDENTITY_AUTHORITY"]}
                }
        assert found == allowed


def test_review_grant_and_policy_writes_are_only_owned_by_administrators():
    for path, admins in [
        (ROOT / "serverless.yml", {"managementAdministrator"}),
    ]:
        template = yaml.load(path.read_text(), Loader=Loader)
        writers = set()
        for name, function in template["functions"].items():
            for statement in function.get("iamRoleStatements", []):
                keys = (
                    statement.get("Condition", {})
                    .get("ForAllValues:StringLike", {})
                    .get("dynamodb:LeadingKeys", [])
                )
                actions = (
                    statement["Action"]
                    if isinstance(statement["Action"], list)
                    else [statement["Action"]]
                )
                if ("REVIEW_GRANT#*" in keys or "REVIEW_POLICY" in keys) and set(actions) & {
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem",
                }:
                    assert name in admins
                    assert statement["Action"] == "dynamodb:PutItem"
                    assert statement["Resource"] == {"GetAtt": "CaseTable.Arn"}
                    writers.add(name)
                if name not in admins and statement["Resource"] == {"GetAtt": "CaseTable.Arn"}:
                    assert not any(k in {"*", "REVIEW*", "REVIEW_*"} for k in keys)
        assert writers == admins
