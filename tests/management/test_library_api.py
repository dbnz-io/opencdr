import json
from types import SimpleNamespace

from tests.management.test_cases import cases as case_fixture
from tests.management.test_library import library as library_fixture

library = library_fixture
cases = case_fixture


def test_core_library_gateway_scopes_identity_and_immutable_draft(library, monkeypatch):
    from src.handlers import api

    monkeypatch.setenv("LIBRARY_TABLE_NAME", library.table)
    monkeypatch.setenv("LIBRARY_BUCKET", library.bucket)
    identity = {
        "userArn": "arn:aws:sts::111111111111:assumed-role/operator/s",
        "caller": "AROAABCDEFGHIJKLMNOP:s",
    }
    context = SimpleNamespace(
        aws_request_id="test",
        invoked_function_arn="arn:aws:lambda:us-east-1:111111111111:function:library",
    )

    def call(tier, method, path, body=None, actor=None):
        monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", tier)
        response = api.lambda_handler(
            {
                "path": f"/management/{tier}" + path,
                "httpMethod": method,
                "body": json.dumps(body or {}),
                "requestContext": {"identity": actor if actor is not None else identity},
            },
            context,
        )
        return response["statusCode"], json.loads(response["body"])

    body = {
        "kind": "signal",
        "runtime_id": "r1",
        "title": "Draft",
        "description": "",
        "request_id": "a" * 32,
        "reason": "author",
    }
    for tier in ["observer", "triage", "delivery", "integration"]:
        assert call(tier, "POST", "/library/items", body)[0] == 403
    code, result = call("operator", "POST", "/library/items", body)
    assert code == 200, result
    cid = result["item"]["content_id"]
    assert result["item"]["created_by"] == "aws:111111111111:AROAABCDEFGHIJKLMNOP"
    assert call("observer", "GET", "/library/items")[1]["page_count"] == 1
    assert (
        call("operator", "GET", "/library/items", actor={"userArn": identity["userArn"]})[0] == 403
    )
    version = {
        "expected_rev": 1,
        "request_id": "b" * 32,
        "reason": "store only",
        "document": {"rule_id": "r1", "rule_kind": "signal", "response_module": "disable_user"},
        "dependencies": [],
        "provenance": {"kind": "authored"},
    }
    code, saved = call("operator", "POST", f"/library/items/{cid}/versions", version)
    assert code == 200, saved
    assert saved["version"]["validation_state"] == "not_run"
    # The general Core delete guard rejects even before the unsupported route.
    assert call("operator", "DELETE", f"/library/items/{cid}")[0] == 428
    assert call("operator", "POST", f"/library/items/{cid}/activate")[0] == 404
    monkeypatch.delenv("LIBRARY_BUCKET")
    assert call("observer", "GET", "/library/items")[0] == 503
