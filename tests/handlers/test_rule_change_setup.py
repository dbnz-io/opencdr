"""Rule switches require a direct local review of a specific catalog revision."""

import time
from copy import deepcopy

import pytest

from src.handlers import detection_packages
from src.management.case_store import digest
from tests.handlers import test_notifications as fixture
from tests.handlers.test_detection_packages import _propose, _request, _rule_rows, _setup_request
from tests.handlers.test_reviewed_mutations import A, B, command

case_api = fixture.case_api
journal = fixture.journal
runtime = fixture.runtime
empty_review_table = fixture.empty_review_table
ADMIN = "administrator"
PATH = "/detection-packages/change-setup"


@pytest.fixture
def installed(runtime, empty_review_table):
    data = detection_packages.catalog()
    package = next(p for p in data["profiles"] if p["id"] == "aws-standard")
    params = {"package_id": package["id"], "manifest_sha256": package["sha256"]}
    grant = fixture.success(
        runtime(ADMIN, "POST", "/detection-packages/setup", _setup_request(**params))
    )["grant"]
    review = "/reviews/" + _propose(runtime, _request(**params))
    fixture.success(
        runtime(
            ADMIN,
            "POST",
            review + "/decisions",
            command(850, expected_rev=1, approve=True, mode="self_exception"),
        )
    )
    fixture.success(runtime(ADMIN, "POST", review + "/execute", command(851, expected_rev=2)))
    operation = detection_packages._operation(data, package)
    operation["changes"] = operation["changes"][:1]
    change = operation["changes"][0]
    change["expected_rev"] = 1
    change["document"]["enabled"] = False
    return {"request_id": "e" * 32, "operation": operation, "expected_rev": 1}, grant


def test_scoped_rule_change(runtime, installed):
    body, before = installed
    original = _rule_rows()
    receipt = fixture.success(runtime(ADMIN, "POST", PATH, body))
    assert receipt["revision"] == 2 and receipt["actor"] == A
    assert receipt["content_sha256"] == digest(body["operation"])
    assert receipt["idempotent"] is False
    assert fixture.success(runtime(ADMIN, "POST", PATH, body)) == {**receipt, "idempotent": True}
    assert _rule_rows() == original
    grant = fixture.success(runtime(ADMIN, "GET", "/review-grants/" + A))["grant"]
    for key in ("expires_at", "permissions", "package_content_sha256", "target_ids", "operations"):
        assert grant[key] == before[key]
    assert grant["rule_change_expires_at"] == receipt["expires_at"]
    other = deepcopy(body["operation"])
    other["changes"][0]["document"]["notify"] = False
    assert runtime(ADMIN, "POST", PATH, {**body, "operation": other})[0] == 409
    until = int(time.time()) + 600
    assert (
        runtime(ADMIN, "POST", "/reviews", command(852, operation=other, expires_at=until))[0]
        != 200
    )
    result = fixture.success(
        runtime(
            ADMIN, "POST", "/reviews", command(853, operation=body["operation"], expires_at=until)
        )
    )
    review = "/reviews/" + result["review"]["approval_id"]
    fixture.success(
        runtime(
            ADMIN,
            "POST",
            review + "/decisions",
            command(854, expected_rev=1, approve=True, mode="self_exception"),
        )
    )
    fixture.success(runtime(ADMIN, "POST", review + "/execute", command(855, expected_rev=2)))
    assert fixture.success(runtime(ADMIN, "GET", review + "/verification"))["stored_matches"]
    assert len(_rule_rows()) == 20
    assert (
        runtime(ADMIN, "POST", PATH, {**body, "request_id": "f" * 32, "expected_rev": 2})[0] == 409
    )
    assert (
        fixture.success(runtime(ADMIN, "GET", "/notifications"))["review_setup"] == "package-only"
    )


def test_reject_drift_or_unauthorized_scope(runtime, installed):
    body, before = installed
    assert runtime("operator", "POST", PATH, body)[0] == 403
    assert runtime(ADMIN, "POST", PATH, body, actor=B)[0] == 403
    assert runtime(ADMIN, "POST", PATH, {**body, "expected_rev": 3})[0] == 403
    for fields in (
        {"conditions": []},
        {"response_actions": [{}]},
        {"description": "replacement"},
        {"notify": 1},
        {"created_by": "x"},
        {"rule_id": "wrong"},
    ):
        tampered = deepcopy(body)
        tampered["operation"]["changes"][0]["document"].update(fields)
        assert runtime(ADMIN, "POST", PATH, tampered)[0] in {400, 403}
    assert fixture.success(runtime(ADMIN, "GET", "/review-grants/" + A))["grant"] == before
    assert fixture.success(runtime(ADMIN, "POST", PATH, body))["revision"] == 2
