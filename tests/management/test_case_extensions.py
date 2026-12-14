import importlib
import uuid

import pytest

from tests.management.test_cases import cases as cases_fixture
from tests.management.test_cases import command, create_body

cases = cases_fixture


def service(cases):
    return importlib.import_module(
        cases.__module__.rsplit(".", 1)[0] + ".case_extensions"
    ).Extensions(cases)


def indicator(rev=1, **values):
    return command(
        rev,
        request_id=uuid.uuid4().hex,
        indicator={"type": "domain", "value": "Example.COM."},
        relationship="relevant",
        note="Analyst assessment",
        source={"kind": "analyst"},
        **values,
    )


def test_curation_is_case_owned_revisioned_and_retry_safe(cases):
    case = cases.create(create_body())["case"]
    ext = service(cases)
    body = indicator()
    saved = ext.save(case["case_id"], "indicators", body)
    assert saved["case"]["rev"] == 2
    assert ext.save(case["case_id"], "indicators", body)["idempotent"]
    rows = ext.listing(case["case_id"], "indicators", {})
    assert rows["execution_authorized"] is False
    assert rows["items"][0]["indicator"]["value"] == "example.com"
    assert rows["items"][0]["provenance"] == "analyst_assertion"
    with pytest.raises(Exception, match="revision_conflict"):
        ext.save(case["case_id"], "indicators", indicator())
    cases.allowed = frozenset({"other"})
    with pytest.raises(Exception, match="not_found"):
        ext.listing(case["case_id"], "indicators", {})


def test_historical_provider_result_is_immutable_and_never_execution(cases):
    case = cases.create(create_body())["case"]
    ext = service(cases)
    body = command(
        1,
        request_id=uuid.uuid4().hex,
        provider="fixture",
        reference="retained-1",
        source_sha256="a" * 64,
        observed_at="2020-01-01T00:00:00Z",
        result={"verdict": "unknown"},
        indicator={"type": "sha256", "value": "B" * 64},
    )
    ext.save(case["case_id"], "provider-results", body)
    assert ext.save(case["case_id"], "provider-results", body)["idempotent"]
    row = ext.listing(case["case_id"], "provider-results", {})["items"][0]
    assert not row["execution_authorized"] and not row["provider_contacted"]
    assert row["provenance"] == "historical_import_unverified"
    with pytest.raises(Exception, match="immutable"):
        ext.save(
            case["case_id"],
            "provider-results",
            {**body, "expected_rev": 2, "request_id": uuid.uuid4().hex},
        )
    assert cases.case(case["case_id"])["rev"] == 2


def test_attachment_reference_and_extra_execution_fields_are_denied(cases):
    case = cases.create(create_body())["case"]
    ext = service(cases)
    body = indicator()
    body["source"] = {"kind": "attachment", "attachment_id": "a" * 64}
    with pytest.raises(Exception, match="attachment_not_found"):
        ext.save(case["case_id"], "indicators", body)
    with pytest.raises(Exception, match="invalid_case_request"):
        ext.save(case["case_id"], "indicators", {**indicator(), "execute": True})
    assert ext.listing(case["case_id"], "indicators", {})["items"] == []


@pytest.mark.parametrize(
    "kind,value",
    [
        ("ip", "invalid"),
        ("domain", "bad..domain"),
        ("url", "https://user:secret@example.com"),
        ("sha256", "bad"),
    ],
)
def test_invalid_indicators_are_not_saved(cases, kind, value):
    ext = service(cases)
    case = cases.create(create_body())["case"]
    body = indicator()
    body["indicator"] = {"type": kind, "value": value}
    with pytest.raises(Exception, match="invalid_case_indicator"):
        ext.save(case["case_id"], "indicators", body)
    assert cases.case(case["case_id"])["rev"] == 1
