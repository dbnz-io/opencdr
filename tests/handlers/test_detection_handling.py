import copy

import pytest

from src.handlers.detection_queries import handle
from src.infra.detection_consumers import ConsumerError
from src.infra.detection_feed import _decode, _encode
from src.infra.detection_handling import DetectionHandling
from tests.handlers.test_detection_queries import DEPLOYMENT
from tests.handlers.test_detection_queries import journal as journal_fixture

journal = journal_fixture

ACTOR = "aws:111111111111:AROAABCDEFGHIJKLMNOP"


def request(rev=0, **changes):
    return dict(
        expected_rev=rev,
        request_id=f"{rev:032x}",
        reason="Reviewed in SIEM",
        changes=changes or {"status": "acknowledged"},
    )


def test_atomic_handling_audit_delivery_and_query_without_gsi_replacement(journal):
    feed, client = journal
    handling = DetectionHandling(feed, "signals", "id-0")
    assert handling.read()["handling"]["status"] == "open"
    before = client.scan(TableName="signals")["Items"]
    result = handling.update(request(), ACTOR)
    assert result["handling"]["rev"] == 1
    assert client.scan(TableName="signals")["Items"] == before
    history = handling.history({})
    assert history["items"][0]["before"]["rev"] == 0
    assert history["items"][0]["actor"] == ACTOR
    assert history["items"][0]["after"] == result["handling"]
    page = feed.page()
    # The page stops before the same detection ID is repeated.
    page = feed.page(cursor=page["next_cursor"])
    assert page["items"][0]["change_type"] == "detection.handling_updated"
    assert page["items"][0]["handling"] == result["handling"]
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    from src.infra.serialization import json_default

    schemas = Path(__file__).resolve().parents[2] / "management/schemas"
    Draft202012Validator(
        json.loads((schemas / "detection-handling.schema.json").read_text())
    ).validate(result["handling"])
    Draft202012Validator(json.loads((schemas / "detection-feed.schema.json").read_text())).validate(
        json.loads(json.dumps({**page, "deployment": DEPLOYMENT}, default=json_default))
    )
    assert page["items"][0]["payload"]["detection_id"] == "id-0"
    _, filtered = handle("/detections", {"status": "acknowledged"}, DEPLOYMENT)
    assert [r["detection_id"] for r in filtered["items"]] == ["id-0"]
    _, summary = handle("/detections/summary", {}, DEPLOYMENT)
    assert summary["counts_by_status"] == {
        "open": 2,
        "acknowledged": 1,
        "resolved": 0,
        "dismissed": 0,
    }


def test_idempotency_retries_return_original_receipt_and_cas_rejects_stale_edits(journal):
    feed, _ = journal
    handling = DetectionHandling(feed, "signals", "id-0")
    first = handling.update(request(), ACTOR)
    handling.update(request(1, status="resolved"), ACTOR)
    retry = handling.update(request(), ACTOR)
    assert retry["idempotent"] and retry["handling"] == first["handling"]
    assert handling.read()["handling"]["status"] == "resolved"
    assert len(handling.history({})["items"]) == 2
    with pytest.raises(ConsumerError, match="handling_revision_conflict"):
        handling.update({**request(), "request_id": "a" * 32}, ACTOR)
    with pytest.raises(ConsumerError, match="handling_request_conflict"):
        handling.update(request(), ACTOR + "OTHER")
    with pytest.raises(ConsumerError, match="handling_request_conflict"):
        handling.update(request(status="dismissed"), ACTOR)


def test_external_status_never_changes_local_status_and_audit_retained_after_evidence_expiry(
    journal,
):
    feed, client = journal
    handling = DetectionHandling(feed, "signals", "id-0")
    link = {
        "integration_id": "siem",
        "incident_id": "INC-1",
        "url": "https://siem.example/incidents/1",
        "status": "closed",
    }
    state = handling.update(request(external_refs=[link], assigned_to="analyst-1"), ACTOR)[
        "handling"
    ]
    assert state["status"] == "open" and state["external_refs"][0]["sync_state"] == "unverified"
    _, filtered = handle("/detections", {"has_incident": "true"}, DEPLOYMENT)
    assert len(filtered["items"]) == 1
    client.update_item(
        TableName="feed",
        Key=_encode(feed._identity_key("id-0")),
        UpdateExpression="SET expires_at = :x",
        ExpressionAttributeValues=_encode({":x": 1}),
    )
    assert handling.read()["handling"] == state
    assert len(handling.history({})["items"]) == 1
    with pytest.raises(ConsumerError, match="expired"):
        handling.update(request(1, status="resolved"), ACTOR)
    rows = [_decode(r) for r in client.scan(TableName="feed")["Items"]]
    assert all(
        "expires_at" not in r
        for r in rows
        if r["pk"].startswith(("handling#", "handling-request#"))
    )


@pytest.mark.parametrize(
    "change",
    [
        {"status": "closed"},
        {"status": []},
        {"disposition": "unknown"},
        {"assigned_to": ""},
        {"note": "x" * 2001},
        {
            "external_refs": [
                {"integration_id": "s", "incident_id": "1", "url": "http://unsafe", "status": "new"}
            ]
        },
        {"external_refs": [{"provenance": "verified"}]},
    ],
)
def test_invalid_changes_have_no_partial_commit(journal, change):
    feed, client = journal
    handling = DetectionHandling(feed, "signals", "id-0")
    before = copy.deepcopy(client.scan(TableName="feed")["Items"])
    with pytest.raises(ValueError):
        handling.update(request(**change), ACTOR)
    assert client.scan(TableName="feed")["Items"] == before


def test_history_pagination_and_request_cannot_spoof_actor(journal):
    feed, _ = journal
    handling = DetectionHandling(feed, "signals", "id-0")
    with pytest.raises(ValueError):
        handling.update({**request(), "actor": "somebody"}, ACTOR)
    handling.update(request(), ACTOR)
    handling.update(request(1, disposition="true-positive"), ACTOR)
    first = handling.history({"limit": "1"})
    assert first["next_after"] == "1"
    assert handling.history({"after": first["next_after"]})["items"][0]["rev"] == 2


def test_http_entrypoint_records_only_gateway_principal_and_preserves_revision_body(
    journal, monkeypatch
):
    import json

    from src.handlers import api
    from tests.handlers.test_iam_management import event

    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "triage")
    identity = {
        "userArn": "arn:aws:sts::111111111111:assumed-role/analyst/session",
        "caller": "AROAABCDEFGHIJKLMNOP:session",
    }
    call = event("triage", "PUT", "/detections/handling", request(), qs={"detection_id": "id-0"})
    call["requestContext"]["identity"] = identity
    result = api.lambda_handler(call, None)
    assert result["statusCode"] == 200, result
    assert json.loads(result["body"])["handling"]["updated_by"] == ACTOR
    feed, _ = journal
    assert DetectionHandling(feed, "signals", "id-0").history({})["items"][0]["actor"] == ACTOR


def test_unprocessed_metadata_is_retried_boundedly_and_never_silently_defaults_to_open():
    from unittest.mock import MagicMock

    from src.management.detection_query import hydrate_handling

    table = MagicMock()
    table.name = "feed"
    rows = [
        {"pk": "identity#one", "sequence": 0, "handling": {"status": "resolved"}, "expires_at": 100}
    ]
    pending = {"feed": {"Keys": [{"pk": "identity#one", "sequence": 0}]}}
    table.meta.client.batch_get_item.return_value = {"UnprocessedKeys": pending}
    with pytest.raises(RuntimeError, match="temporarily unavailable"):
        hydrate_handling(table, rows, "sequence")
    assert table.meta.client.batch_get_item.call_count == 3
    assert rows[0]["handling"]["status"] == "resolved"


def test_metadata_hydration_retries_only_unprocessed_keys_and_hides_deleted_rows():
    from unittest.mock import MagicMock

    from src.management.detection_query import hydrate_handling

    table = MagicMock()
    table.name = "feed"
    rows = [
        {"pk": "identity#one", "sequence": 0},
        {"pk": "identity#two", "sequence": 0},
        {"pk": "identity#gone", "sequence": 0},
    ]
    pending = {"feed": {"Keys": [{"pk": "identity#two", "sequence": 0}]}}
    table.meta.client.batch_get_item.side_effect = [
        {
            "Responses": {
                "feed": [
                    {
                        "pk": "identity#one",
                        "sequence": 0,
                        "expires_at": 50,
                        "handling": {"status": "resolved"},
                    }
                ]
            },
            "UnprocessedKeys": pending,
        },
        {"Responses": {"feed": [{"pk": "identity#two", "sequence": 0, "expires_at": 60}]}},
    ]
    result = hydrate_handling(table, rows, "sequence")
    assert (
        result[0]["handling"]["status"] == "resolved" and result[1]["handling"]["status"] == "open"
    )
    assert result[2]["expires_at"] == 0
    assert table.meta.client.batch_get_item.call_args.kwargs["RequestItems"] == pending


def test_delegated_http_handling_binds_human_actor_and_retry_owner(journal, monkeypatch):
    import json
    import time

    from src.handlers import api
    from src.management.delegation import actor_id
    from src.management.identity_store import Identities
    from tests.handlers.test_iam_management import event

    feed, client = journal
    client.create_table(
        TableName="handling-identities",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ["pk", "sk"]],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    monkeypatch.setenv("CASE_TABLE_NAME", "handling-identities")
    monkeypatch.setenv("OPENCDR_MANAGEMENT_ACCESS", "triage")
    for name, value in [
        ("DEPLOYMENT_ACCOUNT_ID", "111111111111"),
        ("DEPLOYMENT_HOME_REGION", "us-east-1"),
        ("DEPLOYMENT_STAGE", "dev"),
    ]:
        monkeypatch.setattr(api, name, value)
    identities = Identities(client, "handling-identities", ACTOR, lambda name: None)

    def command(n, **data):
        return {
            "expected_rev": 0,
            "request_id": f"{n:032x}",
            "reason": "Delegated handling regression",
            **data,
        }

    identities.update(
        "issuer", "saas", command(100, tenant="org-a", principals=[ACTOR], enabled=True)
    )
    grants = {}
    for n, subject in enumerate(["human-a", "human-b"], 101):
        grants[subject] = command(
            n,
            issuer="saas",
            tenant="org-a",
            subject=subject,
            permissions=["read", "triage"],
            agent_ids=["111111111111:us-east-1:dev"],
            enabled=True,
        )
        identities.update("subject", actor_id("saas", "org-a", subject), grants[subject])

    def invoke(subject, body):
        now = int(time.time())
        envelope = {
            "identity": {
                "issuer": "saas",
                "tenant": "org-a",
                "subject": subject,
                "audience": DEPLOYMENT,
                "issued_at": now,
                "expires_at": now + 60,
            },
            "operation": {
                "method": "PUT",
                "path": "/detections/handling",
                "query": {"detection_id": "id-0"},
                "body": body,
            },
        }
        call = event("triage", "POST", "/delegated", envelope)
        call["requestContext"]["identity"] = {
            "userArn": "arn:aws:sts::111111111111:assumed-role/relay/session",
            "caller": "AROAABCDEFGHIJKLMNOP:session",
        }
        result = api.lambda_handler(call, None)
        return result["statusCode"], json.loads(result["body"])

    code, first = invoke("human-a", request())
    assert code == 200, first
    assert first["handling"]["updated_by"] == actor_id("saas", "org-a", "human-a")
    code, retry = invoke("human-a", request())
    assert code == 200 and retry["idempotent"] and retry["handling"] == first["handling"]
    code, rejected = invoke("human-b", request())
    assert code == 409 and rejected["code"] == "handling_request_conflict"
    code, second = invoke("human-b", request(1, status="resolved"))
    assert code == 200 and second["handling"]["updated_by"] == actor_id("saas", "org-a", "human-b")
    history = DetectionHandling(feed, "signals", "id-0").history({})["items"]
    assert [x["actor"] for x in history] == [
        actor_id("saas", "org-a", who) for who in ["human-a", "human-b"]
    ]
    assert all(x["identity"]["transport_principal"] == ACTOR for x in history)
    identities.update(
        "subject",
        actor_id("saas", "org-a", "human-a"),
        {**grants["human-a"], **command(103, expected_rev=1, enabled=False)},
    )
    assert invoke("human-a", request())[0] == 403
