"""Both packaged owners bind routing activation to retained artifact bytes."""

import hashlib
import importlib
import json
from copy import deepcopy

import pytest

from src.domain.rule_release import canonical
from tests.management.test_approval_authority import A, B
from tests.management.test_approvals import request
from tests.management.test_library import create, reference, version_body
from tests.management.test_routing_execution import automation as automation_fixture
from tests.management.test_routing_execution import owner as owner_fixture

owner, automation = owner_fixture, automation_fixture


@pytest.fixture
def routing(automation):
    engine, policy, _, _ = automation
    module = importlib.import_module(engine.__module__.rsplit(".", 1)[0] + ".routing_api")
    adapter = module.OwnerRouting(
        engine.reviews,
        ["core-a", "core-b"],
        engine.cases.s3,
        engine.cases.bucket,
        engine.cases.table,
        engine.cases.bucket,
        canonical,
    )
    head = create(adapter.library, name="r1")
    body = version_body(head)
    row = adapter.library.save_version(head["content_id"], body)["version"]
    selected = deepcopy(policy)
    selected["rule"]["content_sha256"] = hashlib.sha256(
        json.dumps(
            canonical(body["document"]), sort_keys=True, separators=(",", ":"), default=str
        ).encode()
    ).hexdigest()
    return adapter, {"kind": "routing.configure", "policy": selected, "source": reference(row)}


def approve(routing):
    adapter, operation = routing
    prepared = adapter.prepare(operation)
    reviews = adapter.reviews
    created = reviews.propose(
        prepared["plan"], material=prepared["material"], expires_at=4000, **request(800)
    )
    reviews.actor = B
    reviews.decide(
        created["approval_id"], expected_rev=1, mode="peer", approve=True, **request(801)
    )
    reviews.actor = A
    return created["approval_id"]


def test_pinned_owner_activation_is_idempotent_but_does_not_claim_a_feed(routing):
    adapter, operation = routing
    identity = approve(routing)
    body = request(802, expected_rev=2)
    result = adapter.activate(identity, body)
    assert result["activation"]["revision"] == 1 and result["worker_connected"] is False
    assert adapter.activate(identity, body)["idempotent"]
    assert adapter.activation(identity)["authority_expired"] is False
    assert adapter.engine.reviews.get(adapter.engine.partition, operation["policy"]["policy_id"])


@pytest.mark.parametrize("change", ["unpinned", "digest", "fingerprint", "bytes"])
def test_unknown_or_changed_library_source_cannot_be_approved(routing, change):
    adapter, operation = routing
    if change == "unpinned":
        operation.pop("source")
    elif change == "digest":
        operation["source"]["artifact_sha256"] = "0" * 64
    elif change == "fingerprint":
        operation["policy"]["rule"]["content_sha256"] = "0" * 64
    else:
        row = adapter.library.check_reference(operation["source"])
        adapter.library.s3.put_object(
            Bucket=adapter.library.bucket, Key=row["artifact_key"], Body=b"{}"
        )
    with pytest.raises(
        Exception, match="source_required|digest_mismatch|fingerprint_mismatch|integrity_failure"
    ):
        adapter.prepare(operation)


def test_changed_artifact_after_approval_cannot_activate(routing):
    adapter, operation = routing
    identity = approve(routing)
    row = adapter.library.check_reference(operation["source"])
    adapter.library.s3.put_object(
        Bucket=adapter.library.bucket, Key=row["artifact_key"], Body=b"{}"
    )
    with pytest.raises(Exception, match="integrity_failure"):
        adapter.activate(identity, request(802, expected_rev=2))
    assert (
        adapter.engine.reviews.get(adapter.engine.partition, operation["policy"]["policy_id"])
        is None
    )
