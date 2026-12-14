"""Standalone library authority; independent of active runtime content."""

import os

import boto3

from ..domain import library_evaluator
from ..domain.management_auth import access_mode
from ..management.case_contract import CaseError, principal
from ..management.library_api import dispatch
from ..management.library_store import Library


def handle(method, path, body, query, identity):
    if not os.getenv("LIBRARY_TABLE_NAME") or not os.getenv("LIBRARY_BUCKET"):
        return 503, {"code": "capability_unavailable"}
    try:
        tier = access_mode()
        if tier not in {"observer", "triage", "operator", "responder", "administrator"} or (
            method != "GET" and tier not in {"operator", "responder", "administrator"}
        ):
            return 403, {"code": "library_iam_access_required"}
        library = Library(
            boto3.client("dynamodb"),
            os.environ["LIBRARY_TABLE_NAME"],
            boto3.client("s3"),
            os.environ["LIBRARY_BUCKET"],
            principal(identity),
            evaluator=library_evaluator,
            runtime_reader=runtime_source,
        )
        return 200, dispatch(library, method, path, body, query)
    except CaseError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError, OverflowError, RecursionError):
        return 400, {"code": "invalid_library_request"}


def runtime_source(head, source_deployment, source_revision):
    import json

    from ..infra.detection_rules_repository import unpack_rule_body
    from ..management.case_store import stamp
    from ..management.library_contract import LibraryError
    from . import api

    owner = ":".join(
        (
            os.getenv("OPENCDR_ACCOUNT_ID", ""),
            os.getenv("OPENCDR_HOME_REGION", os.getenv("AWS_REGION", "")),
            os.getenv("STAGE", "dev"),
        )
    )
    if source_deployment != owner:
        raise LibraryError("library_runtime_source_forbidden", 403)
    if head["kind"] == "list":
        response = api._handle_get_detection_list(head["runtime_id"])
        if response["statusCode"] != 200:
            raise LibraryError("library_runtime_source_missing", 404)
        document = json.loads(response["body"])
        current = api.detection_lists_table.get_item(
            Key={"list_id": head["runtime_id"], "item_key": "META"}, ConsistentRead=True
        ).get("Item", {})
        if str(current.get("rev")) != source_revision:
            raise LibraryError("library_runtime_source_changed", 409)
    else:
        raw = api.detection_rules_table.get_item(
            Key={"rule_kind": head["kind"], "rule_id": head["runtime_id"]}, ConsistentRead=True
        ).get("Item")
        if not raw:
            raise LibraryError("library_runtime_source_missing", 404)
        document = unpack_rule_body(raw)
        if str(raw.get("rev", 0)) != source_revision:
            raise LibraryError("library_runtime_source_changed", 409)
    if head["kind"] == "list" and str(document.get("rev")) != source_revision:
        raise LibraryError("library_runtime_source_changed", 409)
    # JSON encoding preserves the same wire representation used for the source hash.
    return {"document": json.loads(api._response(200, document)["body"]), "observed_at": stamp()}
