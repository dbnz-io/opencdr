"""IAM-only administration and synchronous, bounded human delegation."""

import base64
import json
import os

import boto3

from ..management.case_contract import CaseError, iam_principal
from ..management.delegation import CURRENT, authorize, scope_operation, using
from ..management.detection_query import canonical
from ..management.identity_store import Identities, dispatch


def handle(event, context, *, mode, owner, callback):
    try:
        table = os.getenv("CASE_TABLE_NAME")
        if not table:
            raise CaseError("identity_capability_unavailable", 503)
        method, path = event["httpMethod"], event["path"]
        caller = iam_principal(event.get("requestContext", {}).get("identity", {}))
        raw = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw, validate=True).decode()
        if len(raw.encode()) > 2_000_000:
            raise CaseError("identity_request_too_large", 413)
        body = json.loads(raw)
        query = event.get("queryStringParameters") or {}
        client = boto3.client("dynamodb")
        scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))
        if path == "/delegated":
            if (
                method != "POST"
                or query
                or CURRENT.get()
                or mode not in {"observer", "triage", "operator", "responder", "administrator"}
            ):
                raise CaseError("delegation_entrypoint_forbidden", 403)
            authority = authorize(client, table, body, owner=owner, transport_principal=caller)
            op = scope_operation(authority, body["operation"], core_scope=scope)
            translated = {
                **event,
                "httpMethod": op["method"],
                "path": "/management/" + mode + op["path"],
                "queryStringParameters": op["query"],
                "pathParameters": {},
                "isBase64Encoded": False,
                "body": json.dumps(op["body"]),
            }
            with using(authority):
                result = callback(translated, context)
                if op["method"] == "GET":
                    authority.fresh()
                return result

        def registry(name):
            if name != scope:
                raise CaseError("identity_account_scope_denied", 403)

        value = dispatch(
            Identities(client, table, caller, registry), mode, method, path, body, query
        )
        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": canonical({**value, "deployment": owner}),
        }
    except CaseError as error:
        return {"statusCode": error.status, "body": json.dumps({"code": error.code})}
    except (ValueError, TypeError):
        return {"statusCode": 400, "body": json.dumps({"code": "invalid_identity_request"})}
