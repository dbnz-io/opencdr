"""Standalone case authority. Fleet mode uses its own case store, never this route."""

import os

import boto3

from ..domain.management_auth import access_mode
from ..management.case_api import dispatch
from ..management.case_contract import CaseError, principal
from ..management.case_store import Cases
from .detection_queries import handle as detection_detail


def handle(method, path, body, query, identity, deployment):
    table, bucket = os.getenv("CASE_TABLE_NAME"), os.getenv("CASE_EVIDENCE_BUCKET")
    if not table or not bucket:
        return 503, {"code": "capability_unavailable"}
    try:
        access = access_mode()
        actor = principal(identity)
        scope = ":".join((deployment["account_id"], deployment["home_region"], deployment["stage"]))
        import re

        effect = re.fullmatch(
            r"/cases/([a-f0-9]{32})/provider-effects/([a-f0-9]{32})/(claim|complete)", path
        )
        if effect:
            from ..management.provider_effects import connector

            if access != "integration" or method != "POST" or query:
                raise CaseError("dedicated_connector_identity_required", 403)
            result = connector(
                boto3.client("dynamodb"), table, actor, effect[1], effect[2], effect[3], body
            )
            return 200, result
        if path.startswith("/case-integrations/") or path.endswith("/external-status"):
            from ..management.case_integrations import handle as integration

            def registry(name):
                if name != scope:
                    raise CaseError("case_scope_forbidden", 403)

            return 200, integration(
                boto3.client("dynamodb"), table, actor, access, registry, method, path, body, query
            )
        if access not in {"observer", "triage", "operator", "responder", "administrator"} or (
            method != "GET" and access == "observer"
        ):
            raise CaseError("case_iam_triage_required", 403)
        if path == "/case-access":
            if method != "GET" or query:
                raise CaseError("method_not_allowed", 405)
            return 200, {
                "access": {
                    "principal": actor,
                    "agent_ids": [scope],
                    "rev": 0,
                    "policy": "standalone_deployment",
                }
            }

        def resolve(name, detection_id):
            code, result = detection_detail(
                "/detections/detail", {"agent_id": name, "detection_id": detection_id}, deployment
            )
            if code != 200:
                raise CaseError("case_source_unavailable", code)
            return result

        cases = Cases(
            boto3.client("dynamodb"),
            table,
            boto3.client("s3"),
            bucket,
            actor,
            [scope],
            resolve,
            routing_owner=scope,
        )
        if access in {"operator", "responder", "administrator"} and os.getenv("LIBRARY_TABLE_NAME"):
            from ..domain.rule_release import canonical
            from ..management.case_tuning import TuningLibrary

            cases.tuning_library = TuningLibrary(
                cases, os.environ["LIBRARY_TABLE_NAME"], os.environ["LIBRARY_BUCKET"], canonical
            )
        return 200, dispatch(cases, method, path, body, query)
    except CaseError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError, OverflowError):
        return 400, {"code": "invalid_case_request"}
