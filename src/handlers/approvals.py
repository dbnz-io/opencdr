"""Standalone owner review registry over authenticated management entry points."""

import os
import re

from ..domain.management_auth import access_mode
from ..management.approval_api import ReviewAPI
from ..management.approval_contract import require
from ..management.case_contract import CaseError
from .detection_package_authority import PackageReviews


def handle(method, path, body, query, identity, owner, *, prepare=None):
    try:
        table = os.getenv("CASE_TABLE_NAME")
        if not table:
            return 503, {"code": "review_capability_unavailable"}
        scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))

        def registry(target):
            if target != scope:
                raise CaseError("approval_target_owner_mismatch", 403)

        from . import reviewed_mutations

        client = reviewed_mutations.client()
        service = ReviewAPI(
            client,
            table,
            scope,
            identity,
            access_mode(),
            registry,
            prepare=lambda operation: checked_prepare(operation),
        )
        service.reviews = PackageReviews(client, table, scope, service.principal)

        def case_compiler():
            from ..management.case_mutations import CaseMutations
            from .routing_owner import service as routing_service

            return CaseMutations(routing_service(service.reviews))

        def compile_selected(operation, actor):
            if isinstance(operation, dict) and operation.get("kind") in {
                "case.merge",
                "case.duplicate",
            }:
                return case_compiler().compile(operation, actor)
            return reviewed_mutations.compile_operation(owner, operation, actor)

        proposal_preflight = None

        def checked_prepare(operation):
            prepared = prepare(operation) if prepare else trusted_prepare(operation)
            if proposal_preflight is not None:
                from .review_preflight import validate

                validate(owner, operation, prepared, proposal_preflight, service.reviews)
            return prepared

        def trusted_prepare(operation):
            if isinstance(operation, dict) and operation.get("kind") in {
                "case.merge",
                "case.duplicate",
            }:
                return case_compiler().prepare(operation)
            if isinstance(operation, dict) and operation.get("kind") == "routing.configure":
                from .routing_owner import service as routing_service

                return routing_service(service.reviews).prepare(operation)
            return reviewed_mutations.prepare(owner, operation, service.reviews.actor)

        if path == "/reviews/resources":
            from .review_preflight import resources

            require(method == "POST" and not query, "invalid_review_resources_request")
            require(
                reviewed_mutations.enforced()
                and access_mode() in {"operator", "responder", "administrator"},
                "review_resources_access_required",
                403,
            )
            return 200, resources(owner, body, service.reviews)
        if path == "/reviews/preflight":
            from .review_preflight import inspect

            require(
                method == "POST"
                and not query
                and isinstance(body, dict)
                and set(body) == {"operation"},
                "invalid_review_preflight_request",
            )
            require(
                reviewed_mutations.enforced()
                and access_mode() in {"operator", "responder", "administrator"},
                "review_preflight_access_required",
                403,
            )
            return 200, inspect(owner, body["operation"], service.reviews)
        if path == "/reviews/context-list-scope":
            from .review_preflight import inspect_context_list_scope

            require(method == "POST" and not query, "invalid_context_list_scope_request")
            require(
                reviewed_mutations.enforced()
                and os.getenv("OPENCDR_REVISION_TRACKING") == "true"
                and access_mode() in {"operator", "responder", "administrator"},
                "review_preflight_access_required",
                403,
            )
            return 200, inspect_context_list_scope(owner, body, service.reviews)
        if (
            path == "/reviews"
            and method == "POST"
            and isinstance(body, dict)
            and "preflight" in body
        ):
            require(
                set(body) == {"operation", "expires_at", "request_id", "reason", "preflight"},
                "invalid_review_request",
            )
            require(isinstance(body["preflight"], dict), "invalid_review_preflight_proof")
            proposal_preflight = body["preflight"]
            from .review_preflight import rule_operation

            rule_operation(body["operation"])
            body = {k: v for k, v in body.items() if k != "preflight"}

        activation = re.fullmatch(r"/reviews/([a-f0-9]{32})/(activate|activation|drain)", path)
        if activation:
            from .routing_owner import service as routing_service

            require(not query, "invalid_routing_activation")
            routing = routing_service(service.reviews)
            if method == "GET" and activation[2] == "activation":
                return 200, routing.activation(activation[1])
            require(
                method == "POST" and activation[2] in {"activate", "drain"},
                "method_not_allowed",
                405,
            )
            require(
                reviewed_mutations.enforced()
                and access_mode() in {"operator", "responder", "administrator"},
                "routing_activation_forbidden",
                403,
            )
            return 200, (routing.drain if activation[2] == "drain" else routing.activate)(
                activation[1], body
            )

        cancellation = re.fullmatch(r"/reviews/([a-f0-9]{32})/cancel", path)
        if cancellation:
            from .reviewed_jobs import cancel

            require(method == "POST" and not query, "invalid_job_cancellation")
            require(
                reviewed_mutations.enforced()
                and access_mode() in {"operator", "responder", "administrator"},
                "job_cancellation_forbidden",
                403,
            )
            return 200, cancel(service.reviews, cancellation[1], body)

        execution = re.fullmatch(r"/reviews/([a-f0-9]{32})/(execute|execution|verification)", path)
        if execution:
            from ..management.mutation_execution import Mutations

            require(not query, "invalid_review_execution")
            runner = Mutations(
                service.reviews,
                compile_selected,
            )
            if execution[2] == "verification" and method == "GET":
                retained = runner.read(execution[1])["execution"]
                if retained and retained.get("kind") == "case_merge":
                    return 200, case_compiler().verify(retained)
                if retained and retained.get("kind") == "reviewed_job":
                    from .reviewed_jobs import verification

                    return 200, verification(service.reviews, execution[1])
                return 200, reviewed_mutations.verify(service.reviews, execution[1])
            if execution[2] == "execution" and method == "GET":
                return 200, runner.read(execution[1])
            require(method == "POST" and execution[2] == "execute", "method_not_allowed", 405)
            require(reviewed_mutations.enforced(), "reviewed_execution_not_enabled", 503)
            require(
                access_mode() in {"operator", "responder", "administrator"},
                "review_write_access_required",
                403,
            )
            result = runner.execute(execution[1], body)
            if result["execution"].get("kind") == "reviewed_job":
                from .reviewed_jobs import enqueue

                enqueue(result["execution"])
                return 202, result
            return 200, result
        return 200, service.dispatch(method, path, body, query)
    except CaseError as error:
        return error.status, {"code": error.code}
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return 400, {"code": "invalid_review_request"}
