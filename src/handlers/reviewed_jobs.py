"""Reviewed commands for existing Core workers; no parallel worker or effect replay."""

import json
import os
import time

import boto3

from ..management.approval_authority import FencedReviews, OwnerAuthority
from ..management.approval_contract import plan, require, text
from ..management.case_contract import CaseError, identifier
from ..management.case_store import digest, public, wire
from ..management.detection_query import canonical
from .reviewed_mutations import client


def owner():
    return ":".join(
        [os.environ["OPENCDR_ACCOUNT_ID"], os.environ["OPENCDR_HOME_REGION"], os.environ["STAGE"]]
    )


def compile_rollback(scope, operation, actions, roles):
    require(
        isinstance(operation, dict)
        and set(operation) == {"kind", "detection_id"}
        and operation["kind"] == "response.rollback",
        "invalid_reviewed_rollback",
    )
    identity = text(operation["detection_id"], 512)
    key = {"detection_id": identity}
    action = actions.get_item(Key=key, ConsistentRead=True).get("Item")
    require(action is not None, "rollback_action_not_found", 404)
    require(
        action.get("rollback_supported") is True
        and action.get("rolled_back") is False
        and action.get("rollback_status") != "pending",
        "rollback_action_not_available",
        409,
    )
    require(type(action.get("dry_run")) is bool, "rollback_original_mode_unknown", 409)
    require(
        isinstance(action.get("rollback_kwargs"), str)
        and isinstance(json.loads(action["rollback_kwargs"]), dict),
        "rollback_state_invalid",
        409,
    )
    account = text(action.get("account_id"), 12)
    role_key = {"aws_account_id": account}
    role = roles.get_item(Key=role_key, ConsistentRead=True).get("Item")
    require(
        role
        and role.get("enabled") is True
        and role.get("role_arn") == action.get("role_arn")
        and int(role.get("rev", 0)) > 0,
        "rollback_role_changed_or_disabled",
        403,
    )
    dependencies = {"action": json.loads(canonical(action)), "role": json.loads(canonical(role))}
    fixed = plan(
        {
            "operation": "response.execute",
            "content_sha256": digest(operation),
            "dependencies_sha256": digest(dependencies),
            "response_required": True,
            "targets": [
                {
                    "target_id": scope,
                    "registration_rev": 0,
                    "snapshot_sha256": digest(dependencies),
                    "expected_revisions": {"responder": int(role["rev"])},
                }
            ],
        }
    )
    # Original actions do not have an optimistic revision. Fence every retained
    # attribute that formed the reviewed snapshot, including captured undo state.
    names = {"#f" + str(i): name for i, name in enumerate(sorted(action))}
    values = {":f" + str(i): action[name] for i, name in enumerate(sorted(action))}
    fences = [
        {
            "ConditionCheck": {
                "TableName": actions.name,
                "Key": wire(key),
                "ConditionExpression": " AND ".join(k + " = :" + k[1:] for k in names),
                "ExpressionAttributeNames": names,
                "ExpressionAttributeValues": wire(values),
            }
        },
        {
            "ConditionCheck": {
                "TableName": roles.name,
                "Key": wire(role_key),
                "ConditionExpression": "rev = :rev",
                "ExpressionAttributeValues": wire({":rev": int(role["rev"])}),
            }
        },
    ]
    return {
        "plan": fixed,
        "material": {"content": operation, "dependencies": dependencies},
        "writes": [],
        "fences": fences,
        "result": {
            "kind": "reviewed_job",
            "job_kind": "response.rollback",
            "state": "queued",
            "stored": False,
            "runtime_activation": "not_applicable",
            "operation": operation,
        },
    }


def compile_for_api(deployment, operation):
    from ..domain.management_auth import access_mode
    from . import api

    scope = ":".join(deployment[k] for k in ("account_id", "home_region", "stage"))
    if operation.get("kind") == "ingestion.replay":
        require(
            access_mode() in {"operator", "responder", "administrator"},
            "review_write_access_required",
            403,
        )
        table = boto3.resource("dynamodb").Table(os.environ["INGESTION_TABLE_NAME"])
        return compile_replay(scope, operation, table)
    require(access_mode() in {"responder", "administrator"}, "review_response_access_required", 403)
    return compile_rollback(scope, operation, api.ir_actions_table, api.ir_account_roles_table)


def enqueue(execution):
    require(
        execution.get("job_kind") in {"response.rollback", "ingestion.replay"},
        "unsupported_reviewed_job",
    )
    if execution["state"] == "queued":
        queue = os.getenv(
            "IR_ROLLBACK_QUEUE_URL"
            if execution["job_kind"] == "response.rollback"
            else "INGESTION_QUEUE_URL"
        )
        require(bool(queue), "rollback_queue_unavailable", 503)
        # Sending twice is safe: the existing journal owns the permanent effect
        # claim. A lost enqueue response can be repaired with the same request.
        boto3.client("sqs").send_message(
            QueueUrl=queue, MessageBody=json.dumps({"reviewed_job": execution["approval_id"]})
        )
    return execution


class RollbackGuard:
    def __init__(self, approval_id, actions, roles, *, kind="response.rollback"):
        identifier(approval_id)
        self.client, self.table = client(), os.environ["CASE_TABLE_NAME"]
        self.owner, self.approval_id = owner(), approval_id
        self.pk = "REVIEW_EXECUTION#" + digest(self.owner) + "#" + approval_id
        # Read the durable executor identity, never a queue-supplied identity.
        from ..management.case_store import Cases

        self.store = Cases(self.client, self.table, None, None, "worker", [], None)
        self.row = self.store.get(self.pk, "META")
        require(
            self.row and self.row.get("job_kind") == kind,
            "reviewed_job_not_found",
            404,
        )
        self.actions, self.roles = actions, roles
        self.reviews = FencedReviews(
            self.client,
            self.table,
            self.owner,
            self.row["actor"],
            OwnerAuthority(self.client, self.table, self.owner),
        )

    def preflight(self):
        current = self.store.get(self.pk, "META")
        if current["state"] != "queued":
            return False
        try:
            self.authorize()
        except CaseError as error:
            if error.status >= 500:
                raise
            self.client.update_item(
                TableName=self.table,
                Key=wire({"pk": self.pk, "sk": "META"}),
                UpdateExpression="SET #state = :blocked, error_code = :error, dispatch_attempted = :no",
                ConditionExpression="#state = :queued",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=wire(
                    {":blocked": "blocked", ":error": error.code, ":no": False, ":queued": "queued"}
                ),
            )
            return False
        return True

    def compile(self):
        return compile_rollback(self.owner, self.row["operation"], self.actions, self.roles)

    def authorize(self):
        prepared = self.compile()
        detail = self.reviews.detail_visible(self.approval_id)
        require(
            prepared["material"] == detail["binding"].get("material"),
            "queued_job_dependencies_changed",
            409,
        )
        auth = self.reviews.authorize(self.approval_id, prepared["plan"])
        require(
            auth["approval_revision"] == int(self.row["approval_rev"])
            and auth["authority"]["executor"] == self.row["executor_binding"],
            "queued_authority_changed",
            403,
        )
        require(
            time.time() + 5 < min(auth["expires_at"], int(self.row["authorized_until"])),
            "queued_authority_expired",
            403,
        )
        self.prepared = prepared
        return [*prepared["fences"], *auth["fences"]]

    def transition(self, previous, value, claim):
        fences = self.authorize() if claim else []
        state = "sending" if claim else value["state"]
        expected = "sending" if previous["execution_claimed"] else "queued"
        # Included in the SAME transaction as the original journal's permanent
        # EFFECT claim. A restart can never re-acquire an uncertain external call.
        return [
            *fences,
            {
                "Update": {
                    "TableName": self.table,
                    "Key": wire({"pk": self.pk, "sk": "META"}),
                    "UpdateExpression": "SET #state = :state, outcome_attempt_id = :attempt, dispatch_attempted = :sent, outcome_code = :code, updated_at = :at",
                    "ConditionExpression": "#state = :expected AND request_sha256 = :request",
                    "ExpressionAttributeNames": {"#state": "state"},
                    "ExpressionAttributeValues": wire(
                        {
                            ":state": state,
                            ":expected": expected,
                            ":request": self.row["request_sha256"],
                            ":attempt": value["attempt_id"],
                            ":sent": value["execution_claimed"],
                            ":code": value["code"],
                            ":at": value["updated_at"],
                        }
                    ),
                }
            },
        ]


def verification(reviews, approval_id):
    reviews.detail_visible(approval_id)
    row = reviews.get("REVIEW_EXECUTION#" + reviews.namespace + "#" + approval_id, "META")
    require(row is not None, "review_execution_not_found", 404)
    # A retained worker observation is not independent verification of AWS state.
    return {
        "execution": public(row),
        "effective_state": "unknown" if row["state"] == "sending" else row["state"],
        "external_effect_verified": False,
        "retry_allowed": False,
    }


def compile_replay(scope, operation, table):
    require(
        isinstance(operation, dict)
        and set(operation) == {"kind", "integration_id", "object_id", "basis"}
        and operation["kind"] == "ingestion.replay"
        and operation["basis"] == "original_snapshot",
        "reviewed_replay_requires_original_snapshot",
    )
    name, object_id = text(operation["integration_id"], 128), text(operation["object_id"], 128)
    source_key = {"pk": "INTEGRATION#" + name, "sk": "JOB#" + object_id}
    source = table.get_item(Key=source_key, ConsistentRead=True).get("Item")
    require(
        source and source.get("status") in {"DISPATCHED", "PARTIAL", "QUARANTINED"},
        "replay_source_not_terminal",
        409,
    )
    config = table.get_item(Key={"pk": source_key["pk"], "sk": "CONFIG"}, ConsistentRead=True).get(
        "Item"
    )
    require(
        config and config.get("enabled") is True and int(config.get("rev", 0)) > 0,
        "replay_binding_disabled_or_unversioned",
        409,
    )
    require(
        source.get("bucket") == config.get("bucket")
        and source.get("key", "").startswith(config["prefix"])
        and source.get("version_id") not in {None, "", "null"},
        "replay_source_binding_changed",
        409,
    )
    require(
        isinstance(json.loads(source["rules_json"]), list)
        and isinstance(json.loads(source["lists_json"]), dict),
        "replay_snapshot_invalid",
        409,
    )
    from ..infra.parser_runtime import allowed_parser_arns

    parser = source["config"]["parser"]
    require(
        parser.get("kind") == "builtin" or parser.get("version_arn") in allowed_parser_arns(),
        "replay_parser_version_not_allowed",
        403,
    )
    dependencies = json.loads(canonical({"source": source, "binding": config}))
    fixed = plan(
        {
            "operation": "configuration.write",
            "content_sha256": digest(operation),
            "dependencies_sha256": digest(dependencies),
            "response_required": False,
            "targets": [
                {
                    "target_id": scope,
                    "registration_rev": 0,
                    "snapshot_sha256": digest(dependencies),
                    "expected_revisions": {"integration": int(config["rev"])},
                }
            ],
        }
    )
    names = {"#f" + str(i): name for i, name in enumerate(sorted(source))}
    values = {":f" + str(i): source[name] for i, name in enumerate(sorted(source))}
    fences = [
        {
            "ConditionCheck": {
                "TableName": table.name,
                "Key": wire(source_key),
                "ConditionExpression": " AND ".join(k + " = :" + k[1:] for k in names),
                "ExpressionAttributeNames": names,
                "ExpressionAttributeValues": wire(values),
            }
        },
        {
            "ConditionCheck": {
                "TableName": table.name,
                "Key": wire({"pk": source_key["pk"], "sk": "CONFIG"}),
                "ConditionExpression": "rev = :rev",
                "ExpressionAttributeValues": wire({":rev": int(config["rev"])}),
            }
        },
    ]
    return {
        "plan": fixed,
        "material": {"content": operation, "dependencies": dependencies},
        "writes": [],
        "fences": fences,
        "result": {
            "kind": "reviewed_job",
            "job_kind": "ingestion.replay",
            "state": "queued",
            "stored": False,
            "runtime_activation": "not_applicable",
            "operation": operation,
        },
    }


class ReplayGuard(RollbackGuard):
    def __init__(self, approval_id, table):
        super().__init__(approval_id, table, None, kind="ingestion.replay")

    def compile(self):
        return compile_replay(self.owner, self.row["operation"], self.actions)

    def claim(self):
        fences = self.authorize()
        source = self.prepared["material"]["dependencies"]["source"]
        effect = "REPLAY_EFFECT#" + digest({"owner": self.owner, "source": source})
        writes = [
            *fences,
            self.store.put({"pk": effect, "sk": "CLAIM", "approval_id": self.approval_id}),
            {
                "Update": {
                    "TableName": self.table,
                    "Key": wire({"pk": self.pk, "sk": "META"}),
                    "UpdateExpression": "SET #state = :sending, dispatch_attempted = :yes",
                    "ConditionExpression": "#state = :queued",
                    "ExpressionAttributeNames": {"#state": "state"},
                    "ExpressionAttributeValues": wire(
                        {":sending": "sending", ":queued": "queued", ":yes": True}
                    ),
                }
            },
        ]
        try:
            self.store.transact(writes)
        except CaseError:
            if not self.store.get(effect, "CLAIM"):
                raise
            self.client.update_item(
                TableName=self.table,
                Key=wire({"pk": self.pk, "sk": "META"}),
                UpdateExpression="SET #state = :blocked, error_code = :error, dispatch_attempted = :no",
                ConditionExpression="#state = :queued",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues=wire(
                    {
                        ":blocked": "blocked",
                        ":error": "prior_replay_requires_reconciliation",
                        ":no": False,
                        ":queued": "queued",
                    }
                ),
            )
            return None
        return source

    def finish(self, state, code):
        require(state in {"succeeded", "failed", "unknown"}, "invalid_replay_outcome")
        self.client.update_item(
            TableName=self.table,
            Key=wire({"pk": self.pk, "sk": "META"}),
            UpdateExpression="SET #state = :state, outcome_code = :code",
            ConditionExpression="#state = :sending",
            ExpressionAttributeNames={"#state": "state"},
            ExpressionAttributeValues=wire({":state": state, ":sending": "sending", ":code": code}),
        )


def cancel(reviews, approval_id, body):
    """Cancel only before the worker's permanent effect claim, never undo an effect."""
    from ..management.approval_contract import integer

    require(
        isinstance(body, dict) and set(body) == {"expected_rev", "request_id", "reason"},
        "invalid_job_cancellation",
    )
    integer(body["expected_rev"], 1)
    reviews.command(body["request_id"], body["reason"])
    detail = reviews.detail_visible(approval_id)
    fixed = detail["binding"]["plan"]
    targets = [t["target_id"] for t in fixed["targets"]]
    executor = reviews.authority_for(reviews.actor, "mutate", targets, operation=fixed["operation"])
    if fixed["response_required"]:
        reviews.authority_for(reviews.actor, "response", targets, operation=fixed["operation"])
    require(reviews.clock() + 5 < executor["expires_at"], "cancellation_authority_expired", 403)
    pk = "REVIEW_EXECUTION#" + reviews.namespace + "#" + approval_id
    row = reviews.get(pk, "META")
    require(row and row.get("kind") == "reviewed_job", "reviewed_job_not_found", 404)
    require(int(row["approval_rev"]) == body["expected_rev"], "approval_revision_conflict", 409)
    fingerprint = digest({"body": body, "actor": reviews.actor})
    prior = reviews.get(pk, "CANCEL")
    if prior:
        require(prior["request_sha256"] == fingerprint, "cancellation_conflict", 409)
        return {"execution": public(row), "idempotent": True}
    require(row["state"] == "queued", "job_already_started_or_terminal", 409)
    result = {
        **row,
        "state": "cancelled",
        "dispatch_attempted": False,
        "cancelled_by": reviews.actor,
        "cancelled_at": int(reviews.clock()),
    }
    # A conditional replacement races against the very same META claim in each
    # existing worker. Whichever transaction wins excludes the other.
    reviews.transact(
        [
            {
                "Put": {
                    "TableName": reviews.table,
                    "Item": wire(result),
                    "ConditionExpression": "#state = :queued AND request_sha256 = :request",
                    "ExpressionAttributeNames": {"#state": "state"},
                    "ExpressionAttributeValues": wire(
                        {":queued": "queued", ":request": row["request_sha256"]}
                    ),
                }
            },
            reviews.put(
                {
                    "pk": pk,
                    "sk": "CANCEL",
                    "event": "cancelled",
                    "actor": reviews.actor,
                    "request_sha256": fingerprint,
                    **body,
                }
            ),
        ]
    )
    return {"execution": public(result), "idempotent": False}
