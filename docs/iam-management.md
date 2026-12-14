# IAM management and migration

Core exposes the same management contract beneath `/management/observer`,
`/management/operator`, `/management/responder` and `/management/administrator`.
The local receipt implementation adds `/management/delivery` for consumer state.
`/management/triage` adds detection handling and operational cases without configuration/response authority.
Sign requests with AWS SigV4 for `execute-api` in the agent's home region.
Each entry point invokes a separate Lambda with its own execution role. Permission
comes from that function's deployment configuration, never a request field.

| Entry point | Allowed operations |
| --- | --- |
| observer | Read status, configuration and detection evidence |
| delivery | Status/feed reads and its own delivery consumer registration, read/ack; no configuration or response writes |
| triage | Observer plus detection handling/case edits with revision, reason and idempotency guards |
| operator | Triage plus unarmed rules, lists, notifications and ingestion settings |
| responder | Operator plus armed-rule changes, referenced lists and response rollback |
| administrator | Responder plus responder role mappings |

An operator cannot change the matching conditions of an already armed rule,
remove that rule, or modify a list it references. Analysis and shadow detections
cannot notify, remediate or contribute to production correlations. Explicit
`response_mode: unarmed` suppresses remediation; `dry-run` forces simulation even
when the deployment permits live response. Existing rules without this field retain
their previous response behavior. Catalog loading always strips response actions
unless the operator explicitly supplies `--with-response-modules`.

IAM PUT and DELETE requests require the revision read from the resource as
`expected_rev` (a JSON body field for PUT, query parameter for DELETE). Use zero
only when creating or migrating an unversioned resource. A conflict returns 409;
re-read and review before making a new change. Release application requires the
`plan_digest` returned by `/rule-releases/plan`, supplied as `expected_plan_digest`.
A stale plan fails before any writes. A release is not a cross-record transaction:
inspect `completed` and partial/unknown outcomes before planning again.

For cross-account access, pass the exact Fleet Lambda execution role ARNs in
`managementPrincipalArns` when deploying Core. Fleet's configuration polling and observer roles
can invoke only observer GET routes. Its independent detection worker additionally
has GET/POST access to the delivery consumer prefix; command and rollout workers have separate
operator, responder or administrator roles. Do not grant the poller `sts:AssumeRole`
or command permissions. Both caller and target API policies must allow a
cross-account invocation. See [AWS's policy evaluation rules](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-authorization-flow.html).

Delivery consumers bind names to the Gateway-authenticated immutable IAM
principal ID. Renewed role sessions retain ownership; a recreated role does not.
Other profiles cannot read/write those rows through consumer routes. See the
[receipt protocol and recovery procedure](detection-consumers.md); consumer
registration never resets an existing cursor or changes evidence retention.

New stacks default to `legacyApiEnabled=false`. Existing stacks must explicitly
retain `legacyApiEnabled=true` while migrating callers. The development CI workflow
retains legacy access until repository variable `OPENCDR_LEGACY_API_ENABLED` is set
to `false`. First verify signed status, guarded writes and Fleet polling; then
disable legacy access and revoke unused keys. API key usage quotas do not apply
to IAM routes. `/status.management_api.quota_applies` reports that distinction.

`/status.configuration` exposes a generation and active writer leases. Fleet
reuses a complete snapshot when its generation and registration revision match,
and checks snapshot expiry before reuse. It performs a full reconciliation at
least hourly. Writes outside the API are unsupported: they bypass these revision
and permission checks. Core detection and response continue independently if
Fleet or the SaaS is unavailable.

Handling uses Core-owned audit with the Gateway AWS principal, separate from the
web user audit. Fleet additionally requires `allow_triage`. Read the
[handling deployment/test guide](detection-handling.md) before enabling the new
tiers and feed 1.2.0; the detection worker remains unable to edit Core handling.

Operational cases are IAM-only. See [case ownership, storage, grants and acceptance](operational-cases.md). Fleet cases use local account grants; Core `allow_triage` forwarding is separate. No end-user identity is trusted from a request body.
