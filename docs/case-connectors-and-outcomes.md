# Case connectors and response outcomes: deployment and assessment supplement

This P2 candidate is locally implemented, not deployed or released. Use it with
[operational cases](operational-cases.md), [detection handling](detection-handling.md)
and the [automated QA guide](qa.md).
The SIEM provider has not been selected; this is a vendor-neutral reporting
contract. No native provider poller, credentials store or scheduled SIEM fetcher
is included. Investigations continue to run in the SIEM.

## Ownership and routes

| Operation | Standalone | Multi-account |
| --- | --- | --- |
| Active case lookup | Core `GET /cases/active` | Fleet `GET /v1/cases/active` |
| Connector binding | Core `/case-integrations/{id}` | Fleet `/v1/case-integrations/{id}` |
| Connector report | Core `/cases/{case_id}/external-status` | Fleet `/v1/cases/{case_id}/external-status` |
| Response/rollback observations | Core `GET /detections/outcomes` | Fleet `GET /v1/agents/{id}/detections/outcomes` |
| One attempt's history | Add `/history` | Add `/history` |

Case lookup and connector reports use the owner's local case table. They do not
contact member agents. Outcome reads explicitly contact only the selected Core;
they do not add fanout to detection lists or summaries. An unavailable Core is
an unavailable history, never a successful empty result or direct-Core fallback.

`active_case_lookup`, `case_external_status`, and Core `response_outcomes` advertise
version `1.0.0`. Fleet advertises `response_outcome_reads: 1.0.0`; the selected
Core must separately advertise its outcome capability. Deploy can make all these
requests; MCP adds `opencdr_case_active`, administrator-only
`opencdr_case_integration`, and read-only `opencdr_response_outcomes`.

The web previews display an accessible active case, connector-reported SIEM
status and its synchronization health, and on-demand response observations.
They remain separate from the existing workspace until P7 migration. Manual
SIEM references on detection handling remain **manual/unverified** and are not
promoted into connector reports.

## Deploy and bind a connector

1. Package the exact reviewed Core/Fleet candidates through Deploy; inspect
   compiled IAM and HTTP routes before installation. This run did not package
   or deploy them. Preserve the existing CaseTable and its PITR; no new table
   or web database migration is introduced by this supplement.
2. Provision a dedicated connector role in the relevant AWS owner account (or
   an explicitly trusted account), using short-lived credentials. Restrict its
   caller IAM policy to the deployment's integration entry point, specifically
   POST reports and GET status. Do not give it administrator/triage entry points.
   Include the approved principal in Core's management resource policy where
   required. A role allowed to invoke administrator routes remains an admin;
   choosing a connection label is not an IAM restriction.
3. Obtain the real role's immutable IAM `RoleId`, for example with your approved
   AWS profile's `iam get-role`. Combine partition, role account and RoleId into
   `aws:ACCOUNT_ID:AROA...`; do not use its ARN or a session name as the binding.
   Do not recreate the role and assume the old binding still authorizes it.
4. An administrator reads the current binding (404 means revision 0), then uses
   Deploy to PUT this body to `/case-integrations/siem` (Fleet adds `/v1`). Replace
   every example value and use a new 32-hex request ID for each new change:

```json
{
  "expected_rev": 0,
  "request_id": "11111111111111111111111111111111",
  "reason": "Authorize the reviewed SIEM status connector",
  "principal": "aws:735252692417:AROA_REPLACE_WITH_ACTUAL_ROLE_ID",
  "agent_ids": ["MEMBER_A", "MEMBER_B"],
  "enabled": true,
  "incident_origin": "https://siem.example.test",
  "max_age_seconds": 3600
}
```

The scope must cover **every account in a case**, not just its selected detection.
Core scope uses `ACCOUNT:REGION:STAGE`; Fleet uses registered agent IDs. The origin
must be canonical HTTPS with no path, trailing slash, credentials or custom port.
`max_age_seconds` is 60–604800. It determines stale display, not a polling schedule.

5. Configure a secret-free Deploy connection with `access: integration`, verified
   deployment identity and the connector's AWS profile. Core uses the existing
   IAM connection JSON; Fleet's saved connection supports the same access tier.
   The transport signs `/management/integration/...`. Human web/MCP profiles do
   not acquire connector access. Verify GET status before sending reports.
6. Have the trusted adapter authenticate to its SIEM, read the incident and send:

```json
{
  "request_id": "22222222222222222222222222222222",
  "reason": "Read incident state from the configured SIEM",
  "integration_id": "siem",
  "incident_id": "INC-123",
  "sequence": 1,
  "result": "ok",
  "url": "https://siem.example.test/incidents/INC-123",
  "status": "in_progress",
  "source_updated_at": "2026-11-10T10:00:00Z"
}
```

```bash
opencdr-deploy api request POST '/cases/CASE_ID/external-status' --connection connector-core.json --file report.json
opencdr-deploy fleet request POST '/v1/cases/CASE_ID/external-status' --fleet CONNECTOR_FLEET --file report.json
```

Run the appropriate mode, not both for one operational case. No provider token,
raw incident payload or token-bearing URL belongs in this request. OpenCDR does
not fetch the URL. The adapter must durably maintain a strictly increasing safe
integer sequence per case/integration/incident. Retries preserve the exact body,
sequence and request ID. A successful reply acknowledges the case revision; it
contains no case contents. A lost response can be retried with that same body.
Out-of-order reports, regressed source timestamps, wrong origins, expired role
bindings and partial account scope are rejected. Up to five references per case
are supported; removal/replacement policy is deferred to P6.

For a failed fetch, send the next sequence with `result: error` and `error_code`
one of `unauthorized`, `unavailable`, `rate_limited`, `not_found`,
`invalid_response`. Omit URL/status/source_updated_at. A failure report requires
an existing successful reference and preserves its last known state. An upstream
not-found incident does not silently close or delete the OpenCDR case.

The engine records `authenticated_connector`: it authenticates the reporting AWS
identity, **not the truth of a vendor response**. Use least-privilege vendor
credentials, protect the adapter, and reconcile against the SIEM in acceptance.
Local case status, detection handling, responses and notifications are untouched.

Every report has an atomic case revision, compact retry receipt and audit event.
Concurrent human edits can conflict and must reload. Binding changes are checked
inside the report transaction, preventing a concurrent revocation from committing.
Disabling/rebinding makes displayed status disabled/stale; it does not erase history.
Freshness is computed when reading a case, not retroactively on old retry receipts.

Choose the adapter's schedule explicitly: report changes promptly and successful
heartbeats before `max_age_seconds` expires. Do not replay unchanged reports with
new IDs in a tight loop. Even a successful heartbeat writes retained history.
Use backoff/jitter on provider failures; no polling cadence is imposed by this API.

## Response and rollback history

New Core workers persist `accepted` before evaluating an action and reserve a
permanent execution claim before an effect is possible. They append `succeeded`,
`failed`, `skipped`, `denied`, `dry-run` or `unknown`. `execution_claimed` means the
worker reserved execution; it does not prove a remote effect happened. A failed
operation can have partial effects. An exception after reservation is unknown.
Accepted/started records older than five minutes display `effective_state: unknown`
while preserving the recorded state; there is no read-time write or implied failure.

A history outage before reservation fails closed and returns the SQS item for
retry. A process crash or failed write after reservation never enables automatic
re-execution. Claims have no TTL. Even a fresh queue message for the same
operation/action/module cannot bypass an existing claim. There is no claim-delete
or outcome-write HTTP API. A controlled reconciliation/manual-retry workflow is
still required in P4; do not edit DynamoDB to defeat a claim.

New successful response records preserve their original dry-run mode; rollback
cannot turn them live after a default-setting change. Legacy rollback records
without that field are denied when the journal is enabled, pending a reviewed
migration/reconciliation procedure. Deploying new workers therefore intentionally
changes legacy rollback behavior. Do not bulk-label old actions based on today's
configuration. This is an upgrade gate, not evidence that old actions were safe.

The old rollback enqueue API and `ir-actions` record remain compatibility surfaces.
An enqueue reply or `pending` is not proof of execution. Its request-ticket,
concurrency/reconciliation design still needs the P4 durable job work; use retained
observations to assess what the worker actually reported. No automatic replay or
new approval bypass is introduced here.

```bash
opencdr-deploy api request GET '/detections/outcomes?detection_id=DETECTION_ID&limit=20' --connection core-iam.json
opencdr-deploy fleet request GET '/v1/agents/AGENT_ID/detections/outcomes?detection_id=DETECTION_ID&limit=20' --fleet FLEET_NAME
```

URL-encode opaque detection IDs. For immutable history use `/history` plus
`detection_id` and `attempt_id`. Follow `next_after`; limits are 1–50. Attempt
lists are ordered by stable attempt ID, not timestamp. Revision history is ordered
by revision. Concurrent pagination is not a fixed snapshot. History remains readable
after detection evidence expires, but older executions are not backfilled and a
missing record does not prove no historical response occurred. Payloads contain
bounded identifiers/codes, not raw targets, exceptions, credentials or undo state.

## Manual assessment and measurements

Run in standalone and Fleet modes on exact source/artifact hashes. Record expected
and actual results, sanitized requests/replies, actor IDs, timestamps and costs.
The local tests do not replace these live scenarios:

| Scenario | Required result / measuring point |
| --- | --- |
| Active case in A/B, caller or selection only A | Uniform 404 with no title/count/notes; full authorized A/B can read it; close/detach hides it, reopen restores it |
| Connector identity and entry point | Every human tier rejects reports; dedicated integration rejects case reads, trust changes, config/response writes; wrong role ID fails |
| Report retry/order/time | Lost-reply retry returns original revision without extra audit; changed request ID/body conflicts; older sequence/source time cannot overwrite newer status |
| Revocation race | No report commits after binding revision changes; old receipt cannot bypass disabled access |
| Provider outage | Error/stale/disabled is visible alongside last-known SIEM state; local handling/case status is unchanged |
| Response mode/outcome matrix | Success, partial failure, policy skip, denied, dry-run and ambiguous execution produce distinct observations; compare controlled AWS effects, not HTTP 200 |
| Duplicate/crash/journal outage | Zero duplicate effects; no effect when initial durable writes fail; crash after reservation remains unknown and cannot replay |
| Dry-run rollback upgrade | Original dry-run remains simulated after changing default; legacy unknown-mode actions are denied and listed for reconciliation |
| Selected history through Fleet | Exactly one selected Core consulted; outages are visible; unrelated tenant/deployment responses fail validation; list pages have zero live agent reads |
| Retention/restore | Case, connector, outcome/audit and permanent claim prefixes survive a coordinated restore; an old table restore must never forget a completed effect |

Measure connector `last_attempt_at`, `last_success_at`, source timestamp and
freshness/error ratios. Compare case revision/audit counts before and after each
retry. Measure active lookup and explicit outcome-read p50/p95/p99 separately
from central list latency. Track `IR_OUTCOME_RECORD_FAILED`, unknown attempts,
SQS DLQ depth and oldest-message age; reconcile any unknown before claiming an
execution SLA. Compare attempt IDs with controlled external API observations.

For cost, record request counts, DynamoDB consumed capacity/throttles, retained
bytes by case/outcome/receipt/event/claim prefix, S3 evidence versions and Lambda
billed duration. Report storage growth per active case and per connector heartbeat,
not just per detection. A normal executed attempt creates one summary, three
immutable events and one permanent claim, using transactions; each connector
heartbeat updates a case and adds an event plus a compact receipt. There is no
new always-on database or worker, but retained data grows until an explicit
retention policy exists. Measure against the agreed 100-account workload before
publishing a dollar estimate. Cost, compiled IAM, restore and browser acceptance
remain unmeasured release gates.
