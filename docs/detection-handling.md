# Detection handling: operator and acceptance guide

Status: implemented and verified locally in the 2026-11-10 handling continuation.
This is a candidate operator guide, not evidence of a deployed release. Use the
pinned release's execution/acceptance record and the
[automated QA guide](qa.md) for remaining gates.

## Ownership and behavior

Core owns handling for each detection. In single-account mode the interface,
Deploy and MCP use Core. In multi-account mode they use Fleet; Fleet forwards an
explicit handling edit/read/history request to the selected registered Core and
projects its metadata events into the local detection index. List/summary/detail
browsing still reads Fleet storage without contacting every account. An offline
Core leaves collected evidence visible, but current handling/history and edits
are unavailable. No alternative connection or local write is substituted.

Handling includes `status` (`open`, `acknowledged`, `resolved`, `dismissed`),
`disposition` (`untriaged`, `true-positive`, `benign-expected`, `false-positive`,
`duplicate`, `insufficient-context`), optional assignment reference, a note up to
2,000 characters and up to five manual SIEM incident references. Reopening sets
status to `open`; changing disposition does not change status. Every edit needs
a reason, current `expected_rev` and a stable 32-character lowercase hexadecimal
`request_id`. Initial untouched handling is revision zero. Every accepted edit,
including an otherwise identical state, advances the revision once.

External references contain `integration_id`, `incident_id`, HTTPS `url` without
embedded credentials, and a separately reported `status`. Core labels them
`provenance=manual`, `sync_state=unverified`, `last_synced_at=null`. Clients cannot
claim a successful SIEM synchronization. Changing either status does not change
the other. Automatic SIEM status synchronization is still pending.

The atomic transaction writes handling, its immutable before/after audit event,
the permanent request receipt, the query projection and a feed event. It does not
modify evidence or run notifications/response actions. An identical retry by the
same signer returns the original receipt, even after later edits. A changed body
or signer with that request ID conflicts. Concurrent edits with the same revision
cannot both succeed. After a lost response, retry the **same body and ID**, or read
current state before making a different edit. Never generate a new ID merely to
retry an uncertain write.

Core audit attribution is the verified AWS principal ID from API Gateway. In Fleet
mode this is the Fleet forwarding function's role, not an asserted human identity.
The SaaS audit separately records its authenticated user and the same request ID.
End-to-end verified human delegation remains a release/design gate. Assignment
is a label, not an access grant; the web only assigns current tenant members.
Core metadata/audit/request receipts have no TTL in this implementation. Detection
evidence keeps its existing retention; handled evidence is not automatically
pinned. Expired evidence blocks new edits, while existing handling/history remains
readable through the dedicated API. Retention/export policy remains P2/P7 work. Explicit [case attachments](operational-cases.md) now retain separate verified snapshots; handling alone still does not pin evidence.

## Installation and upgrade checks

1. Build reviewed compatible candidates through Deploy. Upgrade Fleet/readers
   before enabling Core feed **1.2.0**; older Fleet readers reject this version.
   Fleet continues accepting feed 1.0/1.1, but handling requires the new Core.
   Native entries, backfills and handling updates use the current feed version.
   Physical feed binding, restored-resource orchestration and coordinated
   activation remain gates in the [recovery guide](detection-feed-recovery.md).
   Do not interpret these instructions as permission for an unattended upgrade.
2. Inspect `/status` (Core) or `/v1/status` (Fleet) for
   `capabilities.detection_handling == "1.0.0"`. Core additionally advertises
   `detection_feed == "1.2.0"`. Existing evidence and the `by-day` GSI remain in
   place: metadata is hydrated with bounded local BatchGetItem reads. Inspect the
   compiled IAM roles for BatchGetItem on the detection table and scoped handling
   writes before deployment. No GSI replacement is required by this feature.
3. Use IAM/SigV4. Core's `management/triage` tier permits reads and handling edits,
   with no rule/configuration or response authority. Observer and delivery cannot
   edit handling; operator, responder and administrator can. For Fleet, set
   `allow_triage: true` explicitly in the reviewed registration, independently of
   `allow_writes`. Generic member proxy writes cannot bypass this flag.
4. Re-run `opencdr-deploy fleet agents bootstrap --file agent.json --core-profile
   CORE_PROFILE --fleet FLEET_NAME` to review required Core trust principals.
   With triage enabled it also includes `ManagementTriageRoleArn` and `ApiRoleArn`.
   Apply the reviewed exact principal list through the normal Core deployment
   procedure, then update/register the agent with Fleet administrator access.
   Bootstrap only prints the trust plan; it does not apply it. The detection
   worker has no Core handling-write permission. Local projection updates require
   DynamoDB UpdateItem on Fleet's detection table.
5. Canonical web integration is a separate application rollout. Review its actual
   schema history and IAM/delegation bindings before enabling triage. Historical
   preview migrations from another checkout must not be applied to the real app.
   Engine acceptance does not establish browser or hosted-client acceptance.

## Manual direct and Fleet checks

Choose a retained test detection and record its evidence hash, expiry and current
handling revision before editing. Use a reviewed IAM connection JSON (no AWS keys):

```json
{
  "url": "https://API_ID.execute-api.us-east-1.amazonaws.com/dev",
  "auth_mode": "iam",
  "aws_profile": "CORE_PROFILE",
  "access": "triage",
  "deployment": {
    "account_id": "850695279560",
    "home_region": "us-east-1",
    "stage": "dev"
  }
}
```

Replace API ID, profile, stage and region with the verified target; the region
above is illustrative. Fleet test account is `735252692417`. Never infer a region
or profile from the account number.

```bash
opencdr-deploy api request GET '/status' --connection core-iam.json
opencdr-deploy api request GET '/detections/handling?detection_id=DETECTION_ID' --connection core-iam.json
```

Write `handling-update.json` with the revision just read (zero only if untouched):

```json
{
  "expected_rev": 0,
  "request_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "reason": "Manual acceptance: acknowledged and linked to SIEM",
  "changes": {
    "status": "acknowledged",
    "disposition": "true-positive",
    "note": "Investigate and respond through the authorized SIEM workflow.",
    "external_refs": [{
      "integration_id": "test-siem", "incident_id": "TEST-1",
      "url": "https://siem.example/incidents/TEST-1", "status": "open"
    }]
  }
}
```

```bash
opencdr-deploy api request PUT '/detections/handling?detection_id=DETECTION_ID' --connection core-iam.json --file handling-update.json
opencdr-deploy api request GET '/detections/handling/history?detection_id=DETECTION_ID&limit=20' --connection core-iam.json
opencdr-deploy api request GET '/detections?status=acknowledged&has_incident=true' --connection core-iam.json
```

Use a unique request ID for each new edit, and percent-encode detection IDs in
query strings. Repeat the exact PUT once: revision/history/feed change count must
not increase. Then change the body with the same request ID: expect 409. Make two
new requests against the same current revision: exactly one may succeed. Read the
new revision, resolve, then reopen using new IDs and reasons. Confirm evidence,
expiry and response/notification counts remain unchanged throughout.

For Fleet use its dedicated route, with a saved triage or higher connection:

```bash
opencdr-deploy fleet request GET '/v1/agents/AGENT_ID/detections/handling?detection_id=DETECTION_ID' --fleet FLEET_NAME
opencdr-deploy fleet request PUT '/v1/agents/AGENT_ID/detections/handling?detection_id=DETECTION_ID' --fleet FLEET_NAME --file handling-update.json
opencdr-deploy fleet request GET '/v1/agents/AGENT_ID/detections/handling/history?detection_id=DETECTION_ID&limit=20' --fleet FLEET_NAME
opencdr-deploy fleet request GET '/v1/detections?agent_ids=AGENT_ID&status=acknowledged&has_incident=true' --fleet FLEET_NAME
```

A confirmed Fleet edit returns `projection_state=pending` and `refresh_queued`.
Neither guarantees collection has completed. Poll the indexed query and collection
status until the same handling revision appears; it must never create a second
detection. Disable triage for one agent and retry with a new request ID: expect
403 before forwarding. Try observer, missing IAM identity, an unknown agent and
an unbound tenant deployment; each must fail without mutation. Simulate Core
unavailability and a response lost after commit. Never display an uncertain write
as confirmed or silently retry with a fresh ID.

In the web `/app/detections/engine` preview, repeat status/disposition/assignment,
manual SIEM reference and history operations as analyst and viewer. Check labels
for unverified SIEM status, Fleet synchronization, stale collection and unknown
write outcomes. History uses explicit page links. The existing `/app/detections`
and `/app/incidents` workflows remain separate until P7; this is not a migration
or case-service acceptance. MCP offers `opencdr_detection_handling` and
`opencdr_detection_handling_update`; the `triage` profile exposes only reads and
handling edits. Fleet MCP requires an explicit agent ID and uses the dedicated
Fleet route.

## Measurement points and acceptance targets

These are proposed acceptance targets, not measured live results or a cost quote.
Use synthetic detections in both modes and save raw traces/counts with run IDs.

| Measure | Where and how | Proposed pass rule |
| --- | --- | --- |
| Edit correctness | Core state + audit + feed sequence, before/after evidence hash/TTL | One revision/audit/event per unique accepted request; no evidence/TTL change |
| Retry/conflict behavior | Lost reply, identical retry, conflicting body, concurrent revision | Original receipt on exact retry; 409 on conflicts; no duplicate metadata event |
| Fleet convergence | Core handling.updated_at to indexed handling.rev, collection status | Under normal load, p95 within 2 configured poll periods + 60 seconds; record backlog and pauses separately |
| Query latency | List/summary/detail HTTP timings at 100 accounts and representative retention | Proposed p95 <2 seconds for a normal list page; partial summaries visibly marked; tune using measured results |
| Local query work | DynamoDB consumed capacity, API traces, query evaluated_records/index_queries | Zero member HTTP calls for indexed browsing; no per-row evidence reads; at most 3 BatchGetItem attempts per index page |
| Negative authorization | Observer/delivery, disabled triage, forged actor, cross-tenant/scope | Zero unauthorized writes or returned cross-scope data |
| Side effects | Notification and IR queues/audit during metadata-only edits/backfill | No notification, response or paid-service operation caused by handling edits |
| Storage/cost | Feed/table item sizes, transaction counts, BatchGetItem capacity, Lambda duration, API/S3 usage | Record observed usage; compare 1/5/15-minute detection polling. Do not equate 2 detections/day with low polling cost |
| History/retention | Expire evidence in disposable fixture; inspect audit/request rows | Edits blocked; existing history retained; explicitly record unbounded audit retention pending lifecycle policy |

For the 100-account fixture, state explicitly whether “2 detections/day” means
per account or total, plus retention, edits/detection and polling cadence. Measure
both interpretations if still unspecified. Handling edits add a six-operation
DynamoDB transaction (including journal head/index/state/audit/request/event),
reads and a feed item; large evidence may use S3. Query metadata hydration adds
local table reads, including on old deployments without handling projections.
Batching reduces calls, not the underlying read-capacity charge. Sparse-window
summaries remain bounded and may return a lower bound. No Aurora migration or
unmeasured cost claim is justified by this implementation.
