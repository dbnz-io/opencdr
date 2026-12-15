# Operational cases: owner deployment and acceptance guide

P2 and subsequent native P7 recovery passed isolated engine acceptance. Use the
[dated handoff](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/operator-walkthrough.md) with pinned candidate
artifacts and IAM. Public release, complete assessment and independent owner
acceptance remain separate. Application/SaaS migration is deferred to P10.

## Ownership and scope

Standalone Core owns cases in its account. Fleet owns multi-account cases in its
organization-local security account. The web, Deploy and MCP use that configured
authority. Fleet case operations use its own stored detections and retained
snapshots; they do not call member Core APIs. An offline member therefore does
not prevent attaching evidence already collected and still retained by Fleet.
An absent/expired source cannot be attached for the first time.

Cases track `open`, `investigating`, `contained`, or `closed`, with severity
`critical`, `high`, or `medium`, title, description, assignment, notes and history.
These labels do not execute investigations, prove remediation, change detection
handling or synchronize SIEM incidents. Active-case lookup and authenticated connector-reported SIEM status are available
in the candidate; see [the connector/outcome guide](case-connectors-and-outcomes.md). Engine rule-to-case routing is covered by P6 acceptance; migration of application
cases, hosted consumers and service execution remains deferred to P10.

The explicit `agent_ids` scope has 1–100 members and is immutable. **Every account
must be authorized before any case title, summary, count, note or evidence is
returned.** List filters narrow that scope; they never grant permission. A case
spanning accounts A/B is hidden from a reader authorized only for A, even if the
reader selects A. Web responses receive another tenant/deployment scope check.
Assignment is a label, not an access grant.

Core grants the deployment's canonical `ACCOUNT:REGION:STAGE` scope to its IAM
readers. Fleet requires a stored grant for each canonical AWS principal, including
administrators. `/v1/case-access` GET identifies the verified signer and its grant.
Only an administrator may PUT a grant or inspect another principal. A new grant
uses revision 0. An empty `agent_ids` revokes it. New case writes transactionally
check the grant revision, so a concurrent revocation prevents commit. Requests
that begin after revocation cannot replay old receipts. Reads authorize at request
start; revocation cannot recall a response already in flight.

Use separate IAM roles for different tenants/account grants. If the SaaS shares
one role across multiple tenants, the engine sees the combined service grant;
web tenant checks do not become end-to-end human delegation. Verified human
identity propagation remains a release gate. The engine records the immutable
AWS principal ID; the web separately records the authenticated user and request ID.

The lookup requires `agent_id`, `detection_id` and selected `agent_ids` (CSV).
A 404 means no accessible active case in that scope, never proof of global absence.

## Storage and write behavior

Each authority adds a dedicated on-demand DynamoDB `CaseTable` and S3 `CaseBucket`.
The table has PITR and no TTL. Both resources use Retain on deletion/replacement.
The bucket has encryption, versioning, blocked public access and TLS-only policy,
with no expiry lifecycle. Neither reuses expiring detection storage. Outputs
`CaseTableName` and `CaseEvidenceBucketName` identify them for measurement/recovery.

A transaction commits the revised case, append-only event, durable request receipt,
active detection locks and (Fleet) grant-revision check. Triage and higher may
mutate cases. Observer cannot write; delivery/polling roles have no case write
permission. Runtime DeleteItem is restricted to active link rows; there is no case,
audit, receipt or evidence-delete API. Account-grant writes are administrator-only.

Each operation needs a reason and stable 32-character lowercase hexadecimal
`request_id`; all changes to existing cases also require `expected_rev`. Create
assigns a deterministic case ID from signer/request ID and begins at revision 1.
The same signer/body/ID returns its original receipt after a lost reply, even if
later edits exist. Changed requests or revisions return 409. Never change the
body while retrying an unknown outcome. Reload before making a different edit.

An attachment is identified by agent plus detection ID, preventing collisions
between accounts. The engine verifies source identity/hash, stores canonical
content-addressed evidence using a conditional S3 put, then commits its metadata.
Reads verify the retained hash. Closing atomically releases every active link;
reopening must reacquire every link or conflicts without partial changes. Detach
retains the snapshot and history. Reattachment can reuse verified retained bytes
after source expiry. A closed case can be edited/noted/detached but cannot accept
new attachments until reopened.

Limits: 30 retained attachment identities per case (detaching does not free that
budget), 1 MB per snapshot, 150 KB case metadata, 24 KB request body, 200-character
title, 4,000-character description/note and 1,000-character reason. History/list
pages accept 1–50 entries, default 20. Lists use stable case ID order, not creation
order. `page_count` counts returned authorized cases only. Filtering is bounded:
an empty page with `next_cursor` is incomplete, so continue paging. Cursors are
scope-bound positions with a one-hour expiry; they are not authorization tokens
or a promise of a consistent snapshot across edits. Broad ordering/progress
metadata is observable; protected case content is not returned.

These are application-level append-only records and hash-checked snapshots, not
S3 Object Lock/WORM or an independently signed audit archive. Failed case commits
can leave unreferenced content-addressed S3 objects; they are not successful
attachments. An orphan cleanup/export policy and rehearsed coordinated case
restore remain release/retention work. Do not expire these resources independently.

## Deployment preparation

Follow the pinned [engine operator walkthrough](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/operator-walkthrough.md)
and dated handoff; no source compilation or web deployment is required. Verify the
actual account/region/stage, case capability, retained CaseTable/CaseBucket and IAM
observer/triage/administrator endpoints. Fleet case grants are distinct from the
member's `allow_triage` flag. Retired p1/p7 Fleet compute must not be silently
recreated. The canonical application repository remains unconfirmed and all
web/mobile/app instructions are outside this engine handoff.

## Manual flow using Deploy

Use the reviewed IAM `core-iam.json` from the [handling guide](detection-handling.md).
Discover the scope and signed principal without writing:

```bash
opencdr-deploy api request GET '/status' --connection core-iam.json
opencdr-deploy api request GET '/case-access' --connection core-iam.json
opencdr-deploy fleet request GET '/v1/status' --fleet FLEET_NAME
opencdr-deploy fleet request GET '/v1/case-access' --fleet FLEET_NAME
```

For Fleet, get the **actual web/triage connection signer's** canonical principal
using that connection. Save `case-grant.json` with its current revision (0 if
missing), a new request ID and registered agent IDs. Use administrator credentials
to apply it; a displayed role name or ARN is not the immutable principal ID.

```json
{
  "principal": "aws:735252692417:AROA_REPLACE_WITH_ACTUAL_IMMUTABLE_ID",
  "agent_ids": ["MEMBER_A", "MEMBER_B"],
  "expected_rev": 0,
  "request_id": "11111111111111111111111111111111",
  "reason": "Grant reviewed test case account scope"
}
```

```bash
opencdr-deploy fleet request PUT '/v1/case-access' --fleet ADMIN_FLEET_NAME --file case-grant.json
```

Placeholders must be replaced; example request IDs are for one isolated run only.
Generate new 32-hex IDs for each new edit and preserve them for retries. Prepare
`case-create.json`:

```json
{
  "request_id": "22222222222222222222222222222222",
  "reason": "Manual acceptance case",
  "title": "Test detection review",
  "description": "Investigation remains in the SIEM",
  "severity": "high",
  "agent_ids": ["REPLACE_WITH_AUTHORIZED_AGENT_ID"]
}
```

```bash
opencdr-deploy api request POST '/cases' --connection core-iam.json --file case-create.json
opencdr-deploy fleet request POST '/v1/cases' --fleet FLEET_NAME --file case-create.json
```

Run each against its own scope/connection fixture; record the returned `case_id`
and revision. For other routes, prefix Core paths with `/v1` when using Fleet's
`fleet request` command. No additional management client is required.

| Operation | Core method/path | Body beyond request_id/reason |
| --- | --- | --- |
| List | GET `/cases?limit=20&agent_ids=AGENT_ID` | none; follow next_cursor |
| Read | GET `/cases/CASE_ID` | none |
| Edit/close/reopen | PUT `/cases/CASE_ID` | expected_rev, changes: title/description/severity/status/assigned_to |
| Note | POST `/cases/CASE_ID/notes` | expected_rev, text |
| Attach | POST `/cases/CASE_ID/detections` | expected_rev, agent_id, detection_id |
| Detach | POST `/cases/CASE_ID/detections/detach` | expected_rev, attachment_id |
| History | GET `/cases/CASE_ID/history?limit=20&after=0` | none; follow next_after |
| Evidence | GET `/cases/CASE_ID/evidence?attachment_id=ATTACHMENT_ID` | none |

Attach a retained signal and a correlated alert. Create a second case, try the
same active detection and expect 409. Close the first case, attach it to the
second, then reopen the first: expect 409 with its status/history unchanged.
Close the second and retry the unchanged reopen request to confirm success.
Retry a successful request byte-for-byte and confirm no extra revision/event.
Use a different body with the same ID and confirm 409. For an existing-case
mutation, retry from a different signer and confirm denial/conflict. Creation IDs
are signer-scoped: changing signers can create a different case and must not be
used to retry an uncertain creation. Keep the same signed connection or inspect
existing cases before a new creation.

Run grant tests with separate narrow roles: deny writes for observer; deny reads
before a Fleet grant; revoke and deny subsequent writes/retries; scope a case to
A/B and confirm A-only readers cannot retrieve/list its title, notes, counts or
evidence. Verify a source mismatch cannot attach. In an isolated disposable
fixture, expire the source and confirm retained evidence, detach and reattachment
still work. A missing/corrupt retained object must return 410/502 without displaying
unverified evidence. Do not corrupt retained evidence in a shared deployment.

For web acceptance, log in as analyst and viewer, exercise creation, assignment,
notes, all statuses, attachments, evidence and history pagination. Open a detection
in `/app/detections/engine`, follow **Open engine cases to link this detection**,
and attach it to an authorized case. Test cross-tenant URLs, forged case IDs,
foreign assignments, service-grant revocation, stale forms and lost replies.
Confirm no automatic retry; the unchanged form preserves its request ID. Existing
workspace cases and SIEM investigations must remain separate throughout preview.

MCP provides `opencdr_cases_list`, `opencdr_case_read`, and triage-only
`opencdr_case_mutate`; `opencdr_fleet_case_access` is Fleet-administrator-only.
Case read views are case/history/evidence/access. Fleet tools use the central
case authority, never the member proxy. Test observer/triage/admin profiles.

## KPIs and measurement points

Record mode, artifact hashes, account count, window, sample count and request IDs
alongside measurements. These are acceptance targets, not measured production
results. Use both low-volume steady state and a burst fixture.

| Measurement | Point / target |
| --- | --- |
| Unauthorized content returned | Case list/detail/history/evidence plus web tenant tests; exactly 0 protected cases/fields |
| Duplicate accepted operations | Case revisions, audit and request receipts after retry/races; exactly 0 extra events |
| Active-link violations | One active case per agent+detection across close/reopen races; exactly 0 |
| Retained evidence integrity | Every returned retained snapshot hash matches recorded bytes; 100% |
| Case mutation availability/latency | API Gateway status/latency and Lambda logs by mode; report p50/p95/p99, 4xx conflicts separately from 5xx |
| Central read scale | 100 selected agents; measure pages, DynamoDB consumed capacity/throttles and end-to-end latency; exactly 0 member HTTP calls |
| Revocation behavior | Revoke grant during/after request and inspect receipt/audit; no commits under stale grant revision |
| Durable storage growth | CaseTable bytes/items, audit/receipt growth and CaseBucket bytes/versions/orphans; report per case and per attachment |
| Monthly cost estimate | Measured read/write units, PITR size, S3 requests/retained bytes, Lambda duration, API Gateway and logs; state traffic/retention assumptions |
| Human audit completeness | Engine signer/request ID joined to web user audit; report missing web copies separately; do not label this verified delegation |

There is no provisioned database floor or per-case polling loop. New permanent
case/evidence storage still accumulates: at low detection rates, existing polling,
API/log traffic and PITR may dominate. Measure before comparing this model with a
database replacement. Do not claim a current AWS price or a measured dollar total
from local Moto tests. Per-case retention/export/recovery policy is still required.
