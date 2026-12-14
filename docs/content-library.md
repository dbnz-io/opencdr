# Customer-owned content library: deployment and assessment guide

P3 engine authoring/evaluation/import/compilation and P7 native recovery passed
isolated acceptance. Use the [dated engine handoff](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/operator-walkthrough.md)
for pinned candidate artifacts and independent testing. Public promotion and
installed published-version acceptance remain open; web/mobile workflows are P10.

## Ownership and permissions

Standalone Core owns `/library/*`; multi-account Fleet owns `/v1/library/*`.
Fleet uses its own storage and never fans these requests out to member agents.
The library is **owner-wide customer content**, including list values and draft
documents. It is not filtered by agent or case account grants. Each customer
needs a separate trusted owner/connection. Do not share one Fleet library or IAM
signer across unrelated tenants or use it as a multi-tenant MSSP datastore.

IAM observer and triage may read. Operator, responder and administrator may
author. Delivery, integration and legacy API-key callers cannot use these APIs.
The engine derives the canonical signer from API Gateway identity; it rejects
client actor fields. SaaS authoring separately requires `rule:draft`, metadata
edits `rule:manage`, and freezing `release:create`. Trusted delegation records the verified human in the engine together with the
transport principal; service requests retain their AWS identity. The owner-wide
`library` grant is required for delegated authoring. P0 identity acceptance is
recorded separately. P4 still governs durable approvals/jobs; saving a draft or
freezing a snapshot does not grant promotion authority.

## What is retained

Each item has an immutable kind (`signal`, `correlation`, `list`) and runtime ID,
a title/description/archive flag, a monotonic head `rev`, and immutable numbered
versions. A kind/runtime-ID pair can identify only one item, including archived
items. Archive preserves versions and prevents new versions until unarchived.

Versions retain their JSON document, declared provenance, pinned dependencies,
document/artifact SHA-256, creator and creation time. Every head change records
signer, request ID, reason and revision. The API never accepts operational fields
such as case IDs, assignments, runtime revisions or release activation metadata
inside a draft. Document runtime identity must match the item.

Drafts are allowed to be incomplete or invalid runtime rules. Their
`validation_state` is always `not_run`; separate immutable test records contain
the actual disposition and freshness. Provenance supplied to ordinary version
creation remains `verification: caller_declared`. The dedicated Git import route
fetches and checks pinned public GitHub bytes and records `verified_git`. Runtime
imports verify a local Core document or scoped fresh Fleet snapshot and record
`verified_snapshot`, retaining the original observation. No Git credentials are
stored. See the authoring workflow for exact source preview and import fields.

Dependencies are `{content_id, version, artifact_sha256}` pins. Freezing a
snapshot resolves and verifies the declared closure, including stored artifacts.
It rejects missing pins, conflicting versions and checksum failures. A snapshot
contains at most 25 items including dependencies. It stays `state: frozen`,
`validation_state: not_run`, `deployment_state: not_requested`. Editing an item
later cannot alter this snapshot. It is not a `/rule-releases/apply` payload.

The combined candidate adds native validator/evaluator evidence, labelled fixtures,
verified imports, legacy mappings and runtime manifest compilation. These use the
same Core native evaluator sources in both owners, with pinned dependency hashes.
Compilation emits lists independently of rule manifests; no authoring operation
promotes runtime content. P4 approval/job enforcement and P7 cutover remain separate.
Local implementation does not establish live acceptance.

## API contract

The prefix below is `/library` in Core and `/v1/library` in Fleet. All successful
responses include the deployment owner. The published
[JSON Schema](../management/schemas/content-library.schema.json) describes public
records/artifacts without that envelope; both OpenAPI documents describe routes.

| Method and suffix | Request / result |
| --- | --- |
| GET `/items`, `/releases` | `limit` 1–50 (default 20), `after` from `next_after`; items, page_count, next_after. Rule filters apply to `/items`. |
| POST `/items` | kind, runtime_id, title, description, request_id, reason; returns item |
| GET `/items/{id}` | Current item metadata |
| PUT `/items/{id}` | title, description, archived, expected_rev, request_id, reason; returns item |
| GET `/items/{id}/versions` | Numeric `after`; immutable version metadata in ascending version order |
| POST `/items/{id}/versions` | document, dependencies, provenance, expected_rev, request_id, reason; returns item and version |
| GET `/items/{id}/versions/{n}` | Immutable version metadata |
| GET `/items/{id}/versions/{n}/artifact` | Metadata and checksum-verified artifact |
| GET `/items/{id}/history` | Numeric `after`; audit events in ascending revision order |
| POST `/releases` | title, description, items (pins), request_id, reason; returns frozen release metadata |
| GET `/releases/{id}` | Frozen release metadata |
| GET `/releases/{id}/artifact` | Metadata and checksum-verified manifest |

IDs and request IDs are lowercase 32-hex strings. Requests have exact field sets;
unknown fields are rejected. Reason is required (at most 1,000 characters), title
at most 200, description at most 2,000, document at most 64 KiB encoded JSON,
request at most 128 KiB, dependency list at most 20, nesting at most 20. Numeric
versions/revisions are bounded to JavaScript's safe integer range. List counts
are page-local, not totals. IDs order list pages; pages are not a transactional
snapshot during concurrent insertions. Restart an export after authoring is fenced.

Signal and correlation documents support optional `tags` arrays for `cloud`,
`service`, `tactic` and `other`. Saving or importing a version retains its tags
and exposes them on that version and the item head. On owners advertising
`library_rule_tags: 1.0.0`, pass a URL-encoded JSON rule tag object as `tags`
to `GET /items`. Within each requested category, any requested label matches.
Every requested category must match. `untagged=true` discovers rules with no
labels and is mutually exclusive with nonempty category filters. Follow an
available `next_after` with the original filters even on empty pages. The
filter searches latest rule versions. Snapshot creation still requires exact
version and checksum pins and verifies their dependency closure.

Reuse the **identical request ID and body** for an unknown write outcome. A
transaction stores the result receipt atomically with metadata/audit; an exact
retry returns that result with `idempotent: true`. Changed bodies under the same
actor/request ID and stale revisions return 409. Read current state before a new
edit; never automatically retry with a new ID or revision. Missing retained
artifacts return 410; malformed/checksum-mismatched artifacts return 502. Treat
either as an integrity/recovery incident rather than a new empty draft.

## Deploy and manually verify

1. Obtain/pin compatible prebuilt Core, Fleet, Deploy and portable MCP artifacts through the
   normal release workflow. Review stack changes: one `LibraryTable` and one
   `LibraryBucket`, separate from active rules, with stack outputs
   `LibraryTableName`/`LibraryBucketName`. Upgrade via Deploy in a disposable
   authorized environment first. This guide does not claim a published package
   already contains the candidate.
2. Verify the configured account, region, stage and IAM role through Deploy
   status. Both `content_library` and `library_release_snapshots` must report
   `1.0.0`. New clients must stop if this capability is absent. Use an operator
   connection, not an API key or an integration/delivery connection.
3. Save the following as `create-item.json` (generate a fresh 32-hex request ID
   for each new intent; the example is only for a disposable run):

   ```json
   {"kind":"signal","runtime_id":"assessment.signal","title":"Assessment draft","description":"Disposable acceptance fixture","request_id":"11111111111111111111111111111111","reason":"LIB-03 assessment"}
   ```

   ```bash
   opencdr-deploy api request GET /status --connection core-operator.json
   opencdr-deploy api request POST /library/items --connection core-operator.json --file create-item.json
   # Multi-account equivalent uses only Fleet:
   opencdr-deploy fleet request GET /v1/status --fleet security-dev
   opencdr-deploy fleet request POST /v1/library/items --fleet security-dev --file create-item.json
   ```

   Capture `item.content_id` and `item.rev`. Select one mode for a given run; do
   not create competing libraries by applying the same customer data to Fleet
   and every member Core.
4. Save a draft-version request using the returned revision:

   ```json
   {"expected_rev":1,"request_id":"22222222222222222222222222222222","reason":"Store unvalidated fixture","document":{"rule_id":"assessment.signal","rule_kind":"signal"},"dependencies":[],"provenance":{"kind":"authored"}}
   ```

   Send POST `/library/items/CONTENT_ID/versions` using `api request` (or
   `/v1/library/items/CONTENT_ID/versions` using `fleet request`). Read version
   `/1/artifact`; verify document identity, `not_run`, declared provenance,
   checksums and head revision 2. The deliberately incomplete rule must never
   appear in active `/rules` or advance `/rules/runtime-status` generation.
5. Retry the exact create/version requests. Verify the same IDs/revision,
   `idempotent: true`, no extra version/audit event and no runtime change. Send
   a changed document under the same ID: expect 409. Submit two new versions
   against revision 2: exactly one commits; the other must conflict.
6. Create a list item/version, pin it in a rule version, then POST `/releases`
   with title, description, items containing the rule version's pin, fresh
   request_id and reason. Inspect `/releases/RELEASE_ID/artifact`: both items
   appear. Change the list's next version and confirm the old manifest is
   byte-equivalent after canonical JSON serialization. A conflicting list pin
   must reject the snapshot. Nothing should be deployed.
7. Exercise observer read, observer/triage write rejection, integration/delivery
   rejection, wrong owner connection rejection, missing signer rejection and
   stale revision behavior. Record HTTP codes and CloudTrail/IAM evidence.
   For denied operations verify zero new versions or release records.
8. Open `/app/rules/library` in the actual candidate web deployment. Confirm
   correct Core/Fleet owner, viewer read-only behavior, archive/edit forms,
   JSON error display, dependency preservation, continuation links, and
   unvalidated snapshot labels. Disconnect Fleet and verify a visible failure
   without a member-Core fallback. A dropped write response must retain its
   request ID for an unchanged retry. This preview currently requires the
   existing verified deployment/detection connection bindings.
9. Use MCP `opencdr_library_read` and `opencdr_library_write` against the same
   owner. Compare IDs, pins and metadata with Deploy/web. Observer tools must
   omit writes; no tool should imply activation or validation. Existing SaaS
   authoring records remain separate until P7 migration.

## Storage, restore and cleanup

DynamoDB uses on-demand billing, encryption and PITR; S3 uses encryption, blocked
public access, TLS-only policy and versioning. Both resources are retained on
stack deletion/replacement. There is no TTL, hard-delete route or automated
cleanup. API roles have no library DeleteItem/UpdateItem/DeleteObject access;
authoring commits use conditional PutItem and S3 conditional creates. Immutability
is enforced by the application, not S3 Object Lock against account administrators.

S3 is written before the DynamoDB transaction, so a losing race can leave an
unreferenced artifact. Do not delete by age: referenced old versions remain valid.
Export, orphan inventory, coordinated PITR/S3 restore and retained-resource
reattachment are release gates still to implement/rehearse. Receipts, uniqueness
locks, head versions, audit and artifacts must be restored coherently; restoring
only the table can leave unavailable evidence or regress an actor's retry result.
Archive disposable assessment items for now and track retained resources/costs
in the cleanup ledger. Do not run corruption tests on real customer artifacts.

## KPIs and measurement points

These are acceptance measurements to collect, not measured production results.
Use disposable fixtures, API traces, Lambda/API Gateway metrics, DynamoDB/S3
request metrics and actual billing exports. Compare the same owner/version before
and after; report warm/cold latency and concurrency separately.

| Measure | Capture / acceptance |
| --- | --- |
| Read/write/freeze latency | p50/p95/p99 and errors by route, including 25-item dependency closure; set release budgets from live evidence |
| Unauthorized commits | 0; correlate denied HTTP calls with table/version counts and audit |
| Runtime side effects | 0 catalog-generation changes, rule activations, notifications or responses from library operations |
| Retry duplication | 0 extra committed versions/events/releases per exact retry; same returned ID/revision |
| Concurrent write safety | Exactly one success per contested head revision; record conflict rate separately from server errors |
| Artifact integrity | 100% referenced artifacts resolve and match; corruption/missing fixtures fail explicitly |
| Snapshot stability | Unchanged canonical hash after subsequent item/list versions and archive changes |
| Fleet fanout | 0 member API requests for library reads/writes/freezes; latency independent of 1 vs 100 registered accounts for identical library content |
| Storage and request cost | Metadata bytes, artifact/version bytes, unreferenced artifacts, table read/write units, S3 requests and Lambda duration per operation; estimate retention growth separately from detection volume |
| Restore correctness | 0 missing pinned dependencies/artifacts, duplicate identities or replayed commits; record RPO/RTO and writer-fencing steps |
| Web/operator usability | Complete create/version/read/freeze workflow through Deploy/MCP/web; explicit failure states and retry IDs; record manual duration and failed steps |

This design avoids per-account fanout and a database cluster for authoring. Its
cost is driven by retained draft/version size and authoring frequency; the assumed
detection rate is not an estimate of library storage. No dollar estimate or
100-account performance claim is made until live measurement.
