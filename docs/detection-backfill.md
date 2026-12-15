# Retained detection backfill and explicit gap recovery

This is a locally implemented P1 capability, not a published or live-accepted
release. It imports retained signal/correlation records into the Core index and
journal and lets a consumer explicitly resume after a retention gap. Deployment
activation, old-writer reconciliation, role replacement and coordinated
table/bucket restoration still require separate implementation and acceptance.

## Guarantees and boundaries

- Source records and their existing detection IDs are preserved. Missing IDs are
  findings, never newly invented identities. Expired records, invalid metadata
  and identity/payload conflicts are reported individually.
- Each successful source import atomically commits an identity/index receipt,
  a marked journal entry and a per-job outcome under a fenced job lease. It does
  not rewrite the source, evaluate rules, enqueue notifications or execute a
  response. Historical evidence is not presented as a new native match.
- Feed **1.1.0** adds `change_type: detection.backfilled`, `backfill_job_id`,
  `indexed_committed_at`, `source_expires_at` and `original_commit_time_known`.
  Native entries are `detection.created`. Existing 1.0 native entries remain
  readable. Pages contain unique IDs; repeated identities continue on the next
  page without skipping a sequence. Consumer state remains version 1.0.0.
- A known Core receipt time is preserved. Otherwise the import time is used for
  received-date queries and the summary marks the original time unknown. The
  engine browser displays this distinction. Event time remains source metadata.
- Fleet preserves an already stored record, including its TTL and handling
  metadata, when replaying matching historical evidence. Newly imported Fleet
  history is limited by both Fleet retention and the source expiry; no source
  TTL is extended. Core's identity/deduplication metadata may outlive source
  evidence for the journal replay period; exact detail returns an explicit
  expired-evidence error when the original source is no longer available.
- A completed job is **not complete history**. Already deleted source rows cannot
  be counted or recovered here. `history_complete` stays false and reconciliation
  records `missing_history_count: null`. Strong per-item reads are not a table
  snapshot, as documented by [AWS Scan](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Scan.html).
  Concurrent source changes can be missed; existing-attribute changes detected
  by the transaction become findings. Source records are immutable by contract;
  out-of-band mutation/addition of attributes is unsupported. Do not treat this
  scan as an old-writer cutover certificate.

Upgrade Fleet to the dual 1.0/1.1 reader before enabling Core 1.1. Older Fleet
rejects an unfamiliar page rather than silently dropping historical records.
Confirm the Core `by-day` index is ACTIVE and `/status` advertises
`detection_backfill: 1.0.0`. Backfill planning checks index readiness. Deploying
compatible writer/API code and proving no old writers remain is still a release
gate. A capability response alone does not certify that activation.

## Plan, execute and review through Deploy

Use a Core IAM administrator connection and an isolated labelled test deployment.
The existing Deploy CLI is the operator entry point; no direct database edits are
needed to run an import. These commands assume a compatible local source build;
currently published artifacts do not contain this work.

1. Save `plan.json` containing an explicit reason:

   ```json
   {"reason":"Import retained pre-journal detections; review findings before recovery"}
   ```

   ```bash
   opencdr-deploy api request POST /detections/backfills/manual-repair \
     --connection core-administrator.json --file plan.json
   opencdr-deploy api request GET /detections/backfills/manual-repair \
     --connection core-administrator.json
   ```

   Keep the returned `job_id`, deployment, `start_cursor`, `start_sequence`,
   `plan_digest`, `rev` and counts. The start position precedes the source scan,
   so live journal entries committed during the scan remain in replay order.
   Reusing a job ID with the same reason returns its existing state; a different
   reason conflicts. Use a new job ID for a new scan.

2. Save `step.json` using the **returned** revision and digest:

   ```json
   {"expected_rev":1,"plan_digest":"REPLACE_WITH_RETURNED_64_CHARACTER_DIGEST","limit":10}
   ```

   ```bash
   opencdr-deploy api request POST /detections/backfills/manual-repair/step \
     --connection core-administrator.json --file step.json
   ```

   Each step evaluates at most 25 source items (default 10), with a bounded
   processing interval. Continue using each returned revision until `completed`.
   The source scan cursor is server-owned. A lease conflict is 409; inspect
   status after a timeout or lost response and allow the 60-second lease to
   expire if the revision has not advanced. Retrying the unfinished page reuses
   per-source receipts; it does not create another publication for that job.

3. Review all outcomes before any gap recovery:

   ```bash
   opencdr-deploy api request GET /detections/backfills/manual-repair/results \
     --connection core-administrator.json --query limit=50
   ```

   Follow `next_after` using `--query after=VALUE`. Compare counts with the
   labelled source inventory, including invalid IDs, expired rows and conflicts.
   Outcomes expose a source-key hash rather than full evidence. Deleted history
   has unknown count; zero findings does not prove no data loss. Query the normal
   `/detections`, summary and detail endpoints and verify original IDs and kinds.

In multi-account mode run those same Core paths through the selected Fleet agent:

```bash
opencdr-deploy fleet agents request member POST /detections/backfills/manual-repair \
  --fleet security-dev --file plan.json
opencdr-deploy fleet agents request member POST /detections/backfills/manual-repair/step \
  --fleet security-dev --file step.json
opencdr-deploy fleet agents request member GET /detections/backfills/manual-repair/results \
  --fleet security-dev
```

The member must explicitly allow administrator writes, and the caller needs the
Fleet administrator entry point. Normal observation/collection does not require
these privileges. Restrict this maintenance access again after the procedure.

## Recover a gapped Fleet consumer

Backfill alone does not clear a retention gap. Fleet keeps the gap visible until
an explicit reconciliation is accepted and its original worker performs it.

1. Read `/v1/agents/member/detections/status` through `fleet request GET`. Capture
   `checkpoint_generation` and obtain the current registration `rev` from
   `fleet agents show member`. Confirm a completed backfill for that exact member.
2. Review the findings and save `reconcile.json` with actual values:

   ```json
   {
     "expected_generation":12,
     "expected_registration_rev":1,
     "backfill_job_id":"manual-repair",
     "plan_digest":"REPLACE_WITH_RETURNED_64_CHARACTER_DIGEST",
     "reason":"Retained rows reviewed; unavailable older history accepted",
     "accept_unrecoverable":true,
     "request_id":"REPLACE_WITH_UNIQUE_32_LOWERCASE_HEX_CHARACTERS"
   }
   ```

   ```bash
   opencdr-deploy fleet request POST /v1/agents/member/detections/reconcile \
     --fleet security-dev --file reconcile.json
   ```

3. HTTP 202 means the intent is durable, not that recovery finished. It is bound
   to the exact checkpoint generation and registration revision, and requires
   no active collection lease. Repeat the same request ID/body after uncertainty.
   A different pending intent requires `supersedes_request_id`; prior requests
   remain audited. A stale approval must be reviewed again, not silently rebased.
4. Inspect collection status until the same `reconciled_request_id` appears and
   collection catches up. The worker reads the completed job, reconciles using
   its own IAM principal, persists the new checkpoint and replays from the job's
   start position. It retains `last_reconciliation` with accepted uncertainty.
   An enqueue failure leaves the accepted intent durable; an identical retry
   requeues it even while schedules are paused. A paused worker stops after
   reconciliation without fetching or acknowledging a page. Resume scheduling
   separately to finish delivery.
5. Confirm existing detections and their retention/handling data are unchanged,
   previously missing retained IDs arrive once, and no response/notification was
   emitted by the import. A later gap remains visible and needs a new review.

For an independent direct Core consumer, use its original IAM **delivery**
connection to POST `/detections/consumers/{id}/reconcile`. Use the same body
except replace both Fleet guards with `expected_rev` from consumer status.
GET `/detections/consumers/{id}/reconciliations` provides bounded audit pages
(`after`, `limit`). An audit row and request receipt commit with the consumer
revision. An already superseded request ID cannot be reapplied. Other principals
cannot take over this namespace. A replaced role/feed incarnation is rejected;
this flow does not repair missing consumers or restore tables/buckets. Deploy's
[retained-storage reattachment procedure](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/fleet-storage-recovery.md)
is a separate local implementation: it imports the original Fleet tables and
evidence bucket with polling paused. [Reviewed principal handoff](detection-handoffs.md)
can then move an existing consumer within the same feed incarnation. Neither
operation performs PITR or makes a changed feed incarnation compatible. The
separate [feed recovery procedure](detection-feed-recovery.md) checks physical
storage, rotates a restored generation, and reconnects through a fresh consumer
after a completed current-generation backfill. Physical PITR orchestration
remains open.

MCP provides `opencdr_detection_backfill_status` (including outcome pagination),
`opencdr_detection_backfill_update` (plan/step),
`opencdr_detection_consumer_reconcile`, audit via consumer status, and
`opencdr_fleet_detection_reconcile`. Maintenance and Fleet recovery require an
MCP administrator profile; direct consumer reconciliation additionally requires
the dedicated Core delivery connection. MCP profile selection grants no AWS
permission. All mutations preserve explicit revision/digest/acceptance guards.

## Measurements and acceptance

Archive the job plan, final status, every outcome page, consumer reconciliation
audit, Fleet accepted intent/status and source-ID comparison. These durable
records are the authority for import results. Core emits the `OpenCDR` EMF metrics
`DetectionBackfillStepRecords`, `DetectionBackfillPublished`,
`DetectionBackfillFindings` and `DetectionBackfillCompleted` after a page
checkpoint commits. Logs/metrics can be lost after that commit; metrics do not
replace the job receipts or prove exactly-once observation.

Measure items/second, step p50/p95, DynamoDB consumed capacity and throttling,
Lambda duration/errors, S3 PUT bytes, findings by outcome, replay delivery lag,
gap-to-ready time and HTTP requests per recovered unique ID. Scans are explicit
maintenance work; ordinary list/detail/summary requests remain bounded indexed
reads. Repeating a completed job is read-only, but creating a new job scans and
publishes again and therefore costs more. Per-job outcomes and consumer audit
have no TTL; lifecycle cleanup is a remaining operational gate.

Use the [automated QA guide](qa.md) and verify backfill recovery.
Include lost step/checkpoint/reconciliation responses, concurrent native writes,
duplicate IDs across pages/jobs, changed source rows, stale guards, role/epoch
replacement and zero replayed external effects. Local tests do not replace AWS
IAM, browser, install/upgrade, 100-account cost or disaster-recovery acceptance.
