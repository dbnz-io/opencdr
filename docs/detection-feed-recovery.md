# Reviewed recovery after detection storage changes

This implementation protects detection delivery when a Core feed table is
restored/replaced or Fleet's checkpoint must be rebuilt. It adds a physical
storage check, reviewed feed generation rotation, and explicit replay through a
fresh delivery consumer. Existing detection rows, consumer records and evidence
are preserved. Unavailable history stays explicitly unverified.

These are local candidate features, not a published or live-accepted recovery
release. They do **not** initiate an AWS PITR restore, attach restored Core tables
to CloudFormation, restore S3 objects or verify a complete backup. Those remain
implementation/release work. Deploy now implements a runtime-bound read activation
gate, with local tests; its live upgrade acceptance is still outstanding. Follow
the [activation manual](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/detection-activation.md) in a
workspace checkout, or that document in the matching Deploy release.
Use this procedure only after the intended source/feed/evidence resources are
available under a reviewed deployment binding. A missing feed head over existing
journal rows is rejected; its position is not guessed.

## Why physical identity is checked

AWS PITR creates a new table. Restored rows can retain old application cursors,
so matching an old epoch/sequence alone is insufficient evidence of continuity.
The feed head now records DynamoDB's immutable `TableId`; each head read checks
it against `DescribeTable`. Missing identities, unbound legacy heads and changed
physical tables fail closed. No warm-process identity cache masks replacement.
See AWS's [restore behavior](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/pointintimerecovery_restores.html)
and [DescribeTable reference](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeTable.html).

New empty feeds bind automatically. Existing heads created before this candidate
require explicit rotation and replay after upgrade. An existing feed whose old
readers do not implement the activation gate is rejected for a rolling upgrade:
old code does not enforce the new binding. A Core without a feed, or with compatible
guarded readers, uses Deploy's pause/deployment/activation protocol. It preserves
normal writer processing and queue contents while requiring a post-deployment
backfill before exposing reads. Live acceptance remains an open gate. Physical
restore still needs separately coordinated source/feed/evidence binding.

Rotation changes the epoch and binds the current physical table. It keeps the
sequence high-water mark, places the new generation boundary at that position,
and retains old rows instead of reusing sequence numbers. Conditional writes
reject concurrent head changes. In-flight consumer reads/ACKs and normal
reconciliation are fenced against a rotated head. Old consumers cannot read or
ACK a different generation. Starting at sequence zero across the boundary
reports a gap; it never presents the retained old journal as new history.

## 1. Inspect, plan and separately apply rotation

Use a Core IAM administrator connection; in Fleet mode, forward the same Core
paths through the selected agent with reviewed administrator write authority.
The examples use `member-prod` and Fleet configuration `security-prod`. Replace
every placeholder with values from the selected deployment.

```bash
opencdr-deploy api request GET /detections/storage \
  --connection core-administrator.json
```

Review `table_id`, `bound_table_id`, `epoch`, `last_sequence`, `binding_state` and
`storage_digest`. A ready, unchanged Core feed does not need rotation merely
because Fleet was restored; proceed to backfill and consumer recovery instead.
Rotation invalidates every consumer of that feed, so inventory them first.

Save `rotation-plan.json`:

```json
{
  "storage_digest":"COPY_EXACT_STORAGE_DIGEST",
  "reason":"Restored resources reviewed; old writers stopped; unavailable history accepted",
  "accept_unrecoverable":true
}
```

```bash
opencdr-deploy api request POST /detections/recoveries/restore-01 \
  --connection core-administrator.json --file rotation-plan.json
opencdr-deploy api request GET /detections/recoveries/restore-01 \
  --connection core-administrator.json
```

Planning saves an immutable review record without changing the head. Review its
old/new epoch, physical table, sequence boundary, reason and `plan_digest`.
Save `rotation-apply.json` containing `{"plan_digest":"COPY_REVIEWED_PLAN_DIGEST"}`:

```bash
opencdr-deploy api request POST /detections/recoveries/restore-01/apply \
  --connection core-administrator.json --file rotation-apply.json
```

After an uncertain response, GET the same plan and retry the same apply body.
An applied plan does not rotate twice; another physical table, changed head or
superseding rotation blocks reuse. A stale plan needs a new ID and review.
Planning/apply require Core administrator IAM access. Observer access can inspect
context/plans; delivery access cannot rotate storage.

## 2. Backfill retained source detections

Follow the [bounded backfill procedure](detection-backfill.md), creating a **new**
job after any rotation. Review every outcome page and the final counts before
reconnecting consumers. The job must be completed in the current generation.
An old completed job copied by a restore cannot authorize replay into a new one.

Backfill imports retained signals and correlations without evaluating rules or
emitting notifications/responses. Expired, invalid, conflicting and missing data
must be recorded as limitations. A scan is not a snapshot. Neither zero findings
nor completed recovery proves complete history.

## 3. Reconnect Fleet through its own worker

Keep **detection polling disabled** in the deployed Fleet runtime, with the
member registration enabled and IAM-authenticated. Wait for any existing worker
lease to expire. The queue API rejects recovery while normal polling is enabled.
Health/configuration polling is an independent setting.

```bash
opencdr-deploy fleet worker-identity security-prod
opencdr-deploy fleet request GET /v1/agents/member-prod/detections/recover \
  --fleet security-prod
```

Save the returned previous checkpoint, consumer ID and generation as evidence.
Use the immutable worker principal from `worker-identity`, the current Core
epoch from `/detections/storage`, and the **completed backfill's** plan digest.
The following is an incomplete example until those values are substituted:

```json
{
  "expected_generation":8,
  "expected_registration_rev":2,
  "backfill_job_id":"restore-history-01",
  "plan_digest":"COPY_COMPLETED_BACKFILL_PLAN_DIGEST",
  "target_epoch":"COPY_CURRENT_CORE_EPOCH",
  "target_owner":"COPY_CURRENT_WORKER_PRINCIPAL",
  "reason":"Retained history and storage reviewed; unavailable history accepted",
  "request_id":"0123456789abcdef0123456789abcdef01",
  "accept_unrecoverable":true
}
```

```bash
opencdr-deploy fleet request POST /v1/agents/member-prod/detections/recover \
  --fleet security-prod --file fleet-recovery.json
opencdr-deploy fleet request GET /v1/agents/member-prod/detections/status \
  --fleet security-prod
```

HTTP 202 means durable intent, not completed replay. The request binds the exact
local checkpoint and registration, and excludes an active handoff/reconciliation.
Fleet's worker calls Core as itself. Core rejects the wrong reviewed principal
before mutation and creates `recovery-{request_id}` only after verifying the
completed backfill and current head. The original consumer is never rewound or
ACKed. Missing old consumer state or a changed worker can therefore be recovered
without pretending an old receipt still proves current storage.

The worker commits its new consumer/checkpoint atomically and stops with
`state: recovery_paused`, `reconciled_request_id` and `last_recovery`. It does not
read or ACK a detection page during that operation. Repeat the same request after
a lost Core response, failed Fleet checkpoint write or queue failure; pending
intent can be requeued while schedules remain paused. Changed checkpoints,
registrations, target epochs or request bodies fail. Replacing pending intent
requires a new request ID with `supersedes_request_id`; keep prior audit records.

Before resuming polling, compare local data/evidence and the reviewed checkpoint
transition. Then enable polling explicitly through the saved Fleet deployment
configuration. Replay preserves existing Fleet rows, payload hashes, retention
and handling metadata. A different payload for the same logical detection fails
instead of overwriting it. New retained IDs are imported; normal pages resume
after catch-up. A later gap remains a separate recovery event.

For a standalone delivery consumer, POST the same backfill/digest/epoch/owner,
reason, request ID and acceptance to `/detections/consumers/recovery-{request_id}/recover`.
Replace Fleet generation/registration guards with `previous_checkpoint`, whose
exact keys are `cursor`, `sequence`, `receipt_id` and `principal`. The authenticated
delivery principal must equal `target_owner`. Core retains the declared prior
checkpoint but marks `previous_checkpoint_verified: false`: it cannot prove
the caller's external storage. Maintain and review that evidence yourself.

MCP exposes `opencdr_detection_recovery_status`, `opencdr_detection_recovery_update`,
`opencdr_detection_consumer_recover`, `opencdr_fleet_detection_recovery_context`
and `opencdr_fleet_detection_recover` with the same guards and authority split.
Direct acceptance rejects Fleet mode; the Fleet worker owns its delivery calls.

## Verification and measurements

| Measurement | Evidence and acceptance |
| --- | --- |
| Physical identity | Table IDs before/after restore, binding digest and epoch transition; copied old cursors must not bypass the guard. |
| No accidental ACK | Old consumer acknowledged/pending state unchanged by recovery; in-flight ACK after rotation must fail. |
| Replay integrity | Compare both detection kinds, logical IDs, source findings, payload hashes and expiry before/after explicit catch-up. Existing Fleet rows remain unchanged. |
| Failure recovery | Lose rotation/consumer responses; fail Fleet checkpoint commit; retry queueing while paused; verify one durable result and no cursor drift. |
| Authorization | Observer/operator/responder cannot rotate or queue recovery; delivery cannot rotate; wrong target principal cannot create the recovery consumer. |
| RTO/RPO | Record outage, resource availability, rotation, backfill completion, consumer switch and first healthy collection separately. Unavailable history has unknown count unless independently established. |
| Cost and latency | Count DescribeTable, journal reads, transactions, source scans and S3 operations separately. Each head check currently reads physical metadata; a normal receipt read makes three DescribeTable calls. Measure added p50/p95 latency and throttling at 100 accounts before release. |
| Paused operation | Both completed recovery and duplicate ordinary queue messages leave collection paused; only explicit resumption starts page reads/ACKs. |

Normal collection still uses one Core HTTP receipt call per unchanged poll, but
the new metadata checks add DynamoDB API traffic. Progress writes now use a
transaction with a head condition instead of one PutItem; measure that additional
transactional read/write consumption too. Do not reuse older cost/latency
estimates as measured evidence for this candidate. Actual PITR restore charges,
compiled artifacts, live IAM, coordinated source/feed/S3 restoration and
100-account recovery/cost acceptance remain open.
