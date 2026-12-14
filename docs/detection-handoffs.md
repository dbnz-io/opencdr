# Reviewed detection consumer handoff

This local implementation moves one consumer to a different immutable IAM
principal within the **same Core feed incarnation**. It preserves acknowledged
progress and the outstanding page, retires the old consumer, and records the
administrator's plan and new principal's acceptance. It does not ACK, reset,
backfill, delete evidence or establish complete history.

It is not yet a published/live-accepted release. Use compatible Core, Fleet,
Deploy and MCP candidates that include this work. Feed replacement, a missing
source consumer or an ahead-of-head restored checkpoint require the separate
[reviewed replay procedure](detection-feed-recovery.md). Automated physical PITR
restoration and old-writer activation remain open. Do not use handoff to hide
those conditions.

## Identity and authorization

Core derives the accepting owner from Gateway's authenticated IAM identity. The
format is `partition:account:principal-id`, such as
`aws:735252692417:AROAABCDEFGHIJKLMNOP`. A role ARN or session name is not an
immutable principal ID. This operation requires two separate authorities:

| Operation | Authority and effect |
| --- | --- |
| `POST /detections/handoffs/{id}` | Core IAM administrator creates an immutable plan; source and target consumers are unchanged. |
| `GET /detections/handoffs/{id}` | IAM read access inspects the plan or permanent acceptance receipt. |
| `POST /detections/consumers/{consumer_id}/handoff` | IAM delivery access as the exact reviewed target principal; body contains `handoff_id` and `plan_digest`. |
| `GET /v1/agents/{agent}/detections/handoff` | Fleet administrator reads the durable checkpoint and registration guards. |
| `POST /v1/agents/{agent}/detections/handoff` | Fleet administrator records reviewed intent and queues its detection worker. The caller cannot impersonate that worker. |

The administrator binds the old/new identities, consumer name, source revision,
feed incarnation, asserted durable checkpoint and reason into the plan digest.
Only the new owner can accept it. Acceptance transactionally writes the old
consumer's retirement, the new consumer and the permanent accepted plan, with a
condition on the feed head. A concurrent source ACK, pre-existing target consumer
or changed feed invalidates acceptance. Retired owners cannot register over, read
or ACK their old consumer. Old records/audit remain retained under their original
keys; the handoff record links both identities. There is no automatic reverse
handoff into a retired consumer.

Core consumer responses now include `principal` and, after a handoff,
`last_handoff_id`. Fleet records the principal in its checkpoint without another
steady-state HTTP call. Older checkpoints can lack that field: corroborate the
old principal from the original retained consumer/deployment records. This slice
does not discover unknown historical owners automatically. Never substitute the
new role's ID to make an old consumer look current.

## Fleet procedure through Deploy

These commands assume saved Fleet configuration `security-prod`, member ID
`member-prod`, a Core IAM administrator connection file, and reviewed compatible
versions. The connections must identify the intended accounts/regions/stages.
Keep the plan/context files in a restricted operator directory; they contain
principal IDs and receipt metadata. No AWS credentials belong in those files.

1. Finish [retained storage reattachment](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/fleet-storage-recovery.md)
   if applicable. Confirm table UUIDs, evidence hashes and durable checkpoints
   against the outage inventory. Keep detection polling paused, leave the agent
   registration enabled with IAM authentication, and wait for existing worker
   leases to finish/expire. A handoff does not prove the restored data is complete.
   Verify Core and Fleet advertise `detection_consumer_handoff: 1.0.0`; update the
   Core trust policy explicitly if the replacement worker needs invoke access.

2. Read the replacement worker identity and the exact durable Fleet context:

   ```bash
   opencdr-deploy fleet worker-identity security-prod
   opencdr-deploy fleet request GET /v1/agents/member-prod/detections/handoff \
     --fleet security-prod
   ```

   `worker-identity` checks STS account identity, reads `DetectionPollRoleArn`
   from the selected deployed stack, and verifies its current IAM ARN/RoleId.
   It needs CloudFormation DescribeStacks and IAM GetRole and changes nothing.
   An import-only stack without its runtime role cannot supply this identity.
   Review `previous_owner`, `consumer_id`, `checkpoint`, `expected_generation`
   and `expected_registration_rev` from Fleet. Missing cursor/consumer is an
   explicit error; missing old-owner metadata requires separate corroboration.

3. Save `core-handoff-plan.json` using those exact values. The following values
   are placeholders, not a valid plan for your deployment:

   ```json
   {
     "consumer_id":"COPY_FROM_FLEET_CONTEXT",
     "previous_owner":"aws:735252692417:AROAABCDEFGHIJKLMNOP",
     "target_owner":"aws:735252692417:AROAQRSTUVWXYZABCDEF",
     "checkpoint":{"cursor":"COPY_EXACT_CURSOR","sequence":42,"receipt_id":"COPY_RECEIPT_OR_USE_NULL"},
     "reason":"Reviewed retained storage after detection worker replacement"
   }
   ```

   ```bash
   opencdr-deploy api request POST /detections/handoffs/worker-replacement-01 \
     --connection core-administrator.json --file core-handoff-plan.json
   opencdr-deploy api request GET /detections/handoffs/worker-replacement-01 \
     --connection core-administrator.json
   ```

   Review the returned `plan_digest`, source revision/incarnation, identities and
   checkpoint. Planning does not transfer ownership. Reusing an ID with a changed
   body fails. A changed source revision needs a new reviewed plan, not an edited
   digest. The caller declares durable storage; Core validates its cursor/receipt
   relationship but cannot independently prove Fleet has every evidence object.

4. Save `fleet-handoff.json` with the Fleet guards from step 2, Core plan ID and
   digest, reviewed target owner, reason and a new 32-character lowercase hex
   `request_id`. This example again requires your actual reviewed values:

   ```json
   {
     "expected_generation":8,
     "expected_registration_rev":2,
     "handoff_id":"worker-replacement-01",
     "plan_digest":"COPY_64_CHARACTER_PLAN_DIGEST",
     "target_owner":"aws:735252692417:AROAQRSTUVWXYZABCDEF",
     "reason":"Storage continuity and new worker identity verified",
     "request_id":"0123456789abcdef0123456789abcdef"
   }
   ```

   ```bash
   opencdr-deploy fleet request POST /v1/agents/member-prod/detections/handoff \
     --fleet security-prod --file fleet-handoff.json
   opencdr-deploy fleet request GET /v1/agents/member-prod/detections/status \
     --fleet security-prod
   ```

   HTTP 202/`state: accepted` means durable intent, not completed handoff. Inspect
   `handoff_request_id` and `last_handoff` for worker completion and compare the
   new `consumer_owner`. The worker checks the Core plan against the reviewed
   local checkpoint before acceptance. After handoff it stops without reading or
   ACKing another page. Existing gaps stay gaps and schedules remain paused.
   Duplicate normal worker messages respect paused detection polling too.

5. On an uncertain response, inspect status and retry the **same** request body.
   Core acceptance is idempotent; Fleet resumes after a lost response or failed
   local checkpoint transaction without adopting remote progress. If queueing
   failed, identical Fleet requests requeue pending intent even while schedules
   are paused. To correct pending intent, use a new request ID and explicitly
   set `supersedes_request_id`; conflicting reconciliation/handoff intents cannot
   be active together. Registration changes or checkpoint drift invalidate the
   original guards. Do not directly edit a cursor, lease or consumer row.

6. Compare the unchanged local cursor/sequence with the reviewed context and
   Core acknowledged/pending state with the pre-handoff inventory. A locally
   stored receipt already ACKed by Core can be cleared locally; handoff creates
   no new ACK. Run same-incarnation [gap reconciliation](detection-backfill.md)
   separately if needed, then explicitly resume detection polling only after
   verifying data and ownership. Pausing health/configuration polling remains an
   independent operator choice.

For a standalone custom delivery consumer, use the same Core plan. Then call
the acceptance route through a direct Core connection authenticated as the
reviewed target with `access: delivery`. Browsing the web interface alone does
not need a delivery consumer or a handoff. Fleet acceptance must use its worker
route, never the administrator's delivery identity.

## MCP and verification

MCP exposes `opencdr_detection_handoff_status`, plan/accept tools with the separate
authorities above, and Fleet administrator context/queue tools. Direct acceptance rejects Fleet
mode; each Core plan/status can select one agent in Fleet mode, with the normal
registered administrator write authority. It never falls back to a legacy key
or automatically accepts a freshly generated plan.

Rehearse these cases against labelled data in a disposable environment:

- ACKed checkpoint and locally persisted pending page, both detection kinds;
  compare IDs, evidence hashes, retention and handling metadata before/after.
- Same role with renewed session versus a new immutable RoleId; wrong target,
  wrong digest, source revision race, existing target and changed feed must fail.
- Lost response after Core commit, Fleet transaction failure after acceptance,
  queue failure while paused, and repeated identical requests. The original
  owner stays retired; no repeated handoff or cursor jump occurs.
- Retention gap before handoff, normal queued work while paused, and competing
  reconciliation intent. No path silently clears a gap or enables collection.
- Observer/operator/responder denial of planning/queueing, delivery denial of
  administrator planning, and generic Fleet proxy denial of consumer acceptance.

| Measurement | Evidence/acceptance |
| --- | --- |
| Ownership | Old/new principal IDs, plan digest, administrator/acceptor and times; old owner denied after commit. |
| Data continuity | Local cursor/sequence unchanged by handoff; no evidence or TTL changes; zero duplicate/lost logical IDs after explicit catch-up. |
| Retry safety | One accepted Core plan and one completed Fleet request; uncertain outcomes resume without resetting progress. |
| Recovery time | Record plan creation, Fleet request, Core acceptance, local handoff completion and first healthy collection separately. |
| Cost | Count maintenance requests and DynamoDB transactions separately from normal polls; no source scans or object copies. A successful worker handoff uses one plan GET and one acceptance POST; retries add bounded requests. |
| Remaining gaps | Record missing old-owner evidence, expired history, changed feed/PITR state and unverified storage; `history_complete` remains false. |

Local Moto/transport tests cover these logical boundaries. Live Gateway identity,
trust-policy updates, recreated-role acceptance, installed artifacts and measured
100-account recovery/cost are still release gates. The full project assessment
remains `NOT_RUN` until the broader roadmap is implemented and exercised.
