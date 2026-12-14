# Durable detection consumer receipts — 1.0.0

This is local P1 source, not a published or live-accepted release. Consumers now
have independent, durable acknowledgement state in Core. [Retained-source backfill and explicit gap reconciliation](detection-backfill.md)
are implemented alongside receipts. [Reviewed principal handoff](detection-handoffs.md)
and retained Fleet storage reattachment are also implemented locally. Changed
feed incarnations, PITR recovery and live role-replacement acceptance remain open.

## Authority and identity

All consumer operations use SigV4 at `/management/delivery`. The new `delivery`
profile permits status, feed reads and its own consumer operations only. It cannot
change configuration, rules, responses or cases. Existing observer access remains
read-only. Other management profiles cannot use consumer routes; provision a
dedicated invoke role with only the delivery methods/resources it needs.

The owner is derived from API Gateway's authenticated principal ID and account,
not a header, body field, SaaS user ID or caller-chosen consumer name. Role session
names are removed from that ID, so renewed credentials for the same role retain
ownership. A recreated role with a new unique ID gets a different owner and needs
an explicit reviewed handoff. IAM users and assumed roles are supported; missing or
unsupported principal metadata fails closed. See AWS's
[Gateway identity variables](https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-variables-for-access-logging.html)
and [IAM identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html).
Sessions sharing one IAM role share its consumer namespace; this is not end-user
authorization. Use distinct roles for independent trust boundaries.

Consumer IDs contain 1–80 letters, digits, underscores or hyphens. Two principals
can use the same name without sharing state. Rows live in the existing feed table
under separate keys, without TTL. Receipts neither delete detections nor extend
journal retention. Retired-consumer cleanup remains future lifecycle work.
Responses include the authenticated `principal`; Fleet saves it with its durable
checkpoint for future handoff review. Handoff retires the old principal/name
pair without resetting progress or acknowledging its outstanding receipt.

## API protocol

| Operation | Route beneath `/management/delivery` | Body |
| --- | --- | --- |
| Register | `POST /detections/consumers/{id}` | `{}` to start at the journal's beginning |
| Inspect | `GET /detections/consumers/{id}` | None |
| Offer/read | `POST /detections/consumers/{id}/read` | `expected_rev`, optional `limit` (1–100; default 20), optional prior `receipt_id` |
| Acknowledge | `POST /detections/consumers/{id}/ack` | `expected_rev`, `receipt_id` |
| Reconcile a reviewed gap | `POST /detections/consumers/{id}/reconcile` | Completed backfill ID/digest, revision, reason, explicit acceptance and request ID; see the backfill guide |
| Inspect reconciliation audit | `GET /detections/consumers/{id}/reconciliations` | Query `after`, `limit` |

Registration is idempotent for the same initialization. It never overwrites or
resets an existing consumer. To migrate an existing durable consumer, registration
can instead declare `initial_cursor` and `checkpoint_sha256` together. Core checks
the cursor's feed incarnation and sequence bounds and records the declaration.
The digest is client-supplied provenance, not independent proof of persistence.
`initialization: declared_checkpoint` and `history_complete: false` make that
distinction explicit. Ordinary new consumers must not use this to skip history.

A nonempty read issues one pending receipt and advances the consumer revision,
not its acknowledged position. The response includes the normal feed page plus
`consumer`, including `rev`, `acknowledged_cursor`, `acknowledged_sequence`,
`lag_records` and `pending`. Pending state identifies the exact from/to cursors,
record count, last sequence and opaque receipt ID. Repeated reads replay that
outstanding page; a new limit does not resize an existing offer. Source event
timestamps do not control delivery order.

Persist the page and its receipt/cursor together before acknowledging. A read
with the prior receipt ID acknowledges that page and offers the next one in a
single conditional write. An explicit ACK is also available. Empty polls with
no acknowledgement do not write consumer state. An exact retry of the last
explicit ACK is harmless; stale revisions or unrelated receipts cannot advance
another page. Browsing `/detections`, detail, summary or `/detections/feed` never
acknowledges anything.

ACK is the authenticated consumer's assertion of persistence. Core cannot verify
an arbitrary external database transaction. Fleet enforces that ordering itself
by storing records, cursor and receipt in one fenced DynamoDB transaction, then
acknowledging on the next request. Core never uses ACK to shorten retention.

## Recovery and Fleet behavior

- A lost read response can leave a pending page in Core. Inspect the consumer and
  retry with its current revision; replay the pending page. Do not adopt its
  `to_cursor` as proof that local storage contains those records.
- A lost combined ACK/read response can leave the old page acknowledged and a
  new page pending. Reconcile only against the local durable cursor and receipt.
  Fleet does this after a revision conflict, then resumes the matching page.
  If Core is ahead of locally held data, Fleet reports a checkpoint conflict.
- If the pending page expires before local persistence, replay returns 410. If
  the page was already persisted, its valid ACK can still advance to that page;
  a missing following page remains an explicit retention gap. Only reviewed
  reconciliation against a completed backfill may move past it; there is no
  automatic jump to the head.
- A replaced feed incarnation or missing consumer after role/table recovery is
  a reconciliation failure. Fleet does not silently recreate an established
  consumer or switch from receipt mode to stateless delivery.

Fleet negotiates `detection_consumers: 1.0.0` when verifying a registration
revision. A new receipt-capable registration uses this protocol automatically;
an existing durable checkpoint is declared during registration and keeps its
position. Older Core installations continue the previous stateless protocol.
Registrations already cached in stateless mode need a reviewed registration
revision change after Core upgrade to negotiate the new capability. Once receipt
mode is selected, remote errors never trigger a fallback.

Deploy Core with `managementDelivery` first and Fleet with the updated detection
worker policy next. Preserve the exact trusted `DetectionPollRoleArn`. Only that
worker gains GET/POST access to the consumer prefix; configuration polling and
generic Fleet proxy writes gain no delivery permissions. The worker requires no
Core configuration-write key or response role.

The final page's ACK normally travels with the next scheduled poll. Fleet can
therefore be caught up locally while Core's acknowledgement is one poll behind.
Status exposes `delivery_protocol`, `consumer_id`, `consumer_rev`,
`consumer_acknowledged_sequence` and `receipt_pending`; opaque receipts/cursors
are omitted from ordinary Fleet status. A ready collection does not prove that
pre-journal historical detections were indexed or delivered.

## Manual operator check

Use an isolated test deployment and a Core IAM connection JSON configured with
`"access": "delivery"`. Deploy's existing `api request` supports all routes. The
connection must name the expected account, region and stage; verification runs
before commands. No new installer is required.

1. Write `{}` to `register.json`, then register a unique test consumer:

   ```bash
   opencdr-deploy api request POST /detections/consumers/manual-check \
     --connection core-delivery.json --file register.json
   opencdr-deploy api request GET /detections/consumers/manual-check \
     --connection core-delivery.json
   ```

2. Emit labelled signal and correlation fixtures through the existing detector
   test flow. Write `{"expected_rev":1,"limit":1}` to `read.json`. Read a page:

   ```bash
   opencdr-deploy api request POST /detections/consumers/manual-check/read \
     --connection core-delivery.json --file read.json
   ```

3. Save the returned page in durable test storage and record its IDs/hash. Inspect
   the consumer: its acknowledged sequence must remain unchanged. Browse the
   normal detection APIs through an observer connection and confirm the same.
4. Write `ack.json` with the returned `consumer.rev` and
   `consumer.pending.receipt_id`, then POST to the `/ack` route. Inspect lag and
   repeat the exact ACK: the second call must not advance a different page.
5. Read the next page using the current revision. Reuse the old revision or a
   receipt from a second consumer: expect 409. Use a second IAM principal with
   the same consumer name: expect its own independent namespace.
6. Follow assessment DET-03/DET-04/DET-05 for lost responses, failed Fleet storage,
   retention gaps and incarnation changes. Do not delete production evidence to
   simulate these failures. Keep fixture/cleanup records; consumer deletion is
   not implemented, so run these in disposable installations.

MCP provides `opencdr_detection_consumer_status` and
`opencdr_detection_consumer_update` (register/read/ack). They require a direct
Core IAM delivery connection. Mutation tools require an MCP profile permitting
settings writes as well; this tool-selection setting does not grant AWS rights.
Fleet mode exposes collection state through its existing status tools; it does
not proxy arbitrary consumer acknowledgements under the worker's identity.

## Measurement and remaining acceptance

Measure HTTP requests per idle poll, Core consumer Get/Put requests and conditional
conflicts, Fleet receipt persistence latency, commit-to-persistence latency,
acknowledgement lag, replay count and recovery time. A steady idle Fleet poll is
one POST and no Core consumer-state write when there is no pending ACK. First
registration, capability verification, catch-up and conflict recovery add requests.
Fleet lease/checkpoint writes still occur. Do not infer AWS spend from request
counts alone.

Local tests cover independent consumers/principals, session renewal, duplicate
ACK, CAS conflicts, unknown outcomes, receipt loss, real Core/Fleet serialization,
failed local persistence, idle polling and no fallback. Still required: live
Gateway principal metadata/IAM acceptance, compiled install/upgrade, role-rotation
reconciliation, backfill live acceptance, combined recovery, measured workloads and
the complete P9 assessment. Receipt support does not close all of P1.


Physical feed binding and replacement recovery are described in the
[feed recovery manual](detection-feed-recovery.md). Legacy unbound heads require
reviewed rotation before this candidate will deliver pages. New head checks add
DescribeTable calls; reassess polling latency/cost. Explicit recovery creates a
fresh consumer and preserves the old ACK/pending state. It is separate from
same-feed ownership handoff and does not itself restore AWS resources.
