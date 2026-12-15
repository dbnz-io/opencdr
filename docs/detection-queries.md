# Indexed detection queries — contract 1.0.0

This local P1 implementation provides the same read contract in Core and Fleet.
It is not yet a published or live-accepted release. It includes signals and
correlated alerts; investigations remain in the customer's SIEM.

| Operation | Core IAM route | Fleet IAM route |
| --- | --- | --- |
| Page of summaries | `GET /detections` | `GET /v1/detections` |
| Bounded counts | `GET /detections/summary` | `GET /v1/detections/summary` |
| Exact evidence | `GET /detections/detail` | `GET /v1/detections/detail` |

Use the existing `/management/{access}` entry point and SigV4. Core legacy keys
cannot use these routes. Reads never acknowledge a feed, change handling status
or trigger a response. The observer profile is sufficient. IAM authorizes the
management owner; query filters/cursors are not authorization or credentials.
Per-user approval and finer account-scope authorization remain separate P0/P4 work.

[Delivery consumers](detection-consumers.md) now have independent registration and
acknowledgements through a separate IAM delivery profile. Those receipts are not
the browsing cursors or the detection deduplication/index receipts discussed below.

## Query shape and bounds

List and summary accept inclusive `date_from`/`date_to` (UTC dates, last seven
days by default, at most 90 days, ending today or earlier), `limit` (1–100,
default 50), `next_token`, comma-separated `agent_ids`/`account_ids` (up to 100),
comma-separated `severity`, and exact `kind`, `rule_id`, `source`, `integration_id`.
Kind is `signal` or `correlation`. Unsupported filters, including future handling
or case filters, return 400 rather than being silently ignored.

The time basis is **Core journal commit time** (`committed_at`), descending, with
a deterministic agent/identity tie-breaker. Source event time remains separately
available in each summary/evidence. A delayed source event therefore appears in
the current received window. Core's agent identity is
`account_id:home_region:stage`; Fleet uses its immutable registered agent ID.

Day/time index queries evaluate other filters over bounded metadata. There is no
table scan or live member fan-out. List requests evaluate at most 1,000 metadata
rows and 16 index queries, with an eight-second work budget and approximately
1 MB of returned summaries. Summaries evaluate at most 5,000 rows and 32 index
queries within the same time budget. Actual DynamoDB page boundaries may stop
work sooner. Summary `complete: false` means the counts are a lower bound for the
portion evaluated; its continuation can query the remaining portion. It is not
an exact total for the selected scope.

Always inspect `has_more` and `next_token`, even on an empty page. Sparse windows
can consume the query budget before a match is found. Continuations bind the
owner, filters, page size and initial `as_of`; they expire after one hour. Changing
filters or page size requires starting again. Cursors contain positions, not
secrets. All filters are reapplied on each request.

Indexes are eventually consistent. `as_of` bounds commit time; it is not a
transactional database snapshot. An index entry that propagates late may require
a fresh query to appear. Do not use browsing cursors as delivery checkpoints.

## Evidence and storage

Lists contain bounded metadata and provenance, without raw event payloads.
Unknown historical provenance remains absent/unknown. Detail requires
`detection_id`; Fleet additionally requires `agent_id`. The response includes
one record and its evidence, with integrity checks. Expired/missing evidence,
missing historical index metadata and integrity failures are explicit errors.
An expired DynamoDB record is hidden before asynchronous TTL deletion occurs.

Core enriches the existing deduplication receipt atomically with its source write
and journal entry, adding a sparse `by-day` summary index to the feed table.
Search receipt retention follows the longer of source retention (normally 90
days) and feed replay retention. Detail reads the original source record. Fleet
stores its own per-agent records and uses the same day/time projection; large
payloads are read from its private S3 bucket only on detail requests.

Older Core receipts and detections have no new index fields. They are not silently
backfilled by retries. This is why responses currently report
`history_complete: false`, with `history_reason: historical_completeness_unverified`. Live rollout
must add the index before advertising the capability, update the writers and
reconcile history. Retained-source backfill is now available; activation and
combined recovery acceptance are still open P1 and P8 gates. The present capability flag identifies installed code/table
configuration, not proof of complete historical indexing.

Fleet queries return per-agent collection states, missing registrations,
freshness and truncated-coverage flags. Coverage walks at most 1,000 registry
entries and returns at most 100 agent states; receipt reads are batched in groups
of at most 100 keys. Unprocessed receipt keys remain unknown/stale. Disabled or
unreachable agents can still have retained detections, but never appear caught
up just because data exists. Coverage does not contact Core agents.

## Shared code and clients

The canonical module is `src/management/detection_query.py` in Core. Fleet vendors
an identical copy in `opencdr_fleet/_contracts`, with a SHA-256 pin. Fleet packaging
rejects a changed copy without a matching reviewed pin, and tests check parity
when the sibling Core checkout exists. This is embedded management code, not an
additional runtime service. Update canonical code, both pins and the vendored
copy together; independently divergent query implementations are unsupported.

Deploy already exposes these operations through its installed API commands:

```bash
opencdr-deploy api request GET '/detections?kind=signal&limit=25' \
  --connection ./core.json
opencdr-deploy fleet request GET \
  '/v1/detections?agent_ids=member-prod&kind=correlation&limit=25' \
  --fleet security-prod
opencdr-deploy fleet request GET \
  '/v1/detections/detail?agent_id=member-prod&detection_id=DETECTION_ID' \
  --fleet security-prod
```

MCP exposes `opencdr_detections_query` (including `summary=true`) and
`opencdr_detection_detail`. Both select Core or Fleet from the configured mode;
Fleet searches go to its central index, not the single-agent proxy. The existing
`opencdr_detections_feed` remains the separate ordered delivery/replay read.

The writable SaaS implementation provides `/app/detections/engine`, linked as a
preview from the current detection page. It binds every row/detail/coverage item
to tenant-owned registrations, checks management-owner identity, and never falls
back to another mode or key. A 100-account page uses central list/summary requests;
there are no per-account HTTP reads. Evidence is fetched only on an explicit
detail navigation. Partial counts, stale/gapped agents, incomplete history,
query failures and sparse-page continuation are visible.

This preview is intentionally read-only. The existing detection/case workspace
and dashboard remain in place until P2/P7 own handling metadata and migration.
The preview's summary uses the new API; the legacy global/account dashboards
have not been cut over. New read contracts alone do not close P1 or P7.

## Measurement and acceptance

Measure `index_queries`, `evaluated_records`, response bytes and latency separately
for list, summary and detail, with active filters and scope recorded. Core emits
`DetectionIndexQueries` and `DetectionIndexRecordsEvaluated`. For Fleet, the
response work counters plus API Gateway/Lambda/DynamoDB metrics provide the
measurement points; collector metrics are documented in Fleet's collection guide.
Use populated 100-account fixtures, sparse 90-day queries, partial coverage,
large evidence and GSI propagation delay in P8. Moto/UI tests verify behavior,
not deployed IAM, GSI latency, real AWS cost or browser acceptance.

## Historical import metadata

[Retained-source backfill](detection-backfill.md) now populates the same index.
When the original Core commit time is unavailable, received-date queries use
import time and `summary.original_commit_time_known` is false. Imported summaries
can include `delivery_origin: backfill` and `backfill_job_id`; existing native
summaries are preserved. The browser labels unknown original times. Coverage
continues to report `history_complete: false` with
`history_reason: historical_completeness_unverified`, including after a completed
job. Source TTL deletion and non-snapshot scans prevent a full-history claim.
