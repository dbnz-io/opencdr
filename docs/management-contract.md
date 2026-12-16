# OpenCDR Core management contract

Management contract version `2.1.0` is the narrow boundary between an account-local OpenCDR Core deployment and an optional fleet manager. Version 2 moves reusable lists from rule records into the independent `/lists` lifecycle; 2.1 adds the durable detection journal. The detection-rule authoring and release sub-contract is independently versioned as `3.0.0`; it retains multi-action response target mappings and excludes list data from rule releases. Contract changes follow semantic versioning: additive optional fields are minor changes; removing or changing required fields is a major change.

The [platform ownership and permission matrix](platform-ownership.md) records
resource authority, retention, client scopes and the existing consumer inventory.
The optional [trusted identity contract](trusted-identity.md) defines bounded
human delegation without granting queued-job or response authority.

## Durable detection journal (2.1)

`GET /detections/feed` requires IAM read access and returns the versioned
[`detection-feed` page](../management/schemas/detection-feed.schema.json).
Feed 1.1 marks historical imports separately and still reads existing 1.0 native
entries. For native detections, source persistence, sequence advancement and the journal record commit in one
DynamoDB transaction. Large payloads are persisted and checksum-verified in S3.

Native AWS matches use `opencdr.detection-id/1`: identity includes the source event
identity/time/account/region, exact rule content/revision and referenced list
versions. Retries retain the match ID; different rules and GuardDuty finding
updates remain distinct. Source event time is exposed separately as `event_time`.
Processing `timestamp` can differ across retries. An identity receipt commits in
the same transaction as the source/journal and prevents another row/sequence
under a later timestamp. Receipts last at least through source retention and
replay retention; they add one transactional write per unique match. This does
not rewrite legacy random IDs or deduplicate arbitrary historical imports.
Event time does not determine delivery order, so late detections remain visible.

The source writer and API must both be upgraded before claiming feed coverage.
The feed begins with newly committed detections; existing retained detections and
writes from an older in-flight writer are not implicitly backfilled. Installation
cutover/backfill verification remains a release gate. A source key collision with
a different detection is an error rather than a silently accepted duplicate.

Read from `next_cursor` and persist it only after the consumer durably stores the
page. Each consumer keeps independent progress; ordinary reads acknowledge
nothing. Cursors bind to the feed incarnation and are not credentials or receipt
proofs. `start=latest` explicitly starts at the current head. HTTP 410 means replay
is incomplete, even when TTL has not physically removed the expired rows. Do not
silently reset to the returned head. Independent [consumer registration/receipt
APIs](detection-consumers.md), Fleet ingestion/indexing and the indexed web preview
are implemented in separate local P1 components. This stateless endpoint does not
perform their writes. [Retained-source backfill](detection-backfill.md) and explicit
gap reconciliation are implemented locally; activation acceptance, coordinated
recovery and full workspace migration remain open.

The initial replay setting is seven days, supported range 7–30. Feed payloads use
the existing ingestion bucket's separate `detection-feed/` prefix and 90-day
lifecycle, outside its `ingest/` notification trigger. Source history keeps its
own retention. Pages are limited to 100 records and approximately 1.2 MB before
the response envelope. Each Core has its own sequence partition; this is not a
single fleet-wide counter. Throughput/cost must be measured before release.

EMF measurements are `DetectionFeedCommitted`, `DetectionFeedRecordsRead` and
`DetectionFeedRetentionGaps`. Reads/retries are not counts of unique delivered
detections. Neither the code nor these metrics establishes live deployment
acceptance until the P8/P9 checks run against pinned artifacts.

The [fleet-management boundary](fleet-management-boundary.md) records agent
authority, optional direct/fleet connection modes, client responsibilities and
the proposed extraction sequence. It does not introduce a fleet-manager runtime.

## Detection-content lifecycle

The optional [owner-local content library](content-library.md) retains authoring
versions and frozen draft snapshots separately from these active runtime APIs.
Discover `content_library` and `library_release_snapshots` capabilities. Its
`not_run` validation state and caller-declared provenance cannot authorize a
runtime apply; promotion/evaluation evidence integration is still pending.

`GET /rules/schema` publishes the supported kinds, operators, bounds, response modules, and evaluation modes. A manager must use `POST /rules/validate` and the side-effect-free `POST /rules/evaluate` before promotion. Candidate evaluation never sends notifications, executes response modules, or persists supplied fixtures.

An immutable rule release manifest contains its release identity, contract version, removal policy, and complete ordered signal/correlation rule desired state. `POST /rule-releases/plan` returns create, update, disable, delete, and unchanged operations. `POST /rule-releases/apply` validates the entire manifest before making revision-guarded writes, stamps source/release provenance, and advances the catalog generation. Reusable lists are promoted separately through `/lists`; rules retain stable `list_id` references.

`GET /rules/runtime-status` distinguishes durable storage from activation. It reports the stored catalog generation and whether both the signal and correlation evaluators have observed it. A fleet manager must show an accepted release as `propagating` until this endpoint reports `verified`.

Rollback uses the same release endpoint with an earlier complete manifest. It is exact convergence, not an upsert: managed content omitted from that earlier version follows the manifest removal policy. Unmanaged content is never removed by a release.

## Release manifest

[`management/release-manifest.json`](../management/release-manifest.json) is the source of truth for product version, contract version, deployment model, and schema locations. Release automation must replace development versions with the immutable release version and publish this file alongside deployment artifacts.

## Health and identity

`GET /status` returns HTTP 200 when the API Lambda is live. Its stable fields are:

- `status`, always `ok` for a successful response;
- `product`, always `OpenCDR Core`;
- `core_version` and `management_contract_version`;
- `security_profile`, either `standard` or `hardened`, describing only the
  protection applied to resources owned by the OpenCDR stack;
- optional `features.archive_enabled` and `features.xray_enabled`, reporting the
  deployed flags, with `null` when their environment values are unavailable;
- optional `management_api.monthly_quota`, reporting the configured usage-plan
  request quota, with `null` when unknown;
- `deployment.stage`, `deployment.account_id`, and `deployment.home_region`;
- `capabilities`, used for feature negotiation;
- `time` and `request_id` for freshness and tracing.

This is a liveness and identity endpoint, not proof that every regional collector
is delivering. Operators verify regional CloudFormation stacks, EventBridge
targets and DLQs through opencdr-deploy with the selected AWS profile. The web
control plane does not need direct AWS deployment access for its API operations.
The regional setup command performs live target verification immediately after
deployment; a fleet manager must not infer collection coverage from API liveness.

One-minute fleet polling exceeds the legacy 10,000-request monthly quota even
before reading configuration. Set `managementMonthlyRequestQuota` explicitly
through the AWS deployment workflow, based on measured polling requests plus
operator headroom. The manager reports quota warnings; it does not change this
AWS setting through an agent API call. See the separately deployed
[Fleet Manager](https://github.com/opencdr-io/opencdr-fleet-manager) for registration,
snapshot coverage and polling behavior.

## Configuration bundles

[`configuration-bundle.schema.json`](../management/schemas/configuration-bundle.schema.json) describes desired rules, reusable lists, and settings for one Core. Application uses `/rules`, `/lists`, and `/settings/{setting_id}`. Fleet must:

1. compare `minimum_core_version` with `/status`;
2. validate the bundle before making writes;
3. use `expected_rev` for optimistic concurrency;
4. apply list, rule, and settings records independently and report partial failure;
5. never place plaintext secrets in a persisted bundle—use the existing settings secret references.

Version 1 configuration bundles may contain `rule_kind=list`; migrate those entries to the version 2 top-level `lists` array before applying them to this API. New detection-content automation should combine independently promoted lists with rule releases, which add whole-manifest rule validation, exact removal semantics, provenance, and evaluator verification. Individual DynamoDB writes are not a cross-record transaction; Fleet owns retry/reconciliation after a partial infrastructure failure.

A conforming example is available at [`management/examples/configuration-bundle.example.json`](../management/examples/configuration-bundle.example.json).

## Alert envelope

[`alert.schema.json`](../management/schemas/alert.schema.json) defines the transport-neutral envelope Fleet may ingest. `payload` retains the complete Core signal or correlation alert while the envelope provides stable routing and tenancy fields. The top-level deployment identity is authoritative; consumers must not infer tenancy from arbitrary fields inside `payload`.

The schema defines payload compatibility independently of transport. A future exporter may use SNS, EventBridge, or HTTPS without changing the envelope.

A conforming example is available at [`management/examples/alert.example.json`](../management/examples/alert.example.json).

## Indexed detection query contract 1.0.0

Delivery consumers are a separate capability, `detection_consumers: 1.0.0`.
The [consumer receipt contract](detection-consumers.md) describes principal-owned
registration, read/ack, dedicated IAM delivery access and recovery. Browsing never
acknowledges delivery, and receipt support does not imply historical backfill.

IAM reads at `/detections`, `/detections/summary` and `/detections/detail` use the
[shared Core/Fleet detection query contract](detection-queries.md) and
[query page schema](../management/schemas/detection-query.schema.json).
`detection_queries: 1.0.0` advertises the installed capability. Historical backfill
is not inferred from that flag. Feed cursors and browsing cursors are separate.
