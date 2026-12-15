# Operational ownership and permission contract

Contract `opencdr.ownership/1.0.0`, engine status reconciled 2026-11-11. This is the P0 inventory and
boundary for P1–P9. It distinguishes the current SaaS stores from the new engine
workspaces; connecting an engine does not migrate historical records or workers.
The source inventory is `management/platform-inventory.json`. It enumerates all
current `/app` pages and declared SaaS tables with source hashes. Inventory does
not assert that every planned engine operation is implemented.

## Identities and shared behavior

A deployment is `(AWS account ID, home region, stage)` plus its physical storage
generation. An agent ID is a Fleet registry key bound to that deployment; it is
not a SaaS deployment UUID. A detection ID is opaque and includes the source and
matching rule identity; multiple rules matching one event remain distinct.
Case/content/release IDs are owner-local 32-character identifiers. Content
versions carry the immutable artifact SHA-256 and dependencies. Runtime rule IDs
and independent list IDs are preserved during authoring and compilation.

AWS actors use immutable principal IDs, excluding temporary role-session names.
Delegated people use `human:sha256([issuer, tenant, subject])`, where tenant and
subject are authenticated identity-provider identifiers. SaaS row IDs and
arbitrary actor headers are not authority. See [trusted identity](trusted-identity.md).
Consumers own independent durable checkpoints and pending receipts. Request IDs
are immutable per actor/operation; job IDs and approval receipts cannot be
substituted for each other. P4 supplies owner review policies and durable job authorization in the accepted
isolated engine. Each queued executor must satisfy its installed operation, identity,
expiry and claim checks; a request ID or client role is not execution authority.

Canonical shared management modules are under `src/management`. Fleet vendors
identical bytes in `_contracts`; `management/shared-contracts.json`, Fleet's
`contracts-pin.json`, packaging checks and parity tests pin the boundary. A
capability is only advertised when its storage/runtime prerequisite is installed.
Core, Fleet and rule contracts have independent versions. Unsupported capabilities
fail explicitly; a client never retries a rejected/uncertain write with another
principal, mode or legacy key.

## Resource matrix

“Owner” below means the authority for the engine workspace, not ownership of
historical SaaS rows. Direct means one Core; Fleet means its organization-local
management account. Reads return owner identity and freshness where available.

| Resource / screens and tools | Direct owner / Fleet owner | Operations and authority | Concurrency, paging, retention and freshness |
| --- | --- | --- | --- |
| Deployment connection; onboarding, core-iam, fleet-manager | SaaS connection metadata; AWS credentials remain STS/SSO | Tenant administrator registers/verifies exact endpoint, account/region/stage and invoke role; Deploy alone changes AWS infrastructure | Revision/organization lock; secret references, no stored AWS access keys; verification does not prove data coverage |
| Deployment inventory; deployments, fleet, projects, sources | Core status + AWS regional stacks / Fleet registry and cached observations | Observer reads status; administrator registers agents; Deploy verifies collectors | Registration revision; bounded registry pages; status/configuration timestamps and separate stale flags; collection liveness requires actual source evidence |
| Detection browser; detections/engine, engine; CLI/MCP query | Core feed day index / Fleet durable detection table and day index | Observer or delegated read with owner-local account grants; list, summary, detail | Opaque query-bound cursor, bounded scans of index pages, no live member fanout; 90-day default searchable retention, explicit eventual consistency and coverage |
| Delivery and recovery | Core journal and consumer store / Fleet checkpoint and evidence | Dedicated delivery principal reads/ACKs its consumer; administrator reviews recovery; browsing never ACKs | Revision, receipt and request ID; 7–30 day Core replay; physical epoch fences; no automatic reset on gap; recovered history remains unproven without baseline |
| Detection handling / disposition / history | Origin Core / origin Core, projected into Fleet | Triage; Fleet relays bounded synchronous operation, preserving delegated subject and expiry | expected_rev + request_id + reason; history retained independently; stale projection is not authority; history import cannot trigger a response |
| Operational cases; incidents/engine; case tools | Core CaseTable/CaseBucket / Fleet CaseTable/CaseBucket | Triage creates/updates/notes/attaches/detaches; observer reads only granted scope | Immutable scope; optimistic revision, persistent idempotency, transactional active links; retained checksum-verified snapshots and audit do not expire with detection TTL |
| Response and rollback outcomes; ir-actions | Executing Core / origin Core through a scoped Fleet route | Responder requests explicit action; observers read known outcomes | Acceptance, started, completed, failed, dry-run, skipped and unknown are distinct; permanent execution claims must survive recovery; case closure does not prove remediation |
| External SIEM state / commercial references | Owner case record; external provider remains external authority | Dedicated integration reporter bound to connector/principal; humans may add labelled manual references | Revision/sequence and authenticated connector identity; stale/error/unknown preserved; SIEM status is independent of local handling and paid-service acceptance |
| Library/editor/history; rules/library | Core LibraryTable/Bucket / Fleet LibraryTable/Bucket | Operator plus delegated owner-wide library grant; immutable version/dependency/release reads and draft writes | Revision and request ID; 20/50 bounded pages; immutable artifacts/checksums and retained references; saving or freezing is not validation or runtime activation |
| Validation and test evidence | Core pure evaluator / owner-retained evidence from the same pinned evaluator contract | Operator runs bounded candidate tests; no notification/response writes | Exact artifact/dependency/fixture/evaluator digests; explicit failures and not_run; P3 supplies native persisted evidence and provenance |
| Runtime rules, lists, settings, integrations; rules, lists, settings, plugins | Core runtime stores / Core via Fleet | Operator manages safe configuration; responder authority required for response-bearing changes; responder roles require administrator | expected_rev, guarded deletes and exact reviewed release digest; lists have independent lifecycle; stored and evaluator-observed generations differ |
| Release planning/distribution; detection-management, fleet-configuration, agent-operations | Core runtime release / Fleet target coordination | Existing guarded planning/apply; authoring promotion requires the installed P4 approval/job policy | Exact target/revision snapshot, immutable plan digest, partial/unknown outcomes; no refresh-and-autoapprove; P5 expands distributions and topology |
| Approvals and durable jobs; approvals | Core / Fleet owner policy and reviewed jobs; legacy hosted records remain P10 | Bind actor, grant/policy revision, scope, content and expiry | Workers reauthorize at claim, retain permanent effect/unknown-outcome receipts and never replay an uncertain effect |
| Existing detections/incidents pages and details | Existing SaaS operational records in both modes | Existing tenant permissions; engine previews are separate explicit routes | Preserve existing history/references; P10.8 covers SaaS history/URLs and hosted worker cutover; P7 covers engine ownership transfer |
| Enrichment, assistant, notifications, provider dispatch | Existing SaaS consumers in both modes; owner data accessed through scoped API | Separate tenant/provider grants and commercial entitlement | P6 moves consumers to explicit owner contracts; historical replay never schedules notifications, response, enrichment charges or paid services |
| Account, billing, support, learning, contribute, deployment-plan | SaaS/commercial/service authority in both modes | Existing tenant/account permissions; no detection engine authority inferred | Existing commercial retention/idempotency; support and incident-service IDs remain external references, never inserted into public rule packages |

## Permission intersection

The transport IAM tier and the owner-local grant must both permit an operation.
Observer reads; triage handles detections/cases; operator authors safe content and
configuration; responder additionally requests response/rollback; administrator
manages role/grant/registry configuration. Delivery and integration are dedicated
machine roles, not human escalations. The exact server route allowlists and
resource IAM policies enforce these distinctions. Delegated `library` is
owner-wide; it must not be presented as account-limited authoring access.

Issuer/subject changes require direct owner administrator authority. Issuer tenant
bindings and signer bindings are immutable. Removed/revoked issuer signers remain
bound and cannot omit the assertion. Strong grant reads plus transaction revision
checks fence mutations; reads recheck before returning. Assertions last at most
60 seconds. The engine makes no instant-disconnected-revocation promise. A
separate bootstrap administrator is required to recover/revoke an issuer.

Errors are typed: invalid input (400), forbidden scope/identity (403), missing
resource (404), stale revision or request-ID mismatch (409), lost retention or
artifact (410), excessive bounds (413), unavailable capability (503). A transport
failure after a write has an unknown outcome: inspect the receipt/state before
retrying the identical command. Client caches must include owner, identity and
account scope; permission decisions are never cached across requests.

## Existing consumer and migration inventory

The generated inventory includes each `pgTable` declaration, `/app` page and
consumer implementation. It is a source inventory, not a live database export.
The migration units are:

- `rule_definitions`, versions/dependencies/tests/runs, Git sources/import runs,
  releases/items/approvals/allocations/runtime observations, old rule packages and
  group assignments: P3 defines owner formats/mappings; P4/P5 execute policies;
  P7 moves engine-owned data; P10.8 covers legacy SaaS data and historical actor/provenance mappings.
- `ir_cases`, detections/events, triage dispositions and audit: P2 provides owner
  case/handling contracts; P7/P10.8 reconcile engine/SaaS active links respectively and import history without
  firing responses. Commercial engagement/support IDs remain references.
- Fleet rollout jobs, rule change requests and MCP mutation receipts: P4/P5/P7
  require one executor, durable authorization and unknown-outcome reconciliation.
- Enrichment connections/jobs/indicators, notification jobs/receipts/preferences/
  deliveries/push subscriptions, incident.io/PagerDuty jobs and inbound events,
  assistant context/quota/knowledge: P6 consumer migration with provenance and
  freshness, replay isolation and preserved billing/service references.
- Connection/credential/registration records and AWS Organizations/group caches:
  P5 topology and P7 mode transition; no direct credential copy into engine data.
- Identity, memberships, commerce, billing, MSSP, support and subscriptions remain
  SaaS/commercial authority. Engine audit stores stable provider identity and
  retained display metadata, never mutable row-ID authority.

No live table, provider integration, worker or dataset is changed by this inventory.
The numeric pre-benchmark acceptance budgets are in
[the acceptance budget file](acceptance-budgets.json); the original warm
list target remains p95 ≤ 2 seconds. Local emulation does not establish AWS cost
or browser acceptance. Fixtures cover direct/Fleet identity, wrong tenant/scope,
revocation, stale writes, replay, offline agents and preserved historical actors;
live acceptance evidence is tracked separately from fixture availability.


## Current engine migration candidate

P7 has native, checksummed case and library exports, local resumable staging and
explicit import previews. Unknown actors/provenance and audit text remain historical
data. Agent and attachment identity maps are separate, reviewed inputs; old source
permissions, connector bindings, policies and jobs are retained inertly and are never
implicitly granted or scheduled by an import preview.

The undeployed engine candidate checks ownership revisions atomically with writes.
Case and library family fences are independent of Core's account execution journal
and account-level review authority. Global retirement still denies all writes;
frozen global state permits terminal persistence only with the matching permanent
effect claim. These checks do not themselves constitute a migration controller.
Live writer/worker handoff, consumer switching, post-cutover recovery and migration-aware
upgrade protection remain P7/P8 gates. No native archive or local test accepts them.
