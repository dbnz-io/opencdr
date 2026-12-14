# Independent engine deployment testing

Use the [Deploy operator walkthrough](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/operator-walkthrough.md)
and its [fresh-client prerequisites](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/fresh-client-installation.md).
Choose a versioned compatible release bundle and use its exact artifacts, lockfiles
and scenario checklist. Do not depend on a sibling source checkout or a maintainer's
local evidence directory. API keys are an explicit legacy-migration path only.

A release candidate is not a published release. Record the actual artifact version,
source, hashes and installed identity. The independent operator records their own
result; engineering evidence cannot supply that signature. Web/mobile and hosted
consumer acceptance are separate from this engine checklist.

For a bounded sequential handoff, run one foreground check at a time and label any
excluded capacity/stress scenarios explicitly. A stress deferral is not a passing
capacity claim. Other security, data-integrity and recovery requirements remain.

| Scenario | Procedure and required evidence |
| --- | --- |
| Fresh Core/Fleet install | Versioned release checklist: exact identity/hash, Add-only reviewed change set, completed stack,18Core/14Fleet runtime hashes, no retained-data replacement. |
| Core activation | Latest-function drain deadline, new backfill, findings, reviewed activation digest and readable index. Empty scan is not detection evidence. |
| IAM, case scope and revisions | Sequential checklist: stable principal, correct grant, observer denial, stale/conflicting edit denial, original grant restored. True IAM least privilege requires a distinct scoped profile. |
| Detection loop | Separate full CloudTrail/GuardDuty ingestion from direct detector/native-rule fixtures. Record source ID, ingestion, signal/correlation, feed commit and Fleet persistence. Never equate a direct processor invocation with full-source ingestion. |
| Query/catch-up | Bounded indexed pages, sparse/expired cursor behavior, no member fanout, retained evidence, durable receipt/ACK and explicit retention gaps. |
| Cases and Library | Immutable request replay, audit/actors, source evidence hashes, scoped cases; inert draft/version and native test/import/compile procedures. |
| Reviews/jobs/distribution | Exact authority/content/dependency/target revisions, receipts, effect verification, cancellation/revocation and non-retried unknown claims. |
| Automation/integrations | Scoped routing and durable sink receipts; imported provider history stays inert. External destinations require a separately scoped test destination and authority. |
| Recovery | Guarded retained storage and native ownership reverse preserving new writes; no manual fence/lease removal, checkpoint reset or rollback. |
| Portable MCP | Same artifacts/records and restrictions as Deploy; local client separated from hosted MCP/app integrations. |

Use the release bundle's acceptance, operations and scenario catalog together with
[the KPI dictionary](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/engine-kpis.md)
and [blank owner worksheet](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/engine-acceptance-worksheet.json).
Record exact document commit/version with the run; a moving main-branch link is a
navigation aid, not a substitute for the pinned release instructions.

Default response checks to dry-run and inert fixtures. Do not enable notifications,
invoke providers, alter production IAM/network resources or arm a real response for
this basic handoff. Any optional real response/restore drill needs disposable scope,
explicit operation approval and independently observed restore results. An accepted
request or stored worker result is not proof of an external effect.

