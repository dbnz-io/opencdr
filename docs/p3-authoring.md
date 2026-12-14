# Owner-local authoring, tests and release candidates

This P0–P3 candidate stores authored content and test evidence in Core or Fleet,
independently of the web database. It does not promote runtime content. The
`library_quality: 1.0.0` capability identifies the new workflows. Existing
`content_library: 1.0.0` versions and frozen snapshots remain readable.

## One workflow through web, Deploy CLI and MCP

Open **Rules / Engine library preview** in the web application. Create an item,
save an immutable version, then use its pinned reference in **Run native fixture
test**. Tests require ordered events and explicit expected matching event indexes.
Lists use an empty fixture and native list validation. A historical result records
its disposition, latency, exact version/dependency hashes, fixture, evaluator
sources, Python/regex versions, native regex binary hash and evaluation bounds.
Timeouts remain incomplete, and freshness identifies changed content/evaluators.
No test calls a runtime notification, response or detection-persistence pipeline.

The authoring deadline is checked between evaluation operations; a native regex
call uses its own timeout and can return after that cooperative deadline. This
is not a hard two-second wall-clock SLA. Always display the retained elapsed
time and timeout disposition. In the isolated final candidate, the pathological
regex fixture returned an explicit incomplete timeout in 1,729 ms on Core and
3,457 ms on Fleet; Fleet exceeded the exploratory 2,500 ms threshold. Neither
result was treated as a negative match or a passing fixture. The separate P1
two-second query-latency target is unchanged.

Every mutation requires a stable 32-character lowercase hex `request_id` and a
nonblank `reason`. Retry an unknown outcome with the identical request. Read the
current revision before a new version/import. Test evidence and compilations are
separate immutable records; a saved version never changes its `not_run` marker.

Use existing signed Deploy requests; there is no separate authoring transport:

```sh
opencdr-deploy api request POST /library/items/CONTENT_ID/tests --connection core-iam.json --file test.json
opencdr-deploy api request GET /library/items/CONTENT_ID/tests/TEST_ID --connection core-iam.json
opencdr-deploy fleet request POST /v1/library/items/CONTENT_ID/tests --fleet isolated --file test.json
opencdr-deploy fleet request GET /v1/library/items/CONTENT_ID/tests/TEST_ID --fleet isolated
```

Replace uppercase IDs with returned IDs. Fleet authoring addresses the Fleet
owner, not a selected member. The same paths accept these operations:

| Path suffix | Method | Fields in addition to request_id and reason |
| --- | --- | --- |
| `/items/{id}/tests` | POST | reference `{content_id,version,artifact_sha256}`, events (1–100 for rules), expected_matches (sorted unique indexes) |
| `/items/{id}/imports` | POST | expected_rev, dependencies, provenance `{kind:git-import,repository,commit,path,upstream_sha256}` |
| `/items/{id}/runtime-imports` | POST | expected_rev, dependencies, source_deployment, source_revision, source_sha256 |
| `/releases/{id}/compilations` | POST | artifact_sha256 of the frozen snapshot |
| `/releases/{id}/mappings` | POST | compilation_id, legacy_manifest, manifest_digest |

All paths start with `/library` (Core) or `/v1/library` (Fleet). GET the tests,
compilations or mappings collection with `limit` (1–50) and optional `after` for a
bounded page; append the returned record ID to read its full retained artifact.
MCP exposes `opencdr_library_read`/`opencdr_library_write` for drafts/snapshots,
`opencdr_library_quality` for the five operations above (`test`, `import`,
`runtime_import`, `compile`, `mapping`) and `opencdr_library_evidence` for records.
Observer/triage profiles cannot use the quality mutation tool. Engine IAM and
owner-local delegation still authorize every request.

## Verified imports

Git imports fetch only public `github.com/owner/repository` content from the fixed
raw GitHub host at an exact commit. No credentials, arbitrary hosts or redirects
are accepted. The engine checks the raw bytes against upstream_sha256, parses a
bounded JSON object, validates its library identity, and saves verified provenance.
The upstream repository, path, commit and checksum remain unchanged. Entering
provenance in an ordinary draft is still explicitly caller-declared.

Runtime imports retain the complete observed source document alongside the authored
document. Only documented top-level runtime bookkeeping is removed from authored
content. Core requires its local deployment identity (`account:region:stage`) and
exact source revision (legacy unrevisioned records use `0`). Fleet requires a fresh,
checksum-verified cached snapshot generation, matching registration, and delegated
member access. It performs no live member call. Preview the verified source and its
canonical SHA-256 with GET `/library/items/{id}/runtime-source`, passing exactly
`source_deployment` and `source_revision` as query parameters; then submit that hash
in the import. A changed source fails instead of silently importing newer content.

## Compilation, legacy mapping and runtime state

Freeze roots and their immutable dependency closure before compilation. Compilation
uses the same native validator as Core, rejects missing list dependencies, and
emits **separate lists** and a native rule manifest. Lists are installed/verified
before dependent rules by release orchestration; they are never inserted into a
rule manifest. A list-only candidate has no rule manifest. Compilation has no
runtime write side effects. Its size and closure are bounded.

Legacy mappings require the exact legacy manifest digest and authored rule-content
equivalence with a valid compilation. A mapping retains both identities and the
verified compilation hash; it does not assert that the package is deployed.

`desired` means the version authorized for a specific runtime target by a reviewed
promotion job. `stored` means the version read back from that target's configuration
store. `active` means the actual signal/correlation evaluator acknowledged that
stored generation. An authoring compilation/mapping has null values for all three,
with `deployment_state: not_requested`: no reviewed promotion job exists. The
existing Core `/rules/runtime-status` and Fleet configuration/runtime observations
remain the authorities for stored generation and active evaluator convergence.
A stale Fleet observation cannot establish active status. Test passes or a matching
legacy package never substitute for these observations.

Promotion and rollback both require exact artifact/target review and existing
release guards; P4 governs approval/job enforcement. Rollback means selecting a
previous immutable compilation for review, not editing an artifact or bypassing
Deploy. Public catalog packaging must not include case IDs or assignees.

## Verification cadence

This implementation belongs to the combined P0–P3 candidate. Use focused local
checks during development; perform full batteries, guarded deployments and live
integration acceptance after the substantive batch. Local passes do not accept
P1, P2 or P3. Keep prior evidence immutable, including interrupted load runs.
