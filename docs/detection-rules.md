# Detection Rules

*How OpenCDR stores, loads, and manages detection rules. For the rule schema itself, the full
catalog of what ships, and how to author or contribute a new rule, see*
[opencdr-io/opencdr-detection-rules](https://github.com/opencdr-io/opencdr-detection-rules) *— rule
content lives there, MIT-licensed, and this repo consumes it as a git submodule at
`support_files/detection_rules` (see [Authoring, testing, and loading](#authoring-testing-and-loading)
below for how the two repos relate day to day).*

## Managing a guided installation

Run `ocdr rules` with a compatible installer to inspect one Core or selected
Fleet agents. Use `ocdr rules status` to compare saved rules with evaluator
observations. Use `ocdr rules test` for a candidate evaluation with sample
events. A match does not send alerts, run responses or replay event history.

After the initial package, a direct IAM administrator can check
`GET /status` for `capabilities.rule_changes` version `1.0.0`. The
`POST /detection-packages/change-setup` operation supports only an intact
installer-managed owner policy, its original local IAM principal and the
specific reviewed Core. It accepts the expected policy revision, a unique
request ID and an exact `package.apply` operation. Reusing the same ID and
request returns the original result. Use the original request to resolve
uncertainty.

Core checks the current rule revisions, packaged signal definitions and
configuration generation. It allows adding a bundled signal or changing its
`enabled` and `notify` flags. This path rejects custom bodies, deletions,
response actions and changes to configuration managed by another owner.
The permission lasts up to 30 minutes, covers one operation and its
dependencies, and advances the policy and grant revisions. Earlier pending
reviews can become stale. The original package and notification permissions
keep their own scope and expiry.

The setup operation writes no detection rules. The native proposal, decision
and execution APIs still apply. Custom owner policies keep their own grants
and approval requirements. Inspect the execution receipt and stored rule
verification before checking evaluator status. Source samples describe past
observations from the home Region. Live delivery needs separate verification.

## Storage model

Every rule is one row in the `detection-rules-table`: partition key `rule_kind`, sort key `rule_id`, and the actual rule content stored as `rule_body` — a JSON-serialized string, parsed back into a real object by `src/infra/detection_rules_repository.py` when `processor`/`alerter` load rules. This indirection is what makes rules **data, not code**: editing a rule is a DynamoDB write (via the API or `scripts/load_rules.sh`), not a Lambda redeploy. `src/handlers/api.py`'s `/rules` endpoints reuse the same `unpack_rule_body` helper on every read, so `GET /rules`/`GET /rules/{id}` return the real fields either way — whether a rule was loaded via `load_rules.sh` (`rule_body`-wrapped) or created/edited through the API itself (which writes flat, no wrapper). Both shapes coexist in the table; a rule normalizes to flat the next time it's saved through the API.

Two values of `rule_kind` are part of current rule releases:

- **`signal`** — matched by `processor` against one normalized event at a time. Mutable via the API (`ALLOWED_RULE_KINDS` in `src/handlers/api.py`).
- **`correlation`** — matched by `alerter` against a window of recent signals. Also mutable via the API.

Reusable lists are separate resources in `detection-lists-table` and are managed through `/lists`.
Each update writes a new immutable value snapshot and conditionally switches the metadata pointer;
rules continue to reference a stable `list_id`. Supported matchers are `exact` and `cidr`. Evaluators
cache active snapshots, record `{list_id: active_version}` on detections, and fail closed when a
referenced list cannot be loaded (both `in_list` and `not_in_list` return false). Legacy
`rule_kind=list` rows remain a read fallback only when the dedicated lists table has no metadata;
their `/rules` write path is disabled, while reads and deletion remain available for migration.

Rule contract `3.2.0` adds `array_any_in_list` for a collection of resource objects.
Set `field` to the event's array path, `item_field` to one literal string-valued key in each
object, and `list_id` to a versioned list with `matcher: exact` and `value_type: resource_id`.
For an EC2 termination request the path is `raw_event.detail.requestParameters.instancesSet.items`
and the item key is `instanceId`. The matching condition describes the resources in the request.
The rule must establish a successful outcome separately if it claims one.

Complete collections produce a match or no match. Missing or malformed input, unavailable
list snapshots and evaluation bounds produce incomplete evidence. Runtime checks the active
list pointer directly, reuses immutable indexed values for the same version and records matching
IDs and the version used. A retry with the same event, rule and list versions keeps the same
identity. A new list version can produce a distinct evaluation.

## Authoring, testing, and loading

`support_files/detection_rules` is a git submodule pointing at
[opencdr-io/opencdr-detection-rules](https://github.com/opencdr-io/opencdr-detection-rules), pinned to a
specific commit — not an ordinary tracked directory. A fresh clone of this repo needs one extra
step to actually populate it:

```bash
git clone --recurse-submodules https://github.com/opencdr-io/opencdr.git
# or, if already cloned without that flag:
git submodule update --init
```

Rule content, schema, and the full catalog of what ships live in that repo's own README, not here.
The default catalog reads rule documents under `cloudtrail/`, `guardduty/`, and
`correlation/`. Validation and local evaluation also include `lists/`. Keep opt-in packs,
schemas, and fixtures outside those folders. Validate an opt-in pack by passing its own root to
`scripts/validate_catalog.py`.

```bash
# Test all rules against sample events, without touching AWS
"${DEPLOY[@]}" test local

# Filter by event or by rule
"${DEPLOY[@]}" test local --event 012
"${DEPLOY[@]}" test local --rule cloudtrail

# Preview what catalog loading would write, without writing it
"${DEPLOY[@]}" catalog load --dry-run

# Load rules into a deployed stack -- response_module and response_actions stripped by default,
# see the warning in docs/setup.md before passing --with-response-modules
"${DEPLOY[@]}" catalog load

# Pull in whatever's newest on the rules repo's main, then pin this repo
# to it -- the pin only moves when you commit the resulting change here.
git submodule update --remote support_files/detection_rules
git add support_files/detection_rules
git commit -m "chore: bump detection rules submodule"
```

Sample events for 23 of the 24 signal rules live in `support_files/test_events/` — one JSON fixture per rule, in the exact normalized-event shape `processor` expects (`028_guardduty_catchall` has no dedicated fixture by design — its whole purpose is to catch findings the curated fixtures don't cover). These fixtures stay in *this* repo (they exercise this repo's parser, not the rules repo), so contributing a new rule that needs one is a two-repo change: the rule itself as a PR to opencdr-detection-rules, plus a companion PR here adding the fixture and bumping the submodule pin — see that repo's [Contributing](https://github.com/opencdr-io/opencdr-detection-rules#contributing) section for the exact flow.

`opencdr-deploy catalog load` is a seeding workflow meant for initial bootstrap only. It stamps `source_type=catalog-seed` and refuses to overwrite a rule owned by Git, the control plane, or a customer fork. The break-glass `--force-managed-overwrite` flag makes an exceptional overwrite explicit. Managed environments should import a bundle conforming to `management/schemas/rule-bundle.schema.json` into the control plane and promote an immutable release manifest.

Before writing each item, the loader validates the complete source document against the shared
OpenCDR rule contract. Invalid kinds, field roots, operators, regular expressions, response
modules, types, list values, or correlation bounds are reported per file and are never written.
Validation also runs during `--dry-run`, so use that mode to check a catalog safely before loading
it. A validation failure makes the loader exit non-zero after it has inspected every file.

Rules can declare `response_actions` as an ordered list of module/target mappings. Target keys are fixed per module, while each value is a field path into the detection event (for example `actor.user_name` or `raw_event.detail.responseElements.accessKey.accessKeyId`). The management contract at `GET /rules/schema` is the authoritative catalog. `response_actions` is mutually exclusive with the legacy `response_module` field and is stripped by the bootstrap loader unless `--with-response-modules` is explicitly supplied.

## Managing rules at runtime

The full CRUD surface is also available over the API — see [API Reference](api-reference.md#rules) — for editing a single rule without touching files, or building your own tooling on top.

For lifecycle automation, prefer the management endpoints: read the contract from `/rules/schema`, validate and evaluate candidates without side effects, plan a complete manifest, apply it with revision guards, then poll `/rules/runtime-status` until both evaluators have observed the new catalog generation. Detections and correlation alerts carry rule version, content fingerprint, release identity, contract version, and evaluation mode so production outcomes can be attributed to an exact artifact.

## Related pages

- [opencdr-io/opencdr-detection-rules](https://github.com/opencdr-io/opencdr-detection-rules) — rule schema, full catalog, and contribution flow
- [Architecture](architecture.md) — where rules sit in the overall data flow
- [Incident Response](incident-response.md) — what happens when a rule's response actions fire
- [API Reference](api-reference.md) — the `/rules` endpoints
