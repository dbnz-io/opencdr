# Core agents, fleet management and operator clients

Historical direction document: the current implementation and remaining gaps are
described by the [operational ownership contract](platform-ownership.md); release
readiness requires the pinned candidate's acceptance evidence.
In particular, IAM API clients need AWS credentials, reviewed rule digests and
guarded deletes now exist, and the complete bidirectional detection/configuration
flow is still pending. The SaaS keeps its existing SOC workflow authority until
that ownership is explicitly reviewed.

This records the agent/client boundary and the fleet architecture direction.
The standalone [opencdr-fleet-manager](https://github.com/opencdr-io/opencdr-fleet-manager)
implementation is maintained in its own repository and deploys with Serverless
into the organization's security account. Core agents remain independently
deployable. Its first version polls status and configuration every minute, caches
observations in DynamoDB, and forwards explicit Core API operations. The later
SOC-state and desired-state extraction described here remains a roadmap.

## Authority and ownership

Each Core agent is authoritative for its deployed identity, supported capabilities,
configuration revisions, rule validation and evaluation, detection results, response
execution, and evaluator activation. A successful fleet request cannot substitute
for an agent's acceptance or execution result. The [management contract](management-contract.md)
is the boundary for these operations.

A fleet manager owns a different set of records: deployment registrations and
groups, intended configuration and assignments, rollout plans and delivery history,
and SOC workflow data such as cases, assignments, triage and approvals. It may keep
timestamped observations of an agent, but those are cached observations, not proof
of its current state. Raw event retention is not required for this design.

This distinguishes authority over actual agent state from authority over fleet
intent and SOC records. An incident case is not an agent configuration object and
does not need to be replicated into each AWS account.

## Clients and connection modes

| Client | Direct Core API operations | Fleet-manager operations | Direct AWS changes |
| --- | --- | --- | --- |
| Web control plane | Operational UI for registered agents | Fleet inventory, coordination and SOC workflows | No; guide the operator to opencdr-deploy |
| opencdr-deploy | Same supported Core operations, using an API connection | Optional fleet connection for agent management | Yes, using the explicitly selected local AWS profile |
| Local opencdr-mcp | Same supported Core operations, subject to tool profile and API scopes | Optional fleet connection for agent management | Optional future adapter reusing opencdr-deploy and the MCP host's profiles |
| Hosted MCP | Authorized API operations in its hosted environment | Optional fleet integration | No access to profiles on an operator's computer |

CLI and MCP parity covers Core agent management. It does not require exposing
platform-owned cases, assignments, triage or approvals through those clients.
An optional future fleet API could expose SOC records independently.

Fleet-manager must remain optional. An operator can connect directly to one Core
agent without a fleet account or service. API-only operations must not require an
AWS profile, source checkout, Node, Docker or deployment tooling. Changing Core
software, CloudFormation feature flags, regional collectors or stack protection
requires the local AWS path. Reading their status can be exposed by Core without
granting infrastructure privileges to a web application.

For the first fleet version, retain push delivery through the existing Core API.
There is no need to add a polling process to each serverless agent. The web UI,
CLI or MCP can submit a fleet operation; the manager's durable worker contacts
the explicitly selected agents and records each result. Direct clients bypass
the manager intentionally when configured with a Core connection.

The future fleet connection needs its own explicit protocol/adapter; a Core URL
and a fleet-manager URL are not interchangeable endpoints. Choosing a connection
must not silently fall back to another agent or credential source.

## Delivery and reconciliation

Start with explicit, one-time plan and apply operations. Continuous enforcement
is a separately enabled policy per resource or assignment; report-only is the
recommended default. This preserves direct-agent operation and makes the effect
of a local change predictable.

1. Resolve selected groups to a fixed set of deployment IDs. Identity is account,
   home region and stage, not an account ID alone.
2. Read each agent's identity, capabilities and current resource revisions. Keep
   unreachable or incompatible targets visible; never count them as compliant.
3. Validate intent against each agent and save a versioned plan with its target
   set and observed revisions. Avoid persisting plaintext notification secrets.
4. Deliver through Core's APIs using the planned revisions wherever supported.
   A conflict requires fresh review; do not replace the guard with a newer read.
5. Record per-target and per-resource results. Cross-agent writes are not atomic;
   cancellation does not undo completed writes, and retries must account for
   ambiguous outcomes. Never automatically retry an action whose API is not
   idempotent, such as an ingestion replay or response rollback.
6. Distinguish accepted writes from active rules. Poll Core runtime status and
   record the agent's verification evidence before declaring activation complete.

If a direct CLI/MCP edit changes a fleet-managed rule, list or setting, a report-only
manager records drift and allows an operator to adopt that state, replan the fleet
intent, or change the assignment. An explicitly enforced assignment may repair
drift, but must still use supported guards and expose the resulting writes. The
manager must not claim that a web-only approval blocks independently authorized
direct Core writes.

Some existing endpoints have weaker semantics than this target design. In
particular, Core rule-release apply recomputes its diff at application time; its
plan is not a frozen approval token. Deletes are not universally revision guarded.
Do not promise a fixed reviewed diff or guarded deletion until Core supports it.

## Failure behavior

Agents continue detecting and executing their existing configuration if the
manager or UI is unavailable. Fleet delivery, centralized freshness and SOC
workflows may be unavailable. An offline agent retains its last accepted state;
the manager cannot report it as updated merely because intent was saved.

Direct access is independently authorized by Core. Manager credentials and
client credentials remain scoped to their allowed agent operations. A manager
does not acquire direct AWS deployment permissions as part of this design.

## Implementation sequence

1. Close Core-client capability gaps, preserve revision guards and partial
   results, and provide API-only CLI access independently of AWS deployment.
2. Complete the web operational experience across deployment scopes: rules,
   lists, notification settings, sources, responder mappings/actions and logs.
   Keep observed state, draft intent and rollout outcomes visibly distinct.
3. Deploy and validate the standalone fleet API in the security account for
   multi-account observation and explicit forwarding. Add client adapters for its
   versioned API while retaining direct Core mode for single-agent operations.
   Keep existing SOC data authoritative in its current store until its ownership
   is explicitly migrated.
4. Extract the fleet backend behind that API incrementally. Preserve tenant
   boundaries, stable deployment IDs, credential encryption, audit history and
   rollout recovery. Change consumers one operation at a time; never run two
   independent workers against the same jobs during migration.
5. Add optional fleet connections to CLI/MCP while retaining direct Core mode.
   Add continuous enforcement only after explicit reconciliation policies and
   conflict/recovery behavior have been implemented and tested.

The observation/forwarding service is implemented separately; client adapters,
SOC extraction and continuous enforcement remain staged work. These stages avoid
creating a second implementation of agent validation or an AWS deployment engine.

The extraction should package fleet orchestration and SOC storage deliberately,
rather than moving the entire commercial platform into another repository.
Billing, checkout and unrelated platform integrations are separate consumers or
adapters. A standalone fleet installation should not require those services to
manage Core agents. The tradeoff for central coordination is another application
and database to operate and recover; it remains outside Core's detection and
response availability path.
