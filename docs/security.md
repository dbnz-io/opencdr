# Security

*The IAM model, how secrets are actually stored, and the known, deliberate limitations — stated plainly rather than glossed over.*

For reporting a vulnerability, see [`SECURITY.md`](../SECURITY.md) — this page is about how the system is built, not how to disclose a bug in it.

OpenCDR-owned DynamoDB, S3, and SQS resources can use the reversible
`securityProfile=hardened` deployment profile. Its exact scope—and the account and
API controls it deliberately does not claim to configure—is documented in
[Resource security profiles](security-profiles.md).

## IAM model

Every Lambda has its **own** IAM role (`provider.iam.role.mode: perFunction`, not the Serverless Framework's default single shared role). This is a meaningful distinction when reasoning about blast radius: `processor` can write signals but not touch SQS; `notifier` can read settings but not DynamoDB streams it doesn't own; only `responder` can call `sts:AssumeRole`, and only on roles matching the exact naming convention `${service}-${stage}-ir-role` in any account — not a blanket `sts:AssumeRole` grant. `responder`'s own execution role has zero IAM/EC2/S3 permissions itself; every actual destructive action runs through the temporary credentials of an assumed role instead. Full detail in [Incident Response](incident-response.md).

The CI deploy role (`ci-bootstrap/oidc-deploy-role.yaml`) is a separate concern from the application's own per-function roles — it's what GitHub Actions assumes via OIDC to run `serverless deploy` in the first place, scoped to the `${ServiceName}-*` resource-naming convention wherever the AWS service in question supports resource-level ARN scoping. See [`ci-bootstrap/README.md`](../ci-bootstrap/README.md).

## Secrets management

Notification channel secrets — Slack/Discord webhook URLs, the Jira API token, and every custom webhook target's header values — are never stored as plaintext DynamoDB attributes. `src/domain/settings_secrets.py` externalizes each one to SSM Parameter Store as a `SecureString` the moment it's written through the API, and DynamoDB holds only an `ssm:`-prefixed reference. `GET /settings` masks every one of these fields to `***REDACTED***` on read regardless — there's no path, intentional or accidental, that returns a real secret value back through the API once it's been set.

The deployed API key itself follows the same principle at the infrastructure level: CI writes it to SSM as a `SecureString` (`/opencdr-<stage>/api-key`) rather than anyone pulling it into a local file by hand. `opencdr-deploy` resolves that value at execution time. The deprecated Core CLI can read a pre-existing legacy `.opencdr.json` key during migration, but no longer writes new keys there; direct users must provide `OPENCDR_API_KEY`.

## API Gateway

API-key auth on every route, backed by a usage plan (10,000 requests/month quota, 100 requests/second rate limit) — a basic backstop against runaway/accidental traffic, not a security control against a determined caller with a valid key.

The supplied API-key configuration is OpenCDR's supported baseline. The customer
owns the final identity and exposure decision because only the customer knows its
callers and network boundary. Environments requiring workload/user identity beyond
bearer keys can add IAM/SigV4 or OIDC/JWT, a restrictive API Gateway resource
policy, and private networking. This is a customer security-policy choice—not an
unresolved Core defect. See the [security shared-responsibility
model](shared-responsibility.md) and [customer production deployment
decisions](production-deployment.md#1-establish-the-production-identity-and-network-boundary).

## Known, deliberate limitations

Stated plainly, because a client evaluating this deployment should know about these rather than discover them:

- **API keys are now route-scoped, but coarsely.** Five scopes exist (`read`, `rules`, `settings`, `ir_roles`, `ir_actions` — see [API Reference](api-reference.md#api-key-scopes)), enforced in `api.py` from the caller's key name, not a custom Lambda authorizer (API Gateway does populate `identity.apiKeyId` for key-authenticated requests, which turned out to be enough). `read` is still one scope covering signals/logs/rules/lists/settings/ir-roles GETs together — a key can't be scoped to "read signals but not read settings." `ir_actions` is the write scope that governs undoing containment — enqueuing an IR-action rollback (`POST /ir-actions/{detection_id}/rollback`) — and is deliberately separate from `ir_roles` (which manages *which* IAM role the responder assumes per account): being able to roll back a containment action is a distinct privilege from being able to reconfigure the response identity. The original bare key (predating scoping) still carries all five scopes for back-compat, and the separately distributed [`opencdr-mcp`](https://github.com/opencdr-io/opencdr-mcp) management client is deliberately given its own all-scopes key too, since managing rules/lists/settings/IR-roles and rolling back IR-actions is exactly what it's for — a compromised MCP config is as much a full compromise as the bare key. A deployment that only needs narrower access (e.g. a read-only reporting integration) should mint its own single-scope key rather than reuse either broad one.
- **No per-alert human approval on automated response.** The rate-limit circuit breaker (see [Incident Response](incident-response.md#rate-limiting)) caps runaway automation account-wide, but any detection with `response_module` or `response_actions` configured fires automatically once it matches — there's no approval step in between.
- **The observability layer is AWS-native, not portable.** See [Observability](observability.md#portability-the-honest-tradeoff) — a deliberate tradeoff, not a limitation to be fixed later by default.
- **A fresh deploy only covers its own region.** `processor`'s EventBridge rule listens on the default bus in the deployment region only — CloudTrail and GuardDuty events from any other region an account operates in never reach it, by default. A mitigation exists (`opencdr-deploy coverage regions`, see [Cross-Region Event Forwarding](region-forwarding.md)) but it's an explicit, opt-in step per additional region, not automatic — a multi-region account that hasn't run it is silently blind outside its deployment region.

## Related pages

- [Incident Response](incident-response.md) — the responder's role-assumption model in full
- [Notifications](notifications.md) — where channel secrets get written
- [API Reference](api-reference.md) — the authentication model from the caller's side
- [`SECURITY.md`](../SECURITY.md) — vulnerability reporting
- [Cross-Region Event Forwarding](region-forwarding.md) — closing the single-region coverage gap
- [Security shared-responsibility model](shared-responsibility.md) — OpenCDR and customer security ownership
- [Customer production deployment decisions](production-deployment.md) — optional identity, network, state protection, and recovery guidance
