# Deployment

*How to stand up OpenCDR in an AWS account, and what you get automatically vs. what needs a one-time manual step.*

## Prerequisites

- [Node.js](https://nodejs.org/) >= 18 and [Serverless Framework](https://www.serverless.com/) v4 (`npm install -g serverless`)
- Python 3.12 (matches `provider.runtime` in `serverless.yml`)
- Docker available during packaging. Serverless builds native Python dependencies inside the AWS Python 3.12 Linux image so a macOS/ARM virtualenv can never leak incompatible Mach-O modules into Lambda.
- AWS credentials for the target account (`aws configure`, or environment variables, or — for CI — the OIDC role below)
- `jq` (used by the rule-loading and integration-test scripts)
- **CloudTrail enabled** in the target account/region. OpenCDR receives events via EventBridge, and CloudTrail management events are only delivered to EventBridge once a trail is active — without one, `processor` never receives anything and no signals are ever generated. See the root [README](../README.md#cloudtrail-must-be-enabled) for the exact `aws cloudtrail create-trail` commands, including the multi-account/AWS-Organizations variant.
- **A Serverless Framework license key.** v4 requires CLI authentication for every invocation, including a local `serverless deploy` — free under $2M annual revenue, but still needs a one-time account/license key from [serverless.com](https://www.serverless.com/). For CI, set it as the `SERVERLESS_LICENSE_KEY` repo secret (see [CI/CD](#cicd-github-actions-oidc) below); locally, `export SERVERLESS_LICENSE_KEY=<key>` or `serverless login`.
- **Rule content**, if you'll be running `load_rules.sh`: `support_files/detection_rules` is a git submodule ([opencdr-io/opencdr-detection-rules](https://github.com/opencdr-io/opencdr-detection-rules)) — clone with `--recurse-submodules`, or run `git submodule update --init` after the fact.

## Manual deploy

For operators managing multiple stages, AWS accounts, or OpenCDR checkouts from
the same computer, install the separately released
[`opencdr-deploy`](https://github.com/opencdr-io/ocdr) package. The
commands below remain the underlying direct Serverless workflow.

```bash
npm install    # installs the locked Serverless build toolchain
serverless deploy --stage dev
```

This single command provisions everything in [Architecture](architecture.md): all 11 Lambdas with their own IAM roles, all 11 DynamoDB tables, the opt-in S3/Glue/Firehose archival pipeline, all 11 SQS queues, both SNS topics, API Gateway with API-key auth, 21 CloudWatch alarms, a monthly cost budget, and the [CloudWatch Dashboard](observability.md). Nothing else needs to run first for a development deployment.

> **Production use follows a shared-responsibility model.** OpenCDR Core is
> production-ready with a secure baseline and optional hardened resource profile.
> The customer decides whether its threat model requires stronger API identity,
> networking, backups, retention, or promotion controls. These are deployment
> choices, not missing product features; see the [security shared-responsibility
> model](shared-responsibility.md).

Five deploy-time parameters are worth knowing about, all optional:

```bash
serverless deploy --stage dev \
  --param="alarmEmail=ops@example.com" \
  --param="alertEmail=security@example.com" \
  --param="xrayEnabled=false" \
  --param="archiveEnabled=false" \
  --param="securityProfile=hardened"
```

`alarmEmail` subscribes that address to infrastructure alarms (Lambda errors, DLQ depth) via the `AlarmsSnsTopic`. `alertEmail` subscribes to security detection alerts via the separate `AlertsSnsTopic`. Both default to unset. `xrayEnabled` and `archiveEnabled` default to `false` and are explicit opt-ins. Enabling archival activates the three DynamoDB-to-archiver event mappings; the managed archive resources remain idle while it is off. **DynamoDB TTL remains enabled and data from the disabled interval is not backfilled.** `securityProfile` defaults to `standard`; `hardened` adds reversible deletion protection, retain policies, and scoped DLQ use to OpenCDR-owned resources without changing API exposure or configuring customer account services. See [Observability](observability.md), [Data Archival](data-archival.md), and [Resource security profiles](security-profiles.md).

For an optional security-account [Fleet Manager](https://github.com/opencdr-io/opencdr-fleet-manager)
polling once per minute, increase `managementMonthlyRequestQuota` explicitly as
part of the agent deployment. The default remains 10,000 requests/month, which is
insufficient for that cadence. A deployment parameter such as
`--param="managementMonthlyRequestQuota=1000000"` provides headroom for small
configuration inventories; size it from measured polling requests and operator
activity. `/status` reports this quota and the deployed archive/X-Ray flags. These
fields describe deployed configuration, not proof of data delivery or AWS drift.

## What's automatic vs. what needs a one-time step

This is the general pattern worth internalizing, not just an observability-specific one:

| Automatic on every deploy | One-time manual step |
|---|---|
| All core Lambdas, tables/queues/topics, and the encrypted archive bucket; Firehose data flow is opt-in | Enabling CloudTrail (prerequisite, not part of the stack); deciding whether to enable archival before relying on TTL |
| The home account's IR role (`OpencdrIrRole`), wired to `responder` | Onboarding *additional* AWS accounts for cross-account IR — see [Incident Response](incident-response.md) |
| CloudWatch Dashboard, custom metrics, alarms, and opt-in X-Ray tracing | Alarm delivery destination (`alarmEmail` param, or the Slack SSM parameter); enable traces with `xrayEnabled=true` — see [Observability](observability.md) |
| Cost-allocation tags (`Project`/`Stage`) on every resource, monthly `CostBudget` alert | Enabling Cost Explorer and activating those tags as cost allocation tags in Billing preferences — see [Cost tracking](observability.md#cost-tracking) |
| The receiving side of cross-region event forwarding (`RegionForwarderRole`, bus policy) | Onboarding *additional regions* your account operates in — otherwise CloudTrail/GuardDuty activity outside the deployment region is silently missed. See [Cross-Region Event Forwarding](region-forwarding.md) |
| Stack termination protection (CI only — see below) | Subscribing to the alerts SNS topic if you want email delivery for security alerts too |
| Detection rule *table* and schema | Loading the bundled signal and correlation rules into it (`opencdr-deploy catalog load`) |
| Development API-key authentication and encrypted connection details in SSM | Selecting and implementing production IAM/SigV4 or OIDC/JWT authentication, an API Gateway resource/network policy, and caller migration |
| PITR/retain/versioning controls on the ingestion table and bucket | Classifying and protecting all remaining Core state, defining RPO/RTO, and proving restoration |

## CI/CD (GitHub Actions, OIDC)

Public CI validates changes without deploying to AWS. To deploy from your own workflow, configure it to assume the role for your repository and branch. See [OIDC setup](../ci-bootstrap/README.md).

## After deploying

1. **Load the bundled detection rules**: `opencdr-deploy --deployment <name> catalog load` (or add `--dry-run` to preview first). See [Detection Rules](detection-rules.md).
2. **Configure at least one notification channel** so alerts actually go somewhere: `opencdr-deploy --deployment <name> manage settings set --slack-webhook <url>` or the interactive `manage setup` wizard. See [Notifications](notifications.md).
3. **Decide on alarm delivery** (email param, or the Slack SSM parameter) if you want to know when the pipeline itself breaks, not just when it detects something. See [Observability](observability.md).
4. **If you need cross-account IR**, onboard each additional account — see [Incident Response](incident-response.md). Single-account deployments need nothing here.
5. **If your account operates in more than one region**, onboard each additional region: `opencdr-deploy --deployment <name> coverage regions --regions <region1>,<region2>`. Without this, activity outside the deployment region never generates a signal. See [Cross-Region Event Forwarding](region-forwarding.md).
6. **For a production stage**, record the customer's applicable identity, network,
   state-protection, recovery, and promotion choices using [Customer production
   deployment decisions](production-deployment.md). OpenCDR remains production-ready
   whether optional controls are implemented by the customer, accepted as a
   tradeoff, or determined not applicable.


## Related pages

- [Architecture](architecture.md) — what actually gets provisioned
- [Security](security.md) — the IAM model behind the per-function roles and the OIDC deploy role
- [Observability](observability.md) — the dashboard/metrics/traces/alarms every deploy includes
- [`ci-bootstrap/README.md`](../ci-bootstrap/README.md) — OIDC role setup in full
- [`docs/stack-protection.md`](stack-protection.md) — termination protection and drift detection
- [Security shared-responsibility model](shared-responsibility.md) — authoritative OpenCDR/customer ownership boundary
- [Customer production deployment decisions](production-deployment.md) — optional authentication, recovery, and promotion guidance
- [Cross-Region Event Forwarding](region-forwarding.md) — onboarding additional regions
