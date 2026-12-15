# OpenCDR Core Documentation

*Account-local Cloud Detection & Response for AWS. Each Core deployment protects one AWS account and remains operational independently of any fleet control plane.*

This is the deep-reference documentation set. For a fast-start overview and copy-paste command reference, the root [README](../README.md) is often quicker; these pages go deeper on *why* things are built the way they are, and are meant to work as a standalone reference on their own.

## Pages

- [OpenCDR Core](core.md) — product boundary, account-local topology, and fleet-management separation
- [Management contract](management-contract.md) — release manifest, health identity, configuration bundle, and alert schemas
- [Complete Setup Guide](setup.md) — every step, in order, from a clean AWS account to a fully working deployment
- [Architecture](architecture.md) — the eleven Lambdas, the data stores, and how an event flows from raw CloudTrail record to delivered alert
- [Detection Rules](detection-rules.md) — the rule schema, how to author/test/load rules
- [API Reference](api-reference.md) — every REST endpoint, authentication model, and the synchronized OpenAPI contract
- [Incident Response](incident-response.md) — automated response modules, how `responder` authorizes itself, rate limiting, remediation notifications
- [Notifications](notifications.md) — channels, per-severity routing, remediation-success notifications
- [SIEM Integrations](siem-integrations.md) — Datadog, Splunk, Microsoft Sentinel, Elastic/OpenSearch, Chronicle, IBM QRadar, Sumo Logic
- [Observability](observability.md) — dashboard, custom metrics, tracing, alarm delivery, and the cost budget
- [Data Archival](data-archival.md) — why signals/alerts/logs TTL out of DynamoDB, where they go first (S3, Parquet), and how to query the archive
- [Deployment](deployment.md) — standing up a new deployment, CI/CD, what's automatic vs. manual
- [Operator CLI migration](operator-cli-migration.md) — supported deployer commands and the Core-script compatibility period
- [`opencdr-deploy`](https://github.com/dbnz-io/opencdr-deploy) — separately released manager for named installations, immutable artifacts, feature updates, and operational scripts
- [Security shared-responsibility model](shared-responsibility.md) — what OpenCDR secures, what the customer chooses, and the cost/tradeoff boundary
- [Production deployment decisions](production-deployment.md) — implementation guidance for customer-owned authentication, network, recovery, and promotion controls
- [Resource security profiles](security-profiles.md) — reversible `standard` and `hardened` protection for resources OpenCDR owns
- [Security](security.md) — IAM model, secrets handling, known limitations stated plainly
- [Glossary](glossary.md) — terms used throughout these pages, defined the way this codebase actually uses them
- [`ir-role.md`](ir-role.md) — full IAM walkthrough for onboarding additional AWS accounts for cross-account incident response
- [`stack-protection.md`](stack-protection.md) — CloudFormation termination protection and drift detection
- [`production-readiness-roadmap.md`](production-readiness-roadmap.md) — security, recovery, promotion, and live-validation gates
- [Falco and executable S3 ingestion](s3-ingestion.md) — setup, parser contract, operations and release gates.

- [`region-forwarding.md`](region-forwarding.md) — why OpenCDR is blind outside its deployment region by default, and how to fix it
- [`org-forwarding.md`](org-forwarding.md) — legacy central-ingestion compatibility path; new installations use one Core per account

## Find what you need

| Question | Page |
|---|---|
| What belongs in Core versus a fleet manager? | [OpenCDR Core](core.md) |
| What stable contract can fleet tooling depend on? | [Management contract](management-contract.md) |
| What does OpenCDR actually do, end to end? | [Architecture](architecture.md) |
| I'm setting this up for the first time — what's the full checklist? | [Complete Setup Guide](setup.md) |
| How do I deploy this into a new AWS account? | [Deployment](deployment.md) |
| How do I manage several installations from one computer? | [`opencdr-deploy`](https://github.com/dbnz-io/opencdr-deploy) |
| Is OpenCDR production-ready, and which security controls belong to the customer? | [Security shared-responsibility model](shared-responsibility.md) |
| How should a customer implement optional production controls? | [Production deployment decisions](production-deployment.md) |
| What does `securityProfile=hardened` protect, and how do I change it? | [Resource security profiles](security-profiles.md) |
| What do I get automatically vs. what needs manual setup? | [Deployment](deployment.md#whats-automatic-vs-what-needs-a-one-time-step) |
| How do I write / test / load a detection rule? | [Detection Rules](detection-rules.md) |
| What's the difference between a signal, a correlation, and an alert? | [Glossary](glossary.md#signal-vs-alert-vs-correlation) |
| What fields can a rule's `conditions` check? | [dbnz-io/opencdr-detection-rules](https://github.com/dbnz-io/opencdr-detection-rules#signal-rules) |
| How does OpenCDR notify me of an alert? | [Notifications](notifications.md) |
| How do delivery retries work, and how do I recover interrupted work? | [Delivery reliability](delivery-reliability.md) |
| How do I route different severities to different channels? | [Notifications](notifications.md#per-severity-routing) |
| How do I forward alerts to my SIEM (Datadog, Splunk, Sentinel, ...)? | [Notifications](notifications.md#sns-fan-out-for-anything-the-built-in-channels-dont-cover) |
| Are my Slack/Jira/webhook secrets stored in plaintext? | [Security](security.md#secrets-management) |
| What AWS permissions does the responder Lambda need? | [Incident Response](incident-response.md#how-the-responder-authorizes-itself) |
| What automated response actions exist? | [Incident Response](incident-response.md#response-modules) |
| Is there rate limiting on automated response actions? | [Incident Response](incident-response.md#rate-limiting) |
| How do I know a remediation actually worked, not just that it was attempted? | [Incident Response](incident-response.md#remediation-notifications) |
| How do I set up incident response across multiple AWS accounts? | [`ir-role.md`](ir-role.md) |
| My account operates in more than one region — will OpenCDR catch everything? | [`region-forwarding.md`](region-forwarding.md) |
| Why does GuardDuty/EC2/S3 activity in another region never generate a signal? | [`region-forwarding.md`](region-forwarding.md#the-problem) |
| I run an AWS Organization — what is the Core deployment unit? | [OpenCDR Core](core.md) — one Core per account; fleet orchestration is separate |
| How do I disable automated response for one account without deleting its config? | [`ir-role.md`](ir-role.md#multi-account-onboard-each-additional-account) |
| Are API keys scoped, or does one key control everything? | [API Reference](api-reference.md#api-key-scopes) |
| Can I manage rules/settings/etc. from an MCP client instead of the CLI? | [API Reference](api-reference.md#mcp-server-default-management-plane) |
| What REST endpoints exist, and what do they need in the request? | [API Reference](api-reference.md) |
| Where is the complete machine-readable API contract? | [API Reference](api-reference.md#machine-readable-contract) |
| What do I get for observability with zero configuration? | [Observability](observability.md#automatic-zero-configuration) |
| How do I get Slack/email notifications when OpenCDR itself breaks (not a detection)? | [Observability](observability.md#alarms-exist-automatically-delivery-is-the-one-time-step) |
| What custom metrics exist, and what do they tell me? | [Observability](observability.md#custom-metrics) |
| Is the observability stack portable to a non-AWS backend? | [Observability](observability.md#portability-the-honest-tradeoff) |
| Why does the X-Ray service map show DynamoDB/SQS nodes now when it didn't before? | [Observability](observability.md#x-ray-tracing) |
| How do I know what OpenCDR itself costs to run? | [Cost tracking](observability.md#cost-tracking) |
| Why do signals/alerts/logs disappear from DynamoDB after 90 days — is that data actually gone? | [Data Archival](data-archival.md) |
| How do I query old signals/alerts/logs after they've expired from DynamoDB? | [Data Archival](data-archival.md#querying-the-archive-athena) |
| How is CI/CD wired, and what happens on a push to `main`? | [Deployment](deployment.md#cicd-github-actions-oidc) |
| How do I protect the stack from accidental deletion? | [`stack-protection.md`](stack-protection.md#termination-protection) |
| How do I forward alerts to Datadog, Splunk, or another SIEM? | [SIEM Integrations](siem-integrations.md) |
| What DynamoDB tables and SQS queues exist, and who reads/writes them? | [Architecture](architecture.md#dynamodb-tables) |
| What does "outbox pattern" mean here specifically? | [Glossary](glossary.md#outbox-pattern) |
| What does OCSF-aligned mean in this codebase? | [Glossary](glossary.md#ocsf) |
| How do I report a security vulnerability in OpenCDR itself? | [`SECURITY.md`](../SECURITY.md) |
| How do I contribute a rule, bug fix, or feature? | [`CONTRIBUTING.md`](../CONTRIBUTING.md) |


- [Indexed detection queries](detection-queries.md): shared Core/Fleet API, preview browser, pagination and coverage.
- [Detection consumer receipts](detection-consumers.md): dedicated IAM delivery access, acknowledgements, recovery and manual checks.

- [Historical backfill and gap recovery](detection-backfill.md): bounded retained-source import, explicit accepted uncertainty, Deploy/MCP operations and measurement points.
- [Detection consumer ownership handoff](detection-handoffs.md): reviewed recovery after a worker role changes, preserved progress, separate administrator/worker authority and manual verification.
- [Detection feed storage recovery](detection-feed-recovery.md): physical table identity, reviewed generation rotation, explicit replay, paused Fleet recovery and cost measurements.

P2 candidate: [case connector reports, active lookup and retained response outcomes](case-connectors-and-outcomes.md)
includes deployment boundaries, manual negative tests and cost measurement points.

- [Reviewed detection activation](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/detection-activation.md): runtime-bound read gating, deployment interlock, operator review and acceptance measurements (matching Deploy repository).
