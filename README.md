# OpenCDR Core

[![CI](https://github.com/opencdr-io/opencdr/actions/workflows/ci.yml/badge.svg)](https://github.com/opencdr-io/opencdr/actions/workflows/ci.yml)
![Coverage](coverage-badge.svg)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](https://opensource.org/licenses/MPL-2.0)
[![Release](https://img.shields.io/github/v/release/opencdr-io/opencdr)](https://github.com/opencdr-io/opencdr/releases)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
[![CodeQL](https://github.com/opencdr-io/opencdr/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/opencdr-io/opencdr/security/code-scanning)

OpenCDR Core is an open-source, account-local Cloud Detection & Response data plane for AWS. One deployment protects one AWS account: it ingests CloudTrail and GuardDuty events, evaluates configurable rules, correlates activity, and delivers alerts with optional automated incident response. A home-region deployment plus lightweight regional collectors provides multi-region coverage without making detection depend on an organization-level service.

OpenCDR Core is production-ready within its documented product boundary. It
provides secure defaults and an optional reversible hardened profile for the
resources it deploys. Customer-specific identity, network, backup, retention,
regional-coverage, and production-promotion policies remain deployment-owner
decisions—not missing Core features. See the [security shared-responsibility
model](docs/shared-responsibility.md).

The deployed service and resource names remain `opencdr` for upgrade compatibility. See [OpenCDR Core](docs/core.md) for the product boundary and [Management contract](docs/management-contract.md) for the stable interface an optional fleet manager can use.

This README is a quickstart: enough to get a working deployment. Everything else — full architecture, every notification channel's setup, writing detection rules, the automated-response module reference, multi-account/multi-region setup, CI/CD, observability, cost tracking, SIEM integrations, the security model — lives in **[`docs/`](docs/README.md)**, which has a ["find what you need"](docs/README.md#find-what-you-need) index.

---

## How It Works

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"\"Helvetica Neue\", Arial, sans-serif","lineColor":"#0a6849","edgeLabelBackground":"#e9ece9","primaryTextColor":"#18201d"}}}%%
flowchart LR
    EB["EventBridge<br/>CloudTrail · GuardDuty"]
    P["<b>processor</b><br/>detect"]
    AL["<b>alerter</b><br/>correlate"]
    PUB["<b>publisher</b><br/>fan out"]
    NOT["notify<br/>Slack · Jira · …"]
    ACT["respond<br/>automated IR"]

    EB --> P --> AL --> PUB
    PUB --> NOT
    PUB --> ACT

    classDef proc fill:#e2e6e3,stroke:#b8c1bc,stroke-width:1px,color:#18201d;
    classDef bound fill:#e9ece9,stroke:#0a6849,stroke-width:1.5px,color:#0a6849;
    class P,AL,PUB proc;
    class EB,NOT,ACT bound;
```

> **This is the 30-second view** — `signalWriter`, `responder`, `rollbackHandler`, and the archival/alarm paths are collapsed out. See the [full event-flow diagram](docs/architecture.md#data-flow) for all 11 Lambdas, every data store, and how they connect.

A REST API lets you query signals, logs, and rules, and manage configuration at runtime.

---

## Prerequisites

- [Node.js](https://nodejs.org/) >= 18 (CI itself runs Node 20)
- [Serverless Framework](https://www.serverless.com/) v4 — requires a free Serverless.com account/license key for CLI auth, see [Deployment](docs/deployment.md)
- Python 3.12 (matches `provider.runtime` in `serverless.yml`)
- AWS credentials configured (`aws configure` or environment variables)
- `jq` (for the load/test scripts)

### CloudTrail must be enabled

OpenCDR receives events via EventBridge. CloudTrail management events are only delivered to EventBridge when CloudTrail is active in your account and region.

Enable it before deploying:

```bash
# Create a trail (one-time setup)
aws cloudtrail create-trail \
  --name opencdr-trail \
  --s3-bucket-name <your-log-bucket> \
  --is-multi-region-trail

# Start logging
aws cloudtrail start-logging --name opencdr-trail
```

Or enable it in the AWS Console under **CloudTrail → Trails → Create trail**. Management events (read + write) must be enabled — data events are optional.

> Without CloudTrail enabled, the processor Lambda will never receive events and no signals will be generated.

For more than one AWS account, deploy Core independently in each account. Organization discovery, rollout, drift, and fleet health belong in a separate control plane; the previous central-ingestion recipe is retained only for existing deployments in [`docs/org-forwarding.md`](docs/org-forwarding.md).

---

## Quickstart

```bash
# 1. Install the deployment manager and register this checkout.
python3 -m pip install opencdr-deploy
opencdr-deploy installations add local-dev \
  --repository . --stage dev --region us-east-1

DEPLOY=(opencdr-deploy --deployment local-dev)

# 2. Install locked dependencies, package, and deploy.
"${DEPLOY[@]}" prepare
"${DEPLOY[@]}" deploy
```

If this computer manages more than one OpenCDR installation, use the named
[`opencdr-deploy`](https://github.com/opencdr-io/ocdr) package to isolate
the checkout, stage, region, AWS profile, and feature configuration for each
deployment.

Rule content lives in its own repo, [opencdr-io/opencdr-detection-rules](https://github.com/opencdr-io/opencdr-detection-rules) (MIT-licensed), pulled in here as a git submodule at `support_files/detection_rules`. If you cloned this repo without `--recurse-submodules`, run `git submodule update --init` first — otherwise step 3 below silently loads zero rules.

Reusable detection lists are independent, versioned resources managed through `/lists`; the
rules repository includes opt-in examples under `lists/`, but rule loading does not install them.

```bash
# 3. Load the bundled detection rules
"${DEPLOY[@]}" catalog load
```

> **⚠️ Automated response can take real, destructive action.** Rules load with `response_module` and `response_actions` stripped by default. Verify `DREDGE_DRY_RUN=true` before testing. Pass `--with-response-modules` and disable dry-run only once you've reviewed [Response modules](docs/incident-response.md#response-modules) and actually want them armed.

```bash
# 4. Configure a notification channel (interactive wizard — also re-runs step 3)
"${DEPLOY[@]}" manage setup

# 5. Verify end to end
"${DEPLOY[@]}" test deployed
```

Pushes to `main` also deploy the development stage automatically with
short-lived GitHub OIDC credentials and re-enable CloudFormation termination
protection. The one-time account setup is documented in
[`ci-bootstrap/`](ci-bootstrap/README.md); see
[`docs/stack-protection.md`](docs/stack-protection.md) for deployment and drift
controls. Production promotion is intentionally owned by the separate production
pipeline.

Your API URL and key are printed by `serverless deploy`. That's a working deployment — detecting, correlating, and notifying.

**Beyond this:** multi-region coverage, multi-account incident response, CI/CD, alarm delivery, cost tracking, every notification channel in depth, writing your own detection rules, and the full automated-response module reference are all in [`docs/`](docs/README.md) — start with the **[Complete Setup Guide](docs/setup.md)** for the full, ordered checklist (this quickstart is roughly its first 4 steps of 11).

---

## OpenCDR CLI & MCP Server

`opencdr-deploy` is the supported operator CLI for a deployed OpenCDR stack —
deployment, rules, reusable lists, settings, signals, logs, coverage, cost, and
the interactive setup wizard used above.

```bash
"${DEPLOY[@]}" manage status   # API health check
"${DEPLOY[@]}" manage setup    # interactive wizard
```

Direct execution of scripts in this repository is deprecated but retained for
a compatibility period. See [Operator CLI migration](docs/operator-cli-migration.md).

The optional [`opencdr-mcp`](https://github.com/opencdr-io/opencdr-mcp) package exposes that same management surface as MCP tools, for driving OpenCDR from an MCP-aware client (Claude Code, etc.) instead of the command line. It is released independently and does not require this repository to be cloned. Full CLI command reference and MCP setup: [`docs/api-reference.md`](docs/api-reference.md#mcp-server-default-management-plane).

---

## Running Tests

```bash
pip install -r requirements-dev.txt
python scripts/qa.py

# With coverage
pytest tests/ --cov=src --cov=scripts --cov-report=term-missing
```

The QA command runs the complete regression suite, including real-handler integration
journeys backed by emulated AWS services. Open `artifacts/qa/report.html` for results;
JUnit XML, JSON, and a run log are saved alongside it. Public CI runs pytest with coverage. To run just the new integration journeys:

```bash
python scripts/qa.py --integration-only
```

See [QA coverage and limitations](docs/qa.md) for what this verifies and how to add journeys.

Contributing a rule or code change? See [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## License

[MPL 2.0](LICENSE)

Engine-owned detection handling, audit and manual SIEM references: see the
[operator and acceptance guide](docs/detection-handling.md).

## Operational cases (P2 candidate)

The local candidate adds shared operational cases: Core owns standalone cases,
Fleet owns multi-account cases. Read `capabilities.operational_cases == "1.0.0"`
before using `/cases` (Core) or `/v1/cases` (Fleet). Create, edit, notes, verified
attachments, retained evidence, close/reopen and immutable history use IAM,
revision checks and stable request IDs. Cases track SIEM work; they do not run
investigations or change detection handling. Fleet requires explicit principal
account grants, even for administrators, and never fans out case reads to Core.

Use the [owner deployment/test and KPI guide](docs/operational-cases.md) for grants, Deploy commands,
limits, failure scenarios and remaining live/retention/migration gates. This
candidate is locally tested; it has not been deployed or publicly promoted.

P2 candidate: [case connector reports, active lookup and retained response outcomes](docs/case-connectors-and-outcomes.md)
includes deployment boundaries, manual negative tests and cost measurement points.
