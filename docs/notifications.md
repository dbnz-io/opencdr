# Notifications

## Set up a destination

Use an installer and Core runtime that support the reviewed notification API.
The guided installer can offer this step after installation. You can also run
the same wizard later.

```bash
ocdr notifications list
ocdr notifications setup
ocdr notifications test
ocdr notifications remove
```

1. Choose standalone Core and verify the account, Region and stage. To alert
   centrally, configure a compatible Fleet Manager instead. If both send to
   the same destination, you can receive two messages.
2. Choose a destination and severities. Add the destination credentials
   through the private prompt. Avoid shell arguments, logs and screenshots.
3. Review the settings change. Core requires direct IAM administrator access.
   Existing owner policy and peer approval requirements still apply.
4. Approve and execute the change, then check the saved channel and revision.
   If delivery is uncertain, check the existing test receipt before sending
   another test. A test sends a real message, creates a Jira issue or imports
   a Security Hub finding with synthetic data.
5. Check the destination. A provider can accept a request without a person
   receiving it. A channel test bypasses event matching and severity filters.
   It cannot verify detection ingestion or rule coverage.

## Supported destinations

| Channel | What to provide |
| --- | --- |
| Slack | Incoming webhook on hooks.slack.com or hooks.slack-gov.com |
| Discord | Incoming webhook on discord.com or discordapp.com |
| Email | This Core's `opencdr-<stage>-alerts` SNS topic ARN. Subscribe and confirm addresses separately. |
| Security Hub | Enable the service in this account and Region before testing. |
| Jira | Atlassian Cloud site, project key, email address and API token. The project must support Bug issues. |
| Custom webhook | One public HTTPS URL that accepts the Core alert JSON. Redirection is disabled. |

The alert topic carries email-channel notifications. Operational CloudWatch
alarms use separate settings described in [Observability](observability.md).

## What changes

Core stores each new destination configuration in SSM Parameter Store as a
SecureString, including the complete custom webhook URL. The immutable review
records a content-bound reference. Core checks that reference before sending.
Staging can leave an encrypted parameter even if the proposed change never
executes. Disconnecting a channel retains those parameters. Check for active
or pending references before separately authorizing any cleanup.

When there is no owner review policy, the original local administrator can
explicitly authorize a temporary grant for one exact change. This also works
with that administrator's unchanged detection package setup. Each grant
lasts up to 30 minutes. A new setup replaces the earlier grant revision and
invalidates pending setup reviews. It preserves the earlier package's
content restriction and expiry. A custom owner policy is never replaced by
the wizard.

Older channel settings can coexist. Core refuses to overwrite legacy
destinations, to re-enable a disabled profile containing active destinations,
or to put a plaintext legacy webhook target into a review. Migrate those
settings under owner review first. The previous `manage setup` and
`manage settings set` direct writes are blocked on deployments that enforce
owner review.

## Delivery limits

A saved change affects future processing. Allow up to a minute for warm
workers to discover the first destination. An in-flight request may finish
after the destination is disconnected. Each managed alert attempt has a
per-channel claim. Accepted notifications use the standard receipt retention
period. After an uncertain request the worker leaves its claim
in place and subsequent queue processing can surface the unconfirmed
delivery in the dead-letter queue. Check the original provider outcome
before any retry. A separate test request ID initiates a separate attempt.

Rules with `notify: false` stay silent. Existing GuardDuty policy and
routing rules still apply. Each managed channel accepts only its selected
severities, including when a default channel is forced. `INFO` maps to
`INFORMATIONAL`. Missing and unknown severities are excluded.

## Remediation success notifications

A distinct notification type from everything above: when [an automated response action succeeds](incident-response.md#remediation-notifications), `responder` queues a second, notifications-only item (`type: remediation_success`) separate from the alert that triggered it, so a successful remediation is as visible as the detection was — not just a CloudWatch log line.

`notifier` routes it to green-styled builders on Slack and Discord, and a plain-text email via SNS — distinct from the severity-colored alert builders every other notification above uses. **Not supported yet on Security Hub, Jira, or the custom webhook channel**: those builders expect the full alert shape (severity, primary signal, playbook), which a remediation-success item doesn't have, so they're explicitly skipped for this type rather than fed something they'd mishandle.

Routing still applies (the item carries the triggering detection's severity, defaulting to `UNKNOWN` if none), but there's no separate settings toggle for this notification type today — if a channel is enabled and selected by routing, it receives both alerts and remediation-success notifications.

**Dry-run runs (`DREDGE_DRY_RUN=true`, the CI default) notify too, styled distinctly.** Dredge returns `success=True` in dry-run mode without making the real AWS call, so `responder` forwards `dry_run: true` on the outbox payload and `notifier` renders it in **blue-grey** ("DRY RUN — SIMULATED") instead of green, with a note that no AWS API call was made. This exists so a dry-run test still confirms the pipeline works end-to-end without ever being mistaken for a real fix — see [Remediation notifications](incident-response.md#remediation-notifications) for the (still-written, still-rollback-eligible-where-applicable) IR Action record dry-run successes also produce.

## Rollback success notifications

A rolled-back action gets the same treatment, in a deliberately different color: when [a rollback succeeds](incident-response.md#remediation-notifications), `rollbackHandler` queues its own notifications-only item (`type: rollback_success`), separate from both the original alert and the remediation-success notification the original action itself triggered.

`notifier` routes it to **purple**-styled Slack/Discord/email builders — not remediation-success's green (a rollback is the opposite state; green would misleadingly read as "still contained"), and not any of the CRITICAL/HIGH/MEDIUM/LOW alert colors either (a rollback isn't a new detection at some severity). Same channel scope as remediation-success: Slack, Discord, and email only — Security Hub, Jira, and the custom webhook channel are skipped for the same reason (those builders expect the full alert shape this item doesn't have).

Rollback items without severity do not pass the managed severity filter.

## Per-severity routing

```json
"routing": {
  "CRITICAL": ["slack", "email", "jira"],
  "HIGH": ["slack", "securityhub"],
  "MEDIUM": ["discord"],
  "LOW": ["webhook"]
}
```

When a severity has no route, Core considers each enabled channel and applies the channel's severity filter. A full example settings document is in `support_files/settings/settings.json`.

`routing` is not validated server-side — unknown severities or channel names pass straight through to `notifier`, which falls back to auto-fan-out for anything it doesn't recognize rather than rejecting the write. Review the routes alongside the chosen channel severities before approval.

## GuardDuty notifications

GuardDuty findings are matched and written to the alerts table like any other detection (see [GuardDuty rules](https://github.com/opencdr-io/opencdr-detection-rules#guardduty-rules)), but **default to sending no notification at all**, independent of `routing` — `routing` only picks *which channel* an already-eligible item goes to; `guardduty_notify` decides whether a GuardDuty item is eligible to send in the first place. This is deliberate: GuardDuty's own finding volume (especially at Low/Medium severity) would otherwise flood every configured channel with findings nobody curated.

```json
"guardduty_notify": {
  "default": false,
  "by_severity": { "CRITICAL": true },
  "by_service": { "IAMUser": true },
  "by_severity_and_service": { "HIGH:EC2": true }
}
```

Lookup precedence, most specific wins: `by_severity_and_service["{SEVERITY}:{gd_resource_type}"]` → `by_service[gd_resource_type]` → `by_severity[severity]` → `default`. `gd_resource_type` is the value normalized by the parser (e.g. `IAMUser`, `EC2`, `S3`) — see the [normalized fields table](https://github.com/opencdr-io/opencdr-detection-rules#signal-rules).

Configure this policy through an owner-reviewed change to the global settings.
When GuardDuty settings are absent, even critical GuardDuty signals stay
silent. This affects notification delivery only.

## Related pages

- [API Reference](api-reference.md#settings) — the `/settings` endpoints
- [Security](security.md) — secrets handling in full
- [Architecture](architecture.md) — where `notifier` sits in the pipeline
- [Incident Response](incident-response.md#remediation-notifications) — what triggers a remediation-success notification
- [SIEM Integrations](siem-integrations.md) — Datadog, Splunk, Sentinel, and other SIEM walkthroughs
