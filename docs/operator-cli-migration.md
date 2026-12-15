# Operator CLI migration

`opencdr-deploy` is the supported interface for installing and operating
OpenCDR Core. Core continues to ship version-coupled compatibility scripts so
existing automation does not break while installations migrate.

## Compatibility policy

- Direct Core script execution is deprecated as of 2026-10-28.
- The compatibility scripts remain functional through the current release line.
- Removal requires a separately announced major Core release and a migration
  note in both Core and `opencdr-deploy`.
- CI/development utilities such as `qa.py`, validation, dependency locking, and
  package verification remain Core-owned and are not deprecated.

## Command mapping

Set the selected installation once:

```bash
DEPLOY=(opencdr-deploy --deployment production)
```

| Previous Core command | Supported command |
|---|---|
| `opencdr-deploy --deployment <name> manage <args>` | `"${DEPLOY[@]}" manage <args>` |
| `opencdr-deploy --deployment <name> catalog load <args>` | `"${DEPLOY[@]}" catalog load <args>` |
| `python3 scripts/test_rules_local.py <args>` | `"${DEPLOY[@]}" test local <args>` |
| `opencdr-deploy --deployment <name> test deployed <args>` | `"${DEPLOY[@]}" test deployed <args>` |
| `opencdr-deploy --deployment <name> coverage regions <args>` | `"${DEPLOY[@]}" coverage regions <args>` |
| `opencdr-deploy --deployment <name> coverage accounts <args>` | `"${DEPLOY[@]}" coverage accounts <args>` |
| `opencdr-deploy --deployment <name> cost <args>` | `"${DEPLOY[@]}" cost <args>` |
| `python3 scripts/check_s3_ingestion.py <args>` | `"${DEPLOY[@]}" ingestion canary <args>` |

The deployer injects the selected stage, region, AWS profile, and expected
account guard. Explicit child arguments can still override stage or region when
the underlying workflow supports that. API credentials are read from SSM at
execution time and are not copied into the deployment registry.

The low-level `scripts list`, `scripts run`, and `api core-cli` deployer paths
also remain temporarily available as deprecated escape hatches.
