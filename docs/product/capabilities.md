# Capabilities

| Capability | OSS status |
| --- | --- |
| Native Postgres RLS compiler + apply | Yes |
| Deny-by-default table exposures | Yes |
| Column visibility / mask / hide | Yes |
| Group row filters | Yes |
| MCP gateway (stdio + HTTP) | Yes |
| REST query shim | Yes |
| Control plane UI (Next.js) | Yes (separate process from the API image) |
| Local username/password + temp-password invites | Yes |
| Roles admin / editor / member | Yes |
| Access requests + in-app notifications | Yes |
| Audit of intents / verdicts | Yes (local retention) |
| Bypass corpus tests | Yes |
| Google / Microsoft SSO | Cloud only |
| One-click Claude.ai connector | Cloud only |
| Outbound-only relay (no inbound ports) | Cloud only |
| Hosted upgrades / TLS / monitoring | Cloud service - or your ops when self-hosting |

## Policy lifecycle (accurate)

| Action | How |
| --- | --- |
| Edit exposures / groups in UI | Control plane → persisted in the **app database** |
| Apply native SQL to business Postgres | Control plane / API (`apply_native_policies`) with `FACET_DSN` |
| CLI `facet export` | Exports the **demo** config bundle as YAML - not a dump of your live store |
| CLI `facet apply` | Writes a local YAML apply path - not a substitute for UI/API native apply in production |

For production policy changes, use the control plane (or authenticated API), review the generated SQL, and re-apply after upgrades if the compiler output changed.
