# OSS vs Facet Cloud

Facet follows an open-core model:

- **Open source (this repository)** - you deploy and operate the stack. Full gateway, native Postgres RLS, local control plane, MCP for developer tools.
- **Facet Cloud** - hosted control plane and Cloud-only product features. Your **data-plane gateway still runs in your network**; query results are minimized before they reach any AI vendor.

Neither edition should be treated as “the real product” and the other as an afterthought. Choose based on who owns operations and which connectors you need.

## Comparison

| | Self-hosted OSS | Facet Cloud |
| --- | --- | --- |
| Control plane hosting | You | Hosted |
| Postgres connections | One workspace per install | Multi-connection / multi-workspace |
| Upgrades and patches | Manual | Included in the service |
| TLS, backups, monitoring | Your ops | Included in the service |
| Gateway in your network | Yes | Yes (required) |
| Native Postgres RLS | Yes | Yes |
| Deny-by-default exposures | Yes | Yes |
| Audit | Local retention | Longer retention + exposure ledger |
| Human auth | Local username/password | SSO (e.g. Google / Microsoft) |
| Claude Code / Cursor / Desktop MCP | Yes | Yes |
| One-click Claude.ai | No | Yes |
| Outbound-only relay | No (you expose or VPN) | Yes |
| Metered billing | No | Yes |
| Fork the Apache-2.0 code | Yes | You still run OSS gateway bits you own |

## When to self-host

- Policy requires software to run only in your environment (including air-gapped networks)
- You need to fork or deeply customize the codebase and can staff that overhead
- You are evaluating Facet locally
- Developer MCP clients and local auth are enough

## When Cloud fits better

- You want hosted control plane, SSO, Claude.ai connectors, and less day-2 ops
- You prefer not to operate TLS, backups, and upgrades yourself

## Moving between editions

- **OSS → Cloud:** keep a gateway; enroll with a connect token when using Cloud. Policies can be migrated carefully via YAML where supported - validate against your live store; do not assume CLI `facet export` dumps production state.
- **Cloud → OSS:** export policies from Cloud tooling, run `facet server` against your DSN, point MCP clients at your self-hosted gateway. You lose Cloud-only features.

## Related

- [Self-hosting guide](../self-hosting/README.md)
- [Installing redirect](../installing.md)
