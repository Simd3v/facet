# Prerequisites

## Software versions

| Dependency | Supported |
| --- | --- |
| Python (from source) | **3.11+** (`requires-python`) |
| Docker image base | **Python 3.12** slim (`deploy/Dockerfile`) |
| Node (control-plane UI) | **22** (CI and `@types/node`) |
| PostgreSQL (business) | **16** exercised in CI; 14+ likely works but 16 is the tested line |
| Docker / Compose | Recent Docker Engine + Compose v2 |
| uv | Latest stable (from-source installs) |

## Host sizing (indicative)

| Role | Starting point |
| --- | --- |
| API + gateway (single node) | 2 vCPU, 2–4 GiB RAM |
| UI | Small Node process; can share the host |
| App SQLite volume | Fast local or durable disk; include in backups |
| Business Postgres | Sized for your workload (Facet adds connection pool load) |

These are starting points, not SLAs.

## Network and DNS

| Item | Notes |
| --- | --- |
| DNS | Public or internal names for UI and API (or one name with path routing) |
| TLS certificates | Terminated at your reverse proxy |
| Ports | Proxy `:443`; API `:8080` internal; UI `:3000` internal; Postgres **not** public |
| Firewall | Allow clients → proxy; proxy → UI/API; API → Postgres. Deny direct Postgres from AI clients |

## Accounts and secrets

Before install, generate:

```bash
openssl rand -hex 32   # FACET_SECRET
```

Plan:

- Strong first-boot `FACET_ADMIN_PASSWORD` (or rotate immediately after first login)
- Business Postgres admin URL to paste in the UI onboarding (optional `FACET_DSN` env override)
- Restricted runtime role URL (`FACET_RUNTIME_DSN`)
- Exact browser origin(s) for `FACET_CORS_ORIGINS`

## Access to the repository

You need a copy of this repository (or a release checkout) to build the image and UI until you consume published GHCR tags from a Facet release.
