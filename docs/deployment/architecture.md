# Deployment architecture

## Processes

| Process | Image / how to run | Listens |
| --- | --- | --- |
| Control plane API + gateway | `deploy/Dockerfile` → `facet server` | `:8080` (configurable) |
| Control plane UI | `apps/control-plane` (`npm run build` / `next start`) | `:3000` typically |
| Reverse proxy (you) | Caddy, nginx, Traefik, a managed load balancer | `:443` |

`facet server` serves:

- Control-plane HTTP API
- Gateway under `/gateway` (MCP, REST query, `/gateway/health`)
- Public liveness at `/health`

## Data stores

```text
┌─────────────────────┐         ┌──────────────────────────┐
│  App database       │         │  Business Postgres         │
│  SQLite or Postgres │         │  FACET_DSN (setup/apply)   │
│  FACET_APP_DSN?     │         │  FACET_RUNTIME_DSN (AI)    │
│  users, audit, …    │         │  your schemas + RLS        │
└─────────────────────┘         └──────────────────────────┘
```

- **Do not** point `FACET_APP_DSN` at the same logical database you use as the business catalog unless you fully understand the blast radius.
- SQLite app DB is fine for single-node. Multi-replica control planes need Postgres for app state (`FACET_APP_DSN`) and shared configuration - the experimental Helm chart does **not** provide a complete HA story.

## Network sketch (production)

```text
Internet / corp network
        │
        ▼
 Reverse proxy (TLS)
        │
   ┌────┴────┐
   ▼         ▼
  UI :3000  API+gateway :8080
               │
               ├── App DB (SQLite volume or private Postgres)
               └── Business Postgres (private network only)
```

Do not publish business Postgres ports to the internet. Prefer binding the API to localhost or a private network and terminating TLS at the proxy.
