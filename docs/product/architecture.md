# Architecture

## Components

| Component | Role |
| --- | --- |
| **Gateway** | MCP + REST entry point for AI clients. Enforces policy, masks, and audit on queries. |
| **Control plane API** | FastAPI server: auth, people, exposures, native policy apply, audit. Bundled with the gateway in `facet server`. |
| **Control plane UI** | Next.js app in `apps/control-plane`. Talks to the API over HTTP. **Not** packaged inside the Python Docker image. |
| **Business Postgres** | Your application database. Facet applies roles, grants, and RLS. It never writes business data rows. |
| **App database** | Facet’s own state (users, sessions, policies, audit). SQLite by default, or Postgres via `FACET_APP_DSN`. |

```text
 MCP / REST client
        │
        ▼
  Facet gateway ──────► Business Postgres
        │                 (native RLS)
        │
  Control plane API
        │
        ▼
   App database
```

In the default OSS deployment, **one process** (`facet server`) serves the control-plane API and mounts the gateway (including `/gateway/mcp` and `/gateway/v1/query`). You can also run a headless `facet gateway` for stdio MCP.

## Two databases

| | App database | Business database |
| --- | --- | --- |
| Env / UI | omit `FACET_APP_DSN` (SQLite) or set it | Link in UI (or optional `FACET_DSN` / `FACET_RUNTIME_DSN`) |
| Contents | People, sessions, PATs, policy bundle, audit | Your schemas and tables |
| Facet writes? | Yes (its own tables) | No business rows; only roles / grants / RLS DDL when you apply native policy |

## Trust boundary

AI clients authenticate to Facet (session or PAT). Facet opens Postgres with a **restricted runtime role** for queries and uses a more privileged DSN only to apply native policy SQL. See [Security model](./security-model.md) and [Databases](../self-hosting/databases.md).

## Repository layout

| Path | Role |
| --- | --- |
| `core/` | Policy model, rewriter, native RLS compiler, catalog |
| `gateway/` | MCP + REST + asyncpg pool |
| `server/` | Control plane API, local auth, CLI |
| `ext/` | Plugin interfaces (`facet.ext`) for Cloud and extensions |
| `apps/control-plane/` | Next.js UI |
| `deploy/` | Dockerfile, Compose, experimental Helm |
| `tests/` | Unit, functional, integration, bypass corpus |
