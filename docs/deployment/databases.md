# Databases

## App database (Facet state)

| Mode | How |
| --- | --- |
| SQLite (default) | Leave `FACET_APP_DSN` unset. File: `$FACET_DATA_DIR/facet.db` |
| Postgres | `FACET_APP_DSN=postgresql://USER:PASSWORD@HOST:5432/DBNAME` |

Schema is created with SQLAlchemy `create_all` on startup. There is **no** versioned migration runner (no Alembic). Plan upgrades carefully and back up before changing versions.

Changing `FACET_ADMIN_*` after the first user exists does **not** recreate the admin.

## Business database (your data)

| Variable / path | Role |
| --- | --- |
| UI onboarding (`/connections/link`) | Normal way to connect the business Postgres (URL persisted in app state) |
| `FACET_DSN` | Optional env pre-seed / override (not required to start) |
| `FACET_RUNTIME_DSN` | Connection used for AI queries (should be the restricted `facet_runtime` login) |

Facet never writes business data rows. It creates/alters **roles, grants, and RLS policies** when you apply native enforcement.

## Native policy apply

From the control plane (admin): connect Postgres, review exposures, apply native SQL.

The compiler generates SQL that typically:

1. `CREATE ROLE facet_runtime LOGIN PASSWORD 'facet_runtime_dev'` (idempotent) - **change this password in production**
2. Creates `NOLOGIN` group roles `facet_g_<group>` and grants them to `facet_runtime` with `SET TRUE, INHERIT FALSE`
3. Creates `facet_admin` (`BYPASSRLS`) for apply/reveal only. It is **not** granted to `facet_runtime`
4. For each exposed table and group: a `security_barrier` view under `facet_secure` that projects `mask_text` for MASKED columns, grants `SELECT` on that view only, and revokes base-table access from group roles
5. Enables and forces RLS on base tables as defence in depth

**Production checklist for Postgres:**

1. Review generated SQL before apply
2. Set a strong password on `facet_runtime` and put it in `FACET_RUNTIME_DSN`
3. Do not use the business owner role as the runtime DSN
4. Keep Postgres reachable only from the Facet API network
5. After Facet upgrades that change the compiler, re-apply native policies so masked views and grants match the bundle

## Connect your first database (happy path)

1. Start Facet (no business DSN required)
2. Sign in as admin → paste your Postgres URL in onboarding / Connections
3. Expose only the tables you intend to share (deny-by-default)
4. Apply native policies; verify with Playground / a test MCP query
5. Confirm a member without grants cannot see denied tables
6. (Production) set `FACET_RUNTIME_DSN` to the restricted runtime role

Integration tests in CI use Postgres 16 and the `facet_runtime` role - see [Testing](../testing.md).
