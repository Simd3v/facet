# Quickstart - IT admin

1. `uv sync --all-packages && uv run --package facet-server facet server --demo`
2. Open the control plane UI (`apps/control-plane`) or use the API.
3. Sign in with the bootstrapped admin (`FACET_ADMIN_EMAIL` / `FACET_ADMIN_PASSWORD`, defaults `admin@localhost` / `admin` on a fresh local store).
4. **Onboarding / Connections** - link business Postgres and apply security rules (roles + RLS). Review SQL before apply.
5. **What to share** - expose tables and set column access (visible / masked / hidden).
6. **Access** - confirm groups and row filters.
7. **People** - invite teammates from the UI (they are not created via Docker env).
8. **Audit** - run a query via `/gateway/v1/query`, then refresh Audit.

Self-host Docker: set `FACET_ADMIN_EMAIL` and `FACET_ADMIN_PASSWORD` in Compose before first start. App state lives in SQLite (`FACET_DATA_DIR/facet.db`) unless `FACET_APP_DSN` points at a dedicated Postgres.
