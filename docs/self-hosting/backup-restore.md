# Backup and restore

Facet does not ship a built-in backup job. You own backups.

## What to back up

| Asset | Location | Notes |
| --- | --- | --- |
| App DB (SQLite) | `$FACET_DATA_DIR/facet.db` (Docker: `/data/facet.db`) | Users, sessions, policies, audit |
| App DB (Postgres) | Your `FACET_APP_DSN` database | Use `pg_dump` / your Postgres backup tooling |
| Business Postgres | Your database | Facet does not replace DB backups; include RLS roles if you recreate from scratch |
| Secrets | `.env`, secret manager | `FACET_SECRET`, DSNs, admin bootstrap (first boot only) |
| UI build config | How you set `NEXT_PUBLIC_API_URL` | Needed to rebuild the UI |

## SQLite (consistent copy)

Stop or quiesce writes if you need a cold copy:

```bash
# Example: copy from a stopped container volume
docker compose -f docker-compose.prod.yml stop facet
# Copy facet.db from the volume or bind mount, then:
docker compose -f docker-compose.prod.yml start facet
```

Online copies of SQLite can be inconsistent under load; prefer stop-the-world or filesystem snapshots.

## Postgres app DB

```bash
pg_dump "$FACET_APP_DSN" -Fc -f facet_app.dump
# restore:
# pg_restore -d "$FACET_APP_DSN" facet_app.dump
```

## Restore outline

1. Restore app DB (SQLite file or Postgres dump)
2. Restore or re-point business Postgres
3. Start API with the same `FACET_SECRET` (tokens/sessions depend on it)
4. Confirm `/health`, admin login, exposures, and a test query
5. Re-apply native policies if the business DB was rebuilt without Facet roles

## Retention

Audit lives in the app DB. Retention is whatever your backup policy keeps - there is no separate OSS “ledger” service.
