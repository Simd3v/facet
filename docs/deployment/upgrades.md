# Upgrades and rollback

There is no automated migration runner for the app schema beyond SQLAlchemy `create_all` and occasional ad hoc fixes. Treat upgrades as an ops procedure.

## Before you upgrade

1. Back up the app DB and note current image/git tag ([backup-restore](./backup-restore.md))
2. Read the release notes / changelog for compiler or schema changes
3. Schedule a window if you must re-apply native policies

## Docker / Compose

```bash
cd deploy/compose
# Rebuild from the new git revision, or pull a release tag when available:
docker compose -f docker-compose.prod.yml --env-file .env up --build -d
```

## From source

```bash
git fetch && git checkout <tag-or-commit>
uv sync --all-packages --extra dev
# restart facet server
cd apps/control-plane && npm ci && npm run build
# restart UI
```

## After upgrade

1. Hit `GET /health`
2. Sign in; smoke-test People, Tables, Audit
3. If native compiler output changed: **re-apply** native policies and verify RLS with a member account
4. Re-test MCP clients

## Rollback

1. Stop the new processes
2. Redeploy the previous image/git revision
3. Restore the app DB backup taken before the upgrade if schema drift occurred
4. Confirm health and login

Rolling forward without a backup after a failed mid-upgrade is not a supported path.
