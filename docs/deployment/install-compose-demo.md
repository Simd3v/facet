# Install: Docker Compose demo (not production)

**Warning:** This path starts a demo business Postgres with development credentials, exposes database ports, and uses local-only secrets. Use it to evaluate Facet. For production, use [install-compose-production.md](./install-compose-production.md).

## Start

```bash
cd deploy/compose
docker compose up --build
```

- API + gateway: `http://127.0.0.1:8080`
- App state: SQLite in volume `facet-data` (`/data/facet.db`)
- Business DB: Compose service `postgres` on host port `5433`

Optional app Postgres instead of SQLite:

```bash
docker compose --profile app-pg up --build
# Uncomment FACET_APP_DSN in docker-compose.yml when using the profile
```

## UI

```bash
cd apps/control-plane
npm ci
NEXT_PUBLIC_API_URL=http://127.0.0.1:8080 npm run dev
```

Sign in with `FACET_ADMIN_EMAIL` / `FACET_ADMIN_PASSWORD` from `docker-compose.yml`.

## Health

```bash
curl -s http://127.0.0.1:8080/health
```
