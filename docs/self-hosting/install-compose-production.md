# Install: Docker Compose (production template)

This uses `deploy/compose/docker-compose.prod.yml`. It does **not** embed a business database or demo secrets.

## 1. Prepare secrets

```bash
cd deploy/compose
cp .env.production.example .env
# Edit .env - set FACET_SECRET, admin password, DSNs, CORS origins
```

Generate a secret:

```bash
openssl rand -hex 32
```

## 2. Build and start the API

```bash
cd deploy/compose
docker compose -f docker-compose.prod.yml --env-file .env up --build -d
```

By default the API binds to `127.0.0.1:8080` so only the host (or your reverse proxy on that host) can reach it.

Persistent app state (SQLite unless `FACET_APP_DSN` is set) lives in the `facet-data` volume.

## 3. Run the control-plane UI

On the same host or another host that can reach the API URL you put in CORS:

```bash
cd apps/control-plane
npm ci
npm run build
NEXT_PUBLIC_API_URL=https://facet-api.example.com npm run start
```

Put both UI and API behind TLS - see [Networking & TLS](./networking-tls.md).

## 4. Verify

```bash
curl -s http://127.0.0.1:8080/health
```

Sign in to the UI with the first-boot admin from `.env`, then change the password.

## 5. Connect Postgres and clients

Continue with [Databases](./databases.md) and [Claude Code](../developers/clients/claude-code.md).

## Notes

- Replace image `build:` with a pulled `image: ghcr.io/Simd3v/facet:<tag>` once you publish/consume release tags.
- Do not copy values from the demo `docker-compose.yml`.
