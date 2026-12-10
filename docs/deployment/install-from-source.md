# Install: from source

Requires Python **3.11+**, [uv](https://github.com/astral-sh/uv), Node **22**, and a reachable business Postgres for real queries.

## Sync and configure

```bash
git clone git@github.com:Simd3v/facet.git
cd facet
uv sync --all-packages --extra dev

cp .env.example .env
# Edit .env - FACET_SECRET, admin bootstrap, FACET_CORS_ORIGINS
# (link business Postgres in the UI; FACET_DSN is optional)
set -a && source .env && set +a
```

## API + gateway

Production-shaped (no demo seed):

```bash
uv run --package facet-server facet server --host 127.0.0.1 --port 8080
```

Local exploration with sample schema only:

```bash
uv run --package facet-server facet bootstrap-demo --dsn "$FACET_DSN"
uv run --package facet-server facet server --demo --dsn "$FACET_DSN"
```

## UI

```bash
cd apps/control-plane
npm ci
npm run build
NEXT_PUBLIC_API_URL=http://127.0.0.1:8080 npm run start
```

For day-to-day UI development, `npm run dev` is fine.

## Docker image without Compose

```bash
docker build -f deploy/Dockerfile -t facet:local .
docker run --rm -p 127.0.0.1:8080:8080 \
  --env-file .env \
  -v facet-data:/data \
  facet:local
```

Omit `FACET_APP_DSN` for SQLite on the volume. Set it for a dedicated app Postgres.
