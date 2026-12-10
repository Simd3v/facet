#!/usr/bin/env bash
# Optional: throwaway Postgres + API for contributors without a local DB.
# Prefer pointing FACET_DSN at your own database (see README Get started).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/deploy/compose"
PROFILE_ARGS=()
if [[ "${1:-}" == "--ui" ]]; then
  PROFILE_ARGS=(--profile ui)
  echo "Starting optional sample stack (API + sample Postgres + UI)…"
else
  echo "Starting optional sample stack (API + sample Postgres)…"
fi
docker compose "${PROFILE_ARGS[@]}" up --build -d
echo
echo "API:   http://127.0.0.1:8080/health"
if [[ "${1:-}" == "--ui" ]]; then
  echo "UI:    http://127.0.0.1:3000"
else
  echo "UI:    cd apps/control-plane && npm ci && NEXT_PUBLIC_API_URL=http://127.0.0.1:8080 npm run dev"
fi
echo "Login: FACET_ADMIN_EMAIL / FACET_ADMIN_PASSWORD from deploy/compose/docker-compose.yml"
echo
echo "For real use, set FACET_DSN to your own Postgres instead of this sample DB."
