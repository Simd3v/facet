#!/usr/bin/env bash
# Facet e2e bring-up / tear-down. Protocol: tests/e2e/PROTOCOL.md
#
#   tests/e2e/run.sh docker      fresh test Postgres + Facet via Docker Compose (README path)
#   tests/e2e/run.sh brew        fresh test Postgres + Facet via Homebrew (README path + admin env)
#   tests/e2e/run.sh runtime-on  restart Facet with FACET_RUNTIME_DSN=facet_runtime (hardened variant, after rules are applied)
#   tests/e2e/run.sh pg          only (re)create the test Postgres
#   tests/e2e/run.sh security    security battery on a FRESH stack (after docker/brew, instead of the browser steps)
#   tests/e2e/run.sh down        stop everything, remove test state and the test .mcp.json files
#
# Env: E2E_PG_PORT [55440]  E2E_BREW_FROM [github|local]  E2E_STATE_DIR [~/.facet-e2e]
#      E2E_CLIENTS_DIR [~/.facet-e2e-clients]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
E2E="$ROOT/tests/e2e"
STATE="${E2E_STATE_DIR:-$HOME/.facet-e2e}"
CLIENTS="${E2E_CLIENTS_DIR:-$HOME/.facet-e2e-clients}"   # client-admin/ and client-member/ live here
PG_PORT="${E2E_PG_PORT:-55440}"
PG=facet-e2e-pg
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=E2e-Admin-Pass-1
ENVF="$ROOT/deploy/compose/.env"
COMPOSE=(docker compose -f "$ROOT/deploy/compose/docker-compose.app.yml" --env-file "$ENVF" -p facet-e2e)

log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
busy() { lsof -iTCP:"$1" -sTCP:LISTEN -nP >/dev/null 2>&1; }
need_free() { for p in "$@"; do busy "$p" && { lsof -iTCP:"$p" -sTCP:LISTEN -nP | sed -n 2p >&2; die "port $p busy"; }; done; return 0; }
wait_http() { for _ in $(seq 1 "$2"); do curl -sf -m3 -o /dev/null "$1" && return 0; sleep 1; done; die "$1 not up after $2s"; }

fresh_pg() {
  docker info >/dev/null 2>&1 || die "Docker is not running"
  docker rm -f "$PG" >/dev/null 2>&1 || true
  need_free "$PG_PORT"
  log "Test Postgres 16 on 127.0.0.1:$PG_PORT"
  docker create --name "$PG" -e POSTGRES_PASSWORD=postgres -p "$PG_PORT:5432" postgres:16 >/dev/null
  docker cp "$E2E/fixtures/seed.sql" "$PG:/docker-entrypoint-initdb.d/seed.sql"
  docker start "$PG" >/dev/null
  for _ in $(seq 1 60); do
    [[ "$(docker exec "$PG" psql -U shop_owner -d shop -tAc 'select count(*) from customers' 2>/dev/null)" == 5 ]] && return 0
    sleep 1
  done
  die "seed did not load"
}

up_docker() {
  need_free 3000 8080; fresh_pg
  log "Docker Compose (README)"
  cp "$ROOT/deploy/compose/.env.app.example" "$ENVF"
  sed -i.bak "s/^FACET_SECRET=.*/FACET_SECRET=$(openssl rand -hex 32)/; s/^FACET_ADMIN_PASSWORD=.*/FACET_ADMIN_PASSWORD=$ADMIN_PASSWORD/" "$ENVF" && rm -f "$ENVF.bak"
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  # A stale docker-container buildx builder can time out; the desktop builder loads images directly.
  BUILDX_BUILDER="${BUILDX_BUILDER:-desktop-linux}" "${COMPOSE[@]}" up --build -d
  wait_http http://127.0.0.1:8080/health 180; wait_http http://127.0.0.1:3000/login 180
  mkdir -p "$STATE"; echo docker >"$STATE/mode"; banner host.docker.internal
}

start_brew() { # $1 = runtime dsn or ""
  ( export FACET_SECRET="$(cat "$STATE/secret")" FACET_DATA_DIR="$STATE/brew-data" \
           FACET_ADMIN_EMAIL="$ADMIN_EMAIL" FACET_ADMIN_PASSWORD="$ADMIN_PASSWORD"
    [[ -n "$1" ]] && export FACET_RUNTIME_DSN="$1"
    cd "$STATE" && nohup facet start >>"$STATE/brew.log" 2>&1 & echo $! >"$STATE/brew.pid" )
  wait_http http://127.0.0.1:8080/health 300; wait_http http://127.0.0.1:3000/login 600
}

stop_brew() {
  [[ -f "$STATE/brew.pid" ]] && { pkill -TERM -P "$(cat "$STATE/brew.pid")" 2>/dev/null || true; kill "$(cat "$STATE/brew.pid")" 2>/dev/null || true; rm -f "$STATE/brew.pid"; }
  for p in 3000 8080; do for pid in $(lsof -tiTCP:$p -sTCP:LISTEN 2>/dev/null); do
    ps -o command= -p "$pid" | grep -qE 'facet|next' && kill "$pid" 2>/dev/null || true; done; done
  sleep 1
}

up_brew() {
  need_free 3000 8080; fresh_pg
  log "Homebrew (README): uninstall, untap, tap, trust, install --HEAD"
  brew uninstall --force facet >/dev/null 2>&1 || true
  brew untap simd3v/facet >/dev/null 2>&1 || true
  if [[ "${E2E_BREW_FROM:-github}" == local ]]; then brew tap simd3v/facet "$ROOT"; else brew tap simd3v/facet https://github.com/Simd3v/facet; fi
  brew trust simd3v/facet 2>/dev/null || true
  brew install --HEAD facet
  rm -rf "$STATE"; mkdir -p "$STATE"; openssl rand -hex 32 >"$STATE/secret"
  # Same env as the README brew section (admin + FACET_DATA_DIR outside the Cellar).
  log "facet start"; start_brew ""
  echo brew >"$STATE/mode"; banner 127.0.0.1
}

runtime_on() {
  case "$(cat "$STATE/mode" 2>/dev/null)" in
    docker) grep -v '^FACET_RUNTIME_DSN=' "$ENVF" >"$ENVF.tmp" && mv "$ENVF.tmp" "$ENVF"
            echo "FACET_RUNTIME_DSN=postgresql://facet_runtime:facet_runtime_dev@host.docker.internal:$PG_PORT/shop" >>"$ENVF"
            "${COMPOSE[@]}" up -d facet; sleep 2; wait_http http://127.0.0.1:8080/health 60 ;;
    brew)   stop_brew; start_brew "postgresql://facet_runtime:facet_runtime_dev@127.0.0.1:$PG_PORT/shop" ;;
    *) die "nothing running" ;;
  esac
  log "Restarted with FACET_RUNTIME_DSN=facet_runtime"
}

banner() { cat <<EOF

Facet up: UI http://127.0.0.1:3000   API http://127.0.0.1:8080/health
Admin:          $ADMIN_EMAIL / $ADMIN_PASSWORD
Link (step 5):  postgresql://shop_owner:shop_owner_pw@$1:$PG_PORT/shop
Refuse (4,18):  postgresql://postgres:postgres@$1:$PG_PORT/shop
MCP clients:    $CLIENTS/client-admin  $CLIENTS/client-member
EOF
}

down() {
  log "Tear down"
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  rm -f "$ENVF"
  stop_brew
  docker rm -f "$PG" >/dev/null 2>&1 || true
  rm -rf "$STATE"
  rm -f "$CLIENTS/client-admin/.mcp.json" "$CLIENTS/client-member/.mcp.json"
  rmdir "$CLIENTS/client-admin" "$CLIENTS/client-member" 2>/dev/null || true
}

security() {
  # Security battery on a FRESH stack (instead of the browser steps): sets up the scenario through the API,
  # then attacks it. Uses the facet venv python when available so the forged-session check can run.
  local host=host.docker.internal py=python3
  [ "$(cat "$STATE/mode" 2>/dev/null)" = brew ] && host=127.0.0.1
  [ -x /opt/homebrew/opt/facet/.venv/bin/python ] && py=/opt/homebrew/opt/facet/.venv/bin/python
  mkdir -p "$E2E/results"
  "$py" "$E2E/security_check.py" --setup --state "$STATE/security" \
    --dsn "postgresql://shop_owner:shop_owner_pw@$host:$PG_PORT/shop" \
    --json "$E2E/results/$(date +%F)-security-$(cat "$STATE/mode" 2>/dev/null || echo run).json"
}

case "${1:-}" in
  docker) up_docker ;; brew) up_brew ;; runtime-on) runtime_on ;; pg) fresh_pg ;; down) down ;; security) security ;;
  *) sed -n 2,10p "$0"; exit 2 ;;
esac


