# Developer quick start

Run the control plane against **your** Postgres, then open the UI.

## Requirements

- Python **3.11+** and [uv](https://github.com/astral-sh/uv)
- Node **22**
- A reachable Postgres database to link in the UI (optional `FACET_DSN` env override)

## 1. API + gateway

```bash
git clone https://github.com/Simd3v/facet.git
cd facet
uv sync --all-packages --extra dev

export FACET_SECRET="$(openssl rand -hex 32)"
uv run --package facet-server facet server --host 127.0.0.1 --port 8080
```

## 2. Control plane UI

```bash
cd apps/control-plane
npm ci
NEXT_PUBLIC_API_URL=http://127.0.0.1:8080 npm run dev
```

Sign in with the first-boot admin you set in `FACET_ADMIN_EMAIL` and `FACET_ADMIN_PASSWORD`. If either is missing, the store stays empty. Link the database in the UI, expose tables, connect an AI client.

## Role walkthroughs

- [Admin](./quickstarts/admin.md)
- [Editor](./quickstarts/editor.md)
- [Member](./quickstarts/member.md)

## Next

- [CLI](./cli.md)
- [API](./api.md)
- [Claude Code MCP](./clients/claude-code.md)
- [Deployment](../deployment/README.md)
- [Testing](../testing.md)
- [Contributing](./contributing.md)
