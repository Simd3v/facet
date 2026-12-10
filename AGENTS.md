# Notes for coding agents

This repository is the **Facet open-source** control plane + Postgres governance gateway.

## Layout

| Path | Role |
| --- | --- |
| `core/` | Policy model, `pglast` validation, rewriter, native RLS compiler |
| `gateway/` | MCP + REST query surface |
| `server/` | Control plane API, local auth, CLI |
| `ext/` | Shared types (`facet.ext`) |
| `apps/control-plane/` | Next.js UI |
| `tests/bypass_corpus/` | SQL / policy bypass regressions - treat as sacred |
| `docs/` | Human install and usage guides |

## Hard rules

1. Breaking changes to `facet.ext` require a major version.
2. Auth is mandatory on control-plane and gateway routes (except `/health`).
3. New policy bypasses → add a corpus case + test, do not only “fix in prose”.
4. Prefer small, reviewable PRs. Keep commit messages free of chat / agent transcript references.

## Local commands

```bash
uv sync --all-packages --extra dev
uv run pytest -q
uv run ruff check core gateway server ext tests
cd apps/control-plane && npm ci && npm run build
```

## Roles (IAM)

- `admin` - full workspace config, DB link, AI governance, audit
- `editor` - post-config governance (people members-only, catalog, tighten-only data permissions)
- `member` - read-only data permissions view + access requests

When changing role gates, update both API checks and control-plane nav (`lib/roles.ts` + `Shell.tsx`).
