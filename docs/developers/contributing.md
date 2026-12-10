# Contributing

PRs welcome. `main` is protected - changes land through review and CI.

See [CONTRIBUTING.md](../../CONTRIBUTING.md) and [AGENTS.md](../../AGENTS.md) for agent/contributor notes.

## Local checks

```bash
uv run pytest -q --ignore=tests/integration --cov=facet_core --cov-fail-under=80
uv run ruff check core gateway server ext tests
cd apps/control-plane && npm ci && npm run build
```

Integration (business Postgres) is documented in [Testing](../testing.md).
