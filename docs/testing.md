# Testing Facet

## Why “business Postgres” integration tests?

Two different databases matter:

1. **App DB** (`FACET_APP_DSN` or SQLite) - Facet’s own users, policies, sessions  
2. **Business Postgres** (`FACET_DSN` / `FACET_RUNTIME_DSN`) - the company data AI clients query

Unit tests can fake a lot of (1). They **cannot** fully prove (2):

- native RLS policies actually applied in Postgres
- the restricted `facet_runtime` role cannot see hidden tables/columns
- row filters by attributes (e.g. `region`) really hide rows

So `tests/integration/` boots a real Postgres, runs `facet bootstrap-demo`, then queries through the gateway/engine as different personas.

### How to run locally

```bash
# Postgres reachable with admin rights (creates demo tables + roles)
export FACET_DSN='postgresql://postgres@127.0.0.1:5432/facet_demo'
export FACET_RUNTIME_DSN='postgresql://facet_runtime:facet_runtime_dev@127.0.0.1:5432/facet_demo'

uv run --package facet-server facet bootstrap-demo --dsn "$FACET_DSN"
uv run pytest -q tests/integration
```

CI runs the same job with a Postgres service container.

## Unit / functional suite

```bash
uv run pytest -q --ignore=tests/integration --cov=facet_core --cov-fail-under=80
```
