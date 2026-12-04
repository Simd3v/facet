# Contributing to Facet

Thanks for helping improve Facet. This repo is the Apache-2.0 open-source
control plane and governed Postgres gateway. Facet Cloud is a separate product.

## Setup

```bash
uv sync --all-packages --extra dev
uv run pytest -q
uv run ruff check core gateway server ext tests
```

Control plane UI:

```bash
cd apps/control-plane
npm ci
NEXT_PUBLIC_API_URL=http://127.0.0.1:8080 npm run dev
```

## Pull requests

1. Fork and branch from `main`
2. Keep changes focused; prefer small PRs
3. Add or update tests for behavior changes
4. Ensure CI is green
5. Fill in the PR template

`main` is protected: changes land only via reviewed pull requests.

## Bypass corpus

If you find a SQL or policy bypass, add a case under `tests/bypass_corpus/` and open a PR.
Do **not** disclose actively exploitable issues publicly - see `SECURITY.md`.

## Extension API

Cloud and third parties implement interfaces in `facet_ext.interfaces` and register via the
`facet.plugins` entry-point group. Breaking changes to `facet.ext` require a major version.

OSS must never import Cloud packages. Cloud depends on published OSS packages - never the reverse.

## Commit style

- Imperative, present tense: `fix CORS defaults`, `add access-request notifications`
- No chat logs, agent transcripts, or tool dumps in commits or PR descriptions
- Do not commit secrets, local DSNs, `.env`, or personal data directories

## Code of conduct

Participation is governed by [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).
