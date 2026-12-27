# Facet

**Don't give your AI agent your database password.**

Governed Postgres access for AI tools: native row-level security, column
masking and deny-by-default, enforced inside Postgres, over MCP and REST.

Let anyone ask your database from Claude or Cursor - and only ever send the model what they are allowed to see.

<p align="center">
  <img src="docs/images/facet-demo.gif" alt="Facet masks salaries and refuses unshared tables" width="880" />
</p>

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![GitHub](https://img.shields.io/badge/github-Simd3v%2Ffacet-181717?logo=github)](https://github.com/Simd3v/facet)
[![Simd3v/facet MCP server](https://glama.ai/mcp/servers/Simd3v/facet/badges/score.svg)](https://glama.ai/mcp/servers/Simd3v/facet)

<a href="https://www.producthunt.com/posts/facet-99?embed=true&utm_source=badge-featured&utm_medium=badge&utm_campaign=badge-facet" target="_blank"><img src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1372926&theme=light" alt="Facet on Product Hunt" width="250" height="54" /></a>

<p align="center">
  <img src="docs/images/login.png" alt="Facet sign-in - governed access for AI tools" width="900" />
</p>

---

## Get started

Bring up the API and UI, then **link your business Postgres in the UI** onboarding. Facet control-plane state (users, policies, audit) uses **SQLite by default** - no second database required to start. Set `FACET_APP_DSN` later if you want that state on Postgres too.

### Docker

```bash
git clone https://github.com/Simd3v/facet.git
cd facet/deploy/compose
cp .env.app.example .env
# Edit .env: set a random FACET_SECRET and FACET_ADMIN_PASSWORD.
# Facet will not start with the example placeholder secret.
# Leave FACET_APP_DSN unset → SQLite on the facet-data volume

docker compose -f docker-compose.app.yml --env-file .env up --build
```

Then open:

- UI: [http://127.0.0.1:3000](http://127.0.0.1:3000)
- API: [http://127.0.0.1:8080/health](http://127.0.0.1:8080/health)

Sign in, paste your Postgres URL in onboarding, choose what to share, connect an AI client.

### Homebrew (macOS)

Needs [uv](https://github.com/astral-sh/uv) and Node (Homebrew installs Node; uv is recommended by the formula).

```bash
brew tap simd3v/facet https://github.com/Simd3v/facet
brew trust simd3v/facet   # required for third-party taps on recent Homebrew
brew install --HEAD facet

export FACET_SECRET="$(openssl rand -hex 32)"
export FACET_ADMIN_EMAIL="admin@example.com"
export FACET_ADMIN_PASSWORD="$(openssl rand -base64 18)"
# Keep state outside the Cellar so upgrades do not wipe it:
export FACET_DATA_DIR="$HOME/.facet/data"
facet start
```

Then open:

- UI: [http://127.0.0.1:3000](http://127.0.0.1:3000)
- API: [http://127.0.0.1:8080/health](http://127.0.0.1:8080/health)

Sign in with `FACET_ADMIN_EMAIL` / `FACET_ADMIN_PASSWORD`, paste your Postgres URL in onboarding, choose what to share, connect an AI client. Both admin env vars are required on first boot or no account is created.

Production hardening: **[Deployment guide](./docs/deployment/README.md)**.

---

## What you get

<p align="center">
  <img src="docs/images/overview.png" alt="Facet overview dashboard" width="900" />
</p>

| Capability | Detail |
| --- | --- |
| Native Postgres RLS | Roles, masked views, grants, row-level security; removable on disconnect |
| Deny by default | Tables stay invisible to AI until you share them |
| Column + row rules | Allow / mask / hide · group filters |
| MCP + REST | Claude Code, Cursor, Claude Desktop, HTTP |
| Local control plane | Username/password, invites without SMTP |
| Audit | Intent + verdict log |

<p align="center">
  <img src="docs/images/playground.png" alt="Facet playground - run a query as a data group" width="900" />
</p>

---

## How it works

A teammate asks in plain language. Facet applies your table, column, and row rules, then returns only what that person is allowed to see - enforced in Postgres (native RLS), not just in the prompt.

<p align="center">
  <img src="docs/images/how-it-works.jpg" alt="Claude and Cursor ask through Facet; Postgres enforces allow, deny, and row filters" width="820" />
</p>

Facet sits in front of **your Postgres**. Dig deeper in the [architecture](./docs/product/architecture.md) and [security model](./docs/product/security-model.md).

## Database login

- Facet refuses a superuser login. After you install the rules, AI queries run as roles that receive `SELECT` only on the tables you opened.
- A remote database requires `sslmode=verify-full`. A database on localhost can omit it.
- The saved URL is encrypted with `FACET_SECRET` before it is written down. Use at least 16 random characters. Disconnect deletes that saved login, and can also remove Facet's roles, views and policies from the database.

---

## Learn more

[Product overview](./docs/product/overview.md) · [Deployment](./docs/deployment/README.md) · [Developers](./docs/developers/quickstart.md) · [Security](./SECURITY.md)

Report vulnerabilities via [private advisories](https://github.com/Simd3v/facet/security/advisories/new).

## License

Apache-2.0 - [LICENSE](./LICENSE) · [NOTICE](./NOTICE)
