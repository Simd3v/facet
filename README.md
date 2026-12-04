# Facet

**Governed Postgres access for AI tools.**

Let anyone ask your database from Claude or Cursor - and only ever send the model what they are allowed to see.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![GitHub](https://img.shields.io/badge/github-Simd3v%2Ffacet-181717?logo=github)](https://github.com/Simd3v/facet)

<p align="center">
  <img src="docs/images/login.png" alt="Facet sign-in - governed access for AI tools" width="900" />
</p>

---

## Get started

You need **your own Postgres** for company data (`FACET_DSN`). Facet also keeps its own control-plane state (users, policies, audit): **SQLite by default** on a local data volume / directory. You do not need a second Postgres for a first install; set `FACET_APP_DSN` later if you want that state on Postgres too.

Then bring up the API and UI. Pick one path.

### Docker

```bash
git clone https://github.com/Simd3v/facet.git
cd facet/deploy/compose
cp .env.app.example .env
# Required: FACET_SECRET, FACET_ADMIN_PASSWORD, FACET_DSN (your business Postgres)
# Leave FACET_APP_DSN unset → control-plane state uses SQLite on the facet-data volume
# On Docker Desktop / OrbStack, host DB is often:
# FACET_DSN=postgresql://USER:PASSWORD@host.docker.internal:5432/YOUR_DB

docker compose -f docker-compose.app.yml --env-file .env up --build
```

Then open:

- UI: [http://127.0.0.1:3000](http://127.0.0.1:3000)
- API: [http://127.0.0.1:8080/health](http://127.0.0.1:8080/health)

Sign in, confirm the database link, choose what to share, connect an AI client.

### Homebrew (macOS)

Needs [uv](https://github.com/astral-sh/uv) and Node (Homebrew installs Node; uv is recommended by the formula).

```bash
brew tap simd3v/facet https://github.com/Simd3v/facet
brew install --HEAD facet

export FACET_SECRET="$(openssl rand -hex 32)"
export FACET_DSN='postgresql://USER:PASSWORD@HOST:5432/YOUR_DB'   # business Postgres
# FACET_APP_DSN unset → SQLite under the Facet data directory (default)
facet start
```

Then open:

- UI: [http://127.0.0.1:3000](http://127.0.0.1:3000)
- API: [http://127.0.0.1:8080/health](http://127.0.0.1:8080/health)

Sign in, confirm the database link, choose what to share, connect an AI client.

Production hardening: **[Self-hosting guide](./docs/self-hosting/README.md)**.

---

## What you get

<p align="center">
  <img src="docs/images/overview.png" alt="Facet overview dashboard" width="900" />
</p>

| Capability | Detail |
| --- | --- |
| Native Postgres RLS | Roles, grants, `FORCE ROW LEVEL SECURITY` |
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

---

## Self-host or Cloud

Same gateway idea either way: AI clients never get a free pass to your tables.

- **This repo (OSS)** - you run the control plane and gateway. Full RLS, MCP, local auth. [Self-hosting guide](./docs/self-hosting/README.md).
- **Facet Cloud** - we host the control plane (SSO, Claude.ai connectors, less day-2 ops). Your data plane still stays in your network. [Compare →](./docs/product/oss-vs-cloud.md)

---

## Learn more

[Product overview](./docs/product/overview.md) · [Self-hosting](./docs/self-hosting/README.md) · [Developers](./docs/developers/quickstart.md) · [Security](./SECURITY.md)

Report vulnerabilities via [private advisories](https://github.com/Simd3v/facet/security/advisories/new).

## License

Apache-2.0 - [LICENSE](./LICENSE) · [NOTICE](./NOTICE)
