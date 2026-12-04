# Facet (OSS)

Facet lets anyone in a company ask Claude, Cursor, or any MCP client questions about a
PostgreSQL database - while IT decides who sees what, and domain experts document what the
data means.

**One-line:** Let anyone ask your database from Claude, and only ever send the AI what they are allowed to see.

## Editions

| Edition | What it is |
| --- | --- |
| **OSS (this repo)** | Apache-2.0. Self-host control plane + gateway. One Postgres connection per install. Local auth + developer MCP clients. |
| **Facet Cloud** | Hosted control plane plus Cloud-only features (SSO, Claude.ai OAuth, outbound relay, ledger, credits). Multi-connection / multi-workspace. |

Cloud imports OSS via versioned packages and `facet.ext` - never the reverse.
Comparison: [`docs/product/oss-vs-cloud.md`](./docs/product/oss-vs-cloud.md).

## Install name

- PyPI package: `facet-ai` (the name `facet` is taken on PyPI)
- CLI binary: `facet`
