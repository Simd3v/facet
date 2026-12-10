# Security model

Facet sits on the trust boundary between AI tools and your Postgres data.

## Enforcement layers

1. **Deny-by-default exposures** - tables are invisible to AI until explicitly shared
2. **Gateway** - AST allowlist, aggregate-only modes, audit of intents and verdicts
3. **Native Postgres** - per-group masked views (`facet_secure`), no clear `SELECT` on MASKED columns for AI roles, `SET ROLE` into group roles only (never `facet_admin` from the runtime), RLS as defence in depth
4. **Control-plane IAM** - `admin` / `editor` / `member` on mutating routes; bearer session or PAT required (except `/health`)

## What each rule guarantees

These are tested end to end with an AI token on every release (`tests/e2e`).

| Rule | Guarantee |
| --- | --- |
| Table not shared | No value, column name or row count of the table reaches the AI client. |
| Exclude a column | The column is not in the group's view, so no query can read it. |
| Pseudonymize a column | The group's view only holds a keyed pseudonym (`tok_...`). Comparing, sorting or grouping by the column works on pseudonyms, never on clear values. AI SQL cannot call the pseudonym function, so a guessed value cannot be turned into its pseudonym. |
| Row filter | The filter is part of the group's view. A user without the attribute the filter needs sees no rows. |
| Aggregate only | Only one query shape is accepted on the table: `SELECT <grouped columns>, COUNT/SUM/AVG(<column>) FROM <table> [WHERE <grouped column> <op> <constant>] GROUP BY <columns>`, with rounding or arithmetic over the aggregate results. No join, subquery, CTE, `LATERAL`, window, `FILTER`, `CASE` or expression inside an aggregate. Every returned group covers at least the minimum group size of distinct rows. |
| Policy change | Applies to tokens already issued, on their next query. |

Column and row rules are served only through the per-group Postgres views. When those views cannot be used, Facet refuses the query instead of trying to enforce masking by parsing SQL:

- **Gateway-only mode** (the linked login cannot create roles): tables with column or row rules are refused to members until an admin applies the rules in Postgres. Fully shared tables keep working.
- **A member in several data groups**: tables with column or row rules are refused until the member is kept in one data group.

### Known limits

- **Differencing across queries.** Aggregate-only protects each answer, not a series of answers. Two allowed groupings whose difference isolates few rows can reveal an approximate value. Use a minimum group size that fits your data and review the audit log.
- **Pseudonyms are stable.** The same clear value always gives the same pseudonym (so joins and counts work), which shows when two rows share a value.
- **AI tokens outlive the browser session.** Signing out of the web app does not revoke AI tokens. Revoke one token from AI Governance, or all of a user's tokens by changing their password or suspending them.

## Human roles

See [Roles](../roles.md). Invites have **no SMTP** in OSS: a temporary password is shown once and must be changed before API use ([Accounts](../accounts.md)).

## Postgres roles (business DB)

When you apply native policy, Facet generates SQL that typically:

- Creates role `facet_runtime` without sign-in. It can sign in only with the password set in `FACET_RUNTIME_DSN`; the demo database uses `facet_runtime_dev`
- Creates `NOLOGIN` group roles and `facet_admin` (`BYPASSRLS` for workspace admins on the data plane)
- Enables and forces RLS on exposed tables; revokes public access; grants least-privilege `SELECT`

Review generated SQL before apply. Keep `FACET_RUNTIME_DSN` on the restricted runtime role. Details: [Databases](../deployment/databases.md).

## What 0.x commits to

Documented in [SECURITY.md](../../SECURITY.md):

- Authenticated control plane (no anonymous admin)
- Role separation on mutating routes
- Bypass corpus + CI regression coverage

## What 0.x does not claim

- Formal third-party penetration test or SOC2 packaging
- Built-in SMTP, magic-link, or SSO
- TLS termination inside Facet (use a reverse proxy)
- Global WAF / rate limiting (in-process login limiting is a backstop only)
- Automated backup, metrics (`/metrics`), or HA orchestration

## Reporting

Use [GitHub private vulnerability reporting](https://github.com/Simd3v/facet/security/advisories/new). Do not open a public issue for an active vulnerability.
