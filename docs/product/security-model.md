# Security model

Facet sits on the trust boundary between AI tools and your Postgres data.

## Enforcement layers

1. **Deny-by-default exposures** - tables are invisible to AI until explicitly shared
2. **Gateway** - AST / policy checks, column masks, aggregate-only modes, audit of intents and verdicts
3. **Native Postgres RLS** - roles, grants, `ENABLE` + `FORCE ROW LEVEL SECURITY`, compiled from your policy bundle and applied with `FACET_DSN`
4. **Control-plane IAM** - `admin` / `editor` / `member` on mutating routes; bearer session or PAT required (except `/health`)

## Human roles

See [Roles](../roles.md). Invites have **no SMTP** in OSS: a temporary password is shown once and must be changed before API use ([Accounts](../accounts.md)).

## Postgres roles (business DB)

When you apply native policy, Facet generates SQL that typically:

- Creates login role `facet_runtime` (default generated password is `facet_runtime_dev` - **rotate before production**)
- Creates `NOLOGIN` group roles and `facet_admin` (`BYPASSRLS` for workspace admins on the data plane)
- Enables and forces RLS on exposed tables; revokes public access; grants least-privilege `SELECT`

Review generated SQL before apply. Keep `FACET_RUNTIME_DSN` on the restricted runtime role. Details: [Databases](../self-hosting/databases.md).

## What 0.x commits to

Documented in [SECURITY.md](../../SECURITY.md):

- Authenticated control plane (no anonymous admin)
- Role separation on mutating routes
- Bypass corpus + CI regression coverage

## What 0.x does not claim

- Formal third-party penetration test or SOC2 packaging
- Multi-tenant SaaS isolation (Facet Cloud)
- Built-in SMTP, magic-link, or SSO in OSS
- TLS termination inside Facet (use a reverse proxy)
- Global WAF / rate limiting (in-process login limiting is a backstop only)
- Automated backup, metrics (`/metrics`), or HA orchestration

## Reporting

Use [GitHub private vulnerability reporting](https://github.com/Simd3v/facet/security/advisories/new). Do not open a public issue for an active vulnerability.
