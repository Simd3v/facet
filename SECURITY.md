# Security Policy

Facet sits on the trust boundary between AI tools and your Postgres data.
Security regressions are treated as first-class bugs.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.x (pre-1.0) | Best effort on `main` and the latest release tag |
| Older 0.x tags | Security fixes may be backported case by case |

## Reporting a vulnerability

**Do not open a public GitHub issue for an active vulnerability.**

Use [GitHub Private Vulnerability Reporting](https://github.com/Simd3v/facet/security/advisories/new)
on this repository. Include:

- Affected component (`core`, `gateway`, `server`, control plane, SQL corpus case id if known)
- Reproduction steps or a failing test under `tests/bypass_corpus/`
- Impact (auth bypass, column leak, RLS escape, privilege escalation, etc.)

We aim to acknowledge within 3 business days.

## Security baseline (0.x)

What this project commits to in open source:

- **Deny by default** table exposure; AI clients only see what policy allows
- **Native Postgres RLS** compilation with regression coverage in `tests/bypass_corpus/` and `tests/integration/`
- **Authenticated control plane** - bearer session or PAT required; no anonymous admin fallback
- **Role separation** - `admin` / `editor` / `member` enforced on mutating routes
- **Notifications scoped per user** - no cross-user notification reads
- **Invite without SMTP** - temporary password shown once; forced password change before API use
- **No silent user overwrite** on invite (unique email; unique user id)

What 0.x does **not** claim yet:

- Formal third-party penetration test or SOC2 packaging
- Multi-tenant SaaS isolation (that is Facet Cloud)
- Perfect hardening of every demo bootstrap path - demo credentials are for local use only
- Built-in SMTP / magic-link invite email
- Global login rate limiting / WAF (put Facet behind your reverse proxy for internet exposure)

## Bypass corpus

Every confirmed SQL or policy bypass becomes a regression test in `tests/bypass_corpus/`.
Pull requests that add corpus cases are welcome.

## Production checklist

Before exposing a self-hosted Facet instance:

1. Set a strong `FACET_SECRET` (never ship the default)
2. Set strong `FACET_ADMIN_PASSWORD` on first boot, then rotate
3. Set `FACET_CORS_ORIGINS` to your control-plane origin(s) - do not use `*` in production
4. Point `FACET_DSN` / `FACET_RUNTIME_DSN` at least-privilege Postgres roles (rotate the generated `facet_runtime_dev` password)
5. Keep the control plane and gateway off the public internet unless TLS and access controls are in place
6. Prefer a reverse-proxy rate limiter in front of Facet; in-process login limiting (`FACET_LOGIN_*`) is a backstop only

Full operator checklist: [docs/self-hosting/security-checklist.md](./docs/self-hosting/security-checklist.md).
