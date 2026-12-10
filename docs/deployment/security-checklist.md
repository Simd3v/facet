# Security checklist

Before exposing a Facet instance beyond your laptop:

## Secrets and auth

- [ ] Strong `FACET_SECRET` (`openssl rand -hex 32` or better)
- [ ] Strong first-boot `FACET_ADMIN_PASSWORD`, then change password after login
- [ ] `FACET_CORS_ORIGINS` set to exact UI origin(s) - no `*`
- [ ] No demo Compose credentials on a shared network

## Postgres

- [ ] `FACET_RUNTIME_DSN` uses a least-privilege role (not the table owner)
- [ ] If you use a dedicated runtime login, `FACET_RUNTIME_DSN` gives `facet_runtime` a strong password (without it the role cannot sign in)
- [ ] Business Postgres ports are not published to the internet
- [ ] Generated native SQL reviewed before apply

## Network

- [ ] TLS at the reverse proxy ([networking-tls.md](./networking-tls.md))
- [ ] API/UI not required to be world-open without authn at the edge if that is your policy
- [ ] Proxy rate limiting preferred; `FACET_LOGIN_*` is a backstop only

## Product controls

- [ ] Exposures deny-by-default; only share what is needed
- [ ] Admins / editors / members assigned intentionally ([roles](../roles.md))
- [ ] Audit reviewed after first MCP connections

## Reporting

Vulnerabilities: [GitHub private advisories](https://github.com/Simd3v/facet/security/advisories/new). See [SECURITY.md](../../SECURITY.md) and [Security model](../product/security-model.md).
