# Overview

Facet is a **data access and governance** product for AI tools that need to query PostgreSQL.

AI made asking a database easy. Making that **safe** is still hard:

- A live DB connection behind a model is an access-control problem, not a prompt-engineering problem
- App-layer checks are easy to bypass when every new agent gets its own tool chain
- You need an audit trail of what was asked and what was allowed

Facet turns “AI + Postgres” into a governed surface: exposures, masks, row filters, roles, access requests, and audit - with a control plane you can run yourself.

## Who it is for

- Teams that want Claude, Cursor, or other MCP clients to query company Postgres under policy
- Security and data teams that need deny-by-default sharing and native RLS enforcement
- Organizations that prefer to **self-host** the control plane and keep the data plane in their network

## What Facet is not

- Not a general BI tool or SQL IDE replacement
- Not a multi-tenant SaaS control plane in the OSS edition (that is Facet Cloud)
- Not a substitute for network controls, TLS termination, or a WAF - put Facet behind your reverse proxy for internet exposure

## Next

- [Architecture](./architecture.md)
- [Security model](./security-model.md)
- [Capabilities](./capabilities.md)
- [OSS vs Cloud](./oss-vs-cloud.md)
- [Self-hosting](../self-hosting/README.md)
