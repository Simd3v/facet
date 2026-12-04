# Self-hosting Facet

Deploy Facet on your own infrastructure, keep control of your data plane, and operate the control plane yourself.

This guide is for engineers who need a **production-shaped** path. The Docker Compose file under `deploy/compose/docker-compose.yml` is a **local demo**, not a production template.

## Path (eight steps)

1. [Choose a deployment architecture](#1-choose-a-deployment-architecture)
2. [Understand the architecture](./architecture.md)
3. [Prerequisites](./prerequisites.md)
4. [Install Facet](#4-install-facet)
5. [Secure the deployment](./security-checklist.md) · [Networking & TLS](./networking-tls.md)
6. [Connect your first database](./databases.md)
7. [Connect your first AI client](../developers/clients/claude-code.md)
8. [Operate in production](#8-operate-in-production)

Also: [Configuration reference](./configuration.md) · [Troubleshooting](./troubleshooting.md) · [Air-gapped](./air-gapped.md)

## 1. Choose a deployment architecture

| Topology | When | Status |
| --- | --- | --- |
| Single server + Docker Compose (production template) | One VM/host, reverse proxy in front | Supported path - [install](./install-compose-production.md) |
| Existing PostgreSQL (business + optional app DB) | You already run Postgres | Supported - point DSNs in config |
| From source (`uv` + Node UI) | Dev or tightly controlled hosts | Supported - [install](./install-from-source.md) |
| Compose demo (bundled demo Postgres) | Evaluation only | Demo only - [install](./install-compose-demo.md) |
| Kubernetes / Helm | Cluster deploy | **Experimental** - [kubernetes](./kubernetes.md) |
| Air-gapped | No outbound network | [Air-gapped notes](./air-gapped.md) |

## 4. Install Facet

Pick one:

- **Production Compose** → [install-compose-production.md](./install-compose-production.md)
- **From source** → [install-from-source.md](./install-from-source.md)
- **Local demo only** → [install-compose-demo.md](./install-compose-demo.md)

Build the API/gateway image yourself today:

```bash
docker build -f deploy/Dockerfile -t facet:local .
```

Tagged releases can publish to `ghcr.io/Simd3v/facet` via the repository’s publish workflow. Until you have a tag/release, prefer building from this repository.

The image runs **API + gateway only**. Run the UI separately (`apps/control-plane`) or put a built UI behind the same reverse proxy.

## 8. Operate in production

| Topic | Doc |
| --- | --- |
| Backup & restore | [backup-restore.md](./backup-restore.md) |
| Upgrades & rollback | [upgrades.md](./upgrades.md) |
| Monitoring & logs | [monitoring.md](./monitoring.md) |
| Troubleshooting | [troubleshooting.md](./troubleshooting.md) |

## OSS and Cloud

Self-hosting does not require Facet Cloud. Compare editions in [OSS vs Cloud](../product/oss-vs-cloud.md).
