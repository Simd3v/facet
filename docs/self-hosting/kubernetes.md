# Kubernetes (experimental)

The chart under `deploy/helm/facet` is **experimental** and **not production-ready**.

## What exists

- Deployment + Service + optional PVC for `/data`
- Probes on `GET /health`
- Non-root security context matching the Docker image user `10001`

## What is missing

- Published GHCR image guarantee (build yourself or use a release tag when available)
- Secrets / ConfigMap patterns for full DSN set
- Ingress / TLS
- Control-plane UI deployment
- Safe HA: `replicaCount: 2` with a `ReadWriteOnce` PVC and local SQLite is **not** high availability

## Guidance

Prefer [Compose production](./install-compose-production.md) or [from source](./install-from-source.md) until the chart is hardened. If you experiment with Helm, run a **single** replica with an external `FACET_APP_DSN` Postgres and inject all secrets yourself. See [deploy/helm/README.md](../../deploy/helm/README.md).
