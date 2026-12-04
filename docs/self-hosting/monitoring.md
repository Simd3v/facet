# Monitoring and logging

## Health endpoints

| URL | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Process liveness; includes basic status fields from the control plane |
| `GET /gateway/health` | Public (gateway mount) | Gateway health when served under `facet server` |

Docker `HEALTHCHECK` and the experimental Helm probes use `/health`.

There is **no** Prometheus `/metrics` endpoint and no bundled OpenTelemetry exporter in OSS. Scrape health checks and ship process logs with your standard stack (journald, Docker logging driver, Loki, CloudWatch, etc.).

## What to watch

| Signal | Why |
| --- | --- |
| `/health` failing | Process or dependency problem |
| Elevated 401/403 rates | Auth misconfig or abuse |
| Login rate-limit responses | Brute force or forgotten passwords |
| Postgres connectivity errors in logs | DSN / network / DB down |
| Disk on `$FACET_DATA_DIR` | SQLite growth / disk full |

## Logs

`facet server` logs to stdout/stderr. In Docker:

```bash
docker compose -f docker-compose.prod.yml logs -f facet
```

Do not log secrets. Redact DSNs in any log shipping pipeline.
