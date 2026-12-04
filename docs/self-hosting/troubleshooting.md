# Troubleshooting

| Symptom | Checks |
| --- | --- |
| UI cannot call API (browser CORS errors) | `FACET_CORS_ORIGINS` must include the exact UI origin (scheme + host + port) |
| `401` on all routes | Missing/expired `Authorization: Bearer`; login again; confirm `FACET_SECRET` did not change (invalidates sessions) |
| Cannot log in after reboot | Wrong admin password; `FACET_ADMIN_*` only apply on **empty** user table |
| `/health` down | Container crash; check logs; volume permissions on `/data` (user `10001`) |
| Queries fail / permission denied in Postgres | Runtime role grants; native policy applied?; `FACET_RUNTIME_DSN` correct? |
| Member sees too much | Exposures and RLS; confirm not using privileged DSN as runtime; check group membership |
| Member sees nothing | Table not exposed; group denied; policy not applied |
| SQLite locked / corrupt after copy | Restore from backup; avoid hot-copy under write load |
| Helm pods CrashLoop | Chart is experimental; missing env/secrets; PVC multi-attach with multiple replicas |

## Useful commands

```bash
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/gateway/health
docker compose -f deploy/compose/docker-compose.prod.yml logs --tail=200 facet
```

## Still stuck

Collect: Facet version/git SHA, `/health` JSON, redacted env var **names** (not secrets), and whether app DB is SQLite or Postgres. Open a GitHub discussion or issue for non-security problems. Security issues → private advisory.
