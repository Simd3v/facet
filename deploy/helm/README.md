# Helm chart (experimental)

The chart in `deploy/helm/facet` is **not production-ready**.

## Limitations

- Image defaults to `ghcr.io/Simd3v/facet` - publish release tags or override `image.repository` / `image.tag` with an image you built
- Does not deploy the Next.js control-plane UI
- Does not configure full DSN / CORS / admin secrets beyond a sample `FACET_SECRET`
- `replicaCount: 2` with a `ReadWriteOnce` PVC and local `/data` is not HA

## Prefer

- [Compose production template](../compose/docker-compose.prod.yml)
- [Self-hosting docs](../../docs/self-hosting/kubernetes.md)

## Experiment

```bash
helm upgrade --install facet ./facet \
  --set image.repository=facet \
  --set image.tag=local \
  --set replicaCount=1 \
  --set env.FACET_SECRET="$(openssl rand -hex 32)"
```

Inject `FACET_DSN`, `FACET_RUNTIME_DSN`, `FACET_CORS_ORIGINS`, and prefer an external `FACET_APP_DSN` yourself (for example via extra env / secrets wrappers you maintain outside this chart).
