# Air-gapped considerations

Self-hosting Facet without outbound internet is a supported **ops pattern**, not a separate product edition.

## What you need inside the boundary

- A git checkout or release tarball of this repository (or a pre-built image loaded via `docker load`)
- Python dependencies already vendored / cached for `uv sync` (or an image built elsewhere)
- Node packages for `apps/control-plane` (`npm ci` from a cache or offline mirror)
- Your business Postgres reachable on the private network
- TLS certificates issued by your internal CA (if applicable)

## What you do not need

- Facet Cloud
- Outbound calls to AI vendors from the **Facet server** for core governance (MCP clients may still call models from developer machines according to your policy)

## Image transfer

```bash
# Connected build host
docker build -f deploy/Dockerfile -t facet:local .
docker save facet:local | gzip > facet-local.tar.gz

# Air-gapped host
gunzip -c facet-local.tar.gz | docker load
```

## Demo Compose

The demo Compose file pulls `postgres:16-alpine` from Docker Hub. Prefetch and retag images, or use only your private registry mirrors.
