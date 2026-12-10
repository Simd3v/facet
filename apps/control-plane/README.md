# Facet control plane (OSS UI)

```bash
cd apps/control-plane
npm install
NEXT_PUBLIC_API_URL=http://127.0.0.1:8080 npm run dev
```

Requires the control-plane API on port 8080:

```bash
uv run --package facet-server facet server --dsn "$FACET_DSN"
```
