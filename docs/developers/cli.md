# CLI reference

Package name on PyPI is `facet-ai` (the name `facet` was taken). The console script is `facet`.

```bash
uv run --package facet-server facet --help
```

| Command | Purpose |
| --- | --- |
| `facet server` | Control plane API + gateway (OSS all-in-one) |
| `facet gateway` | Headless gateway (`--stdio` or HTTP host/port) |
| `facet bootstrap-demo` | Create demo tables + native policies on a Postgres DSN |
| `facet export` | Dump the **demo** config bundle as YAML (not your live app-store policies) |
| `facet apply` | Apply a YAML config bundle to a local apply path (not a full production control-plane sync) |

## Common invocations

```bash
facet server --host 127.0.0.1 --port 8080
facet server --demo --dsn "$FACET_DSN"
facet gateway --stdio
facet gateway --host 127.0.0.1 --port 8081
facet bootstrap-demo --dsn "$FACET_DSN"
```

Cloud enrollment (`facet gateway --connect …`) is for Facet Cloud data-plane dial-out. It is not part of a pure OSS self-host install.

For production policy changes, use the control plane UI/API and native apply - see [Capabilities](../product/capabilities.md).
