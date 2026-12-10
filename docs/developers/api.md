# API overview (OSS control plane)

Base URL defaults to `http://127.0.0.1:8080`.

## OpenAPI

Facet’s control plane is a FastAPI app. While the server is running:

| URL | What |
| --- | --- |
| `/openapi.json` | Machine-readable OpenAPI 3 document |
| `/docs` | Interactive Swagger UI |
| `/redoc` | ReDoc UI |

Export without a long-lived server:

```bash
uv run python scripts/export_openapi.py -o dist/openapi.json
```

## Auth

```http
POST /auth/login
Content-Type: application/json

{"email":"admin@example.com","password":"…"}
```

Response includes `token`. Send it as:

```http
Authorization: Bearer <token>
```

Create a long-lived PAT for MCP clients:

```http
POST /auth/pat
Authorization: Bearer <session-token>
```

Unauthenticated calls to protected routes return `401`. Role failures return `403`.

## Useful endpoints

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/health` | Public liveness |
| `GET` | `/me` | Principal + access summary |
| `GET` | `/tables` | Exposures visible to the caller (`can_edit` for reviewers) |
| `GET` | `/audit` | Admin-only in the UI; API gated by role |
| `POST` | `/people/invite` | admin/editor (editors: members only); returns temporary password |
| `POST` | `/people/{id}/reset-password` | admin/editor; new temporary password |
| `POST` | `/auth/change-password` | Authenticated; clears `must_change_password` |
| `POST` | `/auth/login` | Public; rate-limited (`FACET_LOGIN_MAX_ATTEMPTS` / `FACET_LOGIN_WINDOW_SEC`) |
| `GET`/`POST` | `/access-requests` | See [access-requests.md](../access-requests.md) |
| `GET` | `/notifications` | Caller-scoped |
| `POST` | `/gateway/mcp` | MCP JSON-RPC (PAT or session) |
| `POST` | `/gateway/v1/query` | REST query shim |

Gateway and control plane share the same process in the default `facet server` deployment.
