# Configuration reference

Environment variables for `facet server` / the Docker image.

| Variable | Required | Purpose |
| --- | --- | --- |
| `FACET_SECRET` | **Yes** for any shared deploy | Session / token signing secret. Never keep the image default. |
| `FACET_DATA_DIR` | No | Directory for SQLite and local files (default `./data`, `/data` in Docker). |
| `FACET_APP_DSN` | No | App/control-plane Postgres URL. **Unset** → SQLite at `$FACET_DATA_DIR/facet.db`. |
| `FACET_ADMIN_EMAIL` | First boot only | First admin email when the users table is empty. |
| `FACET_ADMIN_PASSWORD` | First boot only | First admin password when the users table is empty. Ignored after users exist. |
| `FACET_DSN` | No | Optional pre-seed / ops override for the business DB. Normal path: paste the URL in UI onboarding (saved in app state). |
| `FACET_RUNTIME_DSN` | Recommended in prod | Restricted runtime role for AI queries. If unset, falls back to the linked business DSN (too privileged for production). |
| `FACET_CORS_ORIGINS` | Production | Comma-separated UI origins. Defaults include `http://127.0.0.1:3000` and `http://localhost:3000`. Do not use `*` in production. |
| `FACET_LOGIN_MAX_ATTEMPTS` | No | Max login tries per email/IP in the window (default `20`; `0` disables). |
| `FACET_LOGIN_WINDOW_SEC` | No | Rate-limit window in seconds (default `60`). Prefer proxy rate limits for internet exposure. |
| `FACET_HOST` / `FACET_PORT` | No | Bind address/port (CLI / local). Docker image listens `0.0.0.0:8080`. |
| `FACET_PUBLIC_URL` | Optional | Public base URL used where absolute links are needed. |

## UI

| Variable | Purpose |
| --- | --- |
| `NEXT_PUBLIC_API_URL` | Browser-facing API base URL (e.g. `https://facet.example.com` or `http://127.0.0.1:8080`) |

## Examples

See repository root [`.env.example`](../../.env.example) (local) and [`deploy/compose/.env.production.example`](../../deploy/compose/.env.production.example) (production Compose).

## Edition

`FACET_EDITION` selects oss/cloud behavior in code paths that branch on edition. Self-hosted OSS installs leave this unset or `oss`.
