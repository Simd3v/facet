# Networking, reverse proxy, and TLS

Facet does **not** terminate TLS. Put a reverse proxy (or a managed load balancer) in front of the UI and API.

## Recommended pattern

- Public HTTPS → proxy
- Proxy routes `/` (or a hostname) to the UI
- Proxy routes `/api` or a separate API hostname to `facet server :8080`
- Set `NEXT_PUBLIC_API_URL` to the **browser-visible** API URL
- Set `FACET_CORS_ORIGINS` to the **browser-visible** UI origin(s)

## Example: Caddy

```caddyfile
facet.example.com {
  reverse_proxy 127.0.0.1:3000
}

facet-api.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Then:

```bash
export FACET_CORS_ORIGINS=https://facet.example.com
export NEXT_PUBLIC_API_URL=https://facet-api.example.com
```

## Example: nginx (sketch)

```nginx
server {
  listen 443 ssl;
  server_name facet-api.example.com;
  # ssl_certificate …;
  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
}
```

Add request rate limiting for `/auth/login` at the proxy for internet-facing deploys.

## Firewall

| Allow | Deny |
| --- | --- |
| Clients → proxy `:443` | Clients → Postgres |
| Proxy → UI / API | AI vendors → Postgres |
| API → Postgres (private) | Public → API without proxy (unless intentional) |

Production Compose binds the API to `127.0.0.1:8080` by default for this reason.
