# Isurus API Service Kit

A self-contained, single-file reference backend starter written in **Isurus v3.2.0** combining core backend patterns in one runnable example:

- `GET /health` — `200 OK` JSON health check
- `GET /metrics` — Prometheus text exposition (`http_requests_total`)
- `GET /openapi.json` — OpenAPI 3.1 JSON specification
- `GET /v1/items` & `GET /v1/items/:id` — Bearer token auth (`ct_eq` constant-time compare), overflow-safe fixed-window rate limiting (`429`), path-traversal guard (`400`), JSON escaping, and structured JSON log output
- Pure request dispatcher `handle_request(raw_req, state, now_ms) -> DispatchResult`
- Least-privilege capabilities: `uses [Net.Listen]` on `serve_once`, `uses [IO]` only on `main`

## Files

| File | Purpose |
|------|---------|
| `service.isr` | Self-contained API service + pure dispatcher + `serve_once` listener |
| `test_service.isr` | Unit/smoke tests covering 200, 400, 401, 404, 429, `/metrics`, `/openapi.json` |
| `Dockerfile` | Multi-stage build using `isurus` compiler + non-root `debian:bookworm-slim` runtime |
| `Caddyfile` | Automatic-TLS reverse proxy forwarding to `127.0.0.1:8080` |

## Run, Test, and Audit

Using the `isurus` CLI (adjust path if `isurus` is in `$PATH`):

```bash
ISURUS=/tmp/isurus_320/target/release/isurus

# Type-check & capability-check
$ISURUS check --no-manifest service.isr
$ISURUS check --no-manifest test_service.isr

# Security / capability audit
$ISURUS audit --no-manifest service.isr
$ISURUS audit --no-manifest test_service.isr

# Run smoke tests
$ISURUS test --no-manifest test_service.isr

# Run startup self-check (prints structured JSON logs)
$ISURUS run --no-manifest service.isr
```

> **Note on binding a live socket:** `serve_once` declares `uses [Net.Listen]`. To drive a live loop from `main`, call `serve_once(8080, 5000, state, now_ms)` inside `main` and add `Net.Listen` to `main`'s `uses [...]` clause.

## Docker & Caddy Quickstart

```yaml
# docker-compose.yml (example)
services:
  api:
    build: .
    expose:
      - "8080"
    restart: unless-stopped

  caddy:
    image: caddy:2-alpine
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
    depends_on:
      - api
    restart: unless-stopped

volumes:
  caddy_data:
  caddy_config:
```

When running Caddy inside Docker Compose, update `reverse_proxy 127.0.0.1:8080` in `Caddyfile` to `reverse_proxy api:8080`.
