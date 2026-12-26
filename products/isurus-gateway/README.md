# Isurus API Gateway & Edge Proxy (`products/isurus-gateway`)

Zero-dependency, strict ISO C99 production API Gateway wiring together:

- `runtime/isurus_config.h` — 12-factor configuration (`ISURUS_GW_PORT`, `ISURUS_GW_JWT_SECRET`) with secret zeroization
- `runtime/isurus_jwt_jwks.h` — RFC 7519 JWT validation (HS256 & Ed25519 / EdDSA) with JWKS keyring
- `runtime/isurus_ratelimit_cb.h` — Thread-safe token-bucket rate limiter
- `runtime/isurus_rbac_abac.h` — Multi-tenant RBAC/ABAC policy evaluation
- `runtime/isurus_metrics.h` — Prometheus counter registry & exposition renderer
- `runtime/isurus_log_otel.h` — PII-redacted structured JSON access logs + W3C `traceparent`
- `runtime/isurus_json_schema_patch.h` — JSON Schema validation & RFC 9457 `application/problem+json`

## Build (no `-lm` required)

```sh
cc -std=c99 -Wall -Wextra -Werror -pthread \
   -I runtime -I products/isurus-gateway \
   products/isurus-gateway/main.c -o isurus-gateway
```

With AddressSanitizer + UndefinedBehaviorSanitizer:

```sh
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-gateway \
   products/isurus-gateway/main.c -o isurus-gateway
```

## Run

```sh
# Built-in self-test (exits 0 on pass)
./isurus-gateway --self-test

# Print OpenAPI 3.1.0 spec
./isurus-gateway --openapi

# Start loopback HTTP/1.1 server
./isurus-gateway --port 8080
```

## Routes & `curl` examples

```sh
# Probes, Prometheus metrics, and OpenAPI
curl -i http://127.0.0.1:8080/healthz
curl -i http://127.0.0.1:8080/readyz
curl -i http://127.0.0.1:8080/metrics
curl -i http://127.0.0.1:8080/openapi.json

# Protected read (JWT + RBAC/ABAC tenant check + token bucket)
curl -i http://127.0.0.1:8080/v1/orders/ord-100 \
  -H "Authorization: Bearer <HS256_OR_ED25519_JWT>" \
  -H "X-Tenant-Id: tenant-a" \
  -H "X-Role: reader" \
  -H "Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

# Protected write (JSON Schema validated; RFC 9457 application/problem+json on 400/401/403/429)
curl -i -X POST http://127.0.0.1:8080/v1/orders \
  -H "Authorization: Bearer <HS256_OR_ED25519_JWT>" \
  -H "X-Tenant-Id: tenant-b" \
  -H "X-Role: writer" \
  -H "Content-Type: application/json" \
  -d '{"id":"ord-201","item":"edge-sensor","amount_cents":15000,"currency":"USD"}'
```
