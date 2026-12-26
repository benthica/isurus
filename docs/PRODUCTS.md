# Isurus Turnkey Product Suite (Wave 8)

`benthica/isurus` ships a complete suite of **7 zero-dependency, strict ISO C99 turnkey backend products** built directly on the Waves 1–7 runtime headers, plus a single-include SDK (`runtime/isurus_stack.h`) and ready-to-use `Makefile.products`, Docker, and systemd deployment recipes.

> **Wave 8 Parallel Track Note:** Tracks `#71`–`#79` deliver the standalone product binaries, `runtime/isurus_stack.h`, and packaging templates; this catalog documents their intended contract, composition, and deployment commands across the unified 80-track stack.

## 1. Product Catalog

| Track | Product | Category | Core Runtime Headers | Default Role & Capabilities |
| --- | --- | --- | --- | --- |
| #71 | `isurus-gateway` | API / Edge Gateway | `isurus_h2_mux.h`, `isurus_quic_h3.h`, `isurus_ws_full.h`, `isurus_tls_server.h`, `isurus_x509_der.h`, `isurus_ratelimit_cb.h`, `isurus_jwt_jwks.h`, `isurus_json_schema_patch.h`, `isurus_log_otel.h`, `isurus_shutdown.h` | Edge reverse proxy with HTTP/2 & QUIC/HTTP/3 framing, WebSocket upgrade, X.509/SAN mTLS checks, token-bucket rate limiting, 3-state circuit breaker, JWT/JWKS verification, JSON Schema validation + RFC 9457 Problem Details, W3C Trace Context logging, and graceful drain. |
| #72 | `isurus-kv` | Embedded / Sharded KV Store | `isurus_lsm_kv.h`, `isurus_cache_resp.h`, `isurus_consistent_hash.h`, `isurus_compress.h`, `isurus_raft_core.h`, `isurus_dlock_lease.h`, `isurus_shutdown.h` | LSM-tree key-value daemon with CRC32C WAL crash recovery, SSTable sparse index & compaction, RESP2/RESP3 wire compatibility, Ketama/Jump consistent-hash sharding, LZ4/Gzip value compression, Raft consensus core, and fencing-token leases. |
| #73 | `isurus-ledgerd` | FinTech Double-Entry Ledger | `isurus_ledger.h`, `isurus_lsm_kv.h`, `isurus_saga_outbox.h`, `isurus_webhook_sec.h`, `isurus_rbac_abac.h`, `isurus_json_schema_patch.h`, `isurus_log_otel.h` | Immutable multi-leg double-entry accounting service with fixed-point `i64` minor units, banker's rounding (half-to-even), idempotency keys, overdraft guards, global trial balance verification, Saga/outbox settlement, signed webhooks, and tenant-scoped RBAC/ABAC. |
| #74 | `isurus-telemetryd` | Time-Series & Observability | `isurus_tsdb.h`, `isurus_metrics.h`, `isurus_sketches.h`, `isurus_log_otel.h`, `isurus_compress.h`, `isurus_sse.h` | High-compression Gorilla/delta-of-delta TSDB ingestion daemon with range queries, bucket rollups (`MIN`/`MAX`/`SUM`/`AVG`/`COUNT`/`RATE`), Prometheus exposition, Bloom/HyperLogLog/quantile sketches, redacted JSON logs, and live SSE streaming. |
| #75 | `isurus-searchd` | Full-Text & Geo Search | `isurus_bm25_search.h`, `isurus_geo.h`, `isurus_feature_flags.h`, `isurus_compress.h`, `isurus_json_schema_patch.h`, `isurus_metrics.h` | In-memory Okapi BM25 inverted index paired with Geohash encoding and Haversine K-NN radius search, deterministic feature-flag ranking experiments, and strict JSON query validation. |
| #76 | `isurus-authd` | Identity, Passkeys & Policy | `isurus_oauth2_oidc.h`, `isurus_webauthn.h`, `isurus_jwt_jwks.h`, `isurus_rbac_abac.h`, `isurus_x509_der.h`, `isurus_crypto_audited.h`, `isurus_ratelimit_cb.h` | OAuth 2.0 / OIDC (PKCE, TOTP, CSRF), WebAuthn/FIDO2 Ed25519 passkey assertions with `signCount` rollback protection, HS256/EdDSA JWT minting & JWKS rotation, X.509 certificate validation, and RBAC/ABAC policy decisions. |
| #77 | `isurus-mq` | Multi-Protocol Message Broker | `isurus_nats_wire.h`, `isurus_kafka_wire.h`, `isurus_mqtt_wire.h`, `isurus_amqp_wire.h`, `isurus_jobs.h`, `isurus_saga_outbox.h`, `isurus_crdt.h` | Unified messaging & job broker speaking NATS (`HPUB`/`HMSG`), Kafka RecordBatch v2 (CRC32C), MQTT 3.1.1/5.0 (`+`/`#`/`$SYS` wildcards), and AMQP 0-9-1, backed by priority queues, DLQ, cron scheduling, outbox relay, and HLC/CRDT state convergence. |

---

## 2. Single-Include SDK (`runtime/isurus_stack.h`)

Track `#78` provides a single-include umbrella header so C99 services and embedded integrations can pull in the entire production backend stack with one `#include`:

```c
/* Strict ISO C99, zero external dependencies (no -lm required for Wave 7 headers) */
#include "isurus_stack.h"
```

### Opt-in Feature Flags

| Flag | Purpose |
| --- | --- |
| `-DISURUS_HEAP_PROF_THREADSAFE` | Enable mutex-protected heap profiling in `isurus_heap_prof.h` |
| `-DISURUS_TLS_ENABLE_OPENSSL -lssl -lcrypto` | Enable OpenSSL backend for `isurus_tls_server.h` |
| `-DISURUS_USE_AUDITED_CRYPTO runtime/vendor/monocypher.c` | Route audited crypto primitives through vendored Monocypher |
| `-DISURUS_HARDENED=1` | Strip contract internals, disable `.isr` stack traces (zero-oracle), enable MTD layout randomization |

---

## 3. Build & Packaging (`Makefile.products`)

Track `#79` adds `Makefile.products` plus container and systemd packaging templates for building and running the 7 turnkey daemons.

```sh
# Build all 7 turnkey products with strict ISO C99 flags
make -f Makefile.products all

# Build a single product (example: ledger daemon)
make -f Makefile.products isurus-ledgerd

# Build with AddressSanitizer + UndefinedBehaviorSanitizer for staging/CI
make -f Makefile.products SANITIZE=1 all

# Clean build artifacts
make -f Makefile.products clean
```

### Direct Strict C99 Compilation Baseline

Every product and runtime header adheres to the repo-wide C99 baseline:

```sh
cc -std=c99 -Wall -Wextra -Werror -pthread -Iruntime <product_src.c> -o <product_bin>
```

---

## 4. Docker Deployment

Build and launch individual products or the full 7-service stack using Docker / Docker Compose:

```sh
# Build container image for a single product
docker build -f examples/prod_mcp_gateway/Dockerfile -t isurus-gateway:latest .

# Run with hardened read-only rootfs and explicit capability drop
docker run --rm -d \
  --name isurus-gateway \
  --read-only \
  --cap-drop=ALL \
  -p 8443:8443 \
  isurus-gateway:latest

# Or bring up the reference service stack
docker compose -f examples/prod_mcp_gateway/docker-compose.yml up --build -d
```

---

## 5. systemd Deployment

Install a built product binary and manage it under systemd with minimal privileges:

```sh
# Install binary and unit file
sudo install -m 0755 bin/isurus-ledgerd /usr/local/bin/isurus-ledgerd
sudo install -m 0644 packaging/systemd/isurus-ledgerd.service /etc/systemd/system/isurus-ledgerd.service

# Enable, start, and inspect health
sudo systemctl daemon-reload
sudo systemctl enable --now isurus-ledgerd
sudo systemctl status isurus-ledgerd
sudo journalctl -u isurus-ledgerd -f
```

Recommended hardening directives for all `isurus-*.service` units:

```ini
[Service]
Type=simple
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/isurus
LimitNOFILE=65536
Restart=on-failure
RestartSec=3s
```

---

## 6. End-to-End Verification

Verify the integrated Wave 7 storage, security, and FinTech subsystems exercised by the product suite:

```sh
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
  -I runtime tests/test_wave7_storage_fintech_e2e.c -o /tmp/test_wave7_storage_fintech_e2e \
  && /tmp/test_wave7_storage_fintech_e2e \
  && rm -f /tmp/test_wave7_storage_fintech_e2e
```
