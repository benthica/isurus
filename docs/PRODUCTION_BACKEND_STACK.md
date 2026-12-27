# Production Backend Stack Reference (Waves 1–11)

Authoritative engineering index of all 110 production backend tracks (runtime headers, pure `.isr` packages, CLI/workspace/supply-chain features, dogfooding gateway, turnkey products, SDK, and full-stack E2E suites) built across Waves 1–8 on `benthica/isurus` (zero external Rust crate dependencies; strict ISO C99 runtime).

## 1. Strict C99 Compile Baseline

All runtime headers compile cleanly with:

```sh
cc -std=c99 -Wall -Wextra -Werror -pthread -Iruntime <source.c> -o <out>
```

Common optional feature flags:

- `-D_POSIX_C_SOURCE=200809L` (POSIX APIs; macOS keeps `#define _DARWIN_C_SOURCE` before system includes)
- `-DISURUS_HEAP_PROF_THREADSAFE` (mutex-protected tracking in `runtime/isurus_heap_prof.h`)
- `-DISURUS_TLS_ENABLE_OPENSSL -lssl -lcrypto` (OpenSSL backend for `runtime/isurus_tls_server.h`)
- `-DISURUS_USE_AUDITED_CRYPTO runtime/vendor/monocypher.c` (audited crypto bridge in `runtime/isurus_rt.h`)
- `-DISURUS_HARDENED=1` (enabled via `isurus build --hardened`)
- ASan/UBSan baseline (from `.github/workflows/ci.yml`):
  `-fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror`

## 2. Runtime Headers (`runtime/isurus_*.h`)

| Header | Wave | Responsibility | C Test Suite |
| --- | --- | --- | --- |
| `runtime/isurus_rt.h` | Core + W1/W2 | Cross-platform C99 core runtime (checked ints, CSPRNG, `ct_eq`, `isurus_zeroize`, `isurus_secret_barrier`, Perceus RC, HTTP/TLS, PQC, policy guards, audited crypto bridge) | `tests/test_rt_safety.c`, `tests/test_str_len_safety.c`, `tests/test_rt_audited_bridge.c`, `tests/test_prod_runtime_e2e.c` |
| `runtime/isurus_shutdown.h` | W1 | Signal-safe graceful shutdown & connection draining | `tests/test_graceful_shutdown.c` |
| `runtime/isurus_scheduler.h` | W1 | Work-stealing / multi-worker task scheduler | `tests/test_worker_scheduler.c` |
| `runtime/isurus_ws_full.h` | W1 | Full RFC 6455 WebSocket framing & control frame handling | `tests/test_ws_full.c` |
| `runtime/isurus_crypto_audited.h` | W1 | Audited crypto primitives backed by vendored `runtime/vendor/monocypher.c` | `tests/test_crypto_audited.c` |
| `runtime/isurus_heap_prof.h` | W1 | Lightweight heap allocation profiler (`-DISURUS_HEAP_PROF_THREADSAFE`) | `tests/test_heap_prof.c` |
| `runtime/isurus_tls_server.h` | W2 | Server-side TLS wrapper (`-DISURUS_TLS_ENABLE_OPENSSL`) | `tests/test_tls_server.c` |
| `runtime/isurus_h2_proto.h` | W2 | HTTP/2 frame codec & protocol state | `tests/test_h2_proto.c` |
| `runtime/isurus_h2_mux.h` | W3 | RFC 9113 HTTP/2 multiplexed connection engine + HPACK Huffman | `tests/test_h2_mux.c` |
| `runtime/isurus_db_pool.h` | W3 | Thread-safe database connection pool | `tests/test_db_pool.c` |
| `runtime/isurus_grpc.h` | W3 | gRPC / protobuf wire-format framing utilities over HTTP/2 | `tests/test_grpc.c` |
| `runtime/isurus_cache_resp.h` | W3 | RESP2/RESP3 protocol codec (Redis / Valkey) | `tests/test_cache_resp.c` |
| `runtime/isurus_jobs.h` | W3 | Priority background job queue, DLQ, and 5-field POSIX/UTC cron parser | `tests/test_jobs.c` |
| `runtime/isurus_metrics.h` | W3 | Prometheus-compatible metrics registry & exposition formatter | `tests/test_metrics.c` |
| `runtime/isurus_migrate.h` | W3 | Schema migration ledger with SHA-256 integrity verification | `tests/test_db_migrate.c` |
| `runtime/isurus_pg_wire.h` | W4 (#31) | PostgreSQL v3 wire protocol codec & SCRAM/simple query framing | `tests/test_pg_wire.c` |
| `runtime/isurus_s3_sigv4.h` | W4 (#32) | AWS S3 SigV4 request & presigned URL signing | `tests/test_s3_sigv4.c` |
| `runtime/isurus_sse.h` | W4 (#33) | WHATWG Server-Sent Events codec & thread-safe Pub/Sub broker | `tests/test_sse.c` |
| `runtime/isurus_ratelimit_cb.h` | W4 (#34) | Token bucket, sliding window, 3-state circuit breaker & bulkhead | `tests/test_ratelimit_cb.c` |
| `runtime/isurus_config.h` | W4 (#35) | 12-factor config loader, schema validation & secret redaction | `tests/test_config.c` |
| `runtime/isurus_jwt_jwks.h` | W4 (#36) | RFC 7519 HS256/EdDSA JWT mint/validate & JWKS key-ring | `tests/test_jwt_jwks.c` |
| `runtime/isurus_multipart.h` | W4 (#37) | Streaming RFC 7578 `multipart/form-data` parser | `tests/test_multipart.c` |
| `runtime/isurus_graphql.h` | W4 (#38) | GraphQL lexer/parser & depth/alias/complexity DoS guard | `tests/test_graphql.c` |
| `runtime/isurus_log_otel.h` | W4 (#39) | Structured JSON logger, W3C Trace Context & PII redactor | `tests/test_log_otel.c` |

### Wave 5 Tracks (#41–#50)

| Track | Artifact | Responsibility |
| --- | --- | --- |
| #41 | `runtime/isurus_mysql_wire.h` | MySQL 8 client/server wire protocol codec & auth helpers |
| #42 | `runtime/isurus_nats_wire.h` | NATS pub/sub/jetstream text protocol codec |
| #43 | `runtime/isurus_kafka_wire.h` | Apache Kafka binary wire framing & request/response codec |
| #44 | `runtime/isurus_raft_core.h` | Deterministic Raft consensus core state machine (election, log replication) |
| #45 | `runtime/isurus_dns_wire.h` | RFC 1035 DNS wire codec (query/response, label compression) |
| #46 | `runtime/isurus_smtp_mime.h` | SMTP client state machine & RFC 5322/MIME message builder |
| #47 | `runtime/isurus_oauth2_oidc.h` | OAuth 2.0 / OIDC PKCE, authorization code & discovery helpers |
| #48 | `runtime/isurus_webhook_sec.h` | Webhook HMAC signature verification, timestamp replay window & retry helper |
| #49 | `runtime/isurus_rbac_abac.h` | Policy evaluation engine combining RBAC roles and ABAC attribute predicates |
| #50 | `tests/test_full_backend_e2e.c` | Full-stack integrated C99 E2E test exercising config, migrate, DB pool, JWT/JWKS, rate-limit/CB/bulkhead, GraphQL, LRU+RESP3, jobs, SSE, metrics, W3C redacted logs & graceful shutdown |

### Wave 6 Tracks (#51–#60)

| Track | Artifact | Responsibility |
| --- | --- | --- |
| #51 | `runtime/isurus_quic_h3.h` | QUIC / HTTP/3 varint, packet header & frame wire codec |
| #52 | `runtime/isurus_mqtt_wire.h` | MQTT 3.1.1 / 5.0 wire codec (CONNECT, PUBLISH, SUBSCRIBE, topic matching) |
| #53 | `runtime/isurus_amqp_wire.h` | AMQP 0-9-1 binary frame, method & property codec |
| #54 | `runtime/isurus_webauthn.h` | WebAuthn / FIDO2 CBOR, authenticatorData & attestation helpers |
| #55 | `runtime/isurus_crdt.h` | Conflict-free replicated data types (GCounter, PNCounter, LWW-Register, OR-Set) |
| #56 | `runtime/isurus_sketches.h` | Probabilistic streaming sketches (Bloom filter, HyperLogLog, Count-Min Sketch) |
| #57 | `runtime/isurus_bm25_search.h` | In-memory inverted index & BM25 full-text ranking engine |
| #58 | `runtime/isurus_dlock_lease.h` | Distributed lock & fencing-token lease manager |
| #59 | `runtime/isurus_saga_outbox.h` | Saga orchestration state machine & transactional outbox helper |
| #60 | `tests/test_enterprise_mesh_e2e.c` | Enterprise distributed mesh C99 E2E test exercising Raft, DNS SRV+cache, OAuth2 PKCE/TOTP/CSRF, multi-tenant RBAC/ABAC, PostgreSQL v3, MySQL v10, NATS HPUB/HMSG, Kafka RecordBatch v2 (CRC32C), Stripe webhook+SSRF guard & dot-stuffed SMTP/MIME |

### Wave 7 Tracks (#61–#70)

| Track | Artifact | Responsibility |
| --- | --- | --- |
| #61 | `runtime/isurus_lsm_kv.h` | Embedded LSM-tree key-value storage engine (memtable, WAL, SSTable compaction) |
| #62 | `runtime/isurus_tsdb.h` | Time-series database engine (gorilla/delta encoding, downsampling, range queries) |
| #63 | `runtime/isurus_geo.h` | Geospatial indexing & query helpers (geohash, Haversine distance, bounding boxes) |
| #64 | `runtime/isurus_consistent_hash.h` | Consistent hashing ring with virtual nodes & bounded-load balancing |
| #65 | `runtime/isurus_feature_flags.h` | Deterministic feature-flag evaluation & percentage rollout engine |
| #66 | `runtime/isurus_x509_der.h` | ASN.1 DER & X.509 certificate parser / validation helpers |
| #67 | `runtime/isurus_json_schema_patch.h` | JSON Schema validator & RFC 6902/7396 JSON Patch / Merge Patch engine |
| #68 | `runtime/isurus_ledger.h` | Double-entry immutable ledger & balance invariant verification |
| #69 | `runtime/isurus_compress.h` | Pure C99 lossless compression codecs (LZ4-style block, RLE, Varint) |
| #70 | `tests/test_wave6_distributed_e2e.c` | Wave 6 distributed systems C99 E2E test exercising QUIC v1/HTTP/3/QPACK, WebAuthn Ed25519, distributed lock + fencing tokens, Saga + transactional outbox, MQTT 5.0 + wildcards, AMQP 0-9-1 Basic.Publish, CRDTs + HLC, Bloom/HLL/Latency sketches & Okapi BM25 |

### Wave 8 Tracks (#71–#80)

| Track | Artifact | Responsibility |
| --- | --- | --- |
| #71 | `isurus-gateway` | Turnkey edge API gateway (HTTP/2, QUIC/HTTP/3, WebSocket, X.509/SAN mTLS, rate-limit/CB, JWT/JWKS, JSON Schema/RFC 9457, W3C redacted logs) |
| #72 | `isurus-kv` | Turnkey sharded LSM-tree KV daemon (CRC32C WAL, SSTable compaction, RESP2/RESP3, Ketama/Jump consistent hash, LZ4/Gzip, Raft, leases) |
| #73 | `isurus-ledgerd` | Turnkey FinTech double-entry ledger daemon (fixed-point `i64`, banker's rounding, idempotency keys, overdraft guards, trial balance, Saga/outbox) |
| #74 | `isurus-telemetryd` | Turnkey observability & TSDB daemon (Gorilla/DoD compression, range queries, rollups, Prometheus metrics, sketches, SSE) |
| #75 | `isurus-searchd` | Turnkey full-text & geospatial search daemon (Okapi BM25, Geohash, Haversine K-NN radius search, deterministic feature flags) |
| #76 | `isurus-authd` | Turnkey identity & policy daemon (OAuth 2.0/OIDC PKCE/TOTP, WebAuthn/FIDO2 Ed25519, JWT/JWKS, X.509 DER/PEM, RBAC/ABAC) |
| #77 | `isurus-mq` | Turnkey multi-protocol broker (NATS, Kafka RecordBatch v2, MQTT 3.1.1/5.0, AMQP 0-9-1, priority jobs/DLQ/cron, CRDTs) |
| #78 | `runtime/isurus_stack.h` | Single-include umbrella SDK exposing the Waves 1–7 production backend runtime headers |
| #79 | `Makefile.products` / packaging | Turnkey product build targets, Docker & systemd hardening templates (see `docs/PRODUCTS.md`) |
| #80 | `tests/test_wave7_storage_fintech_e2e.c` + `docs/PRODUCTS.md` | Wave 7 storage/security/FinTech C99 E2E test exercising X.509 v3 DER/PEM + SAN wildcard, JSON Schema/Patch/RFC 9457, Feature Flags, Ketama/Jump consistent hashing, Geohash + Haversine, double-entry ledger + banker's rounding, LZ4/Gzip, CRC32C WAL/LSM-KV & Gorilla TSDB rollups; plus full product suite catalog |

Existing security/PQC/SIMD headers retained alongside the stack: `runtime/isurus_ed25519.h`, `runtime/isurus_mlkem.h`, `runtime/isurus_mldsa.h`, `runtime/isurus_xwing.h`, `runtime/isurus_xwing_core.h`, `runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `runtime/isurus_simd.h`.

## 3. Pure `.isr` Backend Packages (`packages/`)

| Package | Wave | Purpose | Test File |
| --- | --- | --- | --- |
| `packages/otel_exporter` | W1/W2 | OpenTelemetry trace/metric export helpers (+ live collector harness `test_live_collector.py`) | `packages/otel_exporter/test_otel_exporter.isr` |
| `packages/worker_scheduler` | W1 | Pure `.isr` worker scheduling & task dispatch abstractions | `packages/worker_scheduler/test_worker_scheduler.isr` |
| `packages/db_migrate` | W3 | Pure `.isr` database migration runner & checksum helpers | `packages/db_migrate/test_db_migrate.isr` |
| `packages/http_router` | W3 | HTTP route matching & middleware dispatch | `packages/http_router/test_http_router.isr` |
| `packages/openapi_spec` | W3 | OpenAPI 3.1.0 JSON schema builder & path parameter extraction | `packages/openapi_spec/test_openapi_spec.isr` |

Supporting backend/security `.isr` packages already in `packages/` include `db_pool`, `db_async`, `db_tx`, `db_retry`, `db_health`, `redis_cache`, `redis_client`, `redis_resp3`, `http_client`, `http_guard`, `http_security_headers`, `jwt_policy`, `auth_claims`, `rate_limit`, `circuit_breaker`, `retry_budget`, `idempotency_store`, `structured_log`, `log_redaction`, `health_probe`, `sbom_manifest`, `ffi_sqlite`, `ffi_postgres`, `ffi_tls`, `ffi_zstd`.

## 4. CLI, Workspace & Supply-Chain Features

| Feature | Module(s) | CLI Usage | Verification Test(s) |
| --- | --- | --- | --- |
| Workspace check | `src/workspace.rs`, `src/main.rs` | `isurus check --workspace [--manifest <root_isurus.toml>] [--ai]` | `tests/workspace_cli.rs` |
| Workspace test | `src/workspace.rs`, `src/main.rs` | `isurus test --workspace [--manifest <root_isurus.toml>] [--ai] [--seeds N] [--seed <seed>]` | `tests/workspace_test_cli.rs` |
| SPDX SBOM generation | `src/sbom_spdx.rs`, `src/main.rs` | `isurus sbom --format <cyclonedx\|spdx> [--manifest <isurus.toml>] [--out <file>]` | `tests/supply_chain_cli.rs` |
| Capability diff gate | `src/cap_diff.rs`, `src/main.rs` | `isurus cap-diff --old <caps> --new <caps> [--json] [--fail-on-escalation]` | `tests/supply_chain_cli.rs` |
| Formal proof axioms | `src/prove.rs` | `isurus prove [--emit-smt2] [--ai] [--fn <name>] <file.isr>` | `tests/prove_axioms.rs` |
| Supply-chain docs | `docs/supply_chain_key_rotation.md`, `docs/audits/crypto_audit_package.md` | Operational key rotation & crypto audit checklist | `docs/RELEASE_CHECKLIST_v3.3.0.md` |
| Debuggers & Soak | `tools/debug/isurus_gdb.py`, `tools/debug/isurus_lldb.py`, `bench/soak/` | GDB/LLDB pretty-printers & long-running TLS/server soak suite | `bench/soak/run_soak.py` |

## 5. Dogfooding Service (`examples/prod_mcp_gateway`)

End-to-end reference gateway combining Isurus capabilities, HS256 JWT auth, SQLite audit logging, container packaging, and smoke testing:

- `examples/prod_mcp_gateway/src/main.isr` — gateway entrypoint & HS256 JWT request handling
- `examples/prod_mcp_gateway/src/audit_sqlite.isr` — SQLite audit sink
- `examples/prod_mcp_gateway/isurus.toml` / `isurus.sqlite.toml` / `isurus.lock` — manifests & locked deps
- `examples/prod_mcp_gateway/Dockerfile` / `docker-compose.yml` — deployment packaging
- `examples/prod_mcp_gateway/scripts/smoke_test.sh` — end-to-end smoke test script

## 6. Verification Commands

```sh
# Rust CLI & workspace integration tests
cargo test --test workspace_cli --test workspace_test_cli --test supply_chain_cli --test prove_axioms

# Wave 3 C99 backend runtime tests (strict ISO C99)
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_db_pool.c -o /tmp/test_db_pool && /tmp/test_db_pool
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_h2_mux.c -o /tmp/test_h2_mux && /tmp/test_h2_mux
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_grpc.c -o /tmp/test_grpc && /tmp/test_grpc
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_cache_resp.c -o /tmp/test_cache_resp && /tmp/test_cache_resp
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_jobs.c -o /tmp/test_jobs && /tmp/test_jobs
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_metrics.c -o /tmp/test_metrics && /tmp/test_metrics
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -Iruntime tests/test_db_migrate.c -o /tmp/test_db_migrate && /tmp/test_db_migrate

# Wave 2 end-to-end runtime test (with audited crypto + heap profiler)
cc -std=c99 -Wall -Wextra -Werror -pthread -D_POSIX_C_SOURCE=200809L -DISURUS_HEAP_PROF_THREADSAFE -Iruntime tests/test_prod_runtime_e2e.c runtime/vendor/monocypher.c -lm -o /tmp/test_prod_runtime_e2e && /tmp/test_prod_runtime_e2e

# Wave 5 #50 full-stack integrated backend E2E test (ASan + UBSan)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread -I runtime tests/test_full_backend_e2e.c -o /tmp/test_full_backend_e2e && /tmp/test_full_backend_e2e && rm -f /tmp/test_full_backend_e2e

# Wave 6 #60 enterprise distributed mesh E2E test (ASan + UBSan)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread -I runtime tests/test_enterprise_mesh_e2e.c -o /tmp/test_enterprise_mesh_e2e && /tmp/test_enterprise_mesh_e2e && rm -f /tmp/test_enterprise_mesh_e2e

# Wave 7 #70 Wave 6 distributed systems E2E test (ASan + UBSan)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread -I runtime tests/test_wave6_distributed_e2e.c -o /tmp/test_wave6_distributed_e2e && /tmp/test_wave6_distributed_e2e && rm -f /tmp/test_wave6_distributed_e2e

# Wave 8 #80 Wave 7 storage/security/FinTech E2E test (ASan + UBSan, no -lm)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread -I runtime tests/test_wave7_storage_fintech_e2e.c -o /tmp/test_wave7_storage_fintech_e2e && /tmp/test_wave7_storage_fintech_e2e && rm -f /tmp/test_wave7_storage_fintech_e2e

# Workspace test CLI on a root manifest
isurus test --workspace --manifest isurus.toml
```

### Wave 9 Tracks (#81–#90 — Deep Production Core & Language Parity)

| Track | Component / File | Capability | Verification |
| --- | --- | --- | --- |
| #81 | `runtime/isurus_reactor_net.h`, `tests/test_reactor_net.c` | Cross-OS non-blocking `epoll`/`kqueue`/`poll` reactor, keep-alive, idle timeout, 503 backpressure, graceful drain | 41/41 checks PASS (`-O2` + ASan/UBSan) |
| #82 | `products/isurus-gateway/proxy_pool.h`, `main.c`, `test_gateway_e2e.c` | Real HTTP/1.1 upstream reverse proxy, keep-alive pool, `/healthz` checks, per-upstream CB, failover, `poll()` loop, `SIGHUP` | Live 2-backend failover 0 dropped + 11/11 self-test PASS |
| #83 | `products/isurus-kv/disk_engine.h`, `kv_server.h`, `main.c`, `test_kv_product.c` | Crash-safe `fsync` CRC32C WAL + atomic SSTable/MANIFEST, Redis `EXPIRE`/`TTL`/`INCR`/`DECR`/`HSET`/`HGET`/`HGETALL`/`LPUSH`/`RPOP`, `poll()` loop | `fork`+`SIGKILL` (`kill -9`) recovery + torn-tail truncation PASS |
| #84 | `products/isurus-mq/raft_net.h`, `main.c`, `test_mq.c` | Real multi-node TCP Raft RPC (`RequestVote`/`AppendEntries`), leader failover, disk-backed consumer group offsets | 3-node loopback TCP Raft cluster + leader failover PASS |
| #85 | `products/isurus-searchd/thai_fuzzy_index.h`, `searchd_core.h`, `main.c`, `test_searchd.c` | UTF-8 Thai maximal-matching word segmenter, CJK bigrams, Damerau-Levenshtein fuzzy search, facets, CRC32 disk snapshots | 10/10 tests PASS (Thai unspaced + typo + corruption detection) |
| #86 | `products/isurus-authd/auth_store.h`, `authd_core.h`, `main.c`, `test_authd.c` | Crash-safe WAL + atomic snapshot, RFC 9700 refresh token rotation & reuse family revocation, OIDC Discovery, brute-force lockout | 118/118 checks PASS (`-O2` + ASan/UBSan) |
| #87 | `products/isurus-telemetryd/promql_alert.h`, `main.c`, `test_telemetryd.c` | PromQL subset (`rate`, `increase`, `sum`/`avg`/`min`/`max`/`count` `by`), alert state machine, CRC32 disk TSDB blocks + retention | 7/7 tests PASS (`-O2` + ASan/UBSan) |
| #88 | `examples/isurus_fullstack_app/` | Idiomatic compiled Isurus (`.isr`) microservice with `@derive(Json)`, capabilities, contracts & unit tests | `isurus check` + `isurus test` (3/3) + `isurus build` (82 KB native binary) PASS |
| #89 | `tests/fuzz/fuzz_all_parsers.c`, `scripts/run_fuzz.sh` | 400,000-exec mutation fuzzer across 8 parsers + 111 constant-time crypto checks | 400,000 execs + static & runtime CT audit PASS (0 crashes/leaks) |
| #90 | `bench/tcp_loadgen.c`, `bench/run_product_benchmarks.sh`, `docs/PRODUCTION_PARITY_REPORT.md` | Multi-threaded C99 HTTP/RESP3 live TCP load generator, RSS/cold-start harness & parity report | Measured `isurus-gateway` 20.4k–23.4k RPS, `isurus-kv` 79.2k–104.1k RPS |

### Wave 10 Tracks (#91–#100) — 100-Track Milestone: Live TLS 1.3/mTLS, Native `.isr` Ecosystem & Full-Stack E2E

| Track | Artifact(s) | Capabilities & Verification |
| :--- | :--- | :--- |
| **#91** | `runtime/isurus_tls_transport.h`, `tests/test_tls_transport.c` | Live TLS 1.2/1.3 + mTLS transport (`-DISURUS_TLS_OPENSSL`: ALPN `h2`, SNI, client-cert verification, atomic hot cert reload — 3/3 PASS) + zero-dep loopback mode (3/3 PASS ASan+UBSan) |
| **#92** | `packages/isurus_stack_web/` | Pure Isurus (`.isr`) zero-capability web framework (`HttpRequest`/`HttpResponse`/`ProblemDetails`, path-traversal-safe routing, token-bucket rate limiter — 6/6 `isurus test` PASS) |
| **#93** | `packages/isurus_stack_kv/` | Pure Isurus (`.isr`) zero-capability KV & ledger library (RESP3 builder/parser, banker's rounding, double-entry invariants, overflow-safe Jump Consistent Hash — 5/5 `isurus test` PASS) |
| **#94** | `packages/isurus_stack_auth/` | Pure Isurus (`.isr`) zero-capability Zero-Trust Auth library (multi-tenant RBAC/ABAC, `ct_eq` constant-time equality, SSRF IPv4/IPv6 blocker, exponential backoff lockout — 6/6 `isurus test` PASS) |
| **#95** | `products/isurus-ledgerd/ledger_disk.h`, `main.c`, `test_ledgerd.c` | Crash-safe CRC32C `fsync` disk WAL (`ledger.wal`), atomic checkpoint, immutable JSONL audit log, exact integer multi-currency FX (`USD`/`THB`/`EUR`/`JPY`), non-blocking `poll()`, `fork`+`SIGKILL` recovery (8/8 PASS ASan+UBSan) |
| **#96** | `products/isurus-gateway/ws_sse_ext.h`, `main.c`, `test_gateway_e2e.c` | RFC 6455 WebSocket `/ws` upgrade & masked frame echo/ping-pong/close, SSE `/v1/events` with `Last-Event-ID` replay, `--tls-cert`/`--tls-key` PEM validation (11/11 self-test + 52/52 E2E PASS ASan+UBSan) |
| **#97** | `tests/test_fullstack_products_e2e.c` | Single-TU 7-product full-stack commerce E2E (`authd` -> `gateway` -> `searchd` Thai/fuzzy/geo -> `ledgerd` -> `kv` -> `mq` -> `telemetryd` PromQL+alerts, 87/87 PASS `-O2` & ASan+UBSan) |
| **#98** | `docs/LANGUAGE_PARITY.md`, `docs/MIGRATION_FROM_GO_RUST_PYTHON_PHP.md` | Feature parity matrix & side-by-side migration guides from Go, Rust, Python, and PHP to Isurus |
| **#99** | `scripts/verify_all_100.sh`, `docs/WAVE10_100_TRACK_AUDIT.md` | Master local zero-CI 100-track verification runner (ALL CHECKS PASSED) + 100-track architecture audit report |
| **#100** | `runtime/isurus_stack.h`, `tests/test_wave10_stack_coinclusion.c`, `examples/isurus_c_interop_kit/` | Unified 54-module `isurus-stack-1.1.0` SDK co-inclusion (52/52 PASS `-O2` & ASan+UBSan) + native `.isr` C-Interop Kit (3/3 `isurus test` PASS) |

### Wave 11 Tracks (#101–#110) — Live TCP Drivers, Compiler Ergonomics, IDE Debugging & Modular `.isr` Packages

| Track | Artifact(s) | Capabilities & Verification |
| :--- | :--- | :--- |
| **#101** | `runtime/isurus_pg_client.h`, `tests/test_pg_client_live.c` | Live loopback TCP PostgreSQL v3.0 wire client (Startup, Auth, SimpleQuery, Extended Parse/Bind/Execute/Sync, RowDescription/DataRow) — PASS `-O2` & ASan+UBSan |
| **#102** | `runtime/isurus_redis_client.h`, `tests/test_redis_client_live.c` | Live loopback TCP Redis/RESP3 client (`PING`/`SET`/`GET`/`INCR`/`HSET`/`HGET`) — PASS `-O2` & ASan+UBSan |
| **#103** | `runtime/isurus_http_client_live.h`, `tests/test_http_client_live.c` | Live loopback TCP HTTP/1.1 client (POST JSON, chunked transfer-encoding decoder, SSRF private-IP block, CRLF injection block) — PASS `-O2` & ASan+UBSan |
| **#104** | `tools/debug/isurus_debug_launch.json`, `docs/IDE_DEBUGGING_GUIDE.md` | VS Code LLDB/GDB DWARF launch config & complete `isurus lsp` + native debugging guide |
| **#105** | `src/checker.rs`, `src/codegen_c.rs`, `tests/vec_str_ergonomics_e2e.rs` | `vec.is_empty()`/`.first()`/`.last()`, `map.is_empty()`, `str.is_empty()`/`.starts_with()`/`.ends_with()`/`.contains()` + Perceus RC fix for borrowed container `.unwrap_or()` — 2/2 E2E + 252/252 unit tests PASS |
| **#106** | `examples/isurus_modular_app/` | Multi-file `.isr` project (`src/models.isr` + `src/main.isr`) with `import`, `?` propagation, and `#[derive(Json)]` — `check`/`test`/`build` PASS |
| **#107** | `packages/isurus_http_resilient/` | Pure `.isr` zero-cap resilient HTTP client policy (exponential backoff, circuit breaker, retryable status, idempotency key guard) — 4/4 PASS |
| **#108** | `packages/isurus_config_12factor/` | Pure `.isr` zero-cap 12-Factor config parser & secret redaction — 3/3 PASS |
| **#109** | `packages/isurus_observability/` | Pure `.isr` zero-cap W3C `traceparent` parser, PII/JWT redaction & latency histogram buckets — 3/3 PASS |
| **#110** | `scripts/verify_all_110.sh`, `docs/PRODUCTION_BACKEND_STACK.md` | Master Wave 11 zero-CI verification script & 110-track documentation sync — ALL CHECKS PASSED |
