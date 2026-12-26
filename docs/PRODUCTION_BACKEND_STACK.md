# Production Backend Stack Reference (Waves 1–4)

Authoritative engineering index of the production backend runtime headers, pure `.isr` packages, CLI/workspace/supply-chain features, and dogfooding gateway built across Waves 1–4 on `benthica/isurus` (zero external Rust crate dependencies; strict ISO C99 runtime).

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

# Workspace test CLI on a root manifest
isurus test --workspace --manifest isurus.toml
```
