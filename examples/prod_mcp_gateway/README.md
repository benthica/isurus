# `prod_mcp_gateway` — Production Dogfooding App (ROADMAP #20)

Real HTTP/1.1 **MCP Firewall & API Gateway** written in pure **Isurus** (`.isr`), reusing the repository's production policy packages (`jwt_policy`, `structured_log`, `health_probe`, `rate_limit`) plus a companion scoped-FFI SQLite 3 audit persistence adapter (`ffi_sqlite`).

## Architecture & Capabilities

| Component | Source | Package / Capability |
| --- | --- | --- |
| Manifest & policy | `isurus.toml` | `IO`, `Net.Listen`, `FS.Read`, `FS.Write`, `Clock`, `Env` (denies `Proc`, `Net.Http`, `Net.Https`, `FFI`) |
| HTTP/1.1 server & taint guard | `src/main.isr` | `tcp_listen_addr`, `tcp_accept_timeout`, `tcp_read_timeout` (`res[untrusted[str], str]` -> validated -> `trust()`) |
| JWT policy validation | `src/main.isr` | `packages/jwt_policy` (syntax, base64url, alg allowlist / `none` rejection, `iss`/`aud`/`jti`/temporal checks) |
| Rate limiting | `src/main.isr` | `packages/rate_limit` (`TokenBucket`, `RateLimit-Limit`, `RateLimit-Remaining`, `Retry-After`) |
| MCP invocation guardrails | `src/main.isr` | Blocks `rm -rf`, `shell_exec`, `exec_cmd`, `../`, `/etc/passwd`, `drop table`, `union select`; allowlists `tools/list`, `tools/call`, `resources/list` |
| Structured JSON logging | `src/main.isr` | `packages/structured_log` (redacts `authorization` to `[REDACTED]`, sanitizes CRLF/control chars) |
| Health & metrics probes | `src/main.isr` | `packages/health_probe` (`/healthz`, `/readyz`, `/metrics`) |
| Durable JSONL audit log | `src/main.isr` | `fs_append` within `allow_paths` (works without C dev headers) |
| Scoped SQLite 3 audit adapter | `src/audit_sqlite.isr` + `isurus.sqlite.toml` | `packages/ffi_sqlite` (`FFI("sqlite3")`, `linear struct SqliteConn/SqliteStmt`, parameterized `?` bindings, `SQLITE_OMIT_LOAD_EXTENSION=1`, `SQLITE_DQS=0`) |
| Graceful shutdown | `src/main.isr` | `signal_trap_int()` + `signal_interrupted()` with 500ms accept timeout and drain log |

> **Security note on JWT**: `packages/jwt_policy` performs pure header, syntax, and claims policy validation (no cryptographic signature verification). Production deployments should pair this gateway with an edge/sidecar signature verifier or cryptographic HMAC/EdDSA/ML-DSA verification.

## Endpoints

- `GET /healthz` — Liveness probe (`200 OK`)
- `GET /readyz` — Readiness probe (`200 OK` when audit log is healthy and not draining, else `503 Service Unavailable`)
- `GET /metrics` — JSON counters (`requests_total`, `requests_allowed`, `requests_auth_denied`, `requests_rate_limited`, `requests_guardrail_denied`, `audit_errors`, `uptime_ms`)
- `POST /api/v1/mcp/invoke` — Protected MCP invocation endpoint requiring `Authorization: Bearer <jwt>`, enforcing token-bucket rate limits and MCP tool guardrails

## Local Verification

```bash
cd examples/prod_mcp_gateway
../../target/release/isurus lock --manifest isurus.toml
../../target/release/isurus check --manifest isurus.toml
../../target/release/isurus fmt --check src/main.isr
../../target/release/isurus fmt --check src/audit_sqlite.isr
./scripts/smoke_test.sh
```

## Docker Deployment

```bash
docker compose -f examples/prod_mcp_gateway/docker-compose.yml up --build
```

## Isurus Dogfooding Edge Cases Discovered

1. **TOML parser rejects multi-line arrays (`E213_INVALID_MANIFEST`)**: Arrays such as `allow_paths = [\n ...\n]` in `isurus.toml` fail to parse. Workaround: keep all arrays on a single line.
2. **`isurus check --manifest` requires `isurus.lock` beforehand (`E212_IMPORT_NOT_FOUND`)**: Even for local path dependencies in `[dependencies]`, `isurus check --manifest` does not resolve aliases until `isurus lock --manifest` is run, and the `E212` diagnostic hint does not mention running `isurus lock`.
3. **No separate lockfile flag for companion manifests**: Because `isurus.lock` is always written in the manifest directory, two manifests in the same folder (`isurus.toml` and `isurus.sqlite.toml`) share the same `isurus.lock` filename.
4. **Module-qualified calls unsupported**: Writing `structured_log.to_lower_ascii(...)` fails with `E201_UNKNOWN_SYMBOL: unknown variable 'structured_log'`. All imported functions must be called unqualified.
5. **No `if` expressions**: `let x: str = if cond { "a" } else { "b" }` fails to parse (`E102_PARSE_ERROR`). Use a `let mut` variable with an `if` statement instead.
6. **Doc mismatch in `packages/ffi_sqlite/README.md`**: The usage example writes `use ffi_sqlite` instead of `import ffi_sqlite`, which fails parsing (`E102_PARSE_ERROR`).
7. **Checker/formatter latency with 4 imported packages**: Running `isurus check --manifest isurus.toml` and `isurus fmt` on files importing `jwt_policy`, `structured_log`, `health_probe`, and `rate_limit` took minutes in release mode in this environment.
