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
8. **Runtime `allow_paths` enforcement caught by live E2E smoke test**: `smoke_test.sh` originally passed `GATEWAY_AUDIT_PATH="${TMP_DIR}/audit.jsonl"` (e.g. `/tmp/tmp.XXXXXX/audit.jsonl`), which `isurus_raw_fs_append` rejected via `isurus_policy_path_allowed`, setting `audit_healthy = false` and causing `/readyz` to return `503 Service Unavailable`. Fixed in `smoke_test.sh` by running the gateway with cwd `${TMP_DIR}`, creating `${TMP_DIR}/data`, and passing `GATEWAY_AUDIT_PATH="./data/audit.jsonl"` so the policy stays strict (no `/tmp` added to `isurus.toml`).

## Live E2E Verification Results

Verified live on Linux (branch `prod-wave-preview`, base commit `fdce9c8`, release binary `./target/release/isurus`):

- **Build**: `isurus lock --manifest isurus.toml` (`locked 4 dependencies in isurus.lock`) and `isurus build --manifest isurus.toml` compiled cleanly into a native binary.
- **Run**: `./examples/prod_mcp_gateway/scripts/smoke_test.sh ./target/release/isurus 30` exited `0`:
  - `GET /healthz` -> `200 OK`
  - `GET /readyz` -> `200 OK` (after fixing `smoke_test.sh` audit path to `./data/audit.jsonl`)
  - `GET /metrics` -> `200 OK`
  - `POST /api/v1/mcp/invoke` (no Bearer token) -> `401 Unauthorized` (`missing_bearer_token`)
  - `POST /api/v1/mcp/invoke` (valid syntax + `tools/list`) -> `200 OK` (`RateLimit-Limit: 5`, `RateLimit-Remaining: 4`)
  - `POST /api/v1/mcp/invoke` (`tools/call` + `shell_exec`) -> `403 Forbidden` (`forbidden_tool_command`)
  - Rate-limit exhaustion -> `429 Too Many Requests`
  - Mini-soak -> 30/30 `GET /healthz` returned `200 OK`
  - Audit log persistence -> `./data/audit.jsonl` non-empty
  - Structured log redaction -> raw Bearer token absent; logged as `"authorization":"[REDACTED]"`
  - Graceful shutdown -> `SIGINT` produced `gateway_stopped` and exit code `0`

## JWT Cryptographic Verification Upgrade Path

`check_jwt_bearer()` in `src/main.isr` currently invokes `packages/jwt_policy` for structural and claims policy enforcement only. The compiler and C99 runtime already provide cryptographic primitives for full signature verification:

- **Existing `.isr` builtins (`src/checker.rs`)**:
  - `hmac_sha256(secret[str], str) -> bytes[32]`
  - `hmac_sha256_b64url(secret[str], str) -> str`
  - `hmac_sha256_verify_b64url(secret[str], str, str) -> bool`
  - `base64url_encode(str) -> str`
  - `base64url_decode(str) -> opt[str]`
  - `ed25519_verify_b64url(str, str, str) -> bool`
- **Existing C99 runtime helper (`runtime/isurus_rt.h`)**:
  - `isurus_hmac_sha256(...)` (RFC 2104 HMAC-SHA256)
  - `isurus_jwt_verify_hs256(token, token_len, secret, secret_len)` (validates exact 3-segment base64url structure, enforces `"alg": "HS256"`, rejects duplicates/whitespace/padding, computes HMAC-SHA256, compares with constant-time `isurus_ct_eq_mem`, and zeroes buffers via `isurus_zeroize`; returns `0` on success or `-1`..`-8` on failure)

Recommended upgrade steps for production deployments:
1. Load the signing secret/public key via `env_get` (wrapped in `secret[str]` and added to `allow_env` in `isurus.toml`).
2. Verify the compact JWT signature before `validate_jwt_policy(...)` using either `hmac_sha256_verify_b64url` (HS256) or `ed25519_verify_b64url` (EdDSA) on `<header>.<payload>`, or expose `isurus_jwt_verify_hs256` as a first-class `.isr` builtin.
3. Decode the base64url header and payload with `base64url_decode(...)` rather than constructing static `JwtHeader` / `JwtClaims` structs.

