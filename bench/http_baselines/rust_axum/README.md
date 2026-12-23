# Rust Axum + Tokio HTTP/JSON Benchmark Server (CI Template)

> **Status: UNCOMPILED TEMPLATE (offline VM)**
> This crate was created on an offline VM without access to `crates.io`.
> It has **not** been compiled, linked, or benchmarked locally. Do **not** cite
> any performance numbers for it until CI builds and runs it with network access.

## Endpoint Contract (matches A02 `rust_server.rs`)

| Method & Path | Status | `Content-Type` | Body |
| --- | --- | --- | --- |
| `GET /health` | `200 OK` | `application/json` | `{"status":"ok"}` |
| `GET /json` | `200 OK` | `application/json` | `{"status":"ok","msg":"hello"}` |
| Anything else | `404 Not Found` | `text/plain` | `Not Found` |

## Configuration

- **Port**: Reads `argv[1]` first, then the `PORT` environment variable, defaulting to `8080` (must be `1..=65535`; otherwise prints `invalid port` to `stderr` and exits `1`).
- **Bind address**: `127.0.0.1:<port>` (loopback only, matching A02).

## How This Differs from `rust-std` (`std::net`)

| Aspect | `a02/rust_server.rs` (`rust-std`) | `a17/rust_axum` (`axum` + `tokio`) |
| --- | --- | --- |
| Dependencies | Zero external crates (`std::net` only) | `axum` 0.7 (`http1`, `tokio`) + `tokio` 1 (`macros`, `rt-multi-thread`, `net`) |
| I/O & concurrency model | Blocking single-threaded accept loop (`for stream in listener.incoming()`) | Async multi-threaded work-stealing runtime (`tokio::main`) with `axum::serve` |
| HTTP parsing & framing | Hand-rolled HTTP/1.1 request-line split, fixed 4096-byte buffer, pre-baked response byte slices | Hyper HTTP/1.1 parser & response writer via `axum` (supports standard headers, keep-alive, chunking, etc.) |
| Routing | Direct `match` on method and path string | `axum::Router` with `.route(...)` and `.fallback(...)` |
| Connection lifecycle | Always sends `Connection: close` | Managed by Hyper HTTP/1.1 (keep-alive enabled by default for HTTP/1.1 clients) |
| Offline buildability | Compiles offline with `rustc` alone | Requires `crates.io` (or a vendored crate cache) to fetch `axum`/`tokio`/`hyper` |

## Running in CI (with Network Access)

1. Build the release binary (fetches crates from `crates.io`):

   ```bash
   cd /tmp/phase_a_agents/a17/rust_axum
   cargo build --release
   ```

2. Run the server (either `PORT` env var or positional `argv[1]`):

   ```bash
   PORT=8080 ./target/release/rust-axum-bench
   # or
   ./target/release/rust-axum-bench 8080
   ```

3. Verify the contract:

   ```bash
   curl -s http://127.0.0.1:8080/health   # {"status":"ok"}
   curl -s http://127.0.0.1:8080/json     # {"status":"ok","msg":"hello"}
   curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/missing  # 404
   ```

4. Benchmark notes for CI:
   - Keep `Cargo.toml` dependencies minimal (static JSON bodies avoid pulling in `serde`/`serde_json`).
   - Remember that `rust-axum` defaults to HTTP/1.1 keep-alive while A02 `rust_server.rs` sends `Connection: close`; record whether the load generator uses keep-alive or one-request-per-connection when comparing results.
   - Commit or cache `Cargo.lock` in CI if reproducible builds are required.
