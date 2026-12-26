# Isurus Linux Load & Soak Test Harness (`bench/soak/`)

Exercises `runtime/isurus_rt.h` networking & security primitives under concurrent Linux load:
- **HTTP/1.1 `Transfer-Encoding: chunked`** (`isurus_http_decode_chunked`, `GET /chunked`, `POST /echo-chunked`)
- **HTTP request smuggling guard** (`isurus_http_has_cl_te_conflict` -> `400 Bad Request`)
- **HTTP/2 prior-knowledge framing** (`isurus_h2_is_preface`, `isurus_h2_parse_frame_hdr`, `isurus_h2_encode_frame_hdr`, `isurus_h2_settings_ack`)
- **Native OpenSSL TLS 1.3** (`-DISURUS_TLS_ENABLE_OPENSSL -lssl -lcrypto`, plus `tls_client_probe.c` calling the exact `packages/ffi_tls` C ABI `isurus_tls_*`)
- **Resource hygiene**: polls `/proc/<pid>/status` (`VmRSS`) and `/proc/<pid>/fd` open FD count over time, computes OLS slopes, and flags monotonic RSS/FD leaks.

## Quick Start

```bash
# HTTP/1.1 chunked + HTTP/2 framing + native TLS soak (requires OpenSSL headers)
python3 bench/soak/run_soak.py --target isurus-c99 --tls --duration 3 --concurrency 8 --json-out /tmp/soak_isurus.json

# Fail CI if a monotonic RSS or FD leak exceeds slope thresholds
python3 bench/soak/run_soak.py --target isurus-c99 --tls --duration 30 --concurrency 16 --fail-on-leak
```

## Baseline Comparison Hooks (Linux)

```bash
python3 bench/soak/run_soak.py --target c99 --duration 3 --concurrency 8
python3 bench/soak/run_soak.py --target rust --duration 3 --concurrency 8
python3 bench/soak/run_soak.py --target go --duration 3 --concurrency 8
python3 bench/soak/run_soak.py --target custom --cmd "./my_server {port}" --duration 3 --concurrency 8
```

Missing compilers (e.g., `go` not installed) are reported as `SKIPPED` with exit code `0`.

## Files

| File | Purpose |
| --- | --- |
| `soak_server.c` | Strict ISO C99 multi-threaded soak server (`-std=c99 -Wall -Wextra -Werror -pthread`) wrapping `runtime/isurus_rt.h` |
| `tls_client_probe.c` | Strict ISO C99 probe exercising `isurus_tls_connect`, `_send`, `_recv`, `_verify_status`, `_set_psk_len`, `_close` |
| `run_soak.py` | Pure Python 3 stdlib load generator, RSS/FD sampler, leak detector, and baseline comparison runner |

## Known Limitations / Missing Runtime Pieces

1. `runtime/isurus_rt.h` implements `isurus_tls_*` **client-side only** (no `TLS_server_method()` or ALPN callback yet), and `isurus_tls_connect` calls `SSL_CTX_set_default_verify_paths` without a custom CA path argument. For self-signed loopback certs, `tls_client_probe.c` uses `--verify 0`.
2. HTTP/2 in `runtime/isurus_rt.h` covers RFC 9113 binary frame headers and connection preface detection only — HPACK dynamic table, stream state machine, and flow-control windows are not yet implemented (`libnghttp2` headers are also absent in environments without `libnghttp2-dev`).
3. `isurus_tls_recv` tracks allocations in the Isurus arena (`isurus_arena_track`); long-running loops must pair calls with `isurus_arena_mark()` / `isurus_arena_reset()`.
