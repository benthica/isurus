# Isurus Wave 12–14 Developer Guide

This guide is the consolidated developer reference for Isurus features introduced across Waves 12–13 (shipped at `main` HEAD `43cbfb3`) and planned Wave 14 items. Every `.isr` code block in this document is verified with `isurus check`.

| Area | Status at `43cbfb3` | Primary Source / Header |
|---|---|---|
| FIPS-203 ML-KEM-768, X-Wing, FIPS-204 ML-DSA-65, Hybrid Sig | **Shipped** | `src/pqc.rs`, `runtime/isurus_mlkem.h`, `runtime/isurus_xwing.h`, `runtime/isurus_mldsa.h`, `runtime/isurus_hybrid_sig.h` |
| Structured concurrency (`scope { spawn ... }`) & bounded channels | **Shipped** | `tests/async_channels.rs`, `runtime/isurus_async_runtime.h`, `packages/isurus_async_std/` |
| Surface `async fn` / `await` keywords | **Planned (Wave 14+)** | `docs/DESIGN_GENERICS_AND_ASYNC.md` (not yet in `src/lexer.rs`/`src/parser.rs`) |
| Live TCP/HTTP server & client built-ins + TLS 1.3 pool | **Shipped** | `runtime/isurus_live_net_bridge.h`, `runtime/isurus_conn_pool.h`, `runtime/isurus_https_client.h` |
| Capturing closures, inline lambdas `\|x\| ...`, `vec` HOFs | **Shipped** | `src/checker.rs`, `src/codegen_c.rs`, `docs/GENERICS_AND_CLOSURES.md` |
| Exhaustive `match` (enum/opt/res/int/`_`) | **Shipped** | `src/ast.rs` (`Pattern`, `MatchArm`) |
| Match guard clauses (`if <cond>`) & deep destructuring | **Planned (Wave 14+)** | Not yet in `src/ast.rs` `MatchArm` / `Pattern` |
| LSP `inlayHint`, hover, definition, completion, formatting | **Shipped** | `src/lsp.rs`, `src/lsp_v31_hints.rs`, `editors/vscode-isurus/` |
| LSP `textDocument/codeAction` | **Planned (Wave 14+)** | Not yet advertised in `src/lsp.rs` capabilities |

---

## 1. Post-Quantum Cryptography (FIPS-203 / FIPS-204 / X-Wing / Hybrid Sig)

> **Audit warning:** Isurus's cryptography has not been independently audited. Do not rely on it for unverified production secrets without external review.

Isurus ships built-in post-quantum primitives backed by vendored C99 implementations (`mlkem-native` and `mldsa-native`). Key generation and encapsulation require `uses [Crypto.Rng]`; private keys and shared secrets are wrapped in `secret[bytes[N]]`, so accidental printing or logging fails at compile time with `E216_SECRET_LEAK`.

### Built-In Signatures & Byte Sizes (`src/pqc.rs`)

| Primitive | Keygen | Encaps / Sign | Decaps / Verify | Public / CT / Sig Sizes |
|---|---|---|---|---|
| **ML-KEM-768** (FIPS-203) | `crypto_mlkem768_keygen() -> MlKem768KeyPair` | `crypto_mlkem768_encapsulate(pk) -> res[MlKem768Encapsulation, str]` | `crypto_mlkem768_decapsulate(sk, ct) -> secret[bytes[32]]` | PK: `1184 B`, CT: `1088 B` |
| **X-Wing** (Hybrid KEM) | `crypto_xwing_keygen() -> XWingKeyPair` | `crypto_xwing_encapsulate(pk) -> res[XWingEncapsulation, str]` | `crypto_xwing_decapsulate(sk, ct) -> secret[bytes[32]]` | PK: `1216 B`, CT: `1120 B` |
| **ML-DSA-65** (FIPS-204) | `crypto_mldsa65_keygen() -> MlDsa65KeyPair` | `crypto_mldsa65_sign(sk, msg) -> res[bytes[3309], str]` | `crypto_mldsa65_verify(pk, msg, sig) -> bool` | PK: `1952 B`, Sig: `3309 B` |
| **Hybrid Sig** (Ed25519 + ML-DSA-65) | `crypto_hybrid_sig_keygen() -> HybridSigKeyPair` | `crypto_hybrid_sig_sign(sk, msg) -> res[bytes[3381], str]` | `crypto_hybrid_sig_verify(pk, msg, sig) -> bool` | PK: `1984 B`, Sig: `3381 B` |

### Verified Example: X-Wing Key Encapsulation + ML-DSA-65 Signing

```isurus
mod pqc_envelope

fn receive_secret(key: secret[bytes[32]], ct: bytes[1120]) -> secret[bytes[32]] {
    return crypto_xwing_decapsulate(key, ct)
}

pub fn main() uses [IO, Crypto.Rng] {
    let kem = crypto_xwing_keygen()
    let sig_kp = crypto_mldsa65_keygen()

    match crypto_xwing_encapsulate(kem.public_key) {
        Ok(enc) => {
            let shared = receive_secret(kem.private_key, enc.ciphertext)
            let kem_ok = ct_eq(shared, enc.shared_secret)
            print(f"xwing_ok={kem_ok}")
        }
        Err(e) => {
            print(e)
        }
    }

    match crypto_mldsa65_sign(sig_kp.private_key, "isurus-wave14-envelope") {
        Ok(sig) => {
            let valid = crypto_mldsa65_verify(sig_kp.public_key, "isurus-wave14-envelope", sig)
            let tampered = crypto_mldsa65_verify(sig_kp.public_key, "tampered-payload", sig)
            print(f"mldsa_valid={valid} tampered={tampered}")
        }
        Err(e) => {
            print(e)
        }
    }
}
```

Use `ct_eq` for constant-time comparison of `secret[bytes[32]]` shared secrets. For signed supply-chain attestations, `isurus attest <file.isr> --key <mldsa65.key>` signs `isurus.attest/v1` manifests with ML-DSA-65.

---

## 2. Concurrency, Channels & Async Runtime (`scope` / `spawn` / C99 `await`)

### Current Surface Syntax (Shipped)

Isurus enforces structured concurrency at compile time:
- Every `spawn` must appear inside a lexical `scope { ... }` block (`E209_SPAWN_OUTSIDE_SCOPE`).
- Spawned arguments are checked for `Send` safety (`E215_NON_SEND_SPAWN_ARG`).
- Bounded channels support `chan_new`, `chan_send`, `chan_recv`, `chan_close`, plus timeout and cancellation helpers: `chan_send_timeout`, `chan_recv_timeout`, `chan_send_cancel`, and `chan_recv_cancel`.

```isurus
mod async_spawn_demo

fn worker(ch: chan[i64], count: i64) -> unit {
    let mut i: i64 = 1
    while i <= count {
        let ok: bool = chan_send(ch, i)
        if !ok {
            break
        }
        i = i + 1
    }
    chan_close(ch)
}

pub fn main() uses [IO] {
    let ch: chan[i64] = chan_new(4)
    let mut total: i64 = 0

    scope {
        spawn worker(ch, 10)
        while true {
            match chan_recv(ch) {
                Some(v) => {
                    total = total + v
                }
                None => {
                    break
                }
            }
        }
    }

    print(f"total={total}")
}
```

### Wave 13 Multi-Core C99 Work-Stealing Runtime

Beneath the compiler, `runtime/isurus_async_runtime.h` provides a standalone ISO C99 (`-std=c99 -O2 -Wall -Wextra -Werror -pthread`, zero `-lm`) work-stealing async runtime with:
- **Work-stealing deques** (`isurus_async_runtime_t`): LIFO `pop_bottom` for owners, FIFO `steal_top` for thieves.
- **Task handles & combinators**: `isurus_async_spawn`, `isurus_async_await`, `isurus_async_join_all`, `isurus_async_select_first`.
- **Hierarchical cancellation**: `isurus_cancel_token_t` with parent-to-child propagation and monotonic deadline clamping.
- **Cross-OS non-blocking I/O poller**: `epoll` (Linux), `kqueue` (macOS/BSD), `poll` (other POSIX), `WSAPoll` (Windows).
- **Pure Isurus API layer**: `packages/isurus_async_std/` (`TimeoutBudget`, `CancelToken`, `TaskGroup`, `BoundedChannel`, `SelectOutcome`) with zero declared capabilities (`uses []`).

See [ASYNC_RUNTIME_ARCHITECTURE.md](ASYNC_RUNTIME_ARCHITECTURE.md) for measured throughput and thread-safety invariants.

### Planned Wave 14+ Surface Syntax (`async fn` / `await`)

Surface `async fn` and `await` keywords are specified in [DESIGN_GENERICS_AND_ASYNC.md](DESIGN_GENERICS_AND_ASYNC.md) but are **not yet enabled** in `src/lexer.rs` / `src/parser.rs` at HEAD `43cbfb3`. Until lowered, use `scope { spawn ... }` with bounded channels in `.isr` code and `isurus_async_spawn` / `isurus_async_await` in C99 runtime integrations.

---

## 3. Live TCP/HTTP Server & Client Built-Ins

Wave 12–13 exposes live socket and client built-ins gated by `uses [Net]`:

### Server & Raw TCP Built-Ins
- `tcp_listen(port: i64)` / `tcp_listen_addr(host: str, port: i64)` / `tcp_listen_port(listener)`
- `tcp_accept_timeout(listener, timeout_ms: i64)`
- `tcp_connect_timeout(host: str, port: i64, timeout_ms: i64)`
- `tcp_read_timeout(sock, max_bytes: i64, timeout_ms: i64)`
- `tcp_write_all_timeout(sock, data: str, timeout_ms: i64)`
- `tcp_close(sock)`

### Live Database & HTTP Client Built-Ins (`runtime/isurus_live_net_bridge.h`)
- `pg_query(host, port, user, db, sql) -> res[str, str]`
- `redis_cmd(host, port, cmd, arg1, arg2) -> res[str, str]`
- `http_live_request(host, port, method, path, body) -> res[str, str]`
- `http_live_post_json(host, port, path, json_body) -> res[str, str]`

```isurus
mod live_net_quickstart

pub fn main() uses [Net, IO] {
    let pg = pg_query("127.0.0.1", 5432, "postgres", "appdb", "SELECT 1 AS ok")
    print(str_concat("pg=", pg.unwrap_or("offline")))

    let rd = redis_cmd("127.0.0.1", 6379, "PING", "", "")
    print(str_concat("redis=", rd.unwrap_or("offline")))

    let ht = http_live_request("127.0.0.1", 8080, "GET", "/health", "")
    print(str_concat("http=", ht.unwrap_or("offline")))
}
```

### Persistent Keep-Alive & TLS 1.3 Pool

For high-concurrency C99 integrations, `runtime/isurus_conn_pool.h` and `runtime/isurus_https_client.h` provide:
- Bounded thread-safe connection pooling with idle reaping, `max_lifetime_ms` rotation, and `MSG_PEEK` dead-socket checks.
- Optional OpenSSL 3.x TLS 1.3 mode (`-DISURUS_TLS_OPENSSL -lssl -lcrypto`) with strict certificate verification, SNI, and ALPN.
- Always-on CRLF header-injection rejection and SSRF private-IP blocking by default.

See [TLS_AND_POOLING_GUIDE.md](TLS_AND_POOLING_GUIDE.md) for configuration fields and build flags.

---

## 4. Capturing Closures & Higher-Order `vec[T]` Methods

Wave 12–13 shipped inline lambdas, capturing closures, and higher-order `vec[T]` methods with full Perceus RC cleanup:

| Form | Example | Notes |
|---|---|---|
| Single-expression lambda | `\|x\| x * 2` | Desugars to `{ return x * 2; }` |
| Multi-param lambda | `\|a, b\| a + b` | Types inferred from expected `Type::Fn` |
| Zero-param lambda | `\|\| 42` | Coexists cleanly with infix bitwise OR `\|` |
| Annotated / block lambda | `\|x: i64\| -> i64 { return x + 1 }` | Required outside contextual `fn(...) -> ...` hints |
| Capturing closure | `let k = 3; nums.map(\|x\| x * k)` | Immutable captures only (`E256_CLOSURE_MUT_CAPTURE`) |

### `vec[T]` Higher-Order Methods

- `xs.map(f)` — `fn(T) -> U` → `vec[U]`
- `xs.filter(pred)` — `fn(T) -> bool` → `vec[T]`
- `xs.fold(init, f)` — `init: U`, `fn(U, T) -> U` → `U`
- `xs.any(pred)` — `fn(T) -> bool` → `bool`
- `xs.all(pred)` — `fn(T) -> bool` → `bool`

### Compile-Time Safety Checks
- `E256_CLOSURE_MUT_CAPTURE`: rejects capturing mutable (`let mut`) bindings.
- `E237_CLOSURE_CAPTURE_MOVE`: prevents using a moved linear value after capture.
- `E239_CLOSURE_CAP_ESCAPE`: prevents closures from exceeding their enclosing function's capability set.

See [GENERICS_AND_CLOSURES.md](GENERICS_AND_CLOSURES.md) for empty-vector behavior and Perceus RC ownership details.

---

## 5. Pattern Matching, Guards & Destructuring

At `main` HEAD `43cbfb3`, `src/ast.rs` defines `Pattern` and `MatchArm` supporting exhaustive matching over:
- `enum` variants with an optional single binding: `Event::Tick(n)`
- `opt[T]`: `Some(v)` and `None`
- `res[T, E]`: `Ok(v)` and `Err(e)`
- Integer literals: `0`, `1`, `42`
- Wildcard: `_`

### Valid v3.2+ Pattern-Guard Idiom

Dedicated match guard clauses (`Some(x) if x > 0 => ...`) and nested/tuple deep destructuring are **planned for Wave 14+** and are not yet parsed in `MatchArm`. Today, write guards as `if` branches inside the match arm and destructure nested payloads with an inner `match`:

```isurus
mod match_guards_idiom

enum Packet {
    Data(i64),
    Close,
}

fn classify(pkt: opt[Packet]) -> str {
    match pkt {
        Some(inner) => {
            match inner {
                Packet.Data(size) => {
                    if size > 1024 {
                        return "large"
                    }
                    if size > 0 {
                        return "small"
                    }
                    return "empty"
                }
                Packet.Close => return "close",
            }
        }
        None => return "none",
    }
}

pub fn main() uses [IO] {
    print(classify(Some(Packet.Data(2048))))
    print(classify(Some(Packet.Data(64))))
    print(classify(Some(Packet.Close)))
    print(classify(None))
}
```

---

## 6. LSP Inlay Hints, Code Actions & VS Code Integration

The built-in `isurus lsp` server speaks JSON-RPC 2.0 over stdio and powers `editors/vscode-isurus/`.

### Advertised Capabilities at `43cbfb3` (`src/lsp.rs`, `src/lsp_v31_hints.rs`)

| Capability | Status | Details |
|---|---|---|
| `textDocument/publishDiagnostics` | **Shipped** | Real-time parse, type, capability (`E204`), and contract errors |
| `textDocument/hover` | **Shipped** | Function signatures, `uses [...]`, `#[no_heap]`, `pre`/`post` clauses |
| `textDocument/definition` | **Shipped** | Functions, structs, enums, traits, `impl` methods, variants |
| `textDocument/documentSymbol` | **Shipped** | Document outline |
| `textDocument/completion` | **Shipped** | Keywords, types, and symbols (trigger chars: `.`, `:`) |
| `textDocument/formatting` | **Shipped** | Document formatting (leaves files with unsupported constructs intact) |
| `textDocument/inlayHint` | **Shipped** | Inferred binding/parameter/capability inlay hints (`"inlayHintProvider":true`) |
| `textDocument/codeAction` | **Planned (Wave 14+)** | Not yet registered in `src/lsp.rs` capabilities |

### Launching & Debugging in VS Code

```sh
isurus lsp
```

For native DWARF debugging back to `.isr` lines, build with `isurus build <entry.isr> -o ./app` and attach `lldb`/`gdb` (or copy `tools/debug/isurus_debug_launch.json` into `.vscode/launch.json`). See [IDE_DEBUGGING_GUIDE.md](IDE_DEBUGGING_GUIDE.md) and [DISTRIBUTION_AND_IDE_GUIDE.md](DISTRIBUTION_AND_IDE_GUIDE.md).
