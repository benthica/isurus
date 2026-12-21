# AGENTS.md — Working Guide for AI Agents on `ur`

`ur` is an AI-native (90/10) systems programming language (`v2.3.0`, `ur-lang` crate) written in **zero-dependency Pure Rust** that compiles to **strict ISO C99** across **Linux, macOS, and Windows**.

## Core Architectural Invariants (Never Violate)

1. **Zero external Rust crate dependencies**: `Cargo.toml` must keep `[dependencies]` empty. Do not add third-party crates.
2. **Strict ISO C99 runtime (`runtime/ur_rt.h`)**: All generated C and runtime headers must compile cleanly with `cc -std=c99 -Wall -Wextra -Werror -pthread` on Unix and with MSVC/Clang/MinGW (`ws2_32`, `bcrypt`) on Windows.
3. **Cross-OS compatibility (Linux, macOS, Windows)**:
   - Never invoke `"cc"` directly; always route C compilation, linker libraries (`ws2_32`, `bcrypt`), and executable path resolution through `src/cc.rs` (`cc::compile_c`, `cc::exe_path`).
   - Guard platform-specific runtime code in `runtime/ur_rt.h` with `#ifdef _WIN32` / `#else` (Winsock2 + Win32 threads + `CreateProcessA` + `BCryptGenRandom` + `SecureZeroMemory` vs POSIX sockets + `pthreads` + `fork`/`execvp` + `arc4random_buf`/`getrandom` + volatile wipe).
   - Keep `#define _DARWIN_C_SOURCE` before system includes on macOS so `arc4random_buf` remains visible under `_POSIX_C_SOURCE 200809L`.
   - Avoid `/tmp` hardcoding or Unix-only shell commands (`printf`, `true`, `uname`) in tests and examples; normalize `\r\n` when comparing stdout or checking `ur fmt --check`.
   - Avoid declaring `extern fn` against C stdlib functions whose parameter/return widths differ between LP64 and LLP64 (e.g., `size_t` / `long` in `strlen`, `llabs`) in cross-OS tests; prefer fixed-width signatures such as `fabs(f64) -> f64`.
4. **Backward-compatible `1.x` language & schemas**: Preserve `SPEC.md` syntax, capability names, JSON diagnostic schema (`--ai`), SARIF 2.1.0 output (`ur audit --sarif`), LSP methods, and the 9 MCP tool contracts.
5. **Security, taint, and capability boundaries**:
   - All side effects must remain statically capability-gated: `IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`, `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`, `Crypto.Rng`, `Crypto.KeyStore`, `Crypto.HardwareKey`, `Deception.Alert`, `Deception.Tarpit`.
   - All runtime policy guards (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`) must enforce allowlists without shell injection.
   - Non-`Send` Perceus RC handles (`vec[T]`, `map[K, V]`, or composites containing them) must remain statically rejected across `spawn` (`E215_NON_SEND_SPAWN_ARG`).
   - Checked `i64` arithmetic traps with exit code `106`; use `wrapping_add` / `wrapping_sub` / `wrapping_mul` / `wrapping_neg` only when wrapping is explicit.
   - Preserve taint and isolation checks: `secret[T]` (`E216_SECRET_LEAK`, `E217_SECRET_IN_CONTROL_FLOW`, `E220_MISSING_DECLASSIFY`, constant-time `ct_eq`, auto `ur_zeroize`), `untrusted[T]` (`E223_UNTRUSTED_SINK`), raw-Env guard (`E222_RAW_ENV_SECRET`), `linear struct` (`E219_USE_AFTER_MOVE`), `canary[T]` (`E224_CANARY_SECRET_MIX`), and lure isolation (`E225_REAL_SECRET_IN_LURE`, `E226_FORBIDDEN_LURE_CAPABILITY`).
   - `extern fn` declarations must require `uses [FFI]` (`E204_MISSING_CAPABILITY`).
   - Under `ur build --hardened` (`-DUR_HARDENED=1`), strip contract internals and disable `.ur` runtime stack traces (zero-oracle).

## Repository Map

| Path | Responsibility |
| --- | --- |
| `src/lexer.rs`, `src/parser.rs`, `src/ast.rs` | Lexer, recursive-descent parser, AST definitions (`u8`/`u32`/`u64`, `bytes[N]`, `secret[T]`, `untrusted[T]`, `canary[T]`, `linear struct`, `extern fn`) |
| `src/loader.rs`, `src/manifest.rs`, `src/lockfile.rs` | DAG module loader, `ur.toml` manifest, `ur.lock` capability budgets |
| `src/checker.rs`, `src/policy.rs`, `src/diag.rs` | Type, capability, `Send`, taint (`secret`/`untrusted`/`canary`), linear move, lure isolation, and FFI checks; `--ai` JSON diagnostics (`E201`–`E228`) |
| `src/mono.rs` | Compile-time monomorphization for generic functions |
| `src/codegen_c.rs`, `src/cc.rs` | ISO C99 code generator (`#line` source maps, `ur_zeroize`, `ur_frame_push`/`pop`, `--debug`, `--hardened`) and cross-OS C compiler driver |
| `src/fmt.rs`, `src/audit.rs`, `src/tester.rs`, `src/fuzz.rs` | Canonical formatter, human/diff/SARIF auditor (incl. secret boundary summary), `test_*` runner, contract fuzzer |
| `src/lsp.rs`, `src/mcp.rs` | LSP server (`ur lsp`) and 8-tool JSON-RPC MCP server (`ur mcp`) |
| `runtime/ur_rt.h` | Self-contained cross-platform C99 runtime (checked ints, CSPRNG, `ct_eq`, `ur_zeroize`, stack traces, deception/PoW, `str_replace`/`path_join`/`stdin_read_line`, Perceus RC, concurrency, HTTP/TLS, policy guards) |
| `tests/integration.rs`, `tests/installed.rs` | End-to-end integration test suite (39 tests) and standalone embedded-runtime test (1 test) |
| `examples/`, `docs/`, `ROADMAP.md`, `SPEC.md` | Canonical `.ur` examples, EN/TH website (`docs/` + `/th/`), roadmap tracking, and language spec |
| `bench/` | AI self-repair benchmark (`bench/self_repair_bench.py`, `bench/RESULTS.md`) |

## Build, Test & Verification Commands

Run all checks before opening or updating a PR:

```bash
# 1. Build & run full test suite (49 integration + 1 standalone)
cargo build --release
cargo test --release

# 2. Verify canonical formatting, manifest, and audit
./target/release/ur fmt --check examples/v02_modeling.ur
./target/release/ur fmt --check examples/v03_opt_res_vec.ur
./target/release/ur fmt --check examples/v04_stdlib_concurrency.ur
./target/release/ur fmt --check examples/v06_app_map.ur
./target/release/ur fmt --check examples/v07_proc_http.ur
./target/release/ur check --manifest examples/ur_project/ur.toml
./target/release/ur audit examples/v07_proc_http.ur

# 3. Verify strict C99 runtime cleanliness (Unix)
printf '#include "ur_rt.h"\nint main(void) { ur_print("ok"); return 0; }\n' > /tmp/ur_strict.c
cc -std=c99 -Wall -Wextra -Werror -pthread -I runtime /tmp/ur_strict.c -o /tmp/ur_strict && /tmp/ur_strict
rm -f /tmp/ur_strict.c /tmp/ur_strict
```

## Using `ur` as an AI Agent

When authoring or verifying `.ur` code, prefer the machine-readable interfaces:

- **CLI**: `ur check --ai`, `ur test --ai`, `ur fuzz --ai`, `ur audit --sarif`, `ur fmt --check`, `ur build --debug`, `ur build --hardened`
- **MCP Server (`ur mcp`)**: exposes 8 tools over stdio JSON-RPC:
  `ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_test`, `ur_fmt`, `ur_emit_c`, `ur_run`

## Git & Pull Request Workflow

- Never push directly to `main`. Always work on a feature/docs branch (`feat/...`, `fix/...`, `docs/...`), open a Pull Request against `main`, and ensure the multi-OS CI matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`) passes before squash-merging.
- Keep `SPEC.md`, `ROADMAP.md`, and `README.md` in sync whenever language syntax, stdlib builtins, CLI flags, or diagnostic codes change.
- For releases, resolve the **full 40-character commit SHA** on `main` (`git rev-parse <ref>`) and pass it to `gh release create vX.Y.Z --target <full-sha>` so `.github/workflows/release.yml` builds and attaches binaries cleanly across Linux (`x86_64`, `arm64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`).
