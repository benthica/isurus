# AGENTS.md — Working Guide for AI Agents on `ur`

`ur` is an AI-native (90/10) systems programming language (`v1.3.1`) written in **zero-dependency Pure Rust** that compiles to **strict ISO C99** across **Linux, macOS, and Windows**.

## Core Architectural Invariants (Never Violate)

1. **Zero external Rust crate dependencies**: `Cargo.toml` must keep `[dependencies]` empty. Do not add third-party crates.
2. **Strict ISO C99 runtime (`runtime/ur_rt.h`)**: All generated C and runtime headers must compile cleanly with `cc -std=c99 -Wall -Wextra -Werror -pthread` on Unix and with MSVC/Clang/MinGW (`ws2_32`) on Windows.
3. **Cross-OS compatibility (Linux, macOS, Windows)**:
   - Never invoke `"cc"` directly; always route C compilation and executable path resolution through `src/cc.rs` (`cc::compile_c`, `cc::exe_path`).
   - Guard platform-specific runtime code in `runtime/ur_rt.h` with `#ifdef _WIN32` / `#else` (Winsock2 + Win32 threads + `CreateProcessA` vs POSIX sockets + `pthreads` + `fork`/`execvp`).
   - Avoid `/tmp` hardcoding or Unix-only shell commands (`printf`, `true`, `uname`) in tests and examples; normalize `\r\n` when comparing stdout.
4. **Backward-compatible `1.x` language & schemas**: Preserve `SPEC.md` syntax, capability names, JSON diagnostic schema (`--ai`), SARIF 2.1.0 output (`ur audit --sarif`), LSP methods, and the 8 MCP tool contracts.
5. **Security & capability boundaries**:
   - All side effects must remain statically capability-gated (`IO`, `FS.Read`, `FS.Write`, `Env`, `Clock`, `Proc`, `Net.Http`, `Net.Listen`).
   - All runtime policy guards (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`) must enforce allowlists without shell injection.
   - Non-`Send` Perceus RC handles (`vec[T]`, `map[K, V]`, or composites containing them) must remain statically rejected across `spawn` (`E215_NON_SEND_SPAWN_ARG`).

## Repository Map

| Path | Responsibility |
| --- | --- |
| `src/lexer.rs`, `src/parser.rs`, `src/ast.rs` | Lexer, recursive-descent parser, AST definitions |
| `src/loader.rs`, `src/manifest.rs`, `src/lockfile.rs` | DAG module loader, `ur.toml` manifest, `ur.lock` capability budgets |
| `src/checker.rs`, `src/policy.rs`, `src/diag.rs` | Type checker, capability & `Send` checker, policy enforcement, `--ai` JSON diagnostics |
| `src/mono.rs` | Compile-time monomorphization for generic functions |
| `src/codegen_c.rs`, `src/cc.rs` | ISO C99 code generator and cross-OS C compiler driver |
| `src/fmt.rs`, `src/audit.rs`, `src/tester.rs`, `src/fuzz.rs` | Canonical formatter, human/diff/SARIF auditor, `test_*` runner, contract fuzzer |
| `src/lsp.rs`, `src/mcp.rs` | LSP server (`ur lsp`) and 8-tool JSON-RPC MCP server (`ur mcp`) |
| `runtime/ur_rt.h` | Self-contained cross-platform C99 runtime (Perceus RC, concurrency, HTTP/TLS, policy guards) |
| `tests/integration.rs` | End-to-end integration test suite |
| `examples/` | Canonical `.ur` example programs and sample `ur_project/` |
| `bench/` | AI self-repair benchmark (`bench/self_repair_bench.py`, `bench/RESULTS.md`) |

## Build, Test & Verification Commands

Run all checks before opening or updating a PR:

```bash
# 1. Build & run full integration test suite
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

- **CLI**: `ur check --ai`, `ur test --ai`, `ur fuzz --ai`, `ur audit --sarif`, `ur fmt --check`
- **MCP Server (`ur mcp`)**: exposes 8 tools over stdio JSON-RPC:
  `ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_test`, `ur_fmt`, `ur_emit_c`, `ur_run`

## Git & Pull Request Workflow

- Never push directly to `main`. Always work on a feature/docs branch (`feat/...`, `fix/...`, `docs/...`), open a Pull Request against `main`, and ensure the multi-OS CI matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`) passes before squash-merging.
- Keep `SPEC.md` and `README.md` in sync whenever language syntax, stdlib builtins, CLI flags, or error codes change.
- For releases, tag the full 40-character commit SHA on `main` via `gh release create vX.Y.Z --target <full-sha>` so `.github/workflows/release.yml` builds and attaches binaries for Linux (`x86_64`, `arm64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`).
