---
lang: en
alt_url: /th/changelog
title: Changelog
---

# Changelog

All releases are tagged on [GitHub Releases](https://github.com/benthica/isurus/releases).

## Unreleased

- Channel timeout/cancel-aware operations (`chan_send_timeout`, `chan_recv_timeout`, `chan_send_cancel`, `chan_recv_cancel`) with type-checked `i64` timeout/cancel handles across Linux, macOS, and Windows.
- Multiple `invariant` clauses per loop and inductive SMT-LIB2 proofs for integer range `for` loops (`a..b` / `a..=b`) in `isurus prove`.
- Zero-capability HTTP packages: `sse` (Server-Sent Events formatter/parser), `multipart` (`multipart/form-data` upload parser), and `session_manage` (HMAC-signed session tokens, rotation, and `__Host-` cookie helpers; only uses `Crypto.Rng` for ID generation).

## v2.8.0

### Wave 2 (`68204bb`, PR #111) — Hardening, encoders, backend routing, cache GC, target matrix & signed yank
- Signed package revocation (`isurus yank`): ML-DSA-65 signed immutable sibling `<version>.yank` records (`src/publish.rs`, `src/registry.rs`, `src/lockfile.rs`, `src/resolver.rs`), rejecting tampered `record_sha256` digests, unsigned schema-1 targets, wrong publisher keys, and overwrites
- Yanked dependency audit warning: `W252_PKG_YANKED` diagnostic emitted by `isurus audit` for locked yanked dependencies and formatted as `"level":"warning"` in SARIF output (`src/audit.rs`)
- Cache garbage collection (`isurus cache gc`): deterministic LRU eviction (`--max-mb`, `--max-age-days`, `--dry-run`, `--manifest`) with atomic `.gc.lock`, `.use-<pid>` lease markers, `.atime/` tracking, `*.isr_hash` sidecar protection, and stale marker reaping (`src/cache.rs`)
- Backend routing (`isurus run --backend <auto|cranelift|c99>`): automatic discovery of `isurus-cranelift` with explicit C99 fallback/enforcement and guardrails for C99-only flags (`--hardened`, `--target`, `--record`) (`src/main.rs`, `tools/isurus-cranelift/`)
- Target matrix builds (`isurus build --targets <a,b,c>`): multi-target build orchestration with atomic `SHA256SUMS` output (`src/main.rs`)
- Stdlib & runtime hardening (`runtime/isurus_rt.h`, `src/checker.rs`, `src/codegen_c.rs`): added `csv_encode_field`, `csv_encode_row`, `toml_encode_kv`, and `http_route_param`; tightened path traversal checks (`isurus_path_has_parent_segment`, `isurus_http_path_has_traversal`), strict UTF-8 decoding in HTTP route params, `ISURUS_HWKEY_STRICT_HW`, and `isurus_str_format_i64` overflow guards

### PR #109 (`493105b`, `feat/mega-swarm-all`) — Hardening, hybrid PQC signatures, PoW/tarpit, RC elision & YDIR validator
- Compiler hardening (`1916daa`, `#15` `[~]`): target/compiler-aware `--hardened` flags in `src/cc.rs` — PIE (`-fPIE`/`-pie`), Full RELRO (`-Wl,-z,relro,-z,now`), NX stack (`-Wl,-z,noexecstack`), stack canary, `-U_FORTIFY_SOURCE` + `-D_FORTIFY_SOURCE=3` (`=2` fallback), CET `endbr64` (`-fcf-protection=full` on x86_64; `-mbranch-protection=standard` on aarch64 Linux), `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI (`ISURUS_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255`)
- Hybrid PQC signatures (`5ae6393`, `#12` `[~]`): `Ed25519 + ML-DSA-65` (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `tests/hybrid_sig.rs`), RFC 8032 verified — 5,619 keygen/s, 2,033 sign/s, 3,837 verify/s, 0/1,000 false accepts
- Hardware keys (`5ae6393`, `#13` `[~]`): Unix `hwkey` provider probes (`macos_keychain`, `tpm2_tss2`, `secret_tool`) with fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE` diagnostics when no native backend binding is enabled
- Deception runtime (`d698a47`, `#18` `[~]`): adaptive FIPS 180-4 SHA-256 PoW (`isurus_deception_pow_difficulty`, `isurus_deception_pow_issue`, `isurus_deception_pow_verify_sha256`, 1.16M H/s) and bounded non-blocking tarpit helper
- Perceus RC (`02f0ad3`, `#20` `[~]`): immortal static string RC elision (803M ops/s) and empty-table atomic fast path (`isurus_str_rc_live_fast` in `runtime/isurus_rt.h`)
- Cranelift companion (`77aad63` `[~]`): standalone `tools/isurus-cranelift/` YDIR v1 validator (zero root deps, 15/15 CLI cases, exit `75` fallback to C99; live JIT lowering remains future work)
- Tooling benchmarks (debug): `isurus check` — `1.54 ms` small / `2.63 ms` medium / `23.55 ms` large; `isurus mcp` `isurus_check` (p50) — `0.35 ms` small / `1.52 ms` medium / `7.99 ms` large

### `75e094b` — Engine patches & design specs
- Lexer: `\xNN` ASCII hex escapes (`0x01`..=`0x7f`); rejects NUL, non-ASCII, truncated, and non-hex escapes with `E101_LEX_ERROR`
- Control flow: `continue` and `break` inside `while`/`for` loops (`E252_CONTINUE_OUTSIDE_LOOP`, `E253_BREAK_OUTSIDE_LOOP`) with Perceus RC and `zeroize` cleanup across nested loop scopes
- Structs: `Stmt::FieldAssign` (`x.f = expr`) across parser, checker (`mut`, struct, field, and type checks), formatter, loader, monomorphizer, audit, prover (explicit unsupported error), and C99 codegen (Perceus RC-safe for `str` fields)
- Runtime & Perceus RC: fixed `ISURUS_DEFINE_MAP_set` overwrite UAF (decrement old value after retaining new), wrapped 15 heap-returning C99 helpers (24 return sites) in `isurus_str_own`, extended `is_borrowed_alias` for `.get`/`.at` and `?`, and emitted temp `_dec` cleanup on `map.set`/`vec.push`
- Debugging: statement-level `#line` directives gated by `--debug` (`emit_c_with_options`, escaping module names with `c_escape`)
- Performance: single-pass `ml_cosine_sim`, `const double*` pointer caching in `ml_dot`, hoisted row pointers in tensor `matmul`, and early exit / single-pass length calculation in `isurus_str_replace`
- Design specs (proposed): added [`docs/superpowers/specs/2026-12-23-cranelift-backend-design.md`](superpowers/specs/2026-12-23-cranelift-backend-design.md) and [`docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md`](superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md)

### `5069abb` — CLI & diagnostic UX fixes
- CLI: reject unknown `-`/`--` flags in `parse_common_args` with `E001_IO_ERROR` (suggesting `--` before program flags)
- Parser: clearer `"expected ',' after struct field (or '}' to close struct)"` diagnostic for struct declarations and literals
- Checker: `vec.at` hint suggesting `v[i]` or `v.get(i)` (`E201_UNKNOWN_SYMBOL`) while returning the element type to avoid cascading `i64` errors
- Codegen: escape ASCII control bytes (`0x00`..=`0x1f`, `0x7f`) as 3-digit octal in `c_escape`

## v2.7.0
- Native `f32` and statically shaped `tensor[T, ...]` primitives
- WebSocket framing, streaming stdout, and native `Crypto.HardwareKey` support
- Security hardening with `isurus_secret_barrier` and `--hardened` MTD layout randomization
- Perceus RC and automatic reclamation for dynamic `str` values
- Expanded stdlib: `fs_list_dir`, CSV/TOML encoders, `time_format_tz`, `http_route_match`, and `ws_accept_key`

## v2.6.0
- Embedded NIST FIPS-203 ML-KEM-768 + pinned X-Wing hybrid KEM (`mldsa-native` / `mlkem-native` vendored C99)
- Embedded NIST FIPS-204 ML-DSA-65 post-quantum signatures (`mldsa-native v2.1.0`)
- Hybrid PQC KEM/Sign envelopes, `sleep_ms`, and 12-tool MCP (`isurus_replay`, `isurus_trace_diff`)
- Strict JSON access/encoding helpers, CLI flag parsing, and UTC time builtins
- SHA-256 dependency checksums, Git dependencies, and incremental build cache

## v2.5.0
Completes the full `E228`–`E246` canonical error code registry (19/19 diagnostics) under `benthica/isurus`.
- First-class closures (`fn(params...) -> Ret [uses [...]] { body }`) with static capture safety (`E237_CLOSURE_CAPTURE_MOVE`, `E238_CLOSURE_NON_SEND_CAPTURE`, `E239_CLOSURE_CAP_ESCAPE`) and ISO C99 hoisting for non-capturing closures
- Static contract prover built on interval analysis (`E234_PRECONDITION_VIOLATED`, `E235_POSTCONDITION_VIOLATED`, `E236_CONTRADICTORY_PRE`)
- Cross-compile `--target <triple>` support in `isurus build` with target-OS link flags and cache key isolation
- Non-mutating lockfile verification (`isurus lock --check` / `--verify`) with `E240_PKG_FETCH_FAILED`, `E241_PKG_CHECKSUM_MISMATCH`, `E242_PKG_VERSION_CONFLICT`, and `E243_PKG_INVALID_LOCKFILE`
- `Crypto.HardwareKey` builtins and fail-closed guards (`E244_HWKEY_EXPORT_FORBIDDEN`, `E245_HWKEY_BACKEND_UNAVAILABLE`, `E246_HWKEY_RAW_ENV_ORIGIN`)

## v2.4.0
First official release under the **Isurus** name (renamed cleanly from Ur with zero fallback aliases: `isurus`, `isurus` CLI, `.isr`, `isurus.toml`, `isurus.lock`, `runtime/isurus_rt.h`, `dek1billiontoken/isurus`).
- Static traits & interfaces with zero-cost static dispatch (`E229_MISSING_TRAIT_IMPL`, `E230_TRAIT_SIG_MISMATCH`, `E231_DUPLICATE_TRAIT_IMPL`)
- Static interval analysis for compile-time division-by-zero and shift bounds (`E232_DIV_BY_ZERO`, `E233_SHIFT_OUT_OF_RANGE`)
- Cross-OS async I/O reactor (`epoll` on Linux, `kqueue` on macOS/FreeBSD, `WSAPoll` on Windows)
- Deep container RC hooks (retain-on-insert for nested `vec`/`map`), `ISURUS_CC_FLAGS`, and `asan-lsan` CI job
- Capability-preserving `Type::Fn` types and fail-closed `is_send_type`
- Strict stdlib parsers (`json_parse_i64`, `json_obj_get`, `csv_parse_field`, `toml_get`)
- `utf8_char_count`, linear-time Thompson NFA `regex_match`, and ISO-8601 time helpers

## v1.3.1
- An embedded C runtime for standalone installs
- Standalone `isurus --version` and support for `zig cc`
- [In-browser type and capability checker](./playground)

## v1.3.0
- Linux, macOS and Windows distributions

## v1.2.0
- Generic functions, floating-point math, spawn argument checks and HTTPS

## v1.1.0
- Command-line arguments, file operations, scoped policies and SARIF reports

## [v1.0.0](https://github.com/benthica/isurus/releases/tag/v1.0.0)
- Frozen `SPEC.md` 1.0 specification and compatibility guarantee for the `1.x` series
- Self-hosted Isurus CLI demo (`examples/isurus_healthcheck.isr`) with built-in unit tests and JSON HTTP health checking
- Expanded 10-task AI self-repair benchmark (`10/10` caught and repaired in 1 round, `213.7 ms` vs `rustc` `818.4 ms`)
- Automated cross-platform release binary workflow (`.github/workflows/release.yml` for Linux x86_64 and macOS arm64)

## [v0.9.0](https://github.com/benthica/isurus/releases/tag/v0.9.0)
- Scoped runtime capability policies (`allow_hosts`, `allow_paths` in `isurus.toml`)
- Deterministic lockfiles (`isurus lock` -> `isurus.lock`) with `[dep_caps]` supply-chain budgets (`E214_DEPENDENCY_CAP_EXCEEDED`)
- Zero-dependency built-in Language Server (`isurus lsp`) with live diagnostics and hover

## [v0.8.0](https://github.com/benthica/isurus/releases/tag/v0.8.0)
- Pure string and JSON stdlib (`str_len`, `str_concat`, `str_contains`, `str_trim`, `str_eq`, `i64_to_str`, `json_get`)
- Built-in unit test runner (`isurus test [--ai]`, `assert`/`assert_eq`/`assert_str_eq`) and 8th MCP tool (`isurus_test`)
- Capability-gated HTTP server (`Net.Listen` / `http_serve_once`)

## [v0.7.0](https://github.com/benthica/isurus/releases/tag/v0.7.0)
- Capability-gated `Net.Http` (`http_get`, `http_post` on a pure POSIX TCP HTTP/1.0 client) and `Proc` (`proc_run`, `proc_status`) stdlib
- Zero-dependency `isurus.toml` project manifest (`[package]`, `[policy]`, `[fuzz]`), `--manifest <path>`, auto-discovery, and `isurus init [dir]` (`E213_INVALID_MANIFEST`)
- Reproducible AI self-repair benchmark (`bench/self_repair_bench.py`) verified in GitHub Actions CI

## [v0.6.0](https://github.com/benthica/isurus/releases/tag/v0.6.0)
- Multi-file DAG module loader (`import <mod>`, `pub`-only exports, `E211_CIRCULAR_IMPORT`, `E212_IMPORT_NOT_FOUND`)
- Built-in `map[K, V]` with Perceus RC in-place reuse (`rc == 1`) and copy-on-write (`rc > 1`)

## [v0.5.0](https://github.com/benthica/isurus/releases/tag/v0.5.0)
- Compiler-enforced capability policies (`--allow`, `--deny`, `E210_POLICY_DENIED_CAPABILITY`)
- Semantic security diff (`isurus audit --diff [--ai]`)
- Contract-driven auto-fuzzer (`isurus fuzz`) and 7-tool `isurus mcp` server

## [v0.4.0](https://github.com/benthica/isurus/releases/tag/v0.4.0)
- Zero-dependency JSON-RPC 2.0 MCP stdio server (`isurus mcp`)
- Capability-gated stdlib (`fs_read`, `fs_write`, `env_get`, `clock_now_ms`)
- Structured concurrency `scope { spawn ... }` on POSIX threads (`E209_SPAWN_OUTSIDE_SCOPE`)

## [v0.3.0](https://github.com/benthica/isurus/releases/tag/v0.3.0)
- `opt[T]`, `res[T, E]`, and postfix `?` operator (`E208_INVALID_TRY_OP`)
- Perceus RC `vec[T]` with unique in-place reuse and copy-on-write
- Canonical formatter `isurus fmt [--check | --stdout]`

## [v0.2.0](https://github.com/benthica/isurus/releases/tag/v0.2.0)
- `struct` with field access, tagged `enum`, and exhaustive `match` (`E207_NON_EXHAUSTIVE_MATCH`)

## [v0.1.0](https://github.com/benthica/isurus/releases/tag/v0.1.0)
- Initial prototype Pure Rust compiler: lexer, parser, bidirectional type and capability checker, `pre`/`post` contracts, `isurus audit`, `--ai` JSON diagnostics, and ISO C99 backend
