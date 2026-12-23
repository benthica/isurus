# Changelog

All notable changes to `isurus` (`isurus`) are documented here.
For the full historical changelog across earlier releases, see [`docs/changelog.md`](docs/changelog.md).

## [v2.8.0] - 2026-12-23

Release notes: [`docs/RELEASE_NOTES_v2.8.0.md`](docs/RELEASE_NOTES_v2.8.0.md)

### Added (Wave 2 — PR #111, `68204bb`)
- **Signed package revocation (`isurus yank`)**: ML-DSA-65 signed, immutable sibling `<version>.yank` records bound to `record_sha256` and the original schema-2+ publisher key (`src/publish.rs`, `src/registry.rs`, `src/lockfile.rs`, `src/resolver.rs`).
- **Yanked lockfile warnings (`W252_PKG_YANKED`)**: `isurus audit` detects yanked dependencies in `isurus.lock` and emits SARIF `"level":"warning"` diagnostics (`src/audit.rs`).
- **Cache garbage collection (`isurus cache gc`)**: `--max-mb`, `--max-age-days`, `--dry-run`, `--manifest` with atomic `.gc.lock`, `.use-<pid>` lease markers, `.atime/` tracking, `*.isr_hash` sidecar protection, deterministic `(last_used_secs, fingerprint)` eviction, and stale marker reaping (`src/cache.rs`).
- **Backend routing (`isurus run --backend <auto|cranelift|c99>`)**: routes runs through `isurus-cranelift` when available with C99 fallback/enforcement and checks for C99-only flags (`--hardened`, `--target`, `--record`).
- **Target matrix builds (`isurus build --targets <a,b,c>`)**: builds multiple target triples and writes `SHA256SUMS` atomically (`src/main.rs`).
- **Stdlib encoders & route params**: `csv_encode_field`, `csv_encode_row`, `toml_encode_kv`, and `http_route_param` (`src/checker.rs`, `src/codegen_c.rs`, `runtime/isurus_rt.h`).

### Security & Hardening (Wave 2 — PR #111, `68204bb`)
- Added `isurus_path_has_parent_segment`, `isurus_http_path_has_traversal` (including percent-encoded traversal checks), strict UTF-8 decoding for route parameters, `ISURUS_HWKEY_STRICT_HW`, and overflow-checked `isurus_str_format_i64` in `runtime/isurus_rt.h`.

### Added & Fixed (PR #109, `493105b`)
- **Hardened C99 builds (`--hardened`)**: target/compiler-aware PIE, Full RELRO, NX stack, stack canary, `_FORTIFY_SOURCE=3` (`=2` fallback), CET/BTI, `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI (`ISURUS_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255_NATIVE_CC_UNSUPPORTED`).
- **Hybrid PQC signatures**: `Ed25519 + ML-DSA-65` (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `tests/hybrid_sig.rs`).
- **Unix `hwkey` probes**: `macos_keychain`, `tpm2_tss2`, and `secret_tool` probes with thread-local error buffers and fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE`.
- **Deception runtime**: SHA-256 PoW (`isurus_deception_pow_*`) and bounded tarpit helper; GCC 15 `-Werror=unterminated-string-initialization` fix for `isurus-pow-v1` tag.
- **FFI, TCC & YDIR v1**: scoped `FFI("<id>")` capability, `src/native_spec.rs` (`E254_INVALID_NATIVE_SPEC`), `CompilerKind::Tcc` (`src/cc.rs`), `src/codegen_ydir.rs`, and standalone `tools/isurus-cranelift/` with direct YDIR v1 evaluator (`--run`).
- **Language & compiler**: `\xNN` ASCII hex escapes (`E101_LEX_ERROR`), `continue`/`break` (`E252`/`E253`), arbitrary-depth RC-safe `Stmt::FieldAssign`, integer literal `match` patterns, `--debug` `#line` directives, and SIMD/string-replace optimizations.
- **Perceus RC & memory safety**: struct RC helpers (`isurus_struct_<Name>_inc/_dec`), Group-2 `isurus_rt.h` leak fixes, `isurus_str_own` wrappers at Isurus-facing boundaries, immortal static string RC elision, struct field collection handle write-back, and releasing owned temp `str` args in `print()`.
- **CLI/UX**: reject unknown flags in `emit-c` and top-level, clearer struct comma diagnostic, `vec.at` hint, and octal-escaping control bytes in `c_escape`.

## [v2.7.0]
- See [`docs/changelog.md#v270`](docs/changelog.md#v270) for v2.7.0 and earlier release history.
