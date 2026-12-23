# Isurus v2.8.0 Release Notes

- **Version:** `2.8.0` (`isurus` crate)
- **Previous release:** `v2.7.0`
- **Included milestones:** PR `#109` (`493105b`) + Wave 2 PR `#111` (`68204bb`)

---

## Highlights

### 1. Wave 2 — Hardening, Tooling & Signed Revocation (PR `#111`, `68204bb`)
- **Signed package yank (`isurus yank`):**
  - Creates immutable, ML-DSA-65 signed sibling `<version>.yank` revocation records bound to the target package's LF-normalized `record_sha256` and original schema-2+ publisher key (`src/publish.rs`, `src/registry.rs`, `src/lockfile.rs`, `src/resolver.rs`).
  - Refuses unsigned schema-1 targets, mismatched keys, tampered hashes, and overwrites.
- **Audit warning for yanked lockfile deps (`W252_PKG_YANKED`):**
  - `isurus audit` inspects `isurus.lock` against cached registry records and emits `W252_PKG_YANKED` warnings.
  - SARIF output now emits `"level":"warning"` for `W*` codes instead of `"level":"error"` (`src/audit.rs`).
- **Deterministic cache GC (`isurus cache gc`):**
  - Supports `--manifest`, `--max-mb`, `--max-age-days`, and `--dry-run` (`src/cache.rs`).
  - Uses atomic `.gc.lock` (stale threshold 3600s), `.use-<pid>` lease markers, `.atime/` last-used tracking, `*.isr_hash` sidecar protection, atomic tombstone unlink, and deterministic `(last_used_secs, fingerprint)` eviction.
- **Execution backend routing (`isurus run --backend <auto|cranelift|c99>`):**
  - Discovers `isurus-cranelift` automatically with fallback/error handling and guards C99-only flags (`--hardened`, `--target`, `--record`).
- **Target matrix builds (`isurus build --targets <a,b,c>`):**
  - Builds multiple target triples and writes `SHA256SUMS` atomically (`src/main.rs`).
- **Stdlib encoders & runtime hardening (`runtime/isurus_rt.h`, `src/checker.rs`, `src/codegen_c.rs`):**
  - Added `csv_encode_field`, `csv_encode_row`, `toml_encode_kv`, and `http_route_param`.
  - Added path traversal guards (`isurus_path_has_parent_segment`, `isurus_http_path_has_traversal`), strict UTF-8 decoding in HTTP route params, `ISURUS_HWKEY_STRICT_HW`, and overflow-checked `isurus_str_format_i64`.

### 2. Mega Milestone Batch (PR `#109`, `493105b`)
- **Hardened C99 compilation (`--hardened`):** Target/compiler-aware PIE, Full RELRO, NX stack, stack canary, `_FORTIFY_SOURCE=3` (`=2` fallback), CET/BTI, `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI (`ISURUS_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255_NATIVE_CC_UNSUPPORTED`).
- **Hybrid PQC signatures:** `Ed25519 + ML-DSA-65` (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `tests/hybrid_sig.rs`).
- **Unix `hwkey` probes:** `macos_keychain`, `tpm2_tss2`, and `secret_tool` probes with thread-local error buffer and fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE`.
- **Deception runtime:** SHA-256 PoW (`isurus_deception_pow_difficulty`, `isurus_deception_pow_issue`, `isurus_deception_pow_verify_sha256`), bounded tarpit helper, and GCC 15 byte-array initializer fix for `isurus-pow-v1`.
- **FFI, TCC & YDIR v1:** Scoped `FFI("<id>")` capability, `src/native_spec.rs` (`E254_INVALID_NATIVE_SPEC`), `CompilerKind::Tcc` (`src/cc.rs`), `src/codegen_ydir.rs`, and standalone `tools/isurus-cranelift/` with direct YDIR v1 evaluator (`--run`).
- **Language & compiler:** `\xNN` ASCII hex escapes (`E101_LEX_ERROR`), `continue`/`break` (`E252`/`E253`), arbitrary-depth RC-safe `Stmt::FieldAssign`, integer literal `match` patterns, `--debug` `#line` directives, and SIMD/string-replace optimizations.
- **Perceus RC & correctness:** Struct RC helpers (`isurus_struct_<Name>_inc/_dec`), Group-2 `isurus_rt.h` leak fixes, `isurus_str_own` wrappers at Isurus-facing boundaries, immortal static string RC elision, struct field collection write-back, and releasing owned temp `str` arguments passed to `print()`.
- **CLI & diagnostics UX:** Unknown flag rejection in `emit-c` and top-level, clearer struct comma diagnostic, `vec.at` hint, and octal-escaping control bytes in `c_escape`.

---

## Downstream Sync Notes

After tagging and publishing `v2.8.0` on `__ORG_ISURUSNA__/isurus`:

1. **`homebrew-tap`** — Update the `isurus` formula URL and SHA-256 checksums for `v2.8.0` release archives (macOS/Linux).
2. **`setup-isurus`** — Update default/pinned installer version checks and SHA-256 manifests for `v2.8.0` (`install.sh`, `install.ps1`, GitHub Action metadata).
3. **`.github`** — Update `.github/workflows/winget.yml` (currently references `packaging/winget/2.7.0` and checks `'isurus 2.7.0'`) and add `packaging/winget/2.8.0/` manifests once release zip checksums are published; sync org profile README if it pins `v2.7.0`.
4. **`sonar#7`** — Sync Sonar against `isurus v2.8.0` (CLI flags `--backend`, `--targets`, `isurus cache gc`, `isurus yank`, and `W252_PKG_YANKED` SARIF warning handling).

---

## Verification

- Verify with `cargo test --quiet` (zero warnings) before tagging `v2.8.0`.
- Note: Other versioned docs/packaging paths (`packaging/winget/2.7.0/`, `.github/workflows/winget.yml`, `editors/vscode/package.json`, `.agents/plugins/isurus-plugin.json`, `docs/index.md`, `docs/th/*`, `docs/zh/*`, `playground/README.md`) should be bumped in the release-cut PR once `v2.8.0` release artifacts/hashes are available.
