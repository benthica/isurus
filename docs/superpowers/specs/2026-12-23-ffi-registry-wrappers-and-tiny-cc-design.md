# Capability-Gated C99 FFI Registry Wrappers & Tiny C Toolchain Integration

Date: 2026-12-23
Status: Proposed
Target path: `docs/superpowers/specs/2026-12-23-ffi-registry-wrappers-and-tiny-cc-design.md`

## Outcome

A Isurus project can install curated, ML-DSA-65-signed C99 wrapper packages from `__ORG_ISURUSNA__/registry` (`sqlite`, `tls`, `http2`, `zstd`, `blas`) under explicit `FFI("<lib>")` capability scopes, lock their source and native link metadata in `isurus.lock` with SHA-256 verification, and compile offline via `isurus build` / `isurus run`. Optionally, `setup-isurus` can provision a SHA-256-verified prebuilt tiny C toolchain (`zig` / `tcc`).

## Scoped `FFI("<id>")` Enforcement

- Standardize static string-literal scopes: `FFI("sqlite3")`, `FFI("tls")`, `FFI("http2")`, `FFI("zstd")`, `FFI("blas")`.
- Reuse `split_cap()` in `src/policy.rs` (`E210_POLICY_DENIED_CAPABILITY`) and `src/lockfile.rs` (`E214_DEPENDENCY_CAP_EXCEEDED`).
- Keep unscoped `uses [FFI]` backward-compatible; require scoped `FFI("<id>")` on registry wrapper packages.
- Preserve lure isolation (`E226_FORBIDDEN_LURE_CAPABILITY`).

## Native Binding Schema (`[native]`, registry `schema = 3`)

- Wrapper `isurus.toml` and `isurus.lock` carry optional `native_id`, `native_mode` (`vendored_c99` | `system_lib`), `native_sources`, `native_include_dirs`, `native_defines`, `native_link_libs`, `native_min_cc` (`tcc` | `zig` | `any`).
- Validate relative paths (`E243_PKG_INVALID_LOCKFILE`) and strict regex allowlists on `defines` / `link_libs` (reject arbitrary compiler/linker flags with `E254_INVALID_NATIVE_SPEC`).
- Cache compiled `.o`/`.obj` under `.isr/build/native/<pkg>-<ver>-<checksum8>-<target>/`.

## Initial Curated Wrappers

| Package | `ffi_cap` | Key Hardening Rules | Secondary Caps |
| :--- | :--- | :--- | :--- |
| `sqlite` | `FFI("sqlite3")` | `SQLITE_OMIT_LOAD_EXTENSION=1`, `SQLITE_DQS=0`, parameterized queries | `FS.Read`, `FS.Write` |
| `tls` | `FFI("tls")` | Cert verification on by default, keys typed `secret[bytes[N]]` | `Net.Outbound` |
| `http2` | `FFI("http2")` | Max header list size, max streams, frame caps | `Net.Outbound` |
| `zstd` | `FFI("zstd")` | Mandatory max decompressed output cap (zip-bomb guard) | *(none)* |
| `blas` | `FFI("blas")` | Bounds-check matrix dims before C call; pure-C99 fallback kernel | *(none)* |

## Optional Tiny C Toolchain in `setup-isurus`

- Add inputs `cc: none | auto | zig | tcc` (default `none`) and pinned `cc-version`, outputs `cc-path` and `cc-kind`.
- Fail closed on SHA-256 verification mismatch; export `CC=<cc-path>` when installed.
- Add `CompilerKind::Tcc` in `src/cc.rs` (after `zig` in detection order) and reject `tcc` on `native_min_cc = "zig"` wrappers with `E255_NATIVE_CC_UNSUPPORTED`.

## New Diagnostics (renumbered to avoid `E252`/`E253` loop codes)

- `E254_INVALID_NATIVE_SPEC`: malformed or disallowed `[native]` field.
- `E255_NATIVE_CC_UNSUPPORTED`: active C compiler cannot satisfy `native_min_cc`.
