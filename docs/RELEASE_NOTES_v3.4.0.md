# Isurus v3.4.0 Release Notes

- **Release Tag:** `v3.4.0`
- **Date:** 2026-12-27
- **Compiler Invariant:** Zero external Rust crates (`Cargo.toml` `[dependencies]` empty), strict ISO C99

## Highlights

### Cross-OS Kernel Capability Sandbox (PRs #215, #217, #218, #219)
- Added `runtime/isurus_os_sandbox.h` (strict ISO C99, zero external deps, all `static inline`) and wired `--os-sandbox`, `--os-sandbox-strict`, `--sandbox-ro <path>`, and `--sandbox-rw <path>` into `isurus build`, `isurus run`, and `isurus emit-c`.
- **Linux (x86_64 / AArch64)**: `prctl(PR_SET_NO_NEW_PRIVS)` + `seccomp-bpf` automatically derived from `fn main() uses [...]` (`FFI` alone does not grant `Net` or `Proc`) + Linux 5.13+ Landlock LSM filesystem allowlists (`--sandbox-ro` / `--sandbox-rw`).
- **macOS & Windows**: Native Seatbelt (`sandbox_init_with_parameters`) and Windows Job Object / process restriction enforcement.
- See [`docs/OS_SANDBOX.md`](OS_SANDBOX.md).

### Compile-Time Declarative & Cross-Module Hygienic Macros (PRs #218, #221)
- Added zero-dependency token-stream macro expansion (`src/macro_expand.rs`) supporting fixed parameters (`macro name!($a, $b) { ... }`), variadic repetition (`macro sum!($($x),*) { (0 $(+ $x)*) }`), top-level item generation (`struct`/`fn`/`#[derive(...)]`), expressions, statements, recursion depth guard (`E105_MACRO_DEPTH`), and arity diagnostics (`E105_MACRO_ERROR`).
- Added cross-module `pub macro` exports via `import` and automatic hygiene for macro-local bindings.
- See [`docs/MACROS.md`](MACROS.md).

### Expanded `#[derive(...)]` (PR #217)
- Added compile-time `#[derive(Default)]` (`T_default() -> T`), `#[derive(Hash)]` (`T_hash(v: T) -> u64`, FNV-1a 64-bit with `-0.0` normalization and order-independent map hashing), and `#[derive(Ord)]` (`T_cmp(a: T, b: T) -> i64`, lexicographical, works directly with `vec.sort_by(...)`) for both structs and enums, bringing total built-in derives to 8 (`Json, Eq, Clone, Debug, Default, Hash, Ord, Row`).

### Standard Packages & Production Readiness (PRs #216, #220, #222)
- Promoted **16 core service packages** to `stable` and added `cli_args` (`26 stable, 87 experimental; 18 runtime/product surfaces`, verified by `scripts/check_package_tiers.py`).
- Added a full production service template (`examples/production_service/`) and a 24-hour soak test harness.
- Updated cross-language benchmarks (`bench/cross_lang_bench.py`) so C, C++, Go, Rust, and Isurus compare equal work.

## Prebuilt Release Assets
- `isurus-linux-x86_64.tar.gz`, `isurus-linux-arm64.tar.gz`
- `isurus-macos-arm64.tar.gz`, `isurus-macos-x86_64.tar.gz`
- `isurus-windows-x86_64.zip`
- `isurus-lang-3.4.0.vsix` + `isurus-lang-3.4.0.vsix.sha256`
- `SHA256SUMS`
