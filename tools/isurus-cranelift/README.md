# `isurus-cranelift` (Standalone Dev Companion)

Optional out-of-process fast dev backend for Isurus that consumes **YDIR v1** JSON emitted by core `src/codegen_ydir.rs`.

## Zero-Dependency Boundary

- This crate is **standalone** (`tools/isurus-cranelift/Cargo.toml`).
- Do **not** add `[workspace]` or `cranelift-*` dependencies to the root `Cargo.toml`.
- Core `isurus` discovers this binary via `ISURUS_CRANELIFT`, as a sibling of `current_exe()`, or on `PATH`.

## Schema Alignment (`ydir_version`)

Matches `src/codegen_ydir.rs`:
- Top-level field is `ydir_version` (integer `1`), **not** `version`.
- Top-level object: `{ "ydir_version": 1, "module": "<name>", "functions": [...] }`.
- Supported scalar types: `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `bool`, `str`, `unit`.
- Float literals are encoded as JSON strings (e.g. `"3.14"`).
- Supported statement `op` values: `let`, `assign`, `if`, `while`, `continue`, `break`, `return`, `expr`.
- Supported expression `kind` values: `int`, `uint`, `float`, `bool`, `str`, `ident`, `unary`, `binary`, `call`.

## Fallback Protocol

Pass a YDIR JSON file path as the first argument, or pipe JSON on stdin (`-` or no arg):

```sh
cargo run --manifest-path tools/isurus-cranelift/Cargo.toml -- path/to/module.ydir.json
```

Exit codes:
- `0`: YDIR v1 validated (`--run` executes via live Cranelift JIT, falling back to the YDIR evaluator when JIT lowering is unsupported).
- `75`: Unsupported construct, `ydir_version != 1`, invalid JSON, `uses [FFI]`, or non-scalar type (signals core `isurus` to fall back to the C99 backend).
- `1`: I/O error reading input.

## Live JIT Lowering (Experimental Tier 3)

`--run` lowers YDIR v1 to native code via `cranelift-jit` / `cranelift-frontend`
(`src/jit.rs`), importing runtime helpers from `src/rt.rs` for `vec`/`map`/`str`
and I/O. Unsupported constructs fall back to the YDIR evaluator or signal exit
`75` so core `isurus` uses the authoritative C99 backend.

The root `Cargo.toml` keeps `[dependencies]` empty (zero external Rust crates);
all `cranelift-*` dependencies stay confined to this standalone companion crate.

## Build & Test

```sh
cargo test --manifest-path tools/isurus-cranelift/Cargo.toml
cargo build --release --manifest-path tools/isurus-cranelift/Cargo.toml
```
