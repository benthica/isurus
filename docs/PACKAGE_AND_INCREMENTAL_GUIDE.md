# Package Management & Incremental Compilation Guide

Isurus ships a zero-dependency package manager (`isurus add`, `isurus remove`, `isurus lock`, `--locked`) and a content-addressed SHA-256 incremental build cache.

## Package Management

### Adding Dependencies
- Local path package (auto-resolves `entry` from `<dir>/isurus.toml` or `lib.isr` / `src/lib.isr` / `src/main.isr`):
  ```bash
  isurus add mathlib --path ../mathlib
  ```
- Versioned dependency shorthand:
  ```bash
  isurus add isurus_http_resilient@^1.0.0
  ```

Both forms update `[dependencies]` in `isurus.toml` and automatically refresh `isurus.lock` with deterministic SHA-256 tree checksums covering all `.isr` files and the dependency's `isurus.toml`.

### Locked Builds & Integrity Checks
Pass `--locked` to `isurus check` or `isurus build` in CI or production environments:
```bash
isurus check --locked src/main.isr
isurus build --locked src/main.isr -o app
```
If `isurus.lock` is missing, out of sync, or any locked dependency file has been tampered with, Isurus fails immediately with `E243_PKG_INVALID_LOCKFILE`.

### Removing Dependencies
```bash
isurus remove mathlib
```
Removes the dependency from `isurus.toml` and prunes its entry from `isurus.lock`.

## Incremental Compilation Cache

`isurus build` computes a deterministic SHA-256 fingerprint across:
- Every `.isr` source file in the module graph and local path dependencies
- `isurus.toml` and `isurus.lock` (when present)
- Target/optimization flags
- Compiler binary version, size, and mtime

On a **cache hit**, Isurus materializes the cached native binary directly from `.isr/cache/` before parsing, type-checking, C codegen, or `cc` invocation (measured ~39x faster on local builds: `86.7 ms` cold → `2.2 ms` cached).

Any change to an imported module, path dependency, or `isurus.toml` invalidates the fingerprint automatically. Pass `--no-cache` to force a clean rebuild:
```bash
isurus build --no-cache src/main.isr -o app
```
