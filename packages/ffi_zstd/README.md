# `ffi_zstd` — Curated Zstd FFI Wrapper

Capability-gated Isurus wrapper for Zstandard compression using scoped `FFI("zstd")`.

## Capabilities

- Primary: `FFI("zstd")`
- Secondary: *(none)*

## Hardening Rules

- Linear contexts: `ZstdCCtx` and `ZstdDCtx` are `linear struct` types that must be freed.
- Zip-bomb guard: `zstd_decompress_guarded` requires an explicit positive `max_output_bytes` cap (`pre max_output_bytes > 0`).
- Validated compression level: `zstd_compress` requires `level` in `1..=22`.

## Policy Example

```toml
[policy]
allow = ["FFI(\"zstd\")"]
allow_ffi = ["zstd"]
```
