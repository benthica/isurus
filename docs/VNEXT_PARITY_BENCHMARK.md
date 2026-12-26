# Isurus vNext Cross-Language Parity & Benchmark Report

Measured locally via `bench/compare_languages_suite.sh` on Linux x86_64 (`cc` GCC 12.2.0, zero external Rust crates, zero runtime dependencies).

## Measured Native `.isr` SaaS API (`examples/isurus_saas_api`)

| Metric | Isurus Native `.isr` (Measured) |
| :--- | :--- |
| Native binary size (`examples/isurus_saas_api`) | **81 KB** (`82,264` bytes) |
| End-to-end compile time (`.isr` -> C99 -> ELF) | **915 ms** |
| Cold-start + end-to-end execution | **2 ms** |
| Built-in unit tests (`isurus test`) | **4/4 PASS** |
| External runtime dependencies | **0** (libc + pthread only) |

## Feature & Footprint Comparison (Isurus vs. Go / Rust / Python / PHP)

| Dimension | Isurus (`.isr` + 54-module C99 SDK) | Go (net/http + Gin) | Rust (Tokio + Axum) | Python (FastAPI + Uvicorn) | PHP (Laravel + FrankenPHP) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Typical API binary / runtime footprint | **~81 KB** native `.isr` / ~1 MB RSS | ~10–18 MB binary / ~15 MB RSS | ~4–12 MB binary / ~5 MB RSS | ~50+ MB Python runtime / ~45 MB RSS | ~40+ MB PHP runtime / ~35 MB RSS |
| Cold start latency | **~2 ms** | ~5–15 ms | ~2–5 ms | ~150–400 ms | ~80–250 ms |
| Compile-time capability security (`uses [...]`) | **Built-in** | None | None | None | None |
| Formal contracts (`pre` / `post` / `invariant`) | **Built-in** | None | External crates | None | None |
| Error propagation (`?` + `.is_ok()` / `.unwrap_or()`) | **Built-in** | Explicit `if err != nil` | Built-in (`?`) | Exceptions | Exceptions |
| Built-in IDE LSP (`isurus lsp`) | **Hover + caps/contracts + def + symbols + completion** | `gopls` (mature) | `rust-analyzer` (mature) | `pyright` (mature) | `intelephense` (mature) |
| Parameterized SQL builder (`packages/isurus_orm`) | **Built-in zero-cap `$1` builder + SQLi allowlist** | `sqlx` / `GORM` | `sqlx` / `Diesel` | `SQLAlchemy` | `Eloquent` |

## Reproducing Locally (Zero CI)

```sh
cargo build
ISURUS_BIN=./target/debug/isurus ./bench/compare_languages_suite.sh
```
