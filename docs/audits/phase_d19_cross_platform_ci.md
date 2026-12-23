# Cross-Platform CI Parity Audit & Minimal Plan (Phase D #19)

- **Repo (read-only):** `/tmp/isurus_320`
- **Primary file audited:** `.github/workflows/ci.yml` (256 lines)
- **Related files inspected:** `ROADMAP.md` (lines 602–633), `packages/ffi_sqlite/verify.sh` (61 lines), `packages/ffi_sqlite/isurus.toml`, `packages/ffi_sqlite/isurus_sqlite3_shim.c`, `packages/ffi_postgres/verify.sh` (65 lines), `packages/ffi_postgres/isurus.toml`, `packages/ffi_postgres/isurus_pq_shim.c`, `src/line_map.rs` (lines 425–601), `runtime/isurus_rt.h` (lines 5308–5534), `tests/integration.rs:2802`, `tests/track2_generics_reactor.rs:313`
- **Security invariant:** Preserve workflow-level `permissions: contents: read` (`.github/workflows/ci.yml:9-10`).

---

## 1. Current `.github/workflows/ci.yml` Matrix & OS Guard Inventory

| Job | Lines | `runs-on` | Timeout | OS Guards / Scope |
|---|---|---|---|---|
| `build-and-test` | 17–136 | Matrix: `ubuntu-latest` (12m), `macos-15-intel` (20m), `windows-latest` (18m) | per matrix | Lines 44, 132, 135 use `if: matrix.os == 'ubuntu-latest'` |
| `asan-ubsan-lsan` | 138–198 | `ubuntu-latest` only | 12m | No macOS/Windows matrix |
| `db-integration` | 200–255 | `ubuntu-latest` only | 8m | No macOS/Windows matrix; uses Linux Docker `services: postgres:16-alpine` (lines 203–216) |

Note: `runner.os` is currently used only in cache keys (`.github/workflows/ci.yml:40,42,155,157`), not in any `if:` condition. All conditional OS skips in `ci.yml` use `matrix.os == 'ubuntu-latest'`.

---

## 2. Exact Line-by-Line Parity Gaps

### A. `.github/workflows/ci.yml`

| Lines | Step / Block | Current Behavior | Parity Gap (macOS / Windows) |
|---|---|---|---|
| 9–10 | `permissions: contents: read` | Least-privilege read-only token | Compliant — must be preserved unchanged in all edits. |
| 20–27 | `build-and-test` matrix | `ubuntu-latest`, `macos-15-intel`, `windows-latest` | No `arm64` macOS runner noted (`macos-15-intel` only); otherwise all 3 OS families present. |
| 43–45 | `Install z3 (Linux)` | `if: matrix.os == 'ubuntu-latest'` runs `sudo apt-get install -y z3 libsqlite3-dev libpq-dev` | macOS and Windows do not install `z3`, `sqlite3` dev headers, or `libpq` dev headers. |
| 50 | `Run integration test suite` | `cargo test --release --locked -- --nocapture` on all 3 OSes | Runs reactor tests (`v24_async_io_reactor`, `reactor_nonblocking_http_and_tarpit_drip_concurrently`), **but** silently skips `line_map::tests::e2e_dwarf_line_mapping_contains_isr_filename` on macOS/Windows due to `#[cfg(target_os = "linux")]` (`src/line_map.rs:518`). |
| 124–125 | `ffi_sqlite` & `ffi_postgres` `verify.sh` | Runs `sh verify.sh` on all 3 OSes | Static `check`/`audit`/`audit --ai` run everywhere, **but** runtime header/lib probes inside `verify.sh` are Linux-only (hardcoded `/usr/include/...` and `ldconfig -p` looking for `.so`). macOS/Windows silently print `SKIP:` and exit 0. |
| 126–130 | Z3 proofs (`contracts.isr`, `loop_invariant_proof.isr`) | Guarded by `if command -v z3 >/dev/null 2>&1` | Silently skipped on macOS and Windows because line 44 only installs `z3` on `ubuntu-latest`. |
| 131–133 | `Run v3.1 Performance Benchmark (Linux)` | `if: matrix.os == 'ubuntu-latest'` | Linux-only by design (acceptable to keep Linux-only for stable perf baselines). |
| 134–136 | `Test package dry-run (Linux)` | `if: matrix.os == 'ubuntu-latest'` | Linux-only by design (`cargo publish --locked --dry-run` is platform-independent packaging validation). |
| 138–198 | `asan-ubsan-lsan` | `runs-on: ubuntu-latest` | `test_rt_safety.c`, `test_str_len_safety.c`, `bench/test_simd_adv.c`, and CycloneDX SBOM smoke test (`tools/gen_sbom.py`) do not run on macOS or Windows. |
| 200–255 | `db-integration` | `runs-on: ubuntu-latest` | Entire job is Linux-only. Neither `ffi_sqlite` nor `ffi_postgres` C shims or E2E tests are compiled or executed on macOS or Windows. |
| 203–216 | `services.postgres` | `postgres:16-alpine` container | GitHub-hosted macOS and Windows runners do not support Linux Docker `services:` containers directly. |
| 220–221 | `Install SQLite and PostgreSQL dev libraries` | `sudo apt-get install -y libsqlite3-dev libpq-dev postgresql-client sqlite3` | Linux-only package manager command. |
| 230–234 | Live CLI smoke test (`sqlite3`, `psql`) | Uses `/tmp/isurus_ci.db` and `127.0.0.1:5432` | Linux-only (`$ISURUS_BIN` lacks `.exe` handling, `/tmp` assumes POSIX path). |
| 244 | SQLite C shim compile/link | `cc -std=c99 -O2 -fPIC -shared ... -lsqlite3 -o /tmp/libisurus_sqlite3_shim.so` | Hardcoded `-fPIC` and `.so` extension; macOS uses `.dylib`, Windows uses `.dll` (and MSVC/MinGW flags). |
| 246 | PostgreSQL C shim compile/link | `cc ... -I/usr/include/postgresql ... -lpq -o /tmp/libisurus_pq_shim.so` | Hardcoded `/usr/include/postgresql` and `.so` extension. |
| 248–255 | E2E build & run (`test_sqlite_e2e.isr`, `test_postgres_e2e.isr`) | Outputs `/tmp/test_sqlite_e2e` and `/tmp/test_postgres_e2e` | Not executed on macOS or Windows. |

### B. Focus-Area Code Parity Findings

1. **`ffi_sqlite` (`packages/ffi_sqlite/`)**
   - `verify.sh:47-58` checks only `/usr/include/sqlite3.h` and `ldconfig -p | grep 'libsqlite3\.so'`. On macOS, SQLite headers/libs ship with the SDK or Homebrew (`$(brew --prefix sqlite)/include`). On Windows, `sqlite3.h` / `sqlite3.dll` come from `vcpkg` or MSYS2/Chocolatey.
   - `isurus_sqlite3_shim.c` uses strict ISO C99 (`<limits.h>`, `<stdint.h>`, `<string.h>`, `<sqlite3.h>`) with no POSIX-only headers, so it is portable once include/link flags are parameterized.

2. **`ffi_postgres` (`packages/ffi_postgres/`)**
   - `verify.sh:51-62` checks only `/usr/include/postgresql/libpq-fe.h` and `ldconfig -p | grep 'libpq\.so'`.
   - `ci.yml:246` hardcodes `-I/usr/include/postgresql` and `-o /tmp/libisurus_pq_shim.so`. On macOS (`brew install libpq`), headers are at `$(brew --prefix libpq)/include` and libs at `$(brew --prefix libpq)/lib` (keg-only). On Windows, `libpq` is installed via `vcpkg` or PostgreSQL installer / Chocolatey.
   - `isurus_pq_shim.c` uses standard C headers (`<ctype.h>`, `<inttypes.h>`, `<limits.h>`, `<stdint.h>`, `<stdio.h>`, `<stdlib.h>`, `<libpq-fe.h>`) — portable once include/link flags are parameterized.

3. **Reactor (`runtime/isurus_rt.h`, `tests/`)**
   - `runtime/isurus_rt.h` implements all three OS backends:
     - Windows `WSAPoll` (lines 5380, 5398)
     - Linux `epoll` (lines 5420–5450)
     - macOS/BSD `kqueue` (line 5468)
   - `tests/integration.rs:2802` (`v24_async_io_reactor`) and `tests/track2_generics_reactor.rs:313` (`reactor_nonblocking_http_and_tarpit_drip_concurrently`) have **no** `#[cfg(target_os = ...)]` exclusions, so they already execute on all 3 matrix OSes during `cargo test --release --locked` (`ci.yml:50`).
   - **Gap:** `ci.yml` has no explicit reactor-only smoke/assertion step verifying that `kqueue` (macOS) and `WSAPoll` (Windows) are actually compiled and exercised (rather than falling through to the stub at `runtime/isurus_rt.h:5534`), and sanitizer/strict-warning coverage (`-Wall -Wextra -Werror`) only runs on Linux (`asan-ubsan-lsan`).

4. **Line Maps (`src/line_map.rs`)**
   - `src/line_map.rs:435, 437, 518` gates `e2e_dwarf_line_mapping_contains_isr_filename` with `#[cfg(target_os = "linux")]` and invokes `readelf --debug-dump=decodedline` (with `strings` fallback).
   - **Gap:** On macOS and Windows, only pure unit tests execute; end-to-end debug-line emission (`--debug` / `-g` / `/Zi`) is **never** verified in CI on macOS (dSYM / `dwarfdump`) or Windows (PDB / `llvm-pdbutil` or `dumpbin`).

---

## 3. Prioritized Minimal Enablement Plan (Preserving `permissions: contents: read`)

Keep top-level `permissions: contents: read` unchanged. All changes below are additive/minimal.

### P1 — High Value, Lowest Effort (Zero Infra Risk)
1. **Cross-platform `ffi_sqlite` C shim + E2E test in `db-integration` (macOS + Windows):**
   - Add a `sqlite-ffi-parity` matrix job (`ubuntu-latest`, `macos-15-intel`, `windows-latest`) — no Docker `services:` needed because SQLite is embedded/file-based.
   - Install/locate `sqlite3`:
     - Linux: `sudo apt-get install -y libsqlite3-dev sqlite3`
     - macOS: `brew install sqlite` (export `SQLITE_INC="$(brew --prefix sqlite)/include"`, `SQLITE_LIB="$(brew --prefix sqlite)/lib"`)
     - Windows: `vcpkg install sqlite3:x64-windows` (or MSYS2 `pacman -S mingw-w64-x86_64-sqlite3`) and compile shim to `.dll` without `-fPIC`.
   - Build & execute `packages/ffi_sqlite/test_sqlite_e2e.isr` on all 3 OSes using `$ISURUS_BIN` (handling `.exe`).
2. **Make `verify.sh` header/lib detection OS-aware:**
   - Update `packages/ffi_sqlite/verify.sh:47-58` and `packages/ffi_postgres/verify.sh:51-62` to check `uname -s` / Homebrew prefixes (`brew --prefix`) / `pkg-config` / `.dylib` / `.dll` in addition to `/usr/include` and `ldconfig -p`.
   - Emit an explicit warning/annotation (or strict mode via env var `ISURUS_STRICT_VERIFY=1` in CI) so CI fails instead of silently printing `SKIP:`.

### P2 — Medium Effort (`ffi_postgres` & Line Maps)
3. **Cross-platform `ffi_postgres` shim compile + live E2E:**
   - **Step 3a (Immediate, no DB service needed):** Compile/link `packages/ffi_postgres/isurus_pq_shim.c` against `libpq` on `macos-15-intel` (`brew install libpq`, `-I$(brew --prefix libpq)/include -L$(brew --prefix libpq)/lib -lpq`, `.dylib`) and `windows-latest` (`vcpkg`/Postgres installer, `.dll`).
   - **Step 3b (Live Postgres E2E on macOS/Windows):** Run PostgreSQL natively via `brew services start postgresql@16` on macOS and `choco install postgresql` / bundled service on Windows (since GitHub-hosted macOS/Windows runners lack Linux Docker `services:` containers), then execute `packages/ffi_postgres/test_postgres_e2e.isr`.
4. **Cross-platform line-map E2E verification:**
   - In `src/line_map.rs`, add `#[cfg(target_os = "macos")]` test using `cc -g` + `dwarfdump --debug-line` (checks `isurus_dwarf_probe.isr` in dSYM/object debug info).
   - Add `#[cfg(target_os = "windows")]` test using `clang`/`cc -g` + `llvm-pdbutil` or MSVC `cl /Zi` + `dumpbin` / symbol check (or assert `--debug` build emits `#line` directives in generated C via compiler flag check on Windows if PDB tooling is absent).
   - Add an explicit step in `ci.yml` `build-and-test` to run `cargo test --release --locked --lib line_map -- --nocapture` so failures surface clearly per OS.

### P3 — Hardening & Signal Quality
5. **Explicit reactor backend verification on macOS/Windows:**
   - Add a lightweight step in `build-and-test` (or expand `v24_async_io_reactor`) running `cargo test --release --locked --test integration v24_async_io_reactor -- --nocapture` and `cargo test --release --locked --test track2_generics_reactor reactor_nonblocking_http_and_tarpit_drip_concurrently -- --nocapture` to guarantee `kqueue` (macOS) and `WSAPoll` (Windows) are explicitly tested and never fall back to the stub returning `-1`.
6. **Optional cross-platform runtime safety & Z3 parity:**
   - Install `z3` on macOS (`brew install z3`) and Windows (`choco install z3`) in `build-and-test` (line 44) so Z3 proof checks (lines 126–130) run on all 3 OSes instead of silently skipping.
   - Run `tests/test_rt_safety.c` and `tests/test_str_len_safety.c` on `macos-15-intel` with `-Wall -Wextra -Werror` (ASan/UBSan available via Apple Clang; LSan is Linux-only).
   - Keep `bench/bench_v31_perf.py` (line 132) and `cargo publish --locked --dry-run` (line 135) on `ubuntu-latest` only.

---

## 4. Suggested Minimal `.github/workflows/ci.yml` Diff Shape

- Preserve `permissions: contents: read` at lines 9–10.
- Keep existing `build-and-test` (lines 17–136), adding explicit `line_map` and `reactor` test filter invocations (or keeping them inside `cargo test` once `#[cfg(target_os = "macos"/"windows")]` tests are added to `src/line_map.rs`).
- Replace single-OS `db-integration` (lines 200–255) with:
  - `db-sqlite-parity`: matrix `[ubuntu-latest, macos-15-intel, windows-latest]` compiling/linking `isurus_sqlite3_shim.c` (`.so`/`.dylib`/`.dll`) and running `test_sqlite_e2e.isr`.
  - `db-postgres-linux`: keep existing `postgres:16-alpine` `services:` job on `ubuntu-latest`.
  - `db-postgres-shim-parity`: matrix `[macos-15-intel, windows-latest]` installing `libpq`, compiling/linking `isurus_pq_shim.c` (`.dylib`/`.dll`), and optionally starting native Postgres for `test_postgres_e2e.isr`.

---

## UNVERIFIED / GAPS
- Did not execute CI workflows or test `brew`/`vcpkg`/`choco` package installations on live macOS/Windows runners (repo is read-only and environment is Linux).
- Did not verify whether `llvm-pdbutil` or `dwarfdump` are preinstalled on GitHub-hosted `windows-latest` / `macos-15-intel` images.
- `packages/ffi_sqlite/isurus_sqlite3_shim.c` and `packages/ffi_postgres/isurus_pq_shim.c` were inspected for headers and portability, not compiled on macOS/Windows.
