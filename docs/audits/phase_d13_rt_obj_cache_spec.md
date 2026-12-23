# Isurus Precompiled `isurus_rt` Static Object Cache Spec (Phase D #13, Opt #2)

**Repo inspected (read-only):** `/tmp/isurus_320` (`HEAD ef4b624`, Wave N merged)  
**Source audit:** `docs/audits/phase_d13_compile_latency.md`  
**Status:** Design specification + untested prototype patch (`o06_cache_prototype.patch`)

---

## 0. Current Baseline Delta vs. Original Audit (`ef4b624`)

Before designing Optimization #2, note two changes already landed after `docs/audits/phase_d13_compile_latency.md` was written:

1. **Optimization #1 (stdlib wrapper gating) is partially/mostly merged** in `2f4ea86` (Wave M). `src/codegen_c.rs:78, 412, 904-1071, 1799-1801` now buffers `pending_stdlib_wrappers` instead of emitting them unconditionally.
2. **Default dev optimization changed from `-O2` to `-O1`** in `ef4b624` (Wave N) at `src/main.rs:229`:
   ```rust
   let opt = if debug { cc::OptLevel::Debug } else if hardened { cc::OptLevel::Hardened } else if release { cc::OptLevel::Release } else { cc::OptLevel::O1 };
   ```
   (Note: `src/fuzz.rs:231`, `src/mcp.rs:452`, and `src/mldsa_host.rs:187` still pass `OptLevel::O2`; `src/tester.rs:139` and `src/main.rs:1222` pass `OptLevel::O1`.)
3. **Redundant `<cc> --version` probe remains** in `src/cc.rs`:
   - `detect_compiler()` (`src/cc.rs:533-556`) calls `probe_compiler(cand)` (`src/cc.rs:523-529`), which spawns `<cc> --version`.
   - `compile_c_target()` (`src/cc.rs:567-745`) calls `probe_compiler_info(&compiler)` (`src/cc.rs:609`, defined at `src/cc.rs:363-394`) for `OptLevel::Hardened`, spawning `<cc> --version` a second time.
   - Because the object cache key requires `cc_version` on **every** build (not just `Hardened`), `detect_compiler()` should return `CompilerInfo` directly by parsing the stdout of its initial `--version` probe (or cache `(compiler_path -> (flavor, version_string))` in a `OnceLock`).

---

## 1. Exact Current Compile Path & Bottleneck

1. **Rust frontend + C99 emission (`src/main.rs:148-274`):**
   - `compile_to_bin()` loads/checks the module (`src/main.rs:160`), builds capability policy macros via `build_policy_header(pol)` (`src/main.rs:124-145, 170`), and emits C99 via `codegen_c::emit_c_with_options(&module, &type_info, hardened, debug)` (`src/main.rs:219`).
   - `emit_with_hook_options()` (`src/codegen_c.rs:40-98`) generates user code into `gen.out`, then embeds and filters `runtime/isurus_rt.h` (8,417 lines / 293,936 bytes at `ef4b624`) via:
     ```rust
     let rt = filter_runtime_header(include_str!("../runtime/isurus_rt.h"), &gen.out, hook); // src/codegen_c.rs:96
     format!("{}\n{}\n{}", rt, hook, gen.out)                                                 // src/codegen_c.rs:97
     ```
   - `filter_runtime_header()` (`src/codegen_c.rs:262-334`) prepends `#define ISURUS_RT_SLIM 1` (line 306) and `#define ISURUS_RT_NEED_<SEC> 1` for each matched section among the 12 optional sections (`DECEPTION`, `CRYPTO`, `PQC_ENV`, `AI_ML`, `SIGNALS_V21`, `TCP_V22`, `REGEX_TIME_V24`, `DATA_V24`, `ASYNC_REACTOR_V24`, `STDLIB_V26`, `HTTP_WS_T2`, `STRBUF`).
   - Policy header macros are prepended **above** the runtime header in `src/main.rs:220-222`:
     ```rust
     if !pol_hdr.is_empty() {
         c_code = format!("{}{}", pol_hdr, c_code);
     }
     ```
   - Single-TU invocation writes `tmp_c` (`src/main.rs:223-224`) and calls `cc::compile_c_target(&tmp_c, out_path, opt, target)` (`src/main.rs:258`).
   - `compile_c_target()` (`src/cc.rs:567-745`) invokes `<cc> -std=c99 <opt_flags> [-pthread] <ISURUS_CC_FLAGS> <tmp_c> -o <final_out> [link_flags]` (lines 586-647 for `GccLike`, 648-684 for `Tcc`, 685-721 for `Msvc`).
2. **Other `isurus_rt.h` / `compile_c` call sites:**
   - `src/mldsa_host.rs:135` also embeds `include_str!("../runtime/isurus_rt.h")` and compiles at line 187 (`OptLevel::O2`).
   - `src/fuzz.rs:231`, `src/mcp.rs:452`, `src/tester.rs:139`, and `src/main.rs:1222` call `compile_c` on generated C99 from `codegen_c`.
3. **Why it is slow (per `docs/audits/phase_d13_compile_latency.md`):**
   - Rust-side `check` + `codegen_c` took ~2.0 ms total (< 2.5% of build time).
   - 95.7%–99.4% of build latency was `gcc` parsing and optimizing the unsectioned `CORE` block of `runtime/isurus_rt.h` (lines 1–2865 in `ef4b624`, ~2.8k lines; ~2,917 lines reported in the audit) on every single compile, plus inlining `static inline` string RC/hash-table helpers (lines 554–861+) into user functions.
   - Moving the `CORE` (and optionally section) implementations out-of-line into a cached `isurus_rt_<key>.o` removes both the repeated C header parse and the repeated backend optimization of the runtime helpers.

---

## 2. Cache Directory Layout, Key Derivation & Atomic Write

### 2.1 Directory Layout

Reuse `crate::sha256` (`src/sha256.rs:15-141`, already used by `src/cache.rs:10`) — zero new crates required.

Resolution order for cache root:
1. If `ISURUS_CACHE_DIR` is set and non-empty: `<ISURUS_CACHE_DIR>/rt/`
2. Else if `XDG_CACHE_HOME` is set and non-empty (Unix): `<XDG_CACHE_HOME>/isurus/rt/`
3. Else if `HOME` is set (Unix) or `LOCALAPPDATA` is set (Windows):
   - Unix: `~/.cache/isurus/rt/`
   - Windows: `%LOCALAPPDATA%\isurus\cache\rt\`
4. Fallback: `<std::env::temp_dir()>/isurus_cache/rt/`

Disable cache when `ISURUS_NO_CACHE` is set to any non-empty value other than `"0"` (matching `src/main.rs:173-174`).

Per-entry layout:
```text
<rt_cache_dir>/
  <key_hex>.o          # (or .obj on MSVC) — immutable once renamed into place
  <key_hex>.meta       # optional human-readable JSON/kv debug sidecar (cc, version, opt, target, sections)
  .tmp.<key_hex>.<pid>.<seq>.o  # staging file during compilation; removed on error
```

### 2.2 Exact SHA-256 Key Inputs

Feed every field using length-prefixed domain separation (mirroring `feed()` in `src/cache.rs:178-184` so no two tuples can collide by concatenation):

| # | Tag | Value | Why Required |
|---|---|---|---|
| 1 | `schema` | `"isurus_rt_obj_v1"` | Allows clean invalidation when `.o` ABI/layout changes |
| 2 | `rt_hash` | Raw bytes of `runtime/isurus_rt.h` (or extracted `isurus_rt.c` + header bytes) | Invalidates on any runtime edit |
| 3 | `cc_id` | Resolved compiler path/name + `CompilerFlavor` + `CompilerKind` | `gcc` vs `clang` vs `zig cc` vs `tcc` vs `cl` emit incompatible flags/objects |
| 4 | `cc_version` | Full first line of `<cc> --version` (not just major version) | Catches patch-level ABI / codegen changes and distros' toolchain updates |
| 5 | `target` | `target.unwrap_or("host")` + `TargetOs` + `TargetArch` | Cross-compiled objects cannot be linked across targets |
| 6 | `opt_level` | Canonical tag: `"O1"`, `"O2"`, `"Release"`, `"Hardened"`, `"Debug"` | `-O0 -g`, `-O1`, `-O2`, `-O3 -DNDEBUG` differ in codegen & debug info |
| 7 | `hardened_flags` | Exact `HardeningFlags.compile` list (including `-DISURUS_HARDENED=1`, `-D_FORTIFY_SOURCE={2,3}`, `-fstack-protector-strong`, `-fPIE`, `-fcf-protection=full`, `-mbranch-protection=standard`, `-fzero-call-used-regs=used-gpr`) + `ISURUS_ENABLE_CFI` compile flags (`-flto`, `-fvisibility=hidden`, `-fsanitize=cfi`) | Prevents linking an unhardened `.o` into a `--hardened` binary or vice versa |
| 8 | `extra_cc_flags` | `std::env::var("ISURUS_CC_FLAGS").unwrap_or_default()` | User flags like `-march=native`, `-fsanitize=address`, `-DISURUS_MAX_PARSE_BYTES=...` affect ABI/object |
| 9 | `policy_macros` | Canonical sorted `ISURUS_POLICY_*` lines (or `"none"`) — see §3! | Required if any policy-gated function is compiled into the `.o` |
| 10 | `rt_sections` | Sorted bitmask/list of enabled `ISURUS_RT_NEED_<SEC>` sections + `ISURUS_HWKEY_*` flags | Required if optional sections are ever compiled into the `.o` |

**Note on cache key truncation vs. full digest:** Use the full 64-char hex SHA-256 (`<key_hex>.o`), or match `src/cache.rs` convention. Using all 64 hex chars avoids any truncation concern and keeps filenames well under OS limits.

**Note on `cc_version` fast path:** `detect_compiler()` can capture `--version` output once and pass `(compiler_path, CompilerKind, CompilerInfo, version_line)` to `compile_c_target()`. That eliminates the redundant `--version` spawn noted in `src/cc.rs:547, 609`.

### 2.3 Atomic Write & Race Safety

Multiple concurrent `isurus build` / `cargo test` processes may miss the same `<key_hex>.o` simultaneously:

1. Fast hit check: if `cache_obj.is_file()`, return `Ok(cache_obj)` immediately (no lock needed on cache hit).
2. On miss:
   - `fs::create_dir_all(&rt_dir)`
   - Pick unique temp file in the **same directory** (same filesystem, guaranteeing atomic `rename(2)` on POSIX):
     `.tmp.<key_hex>.<pid>.<atomic_seq>.o` (or `.obj` on MSVC).
   - Compile `<cc> -c <rt_tu.c> -o <tmp_obj>` with the exact flags hashed into the key.
   - If compilation fails: `let _ = fs::remove_file(&tmp_obj);` and return the compiler error.
   - On success: `fs::rename(&tmp_obj, &cache_obj)`:
     - On POSIX (`rename(2)`): atomically replaces or creates `cache_obj`. Readers either see no file (and compile their own temp `.o`) or see the complete, finished `.o` — never a truncated object.
     - On Windows: `fs::rename` fails if destination already exists; if `cache_obj.is_file()` after a failed rename, remove `tmp_obj` and return `Ok(cache_obj)` (another writer won the race).
3. **Hardening note:** Check that the `.o` is non-empty before rename, and do **not** run `gc` while holding a `.o` path without checking `mtime`/lease (follow the tombstone pattern in `src/cache.rs:157-172` if GC is added for `~/.cache/isurus/rt/` later).

---

## 3. Critical Constraint: `runtime/isurus_rt.h` Feature, Policy & Macro Guards

Be honest about what **cannot** simply be precompiled from the existing `runtime/isurus_rt.h` as-is.

### 3.1 Structural Blocker: Everything Is `static inline` / `static`

In `HEAD ef4b624`, functions and mutable globals in `runtime/isurus_rt.h` have internal linkage:
- `static int64_t isurus_rc_live_allocs = 0;` (line 98)
- `static int64_t isurus_rc_in_place_reuses = 0;` (line 99)
- `static isurus_str_rc_entry* isurus_str_rc_tab = NULL;` (line 563)
- `static size_t isurus_str_rc_cap = 0U;` (line 564)
- `static int isurus_str_rc_mt = 0;` (line 580)
- `static pthread_mutex_t isurus_str_rc_mu = PTHREAD_MUTEX_INITIALIZER;` (line 581)
- `static _Thread_local isurus_frame_t isurus_frames[ISURUS_MAX_FRAMES];` (line 225)
- `static inline ...` on runtime helpers throughout the header.

Compiling `isurus_rt.h` into an `.o` without changes exports **zero** needed symbols and **breaks** shared state (each TU would get its own copy of `isurus_str_rc_tab`, `isurus_str_rc_mu`, and `isurus_frames`).

**Required refactor (Step 1):** Split `runtime/isurus_rt.h` into declaration mode vs. implementation mode using a standard single-header pattern:
- `#ifdef ISURUS_RT_IMPL`: emits global variable definitions and non-`static` (external-linkage) function definitions (compiled once into `isurus_rt_<key>.o`).
- `#ifdef ISURUS_RT_DECL_ONLY`: emits typedefs, macros, `extern` global declarations, and function prototypes (included in the generated user `.c`).
- Default (neither defined): preserves existing single-TU `static inline` behavior (safe fallback for `emit-c`, `tcc`, or when `--no-cache` / `ISURUS_NO_RT_CACHE=1`).

*(Tiny hot-path arithmetic helpers like `isurus_i64_add` / `isurus_i64_sub` / `isurus_i64_select` at lines 266–351 can remain `static inline` in decl mode so performance is unchanged; the heavy `isurus_str_own` / `isurus_str_inc` / `isurus_str_dec` / `isurus_str_len_slow` / hash table / I/O functions move out-of-line.)*

### 3.2 `#ifdef` / Macro Matrix in `runtime/isurus_rt.h`

Verified line numbers in `/tmp/isurus_320/runtime/isurus_rt.h` (`ef4b624`):

| Macro / Guard | Line(s) | Effect | Impact on Precompiled `.o` |
|---|---|---|---|
| `ISURUS_HARDENED` | 208, 996 | Turns `isurus_frame_push/pop/print_stacktrace` into no-ops; alters hardened behavior | Must be in cache key (`opt_level` / `hardened_flags`) |
| `ISURUS_POLICY_ALLOW_HOSTS` | 2118-2119 | Compiles host allowlist string literal into policy check | **Per-project macro!** Either (a) keep policy-check functions `static inline` in user `.c`, or (b) include `policy_macros` in cache key (causes cache miss per distinct policy) |
| `ISURUS_POLICY_ALLOW_PATHS` | 2167-2168 | Compiles path allowlist string literal | Same as above |
| `ISURUS_POLICY_ALLOW_ENV` | 2215-2216 | Compiles env allowlist string literal | Same as above |
| `ISURUS_POLICY_ALLOW_CMDS` | 2235-2236 | Compiles cmd allowlist string literal | Same as above |
| `ISURUS_POLICY_AI_ALLOW_MODELS` | 3801-3802 (in `AI_ML`) | Compiles allowed AI model list | Same as above |
| `ISURUS_POLICY_AI_LOCAL_ONLY` | 3835 (in `AI_ML`) | Rejects non-local AI endpoints | Same as above |
| `ISURUS_MAX_PARSE_BYTES`, `ISURUS_MAX_JSON_DEPTH`, `ISURUS_MAX_CSV_COLS`, `ISURUS_MAX_TOML_LINES` | 71-82 (used in `STDLIB_V26` lines 6302-7322) | Overridable via `-D...` in `ISURUS_CC_FLAGS` | Covered by hashing `ISURUS_CC_FLAGS` in key |
| `ISURUS_RT_SLIM` + `ISURUS_RT_NEED_<SEC>` | 2867, 3174, 3625, 3797, 3981, 4103, 4425, 4945, 5306, 6210, 7780, 8234 | Enables/disables 12 optional sections | **Recommended hybrid:** precompile **only `CORE`** (lines 1–2865, always needed) into `isurus_rt_core_<key>.o`, and leave optional sections (`DECEPTION`, `CRYPTO`, `STDLIB_V26`, etc.) emitted inline only when needed — OR compile 1 `.o` per `(core_key)` + optional section key |
| `ISURUS_HWKEY_ENABLE_KEYCHAIN`, `ISURUS_HWKEY_REQUIRE_HARDWARE`, `ISURUS_HWKEY_KEYCHAIN` | 5693, 5710, 5727, 5741, 5758, 5902, 6120, 6161 (in `ASYNC_REACTOR_V24`) | macOS Keychain / hardware key enforcement | Covered if `ASYNC_REACTOR_V24` stays inline or if `ISURUS_CC_FLAGS` is hashed |
| `_WIN32`, `__APPLE__`, `__linux__`, `_MSC_VER`, `__GNUC__`, `__clang__`, `__STDC_VERSION__` | Throughout | Platform / compiler / TLS (`_Thread_local` vs `__thread` vs `__declspec(thread)`) | Covered by hashing `(cc_id, cc_version, target)` |

**Key design recommendation for `ISURUS_POLICY_*`:**
Keep the 4 core policy functions (around lines 2118–2240) and 2 AI policy functions (lines 3801–3840) as **header-emitted `static inline` wrappers** (or pass policy strings as runtime `const char*` globals defined in the user `.c` TU!). Defining e.g. `const char* isurus_policy_allow_hosts = ...;` in the generated user `.c` lets **one** `isurus_rt_core_<key>.o` serve every project regardless of its `isurus.toml` capability policy — maximizing cache hit rate across workspaces and CI.

### 3.3 LTO / Hardening / Cross-OS Caveats

- **`ISURUS_ENABLE_CFI` on Clang/Zig (`src/cc.rs:498-515`):** Requires `-flto -fvisibility=hidden -fsanitize=cfi`. A normal ELF `.o` cannot be mixed with `-fsanitize=cfi`; either bypass the `.o` cache when `ISURUS_ENABLE_CFI` is enabled, or emit a bitcode `.o` with those exact flags in the cache key.
- **`-fPIE` / `-pie` (`src/cc.rs:444-445`):** On Linux `Hardened` builds, `isurus_rt.o` MUST be compiled with `-fPIE` (handled automatically because `HardeningFlags.compile` is both passed to the `.o` compile and hashed into the key).
- **`tcc` (`CompilerKind::Tcc`):** Does not benefit meaningfully from precompilation and has limited `-c`/object workflows; bypass the `.o` cache when `kind == CompilerKind::Tcc` and keep single-TU compilation.
- **Standalone `isurus emit-c` (`src/main.rs:72`):** Must continue emitting self-contained single-TU C99 (default mode, neither `ISURUS_RT_DECL_ONLY` nor `ISURUS_RT_IMPL`) so users can copy/compile the emitted `.c` file directly without needing `isurus_rt.o`.

---

## 4. Concrete Implementation Plan

1. **Phase 1 — `src/cc.rs` compiler probe dedup (independent, low risk):**
   - Return `CompilerInfo` + `version_line` from `detect_compiler()` (caching in a `OnceLock` optional) so `compile_c_target()` never spawns `<cc> --version` twice.
2. **Phase 2 — `rt_obj_cache` key & atomic storage helper (see `o06_cache_prototype.patch`):**
   - Add `rt_cache_dir()`, `compute_rt_obj_key(...)`, `build_or_get_rt_obj(...)` using `crate::sha256::Sha256`.
   - Unit tests for: key sensitivity to each input, env override (`ISURUS_CACHE_DIR`), `ISURUS_NO_CACHE=1` bypass, atomic write on success, temp cleanup on compiler failure.
3. **Phase 3 — Split `runtime/isurus_rt.h` `CORE` (lines 1–2865):**
   - Move `isurus_str_rc_*` hash table, `isurus_str_own/inc/dec/own_cap/len_slow`, `isurus_str_concat/trim/contains`, and `isurus_raw_fs_*/proc_*` behind `ISURUS_RT_IMPL` / `ISURUS_RT_DECL_ONLY`.
   - Externalize `ISURUS_POLICY_ALLOW_*` as `extern const char*` defined by `build_policy_header()` in the user `.c` TU.
   - Keep `isurus_rt.h` backward-compatible when neither macro is defined (for `emit-c`, `tcc`, and `mldsa_host.rs`).
4. **Phase 4 — Wire into `compile_to_bin()` (`src/main.rs:219-258`):**
   - Emit user `.c` with `#define ISURUS_RT_DECL_ONLY 1` when `rt_obj_cache` is enabled and `kind != CompilerKind::Tcc`.
   - Link `[tmp_c, rt_obj]` via `cc::compile_c_target_with_extra_objs(...)`.
   - Keep single-TU fallback when `ISURUS_NO_CACHE=1`, `ISURUS_NO_RT_CACHE=1`, or `ISURUS_ENABLE_CFI=1`.

---

## 5. Concrete Benchmark Plan (Do NOT Fabricate Numbers)

Run on the exact same machine/compiler (`gcc --version`, `target/release/isurus`) with `1 warmup + 5 timed runs` (median wall-clock `perf_counter`), comparing `HEAD ef4b624` (baseline) vs. patched build with **cold** `.o` cache and **warm** `.o` cache:

| Benchmark Case | Command / Mode | What It Measures |
|---|---|---|
| `minimal_num` | `isurus build --no-cache` (default `-O1`) and `--release` (`-O3`) | Floor latency saved by removing `CORE` header parse |
| `str_basic` | `isurus build --no-cache` (`-O1`, `-O2`, `--release`) | Opt/codegen time saved by out-of-line string RC/hash functions |
| `multi_mod_app` | `isurus build --no-cache` (`-O1`, `--release`) | Realistic multi-module dev build latency |
| `str_heavy` | `isurus build --no-cache` (`-O1`, `--release`) | Combined benefit of Wave M wrapper gating + cached `CORE` `.o` |
| `hardened_app` | `isurus build --no-cache --hardened` | Verifies `-fPIE` / `-D_FORTIFY_SOURCE=3` / `-fcf-protection=full` cache key & link correctness |
| Cold cache penalty | Remove `$ISURUS_CACHE_DIR/rt/`, run 1st `isurus build --no-cache` | One-time cost to compile & rename `isurus_rt_<key>.o` |
| Concurrent miss race | Spawn 4 parallel `isurus build --no-cache` after clearing `$ISURUS_CACHE_DIR/rt/` | Verifies atomic `tmp + rename` leaves zero corrupt `.o` files and zero leftover `.tmp.*` |
| Runtime regression check | Run compiled `str_basic` / `str_heavy` tight loop (`100k` iterations) | Verifies out-of-line string RC calls do not regress runtime throughput unacceptably |

Also capture per-case:
- Output binary size (`stat -c%s`)
- `gcc -ftime-report` (`phase parsing`, `phase opt and generate`, peak GGC)
- Cache hit vs. miss count (`ISURUS_CACHE_TRACE=1` or test harness stat)

**Correctness gates before merging:**
- `isurus emit-c` output still compiles standalone with `cc -std=c99 -pthread` without `isurus_rt.o`.
- `cargo test` passes including all policy (`ISURUS_POLICY_ALLOW_*`), hardened, and `str_rc` leak tests.
- All 4 policy allowlist tests fail-closed when compiled with a shared `isurus_rt_<key>.o` (proving no cross-project policy bleed).

---

## UNVERIFIED / GAPS

- **Not measured:** No benchmark numbers for the precompiled `.o` path are reported here because `runtime/isurus_rt.h` has not yet been split into `ISURUS_RT_DECL_ONLY` / `ISURUS_RT_IMPL` in `/tmp/isurus_320`.
- **Untested prototype:** `/tmp/phase_o_agents/o06/o06_cache_prototype.patch` is written as a minimal, read-only design prototype and has **not** been compiled or tested against `/tmp/isurus_320`.
