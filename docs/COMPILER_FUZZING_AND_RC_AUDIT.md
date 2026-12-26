# Compiler Fuzzing & Perceus RC Memory-Safety Audit (Wave 13 Track 5)

**Scope:** Zero-dependency deterministic fuzzing, grammar-aware C99 codegen verification, and Perceus RC memory-safety auditing with AddressSanitizer (`-fsanitize=address`), UndefinedBehaviorSanitizer (`-fsanitize=undefined`), and LeakSanitizer (`detect_leaks=1`).  
**Repository:** `benthica/isurus` (v3.2.0)  
**Test Suite:** `tests/compiler_fuzz_and_rc_audit.rs`  
**Runner:** `scripts/run_compiler_fuzz_audit.sh`

## Summary of Results

| Suite | Seed | Cases | Result | Runtime |
| --- | --- | ---: | --- | ---: |
| `fuzz_lexer_parser_checker_mutation_2000` | `0x51a7e0f39c2b4d11` | 2,048 | **PASS** (100 ok, 1,948 cleanly rejected, **0 panics/crashes**) | 2.43s |
| `fuzz_grammar_aware_codegen_120` | `0xf402baa98e1f1b69` | 120 | **PASS** (120/120 passed `isurus check`, `emit-c`, and `cc -std=c99 -Wall -Wextra -Werror`) | 18.22s |
| `perceus_rc_asan_ubsan_stress_suite` | deterministic | 12 | **6 PASS / 6 FAIL** (2 real compiler bugs discovered in `src/codegen_c.rs`) | 5.74s |

## 1. Fuzzing Methodology

All randomness uses an in-file deterministic `xorshift64*` PRNG (zero external crates; `Cargo.toml` `[dependencies]` remains empty). The seed can be overridden via `ISURUS_FUZZ_SEED=<u64|0xhex>`.

### Suite 1 — Lexer/Parser/Checker Mutation Fuzzer (`2,048` inputs)
- **Seed corpus:** 12 valid `.isr` programs covering functions, `uses [IO]`, `pre`/`post` contracts, structs with heap `str` fields, enums + `match`, `res` + `?`, `opt` + `.unwrap_or()`, `vec[str]`, `map[str, str]`, nested `while`/`continue`/`break`, generic annotations, and string escapes.
- **Mutation operators (10):**
  1. Random byte flips
  2. Cross-seed token splicing
  3. Deep nesting up to depth 64 (`(...)`, `{ ... }`, `[...]`, `if true { ... }`)
  4. Unclosed strings, bad `\x`/`\u{` escapes, unclosed block comments, truncated declarations
  5. Extreme integers & floats (`i64::MIN - 1`, `u64::MAX + 1`, huge hex/binary literals, `1e999999`)
  6. Invalid UTF-8 sequences and ASCII control bytes (`\x00`, `\x01`, `\x1b`, `\x7f`, `0xFF`, surrogates)
  7. Malformed generic brackets (`vec[map[str, opt[i64`, `vec[]`, `map[str]`)
  8. Random truncation
  9. Keyword/symbol soup
  10. Duplicated modules / malformed `?` returns
- **Execution:** 8 parallel worker threads invoking `isurus check --no-manifest`.
- **Oracle:** Zero Rust panics (`panicked at`, `RUST_BACKTRACE`), zero stack overflows, zero abnormal signal exits (`SIGSEGV`/`SIGABRT`).

### Suite 2 — Structured Grammar-Aware Codegen Fuzzer (`120` programs)
- Generates syntactically and type-valid `.isr` programs combining randomized:
  - structs containing heap `str` fields passed to and returned from functions
  - `opt[str]` (`Some`/`None`) + `match` / `.unwrap_or()`
  - `res[str, str]` (`Ok`/`Err`) + `?` early returns / `.unwrap_or()`
  - `while` loops exercising `vec[str]` (`push`, `len`, `is_empty`, `get`, `first`, `last`) and `map[str, str]` (`set`, `get`, `is_empty`)
  - dynamic `str` operations (`str_concat`, `i64_to_str`, `str_len`, `str_starts_with`)
- **Oracle:** Every program must pass `isurus check --no-manifest`, `isurus emit-c`, and compile with `cc -std=c99 -Wall -Wextra -Werror -c`.
- **Result:** 120/120 passed cleanly.

### Suite 3 — Perceus RC ASan + UBSan + LSan Stress Suite (`12` adversarial programs)
Each program is checked with `isurus check --no-manifest`, emitted with `isurus emit-c`, compiled with:
```sh
cc -std=c99 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined <file.c> -lm -lpthread -o <bin>
```
and executed with:
```sh
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 <bin>
```

| Case | Status | Notes |
| --- | --- | --- |
| `01_vec_str_get_first_last_unwrap_or_loop` | **FAIL (Bug #1)** | `cc` compile error: `__isurus_stmp_13` undeclared |
| `02_map_str_insert_overwrite_get_unwrap_or` | **FAIL (Bug #1)** | `cc` compile error: `__isurus_stmp_7` undeclared |
| `03_early_try_return_with_locals` | PASS | 0 ASan/UBSan/LSan errors |
| `04_reassign_mut_str_and_vec_in_loops` | PASS | 0 ASan/UBSan/LSan errors |
| `05_struct_heap_str_pass_and_return` | PASS | 0 ASan/UBSan/LSan errors |
| `06_nested_opt_res_match_unwrap_or` | PASS | 0 ASan/UBSan/LSan errors |
| `07_temp_vec_first_last_unwrap_or` | **FAIL (Bug #2)** | LSan: **20,480 bytes leaked in 640 allocations** |
| `08_temp_map_get_unwrap_or` | **FAIL (Bug #1)** | `cc` compile error: `__isurus_stmp_7` undeclared |
| `09_empty_vec_first_last_dynamic_default` | **FAIL (Bug #1)** | `cc` compile error: `__isurus_stmp_4`, `__isurus_stmp_8` undeclared |
| `10_loop_break_continue_live_rc` | PASS | 0 ASan/UBSan/LSan errors |
| `11_res_err_unwrap_or_dynamic_default` | **FAIL (Bug #1)** | `cc` compile error: `__isurus_stmp_6` undeclared |
| `12_str_methods_on_dynamic_temporaries` | PASS | 0 ASan/UBSan/LSan errors |

## 2. Real Compiler & Perceus RC Bugs Discovered

Per Track 5 isolation rules, `src/codegen_c.rs` was **not** modified in this branch; exact reproducers and proposed fixes are documented below for integration.

### Bug #1 — Out-of-scope `isurus_str_dec(__isurus_stmp_N)` in `.unwrap_or(<dynamic_str>)`
- **Affected locations:** `src/codegen_c.rs` lines 6983–7017 (`(Type::Opt(elem), "unwrap_or")`) and lines 7018–7052 (`(Type::Res(ok_ty, _), "unwrap_or")`).
- **Triggered by:** Cases `01`, `02`, `08`, `09`, `11` (whenever `args[0]` creates a temporary dynamic `str`, such as `str_concat("miss_", i64_to_str(i))`).
- **Minimal reproducer:**
  ```isurus
  mod repro_bug1
  pub fn main() uses [IO] {
      let mut xs: vec[str] = vec[str]()
      let d: str = xs.get(0).unwrap_or(str_concat("miss_", i64_to_str(1)))
      print_i64(str_len(d))
  }
  ```
- **Emitted C99 (buggy):**
  ```c
  if (__isurus_opt_uwo_2.is_some) {
      __isurus_opt_val_3 = isurus_str_inc(__isurus_opt_uwo_2.value);
  } else {
      isurus_str __isurus_stmp_4 = isurus_i64_to_str(((int64_t)1LL));
      __isurus_opt_val_3 = isurus_str_concat("miss_", __isurus_stmp_4);
  }
  isurus_str d = __isurus_opt_val_3;
  isurus_str_dec(__isurus_stmp_4); /* ERROR: undeclared outside else block */
  ```
- **Root cause:** `emit_expr(&args[0], f, indent + 1, &mut def_prelude)` records `__isurus_stmp_4` in the enclosing statement's temporary string cleanup queue instead of flushing those `isurus_str_dec(...)` calls inside the `else { ... }` block before the closing brace.
- **Proposed fix:** Snapshot/drain the temporary string cleanup list (`pending_str_temps` / `str_temps`) around `self.emit_expr(&args[0], ...)` inside both `Opt::unwrap_or` and `Res::unwrap_or`, emitting `isurus_str_dec(...)` for any temps created in `args[0]` at the end of the `else { ... }` block before `}`.

### Bug #2 — Perceus RC Leak & Double Evaluation on Temporary `vec[str]` in `.first()` / `.last()` / `.get()`
- **Affected locations:** `src/codegen_c.rs` lines 6818–6825 (`(Type::Vec(_), "first")` and `(Type::Vec(_), "last")`).
- **Triggered by:** Case `07_temp_vec_first_last_unwrap_or` (LSan detected **20,480 bytes leaked in 640 allocations** across 80 iterations).
- **Minimal reproducer:**
  ```isurus
  mod repro_bug2
  fn make_vec(i: i64) -> vec[str] {
      let mut v: vec[str] = vec[str]()
      v.push(str_concat("first_", i64_to_str(i)))
      return v
  }
  pub fn main() uses [IO] {
      let a: str = make_vec(1).last().unwrap_or("x")
      print_i64(str_len(a))
  }
  ```
- **Emitted C99 (buggy):**
  ```c
  int64_t __isurus_vlen_4 = isurus_vec_str_len(isurus_fn_make_vec(((int64_t)1LL)));
  isurus_opt_str __isurus_opt_uwo_5 = (__isurus_vlen_4 > 0 ? isurus_vec_str_get(isurus_fn_make_vec(((int64_t)1LL)), __isurus_vlen_4 - 1) : isurus_vec_str_get(isurus_fn_make_vec(((int64_t)1LL)), -1));
  ```
- **Root cause:**
  1. The owned temporary `isurus_vec_str` returned by `make_vec(i)` is never materialized into a local temp and never released with `isurus_vec_str_dec(...)`.
  2. In `.last()`, `{rc}` is interpolated into both `isurus_vec_str_len({rc})` and the ternary `isurus_vec_str_get({rc}, ...)`, evaluating the receiver expression **twice**.
- **Proposed fix:** In `(Type::Vec(_), "first")`, `(Type::Vec(_), "last")`, and `(Type::Vec(_), "get")` (and similarly `Map::get`), when `!Self::is_borrowed_alias(&receiver.kind)`, materialize `receiver` once into a temp `let vtmp = self.fresh_tmp("vrecv");` and schedule `vc_dec(vtmp)` at the end of the enclosing statement (after any returned `opt` element has been retained by `unwrap_or` / `match` / binding).

## 3. Running the Audit

```sh
./scripts/run_compiler_fuzz_audit.sh
# Or with a custom seed:
ISURUS_FUZZ_SEED=0xdeadbeef ./scripts/run_compiler_fuzz_audit.sh
```

## Integration Resolution (Verified)

Both bugs uncovered by the Perceus RC ASan/UBSan/LSan audit were fixed in `src/codegen_c.rs`:
1. **Bug #1 (`Opt::unwrap_or` / `Res::unwrap_or` temporary scope)**: Pushed/popped an inner `temp_drops` frame around `args[0]` emission so temporary string decrements are emitted inside the `else { ... }` block before closing `}`.
2. **Bug #2 (Temporary `vec`/`map` receiver leak & double evaluation)**: Materialized non-borrowed receivers via `maybe_materialize_temp` in `Vec::{len,is_empty,first,last,get}` and `Map::{len,is_empty,get,has}`.

Re-verification after fixes (`cargo test --test compiler_fuzz_and_rc_audit -- --nocapture`):
- `fuzz_lexer_parser_checker_mutation_2000`: **2,048/2,048 PASS** (`panics=0`, 2.26s)
- `fuzz_grammar_aware_codegen_120`: **120/120 PASS** (`cc -std=c99 -Wall -Wextra -Werror -c`, 16.21s)
- `perceus_rc_asan_ubsan_stress_suite`: **12/12 PASS** (0 ASan/UBSan/LSan errors, 5.99s)
