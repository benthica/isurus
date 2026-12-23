# Audit Report: Formal Verification & `while ... invariant` Support (Phase D #14)

- **Repo (read-only):** `/tmp/isurus_320`
- **Primary module:** `/tmp/isurus_320/src/prove.rs` (2,659 lines; note: there is no `prover.rs` file)
- **Z3 availability in this environment:** Not installed (`which z3` returned nothing). All SMT verification tests currently rely on substring assertions and `parens_balanced` without solver execution.

---

## 1. Architecture & File/Line Map

| Component | File & Lines | Current Behavior |
|---|---|---|
| AST (`Stmt::While`, `Stmt::For`) | `src/ast.rs:302-314` | Both have `invariant: Option<Expr>` (single expression, not `Vec<Expr>`). |
| Parser (`while` / `for` invariant) | `src/parser.rs:981-994`, `1001-1015` | Parses optional soft keyword `invariant <expr>` (`parse_expr_no_struct`). At most one clause per loop. |
| Type & Secret Checker | `src/checker.rs:2695-2712` (`While`), `2749-2766` (`For`) | Requires invariant type `bool` (`E202_TYPE_MISMATCH`) and rejects `Secret` values (`E217_SECRET_IN_CONTROL_FLOW`). For `For`, loop variable `var` is added to scope before checking `invariant` (`2748`). |
| Formatter | `src/fmt.rs:154-195` | Pretty-prints `invariant` for both `while` and `for`. |
| C Codegen | `src/codegen_c.rs:441-460`, `2348` | Marks loops with `invariant.is_some()` as non-pure-leaf; erases invariants (`invariant: _`) with no runtime assertion. |
| WGSL Codegen | `src/codegen_wgsl.rs:328` | Ignores `invariant: _`. |
| CLI Wiring (`isurus prove`) | `src/main.rs:1577-1671` | Calls `prove::prove_module_with_options(&m, fn_opt.as_deref(), emit_smt2, opts)`. |
| SMT Sort Mapping | `src/prove.rs:23-30` | `I64`/`U8`/`U32`/`U64` -> `Int`; `F64` -> `Real` or `(_ FloatingPoint 11 53)`; `Bool` -> `Bool`. All other types return `None`. |
| Integer Range Axioms | `src/prove.rs:32-45` | `U8`/`U32`/`U64` bounds only (not `I64`). Applied only to function params (`766-768`, `937-939`). |
| Callee UF & Contract Axioms | `src/prove.rs:171-284` | `ensure_callee_declared` declares `fn_<name>` and emits `(assert (forall (...) ...))` only when `uses.is_empty() && !post.is_empty() && !params.is_empty()`. |
| Expression Translation | `src/prove.rs:286-430` | `expr_to_smt` supports literals, `Ident`, `Unary` (`Neg`/`Not`), `Binary` (arith/cmp/bool; rejects bitwise/shift & float `%`), and `Call` (plus IEEE-754 `is_nan`/`is_inf`/`is_finite`). |
| Assigned-Var Collector | `src/prove.rs:432-454` | `collect_assigned_vars` walks `Assign` inside `If`, `While`, `For`. |
| Symbolic Block Exec (Inductive) | `src/prove.rs:588-696` | `exec_block_env` handles `Let`, `Assign`, `If`; rejects `FieldAssign`, nested `While`/`For`, `Return`. |
| Inductive Loop Spec & Emission | `src/prove.rs:833-847`, `882-1107` | `emit_loop_inductive_smt2` emits `base_case_smt2`, `inductive_step_smt2`, `exit_condition_smt2` for the first top-level `Stmt::While`. |
| Module Driver | `src/prove.rs:1810-1947` | `prove_module_with_options` detects the first top-level `Stmt::While { invariant: Some(inv), .. }`, wraps it in `vec![inv]`, runs `emit_loop_inductive_smt2`, and runs Z3 on the 3 stages sequentially. |

---

## 2. Existing Tests Inventory

| File & Lines | Test Name | What It Covers |
|---|---|---|
| `src/parser.rs:1952-1980` | `test_while_and_for_with_invariant` | Parsing `while ... invariant ...` and `for ... invariant ...`. |
| `src/parser.rs:1982-2010` | `test_while_and_for_without_invariant_backcompat` | Soft-keyword backwards compatibility when `invariant` is an identifier. |
| `src/checker.rs:5704-5722` | `test_loop_invariant_valid_bool` | Accepts boolean invariants on `while` and `for`. |
| `src/checker.rs:5724-5761` | `test_loop_invariant_rejects_non_bool` | Rejects non-bool invariants with `E202_TYPE_MISMATCH`. |
| `src/prove.rs:2311-2420` | `emit_loop_inductive_sum_to_int` | `emit_loop_inductive_smt2` on `i64` `while` loop (1 invariant); checks balanced parens and exact SMT-LIB2 substrings for base, step, exit. |
| `src/prove.rs:2423-2525` | `emit_loop_inductive_sum_to_real_and_ieee754` | `emit_loop_inductive_smt2` on `f64` + `i64` in Real/Int (`AUFNIRA`) and IEEE-754 (`ALL`, `assume_finite: true`) modes. |
| `src/prove.rs:2528-2628` | `emit_loop_inductive_broken_invariant_and_invalid_specs` | Broken step (`i = i - 1`), broken base (`acc = -1`), empty `invariants: vec![]`, function without a `while` loop. |
| `src/prove.rs:2630-2656` | `prove_module_wires_while_invariant_clause` | `prove_module_with_options(..., emit_only=true, ...)` end-to-end wiring for `while ... invariant`. |
| `tests/integration.rs:2919, 3322, 5393` | `v25_contract_static_prover`, `v25_smt_prove_emit_and_verify`, `roadmap10_interval_prover_and_counterexample` | Non-loop prover tests only. **No integration tests exist for `while ... invariant`.** |

---

## 3. Untested Edge Cases & Soundness Bugs Found

### A. Untested Edge Cases for `while ... invariant`
1. **End-to-end `isurus prove` CLI integration test** for `while ... invariant` (`--emit-smt2` and `--ai` JSON output).
2. **Exit-condition failure case** (valid base case and valid inductive step, but invariant + `!guard` too weak to prove `post`).
3. **Branching (`if`/`else`) inside loop prefix and loop body** in `exec_block_env` (`src/prove.rs:649-674`).
4. **Sequential `while` loops** in the same function (second loop is currently havoced by `eval_block_return` at `src/prove.rs:1061` / `562-579`).
5. **`while ... invariant` inside an `if`/`match`/`scope` block** (currently missed by `f.body.iter().find_map(...)` at `src/prove.rs:1828-1834`, silently falling back to havoc).
6. **Unsigned integer types (`u8`, `u32`, `u64`)** mutated inside a loop.
7. **Impure functions (`!f.uses.is_empty()`) or functions without `post`** containing `while ... invariant` (silently skipped at `src/prove.rs:1818`).
8. **Loop invariant referencing a loop-local variable or unbound identifier** (`expr_to_smt` at `src/prove.rs:306-309` silently emits `v_<name>` instead of erroring).
9. **Z3-absent behavior** for `while ... invariant` (`prove_module_with_options` at `src/prove.rs:1873-1877` returns `"skipped"` without calling any fallback).
10. **Secret-in-invariant rejection** (`E217_SECRET_IN_CONTROL_FLOW` at `src/checker.rs:2698-2703, 2752-2757`) has no unit test in `src/checker.rs`.
11. **Pretty-printer roundtrip** (`src/fmt.rs:160-166, 182-189`) for `while ... invariant` and `for ... invariant`.

### B. Concrete Bugs / Soundness Gaps in `src/prove.rs`
1. **Silent skipping of `break`, `continue`, `match`, and `scope` inside `exec_block_env` (`src/prove.rs:692`):** The wildcard arm `_ => {}` ignores control-flow and scoping statements instead of returning `Err(...)` or modeling them. This can make inductive step proofs unsound when a loop body mutates variables inside `match`/`scope` or exits early via `break`/`continue`.
2. **Silent dropping of newly-assigned variables inside `if`/`else` merge (`src/prove.rs:660-673`):** `exec_block_env` only merges keys already present in `env`.
3. **`collect_assigned_vars` misses `Match`, `Scope`, and `FieldAssign` (`src/prove.rs:432-454`):** Mutated variables inside those constructs won't get fresh `st_*`/`ex_*` symbols.
4. **Missing range & finiteness axioms on loop-state symbols (`src/prove.rs:1009-1019`, `1047-1057`):** `st_<name>` and `ex_<name>` for `u8`/`u32`/`u64` do not receive `smt_range_axiom`, and `f64` loop variables do not receive the `assume_finite` axiom (unlike params at `937-945`).
5. **No termination / `decreases` measure:** Inductive verification proves partial correctness only; non-terminating loops with true invariants pass.
6. **Variable shadowing in loop body (`src/prove.rs:597-622`):** A `let x = ...` inside the loop body overwrites `step_env["x"]` for the rest of the body, conflating the local variable with an outer mutated variable of the same name.
7. **Post-contract evaluation does not re-check `real_vars` on `st_*`/`ex_*` when `inv` contains `f64` expressions inferred solely from literals** (no explicit type tracking in `env` beyond `var_sorts`).

---

## 4. Specific Gap Matrix (Requested Categories)

| Area | Current Status | Exact Code Reference | Exact Gap |
|---|---|---|---|
| **`for` loops with `invariant`** | Parsed, typechecked, formatted; **not proved** | `src/ast.rs:308-314`, `src/parser.rs:996-1016`, `src/checker.rs:2726-2773`, `src/prove.rs:900-904`, `1828-1834` | Both `prove_module_with_options` and `emit_loop_inductive_smt2` only match `Stmt::While`. `Stmt::For` always falls through to havoc (`src/prove.rs:562-579`). |
| **Nested loops** | Explicitly rejected | `src/prove.rs:680-685` | `exec_block_env` returns `Err("nested loops are not supported in single-loop inductive verification")`. No compositional inner-loop invariant summarization exists. |
| **Multiple invariants** | Single AST clause only; `Vec<Expr>` API untested for >1 | `src/ast.rs:304,311`, `src/parser.rs:981-987,1001-1007`, `src/prove.rs:834,1836-1838` | Syntax allows only one `invariant <expr>` per loop (must join with `&&`). `LoopInvariantSpec::invariants: Vec<Expr>` supports multiple invariants, but `prove_module_with_options` always emits `vec![inv]` and no test exercises `len > 1`. |
| **Function calls in contracts / invariants** | Partial UF + quantified contract axioms | `src/prove.rs:171-284`, `393-427` | Pure callees with `post` and `params.len() > 0` emit `(assert (forall (...) ...))`. Gaps: (a) 0-arg pure callees emit no axiom (`line 217`); (b) callee `pre`/`post` translation errors are silently dropped (`lines 236, 249`); (c) no param range axioms in `forall` antecedent; (d) no `:pattern` triggers for Z3 instantiation; (e) unknown/external calls fail; (f) recursive function definitions have no unfolding/fuel axioms. |
| **`vec` axioms** | **Not implemented** | `src/prove.rs:23-30`, `428` | `smt_sort` returns `None` for `Type::Vec(_)`. `expr_to_smt` rejects indexing, length, push/pop, and slicing (`_ => Err(...)`). No SMT array theory (`(Array Int T)`), `len >= 0`, bounds, or `select`/`store` axioms exist. |

---

## 5. Prioritized Next Implementation Steps

### P0 — Soundness Fixes & Test Coverage (Low Risk, High Value)
1. **Fail closed in `exec_block_env` (`src/prove.rs:692`):** Explicitly return `Err(...)` for `Stmt::Break`, `Stmt::Continue`, `Stmt::Match`, `Stmt::Scope`, and unknown/effectful statements until modeled properly.
2. **Error on unbound identifiers in `expr_to_smt` (`src/prove.rs:306-309`):** Return `Err` instead of inventing `v_<name>` when checking invariants/contracts.
3. **Emit `smt_range_axiom` and `assume_finite` on `st_*` and `ex_*` symbols** in `emit_loop_inductive_smt2` (`src/prove.rs:1009-1019`, `1047-1057`).
4. **Fix `collect_assigned_vars` (`src/prove.rs:432-454`)** to traverse `Stmt::Match` and `Stmt::Scope` (and reject `FieldAssign`).
5. **Add missing unit & integration tests:**
   - Weak invariant failing `exit_condition` (`src/prove.rs`).
   - `LoopInvariantSpec` with multiple invariants (`invariants.len() >= 2`).
   - Branching `if`/`else` inside loop body and prefix.
   - `u8`/`u32`/`u64` loop variables.
   - `E217_SECRET_IN_CONTROL_FLOW` test for loop invariants in `src/checker.rs`.
   - CLI integration test in `tests/integration.rs` for `isurus prove --emit-smt2` and `--ai` on a `while ... invariant` file.

### P1 — Core Feature Completeness
6. **Multiple `invariant` clauses in AST/parser:** Change `Stmt::While.invariant` / `Stmt::For.invariant` to `Vec<Expr>` (or allow repeated `invariant <expr>` clauses) and wire directly into `LoopInvariantSpec.invariants`.
7. **Fix `ensure_callee_declared` contract axioms (`src/prove.rs:216-282`):** Support 0-arg pure functions, surface `pre`/`post` translation errors instead of silently dropping them, include param range axioms in the `forall` antecedent, and add `:pattern ((fn_callee ...))` triggers.
8. **Support sequential & non-top-level loops:** Replace the single `find_map` in `prove_module_with_options` (`src/prove.rs:1828-1834`) and `eval_block_return(post_loop, ...)` (`src/prove.rs:1061`) with a recursive loop verifier that uses an annotated loop's invariant summary (`inv && !guard`) in place of havoc.
9. **Support `for x in vec invariant ...`:** Lower `Stmt::For` to an indexed inductive obligation (`0 <= idx <= len(iter)`) once `vec` length/index modeling exists.

### P2 — Expressiveness & Solver Strength
10. **Add `vec` theory / axioms:** Extend `smt_sort` for `Type::Vec(T)` using a length-tracked record or `(Array Int T)` + `len: Int >= 0`, plus `select`/`store` and `push`/`pop` axioms.
11. **Add nested loop verification:** Verify inner loops modularly using their own invariants, substituting the inner post-state summary into the outer loop's `exec_block_env`.
12. **Add optional termination checking (`decreases <expr>`)** and an optional runtime debug-assert flag in `codegen_c.rs` for unproved invariants.
13. **Ensure CI/test coverage executes Z3** (or a mock SMT-LIB2 parser/validator) on the generated base, step, and exit scripts.

---

*Note: `/tmp/isurus_320` was not modified.*
