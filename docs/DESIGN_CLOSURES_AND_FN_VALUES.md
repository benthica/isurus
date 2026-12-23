# Design: Closures & First-Class Function Values (Gap 2A)

- **Status:** Design Specification (Ready for Implementation)
- **Branch Baseline:** `feat/wave2-hardening-tooling-v2` (`68204bb`)
- **Scope:** AST prep, syntax, strict ISO C99 lowering, Perceus RC ownership & cycle prevention, capability/purity effect propagation, and phased rollout.
- **Non-Goals:** GCC nested functions / trampolines, tracing GC / cycle collector, mutable escaping borrows, or general closures inside `codegen_ydir.rs` (remains unsupported until Phase 3).

---

## 1. Current Baseline Audit (Verified on `68204bb`)

Isurus already contains a partial baseline for function types and non-capturing closures across the compiler pipeline. This design builds directly on it and closes the verified gaps below.

| File | What Exists Today | Concrete Gaps / Bugs to Fix |
| :--- | :--- | :--- |
| `src/ast.rs` | `Type::Fn(Vec<Type>, Box<Type>, Vec<String>)` (line 31), `Type::display()` (lines 60–67), `Type::c_mangled()` (lines 100–107), `ExprKind::Closure { params, ret_ty, uses, body }` (lines 443–448). | `Type::is_rc()` (lines 111–113) only matches `Type::Vec(_) \| Type::Map(_, _)` and omits `Type::Fn` once fat-pointer closure environments become RC-managed. No `captures` metadata slot or `is_capturing` flag is carried from checker to codegen. |
| `src/parser.rs` | Parses `Type::Fn` in type positions as `fn(T1, T2) -> R [uses [...]]` with sorted/deduped `uses` (lines 315–350). Parses closure expressions as `fn(x: T1, y: T2) -> R [uses [...]] { ... }` (lines 1379–1431). | No shorthand `\|x\| ...` or optional parameter-name syntax in `Type::Fn` (e.g., `fn(x: i64) -> i64`). `uses` on closure *expressions* is neither sorted nor deduped (unlike `Type::Fn` at lines 346–347). |
| `src/checker.rs` | `fn_types_assignable` (lines 77–90) checks contravariant params, covariant return, and capability subset (`uses`). Indirect calls via `Type::Fn` locals check arity, types, and `E204_MISSING_CAPABILITY` / `E221_CAPABILITY_SCOPE_EXCEEDED` (lines 3211–3250). Closure checking enforces `E239_CLOSURE_CAP_ESCAPE` (lines 4860–4872), linear capture move `E237_CLOSURE_CAPTURE_MOVE` (lines 4878–4895), and `E238_CLOSURE_NON_SEND_CAPTURE` on `spawn` (lines 2158–2172, 2472–2477). | **(1) Purity leak:** lines 4899–4901 guard `if !uses.is_empty()` before overwriting `self.allowed_caps`, so a pure closure (`uses []`) silently inherits enclosing capabilities. **(2) Free-variable bugs:** `collect_free_vars_expr` (lines 5052–5114) misses `ExprKind::EnumLit`, does not bind `MatchExprArm` pattern variables, and records module-level `Call` callees as free variables; `collect_free_vars_stmt` (lines 5116–5185) misses `Stmt::Scope` and `Stmt::Spawn`. **(3) Ownership gaps:** no rejection of mutable variable captures, no cycle prevention for closures stored inside containers or self-assigned, and `non_send_closures` only tracks direct `let f = fn(...)` bindings (lost on alias/reassign/return). **(4) Equality vs. assignability:** `Stmt::Let` / `Stmt::Assign` still need uniform `fn_types_assignable` checks across all assignment/return positions (and `c_mangled()` erases `uses`). |
| `src/codegen_c.rs` | Emits `typedef <ret> (*isurus_fn_<ps>_to_<r>)(<ps>);` (lines 621–627). Lowers `ExprKind::Closure` to `static <ret> closure_N(<params>) { ... }` pushed to `self.trampolines` (lines 3085–3136, inserted at lines 1016–1019). | **(1) No `env` lowering:** any reference to an outer local variable produces an undeclared C identifier and fails to compile. **(2) Missing RC/zeroize cleanup:** `ExprKind::Closure` body emission (lines 3101–3129) does not pop/emit `rc_scopes` or `zeroize_scopes` on fallthrough (unlike regular functions at lines 995–1007). **(3) No fat pointer ABI:** cannot mix non-capturing function pointers and capturing closures under a single `Type::Fn` representation. |
| `runtime/isurus_rt.h` | Perceus-style non-atomic header `typedef struct { uint64_t rc; } isurus_rc_hdr;` (lines 1467–1469). `isurus_rc_live_allocs` and `isurus_rc_in_place_reuses` counters (lines 98–99, 534–539). `ISURUS_NOOP_RC` and macro-based `vec`/`map` RC templates (lines 1500–1555). `isurus_oom()` exits 103 (lines 1461–1464). | No closure environment base header or generic RC drop vtable (`void (*drop)(void*)`) for heterogeneous captured environments. |

---

## 2. Syntax Specification

### 2.1 Function Type Syntax
Keep the existing `fn` type syntax as canonical and extend it with optional parameter labels for readability and self-documentation:

```isurus
// Existing canonical form (preserved)
fn(i64, i64) -> i64
fn(str) -> res[i64, str] uses [IO.Read]

// Optional named parameters (labels ignored for type equality & mangling)
fn(x: i64, y: i64) -> i64
fn(msg: str) -> unit uses [IO.Write]
```

**Parsing rule (`src/parser.rs` `parse_type`):**
When parsing each parameter inside `fn(...)`:
1. If the next two tokens are `Ident`, `Colon`, consume both and parse the following type.
2. Otherwise, parse the type directly.

This keeps existing code 100% valid while matching the `fn(x: i64) -> i64` notation used in declarations and documentation.

### 2.2 Closure Expression Syntax
- **Phase 1 (Canonical, already parsed):**
  ```isurus
  let add = fn(a: i64, b: i64) -> i64 {
      return a + b;
  };
  let log_fn = fn(msg: str) -> unit uses [IO.Write] {
      print(msg);
  };
  ```
  Parser change: sort and deduplicate `uses` in `ExprKind::Closure` (matching `parse_type` lines 346–347).

- **Phase 2 (Deferred optional sugar: pipe lambdas):**
  ```isurus
  // Expression-body shorthand (inferred or annotated types via bidirectional `expected`)
  let inc = |x: i64| x + 1;
  let dbl = |x| x * 2;               // valid when contextual `expected` is Type::Fn
  let pure_add = |x: i64, y: i64| -> i64 { return x + y; };
  ```
  Desugars directly in `src/parser.rs` to `ExprKind::Closure`. No new AST expression node required for pipe syntax.
  **Disambiguation rule:** `|` only starts a closure in prefix expression position (`parse_primary`), never colliding with `BinOp::BitOr` (which is strictly infix). `||` in prefix position parses as a zero-parameter closure `| |`.

---

## 3. AST Preparation (`src/ast.rs`)

Minimal, additive AST changes to support Phase 1 cleanly and Phase 2 without breaking existing passes:

1. **Optional capture metadata on `Type::Fn` / `ExprKind::Closure`:**
   - Keep `Type::Fn(Vec<Type>, Box<Type>, Vec<String>)` unchanged in Phase 1 so all `match` arms stay valid.
   - Add a `Type::fn_sig_key()` helper (or keep `c_mangled()` erasing `uses`) so codegen generates one ABI struct/typedef per `(param_types, ret_type)` shape regardless of capability annotations.
   - Add a checker-populated side table in `TypeInfo` (rather than mutating parsed AST nodes):
     ```rust
     pub struct CaptureInfo {
         pub name: String,
         pub ty: Type,
     }
     // On TypeInfo:
     pub closure_captures: HashMap<Span, Vec<CaptureInfo>>,
     ```
     Keeping capture resolution in `TypeInfo` avoids polluting `src/ast.rs` and mirrors how `TypeInfo.expr_types` and `TypeInfo.let_types` already pass resolved data to `src/codegen_c.rs`.
2. **RC classification (`src/ast.rs:111-113`):**
   - **Phase 1 (non-capturing fn ptrs only):** `Type::is_rc()` stays `matches!(self, Type::Vec(_) | Type::Map(_, _))`.
   - **Phase 2 (fat-pointer closures with RC env):** Update `Type::is_rc()` to include `Type::Fn(_, _, _)`. Null `env` pointers (`env == NULL`, used for non-capturing functions and top-level fn values) are treated as immortal no-ops in `inc`/`dec`, matching `ISURUS_STR_IMMORTAL` semantics.

---

## 4. Strict ISO C99 Lowering

No GCC nested functions, no executable stack trampolines, no compiler-specific extensions (`-std=c99 -pedantic`).

### 4.1 Phase 1 ABI: Non-Capturing Function Pointers
Retains the existing zero-overhead representation already emitted at `src/codegen_c.rs:621-627`:

```c
typedef int64_t (*isurus_fn_i64_i64_to_i64)(int64_t, int64_t);

static int64_t closure_0(int64_t a, int64_t b) {
    int64_t _ret = a + b;
    /* emit zeroize_scopes & rc_scopes drops before return */
    return _ret;
}
```
- **Call site:** `f(x, y)` (direct C function pointer call).
- **Named function conversion:** top-level `fn foo(a: i64, b: i64) -> i64` decays directly to `foo` (with exact signature match).
- **Diagnostics:** if any lexical local/param variable is free inside the closure body during Phase 1, emit `E249_CLOSURE_CAPTURE_UNSUPPORTED` with a clear fix hint.

### 4.2 Phase 2 ABI: Fat Pointer `{ fn_ptr, env_ptr }` + RC Header
Every `Type::Fn(params, ret, _)` lowers to a uniform 2-word value struct (`16 bytes` on LP64) so capturing closures, non-capturing closures, and top-level functions share one calling convention:

**In `runtime/isurus_rt.h`:**
```c
/* Base header for heap-allocated closure environments (matches isurus_rc_hdr layout). */
typedef void (*isurus_env_drop_fn)(void *env);

typedef struct {
    isurus_rc_hdr hdr;      /* Perceus non-atomic refcount (starts at 1) */
    isurus_env_drop_fn drop; /* Releases captured RC/str fields & zeroes secrets */
} isurus_closure_env_hdr;

static inline void *isurus_closure_env_inc(void *env) {
    if (env) {
        ((isurus_closure_env_hdr *)env)->hdr.rc++;
    }
    return env;
}

static inline void isurus_closure_env_dec(void *env) {
    if (!env) return;
    isurus_closure_env_hdr *h = (isurus_closure_env_hdr *)env;
    if (h->hdr.rc > 1) {
        h->hdr.rc--;
    } else {
        if (h->drop) h->drop(env);
        free(env);
        isurus_rc_live_allocs--;
    }
}
```

**Generated typedef per mangled signature in `src/codegen_c.rs`:**
```c
typedef struct {
    int64_t (*fn)(void *env, int64_t a, int64_t b);
    void *env; /* NULL for non-capturing closures and top-level fn adapters */
} isurus_fn_i64_i64_to_i64;

static inline isurus_fn_i64_i64_to_i64 isurus_fn_i64_i64_to_i64_inc(isurus_fn_i64_i64_to_i64 c) {
    isurus_closure_env_inc(c.env);
    return c;
}
static inline void isurus_fn_i64_i64_to_i64_dec(isurus_fn_i64_i64_to_i64 c) {
    isurus_closure_env_dec(c.env);
}
```

**Capturing closure lowering:**
Given `let k: i64 = 10; let s: str = ...; let f = fn(x: i64) -> i64 { return x + k; };`:

```c
typedef struct {
    isurus_closure_env_hdr base;
    int64_t k;
} isurus_env_closure_1;

static void isurus_env_drop_closure_1(void *raw) {
    isurus_env_closure_1 *e = (isurus_env_closure_1 *)raw;
    /* For each captured RC / str field: <ty>_dec(e->field); */
    /* For each captured secret field: isurus_secret_barrier + isurus_zeroize */
    (void)e;
}

static int64_t closure_1(void *raw, int64_t x) {
    isurus_env_closure_1 *e = (isurus_env_closure_1 *)raw;
    int64_t k = e->k;
    /* Body emitted with normal rc_scopes & zeroize_scopes cleanup */
    return x + k;
}

/* At closure creation site: */
isurus_env_closure_1 *_env_1 = (isurus_env_closure_1 *)malloc(sizeof(isurus_env_closure_1));
if (!_env_1) isurus_oom();
_env_1->base.hdr.rc = 1;
_env_1->base.drop = isurus_env_drop_closure_1;
_env_1->k = k; /* For RC/str captures: isurus_T_inc(cap) */
isurus_rc_live_allocs++;
isurus_fn_i64_to_i64 _c_1 = { closure_1, (void *)_env_1 };
```

**Non-capturing closure & top-level function adapter:**
- Non-capturing closure: `static int64_t closure_0(void *raw, int64_t x) { (void)raw; ... }` with `{ closure_0, NULL }`. Zero heap allocation, zero RC traffic.
- Top-level function `foo(i64) -> i64`: emit one thin adapter `static int64_t isurus_fnwrap_foo(void *raw, int64_t a0) { (void)raw; return foo(a0); }` with `{ isurus_fnwrap_foo, NULL }`.
- **Call site:** `c.fn(c.env, a, b)`. (If `c` is a complex expression, evaluate it once into a temp first.)
- **Return & early-exit cleanup:** Reuse the exact `emit_rc_scope_drops` + `zeroize_scopes` logic from regular functions (fixing the existing omission at `src/codegen_c.rs:3129`).

---

## 5. Ownership, Perceus RC & Cycle-Prevention Rules

### 5.1 Capture Semantics (Immutable-by-Value / Shared RC Only)
- **No escaping mutable borrows:** All captures in Phase 2 are **immutable snapshots** taken at closure creation time.
  - Scalar / value types (`i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `bool`, non-RC structs/enums): copied by value into `env`.
  - RC / owned types (`vec[T]`, `map[K, V]`, `str`, `fn(...)`): captured by incrementing RC (`_inc`) on creation and decrementing (`_dec`) in `isurus_env_drop_*`. Because `vec`/`map` use Perceus Copy-on-Write (`ensure_unique` when `rc > 1`), mutation outside the closure cannot alias or corrupt the snapshot inside the closure.
  - `secret[T]`: captured by value; `isurus_env_drop_*` runs `isurus_secret_barrier` + `isurus_zeroize` before `free(env)`.
  - `linear` structs: moved into the closure environment (existing `E237_CLOSURE_CAPTURE_MOVE`).
- **Ban capturing mutable bindings directly:** If a free variable is declared `let mut x`, reject capture with `E250_CLOSURE_MUT_CAPTURE` (or require explicit immutable binding `let x_snap = x;` prior to closure creation). This eliminates any expectation of shared mutable state without a heap cell/borrow checker.

### 5.2 Cycle Prevention (Guaranteed Acyclic RC Graph)
Because `isurus_rt.h` uses pure Perceus RC with no cycle collector, any reference cycle leaks forever. We prevent cycles statically with three simple, local rules:

1. **Creation-order acyclicity:** A closure expression cannot capture the binding it is initializing (`let f = fn(...) { f(...); }` is rejected with `E251_CLOSURE_SELF_CAPTURE`). Top-level recursive functions remain supported via direct calls.
2. **Container/struct cycle guard:** A `vec[fn(...)]`, `map[K, fn(...)]`, or struct holding a `Type::Fn` field can only be created/mutated with a closure whose transitive captured types cannot contain the same `fn` signature cycle, OR more strictly in Phase 2:
   - Closures capturing any value whose type is `Type::Fn`, `vec[...]`, `map[...]` containing `Type::Fn`, or a struct containing `Type::Fn` cannot be stored into that same mutable container (`v.push(f)` where `f` captures `v` is rejected with `E252_CLOSURE_RC_CYCLE`).
3. **No mutation of captured bindings:** Because captures are immutable snapshots created before the closure value exists and `Stmt::Assign` on a `Type::Fn` local cannot feed an existing closure back into its own already-constructed `env`, the `env` pointer graph is strictly a DAG ordered by creation time.

### 5.3 `Send` Safety Across `spawn`
Extend `non_send_closures` beyond direct `let f = fn(...)` bindings (`src/checker.rs:2158-2172`):
- Track `is_send_env: bool` per `Type::Fn` binding (default `true` for top-level fn ptrs and closures with only `Send` captures; `false` if any free var has `!is_send_type(&ty)` or is itself a non-`Send` closure).
- Propagate `non_send` on `let g = f;` and `g = f;`.
- Continue rejecting `spawn f(...)` with `E238_CLOSURE_NON_SEND_CAPTURE` when non-`Send`.

---

## 6. Capability & Purity Effect Propagation

### 6.1 Fix the Purity Leak (`src/checker.rs:4899-4901`)
**Current bug:**
```rust
if !uses.is_empty() {
    self.allowed_caps = uses.iter().cloned().collect();
}
```
When a closure omits `uses [...]` (`uses.is_empty()`), it currently inherits the enclosing function's full `self.allowed_caps`.

**Required rule:**
A closure's effective capability set is **always** its declared `uses` set (empty = pure):
```rust
self.allowed_caps = uses.iter().cloned().collect();
```
- **Pure closure (`fn(x: i64) -> i64 { ... }`):** `allowed_caps = {}`. Calling `print(...)` or any capability-gated builtin/function inside it fails with `E204_MISSING_CAPABILITY`.
- **Effectful closure (`fn(x: i64) -> i64 uses [IO.Write] { ... }`):**
  1. At **creation site**, every `req` in `uses` must be satisfied by the enclosing function's `allowed_caps` (existing `E239_CLOSURE_CAP_ESCAPE`).
  2. Inside the **closure body**, only `uses` are allowed (cannot access other enclosing capabilities not listed in the closure's `uses`).
  3. At **indirect call site** (`f(x)`), the caller's `allowed_caps` must satisfy every `req` in `f`'s `Type::Fn` `uses` (existing `E204_MISSING_CAPABILITY` / `E221_CAPABILITY_SCOPE_EXCEEDED`).

### 6.2 Subtyping / Assignability (`fn_types_assignable`)
Existing rule in `src/checker.rs:77-90` is already sound and stays canonical:
- **Parameters:** contravariant (`fn_types_assignable(actual_param, expected_param)`).
- **Return:** covariant (`fn_types_assignable(expected_ret, actual_ret)`).
- **Capabilities:** effect-covariant (`actual_uses ⊆ expected_uses` via `cap_satisfies`). A pure function `fn(i64) -> i64` is always assignable where `fn(i64) -> i64 uses [IO.Write]` is expected, and never the reverse.

---

## 7. Diagnostics Summary (Non-Colliding Codes)

Existing codes preserved:
- `E204_MISSING_CAPABILITY` — indirect call requires capability not in caller `uses`
- `E221_CAPABILITY_SCOPE_EXCEEDED` — indirect call exceeds scoped capability (e.g. `FFI("a")` vs `FFI("b")`)
- `E237_CLOSURE_CAPTURE_MOVE` — capturing already-moved linear variable
- `E238_CLOSURE_NON_SEND_CAPTURE` — spawning closure with non-`Send` capture
- `E239_CLOSURE_CAP_ESCAPE` — closure declares capability exceeding enclosing scope

New codes reserved for Gap 2A:
- `E249_CLOSURE_CAPTURE_UNSUPPORTED` — Phase 1: closure references free local/param variable
- `E250_CLOSURE_MUT_CAPTURE` — Phase 2: closure captures a `let mut` binding directly
- `E251_CLOSURE_SELF_CAPTURE` — Phase 2: closure references the binding it is initializing
- `E252_CLOSURE_RC_CYCLE` — Phase 2: storing a closure into a container that it captures

---

## 8. Phased Rollout Plan

### Phase 1 — Hardened Non-Capturing Function Pointers
1. **`src/parser.rs`:** Accept optional parameter labels in `Type::Fn` (`fn(x: i64) -> i64`); sort & dedup `uses` on `ExprKind::Closure`.
2. **`src/checker.rs`:**
   - Fix purity leak at lines 4899–4901 (`self.allowed_caps = uses.iter().cloned().collect();`).
   - Fix `collect_free_vars_expr` (`EnumLit`, `MatchExpr` pattern bindings, filter out module fns/builtins) and `collect_free_vars_stmt` (`Scope`, `Spawn`).
   - Emit `E249_CLOSURE_CAPTURE_UNSUPPORTED` for any captured local/param variable.
   - Ensure `fn_types_assignable` is used consistently for `let`, `assign`, `return`, and call arguments involving `Type::Fn`.
3. **`src/codegen_c.rs`:**
   - Add `rc_scopes` / `zeroize_scopes` cleanup inside `ExprKind::Closure` before returning / falling through.
4. **Tests:** Add checker & C99 compile-run tests covering pure vs. `uses [...]` closures, `E239`, `E249`, scoped `FFI("...")` closure propagation, named-fn decay, and RC-clean fallthrough with `-std=c99 -pedantic -Wall -Wextra`.

### Phase 2 — Immutable-Capture Closures (`env` Struct + Fat Pointer)
1. **`runtime/isurus_rt.h`:** Add `isurus_env_drop_fn`, `isurus_closure_env_hdr`, `isurus_closure_env_inc`, `isurus_closure_env_dec`.
2. **`src/ast.rs`:** Update `Type::is_rc()` to include `Type::Fn(_, _, _)`.
3. **`src/checker.rs`:**
   - Replace `E249` with `TypeInfo.closure_captures` population.
   - Enforce `E250_CLOSURE_MUT_CAPTURE`, `E251_CLOSURE_SELF_CAPTURE`, and `E252_CLOSURE_RC_CYCLE`.
   - Propagate `non_send_closures` across `let` aliases and assignments.
4. **`src/codegen_c.rs`:**
   - Switch `Type::Fn` typedef to fat pointer `{ fn, env }`.
   - Emit `isurus_env_closure_N`, `isurus_env_drop_closure_N`, and `closure_N(void *raw, ...)` with `_inc`/`_dec` and secret zeroization.
   - Emit `isurus_fnwrap_<name>` adapters for top-level functions used as values.
   - Wire `isurus_fn_*_inc` / `isurus_fn_*_dec` into `rc_scopes`, `vec[fn(...)]`, `map[K, fn(...)]`, and struct drops.
5. **Optional syntax sugar:** Enable `|x: i64| expr` and contextual `|x| expr` desugaring to `ExprKind::Closure`.
6. **Tests:** Verify `isurus_rc_live() == 0` at exit for capturing closures, returned closures, closures stored in `vec[fn(...)]`, COW isolation when outer `vec` is mutated after capture, secret zeroize-on-drop, and rejection tests for `E250`–`E252`.

### Phase 3 (Future, Out of Scope Here)
- YDIR backend support (`src/codegen_ydir.rs`) for non-capturing pure closures.
- Generic higher-order stdlib helpers (`vec_map`, `vec_filter`, `vec_fold`) once monomorphization (`src/mono.rs`) and Phase 2 closures are stable.
