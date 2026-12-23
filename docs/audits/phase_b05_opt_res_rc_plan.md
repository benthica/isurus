# Q04 Design & Line-by-Line Patch Plan: Phase B #5 (`opt[T]` / `res[T, E]` Perceus RC Safety)

- **Repo**: `/tmp/isurus_320` (HEAD `cdd0c84`, read-only)
- **Date**: 2026-12-23
- **Companion patch**: `/tmp/phase_q_agents/q04/q04_rt_opt_res_helpers.patch` (strictly non-breaking opt-in macros in `runtime/isurus_rt.h` only; zero change to existing `ISURUS_DEFINE_OPT`, `ISURUS_DEFINE_RES`, or `src/codegen_c.rs`).
- **Source audit**: `docs/audits/phase_b05_opt_res_rc_audit.md`

---

## 1. Exact C Macro Signatures (`runtime/isurus_rt.h`)

`ISURUS_DEFINE_OPT` (`runtime/isurus_rt.h:1898-1908`) and `ISURUS_DEFINE_RES` (`runtime/isurus_rt.h:1911-1924`) remain unchanged so unmanaged `opt[i64]` / `res[i64, bool]` and existing callers are unaffected. Add four opt-in value-struct RC macros immediately after each template:

```c
/* Opt-in Perceus-RC value-struct helpers for opt[T] when T is managed */
#define ISURUS_DEFINE_OPT_RC_DECL(NAME) \
    static inline NAME NAME##_inc(NAME o); \
    static inline void NAME##_dec(NAME o);

#define ISURUS_DEFINE_OPT_RC(NAME, T_INC, T_DEC) \
    static inline NAME NAME##_inc(NAME o) { \
        if (o.is_some) { T_INC(o.value); } \
        return o; \
    } \
    static inline void NAME##_dec(NAME o) { \
        if (o.is_some) { T_DEC(o.value); } \
    }

/* Opt-in Perceus-RC value-struct helpers for res[T, E] when T and/or E is managed */
#define ISURUS_DEFINE_RES_RC_DECL(NAME) \
    static inline NAME NAME##_inc(NAME r); \
    static inline void NAME##_dec(NAME r);

#define ISURUS_DEFINE_RES_RC(NAME, T_INC, T_DEC, E_INC, E_DEC) \
    static inline NAME NAME##_inc(NAME r) { \
        if (r.is_ok) { T_INC(r.data.ok); } else { E_INC(r.data.err); } \
        return r; \
    } \
    static inline void NAME##_dec(NAME r) { \
        if (r.is_ok) { T_DEC(r.data.ok); } else { E_DEC(r.data.err); } \
    }
```

Design notes:
- Matches the value-struct RC convention already used by `isurus_struct_S_inc`/`_dec` (`src/codegen_c.rs:1564-1593`).
- `ISURUS_NOOP_RC(x)` (`((void)(x))`, line 1927) can be passed for the unmanaged arm of `res[T, E]` (e.g. `res[i64, str]` passes `ISURUS_NOOP_RC, ISURUS_NOOP_RC, isurus_str_inc, isurus_str_dec`).
- Forward declarations (`*_RC_DECL`) are emitted immediately after `ISURUS_DEFINE_OPT` / `ISURUS_DEFINE_RES` so `ISURUS_DEFINE_VEC`, `ISURUS_DEFINE_MAP`, and `rc_structs` can reference `NAME_inc`/`NAME_dec` regardless of C99 emission order.
- Body definitions (`ISURUS_DEFINE_OPT_RC` / `ISURUS_DEFINE_RES_RC`) are emitted **after** section `4b` (`rc_structs`, `src/codegen_c.rs:1596`) so that `{inner_c}_inc`/`_dec` for managed user structs and nested `opt[res[...]]` are already in scope.

---

## 2. Exact Line-by-Line Patch Plan (Implementation PR)

### A. `src/codegen_c.rs`

1. **`struct_has_rc_fields_inner` (`src/codegen_c.rs:736-749`)**
   Add a helper or recurse directly through `Type::Opt` / `Type::Res` while threading `visited: &mut HashSet<String>` to prevent cycles through recursive structs:
   ```rust
   fn ty_has_rc_inner(&self, ty: &Type, visited: &mut HashSet<String>) -> bool {
       match ty {
           Type::Str => true,
           t if t.is_rc() => true,
           Type::Named(n) => self.struct_has_rc_fields_inner(n, visited),
           Type::Opt(inner) => self.ty_has_rc_inner(inner, visited),
           Type::Res(ok, err) => {
               self.ty_has_rc_inner(ok, visited) || self.ty_has_rc_inner(err, visited)
           }
           _ => false,
       }
   }
   ```
   Update line 743–748 to `s.fields.iter().any(|f| self.ty_has_rc_inner(&f.ty, visited))`.

2. **`is_managed_ty` (`src/codegen_c.rs:756-763`)**
   Delegate to `self.ty_has_rc_inner(ty, &mut HashSet::new())` (or explicitly match `Type::Opt(inner) => self.is_managed_ty(inner)` and `Type::Res(ok, err) => self.is_managed_ty(ok) || self.is_managed_ty(err)`).

3. **`emit_generic_def` (`src/codegen_c.rs:897-957`) + deferred RC defs after line 1596**
   - Add a `pending_opt_res_rc_defs: Vec<String>` field on the codegen struct (or collect `(Type, String)`).
   - In `Type::Opt(inner)` (after line 901):
     ```rust
     if self.is_managed_ty(inner) {
         self.out.push_str(&format!("ISURUS_DEFINE_OPT_RC_DECL({})\n", name));
         self.pending_opt_res_rc_defs.push(format!(
             "ISURUS_DEFINE_OPT_RC({}, {}_inc, {}_dec)\n",
             name, inner_c, inner_c
         ));
     }
     ```
   - In `Type::Res(ok, err)` (after line 934):
     ```rust
     let ok_m = self.is_managed_ty(ok);
     let err_m = self.is_managed_ty(err);
     if ok_m || err_m {
         let (ok_inc, ok_dec) = if ok_m {
             (format!("{ok_c}_inc"), format!("{ok_c}_dec"))
         } else {
             ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
         };
         let (err_inc, err_dec) = if err_m {
             (format!("{err_c}_inc"), format!("{err_c}_dec"))
         } else {
             ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
         };
         self.out.push_str(&format!("ISURUS_DEFINE_RES_RC_DECL({})\n", name));
         self.pending_opt_res_rc_defs.push(format!(
             "ISURUS_DEFINE_RES_RC({}, {}, {}, {}, {})\n",
             name, ok_inc, ok_dec, err_inc, err_dec
         ));
     }
     ```
   - Immediately after `if !rc_structs.is_empty() { self.out.push('\n'); }` (`src/codegen_c.rs:1596`), flush `self.pending_opt_res_rc_defs` in emission order.

4. **`emit_match_scrutinee_drop` (`src/codegen_c.rs:1900-1939`)**
   Replace the hand-rolled single-level `Opt`/`Res` match (lines 1909–1938) with:
   ```rust
   match ty {
       Type::Opt(_) | Type::Res(_, _) if self.is_managed_ty(ty) => {
           let ct = self.c_type(ty);
           out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
       }
       _ => {}
   }
   ```
   This handles arbitrarily nested `opt[opt[str]]`, `opt[res[str, MyStruct]]`, etc.

5. **`Stmt::Assign` RC filter (`src/codegen_c.rs:2178-2183`)**
   Add the missing `isurus_opt_` and `isurus_res_` prefixes so reassigning `let mut x: opt[str]` or `let mut r: res[str, str]` decrefs the previous value:
   ```rust
   if let Some(ct) = rc_ct.filter(|c| {
       c == "isurus_str"
           || c.starts_with("isurus_struct_")
           || c.starts_with("isurus_vec_")
           || c.starts_with("isurus_map_")
           || c.starts_with("isurus_opt_")
           || c.starts_with("isurus_res_")
   }) {
   ```

6. **CRITICAL — `ExprKind::OptSome` / `ExprKind::ResOk` / `ExprKind::ResErr` (`src/codegen_c.rs:4043-4145`)**
   Today these three constructors **only** call `{ict}_inc` when the payload is `Type::Named(n)` with `self.struct_has_rc_fields(n)` (lines 4053, 4094, 4125). They skip `_inc` for `Type::Str`, `Type::Vec`, `Type::Map`, `Type::Fn`, and nested `Opt`/`Res`!
   **Before** enabling `is_managed_ty` for `Opt`/`Res`, generalize all three to check `self.is_managed_ty(payload_ty)`:
   - `needs_inc` must be `true` when:
     - `ExprKind::Ident(v)` (for `Type::Str` skip if `self.is_immortal_str_expr(&inner.kind)`), OR
     - `ExprKind::FieldAccess { .. } | ExprKind::Index { .. }`,
     - Note: for `Ident(v)`, keeping `v` in `rc_scopes` means `v` will be decref'd at scope end, so wrapping `v` in `Some(v)` / `Ok(v)` / `Err(v)` creates a second owner and **MUST** call `{ict}_inc(v)` regardless of whether `v` is in `rc_scopes`! (Currently line 4061/4102/4133 has `!in_rc_scope(v)` — verify with ASan/LSan whether `Some(s)` on a local `s` in `rc_scopes` leaks or double-frees when `opt[str]` is also dropped at scope end.)

7. **`ExprKind::Try` (`src/codegen_c.rs:4146-4207`)**
   Line 4200 emits `return {ret_c}_err({ttmp}.data.err);` without incrementing `{ttmp}.data.err`.
   - When `inner` is owned (e.g. a call returning `res[T, str]`), moving `ttmp.data.err` out is safe because `ttmp` is not in `rc_scopes` and not decref'd by `dec_lines`.
   - When `inner` is a borrowed alias (`Self::is_borrowed_alias(&inner.kind)`), returning `ttmp.data.err` aliases the caller's error payload without `_inc` — emit `{err_ct}_inc({ttmp}.data.err)` when `self.is_managed_ty(&err_ty)` and `Self::is_borrowed_alias(&inner.kind)`.

### B. `src/perceus_opt.rs`

8. **Mirror `is_managed_ty` / `struct_has_rc_fields` (`src/perceus_opt.rs:364-393`)**
   Add `ty_has_rc(ty, structs, visited)` matching `Type::Opt(inner)` and `Type::Res(ok, err)` in lockstep with `src/codegen_c.rs` so `can_skip_rc_inc` and borrowed-parameter inference never drift from codegen.

---

## 3. `Match` Double-Free Guard Invariants

From `src/codegen_c.rs:1900-1939` (`emit_match_scrutinee_drop`) and `src/codegen_c.rs:2887-2929` (`emit_pattern_match`):

1. **Pattern bindings are borrowed views**: `Pattern::OptSome(binding)` emits `T bname = stmp.value;`, `Pattern::ResOk(binding)` emits `T bname = stmp.data.ok;`, and `Pattern::ResErr(binding)` emits `E bname = stmp.data.err;`. None call `_inc` and none push `bname` to `rc_scopes`.
2. **Borrowed scrutinees are NEVER dropped by `match`**: `emit_match_scrutinee_drop` starts with `if Self::is_borrowed_alias(&scrutinee.kind) { return; }`. Thus `let x: opt[str] = ...; match x { ... }` drops `x` exactly once via `rc_scopes` at scope end, never inside `match`.
3. **Owned temporary scrutinees are dropped ONCE after the match arms**: When `scrutinee` is a non-borrowed expression (e.g. `match make_opt_str() { Some(s) => ... }`), `emit_match_scrutinee_drop` drops `stmp` after the arms finish using the borrowed view `s`.
4. **Escaping a pattern binding requires retain (`_inc`)**: Any arm that binds `let y = s` (`Stmt::Let`, line 2130–2142), wraps `Some(s)` / `Ok(s)` / `Err(s)`, or returns `s` (`Stmt::Return`, line 2611) must increment `s` before `stmp` is dropped.

---

## 4. Required Verification Tests (`ASan` + `LSan`)

Run compiled C99 binaries with `-fsanitize=address,undefined -fno-omit-frame-pointer` (and `ASAN_OPTIONS=detect_leaks=1` / `LSan`):

1. **Containers of `opt`/`res` with managed payloads**:
   - `vec[opt[str]]`, `vec[res[str, str]]`, `vec[opt[vec[i64]]]`: push, COW clone (shared `rc > 1` mutation triggering `ensure_unique`), drop both copies -> 0 leaks, 0 UAF.
   - `map[str, opt[str]]`, `map[str, res[i64, str]]`: insert, overwrite, COW clone, drop -> 0 leaks, 0 UAF.
2. **Local lifecycle & reassignment (`Stmt::Let` + `Stmt::Assign`)**:
   - `let mut o: opt[str] = Some(s); o = Some(t); o = None` -> 0 leaks, 0 double-free.
   - `let mut r: res[str, str] = Ok(a); r = Err(b); r = Ok(c)` -> 0 leaks, 0 double-free.
3. **Structs & closures containing `opt[str]` / `res[str, str]`**:
   - Struct copy/drop with `opt[str]` and `res[MyManagedStruct, str]` fields.
   - Closure capturing `opt[str]` and `res[str, str]`, invoked after outer scope ends -> 0 UAF, 0 leaks.
4. **Nested types & C99 emission order**:
   - `opt[opt[str]]`, `opt[res[str, MyManagedStruct]]`, `res[vec[str], opt[str]]` -> clean C99 compilation with `-Wall -Wextra -Werror` and 0 leaks.
5. **`Match` & `Try` ownership**:
   - `match owned_local_opt { Some(s) => ... }` (borrowed scrutinee, no double-free).
   - `match get_opt_str() { Some(s) => let copy = s; ... }` (temp scrutinee dropped once after arm retains `copy`).
   - `let x = borrowed_res?;` early-return on `Err(e)` -> 0 double-free, 0 leaks.
6. **Existing test suite**: full `cargo test` green with no regressions in `codegen_c` or `perceus_opt`.

---

## 5. `UNVERIFIED / GAPS`
- Did not apply the full `src/codegen_c.rs` / `src/perceus_opt.rs` changes or run `cargo test` / `ASan` / `LSan` (read-only mandate on `/tmp/isurus_320`).
- Did not verify `Stmt::Return` (`src/codegen_c.rs:2611`) behavior for returning a borrowed pattern binding `bname` (not in `rc_scopes`) verbatim.
- `q04_rt_opt_res_helpers.patch` adds opt-in macros only and has been checked with `git apply --check`.
