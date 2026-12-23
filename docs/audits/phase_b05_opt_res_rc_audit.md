# P02 Audit: `is_managed_ty` for `Type::Opt` / `Type::Res` (RC Safety)

- **Repo**: `/tmp/isurus_320` (HEAD `628b1b5`, Wave O merged, read-only)
- **Date**: 2026-12-23
- **Verdict**: **Do NOT apply a one-liner fix to `is_managed_ty`.** `opt[T]` and `res[T, E]` are **unboxed C value structs** (not heap-allocated RC pointers) and currently have **no** `NAME_inc`/`NAME_dec` helpers emitted by `ISURUS_DEFINE_OPT` / `ISURUS_DEFINE_RES`. Returning `true` from `is_managed_ty` alone breaks C99 compilation across 10+ call sites. No patch file (`p02_codegen_rc.patch`) is emitted because a sound fix spans multiple interacting sites (codegen helper emission, `struct_has_rc_fields_inner`, `Stmt::Assign` prefix filter, `perceus_opt.rs`, and `Match` double-free safety) that must be compiled and tested together.

---

## 1. Ground-Truth C Representations

| Isurus Type | `Type::is_rc()` (`src/ast.rs:123`) | C Definition (`runtime/isurus_rt.h`) | Representation | `NAME_inc` / `NAME_dec` Emitted? |
|---|---|---|---|---|
| `opt[T]` | `false` | `ISURUS_DEFINE_OPT` (lines 1898–1908) | **Value struct**: `typedef struct { bool is_some; T value; } NAME;` | **No** (only `NAME_some`, `NAME_none`) |
| `res[T, E]` | `false` | `ISURUS_DEFINE_RES` (lines 1911–1924) | **Value struct w/ tagged union**: `typedef struct { bool is_ok; union { T ok; E err; } data; } NAME;` | **No** (only `NAME_ok`, `NAME_err`) |
| `vec[T]` | `true` | `ISURUS_DEFINE_VEC` (lines 1928–1960) | **RC heap pointer**: `typedef NAME_buf* NAME;` (`isurus_rc_hdr hdr`) | Yes |
| `map[K, V]` | `true` | `ISURUS_DEFINE_MAP` (lines 2750–2786) | **RC heap pointer**: `typedef NAME_buf* NAME;` (`isurus_rc_hdr hdr`) | Yes |
| `struct S` (with RC fields) | `false` (checked via `struct_has_rc_fields`) | `typedef struct { ... } isurus_struct_S;` (`src/codegen_c.rs:1454-1473`, `1558-1593`) | **Value struct** with generated `isurus_struct_S_inc`/`_dec` iterating over managed fields | Yes (when `struct_has_rc_fields(&s.name)` is true) |

Key consequence: the repo already establishes a **value-struct RC helper convention** for user `struct`s (`isurus_struct_S_inc(S s)` returns `s` after calling `field_inc(s.field)`; `isurus_struct_S_dec(S s)` calls `field_dec(s.field)`). `opt[T]` and `res[T, E]` are the exact same kind of value struct—just missing their `NAME_inc`/`NAME_dec` helpers.

Verified existing `grep -rn` confirms zero `isurus_opt_*_inc`/`_dec` or `isurus_res_*_inc`/`_dec` helpers exist anywhere in `src/` or `runtime/`.

---

## 2. Exact Defect Today (Why O10 Flagged It)

In `src/codegen_c.rs:736-763`:
```rust
fn struct_has_rc_fields_inner(&self, name: &str, visited: &mut HashSet<String>) -> bool {
    ...
    s.fields.iter().any(|f| match &f.ty {
        Type::Str => true,
        t if t.is_rc() => true,
        Type::Named(n) => self.struct_has_rc_fields_inner(n, visited),
        _ => false, // <-- Opt/Res containing managed types return false
    })
}

fn is_managed_ty(&self, ty: &Type) -> bool {
    match ty {
        Type::Str => true,
        t if t.is_rc() => true,
        Type::Named(n) => self.struct_has_rc_fields(n),
        _ => false, // <-- Opt/Res containing managed types return false
    }
}
```
And the exact mirror in `src/perceus_opt.rs:364-393` has the same gap.

**Concrete failure modes today:**
1. **Leaks in containers**: `ISURUS_DEFINE_VEC` (`src/codegen_c.rs:962-966`) and `ISURUS_DEFINE_MAP` (`src/codegen_c.rs:1170-1179`) emit `ISURUS_NOOP_RC` for `opt[T]` / `res[T, E]` elements/keys/values even when `T` or `E` is `str`, `vec`, `map`, `fn`, or a managed struct. Dropping the `vec`/`map` never decrefs the inner RC payload.
2. **COW aliasing / potential UAF in containers**: `NAME_ensure_unique` (`runtime/isurus_rt.h:1961-1977`, `2787-2803`) `memcpy`s elements and calls `ELEM_INC` / `VAL_INC`. With `ISURUS_NOOP_RC`, COW clones of `vec[opt[str]]` or `map[k, opt[vec[i64]]]` share the inner pointer without incrementing its refcount.
3. **Leaks in structs / closures / locals**: Structs with `opt[str]`/`res[str, str]` fields skip them in `isurus_struct_*_inc`/`_dec`; closure environments skip them in `env_drop` and capture-inc; `let` bindings skip scope-end drops.

---

## 3. Complete Caller Audit of `is_managed_ty` (`src/codegen_c.rs`)

All 19 call sites in `src/codegen_c.rs`:

| Line(s) | Site | Behavior if `is_managed_ty` returned `true` for `Opt`/`Res` **without** helpers | Behavior **with** generated `NAME_inc`/`NAME_dec` value helpers |
|---|---|---|---|
| `756` | `fn is_managed_ty` | Definition | Definition |
| `962` | `emit_generic_def` (`Type::Vec`) | Emits undefined `{inner_c}_inc`/`_dec` in `ISURUS_DEFINE_VEC` | Safe: `NAME_inc`/`NAME_dec` called in `push`, `ensure_unique`, `dec` |
| `1170`, `1175` | `emit_generic_def` (`Type::Map`) | Emits undefined `{kc}_inc`/`_dec` or `{vc}_inc`/`_dec` in `ISURUS_DEFINE_MAP` | Safe: called in `set`, `ensure_unique`, `dec` |
| `1576`, `1586` | Struct RC helper generation (`rc_structs`) | Emits undefined `{fct}_inc(s.field)` / `{fct}_dec(s.field)` | Safe once `struct_has_rc_fields_inner` also recurses into `Opt`/`Res` |
| `1910`, `1917`, `1918` | Match-scrutinee drop helper | Only checks `inner` / `ok_ty` / `err_ty` (nested `opt[opt[str]]` fails without helpers) | **HAZARD**: must verify scrutinee drop does not double-free with scope-end drop (`rc_scopes`) once `let x: opt[str]` is tracked! |
| `2130` | `Stmt::Let` | Emits undefined `{ct}_inc` / pushes `{ct}` to `rc_scopes` -> undefined `{ct}_dec` | Safe (subject to `Match` double-free check above) |
| `2243` | `Stmt::FieldAssign` | Emits undefined `{ct}_inc` / `{ct}_dec` | Safe |
| `2414` | `Stmt::For` (over `vec_ty`) | Only checks `Type::Vec`; unaffected directly | Unaffected |
| `2611` | `Stmt::Return` | Emits undefined `{ct}_inc` for borrowed returns | Safe |
| `2731`, `2738` | `map.set(k, v)` temp drop | Emits undefined `{ct}_dec` on temp | Safe (matches `VAL_INC`/`KEY_INC` inside `map_set`) |
| `2795` | `vec.push(arg)` temp drop | Emits undefined `{ct}_dec` on temp | Safe (matches `ELEM_INC` inside `vec_push`) |
| `3683` | `ExprKind::StructLit` field retain | Emits undefined `{ct}_inc` | Safe |
| `4256` | Closure `env_drop` | Emits undefined `{cap_ct}_dec` | Safe |
| `4351` | Closure env capture | Emits undefined `{cap_ct}_inc` | Safe |
| `4402` | `ExprKind::MatchExpr` arm retain | Emits undefined `{rct}_inc` | Safe |

### Additional Hidden Site Found (NOT calling `is_managed_ty`!)
- **`Stmt::Assign` (`src/codegen_c.rs:2178-2183`)**:
  ```rust
  if let Some(ct) = rc_ct.filter(|c| {
      c == "isurus_str"
          || c.starts_with("isurus_struct_")
          || c.starts_with("isurus_vec_")
          || c.starts_with("isurus_map_")
  }) {
  ```
  Even after adding `NAME_inc`/`NAME_dec` and updating `is_managed_ty`, reassignment of a mutable `let mut x: opt[str]` or `res[str, str]` would **silently leak** the old value unless `c.starts_with("isurus_opt_") || c.starts_with("isurus_res_")` is added here!

### Cross-File Mirror
- **`src/perceus_opt.rs:364-393`**: Duplicates `struct_has_rc_fields` and `is_managed_ty` (comment explicitly says *"mirrors codegen_c.rs::is_managed_ty"*). Must be updated in lockstep so `can_skip_rc_inc` / borrowed-param inference does not drift from codegen.

---

## 4. Recommended Sound Fix Design

Mirror the exact pattern already used for value `struct`s in `src/codegen_c.rs:1558-1593`:

1. **Add recursive predicate (`is_managed_ty` + `struct_has_rc_fields_inner`)** in both `src/codegen_c.rs` and `src/perceus_opt.rs`:
   - `Type::Opt(inner)` → `self.is_managed_ty(inner)`
   - `Type::Res(ok, err)` → `self.is_managed_ty(ok) || self.is_managed_ty(err)`
   - Guard against cycles if `struct_has_rc_fields_inner` recurses through `Opt`/`Res` into `Named(n)` (keep passing `visited: &mut HashSet<String>`).
2. **Emit forward declarations + definitions for `isurus_opt_*_inc`/`_dec` and `isurus_res_*_inc`/`_dec`** whenever `self.is_managed_ty(ty)` is true for a collected `Type::Opt` / `Type::Res`:
   - Forward-declare immediately after `ISURUS_DEFINE_OPT` / `ISURUS_DEFINE_RES` so `ISURUS_DEFINE_VEC`, `ISURUS_DEFINE_MAP`, and `rc_structs` can reference them regardless of emission order.
   - Define the bodies **after** section `4b` (`rc_structs`, line 1596) so that `{inner_c}_inc` / `{inner_c}_dec` for user structs are already defined in scope (avoiding C99 ordering errors on `opt[MyManagedStruct]` and `opt[res[str, MyManagedStruct]]`).
   - Exact generated C for `opt[T]` (where `T` is managed):
     ```c
     static inline NAME NAME_inc(NAME o) {
         if (o.is_some) { T_inc(o.value); }
         return o;
     }
     static inline void NAME_dec(NAME o) {
         if (o.is_some) { T_dec(o.value); }
     }
     ```
   - Exact generated C for `res[T, E]` (emitting only the managed arm(s)):
     ```c
     static inline NAME NAME_inc(NAME r) {
         if (r.is_ok) { T_inc(r.data.ok); } else { E_inc(r.data.err); }
         return r;
     }
     static inline void NAME_dec(NAME r) {
         if (r.is_ok) { T_dec(r.data.ok); } else { E_dec(r.data.err); }
     }
     ```
3. **Update `Stmt::Assign` filter (`src/codegen_c.rs:2178-2183`)** to include `c.starts_with("isurus_opt_") || c.starts_with("isurus_res_")`.
4. **Audit & test `Match` / `MatchExpr` ownership before merging**:
   - Check `src/codegen_c.rs:1910-1935` (scrutinee drop) vs `rc_scopes` (scope-end drop) to ensure matching an owned local `opt[str]`/`res[str, str]` does not double-free its payload.
   - Check `isurus_opt_*_some(v)` / `isurus_res_*_ok(v)` / `isurus_res_*_err(e)` call sites (do they receive borrowed aliases without `_inc`? If so, closing the leak without `_inc` on construction turns the leak into a double-free!).
   - Check `emit_pattern_match` bindings (do `Some(s)` / `Ok(s)` / `Err(e)` bindings stay borrowed or transfer ownership?).
5. **Sync `src/perceus_opt.rs:364-393`** with the same `Opt`/`Res` recursion.

---

## 5. `UNVERIFIED / GAPS`
- Did not inspect every `isurus_opt_*_some` / `isurus_res_*_ok` / `isurus_res_*_err` construction site or `emit_pattern_match` binding ownership rule in `src/codegen_c.rs` (must be audited before enabling scope-end `dec` on `opt`/`res` locals to rule out double-free).
- Did not modify or compile `/tmp/isurus_320`, so no patch file (`p02_codegen_rc.patch`) was generated.
