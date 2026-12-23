# Phase B #5 — Automatic `struct ↔ JSON` Derive Specification (`#[derive(Json)]` / `@derive(Json)`)

- **Repository**: `/tmp/isurus_320` (HEAD `ef4b624`, Wave N merged, read-only audit)
- **Files inspected**: `src/ast.rs`, `src/lexer.rs`, `src/parser.rs`, `src/no_heap.rs`, `src/codegen_c.rs`, `runtime/isurus_rt.h`

---

## 1. Existing Attribute Syntax & Required AST / Parser / Checker Changes

### 1.1 Current State (Verified)
- **Lexer (`src/lexer.rs:381-382`)**: Both `'#'` (`TokenKind::Hash`) and `'@'` (`TokenKind::At`) are already tokenized. No lexer changes are required.
- **Parser (`src/parser.rs:132, 208-234`)**: `parse_no_heap_attrs(&mut self) -> bool` already parses both attribute styles before top-level items (including `struct`, `linear struct`, `enum`, `fn`, `extern fn`, `trait`, `impl`):
  - `#[ident]` (`TokenKind::Hash`, `TokenKind::LBracket`, ident, `TokenKind::RBracket`)
  - `@ident` (`TokenKind::At`, ident)
  - However, it **only** checks `crate::no_heap::is_no_heap_attr(&attr)` (`src/no_heap.rs:13`), discards all other attributes, and **does not parse parenthesized argument lists** such as `(Json)` or `(Json, Debug)`.
- **AST (`src/ast.rs:179-187`)**: `StructDecl` currently has no attributes/derives field:
  ```rust
  pub struct StructDecl {
      pub is_pub: bool,
      pub is_linear: bool,
      pub name: String,
      pub type_params: Vec<String>,
      pub type_param_bounds: Vec<(String, Vec<String>)>,
      pub fields: Vec<FieldDecl>,
      pub span: Span,
  }
  ```

### 1.2 Idiomatic Surface Syntax
Both forms already match Isurus's existing `#[no_heap]` / `@no_heap` convention (`src/parser.rs:212-229`, `src/no_heap.rs:929-931`):
```isurus
#[derive(Json)]
struct User {
    id: i64,
    name: str,
    score: f64,
    active: bool,
}

// Equivalent shorthand:
@derive(Json)
struct Config { ... }
```
MVP rejects `#[derive(Json)]` on `linear struct` (or emits a clear diagnostic) and on generic structs (`!type_params.is_empty()`) unless monomorphized in Phase 2.

### 1.3 Minimal AST Changes (`src/ast.rs`)
Add a reusable `Attr` struct and a `derives: Vec<String>` (or `attrs: Vec<Attr>`) field on `StructDecl` (and optionally `EnumDecl` for Phase 2):
```rust
#[derive(Debug, Clone)]
pub struct ItemAttrs {
    pub is_no_heap: bool,
    pub derives: Vec<String>,
}
```
On `StructDecl`:
```rust
pub struct StructDecl {
    pub is_pub: bool,
    pub is_linear: bool,
    pub name: String,
    pub type_params: Vec<String>,
    pub type_param_bounds: Vec<(String, Vec<String>)>,
    pub derives: Vec<String>, // NEW: e.g. ["Json"]
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}
```

### 1.4 Minimal Parser Changes (`src/parser.rs`)
Replace `parse_no_heap_attrs(&mut self) -> bool` with `parse_item_attrs(&mut self) -> ItemAttrs`:
1. In both `TokenKind::Hash` + `[` and `TokenKind::At` arms, after reading `attr`:
   - If `crate::no_heap::is_no_heap_attr(&attr)` → `attrs.is_no_heap = true`.
   - Else if `attr == "derive"` and `self.peek().kind == TokenKind::LParen`:
     - Consume `(`, parse comma-separated idents (e.g., `Json`), consume `)`.
     - Push each derive name into `attrs.derives`.
   - Allow trailing optional comma inside `derive(Json,)`.
2. Pass `attrs.derives` into `parse_struct(is_pub, is_linear, attrs.derives, span)` (`src/parser.rs:143, 148, 348`).
3. Keep `trait`/`impl` method parsing (`src/parser.rs:242, 261`) reading `parse_item_attrs().is_no_heap`. (If `derives` is non-empty on a `fn`/`trait`/`impl`, emit a parser error: `"#[derive(...)] is only supported on struct declarations"`.)

### 1.5 Checker & Codegen Registration
- **Checker (`src/checker.rs`)**: For every `StructDecl` with `derives.contains("Json")`:
  1. Reject unknown derive names (`"unknown derive '...'"`).
  2. Validate that every field type is JSON-serializable for the active phase (MVP vs Phase 2).
  3. Reject `is_linear == true` and generic structs in MVP (clear span-annotated error).
  4. Register two synthesized top-level functions (or inherent methods in Phase 2):
     - `<Struct>_to_json(v: <Struct>) -> str`
     - `<Struct>_from_json(raw: str) -> res[<Struct>, str]`
     *(Note: Isurus's built-in option/result types are `opt[T]` and `res[T, E]`, per `src/ast.rs:63-64`.)*
- **Runtime section gating (`src/codegen_c.rs:140-258`)**: When any struct has `derive(Json)`, ensure the emitted C references `isurus_strbuf_`, `isurus_raw_json_is_valid`, and `isurus_jx_` so `filter_runtime_header` keeps both `STRBUF` (`isurus_strbuf_*`, `ISURUS_STRBUF_*`) and `STDLIB_V26` (`isurus_jx_*`, `isurus_raw_json_*`) sections in the generated C99 output.

---

## 2. Generated C99 Function Signatures & Emission Strategy

### 2.1 Existing Runtime Helpers Verified in `runtime/isurus_rt.h`
| Helper | Line | Return / Ownership | Notes |
|---|---|---|---|
| `isurus_raw_json_get(isurus_str json, isurus_str key)` | `1427` | `isurus_str` (**RC-owned**, `isurus_str_own`) | Copies raw value slice without unescaping strings; enforces `ISURUS_MAX_PARSE_BYTES` (16 MiB). Stack depth buffer is fixed `char stack[256]`. |
| `isurus_raw_json_is_valid(const char* s)` | `6345` | `bool` | Full recursive validation using `isurus_jx_value` with `ISURUS_MAX_JSON_DEPTH = 64` and `ISURUS_MAX_PARSE_BYTES`. |
| `isurus_jx_obj_find(const char* json, const char* key, const char** vs_out, const char** ve_out)` | `6438` | `int` (zero-copy slice) | Decodes escaped object keys and returns `[vs, ve)` slice inside `json`. Assumes valid JSON. |
| `isurus_jx_decode_string(const char* start, const char* end)` | `6386` | `char*` (raw `malloc`, caller owns) | Unescapes `\n`, `\"`, `\uXXXX` + surrogate pairs to UTF-8. **Caller must pass to `isurus_str_own()` or `free()`**. |
| `isurus_raw_json_get_str(const char* json, const char* key)` | `6487` | `char*` (**arena-tracked!**) | Calls `isurus_arena_track(isurus_jx_decode_string(vs, ve))`. **Do NOT call `isurus_str_dec()` directly on it without RC transfer/dup!** |
| `isurus_raw_json_get_i64(const char* json, const char* key, int64_t* out)` | `6522` | `bool` | Strict integer parser (`isurus_jx_range_i64`); rejects leading zeros, fractions, exponents, overflow (`INT64_MIN..INT64_MAX`). |
| `isurus_raw_json_get_bool(const char* json, const char* key, bool* out)` | `6529` | `bool` | Exact `"true"` / `"false"` match. |
| `isurus_raw_json_array_len(const char* json, int64_t* out)` | `6540` | `bool` | Validates and counts array elements. |
| `isurus_raw_json_array_at(const char* json, int64_t idx)` | `6560` | `char*` (**arena-tracked!**) | Returns raw slice copy of element `idx`. |
| `isurus_raw_json_field_str / _i64 / _bool / _raw` | `6702-6774` | `const char*` (RC-owned) | Good for 1–3 field small structs with `isurus_raw_json_object_{1,2,3}`. |
| `isurus_raw_json_object_1 / _2 / _3 / _build` | `6655-6827` | `const char*` (RC-owned) | Concatenates pre-formatted field strings. Allocates per-field intermediate strings if used naively. |
| `isurus_strbuf_new / _push / _push_i64 / _push_json_str / _finish_own / _free` | `8246-8412` | `isurus_str` (RC-owned via `_finish_own`) | Single growable buffer, zero intermediate field-string allocations. |
| `isurus_f64_to_str(double x)` | `1413` | `isurus_str` (RC-owned) | Uses `snprintf(buf, 48, "%.15g", x)`. **Gap**: `NaN`/`Inf` produce non-JSON tokens; `%.15g` is not always full IEEE-754 round-trip (`%.17g` is). |

### 2.2 Encode Signature & Recommended Emission
For a struct `S` (C type `S`, or mangled name if scoped):
```c
static inline isurus_str S_to_json(S v);
```
- **Recommended primary path (`isurus_strbuf_*`)** — handles arbitrary field counts, nested structs, and `vec[T]` in a single buffer without leaking per-field RC temporaries:
  ```c
  static inline int S_write_json(isurus_strbuf* sb, S v) {
      if (isurus_strbuf_push(sb, "{", 1u) != 0) return -1;
      /* field 0: i64 */
      if (isurus_strbuf_push(sb, "\"id\":", 5u) != 0) return -1;
      if (isurus_strbuf_push_i64(sb, v.id) != 0) return -1;
      /* field 1: str */
      if (isurus_strbuf_push(sb, ",\"name\":", 8u) != 0) return -1;
      if (isurus_strbuf_push_json_str(sb, v.name) != 0) return -1;
      /* field 2: bool */
      if (isurus_strbuf_push(sb, ",\"active\":", 10u) != 0) return -1;
      if (v.active) {
          if (isurus_strbuf_push(sb, "true", 4u) != 0) return -1;
      } else {
          if (isurus_strbuf_push(sb, "false", 5u) != 0) return -1;
      }
      /* field 3: f64 (guard NaN/Inf -> null or error) */
      if (isurus_strbuf_push(sb, ",\"score\":", 9u) != 0) return -1;
      if (isfinite(v.score)) {
          char fbuf[48];
          int fn = snprintf(fbuf, sizeof(fbuf), "%.17g", v.score);
          if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;
          if (isurus_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;
      } else {
          if (isurus_strbuf_push(sb, "null", 4u) != 0) return -1;
      }
      return isurus_strbuf_push(sb, "}", 1u);
  }

  static inline isurus_str S_to_json(S v) {
      isurus_strbuf sb = isurus_strbuf_new();
      if (S_write_json(&sb, v) != 0) {
          isurus_strbuf_free(&sb);
          return isurus_str_own(strdup("null")); /* or OOM trap */
      }
      isurus_str out = isurus_strbuf_finish_own(&sb);
      isurus_strbuf_free(&sb);
      return out;
  }
  ```
- **Alternative fast path for flat 1–3 field structs (`json_raw_field_*` + `json_raw_object_{1,2,3}`)**:
  If a caller explicitly prefers the existing `json_raw_field_*` helpers for flat structs with `i64`/`bool`/`str` fields, **every** returned field string MUST be released via `isurus_str_dec()` immediately after `isurus_raw_json_object_{1,2,3}(f1, ...)` returns:
  ```c
  isurus_str f1 = (isurus_str)isurus_raw_json_field_i64("id", v.id);
  isurus_str f2 = (isurus_str)isurus_raw_json_field_str("name", v.name);
  isurus_str out = (isurus_str)isurus_raw_json_object_2(f1, f2);
  isurus_str_dec(f1);
  isurus_str_dec(f2);
  return out;
  ```
  Notice `isurus_strbuf_*` avoids these extra `malloc`/`free`/RC-table operations and works uniformly for any field count.

### 2.3 Decode Signature & Recommended Emission
```c
static inline isurus_res_S_str S_from_json(isurus_str raw);
```
Internal depth-bounded helper (prevents unbounded recursion across nested structs and `vec[T]`):
```c
static inline isurus_res_S_str S_from_json_depth(const char* raw, int depth);
```
Top-level wrapper validates once against `ISURUS_MAX_PARSE_BYTES` and `ISURUS_MAX_JSON_DEPTH`:
```c
static inline isurus_res_S_str S_from_json(isurus_str raw) {
    if (!raw || !isurus_raw_json_is_valid(raw)) {
        return isurus_res_S_str_err("invalid json");
    }
    return S_from_json_depth(raw, 0);
}
```
Inside `S_from_json_depth(const char* raw, int depth)`:
1. If `depth >= ISURUS_MAX_JSON_DEPTH` return `err("json nesting depth exceeded")`.
2. Ensure leading non-whitespace byte is `'{'`.
3. For each field `k`:
   - Call `isurus_jx_obj_find(raw, "k", &vs, &ve)`.
   - If missing:
     - For required fields → cleanup already-decoded owned fields, return `err("missing field: k")`.
     - For `opt[T]` (Phase 2) → set field to `none()`.
   - Decode using exact slice `[vs, ve)`:
     - `i64`: `isurus_jx_range_i64(vs, ve, &out.k)` (already in `runtime/isurus_rt.h:6495`).
     - `bool`: exact `"true"` / `"false"` check on `[vs, ve)`.
     - `f64`: copy token to stack buffer (max 64 bytes) or `strtod` checking `end == tok + len` and `isfinite(val)`.
     - `str`: require `*vs == '"' && ve >= vs + 2 && *(ve - 1) == '"'`; call `isurus_str_own(isurus_jx_decode_string(vs, ve))` so the field is **Perceus RC-owned** (never `isurus_raw_json_get_str`, which is arena-tracked!).
     - Nested struct `Sub`: require `*vs == '{'`, copy `[vs, ve)` (or pass bounded range in Phase 2), call `Sub_from_json_depth(sub_str, depth + 1)`.
   - Note: using `isurus_jx_obj_find` + `isurus_jx_decode_string` + `isurus_jx_range_i64` avoids re-running `isurus_raw_json_is_valid(raw)` on every single field ($O(F \cdot N)$ instead of $O(F \cdot N)$ full recursive parses).

*(If integrating with the high-level `isurus_raw_json_get` helper instead of `isurus_jx_obj_find`, every call returns an RC-owned raw token that MUST be freed with `isurus_str_dec(tok)` on both success and error paths, and string values must additionally be unescaped.)*

---

## 3. Supported Field Types (MVP vs Phase 2)

| Isurus Type (`src/ast.rs`) | C99 Type | Phase | Encode | Decode |
|---|---|---|---|---|
| `i64` | `int64_t` | **MVP** | `isurus_strbuf_push_i64` | `isurus_jx_range_i64` (strict integer, no float/leading-0) |
| `f64` | `double` | **MVP** | `snprintf("%.17g")` if `isfinite`, else `null` | JSON number check + `strtod` + `isfinite` |
| `bool` | `bool` | **MVP** | `"true"` / `"false"` | exact `"true"` / `"false"` |
| `str` | `isurus_str` | **MVP** | `isurus_strbuf_push_json_str` | `isurus_str_own(isurus_jx_decode_string(vs, ve))` |
| Nested `struct` | `Sub` | **MVP** | `Sub_write_json(sb, v.field)` | `Sub_from_json_depth(sub_json, depth + 1)` |
| `vec[T]` | `isurus_vec_T` | **Phase 2** | `[` + comma-separated elem encoders + `]` | Validate `[...]`, iterate with `isurus_jx_value` (or `isurus_raw_json_array_len`), push RC-owned elements, `isurus_vec_T_dec` on error |
| `opt[T]` (`Option[T]`) | `isurus_opt_T` | **Phase 2** | `is_some ? encode(v.val) : "null"` | Missing key or literal `null` → `none()`, else decode `T` → `some(x)` |
| `map[str, V]` | `isurus_map_str_V` | **Out of scope** | Phase 3 | Phase 3 |
| `enum`, `res[T, E]`, `bytes[N]`, `tensor`, `fn`, `secret[T]` | — | **Out of scope** | Reject in checker (`secret[T]` must never auto-serialize!) | Reject in checker |

**Note on `Option[T]` naming**: In Isurus, optional types are written `opt[T]` (`Type::Opt` in `src/ast.rs:29, 63`). The checker should map `opt[T]` directly.

---

## 4. Memory / RC Safety & Hardening Invariants

1. **Zero `ISURUS_NOOP_RC` leaks**:
   - In `src/codegen_c.rs:756-763`, `is_managed_ty` returns `true` for `Type::Str`, `Type::Vec(_)`, `Type::Map(_, _)`, `Type::Fn(_, _, _)`, and `Type::Named(n)` where `struct_has_rc_fields(n)`.
   - It returns `false` for `Type::Opt(_)` and `Type::Res(_, _)`, which causes `ISURUS_DEFINE_VEC` (`src/codegen_c.rs:962-966`) and `ISURUS_DEFINE_MAP` (`src/codegen_c.rs:1170-1179`) to emit `ISURUS_NOOP_RC` for `opt[str]`/`res[...]` elements.
   - **Invariant**: Every generated `<Struct>_from_json` and `<Struct>_to_json` must:
     - For `str` fields, always wrap `isurus_jx_decode_string(...)` with `isurus_str_own(...)` (RC=1). **Never** store an `isurus_raw_json_get_str()` or `isurus_raw_json_array_at()` pointer directly into a struct or `vec[str]`, because those functions use `isurus_arena_track()` (`runtime/isurus_rt.h:6492, 6580`), NOT the Perceus RC table (`isurus_str_own`). Mixing arena pointers with `isurus_str_dec()` causes leaked/unbalanced RC counts or double-frees on `arena_reset()`.
     - On **any** decode error at field `k`, execute a `goto fail;` cleanup block that calls `<field_ty>_dec` (i.e., `isurus_str_dec`, `isurus_vec_T_dec`, or nested `Sub_dec`) for every previously initialized managed field `0..k-1`.
     - If `isurus_vec_T_push(vec, elem)` takes ownership via `ELEM_INC` (check `ISURUS_DEFINE_VEC`), caller MUST call `ELEM_DEC(elem)` immediately after `push` (matching the existing `isurus_stdlib_str_split` pattern at `src/codegen_c.rs:985-987`).
     - `isurus_strbuf` must always be freed with `isurus_strbuf_free(&sb)` on both normal return (after `isurus_strbuf_finish_own(&sb)`) and error return.
     - In Phase 2, `is_managed_ty` must be extended (or generated destructors emitted) for `opt[T]` containing managed `T`, so `vec[opt[str]]` does not fall back to `ISURUS_NOOP_RC`.
2. **Error Handling on Missing / Wrong-Type Fields**:
   - Missing required key → `err("missing field: <name>")`.
   - Wrong JSON type (e.g., string for `i64`, float `1.5` for `i64`, `"true"` for `bool`, number for `str`, array for nested struct) → `err("invalid type for field: <name>")`.
   - Integer overflow (`> INT64_MAX` or `< INT64_MIN`) → `err("invalid type for field: <name>")` (handled by `isurus_jx_range_i64`).
   - Malformed JSON / trailing garbage / unclosed string / invalid UTF-8 escape → `err("invalid json")` (caught up front by `isurus_raw_json_is_valid`).
   - Non-object top-level JSON (`[]`, `123`, `"hi"`, `null`) → `err("expected json object")`.
3. **Unknown-Field Policy**:
   - **Default (MVP)**: **Ignore unknown fields** (forward-compatible schema evolution). Unknown keys still pass full syntax validation via `isurus_raw_json_is_valid`.
   - **Phase 2 extension**: Optional `@derive(Json(deny_unknown_fields))` emitting a key-allowlist scan during decode.
4. **Nesting Depth & Size Caps**:
   - Reuse existing runtime constants (`runtime/isurus_rt.h:71-75`):
     - `ISURUS_MAX_PARSE_BYTES = 16 MiB`
     - `ISURUS_MAX_JSON_DEPTH = 64`
   - Pass `depth + 1` into every recursive nested struct and `vec[T]` decode call; fail cleanly with `err("json nesting depth exceeded")` when `depth >= ISURUS_MAX_JSON_DEPTH`.
5. **Security / Information-Leak Policy**:
   - Forbid `#[derive(Json)]` on any struct containing a `secret[T]` field unless an explicit opt-in is added later (consistent with Isurus's secret-taint discipline).

---

## 5. End-to-End Test Matrix (Round-Trip + RC Leak + Fuzz)

| ID | Category | Test Case | Expected Result |
|---|---|---|---|
| T1 | Parser/AST | `#[derive(Json)] struct A { x: i64 }` and `@derive(Json) struct B { x: i64 }` | Both parse identically, `derives == ["Json"]`. |
| T2 | Parser/AST | `#[no_heap]` + `#[derive(Json)]` stacked on same item; `#[derive(Json)]` on `fn` | Stacking works; `fn` target emits diagnostic. |
| T3 | Round-trip (MVP) | Flat struct with `i64` (`0`, `INT64_MIN`, `INT64_MAX`), `f64` (`0.0`, `-3.141592653589793`, `1e-30`), `bool`, `str` (empty, ASCII, UTF-8, `\"\\\n\r\t\u0001`) | `S_from_json(S_to_json(v))` equals `v` field-for-field. |
| T4 | Round-trip (Nested) | 3-level nested structs (`Outer -> Mid -> Inner`) with `str` fields | Exact round-trip; `isurus_str_rc_live_allocs == 0` at exit. |
| T5 | Error paths | Missing required field; wrong type for each field (`"123"` for `i64`, `1.5` for `i64`, `"true"` for `bool`, `123` for `str`, `null` for non-opt); non-object root (`[]`, `null`) | Returns `err(...)`, **no crash, no leak** (including when earlier fields were already decoded `str`s!). |
| T6 | Unknown fields | Extra keys with nested objects/arrays/escaped quotes before and after known fields | Ignored cleanly; known fields decode correctly. |
| T7 | Depth & size caps | 65-level nested JSON object; input > `ISURUS_MAX_PARSE_BYTES` | Returns `err(...)` without stack overflow or OOM. |
| T8 | `f64` edge cases | `NaN`, `+Inf`, `-Inf` on encode; `1e309` (overflow) and `1.5` for `i64` on decode | Encode emits `null` (valid JSON, never `nan`/`inf`); decode rejects invalid/overflowing numbers. |
| T9 | Key escaping | JSON input with `\u006eame` matching field `name` | Matched properly via `isurus_jx_decode_string` inside `isurus_jx_obj_find`. |
| T10 | Phase 2 `vec[T]` / `opt[T]` | Empty `vec`, `vec[str]`, `vec[Sub]`, `opt[i64]` present/`null`/omitted, `vec[opt[str]]` | Exact round-trip; zero leaks under ASan/LSan (`-fsanitize=address,leak`). |
| T11 | RC / ASan / Fuzz | 100k mutated/random inputs fed to `S_from_json` compiled with `-fsanitize=address,undefined` | Zero UB, zero crashes, zero heap/RC leaks (`isurus_str_rc_live_allocs` balanced). |
| T12 | Negative checker | `#[derive(Json)]` on `linear struct`, generic `struct Box[T]`, struct with `secret[bytes[32]]`, unknown `#[derive(Bogus)]` | Rejected cleanly at compile time with span-annotated diagnostics. |
