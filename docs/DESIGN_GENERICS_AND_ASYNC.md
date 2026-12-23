# Design: Monomorphized Generics, Trait Bounds & Cooperative Async/Await

- **Status:** Design RFC (Gap 2B — Language Expressiveness)
- **Baseline Audited:** `feat/wave2-hardening-tooling-v2` (`68204bb`)
- **Primary Targets:** Strict ISO C99 backend (`src/codegen_c.rs`, `runtime/isurus_rt.h`) with parity plan for `isurus-cranelift` (`src/codegen_ydir.rs`)
- **Non-Goals (Phase 1):** Runtime vtables / trait objects, dynamic dispatch, heap-boxed recursive `async` frames, multi-threaded work-stealing executor (non-atomic Perceus RC remains single-thread-per-task)

---

## 1. Repository Audit (Verified Baseline)

The following table summarizes what already exists on `feat/wave2-hardening-tooling-v2` and the concrete gaps/bugs this design closes.

| Component | Existing Capability | Verified Gap / Bug |
| :--- | :--- | :--- |
| `src/ast.rs` | `TraitDecl` (L133), `ImplDecl` (L141), `FnDecl.type_params: Vec<String>` (L217), `Type::Opt` / `Res` / `Vec` / `Map` (L27–30), `Type::Fn(params, ret, uses)` (L31), `Type::Secret` / `Untrusted` / `Canary` / `Uncertain` (L22–25), `Stmt::Scope` / `Spawn` (L298–306) | No `type_params` on `StructDecl` or `EnumDecl`; no trait bounds on type parameters; no `Type::SelfTy`; no type arguments on `Type::Named` or `ExprKind::Call`; no `is_async` on `FnDecl` or `ExprKind::Await`. `Type::c_mangled()` (L71–109) emits `Type::Named(n)` verbatim and omits `uses` from `Type::Fn`. |
| `src/main.rs` | Pipeline order at L87–91: `load_module_dag_with_context` → `mono::monomorphize_module` → `checker::check_module` → `policy::check_policy` | Running `mono` **before** `checker` drops uninstantiated generic functions (never type- or capability-checked) and forces `mono.rs` to re-implement partial type inference. |
| `src/mono.rs` | Function-only monomorphizer (`monomorphize_module`, L386–429) with `subst_type`, `unify_type`, `infer_quick_type` | 1. **Bug (L109–111):** `subst_type(&mut pr.ty, subst)` / `subst_type(ret_ty, subst)` discards the returned `Type` inside `ExprKind::Closure`.<br>2. Does not substitute `Type::Tensor`.<br>3. `infer_quick_type` (L184–213) ignores `FieldAccess`, `MethodCall`, `Index`, `MapLit`, `ResOk`/`ResErr`, `Try`, `MatchExpr`, `Closure`.<br>4. Does not specialize `StructDecl`, `EnumDecl`, `ImplDecl`, `Stmt::Spawn`, or `MethodCall`.<br>5. **No depth, instance-count, or code-size guards** — recursive generic calls loop indefinitely. |
| `src/checker.rs` | Static trait/impl validation with `E229_MISSING_TRAIT_IMPL`, `E230_TRAIT_SIG_MISMATCH`, `E231_DUPLICATE_TRAIT_IMPL` (L1445–1528). Trait method resolution at L4585–4618. Reactor builtins (`reactor_new`, `reactor_add`, `reactor_del`, `reactor_poll`, `reactor_close`) under `uses: ["Net.Listen"]` (L349–388). `Stmt::Spawn` checks `E209`, `E238`, `E215_NON_SEND_SPAWN_ARG`, `E204`, `E221` (L2463–2560). | 1. `trait_methods` (L1451, L1516) is keyed by `(target_ty.c_mangled(), method_name)` without `trait_name` — two traits sharing a method name on the same type silently overwrite each other.<br>2. `E230_TRAIT_SIG_MISMATCH` (L1494–1500) checks literal `g.ty == r.ty`, preventing generic `Self` receiver methods across types.<br>3. No generic-param bound checking before monomorphization. |
| `src/codegen_c.rs` | Built-in generic containers emitted via `collect_types()` using `ISURUS_DEFINE_OPT` (L418), `ISURUS_DEFINE_RES` (L449), `ISURUS_DEFINE_VEC` (L483), `ISURUS_DEFINE_MAP` (L684). Trait methods emitted directly as `isurus_trait_{Trait}_{TargetMangled}_{Method}` (L865–911) with **zero vtables**. `Stmt::Spawn` emits OS-thread trampolines `isurus_scope_spawn` (L1534–1627). Hardened mode shuffles struct fields & enum tags (`mtd_shuffled_indices`, L764–780); secrets zeroized via `isurus_secret_barrier` + `isurus_zeroize` (L915–921). | No emission for monomorphized generic structs/enums beyond built-in containers; no async frame struct / `switch (__state)` state-machine lowering. |
| `runtime/isurus_rt.h` | Strict ISO C99 reactor (L4730–4887): `epoll` (Linux), `kqueue` (macOS/FreeBSD), `WSAPoll` (Windows) with `ISURUS_IO_READ = 1`, `ISURUS_IO_WRITE = 2`, `ISURUS_REACTOR_MAX_FDS = 1024` (Win32). Guard constants already follow `ISURUS_MAX_*` convention (`ISURUS_MAX_PARSE_BYTES` 16 MiB, `ISURUS_MAX_JSON_DEPTH` 64, `ISURUS_MAX_CSV_COLS` 4096, `ISURUS_MAX_TOML_LINES` 65536, `ISURUS_MAX_FRAMES` 64, `ISURUS_MAX_UTF8_BYTES` 64 MiB). | `isurus_reactor_poll` returns a single ready `int64_t fd` (no event mask, no `userdata` / task handle). No `isurus_poll_status` or cooperative task scheduler primitives. |
| `src/codegen_ydir.rs` | `YDIR_VERSION = 1`, `UNSUPPORTED_EXIT_CODE = 75` (L10–14). Already rejects `trait declarations` (L268–270), `unmonomorphized generic fn` (L289–292), and `spawn statement` (L420). `needs_c99_fallback` routes `extern`, `uses [FFI]`, `Secret`, `Canary` to C99. | Needs explicit YDIR policy for monomorphized generic structs/enums, resolved trait method calls, and lowered async state machines. |

---

## 2. Monomorphized Generics & Minimal Trait Bounds (Zero Vtables)

### 2.1 Surface Syntax (Backward-Compatible)

Existing syntax uses square brackets `[...]` for type arguments (`opt[T]`, `vec[T]`, `res[T, E]`, `fn foo[T](...)` in `src/fmt.rs:48–52` and `src/parser.rs:510–516`). We keep `[...]` everywhere:

```isurus
// Bounded generic function
fn max_of[T: Ord](a: T, b: T) -> T {
    if a.cmp(b) >= 0 { return a; }
    return b;
}

// Multiple bounds with `+`
fn log_and_hash[T: Display + Hash](x: T) -> u64 uses [Io] { ... }

// Generic struct and enum
struct Pair[A, B] {
    first: A,
    second: B,
}

enum Either[L, R] {
    Left(L),
    Right(R),
}

// Trait with `Self` receiver
trait Ord {
    fn cmp(self: Self, other: Self) -> i64;
}

impl Ord for i64 {
    fn cmp(self: i64, other: i64) -> i64 {
        return self - other;
    }
}

// Optional explicit type arguments (turbofish not needed; bracket syntax matches decls)
let p = Pair[i64, str] { first: 1, second: "ok" };
let m = max_of[i64](3, 7);
```

### 2.2 AST Changes (`src/ast.rs`)

```rust
pub struct TypeParam {
    pub name: String,
    pub bounds: Vec<String>, // Trait names; e.g. ["Ord", "Display"]
    pub span: Span,
}
```

- Replace `FnDecl.type_params: Vec<String>` with `Vec<TypeParam>` (parser treats bare `T` as `bounds: vec![]`).
- Add `pub type_params: Vec<TypeParam>` to `StructDecl` and `EnumDecl`.
- Add `Type::SelfTy` (valid inside `trait` and `impl` blocks only).
- Add `Type::GenericInst(String, Vec<Type>)` (e.g. `Pair[i64, str]`), leaving `Type::Named(String)` for non-generic names and in-scope type parameters until resolved in the checker.
- Add `pub type_args: Vec<Type>` to `ExprKind::Call` and `ExprKind::StructLit` / `ExprKind::EnumLit`.
- Update `Type::c_mangled()` to:
  1. Handle `Type::GenericInst(name, args)` as `format!("{}__{}", mangle_ident(name), args.iter().map(Type::c_mangled).collect::<Vec<_>>().join("__"))`.
  2. Escape any non-`[A-Za-z0-9_]` characters and prefix user names to avoid collisions with C99 keywords or built-in `isurus_vec_*` / `isurus_opt_*` symbols.
  3. Include a canonical sorted hash of `uses` on `Type::Fn` only if effect-polymorphic function pointers are later added (Phase 1 keeps `Type::Fn` ABI identical across capabilities).

### 2.3 Pipeline Change: Check-Then-Mono (Two-Phase)

Replace `mono -> check` (`src/main.rs:88–89`) with:

1. **Pass 1 — Parse & Load DAG** (`loader::load_module_dag_with_context`).
2. **Pass 2 — Generic-Aware Type & Bound Checking** (`checker::check_module`):
   - Validate all `TraitDecl` and `ImplDecl` definitions first, substituting `Type::SelfTy -> im.target_ty` when checking `E230_TRAIT_SIG_MISMATCH`.
   - Key `trait_methods` by `(trait_name, target_ty.c_mangled(), method_name)` and keep a secondary index `(target_ty.c_mangled(), method_name) -> Vec<trait_name>` to emit `E262_AMBIGUOUS_TRAIT_METHOD` on collision instead of silently overwriting.
   - Type-check every generic `FnDecl` body **once** against its declared `TypeParam.bounds` (even if never instantiated — fixes the dead-generic blind spot). Only methods declared on traits in `T`'s bound list are callable on a value of type `T`.
   - Record resolved type instantiations (`HashMap<Span, Vec<Type>>`) and resolved method targets (`HashMap<Span, ResolvedCall>`) in `TypeInfo`.
3. **Pass 3 — Bounded Monomorphization** (`mono::monomorphize_module`):
   - Consumes `TypeInfo` instead of re-running `infer_quick_type`.
   - Specializes reachable `FnDecl`, `StructDecl`, `EnumDecl`, and `ImplDecl` methods using a worklist.
   - Rewrites `ExprKind::Call`, `ExprKind::MethodCall`, `ExprKind::StructLit`, `ExprKind::EnumLit`, `Stmt::Spawn`, and `Type::GenericInst` into concrete monomorphized AST nodes.
   - Fixes `ExprKind::Closure` (`*pr.ty = subst_type(...)` and `*ret_ty = subst_type(...)`) and adds `Type::Tensor` substitution.
   - Strips uninstantiated generic templates after verification (no unused C99 emitted).
4. **Pass 4 — Capability Policy & C99 / YDIR Codegen**:
   - `policy::check_policy` runs on the monomorphized module so capability checks cover all reachable specialized functions and trait methods.
   - Post-mono `src/codegen_c.rs` sees **only concrete types and direct function calls**.

### 2.4 Strict ISO C99 Lowering (Zero Vtables)

- **No vtables, no function-pointer dictionaries, no runtime type tags.**
- For a bound call `x.cmp(y)` where `T: Ord` is instantiated with `T = i64`:
  - `mono` replaces `T` with `i64` and rewrites the receiver call directly to `isurus_trait_Ord_i64_cmp(x, y)`.
  - Matches existing naming in `src/codegen_c.rs:870, 901`.
- For generic structs/enums (`Pair[i64, str]`):
  - `mono` emits a concrete `StructDecl { name: "Pair__i64__str", fields: [...] }` (or `EnumDecl`).
  - Existing `codegen_c.rs` struct emission (L761–775), Perceus RC `_dec` generation (L850–857), and hardened MTD field/tag shuffling (`mtd_shuffled_indices`, L764–780) apply **automatically with zero special cases**.
- **Built-in generic containers (`opt[T]`, `res[T, E]`, `vec[T]`, `map[K, V]`):**
  - Already lowered by `ISURUS_DEFINE_OPT` / `ISURUS_DEFINE_RES` / `ISURUS_DEFINE_VEC` / `ISURUS_DEFINE_MAP`.
  - When a generic function instantiates `opt[Pair[i64, str]]`, `mono` produces `Type::Opt(Box::new(Type::Named("Pair__i64__str")))`, which `collect_types()` picks up in `compound_generics` automatically.
- **Security & Ownership Rules:**
  - `secret[T]`: A generic `fn f[T]` instantiated with `T = secret[...]` inherits `isurus_secret_barrier` + `isurus_zeroize` on scope exit (`codegen_c.rs:915–921`). Trait bounds on `T` do **not** bypass `secret[T]` taint/non-branching rules unless explicitly declassified.
  - `Send` on `spawn`: `E215_NON_SEND_SPAWN_ARG` is checked *after* substitution for monomorphized `Stmt::Spawn` so `spawn worker[vec[i64]](v)` is rejected while `spawn worker[i64](n)` succeeds.
  - `Perceus RC`: `is_rc()` checks the concrete substituted type; generic functions do not box scalars (`i64`, `f64`, `bool`, `u8`, `u32`, `u64`).

### 2.5 New Diagnostic Codes (Generics & Bounds)

| Code | Condition |
| :--- | :--- |
| `E260_TRAIT_BOUND_NOT_SATISFIED` | Concrete type argument does not implement a required trait bound |
| `E261_UNKNOWN_TYPE_PARAM` | Unbound type parameter name used in signature or body |
| `E262_AMBIGUOUS_TRAIT_METHOD` | Receiver type implements multiple traits with the same method name |
| `E263_MONO_DEPTH_EXCEEDED` | Recursive generic instantiation exceeded `--max-mono-depth` |
| `E264_MONO_LIMIT_EXCEEDED` | Total monomorphized instances exceeded `--max-mono-instances` |
| `E265_CANNOT_INFER_TYPE_ARG` | Insufficient argument context to infer a type parameter (prompt user to add `[T]`) |
| `E266_MONO_CODE_SIZE_EXCEEDED` | Estimated generated C99 output exceeded `--max-mono-c-bytes` |

---

## 3. Cooperative Async/Await State-Machine Lowering

### 3.1 Design Choice: Stackless ISO C99 State Machines

Isurus targets strict ISO C99 across Linux, macOS, FreeBSD, Windows, and constrained environments without depending on `ucontext.h` (deprecated/removed on POSIX/macOS), inline assembly, or OS thread-per-task stacks. Therefore:

- Each `async fn` compiles to a **stackless state-machine frame struct** + **poll function** (`int32_t isurus_async_poll_<fn>(isurus_fut_<fn>* f, isurus_reactor_t* rx)`).
- **Single-threaded cooperative scheduling per reactor** matches Isurus's non-atomic Perceus RC (`vec[T]`, `map[K, V]`) with zero lock overhead and zero data races.
- CPU-parallel work continues to use structured OS-thread `scope { spawn ... }` guarded by `E215_NON_SEND_SPAWN_ARG`.

### 3.2 Surface Syntax & AST Changes

```isurus
async fn read_greeting(fd: i64) -> res[str, str] uses [Net.Listen] {
    let chunk = await io_read_async(fd, 1024);
    match chunk {
        ok(s) => { return ok(s); }
        err(e) => { return err(e); }
    }
}

fn main() -> i64 uses [Net.Listen] {
    let r = block_on(read_greeting(fd));
    ...
}
```

- `FnDecl`: add `pub is_async: bool`.
- `ExprKind`: add `Await(Box<Expr>)`.
- `Type`: add `Future(Box<Type>)` (mangled as `fut_{inner}`). An `async fn foo(a: A) -> R uses [C]` has external signature `fn(a: A) -> Future[R] uses [C]` from a caller's perspective.
- Built-in driver: `block_on[T](fut: Future[T]) -> T` (runs the local reactor loop until `ISURUS_POLL_READY`).

### 3.3 Frame Struct & Poll Function Layout (Strict ISO C99)

For `async fn foo(a: i64, buf: vec[u8]) -> i64 uses [Net.Listen]` with 1 `await` point:

```c
typedef enum {
    ISURUS_POLL_PENDING = 0,
    ISURUS_POLL_READY   = 1,
    ISURUS_POLL_ERR     = 2
} isurus_poll_status;

typedef struct {
    int32_t __state;        /* 0 = entry, 1..N = resume points, -1 = completed/dropped */
    int32_t __wait_fd;      /* active reactor fd if waiting on I/O, else -1 */
    int32_t __wait_events;  /* ISURUS_IO_READ | ISURUS_IO_WRITE */
    int64_t __result;       /* valid when poll returns ISURUS_POLL_READY */
    /* Parameters & locals live across at least one await point */
    int64_t a;
    isurus_vec_u8 buf;
    /* Inline storage for active child future (no heap alloc per await) */
    union {
        isurus_fut_io_read_async _aw0;
    } __child;
} isurus_fut_foo;
```

**Poll function skeleton:**

```c
static isurus_poll_status isurus_async_poll_foo(isurus_fut_foo* __f, isurus_reactor_ctx* __rx) {
    isurus_frame_push("isurus_async_poll_foo", "mod.isr", 12);
    switch (__f->__state) {
        case 0:
            __f->__child._aw0 = isurus_async_new_io_read_async(__f->fd, 1024);
            __f->__state = 1;
            /* fallthrough */
        case 1: {
            isurus_poll_status __st = isurus_async_poll_io_read_async(&__f->__child._aw0, __rx);
            if (__st == ISURUS_POLL_PENDING) {
                isurus_frame_pop();
                return ISURUS_POLL_PENDING;
            }
            if (__st == ISURUS_POLL_ERR) {
                isurus_fut_io_read_async_drop(&__f->__child._aw0);
                __f->__state = -1;
                isurus_frame_pop();
                return ISURUS_POLL_ERR;
            }
            int64_t n = __f->__child._aw0.__result;
            isurus_fut_io_read_async_drop(&__f->__child._aw0);
            /* ... continue body ... */
            __f->__result = n;
            __f->__state = -1;
            isurus_frame_pop();
            return ISURUS_POLL_READY;
        }
        default:
            isurus_frame_pop();
            return ISURUS_POLL_ERR;
    }
}
```

**Drop & Security Invariants (`isurus_fut_foo_drop`):**

1. **Perceus RC cleanup on cancel/early return:** Every RC-managed local (`vec`, `map`, `str`, RC struct) live in the current `__state` range is decremented via `{cty}_dec(__f->local)`, and any active `__child._awK` has its `_drop` called before setting `__f->__state = -1`.
2. **Secret zeroization:** Every `secret[T]` parameter or local stored in the frame struct is wiped with `isurus_secret_barrier` + `isurus_zeroize` on both normal completion (`ISURUS_POLL_READY`) and cancellation (`_drop`). Frame structs holding `secret[T]` **must not** be copied by value between tasks.
3. **Balanced stack frames:** Every exit path from `isurus_async_poll_*` calls `isurus_frame_pop()` so `ISURUS_MAX_FRAMES` (64) is never leaked across yields.
4. **No nested `await` inside `if`/`while`/`match` ambiguity:** Lowering transforms `await expr` into a temp-binding statement (`let __aw = expr;`) during a dedicated pre-codegen IR pass (Section 4.2) so `switch (__f->__state)` only ever jumps to flat basic-block labels — 100% valid ISO C99 (no Duff's device nested inside loops needed, though `switch` cases stay clean and warning-free under `-Wall -Wextra -Wpedantic`).

### 3.4 Reactor Integration (`runtime/isurus_rt.h`)

The existing `epoll` / `kqueue` / `WSAPoll` reactor (`runtime/isurus_rt.h:4730–4887`) keeps its existing `isurus_reactor_*` signatures unchanged for backward compatibility. Add a thin extended API:

```c
#define ISURUS_IO_READ  1
#define ISURUS_IO_WRITE 2
#define ISURUS_IO_ERR   4
#define ISURUS_REACTOR_MAX_EVENTS 64

typedef struct {
    int64_t fd;
    int64_t events;
    void*   task;   /* opaque pointer to scheduled task slot */
} isurus_reactor_event;

static inline int64_t isurus_reactor_add_ptr(int64_t rx, int64_t fd, int64_t events, void* task);
static inline int64_t isurus_reactor_poll_events(int64_t rx, isurus_reactor_event* out, int64_t max_events, int64_t timeout_ms);
```

- **Linux (`epoll`):** `ev.data.ptr = task;` and `epoll_wait(..., out_buf, max_events, timeout_ms)`.
- **macOS/FreeBSD (`kqueue`):** `EV_SET(..., udata = task)` and `kevent(..., out_buf, max_events, tsp)`.
- **Windows (`WSAPoll`):** Store parallel `void* tasks[ISURUS_REACTOR_MAX_FDS]` in `isurus_reactor_win_t` (reusing the existing 1024-slot table).
- **WASM / Unsupported OS:** Returns `-1` cleanly; `block_on` falls back to cooperative yield/error without UB.
- **No dynamic allocation on poll:** `isurus_reactor_event out[ISURUS_REACTOR_MAX_EVENTS]` lives on the executor's stack.

### 3.5 Capability Policy & Structured Concurrency Rules

- **Capability propagation:** Calling `foo(...)` (an `async fn`) produces a `Future[R]` carrying `foo`'s `uses [...]` set. Awaiting that future requires the caller `async fn` to declare every capability in `foo.uses` (checked by existing `cap_satisfies` logic for `E204_MISSING_CAPABILITY` and `E221_CAPABILITY_SCOPE_EXCEEDED`).
- **Policy enforcement:** `policy::check_policy` (`src/policy.rs:50`) inspects both `async fn` definitions and `block_on` callers identically to sync functions. Host/path/model allowlists (`isurus_policy_host_allowed`, etc.) remain enforced inside the leaf non-blocking runtime calls (`isurus_tcp_connect_timeout`, etc.).
- **Task lifetime & `spawn`:**
  - In Phase 2, `async fn` tasks run on the caller's single-threaded cooperative executor (inside `block_on`), so non-Send RC types (`vec[T]`, `map[K, V]`) are safe inside `async fn`.
  - Passing a `Future[T]` across OS-thread `spawn` is **rejected** in Phase 2 unless `T` and all captured frame fields satisfy `is_send_type()`.
  - `await` inside a synchronous `fn` is a compile error (`E270_AWAIT_OUTSIDE_ASYNC`).

### 3.6 New Diagnostic Codes (Async/Await)

| Code | Condition |
| :--- | :--- |
| `E270_AWAIT_OUTSIDE_ASYNC` | `await` used outside an `async fn` |
| `E271_ASYNC_RECURSION` | Direct or mutual recursive `async fn` without explicit boxing (disallowed in Phase 2) |
| `E272_ASYNC_FRAME_TOO_LARGE` | Lowered state-machine frame exceeds `--max-async-frame-bytes` |
| `E273_ASYNC_STATES_EXCEEDED` | Suspension point count exceeds `--max-async-states` |
| `E274_ASYNC_SECRET_ESCAPE` | Frame containing `secret[T]` copied or passed across thread boundary |
| `E275_ASYNC_DROP_VIOLATION` | Unawaited `Future[T]` with `uses` / linear resource dropped without polling or explicit `cancel` |

---

## 4. Compile-Time Bounds, Code-Size Guards & `isurus-cranelift` Parity Plan

### 4.1 Compile-Time Resource & Code-Size Guards

Following the repo's existing `ISURUS_MAX_*` convention (`runtime/isurus_rt.h:71–81, 217`), define configurable compiler limits (exposed via CLI flags and `isurus.toml`):

| Guard Constant / CLI Flag | Default | Purpose | Failure Code |
| :--- | :--- | :--- | :--- |
| `ISURUS_MAX_MONO_DEPTH` / `--max-mono-depth` | `16` | Caps recursive generic instantiation chain depth (`f[T] -> f[opt[T]] -> ...`) | `E263_MONO_DEPTH_EXCEEDED` |
| `ISURUS_MAX_MONO_INSTANCES` / `--max-mono-instances` | `512` | Caps total specialized functions + structs + enums emitted per module | `E264_MONO_LIMIT_EXCEEDED` |
| `ISURUS_MAX_MONO_C_BYTES` / `--max-mono-c-bytes` | `4 MiB` | Caps total generated C99 size attributed to monomorphized code | `E266_MONO_CODE_SIZE_EXCEEDED` |
| `ISURUS_MAX_ASYNC_FRAME_BYTES` / `--max-async-frame-bytes` | `65536` (64 KiB) | Prevents stack overflow when child `async` frames are embedded inline in parent unions | `E272_ASYNC_FRAME_TOO_LARGE` |
| `ISURUS_MAX_ASYNC_STATES` / `--max-async-states` | `256` | Caps `switch (__f->__state)` cases per `async fn` to keep C99 compiler compile time bounded | `E273_ASYNC_STATES_EXCEEDED` |
| `ISURUS_MAX_REACTOR_EVENTS` (runtime) | `64` | Stack-allocated batch size for `isurus_reactor_poll_events` | N/A (runtime constant) |

**Cycle Detection:**
- **Generics:** Maintain the active instantiation stack `(def_name, concrete_args)` during worklist expansion; abort with `E263` if depth exceeds limit or if a strictly growing type term (`opt[opt[...]]`) is detected for the same definition.
- **Async:** Build the `async fn` call graph over `await` edges before frame sizing; any cycle emits `E271_ASYNC_RECURSION` immediately (preventing infinite inline union size).

### 4.2 `isurus-cranelift` / YDIR Parity Plan

`src/codegen_ydir.rs` currently enforces `YDIR_VERSION = 1` and returns exit code `75` (`UNSUPPORTED_EXIT_CODE`) to fall back cleanly to C99 (`src/main.rs:1881`).

1. **Shared Lowering Position (Single Source of Truth):**
   - Both **monomorphization** and **async state-machine lowering** run on the checked AST/MIR **before** backend dispatch (`codegen_c.rs` vs `codegen_ydir.rs`).
   - Result: `isurus-cranelift` never needs to understand generic templates, trait bounds, or `async`/`await` syntax directly.
2. **Backend Parity Matrix:**

| Construct | C99 Backend (`codegen_c.rs`) | `isurus-cranelift` (`codegen_ydir.rs`) |
| :--- | :--- | :--- |
| Monomorphized generic `fn` | Supported (Phase 1) | Supported as ordinary concrete functions once `mono` emits clean concrete AST |
| Monomorphized generic `struct` / `enum` | Supported (Phase 1) | Supported as ordinary concrete `struct`/`enum` in YDIR v1 (fallback `75` only if field uses `Secret`/`Canary`) |
| Static trait method calls | Direct `isurus_trait_*` call (Phase 1) | **Phase 1:** fallback `75` (`trait declarations`, L268). **Phase 3 (YDIR v2):** lower `impl` methods into `module.functions` with mangled names and emit direct calls — zero Cranelift changes needed! |
| Lowered `async` state machine | `isurus_fut_*` struct + `switch (__state)` (Phase 2) | **Phase 2:** fallback `75` (`async` flag in `needs_c99_fallback`). **Phase 3 (YDIR v2):** emit `isurus_fut_*` struct + flat `switch` function + call to `isurus_reactor_poll_events` runtime helper. |

---

## 5. Phased Rollout & Smallest Viable Milestone (SVM)

### Phase 0 — Prerequisites & Bugfixes (1–2 days)
- Fix `ExprKind::Closure` `subst_type` discarded-return bug in `src/mono.rs:109–111` and add `Type::Tensor` substitution.
- Key `checker.rs` `trait_methods` by `(trait_name, target_ty.c_mangled(), method_name)` and add `E262_AMBIGUOUS_TRAIT_METHOD`.
- Add `ISURUS_MAX_MONO_DEPTH`, `ISURUS_MAX_MONO_INSTANCES`, and `ISURUS_MAX_MONO_C_BYTES` guards to `mono.rs`.

### Phase 1 — Smallest Viable Milestone: Bounded Generics + Zero-Vtable Traits
- Flip pipeline in `src/main.rs:88–89` to **check → mono → policy → codegen**.
- Extend `src/ast.rs` and `src/parser.rs` with `TypeParam { name, bounds }`, `StructDecl.type_params`, `EnumDecl.type_params`, `Type::SelfTy`, `Type::GenericInst`, and explicit `[T]` args on calls/literals.
- Update `checker.rs` for bound checking (`E260`–`E265`), `Self` substitution in `E230`, and checking uninstantiated generic bodies once.
- Update `mono.rs` to specialize functions, structs, enums, `impl` methods, and `Stmt::Spawn` using `TypeInfo` (retiring `infer_quick_type`).
- **Verification Gate:** Tests covering (a) generic `fn` + `struct` + `enum`, (b) trait-bounded generic dispatch with zero vtables in emitted C99, (c) `secret[T]` zeroization and `vec[T]` RC cleanup through generic instantiations, (d) `E215` rejecting `spawn gen[vec[i64]]`, (e) `E263` catching infinite recursion, (f) existing `isurus-cranelift` fallback exit `75` intact.

### Phase 2 — Cooperative `async`/`await` MVP
- Add `isurus_reactor_add_ptr` and `isurus_reactor_poll_events` to `runtime/isurus_rt.h` (Linux `epoll`, macOS/BSD `kqueue`, Windows `WSAPoll`, stub fallback).
- Add `FnDecl.is_async`, `ExprKind::Await`, `Type::Future`, and `block_on` in AST/parser/checker (`E270`–`E275`, capability propagation).
- Add `src/async_lower.rs` (post-mono, pre-codegen) emitting `isurus_fut_*` structs, `isurus_async_poll_*`, and `isurus_async_drop_*` with RC cleanup, `secret[T]` zeroization, and balanced `isurus_frame_push`/`pop`.
- Route `async` modules to C99 (`needs_c99_fallback` returns `Some("async fn")`) until Phase 3.
- **Verification Gate:** Non-blocking TCP echo test using `async fn` + `await` + `block_on` under `-Wall -Wextra -Wpedantic`, ASan/LSan clean on cancel/early-return, capability-denial test with `--deny Net.Listen`.

### Phase 3 — YDIR v2 & `isurus-cranelift` Parity + Structured Async Helpers
- Lower `impl` methods into plain functions before YDIR emission so `isurus-cranelift` executes trait calls directly.
- Expose `isurus_reactor_poll_events` to Cranelift JIT and allow lowered `isurus_fut_*` state machines in YDIR v2.
- Add `select` / `sleep_ms` / `timeout` built-in leaf futures and cooperative `async_scope`.

### Phase 4 — Deferred (Opt-In Only)
- Optional fat-pointer trait objects (`dyn Trait`) if a concrete user need arises.
- Optional heap-boxed recursive `async` frames (`box Future[T]`).

---

## 6. Key Design Decisions Summary

1. **Zero vtables in Phase 1:** Reuses Isurus's existing `isurus_trait_{Trait}_{Target}_{Method}` naming and C99 emission — deterministic performance, full MTD hardening compatibility, no indirect-call gadgets.
2. **Check-then-mono instead of mono-then-check:** Closes the uninstantiated-generic blind spot, eliminates duplicate partial inference in `src/mono.rs`, and allows accurate bound diagnostics (`E260`–`E265`).
3. **Stackless ISO C99 state machines over fibers/threads:** Compatible with non-atomic Perceus RC, `secret[T]` zeroization, Windows/POSIX/embedded targets, and existing `epoll`/`kqueue`/`WSAPoll` reactor.
4. **Hard compile-time guards by default:** Prevents monomorphization blowup and stack-overflowing inline async frames using the same `ISURUS_MAX_*` discipline already established in `runtime/isurus_rt.h`.
5. **Single lowering pass feeds both C99 and `isurus-cranelift`:** Clean fallback (`75`) during rollout, zero duplicated semantic logic across backends.
