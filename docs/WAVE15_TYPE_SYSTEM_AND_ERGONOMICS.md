# Isurus Wave 15: Type System, Concurrency & Ergonomics Reference

Deep engineering specification and cross-language comparison (Isurus Wave 15 vs Rust, Go, and TypeScript) covering four pillars of the Isurus compiler (`src/`) and zero-dependency ISO C99 runtime (`runtime/`).

> **Implementation status at base commit `c31337d`:** This document distinguishes features **shipped** in `src/`/`runtime/` today from **Wave 15 target specifications** that build directly on those foundations. Every runnable example in [`examples/isurus_wave15_showcase/`](../examples/isurus_wave15_showcase/) is verified with `isurus check`, `isurus test`, and `gcc -std=c99 -O2 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined`.

| Pillar | Shipped at `c31337d` | Wave 15 Specification / Extension |
|---|---|---|
| Traits & Dispatch | `trait` / `impl` (`E229`/`E230`/`E231`), generic bounds `[T: A + B]` via monomorphization (`src/checker.rs`, `src/mono.rs`) | Default trait methods, `dyn Trait` fat-pointer vtables with Perceus RC slots |
| Iterator Pipelines | Eager `vec` HOFs (`.map`, `.filter`, `.fold`, `.any`, `.all`, `.find`, `.count`, `.flat_map`) with capturing closures (`src/checker.rs:6356-6365`) | Zero-allocation lazy `.iter()` fusion lowering to a single C99 loop |
| Structured Async | `async fn` / `spawn` / `await` (`Task[T]`) on C99 work-stealing runtime (`runtime/isurus_async_runtime.h`), `isurus_cancel_token_t`, `isurus_async_join_all`, `isurus_async_select_first`, bounded MPMC channel | Surface `CancelToken`, `TaskGroup` nursery, `async_timeout_task`, `async_race_2`, `async_chan` |
| Error Ergonomics & Backtraces | `res[T, E]`, `opt[T]`, `?` propagation, `.is_ok()`/`.is_err()`/`.is_some()`/`.unwrap_or()`, thread-local `isurus_frames[]` call-stack trace (`runtime/isurus_rt.h:334-370`) | Programmable `backtrace_capture()` returning structured frame snapshots & extended combinators |

---

## 1. Traits, Default Methods, Generic Bounds & `dyn Trait` Fat-Pointer Vtables

### 1.1 Current Static Dispatch Pipeline (Shipped)

Isurus implements traits via **monomorphization** rather than indirect calls when type parameters are bounded:

```isurus
trait Scoreable {
    fn base_score(self: Self) -> i64
}

trait Describable {
    fn describe(self: Self) -> str
}

fn pick_higher_score[T: Scoreable + Describable](a: T, b: T) -> T {
    if a.base_score() >= b.base_score() {
        return a
    }
    return b
}
```

At compile time:
- `src/checker.rs` enforces completeness (`E229_MISSING_TRAIT_IMPL`), signature exactness (`E230_TRAIT_SIG_MISMATCH`), and coherence (`E231_DUPLICATE_TRAIT_IMPL`).
- `src/mono.rs` specializes `pick_higher_score[Order]` into `isurus_fn_pick_higher_score__Order`, directly calling `isurus_trait_Scoreable_Order_base_score(a)` with zero vtable indirection.
- **Known caveat at `c31337d`:** When a generic function `format_best[T]` calls another generic function `pick_higher_score[T]` and is instantiated with two different concrete types in the same module, nested monomorphization can resolve the inner call to the wrong specialization. Keep nested generic calls monomorphic or call trait methods directly on the secondary concrete type until `src/mono.rs` threads substitution maps per outer instantiation.

### 1.2 Wave 15 Design: Default Trait Methods

Default methods supply fallback bodies directly inside `trait` blocks. When an `impl Trait for Concrete` block omits a method that has a default body, the compiler synthesizes a concrete trampoline forwarding `Self` to `Concrete`, avoiding duplicate boilerplate while preserving full static dispatch.

### 1.3 Wave 15 Design: `dyn Trait` Fat-Pointer Vtables with Perceus RC

Unlike Go interfaces (GC-managed) or Rust `dyn Trait` (ownership-checked drop glue), Isurus uses **Perceus reference counting**. A `dyn Trait` value must carry enough information to increment, decrement, and free the erased concrete payload without knowing its static type at the drop site.

#### Memory Layout (16 bytes on 64-bit targets)

```c
/* Generated once per trait T */
typedef struct {
    void (*rc_inc)(void* data);          /* Increment Perceus refcount */
    void (*rc_dec)(void* data);          /* Decrement; free payload + box if rc == 0 */
    size_t align;                        /* Concrete payload alignment */
    size_t size;                         /* Concrete payload byte size */
    /* Trait method slots follow in declaration order */
    int64_t (*base_score)(void* data);
} isurus_vtable_Scoreable;

typedef struct {
    void* data;                          /* Heap-allocated RC-headered concrete value */
    const isurus_vtable_Scoreable* vtbl; /* Static .rodata vtable pointer */
} isurus_dyn_Scoreable;
```

#### RC Lifecycle Invariants

- **Copy / alias**: Calls `x.vtbl->rc_inc(x.data)`. For trivially copyable `isurus_struct_*` values boxed with an atomic/non-atomic header, `rc_inc` bumps the box refcount.
- **Drop / scope exit**: Calls `x.vtbl->rc_dec(x.data)`. When the refcount reaches `0`, the generated concrete `rc_dec` thunk first drops every RC-managed field inside the concrete struct (e.g., `isurus_str_dec`, `isurus_vec_*_dec`), then calls `free(box)`.
- **Early `?` return**: The same `rc_dec` thunk is emitted on every unwind path so boxed trait objects never leak under error propagation.

#### Static vs Dynamic Dispatch Trade-offs

| Dimension | Generic Bounds `[T: Trait]` (Monomorphized) | `dyn Trait` (Fat-Pointer Vtable) |
|---|---|---|
| Call overhead | Direct call / inlineable by GCC `-O2` | 1 pointer dereference + indirect call |
| Code size | One C function per `(fn, concrete_type)` | One shared function across all implementors |
| Heterogeneous `vec` | Not allowed (`vec[Order]` only) | Supported (`vec[dyn Scoreable]`) |
| Allocation | Stack / unboxed value | Heap box (for `rc_inc`/`rc_dec` erasure) |
| Compile time | Grows with instantiations | Constant per trait |

### 1.4 Cross-Language Comparison: Traits & Dispatch

| Feature | Isurus Wave 15 | Rust | Go | TypeScript |
|---|---|---|---|---|
| Conformance | Explicit `impl Trait for T` (nominal) | Explicit `impl Trait for T` (nominal) | Structural (implicit) | Structural (erased at runtime) |
| Static dispatch | Monomorphization to C99 | Monomorphization to LLVM IR | Generics (GC shape stenciling) | None (type-erased) |
| Dynamic dispatch | Fat pointer `{ data, vtbl }` + RC slots | Fat pointer `{ data, vtable }` + `drop_in_place` | Interface `{ itab, data }` + GC | JS object prototype lookup |
| Memory reclamation | Deterministic Perceus RC | Deterministic RAII `Drop` | Tracing GC | Tracing GC |

---

## 2. Zero-Allocation Lazy Iterator Fusion

### 2.1 Current Eager `vec` HOFs (Shipped)

At `c31337d`, `src/checker.rs:6356-6365` supports capturing closures (`|x| ...`) across `.map`, `.filter`, `.fold`, `.any`, `.all`, `.find`, `.count`, and `.flat_map` on `vec[T]`. Each stage returns a materialized `vec[U]`:

```isurus
let eligible: vec[i64] = amounts.filter(|a: i64| a >= min_threshold)
let scaled: vec[i64] = eligible.map(|a: i64| a * multiplier)
let mut acc: i64 = 0
for v in scaled {
    acc = acc + v
}
```

In emitted C99, each closure lowers to an explicit environment struct (`isurus_env___isurus_closure_N`) with an `isurus_closure_env_hdr` and a generated drop thunk (`isurus_env_drop___isurus_closure_N`). While safe and ASan-clean, an N-stage eager chain performs **O(N) intermediate heap allocations** and **O(N) cache passes** over memory.

### 2.2 Wave 15 Design: Single-Pass `.iter()` Loop Fusion

With lazy `.iter()`, the compiler recognizes a contiguous chain of iterator adaptors ending in a terminal consumer:

```isurus
let total: i64 = amounts
    .iter()
    .filter(|a: i64| a >= min_threshold)
    .map(|a: i64| a * multiplier)
    .take(max_items)
    .fold(0, |acc: i64, v: i64| acc + v)
```

Instead of emitting intermediate `isurus_vec_i64` allocations or virtual `next()` dispatch, the compiler fuses the pipeline into a **single strict ISO C99 `for` loop**:

```c
int64_t __acc = 0;
int64_t __taken = 0;
int64_t __len = isurus_vec_i64_len(amounts);
for (int64_t __i = 0; __i < __len && __taken < max_items; __i++) {
    int64_t a = isurus_vec_i64_get(amounts, __i);
    if (!(a >= min_threshold)) continue;       /* fused .filter */
    int64_t __mapped = a * multiplier;         /* fused .map */
    __taken++;                                 /* fused .take */
    __acc = __acc + __mapped;                  /* fused .fold */
}
```

#### Allocation & Cache Comparison

| Pipeline (`M` elements, `K` retained, `S` stages) | Eager `vec` HOFs | Lazy Fused `.iter()` |
|---|---|---|
| Heap allocations | `S` `malloc`/`realloc` chains | **0** |
| Memory passes | `S` full passes | **1** single sequential pass |
| Short-circuit (`.take(k)`, `.find(...)`) | Computes all `M` elements in prior stages | Stops immediately at element `k` |
| Perceus RC traffic | `rc_inc`/`rc_dec` per intermediate `vec` | Zero intermediate RC traffic |

### 2.3 Cross-Language Comparison: Iterator Pipelines

| Feature | Isurus Wave 15 | Rust | Go | TypeScript |
|---|---|---|---|---|
| Fusion mechanism | Compiler AST -> single C99 loop | LLVM inlining of `Iterator` state machines | `iter.Seq` closure yield (runtime calls) | Eager `Array.map/filter` (allocates per stage) |
| Zero intermediate allocs | Yes (by construction) | Yes (when inlined) | No allocations for `range func`, indirect calls remain | No (unless custom generator/library) |
| Short-circuiting | Native `break` / loop condition | Native in `try_fold`/`next` | `return false` from yield callback | No on `Array.map/filter` |

---

## 3. Structured Async Concurrency

### 3.1 C99 Work-Stealing Runtime (Shipped)

`runtime/isurus_async_runtime.h` implements a zero-dependency ISO C99 multi-core work-stealing runtime:
- **Global runtime bootstrap (`src/codegen_c.rs:3922-3965`)**: Lazily initializes `__isurus_global_rt` (`8` worker threads, queue capacity `64`) via `isurus_async_runtime_init`.
- **Surface `async fn` / `spawn` / `await`**:
  - `spawn f(args...)` allocates a trampoline argument struct, calls `isurus_async_spawn(__isurus_get_global_rt(), tramp, args, NULL, &handle)`, and returns `Task[T]`.
  - `await t` calls `isurus_async_await(&handle, &raw, -1, NULL)`, releases the task handle (`isurus_task_handle_release`), extracts `*(T*)raw`, and frees the box.
- **Core C99 primitives already in `runtime/isurus_async_runtime.h`**:
  - `isurus_cancel_token_t` (line `311`): Hierarchical parent-to-child cancellation with monotonic deadline clamping via `isurus_async_min_deadline(parent_deadline, tok->deadline_ms)` and thread-safe mutex guards (`isurus_async_mutex_t`).
  - `isurus_async_join_all` (line `1216`): Fan-in barrier awaiting all task handles.
  - `isurus_async_select_first` (line `1248`): First-completion race combinator.
  - Bounded MPMC channel (`isurus_async_chan_t`) with backpressure, timeouts, and cancellation.

### 3.2 Wave 15 Surface Primitives

| Primitive | Semantics | C99 Runtime Mapping |
|---|---|---|
| `CancelToken` | Cooperative cancellation token forming a tree; cancelling a parent propagates to all children and clamps child deadlines. | `isurus_cancel_token_t` (`mu`, `deadline_ms`, parent link) |
| `TaskGroup` | Structured nursery: spawned tasks **cannot outlive** the enclosing group scope. Returning or trapping cancels remaining siblings and joins all handles before exiting the scope. | Scoped array of `isurus_task_handle_t` + child `isurus_cancel_token_t` + cleanup barrier |
| `async_timeout_task(task, ms)` | Derives a deadline-clamped child token; returns `Err("timeout")` if the monotonic clock (`isurus_async_now_ms`) passes `deadline_ms` before completion. | `isurus_async_await(&h, &raw, timeout_ms, &tok)` |
| `async_race_2(t1, t2)` | Races two tasks concurrently; returns the first settled result and cancels the losing sibling's token. | `isurus_async_select_first` + cancel loser |
| `async_chan(cap)` | Bounded MPMC ring buffer with sender/receiver backpressure and timeout/cancel wakeups via `isurus_async_cond_t`. | `isurus_async_chan_t` |

### 3.3 Cross-Language Comparison: Structured Concurrency

| Feature | Isurus Wave 15 | Rust (Tokio) | Go | TypeScript (Node/Web) |
|---|---|---|---|---|
| Execution model | M:N work-stealing C99 thread pool | M:N work-stealing async executor | M:N goroutines (netpoller) | Single-threaded event loop + Worker threads |
| Cancellation | Hierarchical `CancelToken` tree | `tokio_util::CancellationToken` (opt-in) | `context.Context` tree | `AbortController` / `AbortSignal` |
| Nursery / leak prevention | Lexical `TaskGroup` & `scope { spawn ... }` (`E209`) | `JoinSet` / `tokio::select!` (manual) | `errgroup.Group` (library) | `Promise.all` (no auto-cancel of siblings) |
| Race primitive | `async_race_2` / `isurus_async_select_first` | `tokio::select!` | `select { ... }` | `Promise.race` (no cancellation) |
| Typed channel safety | `Send`-checked at compile time (`E215`) | `Send`/`Sync` trait bounds | Runtime race detector (`-race`) | `postMessage` structured clone |

---

## 4. Error Ergonomics & Programmable Backtraces

### 4.1 `?` Early-Return RC Cleanup (Shipped)

Every `res[T, E]` validator composed with `?` lowers to a tagged-union check in ISO C99:

```isurus
fn compute_net_total(raw_subtotal: i64, sku_count: i64, discount_bps: i64) -> res[i64, str] {
    let subtotal: i64 = parse_positive_cents(raw_subtotal)?
    let valid_skus: i64 = validate_sku_count(sku_count)?
    if discount_bps < 0 || discount_bps > 5000 {
        return Err("discount_bps out of range")
    }
    let discount: i64 = (subtotal * discount_bps) / 10000
    let shipping_fee: i64 = valid_skus * 50
    return Ok(subtotal - discount + shipping_fee)
}
```

When `?` encounters `Err(e)`:
1. All live Perceus-managed locals in the current function scope are decremented in reverse declaration order (`isurus_str_dec`, `isurus_vec_*_dec`, `isurus_enum_*_dec`).
2. `isurus_frame_pop()` unwinds the thread-local call frame.
3. The function returns `Err(e)` by value — **no exceptions, no `setjmp`/`longjmp`, no heap-allocated unwind tables**.

### 4.2 `res[T, E]` / `opt[T]` Combinators

- **Shipped (`src/checker.rs:6301-6410`)**: `.is_some()`, `.is_none()`, `.unwrap_or(default)` on `opt[T]`; `.is_ok()`, `.is_err()`, `.unwrap_or(default)` on `res[T, E]`.
- **Wave 15 extensions**: `.map(f)`, `.and_then(f)`, `.map_err(f)`, `.ok_or(err)`, and `.unwrap_or_else(f)` following the same zero-overhead inline lowering as `.unwrap_or`.

### 4.3 Call-Stack Frames & `backtrace_capture()`

`runtime/isurus_rt.h:334-370` maintains a lock-free, thread-local fixed-capacity frame stack (`ISURUS_MAX_FRAMES = 64`):

```c
typedef struct {
    const char* fn;
    const char* file;
    int line;
} isurus_frame_t;

static _Thread_local isurus_frame_t isurus_frames[ISURUS_MAX_FRAMES];
static _Thread_local int isurus_frame_top = 0;
```

- Every generated function calls `isurus_frame_push(fn_name, file, line)` on entry and `isurus_frame_pop()` before every return path (including `?` early returns).
- Under `-DISURUS_HARDENED`, `isurus_frame_push`, `isurus_frame_pop`, and `isurus_print_stacktrace` compile to empty no-ops (zero-oracle hardening: no symbol names or file paths leak in hardened binaries).
- **Wave 15 `backtrace_capture()` specification**: Snapshots `isurus_frames[0..min(isurus_frame_top, ISURUS_MAX_FRAMES)]` in reverse order into a `vec[Frame]` so programs can attach structured traces to telemetry events or error envelopes without trapping.

### 4.4 F-String Formatting Note for Jekyll / GitHub Pages

When embedding Isurus escaped-brace f-strings containing literal {% raw %}`{{`{% endraw %} or {% raw %}`}}`{% endraw %} in Markdown served by GitHub Pages (Jekyll Liquid), wrap those snippets in raw Liquid tags so Liquid does not attempt template substitution:

{% raw %}
```isurus
let summary: str = f"{{order={id}, status=ok}}"
```
{% endraw %}

### 4.5 Cross-Language Comparison: Errors & Backtraces

| Feature | Isurus Wave 15 | Rust | Go | TypeScript |
|---|---|---|---|---|
| Error model | `res[T, E]` + `?` operator | `Result<T, E>` + `?` operator | Multiple return `(T, error)` | `throw` / `try-catch` (untyped) |
| RC/resource cleanup on error | Compiler-inserted `rc_dec` before `return Err` | RAII `Drop` before `return Err` | `defer` stack | `finally` / GC |
| Stack trace capture | Thread-local `isurus_frames[]` (`64` cap, no-op in `ISURUS_HARDENED`) | `std::backtrace::Backtrace` (DWARF/symbols) | `runtime.Callers` | `new Error().stack` |
| Zero-cost when not trapping | Push/pop of 3 scalars to TLS array (elided in hardened builds) | Zero until `Backtrace::capture()` | Low (frame pointers) | Captured on every `new Error()` |

---

## 5. Runnable Verification

The companion showcase [`examples/isurus_wave15_showcase/src/main.isr`](../examples/isurus_wave15_showcase/src/main.isr) exercises traits, generic bounds, nested enum destructuring, match guards, or-patterns, capturing closures, `vec` HOF pipelines, `?` error propagation, `opt`/`res` helpers, and `async fn` / `spawn` / `await` fan-out/fan-in scoring:

```bash
isurus check examples/isurus_wave15_showcase/src/main.isr
isurus test examples/isurus_wave15_showcase/src/main.isr
isurus emit-c examples/isurus_wave15_showcase/src/main.isr > /tmp/wave15_showcase.c
gcc -std=c99 -O2 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined /tmp/wave15_showcase.c -o /tmp/wave15_showcase
/tmp/wave15_showcase
```
