# Generics, Inline Lambdas & Higher-Order Collection Methods

Isurus supports monomorphized generics, traits, first-class closures (including capturing closures), named function references, and higher-order methods on `vec[T]`.

## 1. Inline Lambda Syntax

In addition to explicit `fn(x: T) -> U { ... }` closures, Isurus supports concise inline lambdas in primary expression position:

```isurus
|x| x * 2
|a, b| a + b
|x: i64| -> i64 { return x + 1 }
|acc, w| { if acc.len() == 0 { return w } else { return str_concat(acc, w) } }
|| 42
```

- Single-expression bodies are desugared to `{ return <expr>; }`.
- Block bodies (`{ ... }`) use standard Isurus statements and explicit `return`.
- Omitted parameter or return type annotations are represented by `Type::infer()` (`Type::Named("_")`) internally and resolved during typechecking from the expected `Type::Fn` context and body `return` statements.
- Unambiguously coexists with bitwise OR (`|`), which only appears in infix position.
- Zero-parameter lambdas accept `|| <expr|block>`.

### Capability & Capture Rules

Inline lambdas desugar to `ExprKind::Closure` and obey all existing closure safety checks:
- Mutable variables cannot be captured (`E256_CLOSURE_MUT_CAPTURE`).
- Linear values captured by a closure are marked moved (`E237_CLOSURE_CAPTURE_MOVE`).
- Closures cannot declare capabilities exceeding the enclosing function scope (`E239_CLOSURE_CAP_ESCAPE`).

## 2. Higher-Order `vec[T]` Methods

| Method | Signature | Empty Vector Behavior |
|---|---|---|
| `xs.map(f)` | `fn(T) -> U` → `vec[U]` | Returns empty `vec[U]` |
| `xs.filter(pred)` | `fn(T) -> bool` → `vec[T]` | Returns empty `vec[T]` |
| `xs.fold(init, f)` | `init: U`, `fn(U, T) -> U` → `U` | Returns `init` (RC-retained if managed) |
| `xs.any(pred)` | `fn(T) -> bool` → `bool` | Returns `false` |
| `xs.all(pred)` | `fn(T) -> bool` → `bool` | Returns `true` |

Both **inline lambdas** and **named function references** (plus closure variables) are accepted:

```isurus
fn double_it(x: i64) -> i64 {
    return x * 2
}

fn is_even(x: i64) -> bool {
    return x % 2 == 0
}

let nums = [1, 2, 3, 4, 5]
let doubled = nums.map(double_it)
let evens = nums.filter(is_even)
let total = nums.filter(|x| x > 2).map(|x| x * 10).fold(0, |a, b| a + b)
```

### Type Inference Rules

1. `vec.map(f)`: hints `f` as `fn(T) -> _`. Parameter type is inferred as `T`; return type `U` is inferred from the callback's `return` expression(s), producing `vec[U]`.
2. `vec.filter(pred)`, `vec.any(pred)`, `vec.all(pred)`: hint `pred` as `fn(T) -> bool`. Non-`bool` return types are rejected with `E202_TYPE_MISMATCH`.
3. `vec.fold(init, f)`: infers accumulator type `U` from `init`, then hints `f` as `fn(U, T) -> U`.
4. Arity mismatches produce `E205_ARITY_MISMATCH`; non-function arguments produce `E202_TYPE_MISMATCH`.
5. Unannotated lambdas outside a contextual `fn(...) -> ...` hint report `E202_TYPE_MISMATCH` asking for an explicit parameter type annotation.

## 3. Perceus RC Ownership Guarantees (ISO C99)

All generated C99 code is verified clean under `-std=c99 -O2 -Wall -Wextra -Werror` and ASan+UBSan:

- **Chained intermediates**: receiver vectors returned by prior expressions (e.g. `nums.filter(...).map(...).fold(...)`) are materialized via `maybe_materialize_temp` and registered in `temp_drops`, so every intermediate vector is freed at statement end with zero leaks.
- **Closure environments**: non-borrowed closure arguments (inline capturing lambdas) are released via `{fn_ct}_dec({fn_tmp})` after the iteration loop. Named function trampolines carry `.env = NULL`, where env decrement is a no-op.
- **`map` on managed types (`vec[str]`, etc.)**: `isurus_vec_T_push` increments the pushed element, so `emit_vec_hof_method` decrements the freshly returned value `mv` immediately after `push`.
- **`filter` on managed types**: elements are read borrowed via `isurus_vec_T_at`; `push` retains accepted elements for the output vector.
- **`fold` with managed accumulators (`str`, etc.)**: `init` is retained if borrowed or immortal so the loop owns `acc`; after each `next = f(acc, elem)`, the previous `acc` is decremented before `acc = next`. The final `acc` is returned owned.
- **Borrowed closure parameters**: closure bodies compile with resolved concrete parameter and return types so returning a borrowed parameter (e.g. `return acc` in `fold`) retains it properly.
