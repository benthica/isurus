# Isurus Compile-Time Declarative Macros

Isurus supports zero-dependency compile-time declarative macros expanded over the token stream before parsing (working uniformly across C99, WebAssembly, Cranelift/YDIR, SMT `prove`, and LSP).

## Syntax

### Fixed-Parameter Macros (Expressions, Statements, or Top-Level Items)

```isurus
macro define_pair!($name, $ty) {
    #[derive(Default, Hash, Ord, Eq)]
    struct $name {
        first: $ty,
        second: $ty,
    }
}

macro make_adder!($fn_name, $delta) {
    fn $fn_name(x: i64) -> i64 {
        return x + $delta
    }
}

define_pair!(Point, i64)
make_adder!(add10, 10)
```

### Variadic Repetition Macros (`$($x),*`)

```isurus
macro sum_all!($($x),*) {
    (0 $(+ $x)*)
}

macro make_vec!($($x),*) {
    [ $($x),* ]
}
```

## Guarantees & Diagnostics

- **Fast-path**: Modules without `macro <name>!(...)` definitions incur zero allocations.
- **Contextual keyword**: `macro` is recognized only when followed by `<ident>!(`, preserving backwards compatibility with existing identifiers.
- **Recursion guard**: Expansion depth is capped at 64 (`E105_MACRO_DEPTH`).
- **Arity & syntax validation**: Mismatched argument counts or malformed definitions report `E105_MACRO_ERROR` at the call site span.
