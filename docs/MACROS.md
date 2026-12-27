# Isurus Compile-Time Declarative Macros

Isurus supports zero-dependency compile-time declarative macros expanded over the token stream before parsing (working uniformly across C99, WebAssembly, Cranelift/YDIR, SMT `prove`, and LSP), including **cross-module `pub macro` exports** and **automatic hygienic local bindings**.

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

### Cross-Module Macros (`pub macro ...`)

Prefix a top-level macro definition with `pub` to export it to any module that imports it (via local sibling `import my_macros` or a `benthica/registry` / `isurus.toml` dependency alias):

```isurus
// macro_lib.isr
mod macro_lib

macro secret_add!($x) {
    (($x) + 1)
}

pub macro inc_twice!($x) {
    secret_add!(secret_add!($x))
}
```

```isurus
// main.isr
mod app
import macro_lib

pub fn main() uses [IO] {
    print(inc_twice!(40)) // 42
}
```

- **Visibility**: Only `pub macro` definitions are exported. Module-private `macro` definitions cannot be invoked directly by importers, though a `pub macro` may call private helper macros from its defining module (they are bundled internally during export without leaking into the caller's namespace).
- **Conflict & diamond handling**: Importing two modules that export conflicting `pub macro` definitions with the same name reports `E263_SYMBOL_CONFLICT`. Identical definitions (such as diamond dependencies) are deduplicated automatically.

### Automatic Hygiene (Variable-Capture Prevention)

Local bindings introduced directly by a macro body (`let [mut] x`, `for i in ...`, `for (k, v) in ...`, and `Some(v) =>` / `Ok(v) =>` / `Err(v) =>` match arm bindings) are automatically renamed per invocation (`isr_hyg_<id>_<name>`) while caller-supplied `$param` arguments remain untouched:

```isurus
pub macro swap!($a, $b) {
    let tmp = $a
    $a = $b
    $b = tmp
}

// Caller variable `tmp` is NOT captured by the macro's internal `let tmp`:
let mut tmp = 10
let mut y = 20
swap!(tmp, y) // tmp == 20, y == 10
```

- **Repeated invocations & variadic repetitions**: Each macro call and each iteration of a `$( ... )*` group introducing local bindings receives a distinct hygiene ID, preventing duplicate-binding collisions.
- **Field & item preservation**: Field accesses (`p.first`), struct literal field keys (`Point { first: first }`), item names, and parameter labels are preserved without mangling.
- **Intentional unhygienic bindings**: Writing `let $var = $val` binds the caller-supplied `$var` identifier directly without renaming.

## Guarantees & Diagnostics

- **Fast-path**: Modules with no local macro definitions and no calls to imported macros incur zero allocations.
- **Contextual keyword**: `macro` is recognized only when followed by `<ident>!(`, preserving backwards compatibility with existing identifiers.
- **Recursion guard**: Expansion depth is capped at 64 (`E105_MACRO_DEPTH`).
- **Arity & syntax validation**: Mismatched argument counts or malformed definitions report `E105_MACRO_ERROR` at the call site span.
- **Cross-module conflicts**: Divergent `pub macro` exports with the same name report `E263_SYMBOL_CONFLICT`.
