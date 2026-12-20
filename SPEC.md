# Ur v0.1 Language Spec (AI-Learnable Summary)

Goal: fit the entire core language in a single context window.

## 1. Module Header
Every file starts with:
```text
mod <ident>
```

## 2. Types (v0.1 implemented)
- `i64` — 64-bit signed integer
- `bool` — `true` | `false`
- `str` — immutable UTF-8 string
- `unit` — empty return value `()`

Planned (v0.2): `u64`, `f64`, `byte`, `vec[T]`, `map[K, V]`, `opt[T]`, `res[T, E]`, `struct`, `enum`.

## 3. Capabilities (`uses [...]`)
Functions declare side effects explicitly on their signature:
```text
uses [IO, FS.Read, FS.Write, Net.Http, Net.Https, Env, Clock, Proc, FFI]
```
Rules:
- Capability checking is **transitive**: calling a function that requires `C` requires the caller to declare `C` in its own `uses [...]`.
- Builtins in v0.1:
  - `print(s: str) -> unit` — requires `IO`
  - `print_i64(n: i64) -> unit` — requires `IO`
  - `print_bool(b: bool) -> unit` — requires `IO`

## 4. Functions & Contracts
```text
[pub] fn <name>(<param>: <type>, ...) -> <return_type>
    [uses [<cap>, ...]]
    [pre <bool_expr>]...
    [post (<result_ident>) => <bool_expr>]...
{
    <stmt>...
}
```
- `pre` assertions execute before the function body.
- `post` assertions execute on every `return` with the return value bound to `<result_ident>`.
- Every branch on a non-`unit` function should end with `return <expr>`.

## 5. Statements
- `let [mut] <name>[: <type>] = <expr>`
- `<name> = <expr>` (requires `mut`)
- `if <cond> { ... } [else { ... }]`
- `while <cond> { ... }`
- `return [<expr>]`
- `<expr>`

## 6. Expressions
- Literals: integer (`42`), string (`"hi"`), bool (`true`, `false`)
- Identifiers & function calls: `foo(a, b)`
- Binary operators (standard precedence):
  - `||`
  - `&&`
  - `==`, `!=`, `<`, `<=`, `>`, `>=`
  - `+`, `-`
  - `*`, `/`, `%`
- Unary operators: `!`, `-`
- Grouping: `(<expr>)`

## 7. Comments
- Single-line: `// ...`

## 8. AI Self-Repair Loop
Run:
```bash
ur check --ai <file.ur>
```
Diagnostics are emitted as JSON with `code`, `line`, `col`, `message`, and optional `suggested_patch`.
Common codes:
- `E101_LEX_ERROR` — invalid token or unterminated string
- `E102_PARSE_ERROR` — syntax error
- `E201_UNKNOWN_SYMBOL` — undefined variable or function
- `E202_TYPE_MISMATCH` — incompatible types
- `E203_IMMUTABLE_ASSIGN` — assigning to non-`mut` variable
- `E204_MISSING_CAPABILITY` — caller missing required `uses [...]` capability
- `E205_ARITY_MISMATCH` — wrong number of function arguments
- `E206_UNKNOWN_CAPABILITY` — invalid capability name
