---
lang: en
alt_url: /th/tutorial
title: Tutorial
description: Step-by-step hands-on tutorial for Isurus v2.7.0 covering types, contracts, security taint tracking, FFI, and stdlib.
---

# Isurus Tutorial (`v2.7.0`)

Every example in this tutorial has been compiled and executed with `isurus run`. If you have not installed Isurus yet, see [Quick start](./getting-started) or try snippets in the [Playground](./playground).

## 1. Hello, World & Capabilities

Every Isurus file begins with `mod <name>`. Functions that perform side effects must declare them in `uses [...]`.

```isurus
mod hello

fn greet(name: str) -> unit uses [IO] {
    print(name)
}

fn main() -> unit uses [IO] {
    greet("Hello from Isurus!")
}
```

Run it:

```bash
isurus run hello.isr
# Hello from Isurus!
```

Removing `uses [IO]` from either `greet` or `main` produces a static capability error before any C code is generated.

## 2. Numbers, Checked Arithmetic & `bytes[N]`

Signed `i64` arithmetic traps with exit code `106` on overflow or division by zero. Use `wrapping_*` when wraparound is intentional. Unsigned types (`u8`, `u32`, `u64`) and fixed-size null-byte-safe `bytes[N]` support bitwise operations and `rotl`/`rotr`.

```isurus
mod nums

fn main() -> unit uses [IO] {
    let a: i64 = 10
    let b: i64 = 20
    print_i64(a + b)

    let w: i64 = wrapping_add(9223372036854775807, 1)
    print_i64(w)

    let x: u32 = 1
    let mask: u32 = rotl(x, 4)
    print_u32(mask)

    let key: bytes[4] = bytes_zero()
    print_i64(key.len())
}
```

Output:

```text
30
-9223372036854775808
16
4
```

## 3. Data Modeling: `struct`, `enum`, `match` & `res[T, E]`

Isurus uses tagged enums and exhaustive `match` (`E207` if any arm is missing).

```isurus
mod modeling

struct Point { x: i64, y: i64 }

enum Status {
    Ok(i64),
    Failed(str),
}

fn safe_div(a: i64, b: i64) -> res[i64, str] {
    if b == 0 {
        return Err("division by zero")
    }
    return Ok(a / b)
}

fn main() -> unit uses [IO] {
    let p: Point = Point { x: 3, y: 4 }
    print_i64(p.x + p.y)

    let s: Status = Status.Ok(200)
    match s {
        Status.Ok(code) => { print_i64(code) },
        Status.Failed(msg) => { print(msg) },
    }

    match safe_div(10, 2) {
        Ok(v) => { print_i64(v) },
        Err(e) => { print(e) },
    }
}
```

Output:

```text
7
200
5
```

## 4. Runtime Contracts (`pre` / `post`) & Debugging

Functions can declare preconditions and postconditions checked at runtime (exit code `101` on failure, with a `.isr` stack trace in non-hardened builds).

```isurus
mod contracts

fn clamp_positive(x: i64) -> i64
    pre x >= 0
    post(r) => r >= 1
{
    if x == 0 {
        return 1
    }
    return x
}

fn main() -> unit uses [IO] {
    print_i64(clamp_positive(5))
}
```

Build with debug symbols and `#line` source maps:

```bash
isurus build --debug contracts.isr -o contracts
```

## 5. Security Types: `secret[T]`, `untrusted[T]`, `canary[T]` & Linear Types

Isurus enforces security boundaries directly in the type checker:

- `secret[T]` (`E216`/`E217`/`E220`): blocks printing or branching on secrets, compares in constant time (`==`/`!=`, `ct_eq`), and wipes memory automatically on scope exit (`isurus_zeroize`).
- `untrusted[T]` (`E223`): blocks external input from reaching `FS.*`, `Proc`, or `Net.*` sinks until unwrapped via `trust(...)`.
- `linear struct` (`E219`): enforces single-use consumption (no nonce or resource reuse).
- `canary[T]` (`E224`/`E225`/`E226`): isolates honeytokens from real secrets and privileged capabilities.

```isurus
mod security

fn validate_path(raw: untrusted[str]) -> str
    post(r) => str_len(r) > 0
{
    return trust(raw)
}

fn main() -> unit uses [IO, Crypto.Rng, Deception.Alert] {
    let k1: secret[str] = secret("my-key-123")
    let k2: secret[str] = secret("my-key-123")
    print_bool(k1 == k2)

    let user_in: untrusted[str] = untrusted("./data/config.txt")
    print(validate_path(user_in))

    let _nonce: u64 = csprng_u64()
    let _decoy: canary[str] = canary("honeytoken-value")
    deception_alert("tutorial-check")
}
```

Stdout:

```text
true
./data/config.txt
```

Stderr:

```text
ISURUS DECEPTION ALERT: tutorial-check
```

## 6. Safe C FFI (`extern fn`) & Practical Stdlib

Call external C functions safely behind `uses [FFI]` (`E204_MISSING_CAPABILITY` if omitted), alongside practical stdlib helpers like `str_replace`, `path_join`, and `stdin_read_line`.

```isurus
mod ffi_stdlib

extern fn fabs(x: f64) -> f64 uses [FFI]

fn main() -> unit uses [FFI, IO] {
    let s: str = str_replace("isurus-old-docs", "old", "v1.9")
    print(s)
    print(path_join("docs/th", "tutorial.md"))
    print_f64(fabs(-3.5))
}
```

Output:

```text
isurus-v1.9-docs
docs/th/tutorial.md
3.5
```

For production deployments, build with `--hardened` to strip contract internals and stack traces from failure output (zero-oracle) and enable stack protectors:

```bash
isurus build --hardened ffi_stdlib.isr -o ffi_stdlib
```

## Next Steps

- Check the full reference in [Language and stdlib](./language)
- Inspect capability diffs and secret boundaries with `isurus audit` and `isurus audit --sarif`
- Connect AI coding agents over stdio with `isurus mcp` (see `AGENTS.md`)
