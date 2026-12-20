# Ur

**Ur** (`.ur`) is an AI-native systems programming language built around the **90/10 rule**:

- **AI writes 90%**: canonical syntax, zero lifetimes, zero GC pauses, zero macros, and structured JSON diagnostics (`ur check --ai`) for single-pass self-repair.
- **Humans audit 10%**: explicit types, transitive capabilities (`uses [...]`), and `pre`/`post` contracts surfaced directly via `ur audit`.

Named after the ancient Sumerian city — birthplace of cuneiform writing and early law codes.

## Core Goals
1. **Safer than Rust without fighting lifetimes**: value-by-default semantics + Perceus-style reference counting (planned full static reuse pass in v0.2), no `nil`, no exceptions.
2. **Compiled as fast as Go**: explicit function signatures, DAG modules, zero proc-macros, transpiling to clean C99 in v0.1 (Cranelift backend planned).
3. **Capability-based security**: functions cannot touch `IO`, `FS`, `Net`, `Env`, `Clock`, `Proc`, or `FFI` unless declared in `uses [...]`.

## Quickstart

Requires Rust (`cargo`) and a C99 compiler (`cc` / `gcc`).

```bash
cargo build --release

# 1. Human 10% audit view (signatures, capabilities, contracts only)
./target/release/ur audit examples/contracts.ur

# 2. AI 90% feedback loop (structured JSON diagnostics)
./target/release/ur check --ai examples/bad_cap.ur

# 3. Compile & run a native binary via C99
./target/release/ur run examples/hello.ur
./target/release/ur run examples/contracts.ur
```

## Example

```text
mod contracts

pub fn clamp_port(port: i64) -> i64
    pre port >= 0
    post (out) => out >= 1 && out <= 65535
{
    if port < 1 {
        return 1
    }
    if port > 65535 {
        return 65535
    }
    return port
}

pub fn main() -> i64
    uses [IO]
{
    let p = clamp_port(8080)
    print_i64(p)
    return 0
}
```

## CLI Commands (v0.1)
- `ur check [--ai] <file.ur>` — lex, parse, type-check, and verify transitive capabilities.
- `ur audit <file.ur>` — display only public/declared signatures, `uses [...]`, and contracts.
- `ur emit-c <file.ur>` — print generated C99 source to stdout.
- `ur build <file.ur> [-o <out>]` — compile to a native binary via `cc`.
- `ur run <file.ur>` — compile to a temporary native binary and execute it.

## Roadmap
- [x] **v0.1**: Zero-dependency Rust frontend (lexer, parser, type & transitive capability checker), `--ai` JSON diagnostics, `audit` view, C99 transpiler + runtime contract assertions.
- [ ] **v0.2**: `struct`, `enum`, `match` (exhaustive), `opt[T]`, `res[T, E]`, `?` propagation, and `vec[T]`.
- [ ] **v0.3**: Perceus RC static reuse analysis and `ur fmt` canonical formatter.
- [ ] **v0.4**: Structured concurrency (`scope` + `spawn`), built-in MCP server mode, and Cranelift fast dev backend.

## License
MIT
