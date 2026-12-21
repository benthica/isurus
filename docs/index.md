---
lang: en
alt_url: /th/
title: Overview
---

# Write 90% with AI. Audit the 10% that matters.

<p class="lead">Ur is a systems programming language compiled by a zero-dependency Pure Rust compiler to C99 on Linux, macOS and Windows. It tracks capabilities, contracts, and memory ownership at compile time without lifetime annotations or garbage-collection pauses.</p>

<div class="lab-row"><a class="primary-link" href="{{ '/download' | relative_url }}">Download Ur</a><a href="{{ '/playground' | relative_url }}">Try the playground →</a></div>

<figure class="ratio-figure">
  <div class="ratio-bar" role="img" aria-label="90 percent written by AI, 10 percent audited by humans">
    <div class="ratio-ai">90% written by AI via ur mcp</div>
    <div class="ratio-human">10% audit</div>
  </div>
  <figcaption class="ratio-caption">Human reviewers inspect only capabilities, data models, public signatures, and contracts with <code>ur audit</code>.</figcaption>
</figure>

## What the human reviews

Instead of reading every line of generated implementation, `ur audit` and `ur audit --diff` isolate the security boundary of a module: declared capabilities (`uses [...]`), `struct` and `enum` layouts, and `pre`/`post` contracts.

```ur
mod safe_service

pub fn clamp_non_neg(x: i64) -> i64
  pre x >= -1000
  post (r) => r >= 0
{
  if x < 0 {
    return 0
  }
  return x
}

pub fn fetch_status(url: str) -> res[str, str] uses [Net.Http] {
  let body = http_get(url)?
  return Ok(body)
}

pub fn main() uses [IO] {
  print_i64(clamp_non_neg(-5))
  print_i64(clamp_non_neg(42))
}
```

## Core guarantees

- **Compiler-enforced capabilities**: Every side effect (`IO`, `FS.Read`, `FS.Write`, `Env`, `Clock`, `Net.Http`, `Proc`) is verified transitively and can be blocked project-wide in `ur.toml` or via `--deny`.
- **Perceus reference counting**: `vec[T]` and `map[K, V]` reuse memory in place when unique (`rc == 1`), copy on write when shared (`rc > 1`), and free deterministically with zero leaks.
- **Structured concurrency**: `scope { spawn fn(args...) }` runs on native threads and joins automatically before leaving the block (`E209_SPAWN_OUTSIDE_SCOPE`).
- **Contract auto-fuzzing**: `ur fuzz` compiles a C99 harness for pure contracted functions and reports exact counterexamples when a `post` condition fails.
- **Built-in MCP server**: `ur mcp` exposes 8 JSON-RPC 2.0 tools (`ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_test`, `ur_fmt`, `ur_emit_c`, `ur_run`) plus built-in `ur lsp` directly to coding agents.

## Measured self-repair results

Run live against `ur mcp` and `rustc --error-format=json` across 10 tasks in [`bench/self_repair_bench.py`](https://github.com/dek1billiontoken/ur/blob/main/bench/self_repair_bench.py):

| Metric | Ur (`ur mcp`) | `rustc` |
| --- | --- | --- |
| Invariants caught automatically | 10 / 10 | 3 / 10 |
| One-round deterministic repair rate | 100% | — |
| Total wall-clock check, test, and fuzz time | 213.7 ms | 818.4 ms |

Read the [Quick start](./getting-started) to build Ur from source, or inspect the full [Self-repair benchmark](./benchmark).
