---
title: Ur — AI-Native (90/10) Systems Language
---

# Ur (`v0.7.0`)

**AI writes 90%, human audits 10%.** Safer than Rust without fighting lifetimes or GC pauses, with Go-like compile speed and a zero-dependency Pure Rust compiler targeting strict ISO C99 + POSIX threads.

[Quick Start](./getting-started) · [Language & Stdlib](./language) · [AI Self-Repair Benchmark](./benchmark) · [Changelog](./changelog) · [GitHub Repo](https://github.com/dek1billiontoken/ur)

## Why Ur?

- **Compiler-Enforced Capabilities (`uses [...]` + `--allow`/`--deny`)**: Every side effect (`IO`, `FS.Read`, `FS.Write`, `Env`, `Clock`, `Net.Http`, `Proc`) is tracked transitively at compile time and can be blocked project-wide in `ur.toml`.
- **Perceus RC Memory Safety**: `vec[T]` and `map[K, V]` run on deterministic reference counting with unique in-place reuse (`rc == 1`), copy-on-write on alias (`rc > 1`), and zero leaks — no borrow-checker ceremony and no GC pauses.
- **Structured Concurrency**: `scope { spawn fn(args...) }` runs on real POSIX threads and joins automatically at scope exit (`E209_SPAWN_OUTSIDE_SCOPE`).
- **10% Human Audit Surface**: `ur audit` and `ur audit --diff` summarize only capabilities, public signatures, data models, and `pre`/`post` contracts — so reviewers don't wade through 500 lines of AI boilerplate.
- **Built-in AI Tooling**: `--ai` JSON diagnostics with `suggested_patch`, contract-driven auto-fuzzing (`ur fuzz`), canonical formatting (`ur fmt`), and a 7-tool JSON-RPC 2.0 MCP server (`ur mcp`).

## Example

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

## Verified Benchmark Snapshot (`ur mcp` vs `rustc`)

| Metric | Ur (`ur mcp`) | `rustc` |
| --- | :---: | :---: |
| Invariants caught automatically (6 tasks) | **6 / 6** | 2 / 6 |
| 1-round deterministic self-repair rate | **100%** | — |
| Total wall-clock check/fuzz loop time | **119.8 ms** | 591.2 ms |

See the full reproducible breakdown in [AI Self-Repair Benchmark](./benchmark).
