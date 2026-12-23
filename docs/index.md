---
lang: en
alt_url: /th/
title: Overview
---

# Write 90% with AI. Audit the 10% that matters.

<p class="lead">Yant is a systems programming language compiled by a zero-dependency Pure Rust compiler to C99 on Linux, macOS and Windows. It tracks capabilities, contracts, and memory ownership at compile time without lifetime annotations or garbage-collection pauses.</p>

<div class="lab-row"><a class="primary-link" href="{{ '/download' | relative_url }}">Download Yant</a><a href="{{ '/playground' | relative_url }}">Try the playground →</a></div>

<figure class="ratio-figure">
  <div class="ratio-bar" role="img" aria-label="90 percent written by AI, 10 percent audited by humans">
    <div class="ratio-ai">90% written by AI via yant mcp</div>
    <div class="ratio-human">10% audit</div>
  </div>
  <figcaption class="ratio-caption">Human reviewers inspect only capabilities, data models, public signatures, and contracts with <code>yant audit</code>.</figcaption>
</figure>

## What the human reviews

Instead of reading every line of generated implementation, `yant audit` and `yant audit --diff` isolate the security boundary of a module: declared capabilities (`uses [...]`), `struct` and `enum` layouts, and `pre`/`post` contracts.

```yant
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

## Architecture & Security at a Glance

<p align="center">
  <img src="{{ '/assets/diagrams/architecture_pipeline.svg' | relative_url }}" alt="Yant v2.8.0 Compiler & Dual-Backend Architecture" width="100%">
</p>

<p align="center">
  <img src="{{ '/assets/diagrams/security_stack.svg' | relative_url }}" alt="Yant Four-Layer Provable Security Stack" width="100%">
</p>

<p align="center">
  <img src="{{ '/assets/diagrams/benchmarks_v28.svg' | relative_url }}" alt="Yant v2.8.0 Verified Benchmarks" width="100%">
</p>

## Core guarantees

- **Compiler-enforced capabilities**: Every side effect (`IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`, `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`, `Crypto.Rng`, `Crypto.HardwareKey`) is verified transitively and can be blocked project-wide in `yant.toml` or via `--deny`.
- **Perceus reference counting**: `vec[T]` and `map[K, V]` reuse memory in place when unique (`rc == 1`), copy on write when shared (`rc > 1`), and free deterministically with zero leaks.
- **Structured concurrency**: `scope { spawn fn(args...) }` runs on native threads and joins automatically before leaving the block (`E209_SPAWN_OUTSIDE_SCOPE`).
- **Contract auto-fuzzing**: `yant fuzz` compiles a C99 harness for pure contracted functions and reports exact counterexamples when a `post` condition fails.
- **Post-quantum cryptography & security hardening**: Embedded NIST FIPS-203 ML-KEM-768 / X-Wing hybrid KEM and FIPS-204 ML-DSA-65 signatures, `secret[T]` taint tracking, `yant_secret_barrier`, and `--hardened` MTD layout randomization.
- **Formal proofs & native AI primitives (`v2.8.0`)**: Verify contracts via `yant prove --emit-smt2` / Z3, use native `f32` and static-shape `tensor[T, ...]`, plus WebSocket frames and streaming stdout.
- **Built-in 12-tool MCP server**: `yant mcp` exposes 12 JSON-RPC 2.0 tools (`yant_check`, `yant_audit`, `yant_audit_diff`, `yant_fuzz`, `yant_test`, `yant_fmt`, `yant_emit_c`, `yant_run`, `yant_prove`, `yant_context_pack`, `yant_replay`, `yant_trace_diff`) plus built-in `yant lsp` directly to coding agents.

## Yantna Ecosystem

| Repository | Role | Key Guarantees |
| :--- | :--- | :--- |
| **[`yantna/yant`](https://github.com/yantna/yant)** | Core systems language & compiler (`v2.8.0`) | Zero-dep Pure Rust → ISO C99, capabilities, PQC, 12-tool MCP |
| **[`yantna/kala`](https://github.com/yantna/kala)** | Deterministic, verifiable ML engine | Pure `uses []` kernels, `pre`/`post` SGD contracts, BLAKE2b-256 checkpoints |
| **[`yantna/seabox`](https://github.com/yantna/seabox)** | Autonomous ML ecosystem (`v0.8.0`) | Scout/Healer/Guardian, Dream Mode, Multi-Pod Ocean, Aquarium + WebSocket daemon |
| **[`yantna/sonar`](https://github.com/yantna/sonar)** | Private acoustic dialect (`v0.2.0`) | X-Wing + ML-DSA-65 envelopes, Honey Encryption decoys, forward-secrecy ratchet |
| **[`yantna/showcase`](https://github.com/yantna/showcase)** | Production reference apps | Zero-Trust AI Agent Sandbox & Honey Encryption Deception Vault |
| **[`yantna/homebrew-tap`](https://github.com/yantna/homebrew-tap)** | Official Homebrew tap | `brew install yantna/tap/yant` |

## Measured self-repair results

Run live against `yant mcp` and `rustc --error-format=json` across 10 tasks in [`bench/self_repair_bench.py`](https://github.com/yantna/yant/blob/main/bench/self_repair_bench.py):

| Metric | Yant (`yant mcp`) | `rustc` |
| --- | --- | --- |
| Invariants caught automatically | 10 / 10 | 3 / 10 |
| One-round deterministic repair rate | 100% | — |
| Total wall-clock check, test, and fuzz time | 213.7 ms | 818.4 ms |

Read the [Quick start](./getting-started) to build Yant from source, or inspect the full [Self-repair benchmark](./benchmark).
