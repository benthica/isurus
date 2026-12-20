---
title: AI Self-Repair Benchmark — Ur
---

[← Home](./) · [Quick Start](./getting-started) · [Language & Stdlib](./language) · [Changelog](./changelog)

# AI Self-Repair Benchmark (`ur mcp` vs `rustc`)

Reproducible live harness in [`bench/self_repair_bench.py`](https://github.com/dek1billiontoken/ur/blob/main/bench/self_repair_bench.py), executed automatically on every push in GitHub Actions CI.

## Results (`v0.7.0`)

| Task | Ur (`ur mcp`) Caught | Machine Actionable | Ur Repair Rounds | Ur Total (ms) | `rustc` Caught | `rustc` Outcome | `rustc` Total (ms) |
| --- | :---: | :---: | :---: | ---: | :---: | --- | ---: |
| `missing_capability` — Undeclared `Net.Http` capability | Yes | Yes | 1 | 0.2 | No | missed (0 errs) | 97.7 |
| `non_exhaustive_match` — Non-exhaustive `match` on `enum` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 103.7 |
| `invalid_try_operator` — Postfix `?` return-type mismatch | Yes | Yes | 1 | 0.5 | Yes | 1 (pass) | 111.6 |
| `spawn_outside_scope` — Unstructured `spawn` outside `scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 103.3 |
| `policy_violation` — Compiler-enforced `--deny Proc,Net.Http` | Yes | Yes | 1 | 0.5 | No | missed (0 errs) | 99.7 |
| `contract_postcondition` — Logical bug caught by `ur_fuzz` | Yes | Yes | 1 | 117.9 | No | missed (0 errs) | 75.3 |

## Takeaways

- **Invariants caught automatically**: Ur `ur mcp` **6/6** vs `rustc` **2/6**
- **1-round deterministic self-repair rate (Ur)**: **6/6 (100%)**
- **Total wall-clock check/fuzz loop time**: Ur **119.8 ms** vs `rustc` **591.2 ms** (~4.9x faster, with `ur_check` taking 0.2–0.5 ms per MCP call)

## Run Locally

```bash
cargo build --release
python3 bench/self_repair_bench.py
```
