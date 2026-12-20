---
title: Self-repair benchmark
---

# AI self-repair benchmark

[`bench/self_repair_bench.py`](https://github.com/dek1billiontoken/ur/blob/main/bench/self_repair_bench.py) runs a deterministic repair loop against `ur mcp` (JSON-RPC 2.0) and `rustc --error-format=json` on 6 common defects in generated systems code. GitHub Actions runs this harness on every commit to `main`.

## Results on v0.7.0

| Task | Ur caught | Actionable patch | Ur rounds | Ur time (ms) | `rustc` caught | `rustc` outcome | `rustc` time (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `missing_capability` | Yes | Yes | 1 | 0.2 | No | missed (0 errs) | 97.7 |
| `non_exhaustive_match` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 103.7 |
| `invalid_try_operator` | Yes | Yes | 1 | 0.5 | Yes | 1 (pass) | 111.6 |
| `spawn_outside_scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 103.3 |
| `policy_violation` | Yes | Yes | 1 | 0.5 | No | missed (0 errs) | 99.7 |
| `contract_postcondition` | Yes | Yes | 1 | 117.9 | No | missed (0 errs) | 75.3 |

## Summary

- **Invariants caught automatically**: Ur `ur mcp` caught 6 of 6; `rustc` caught 2 of 6.
- **Deterministic repair**: Ur resolved 6 of 6 tasks in a single round (100%).
- **Wall-clock loop time**: Ur completed all 6 check/fuzz loops in 119.8 ms vs 591.2 ms for `rustc` (`ur_check` over stdio MCP takes 0.2–0.5 ms per call).

## Reproduce locally

```bash
cargo build --release
python3 bench/self_repair_bench.py
```
