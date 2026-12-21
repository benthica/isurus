---
lang: en
alt_url: /th/benchmark
title: Self-repair benchmark
---

# AI self-repair benchmark

[`bench/self_repair_bench.py`](https://github.com/dek1billiontoken/yant/blob/main/bench/self_repair_bench.py) runs a deterministic repair loop against `yant mcp` (JSON-RPC 2.0) and `rustc --error-format=json` on 10 common defects in generated systems code. GitHub Actions runs this harness on every commit to `main`.

## Results on v1.0.0

| Task | Yant caught | Actionable | Yant rounds | Yant time (ms) | `rustc` caught | `rustc` outcome | `rustc` time (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `missing_capability` | Yes | Yes | 1 | 0.2 | No | missed (0 errs) | 90.0 |
| `non_exhaustive_match` | Yes | Yes | 1 | 0.3 | Yes | 1 (pass) | 93.9 |
| `invalid_try_operator` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 99.9 |
| `spawn_outside_scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 89.6 |
| `policy_violation` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 83.4 |
| `contract_postcondition` | Yes | Yes | 1 | 119.3 | No | missed (0 errs) | 60.1 |
| `missing_net_listen` | Yes | Yes | 1 | 0.3 | No | missed (0 errs) | 75.8 |
| `unit_test_assertion_fail` | Yes | Yes | 1 | 91.7 | No | missed (0 errs) | 61.7 |
| `json_opt_unhandled` | Yes | Yes | 1 | 0.3 | Yes | 1 (pass) | 88.8 |
| `policy_deny_net_listen` | Yes | Yes | 1 | 0.3 | No | missed (0 errs) | 75.2 |

## Summary

- **Invariants caught automatically**: Yant `yant mcp` caught 10 of 10; `rustc` caught 3 of 10.
- **Deterministic repair**: Yant resolved 10 of 10 tasks in a single round (100%).
- **Wall-clock loop time**: Yant completed all 10 check, test, and fuzz loops in 213.7 ms vs 818.4 ms for `rustc` (`yant_check` over stdio MCP takes 0.2–0.4 ms per call).

## Reproduce locally

```bash
cargo build --release
python3 bench/self_repair_bench.py
```
