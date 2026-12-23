---
lang: en
alt_url: /th/benchmark
title: Self-repair benchmark
---

# AI self-repair benchmark

[`bench/self_repair_bench.py`](https://github.com/__ORG_ISURUSNA__/isurus/blob/main/bench/self_repair_bench.py) runs a deterministic repair loop against `isurus mcp` (JSON-RPC 2.0) and `rustc --error-format=json` on 10 common defects in generated systems code. GitHub Actions runs this harness on every commit to `main`.

## Results on v1.0.0

| Task | Isurus caught | Actionable | Isurus rounds | Isurus time (ms) | `rustc` caught | `rustc` outcome | `rustc` time (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `missing_capability` | Yes | Yes | 1 | 0.3 | No | missed (0 errs) | 111.3 |
| `non_exhaustive_match` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 100.2 |
| `invalid_try_operator` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 130.6 |
| `spawn_outside_scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 94.0 |
| `policy_violation` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 86.3 |
| `contract_postcondition` | Yes | Yes | 1 | 175.6 | No | missed (0 errs) | 61.3 |
| `missing_net_listen` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 75.8 |
| `unit_test_assertion_fail` | Yes | Yes | 1 | 154.5 | No | missed (0 errs) | 63.6 |
| `json_opt_unhandled` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 97.1 |
| `policy_deny_net_listen` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 85.6 |

## Summary

- **Invariants caught automatically**: Isurus `isurus mcp` caught 10 of 10; `rustc` caught 3 of 10.
- **Deterministic repair**: Isurus resolved 10 of 10 tasks in a single round (100%).
- **Wall-clock loop time**: Isurus completed all 10 check, test, and fuzz loops in 333.1 ms vs 906.1 ms for `rustc` (`isurus_check` over stdio MCP takes 0.3–0.4 ms per call).

## Reproduce locally

```bash
cargo build --release
python3 bench/self_repair_bench.py
```
