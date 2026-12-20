# Ur v0.7 AI Self-Repair Benchmark Results

Reproducible benchmark executed live against `ur mcp` (JSON-RPC 2.0) and `rustc --error-format=json`.

| Task | Ur (`ur mcp`) Caught | Machine Actionable | Ur Repair Rounds | Ur Total (ms) | `rustc` Caught | `rustc` Outcome | `rustc` Total (ms) |
| --- | :---: | :---: | :---: | ---: | :---: | --- | ---: |
| `missing_capability` — Undeclared side-effect capability (`Net.Http`) | Yes | Yes | 1 | 0.2 | No | missed (0 errs) | 97.7 |
| `non_exhaustive_match` — Non-exhaustive `match` on tagged `enum` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 103.7 |
| `invalid_try_operator` — Postfix `?` in incompatible return type | Yes | Yes | 1 | 0.5 | Yes | 1 (pass) | 111.6 |
| `spawn_outside_scope` — Unstructured `spawn` outside lexical `scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 103.3 |
| `policy_violation` — Compiler-enforced `--deny Proc,Net.Http` policy | Yes | Yes | 1 | 0.5 | No | missed (0 errs) | 99.7 |
| `contract_postcondition` — Logical bug caught by contract auto-fuzzer (`ur_fuzz`) | Yes | Yes | 1 | 117.9 | No | missed (0 errs) | 75.3 |

## Summary
- **Invariants caught automatically**: Ur `ur mcp` **6/6** vs `rustc` **2/6**
- **1-round deterministic self-repair rate (Ur)**: **6/6 (100%)**
- **Total wall-clock check/fuzz loop time**: Ur **119.8 ms** vs `rustc` **591.2 ms**

Run locally via:
```bash
cargo build --release && python3 bench/self_repair_bench.py
```
