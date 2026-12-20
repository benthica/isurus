# Ur v1.0.0 AI Self-Repair Benchmark Results

Reproducible benchmark executed live against `ur mcp` (JSON-RPC 2.0) and `rustc --error-format=json`.

| Task | Ur (`ur mcp`) Caught | Machine Actionable | Ur Repair Rounds | Ur Total (ms) | `rustc` Caught | `rustc` Outcome | `rustc` Total (ms) |
| --- | :---: | :---: | :---: | ---: | :---: | --- | ---: |
| `missing_capability` — Undeclared side-effect capability (`Net.Http`) | Yes | Yes | 1 | 0.2 | No | missed (0 errs) | 90.0 |
| `non_exhaustive_match` — Non-exhaustive `match` on tagged `enum` | Yes | Yes | 1 | 0.3 | Yes | 1 (pass) | 93.9 |
| `invalid_try_operator` — Postfix `?` in incompatible return type | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 99.9 |
| `spawn_outside_scope` — Unstructured `spawn` outside lexical `scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 89.6 |
| `policy_violation` — Compiler-enforced `--deny Proc,Net.Http` policy | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 83.4 |
| `contract_postcondition` — Logical bug caught by contract auto-fuzzer (`ur_fuzz`) | Yes | Yes | 1 | 119.3 | No | missed (0 errs) | 60.1 |
| `missing_net_listen` — Undeclared `Net.Listen` capability on HTTP server | Yes | Yes | 1 | 0.3 | No | missed (0 errs) | 75.8 |
| `unit_test_assertion_fail` — Failing `ur_test` assertion caught via MCP | Yes | Yes | 1 | 91.7 | No | missed (0 errs) | 61.7 |
| `json_opt_unhandled` — Unhandled `None` arm on `json_get` (`opt[str]`) | Yes | Yes | 1 | 0.3 | Yes | 1 (pass) | 88.8 |
| `policy_deny_net_listen` — Compiler-enforced `--deny Net.Listen` policy | Yes | Yes | 1 | 0.3 | No | missed (0 errs) | 75.2 |

## Summary
- **Invariants caught automatically**: Ur `ur mcp` **10/10** vs `rustc` **3/10**
- **1-round deterministic self-repair rate (Ur)**: **10/10 (100%)**
- **Total wall-clock check/fuzz loop time**: Ur **213.7 ms** vs `rustc` **818.4 ms**

Run locally via:
```bash
cargo build --release && python3 bench/self_repair_bench.py
```
