# Isurus v1.0.0 AI Self-Repair Benchmark Results

Reproducible benchmark executed live against `isurus mcp` (JSON-RPC 2.0) and `rustc --error-format=json`.

| Task | Isurus (`isurus mcp`) Caught | Machine Actionable | Isurus Repair Rounds | Isurus Total (ms) | `rustc` Caught | `rustc` Outcome | `rustc` Total (ms) |
| --- | :---: | :---: | :---: | ---: | :---: | --- | ---: |
| `missing_capability` — Undeclared side-effect capability (`Net.Http`) | Yes | Yes | 1 | 0.3 | No | missed (0 errs) | 111.3 |
| `non_exhaustive_match` — Non-exhaustive `match` on tagged `enum` | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 100.2 |
| `invalid_try_operator` — Postfix `?` in incompatible return type | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 130.6 |
| `spawn_outside_scope` — Unstructured `spawn` outside lexical `scope` | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 94.0 |
| `policy_violation` — Compiler-enforced `--deny Proc,Net.Http` policy | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 86.3 |
| `contract_postcondition` — Logical bug caught by contract auto-fuzzer (`isurus_fuzz`) | Yes | Yes | 1 | 175.6 | No | missed (0 errs) | 61.3 |
| `missing_net_listen` — Undeclared `Net.Listen` capability on HTTP server | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 75.8 |
| `unit_test_assertion_fail` — Failing `isurus_test` assertion caught via MCP | Yes | Yes | 1 | 154.5 | No | missed (0 errs) | 63.6 |
| `json_opt_unhandled` — Unhandled `None` arm on `json_get` (`opt[str]`) | Yes | Yes | 1 | 0.4 | Yes | 1 (pass) | 97.1 |
| `policy_deny_net_listen` — Compiler-enforced `--deny Net.Listen` policy | Yes | Yes | 1 | 0.4 | No | missed (0 errs) | 85.6 |

## Summary
- **Invariants caught automatically**: Isurus `isurus mcp` **10/10** vs `rustc` **3/10**
- **1-round deterministic self-repair rate (Isurus)**: **10/10 (100%)**
- **Total wall-clock check/fuzz loop time**: Isurus **333.1 ms** vs `rustc` **906.1 ms**

Run locally via:
```bash
cargo build --release && python3 bench/self_repair_bench.py
```
