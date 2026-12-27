# MCP Gateway — capability-gated tool proxy (`examples/mcp_gateway`)

A deployable stdio MCP gateway built with Isurus, extending
[`examples/agent_tools`](../agent_tools) (capability + `allow_paths` denial) and
[`examples/mcp_firewall`](../mcp_firewall) (`untrusted[T]`, `secret[T]`, audit).

An AI agent can talk to it over JSON-RPC 2.0 lines on stdin/stdout. Every
`tools/call` crosses a single taint boundary (`untrusted[str]` → `validate_call`)
and is checked against a tool allowlist, denied patterns, an autonomy step
budget, and `[policy] allow_paths = ["docs"]` before any file read happens.

## What it enforces

| Layer | Mechanism |
| --- | --- |
| Capability deny | `deny = ["Proc", "FS.Write", "Net.*", "Env", "FFI", ...]` in `isurus.toml`; adding a prohibited tool fails to compile (`E204`) |
| Path sandbox | `allow_paths = ["docs"]` applies to every `fs_read` |
| Taint isolation | Raw stdin enters as `untrusted[str]`; `trust(...)` is called only inside `validate_call` after allowlist + pattern checks (`E223` blocks bypass) |
| Autonomy budget | `budget_new(16)` / `budget_consume` caps tool calls per process |
| Audit | Every `tools/call` emits `AUDIT {"allowed":...,"tool":...,"reason":...}` to stdout |

## Run

```bash
cargo build --release
cd examples/mcp_gateway
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | ../../target/release/isurus run --manifest isurus.toml
echo '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | ../../target/release/isurus run --manifest isurus.toml
echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_doc","arguments":{"doc":"guide"}}}' | ../../target/release/isurus run --manifest isurus.toml
```

Supported methods: `initialize`, `notifications/initialized`, `ping`,
`tools/list`, `tools/call` (`read_doc`, `diff_doc`, `render_md`).

## Verify

```bash
./target/release/isurus check --manifest examples/mcp_gateway/isurus.toml
./target/release/isurus audit --manifest examples/mcp_gateway/isurus.toml
./target/release/isurus test --manifest examples/mcp_gateway/isurus.toml examples/mcp_gateway/test_mcp_gateway.isr

# Compile-time denial (must fail with E204)
./target/release/isurus check --manifest examples/mcp_gateway/isurus.toml examples/mcp_gateway/bad_proc_tool.isr
```

## What it does not stop

A human still has to approve proposed diffs; everything under `docs/` is
readable by the agent, so secrets must never be placed there.
