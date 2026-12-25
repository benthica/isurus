# `jsonrpc`: JSON-RPC 2.0 messages

Parses and builds JSON-RPC 2.0 messages. It does no I/O, so it works with any transport.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

## Example

```isurus
match rpc_parse_request(line) {
    Ok(request) => print(rpc_result(request.id, "{\"ok\":true}")),
    Err(failure) => print(rpc_failure_json(failure)),
}
```

A complete server is in [`examples/agent_tools`](../../examples/agent_tools/README.md).

## API

| Function | Behavior |
| --- | --- |
| `rpc_parse_request(raw) -> res[RpcRequest, RpcFailure]` | Checks one request. `params` stays raw JSON, or `""` if absent. |
| `rpc_is_notification(request) -> bool` | True when the request has no `id`, so it gets no reply. |
| `rpc_batch_items(raw) -> opt[vec[str]]` | Splits a batch into raw messages. `None` if `raw` is not an array. |
| `rpc_result(id, result) -> str` | Builds a reply. If `result` is not valid JSON, builds an internal error instead. |
| `rpc_error(id, code, message) -> str` | Builds an error reply. |
| `rpc_failure_json(failure) -> str` | Builds the error reply for a request that failed to parse. |
| `rpc_request(id, method, params) -> res[str, str]` | Builds a request. Pass `""` to leave out `params`. |
| `rpc_notification(method, params) -> res[str, str]` | Builds a notification. |
| `rpc_parse_reply(raw) -> res[RpcReply, str]` | Checks a reply. |
| `rpc_parse_error()`, `rpc_invalid_request()`, `rpc_method_not_found()`, `rpc_invalid_params()`, `rpc_internal_error()` | The standard error codes. |

## Limits

- An `id` must be a string, an `i64` or `null`. Fractional ids are rejected.
- If an object repeats a key, the first one counts.
- Error `data` is not supported.
