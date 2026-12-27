# `isurus_async_std`

Pure zero-capability structured concurrency and cancellation-token helpers for Isurus.

## API

- Cancellation token creation and hierarchy (`async_cancel_token_child` — renamed to avoid colliding with runtime builtin `isurus_stdlib_cancel_token_child`)
- Task groups, deadlines, retry/backoff, and deterministic async state machines

## Capabilities

Zero-capability pure package (`allow = []`, all public functions `uses []`).

## Tests

```sh
isurus test --no-manifest packages/isurus_async_std/tests/async_std_test.isr
```
