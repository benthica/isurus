# stream_guard

Production Hardening Pack 1 (Pillars 1 & 3) implemented as a reusable Pure Isurus package:

- **`src/sliding_window.isr`** (`uses []`): Cross-chunk sliding-window inspector for `stdio_jsonrpc`, `sse`, and `chunked_http` streams. Maintains a bounded overlap tail (`min(window_overlap, max_buffer_bytes)`) so secrets (e.g. `sk-live-...`, `ghp_...`, `AKIA...`) and prompt-injection phrases split mid-token across chunk boundaries are caught without unbounded memory growth. Enforces `max_frame_bytes` (`FRAME_TOO_LARGE`), `max_chunk_count` (`BACKPRESSURE_DROP`), and `min_bytes_per_tick` (`SLOWLORIS_TARPIT`).
- **`src/observe_mode.isr`** (`uses []`): Implements dry-run / audit-only mode (`OBSERVE`, `--observe`) alongside `ENFORCE`, emitting `WOULD_APPROVE` / `WOULD_BLOCK` / `WOULD_TARPIT` verdicts with summary impact counts, a preflight `doctor` check aligned with `isurus doctor --ai` JSON output, and a 1-command MCP wrap config generator.
- **`src/main.isr`**: Runnable demo (`uses [IO]`) and unit test suite (`isurus test`).

## Verification

```bash
ISURUS=isurus
$ISURUS check --manifest isurus.toml
$ISURUS audit --manifest isurus.toml
$ISURUS test --manifest isurus.toml
$ISURUS run --manifest isurus.toml
```

## API

- `src/sliding_window.isr` — cross-chunk sliding-window inspector for `stdio_jsonrpc`, `sse`, and `chunked_http` streams
- `src/observe_mode.isr` — `OBSERVE` / `ENFORCE` mode verdicts, preflight `doctor` check, and MCP wrap config generator

## Capabilities

Library modules (`sliding_window.isr`, `observe_mode.isr`) are pure (`uses []`); `src/main.isr` requires `[IO]` (`[policy] allow = ["IO"]`, denying `Proc`, `Net.*`, `FS.*`, `FFI`, `Env`).
