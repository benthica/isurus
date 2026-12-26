# `isurus-kv` — Durable LSM-KV & RESP3 Cache Server

Single-binary, zero-dependency ISO C99 key-value cache and durable storage server built directly on the Isurus runtime headers (`isurus_lsm_kv.h`, `isurus_cache_resp.h`, `isurus_compress.h`, `isurus_consistent_hash.h`, and `isurus_metrics.h`).

## Features

- **RESP3 Wire Protocol**: Full frame parsing and response encoding over TCP (`--port <N>`, default `6379`).
- **Commands**:
  - `PING [msg]` — Health check / echo.
  - `SET <k> <v>` — Transparent LZ4 compression for large values (threshold configurable, default `128` bytes), WAL append, and LSM MemTable put.
  - `GET <k>` — MemTable → SSTable lookup with transparent LZ4 decompression (`_` null on miss).
  - `DEL <k>` — WAL-backed tombstone deletion (returns `:1` if key existed, `:0` otherwise).
  - `SCAN <start> <end>` — Inclusive sorted range scan merging MemTable and SSTables, skipping tombstones, and decompressing values.
  - `COMPACT` — Flushes MemTable to L0 and compacts levels so bottommost level drops tombstones.
  - `SHARD <k>` — Ketama consistent-hash partition routing across configured shard nodes.
  - `INFO` — Prometheus exposition snapshot of command counters, LZ4 savings, WAL bytes, SSTable count, and MemTable size.
- **Crash Recovery**: CRC32C-checked WAL replay via `isurus_kv_recover_from_wal()`.

## Build & Run

```sh
# Self-test (no -lm required)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-kv \
   products/isurus-kv/main.c -o /tmp/isurus_kv_bin
/tmp/isurus_kv_bin --self-test

# Standalone TCP server
/tmp/isurus_kv_bin --port 6379

# Product test suite
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-kv \
   products/isurus-kv/test_kv_product.c -o /tmp/test_kv_product
/tmp/test_kv_product
```

## Runtime Headers Used

Note: In this repository snapshot, RESP3 lives in `runtime/isurus_cache_resp.h` and Prometheus metrics live in `runtime/isurus_metrics.h`.
