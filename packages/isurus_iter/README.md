# `isurus_iter`

Zero-capability (`allow = []`) pure functional iterator and collection combinators for Isurus v3.2.0.

## Combinators

| Function | Signature | Description |
|----------|-----------|-------------|
| `chunk_i64` | `(vec[i64], i64) -> vec[vec[i64]]` | Non-overlapping contiguous chunks of length `size` |
| `window_i64` | `(vec[i64], i64) -> vec[vec[i64]]` | Overlapping sliding windows of length `size` (step 1) |
| `zip_sum_i64` | `(vec[i64], vec[i64]) -> vec[i64]` | Element-wise sum truncated to shorter input |
| `partition_i64` | `(vec[i64], i64) -> PartitionI64` | Split into `< threshold` (`matched`) and `>= threshold` (`rest`) |
| `partition_even_odd_i64` | `(vec[i64]) -> PartitionI64` | Split into even (`matched`) and odd (`rest`) |
| `dedup_sorted_i64` | `(vec[i64]) -> vec[i64]` | Remove consecutive duplicates from a sorted vector |
| `scan_prefix_sum` | `(vec[i64]) -> vec[i64]` | Inclusive running prefix sums |
| `take_while_lt` | `(vec[i64], i64) -> vec[i64]` | Leading prefix strictly less than `limit` |
| `drop_while_lt` | `(vec[i64], i64) -> vec[i64]` | Suffix starting at first element `>= limit` |
| `interleave_i64` | `(vec[i64], vec[i64]) -> vec[i64]` | Alternating merge of two vectors |
| `frequency_count_str` | `(vec[str]) -> map[str, i64]` | String occurrence counts |
| `dot_product_i64` | `(vec[i64], vec[i64]) -> i64` | Dot product over `min(a.len(), b.len())` |
| `minmax_i64` | `(vec[i64]) -> opt[MinMaxI64]` | Minimum and maximum (`None` if empty) |

## Verification

```bash
isurus check packages/isurus_iter/src/lib.isr
isurus test packages/isurus_iter/src/lib.isr
```

## Policy

- `allow = []`
- `deny = ["Proc", "Net.Http", "Net.Https", "Net.Listen", "FS.Read", "FS.Write", "FFI", "Env"]`

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
