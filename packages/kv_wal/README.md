# `kv_wal` - crash-safe append-only WAL + embedded KV store

Pure Isurus. A small embedded key/value store built on an append-only write-ahead
log with a BLAKE2b-256 Merkle log and atomic snapshot compaction.

## Files

A store lives in one directory:

```text
<dir>/wal.log       append-only records (durable, fsynced per append)
<dir>/snapshot.kv   compacted state + Merkle commitment (atomic temp+rename)
```

Create/open a store:

```isurus
import kv_wal

let mut st: KvStore = kv_init("data")?   // creates the dir (idempotent) and opens it
st = kv_put(st, "user:1", "alice")?
st = kv_del(st, "user:1")?
st = kv_compact(st)?                    // fold WAL into snapshot, reset WAL
```

## Record format

Every WAL record is self-delimiting and length-prefixed:

```text
R|seq|op|klen|key|vlen|value|prev|leaf
```

- `op` is `P` (put) or `D` (delete).
- `prev` is the previous record's leaf hash; the genesis value is 64 zero hex
  characters. This forms a hash chain.
- `leaf = BLAKE2b-256("W|" + payload)` where `payload` is everything before
  `|leaf`.
- Keys and values are length-prefixed, so they may contain `|` and newlines.

A record is accepted only if its leaf hash recomputes. A torn trailing record
(partial write) is ignored on open and reported by `kv_torn_tail(store)`. A
sequence gap, a `prev` mismatch, or a corrupt record followed by valid data is
an error.

## Merkle log

Leaves are the WAL record hashes in order. `kv_merkle_root` builds the tree
pairwise with BLAKE2b-256; an odd node is promoted by duplicating the last node.

- `kv_record_proof(store, seq) -> opt[str]` returns an inclusion proof.
- `kv_merkle_verify(leaf, proof, root) -> bool` verifies it.

Proof format: `M|<leaf_count>|<index>` followed by one sibling hash per line.

After compaction the previous root becomes the first leaf of the next epoch, so
the commitment chain stays transitive across snapshots.

## Durability

- WAL appends use `fs_append` (write + `fsync`/`FlushFileBuffers`, `F_FULLFSYNC`
  on macOS).
- Snapshots use `fs_write_atomic` (temp file + fsync + atomic rename), then the
  WAL is atomically reset. A crash between the rename and the reset is safe:
  replay skips records already covered by the snapshot sequence number.
- Single writer, no inter-process locking. Concurrent writers are not
  coordinated.

## API

| Function | Purpose |
| --- | --- |
| `kv_init(dir)` / `kv_open(dir)` | create/open a store |
| `kv_get` / `kv_has` / `kv_len` / `kv_seq` | inspect state |
| `kv_put` / `kv_del` | append a mutation (repairs a torn tail first) |
| `kv_repair` | truncate a torn trailing WAL record |
| `kv_compact` | snapshot + reset WAL |
| `kv_verify` | re-open from disk and compare the commitment |
| `kv_root` / `kv_record_proof` / `kv_record_leaf` | Merkle log access |
| `kv_torn_tail` | whether recovery dropped a torn record |

`kv_wal` is not an encryption layer: values are stored as given. Seal or encrypt
them before writing if the medium is untrusted.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
