# Isurus Package Registry

The central registry for Isurus packages is the Git repository
[`github.com/__ORG_ISURUSNA__/registry`](https://github.com/__ORG_ISURUSNA__/registry). It is an
index, not a package store: package sources stay in their own Git repositories
and every published record pins an exact commit and content checksum. The
compiler defaults to that URL (`DEFAULT_REGISTRY_URL`); `ISURUS_REGISTRY` or a
per-dependency `registry = "<url-or-dir>"` overrides it.

## Index layout

```text
packages/<name>/<version>.toml
```

Each record is immutable and declares `schema = 1` (legacy, unsigned) or
`schema = 2` (signed). New records MUST use `schema = 2`.

| Field | Meaning |
| --- | --- |
| `schema` | Record schema version: `1` (legacy) or `2` (signed) |
| `name` | Package name; must match the directory name and the package's `isurus.toml` `[package].name` |
| `version` | Exact SemVer 2.0.0 version; must match `<version>.toml` and the package manifest |
| `git` | Clone URL of the package's Git repository |
| `rev` | Full 40-character lowercase hexadecimal commit SHA |
| `entry` | Entry source file inside the repository tree (for example `lib.isr`) |
| `checksum` | SHA-256 content checksum of the package source tree, in `sha256:<64 lowercase hex>` form |
| `[dependencies]` | Map of dependency alias to SemVer requirement range; alias must equal the dependency package name |
| `[signature]` | ML-DSA-65 signature over the record body (required for schema 2) |

The `checksum` covers the deterministic source tree used by `isurus lock` (sorted
relative paths and file bytes, excluding `.git` and any symlinks). Registry
trees must not contain symlinks or entry paths that escape the package root.
A package may expose a library entry (`lib.isr`) that differs from the
executable entry in its `isurus.toml`; both are covered by the same checksum.

`^`, `~`, exact versions, wildcards, and comparison ranges follow SemVer 2.0.0.
One version of a package name is selected per dependency graph; prereleases are
only considered when the requirement opts into them.

## Signatures

```toml
[signature]
algorithm = "ML-DSA-65"
public_key = "<3904 hex characters = 1952 bytes>"
sig = "<6618 hex characters = 3309 bytes>"
```

The signed payload is the exact UTF-8 byte sequence of the record before the
line containing only `[signature]` (including the blank line that precedes it).
Records are immutable, so the signature covers the exact published bytes.

Signing keys live in `~/.isr/keys/mldsa65.key` by default (override with
`ISURUS_SIGNING_KEY` or `--key`). Create one with `isurus keygen`.

## Publishing

```sh
# in a clean checkout of the package repository (root == repository root)
isurus publish --registry ../registry --entry lib.isr
# commit packages/<name>/<version>.toml in the registry checkout and open a PR
```

`isurus publish` requires a clean worktree, pins `origin` + `HEAD`, checksums the
tree exactly as a consumer will check it out, signs the record with ML-DSA-65,
verifies the signature, and refuses to overwrite an existing record.

CI validates the index with:

```sh
isurus registry verify --registry . --require-signature --check-sources
```

## Local registries

For offline development, fixtures, and CI, a registry can also be a local
directory with the same `packages/<name>/<version>.toml` tree, either passed as
`registry = "<dir>"` per dependency or via `ISURUS_REGISTRY`. Resolution, fetch,
and offline `isurus fetch`/`isurus lock --check` verify every tree against both the
index record checksum and the lockfile checksum before acceptance or use.

## Seed packages

The compiler repository keeps two example packages under `packages/`:

- `packages/web_health` — `web_health` `0.1.0`: pure `health_body` JSON builder
  and `health_serve_once` single-request HTTP responder gated by `Net.Listen`.
- `packages/json_snapshot` — `json_snapshot` `0.1.0`: validates JSON before
  writing and after reading. This is a whole-file, single-writer snapshot helper
  for one JSON document per path. It is **not** a transactional database, offers
  no locking, atomic replace, concurrent-writer coordination, or partial
  updates, and callers must serialize writes themselves.
- `packages/kv_wal` — `kv_wal` `0.1.0`: crash-safe append-only WAL and embedded
  KV store with a BLAKE2b-256 Merkle log (inclusion proofs) and atomic snapshot
  compaction. Single writer; it does not encrypt values or coordinate
  concurrent processes.

The central registry currently publishes `kala` `0.2.0` and `sonar` `0.2.0`.
