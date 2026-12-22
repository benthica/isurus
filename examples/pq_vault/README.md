# `pq_vault` — Pure-Yant Zero-Oracle Post-Quantum Vault & Secret Store

A self-contained **pure-Yant** CLI and local TCP daemon that combines **X-Wing Hybrid KEM (ML-KEM-768 + X25519)**, **FIPS-204 ML-DSA-65 signatures**, **RFC 7693 BLAKE2b-256 forward-secrecy ratchet**, **Honey Encryption** (zero decryption oracle), and **HardwareKey sealing** (Windows DPAPI on Windows / host-keyed XChaCha20-Poly1305 on Unix).

## Architecture

| Module | Capabilities | Role |
| :--- | :--- | :--- |
| `src/ratchet.yant` | `[]` (**pure**) | Sonar-inspired BLAKE2b-256 chain ratchet (`clamp_epoch` with SMT-LIB2 postcondition) |
| `src/envelope.yant` | `[]` (**pure**) | Zero-oracle Honey Encryption envelope (`honey_encrypt`/`honey_decrypt`), `crypto_kdf`, keyed BLAKE2b tags, plausible decoy prefixes (`sk_live_`, `postgres://`, `AKIA`, `eyJhbGciOiJFZERTQSJ9.`) |
| `src/store.yant` | `FS.Read`, `FS.Write`, `Crypto.HardwareKey`, `Crypto.Rng` | DPAPI / host-keyed vault persistence (`hwkey_seal`/`hwkey_unseal`) on top of the `kv_wal` package (append-only WAL + Merkle log + atomic snapshot), ML-DSA-65 snapshot signing, `ct_eq` integrity check |
| `src/main.yant` | `IO`, `Env`, `FS.Read`, `FS.Write`, `Net.Listen`, `Crypto.Rng`, `Crypto.HardwareKey` | Unified CLI (`demo`, `init`, `put`, `get`, `list`, `verify`) and local TCP daemon (`serve`) with `untrusted[str]` taint validation |

Policy (`yant.toml`) denies `Proc`, `Net.Http`, `Net.Https`, and `FFI`.

## Zero-Oracle Guarantee

- `get` **always exits `0`** with a secret-shaped string:
  - **Correct passphrase** → real plaintext secret.
  - **Wrong passphrase** → deterministic, plausible decoy (`sk_live_...`, `postgres://app:pk_...`, etc.) derived via `honey_decrypt`.
  - **Missing secret name** → deterministic, plausible decoy (`synthetic_decoy_for_missing`).
- Raw `.pqv` vault files on disk are opaque hardware-sealed blobs (`hwkey_seal`).

## Build & Verify

```sh
# Check types & deny policy
yant check --manifest examples/pq_vault/yant.toml

# Exercise the shared storage package
yant test packages/kv_wal/lib.yant
yant lock --manifest examples/pq_vault/yant.toml   # after changing kv_wal

# Audit pure modules (0 capabilities, 0 declassify sites)
yant audit examples/pq_vault/src/ratchet.yant
yant audit examples/pq_vault/src/envelope.yant

# Run unit tests & SMT-LIB2 proof obligation
yant test --ai examples/pq_vault/src/ratchet.yant
yant test --ai examples/pq_vault/src/envelope.yant
yant prove --emit-smt2 examples/pq_vault/src/ratchet.yant

# Build hardened zero-oracle native binary
yant build --hardened examples/pq_vault/src/main.yant -o examples/pq_vault/pq_vault.exe
```

## CLI Usage

```sh
./pq_vault demo
./pq_vault init   --vault my.pqv
./pq_vault put    --vault my.pqv --pass "correct-horse" --name openai_api_key --value "sk_live_real_1234"
./pq_vault get    --vault my.pqv --pass "correct-horse" --name openai_api_key   # -> sk_live_real_1234
./pq_vault get    --vault my.pqv --pass "wrong-pass"    --name openai_api_key   # -> sk_live_<decoy> (exit 0)
./pq_vault list   --vault my.pqv
./pq_vault verify --vault my.pqv
./pq_vault serve  --vault my.pqv --port 8448
```
