# `pq_vault` — Pure-Isurus Zero-Oracle Post-Quantum Vault & Secret Store

A self-contained **pure-Isurus** CLI and local TCP daemon that combines **X-Wing Hybrid KEM (ML-KEM-768 + X25519)**, **FIPS-204 ML-DSA-65 signatures**, **RFC 7693 BLAKE2b-256 forward-secrecy ratchet**, **Honey Encryption** (zero decryption oracle), and **HardwareKey sealing** (Windows DPAPI on Windows / host-keyed XChaCha20-Poly1305 on Unix).

## Architecture

| Module | Capabilities | Role |
| :--- | :--- | :--- |
| `src/ratchet.isr` | `[]` (**pure**) | Sonar-inspired BLAKE2b-256 chain ratchet (`clamp_epoch` with SMT-LIB2 postcondition) |
| `src/envelope.isr` | `[]` (**pure**) | Zero-oracle Honey Encryption envelope (`honey_encrypt`/`honey_decrypt`), `crypto_kdf`, keyed BLAKE2b tags, plausible decoy prefixes (`sk_live_`, `postgres://`, `AKIA`, `eyJhbGciOiJFZERTQSJ9.`) |
| `src/store.isr` | `FS.Read`, `FS.Write`, `Crypto.HardwareKey`, `Crypto.Rng` | DPAPI / host-keyed vault persistence (`hwkey_seal`/`hwkey_unseal`) on top of the `kv_wal` package (append-only WAL + Merkle log + atomic snapshot), ML-DSA-65 snapshot signing, `ct_eq` integrity check |
| `src/main.isr` | `IO`, `Env`, `FS.Read`, `FS.Write`, `Net.Listen`, `Crypto.Rng`, `Crypto.HardwareKey` | Unified CLI (`demo`, `init`, `put`, `get`, `list`, `verify`) and local TCP daemon (`serve`) with `untrusted[str]` taint validation |

Policy (`isurus.toml`) denies `Proc`, `Net.Http`, `Net.Https`, and `FFI`.

## Zero-Oracle Guarantee

- `get` **always exits `0`** with a secret-shaped string:
  - **Correct passphrase** → real plaintext secret.
  - **Wrong passphrase** → deterministic, plausible decoy (`sk_live_...`, `postgres://app:pk_...`, etc.) derived via `honey_decrypt`.
  - **Missing secret name** → deterministic, plausible decoy (`synthetic_decoy_for_missing`).
- Raw `.pqv` vault files on disk are opaque hardware-sealed blobs (`hwkey_seal`).

## Build & Verify

```sh
# Check types & deny policy
isurus check --manifest examples/pq_vault/isurus.toml

# Exercise the shared storage package
isurus test packages/kv_wal/lib.isr
isurus lock --manifest examples/pq_vault/isurus.toml   # after changing kv_wal

# Audit pure modules (0 capabilities, 0 declassify sites)
isurus audit examples/pq_vault/src/ratchet.isr
isurus audit examples/pq_vault/src/envelope.isr

# Run unit tests & SMT-LIB2 proof obligation
isurus test --ai examples/pq_vault/src/ratchet.isr
isurus test --ai examples/pq_vault/src/envelope.isr
isurus prove --emit-smt2 examples/pq_vault/src/ratchet.isr

# Build hardened zero-oracle native binary
isurus build --hardened examples/pq_vault/src/main.isr -o examples/pq_vault/pq_vault.exe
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
