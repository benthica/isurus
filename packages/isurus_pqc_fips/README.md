# `isurus_pqc_fips`

Zero-capability (`allow = []`) pure Isurus (`.isr`) helper package for FIPS 203
(`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), X-Wing (`draft-connolly-cfrg-xwing-kem-11`),
and Hybrid `Ed25519 + ML-DSA-65` envelopes.

## Included Helpers

- **Algorithm specs**: `pqc_spec`, `is_fips_approved_suite`
- **Keypair splitting**: `split_keypair_pair` (delimiter & exact hex-length checks)
- **Domain-separated transcripts**: `domain_separated_transcript`
- **Envelope framing & parsing**: `frame_pqc_envelope`, `parse_pqc_envelope`
- **Capability-safe verification reports**: `verify_spec_lengths`, `verify_envelope_header`

## Verified Byte Lengths

| Suite | Standard | Public Key | Secret Key | Output (ct/sig) | Shared Secret |
|---|---|---:|---:|---:|---:|
| `ML-KEM-768` | FIPS 203 | 1184 B | 2400 B | 1088 B (ct) | 32 B |
| `ML-DSA-65` | FIPS 204 | 1952 B | 4032 B | 3309 B (sig) | — |
| `X-Wing` | `draft-connolly-cfrg-xwing-kem-11` | 1216 B | 32 B (seed) | 1120 B (ct) | 32 B |
| `Ed25519+ML-DSA-65` | RFC 8032 + FIPS 204 | 1984 B | 4064 B | 3381 B (sig) | — |

## Usage

### Pure `.isr` Envelope Framing (Zero Capabilities)

```isr
let spec = pqc_spec("ml-dsa-65")
let tx = domain_separated_transcript("seabox-wal-v1", "commit", payload_hex)
let report = verify_spec_lengths("ml-dsa-65", 1952, 4032, 3309)
```

### Native FIPS-204 / FIPS-203 Built-ins (`uses [Crypto.Rng]`)

```isr
// ML-KEM-768 (FIPS 203)
let kp = crypto_mlkem768_keygen()
let enc = crypto_mlkem768_encapsulate(kp.public_key)

// ML-DSA-65 (FIPS 204)
let dsa = crypto_mldsa65_keygen()
let sig = crypto_mldsa65_sign(dsa.private_key, message)
let ok  = crypto_mldsa65_verify(dsa.public_key, message, sig)

// X-Wing Hybrid KEM
let xkp = crypto_xwing_keygen()
let xenc = crypto_xwing_encapsulate(xkp.public_key)
let xss = crypto_xwing_decapsulate(xkp.private_key, xenc.ciphertext)

// Hybrid Ed25519 + ML-DSA-65
let hkp = crypto_hybrid_sig_keygen()
let hsig = crypto_hybrid_sig_sign(hkp.private_key, message)
let hok = crypto_hybrid_sig_verify(hkp.public_key, message, hsig)
```

## Testing

```bash
isurus check packages/isurus_pqc_fips/src/lib.isr
isurus test packages/isurus_pqc_fips/src/lib.isr
```

## API

See package source (`lib.isr` / `src/lib.isr`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
