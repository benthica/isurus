# `daemon_lifecycle` (Production Hardening Pack 2 — Pillar 2)

Reusable **Pure Isurus** package implementing:

1. **Atomic Policy Hot-Reload (`src/hot_reload.isr`)** — `uses []` (pure)
   - Immutable `PolicyVersion` snapshots with monotonic `generation` counter and **BLAKE2b-256** digest verified via `ct_eq`.
   - Validates candidate allowlist/blocklist CSV rules before swapping (rejects empty allowlist, forbidden characters/traversal, allow/block conflicts, and no-op reloads) without disrupting active sessions.
   - Instant rollback to the previous generation (`policy_rollback`).

2. **Graceful Drain & WAL Flush (`src/graceful_drain.isr`)** — `uses []` (pure)
   - Deterministic `SIGTERM` lifecycle state machine: `RUNNING` → `DRAINING` → `FLUSHING_WAL` → `STOPPED`.
   - Immediately stops admitting new requests upon `SIGTERM`, tracks `inflight_count` to `0` with deadline timeout enforcement, emits `PRAGMA wal_checkpoint(TRUNCATE);`, and returns explicit exit codes (`0` clean, `124` drain timeout, `74` WAL flush failure).

3. **Ratchet & Lease Crash Resync (`src/crash_resync.isr`)** — `uses []` (pure)
   - Single-use `linear struct LeaseToken` enforced by Isurus's move checker (`E219_USE_AFTER_MOVE`).
   - Sonar-style **BLAKE2b-256** forward-secrecy ratchet step (`ratchet_step_digest`).
   - Signed `ResyncChallenge` / `ResyncProof` verification using **FIPS-204 ML-DSA-65** (`crypto_mldsa65_verify`, pure) + `BLAKE2b-256` + `ct_eq`.
   - Monotonic recovery epoch enforcement (`recovery_epoch > last_epoch`), replay nonce rejection, and explicit outcomes: `RESYNC_ACCEPTED`, `RESYNC_REPLAY_REJECTED`, `RESYNC_BAD_SIG`.

## API

- `src/hot_reload.isr` — `PolicyVersion` snapshot management, validation, `policy_rollback`
- `src/graceful_drain.isr` — `SIGTERM` drain & WAL checkpoint state machine
- `src/crash_resync.isr` — `ratchet_step_digest`, `linear struct LeaseToken`, `crypto_mldsa65_verify` resync proof verifier

## Capabilities

| File | Capabilities | Role |
| --- | --- | --- |
| `src/hot_reload.isr` | `[]` (**pure**) | Atomic policy snapshot manager, validation, rollback |
| `src/graceful_drain.isr` | `[]` (**pure**) | Deterministic `SIGTERM` drain & WAL flush state machine |
| `src/crash_resync.isr` | `[]` (**pure**) | Ratchet, `linear LeaseToken`, ML-DSA-65 resync verifier |
| `src/main.isr` | `IO`, `Crypto.Rng` | End-to-end demo & ML-DSA-65 signing test harness |

## Verification

```bash
ISURUS=isurus
$ISURUS check --manifest isurus.toml
$ISURUS audit --manifest isurus.toml
$ISURUS test --manifest isurus.toml
$ISURUS run --manifest isurus.toml
```
