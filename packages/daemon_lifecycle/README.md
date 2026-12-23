# `daemon_lifecycle` (Production Hardening Pack 2 — Pillar 2)

Reusable **Pure Yant** package implementing:

1. **Atomic Policy Hot-Reload (`src/hot_reload.yant`)** — `uses []` (pure)
   - Immutable `PolicyVersion` snapshots with monotonic `generation` counter and **BLAKE2b-256** digest verified via `ct_eq`.
   - Validates candidate allowlist/blocklist CSV rules before swapping (rejects empty allowlist, forbidden characters/traversal, allow/block conflicts, and no-op reloads) without disrupting active sessions.
   - Instant rollback to the previous generation (`policy_rollback`).

2. **Graceful Drain & WAL Flush (`src/graceful_drain.yant`)** — `uses []` (pure)
   - Deterministic `SIGTERM` lifecycle state machine: `RUNNING` → `DRAINING` → `FLUSHING_WAL` → `STOPPED`.
   - Immediately stops admitting new requests upon `SIGTERM`, tracks `inflight_count` to `0` with deadline timeout enforcement, emits `PRAGMA wal_checkpoint(TRUNCATE);`, and returns explicit exit codes (`0` clean, `124` drain timeout, `74` WAL flush failure).

3. **Ratchet & Lease Crash Resync (`src/crash_resync.yant`)** — `uses []` (pure)
   - Single-use `linear struct LeaseToken` enforced by Yant's move checker (`E219_USE_AFTER_MOVE`).
   - Sonar-style **BLAKE2b-256** forward-secrecy ratchet step (`ratchet_step_digest`).
   - Signed `ResyncChallenge` / `ResyncProof` verification using **FIPS-204 ML-DSA-65** (`crypto_mldsa65_verify`, pure) + `BLAKE2b-256` + `ct_eq`.
   - Monotonic recovery epoch enforcement (`recovery_epoch > last_epoch`), replay nonce rejection, and explicit outcomes: `RESYNC_ACCEPTED`, `RESYNC_REPLAY_REJECTED`, `RESYNC_BAD_SIG`.

## Module Capabilities

| File | Capabilities | Role |
| --- | --- | --- |
| `src/hot_reload.yant` | `[]` (**pure**) | Atomic policy snapshot manager, validation, rollback |
| `src/graceful_drain.yant` | `[]` (**pure**) | Deterministic `SIGTERM` drain & WAL flush state machine |
| `src/crash_resync.yant` | `[]` (**pure**) | Ratchet, `linear LeaseToken`, ML-DSA-65 resync verifier |
| `src/main.yant` | `IO`, `Crypto.Rng` | End-to-end demo & ML-DSA-65 signing test harness |

## Verification

```bash
YANT=/working_dir/c_aed82751ec56be34/repos/yant/target/release/yant
$YANT check --manifest yant.toml
$YANT audit --manifest yant.toml
$YANT test --manifest yant.toml
$YANT run --manifest yant.toml
```
