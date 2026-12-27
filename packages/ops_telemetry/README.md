# `ops_telemetry` — Production Hardening Pack 3 (Pillars 4 & 5)

Pure Isurus package providing:

1. **Safe Telemetry & Replay (`src/safe_telemetry.isr`, pure `uses []`)**
   - Guaranteed auto-redaction of `Bearer`/`bearer`/`BEARER`, `sk-...`, `ghp_...`, `gho_...`, `github_pat_...`, `AKIA...`, and `secret[str]` values before JSON emission.
   - Structured RFC 8259 JSON event logger (`emit_safe_event_json`, `emit_safe_event_with_secret`).
   - Core metrics aggregator (`MetricsSnapshot`): request count, block rate in basis points (`block_rate_bps`), active tarpits, and p50/p99 latency buckets (`bucket_percentile_ms`).
   - Replayable JSON trace record generator (`make_replay_record`, `replay_record_to_json`) with schema tag `ops_telemetry.replay.v1` and deterministic BLAKE2b digest.

2. **SQLite Schema Migration Engine (`src/sqlite_migrate.isr`, pure `uses []`)**
   - Versioned migrations `v0 -> v1 -> v2 -> v3` for `audit_events`, `leases`, and `tarpit_sessions` plus `schema_migrations(version, checksum, applied_at)`.
   - Idempotent transactional SQL (`BEGIN IMMEDIATE; ... PRAGMA user_version = N; COMMIT;`) with `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, and `INSERT OR IGNORE`.
   - BLAKE2b checksum verification to catch schema drift before migration, plus downgrade rejection.

3. **Soak & Sanitizer Harness (`src/soak_workload.isr`, `scripts/soak_test.sh`)**
   - High-churn pure workload (default 2,500 ticks in `src/main.isr`) exercising dynamic string formatting, redaction, JSON emission, replay record generation, metrics, and migration planning.
   - Checks `rc_live()` returns to baseline (`0` leaked Perceus RC allocations) and reports `str_rc_live()`.
   - `scripts/soak_test.sh` runs `isurus check`, `isurus audit`, `isurus test`, `isurus run`, and probes `isurus emit-c` + `cc -fsanitize=address,leak`.

## Verification

```bash
ISURUS=isurus
$ISURUS check --manifest isurus.toml
$ISURUS audit --manifest isurus.toml
$ISURUS test --manifest isurus.toml
$ISURUS run --manifest isurus.toml
bash scripts/soak_test.sh
```

## API

- `src/safe_telemetry.isr` — `emit_safe_event_json`, `emit_safe_event_with_secret`, `MetricsSnapshot`, `block_rate_bps`, `bucket_percentile_ms`, `make_replay_record`, `replay_record_to_json`
- `src/sqlite_migrate.isr` — versioned `v0 -> v1 -> v2 -> v3` SQLite migrations with BLAKE2b checksum drift verification
- `src/soak_workload.isr` — high-churn pure workload verifying `rc_live()` returns to baseline

## Capabilities

Library modules (`safe_telemetry.isr`, `sqlite_migrate.isr`, `soak_workload.isr`) are pure (`uses []`); `src/main.isr` requires `[IO]` (`[policy] allow = ["IO"]`, denying `FS.*`, `Net.*`, `Proc`, `Env`, `FFI`).
