mod main

import safe_telemetry
import sqlite_migrate
import soak_workload

pub fn test_redact_api_keys_and_tokens() {
    let raw1 = "leak sk-proj-abc123XYZ_999 and ghp_SecretToken123456 here"
    let red1 = redact_text(raw1)
    assert(!str_contains(red1, "abc123XYZ"))
    assert(!str_contains(red1, "SecretToken123456"))
    assert(str_contains(red1, "sk-[REDACTED]"))
    assert(str_contains(red1, "ghp_[REDACTED]"))
    assert(!has_unredacted_secret(red1))

    let raw2 = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.12345"
    let red2 = redact_text(raw2)
    assert(!str_contains(red2, "eyJhbGciOiJIUzI1NiJ9"))
    assert(str_contains(red2, "Bearer [REDACTED]"))
    assert(!has_unredacted_secret(red2))

    let raw3 = "aws_key=AKIAIOSFODNN7EXAMPLE"
    let red3 = redact_text(raw3)
    assert(!str_contains(red3, "IOSFODNN7EXAMPLE"))
    assert(str_contains(red3, "AKIA[REDACTED]"))
    assert(!has_unredacted_secret(red3))

    let clean = "normal gateway request completed in 12ms"
    assert_str_eq(redact_text(clean), clean)
    assert(!has_unredacted_secret(clean))
}

pub fn test_emit_safe_event_json_and_secret_wrapper() {
    let ev = TelemetryEvent {
        ts_ms: 1734930000000,
        level: "WARN",
        component: "edge",
        event_type: "auth_error",
        message: "rejected Bearer tok_super_secret_xyz and sk-live_999888",
        decision: "block",
        latency_ms: 42,
        request_id: "req-42",
    }
    let line = emit_safe_event_json(ev)
    assert(json_is_valid(line))
    assert(!str_contains(line, "tok_super_secret_xyz"))
    assert(!str_contains(line, "live_999888"))
    assert(!has_unredacted_secret(line))

    let s: secret[str] = secret("sk-top-secret-do-not-emit")
    let line2 = emit_safe_event_with_secret(ev, s)
    assert(json_is_valid(line2))
    assert(!str_contains(line2, "top-secret-do-not-emit"))
    assert(str_contains(line2, "[REDACTED_SECRET]"))
    assert(!has_unredacted_secret(line2))
}

pub fn test_metrics_math_and_buckets() {
    let m0 = metrics_new()
    assert_eq(block_rate_bps(m0), 0)
    assert_eq(bucket_percentile_ms(m0, 50), 0)
    assert_eq(bucket_percentile_ms(m0, 99), 0)

    let mut m = metrics_new()
    let mut i = 0
    while i < 100 {
        let blocked = i < 25
        let mut latency = 1500
        if i < 60 {
            latency = 8
        } else {
            if i < 95 {
                latency = 80
            } else {
                if i < 99 {
                    latency = 400
                }
            }
        }
        let mut td = 0
        if i == 0 {
            td = 3
        } else {
            if i == 10 {
                td = -1
            }
        }
        m = metrics_record(m, blocked, td, latency)
        i = i + 1
    }
    assert_eq(m.total_requests, 100)
    assert_eq(m.blocked_requests, 25)
    assert_eq(block_rate_bps(m), 2500)
    assert_eq(m.active_tarpits, 2)
    assert_eq(bucket_percentile_ms(m, 50), 10)
    assert_eq(bucket_percentile_ms(m, 99), 500)

    let mj = metrics_to_json(m)
    assert(json_is_valid(mj))
    assert(str_contains(mj, "\"block_rate_bps\":2500"))
}

pub fn test_replay_record_format_and_digest() {
    let r1 = make_replay_record(
        7,
        1734930001000,
        "POST",
        "/v1/chat?key=sk-secret_abc",
        "client-alpha",
        2,
        "allow",
        18,
        "header Authorization: Bearer zzz_token_999",
    )
    let j1 = replay_record_to_json(r1)
    let j2 = replay_record_to_json(r1)
    assert(json_is_valid(j1))
    assert_str_eq(j1, j2)
    assert(str_contains(j1, "\"schema\":\"ops_telemetry.replay.v1\""))
    assert(!str_contains(j1, "secret_abc"))
    assert(!str_contains(j1, "zzz_token_999"))
    assert(!has_unredacted_secret(j1))
}

pub fn test_sqlite_migrations_v0_to_v3_and_drift() {
    let empty = vec[AppliedMigration]()
    match plan_migration_sql(0, 3, empty, 1734930000) {
        Ok(sql) => {
            assert(str_contains(sql, "BEGIN IMMEDIATE;"))
            assert(str_contains(sql, "CREATE TABLE IF NOT EXISTS schema_migrations"))
            assert(str_contains(sql, "CREATE TABLE IF NOT EXISTS audit_events"))
            assert(str_contains(sql, "CREATE TABLE IF NOT EXISTS leases"))
            assert(str_contains(sql, "CREATE TABLE IF NOT EXISTS tarpit_sessions"))
            assert(str_contains(sql, "INSERT OR IGNORE INTO schema_migrations"))
            assert(str_contains(sql, "PRAGMA user_version = 3;"))
            assert(str_contains(sql, "COMMIT;"))
        },
        Err(_) => assert(false),
    }

    // Incremental v1 -> v3 with valid v1 checksum
    let mut applied_v1 = vec[AppliedMigration]()
    applied_v1.push(make_applied(1, migration_checksum(1)))
    match plan_migration_sql(1, 3, applied_v1, 1734930100) {
        Ok(sql) => {
            assert(!str_contains(sql, "-- migration v1"))
            assert(str_contains(sql, "-- migration v2"))
            assert(str_contains(sql, "-- migration v3"))
            assert(str_contains(sql, "PRAGMA user_version = 3;"))
        },
        Err(_) => assert(false),
    }

    // Idempotent v3 -> v3 no-op with valid checksums
    let mut applied_v3 = vec[AppliedMigration]()
    applied_v3.push(make_applied(1, migration_checksum(1)))
    applied_v3.push(make_applied(2, migration_checksum(2)))
    applied_v3.push(make_applied(3, migration_checksum(3)))
    match plan_migration_sql(3, 3, applied_v3, 1734930200) {
        Ok(sql) => {
            assert(!str_contains(sql, "-- migration v1"))
            assert(!str_contains(sql, "-- migration v2"))
            assert(!str_contains(sql, "-- migration v3"))
            assert(str_contains(sql, "PRAGMA user_version = 3;"))
        },
        Err(_) => assert(false),
    }

    // Tampered checksum MUST fail with schema drift error
    let mut drifted = vec[AppliedMigration]()
    drifted.push(make_applied(1, "deadbeef00000000"))
    match plan_migration_sql(1, 3, drifted, 1734930300) {
        Ok(_) => assert(false),
        Err(msg) => assert(str_contains(msg, "schema drift detected")),
    }

    // Downgrade MUST be rejected
    match plan_migration_sql(3, 1, applied_v3, 1734930400) {
        Ok(_) => assert(false),
        Err(msg) => assert(str_contains(msg, "downgrade not supported")),
    }
}

pub fn test_soak_mini_and_rc_clean() {
    let before_rc = rc_live()
    let r = run_soak_ticks(250)
    assert_eq(r.total_requests, 250)
    assert_eq(r.leaks_detected, 0)
    assert_eq(r.invalid_json_count, 0)
    assert_eq(r.migration_failures, 0)
    let after_rc = rc_live()
    assert_eq(after_rc, before_rc)
}

pub fn main()
    uses [IO]
{
    let iters = 2500
    let before_rc = rc_live()
    let res = run_soak_ticks(iters)
    let after_rc = rc_live()
    let after_str_rc = str_rc_live()

    assert_eq(res.total_requests, iters)
    assert_eq(res.leaks_detected, 0)
    assert_eq(res.invalid_json_count, 0)
    assert_eq(res.migration_failures, 0)
    assert_eq(after_rc, before_rc)

    print(soak_result_to_json(res))
    print(str_concat("rc_live=", i64_to_str(after_rc)))
    print(str_concat("str_rc_live=", i64_to_str(after_str_rc)))
}
