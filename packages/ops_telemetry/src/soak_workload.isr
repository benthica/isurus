mod soak_workload

import safe_telemetry
import sqlite_migrate

// High-churn pure soak workload exercising dynamic string formatting,
// auto-redaction, JSON event emission, replay record generation, metric
// updates, and periodic SQLite migration planning.

pub struct SoakResult {
    iterations: i64,
    total_requests: i64,
    blocked_requests: i64,
    block_rate_bps: i64,
    active_tarpits: i64,
    p50_ms: i64,
    p99_ms: i64,
    leaks_detected: i64,
    invalid_json_count: i64,
    migration_failures: i64,
}

pub fn run_soak_ticks(iters: i64) -> SoakResult {
    let mut m = metrics_new()
    let mut i = 0
    let mut leaks = 0
    let mut invalid_json = 0
    let mut mig_fails = 0
    let empty_applied = vec[AppliedMigration]()

    while i < iters {
        let mod4 = i % 4
        let mut raw_msg = ""
        if mod4 == 0 {
            raw_msg = str_concat("auth failed key=sk-live_abcdefghijklmnopqrstuvwxyz_", i64_to_str(i))
        } else {
            if mod4 == 1 {
                raw_msg = str_concat("github token ghp_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_", i64_to_str(i))
            } else {
                if mod4 == 2 {
                    raw_msg = str_concat("hdr Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload_", i64_to_str(i))
                } else {
                    raw_msg = str_concat("aws cred AKIAIOSFODNN7EXAMPLE", i64_to_str(i))
                }
            }
        }

        let blocked = (i % 5) == 0
        let mut tarpit_delta = 0
        if (i % 17) == 0 {
            tarpit_delta = 1
        } else {
            if (i % 29) == 0 {
                tarpit_delta = -1
            }
        }
        let latency = ((i * 37) % 1200) + 1
        let req_id = str_concat("req-", i64_to_str(i))
        let mut decision = "allow"
        let mut level = "INFO"
        if blocked {
            decision = "block"
            level = "WARN"
        }

        let ev = TelemetryEvent {
            ts_ms: 1700000000000 + i,
            level: level,
            component: "gateway",
            event_type: "request",
            message: raw_msg,
            decision: decision,
            latency_ms: latency,
            request_id: req_id,
        }

        let line = emit_safe_event_json(ev)
        if has_unredacted_secret(line) {
            leaks = leaks + 1
        }
        if (i % 25) == 0 && !json_is_valid(line) {
            invalid_json = invalid_json + 1
        }

        if (i % 10) == 0 {
            let rec = make_replay_record(
                i,
                1700000000000 + i,
                "POST",
                str_concat("/v1/query?token=sk-leak_", i64_to_str(i)),
                str_concat("client-", i64_to_str(i % 64)),
                3,
                decision,
                latency,
                raw_msg,
            )
            let rec_json = replay_record_to_json(rec)
            if has_unredacted_secret(rec_json) {
                leaks = leaks + 1
            }
            if (i % 50) == 0 && !json_is_valid(rec_json) {
                invalid_json = invalid_json + 1
            }
        }

        if (i % 250) == 0 {
            match plan_migration_sql(0, 3, empty_applied, 1700000000 + i) {
                Ok(sql) => {
                    if !str_contains(sql, "BEGIN IMMEDIATE;") || !str_contains(sql, "COMMIT;") {
                        mig_fails = mig_fails + 1
                    }
                },
                Err(_) => {
                    mig_fails = mig_fails + 1
                },
            }
        }

        m = metrics_record(m, blocked, tarpit_delta, latency)
        i = i + 1
    }

    return SoakResult {
        iterations: iters,
        total_requests: m.total_requests,
        blocked_requests: m.blocked_requests,
        block_rate_bps: block_rate_bps(m),
        active_tarpits: m.active_tarpits,
        p50_ms: bucket_percentile_ms(m, 50),
        p99_ms: bucket_percentile_ms(m, 99),
        leaks_detected: leaks,
        invalid_json_count: invalid_json,
        migration_failures: mig_fails,
    }
}

pub fn soak_result_to_json(r: SoakResult) -> str {
    let mut keys = vec[str]()
    let mut vals = vec[str]()
    keys.push("iterations")
    vals.push(i64_to_str(r.iterations))
    keys.push("total_requests")
    vals.push(i64_to_str(r.total_requests))
    keys.push("blocked_requests")
    vals.push(i64_to_str(r.blocked_requests))
    keys.push("block_rate_bps")
    vals.push(i64_to_str(r.block_rate_bps))
    keys.push("active_tarpits")
    vals.push(i64_to_str(r.active_tarpits))
    keys.push("p50_ms")
    vals.push(i64_to_str(r.p50_ms))
    keys.push("p99_ms")
    vals.push(i64_to_str(r.p99_ms))
    keys.push("leaks_detected")
    vals.push(i64_to_str(r.leaks_detected))
    keys.push("invalid_json_count")
    vals.push(i64_to_str(r.invalid_json_count))
    keys.push("migration_failures")
    vals.push(i64_to_str(r.migration_failures))
    return json_object_build(keys, vals)
}
