mod observability
import lifecycle
import db

// Structured JSONL request logging with secret redaction, W3C trace IDs,
// health/readiness JSON probes, and Prometheus /metrics text exposition.

fn json_esc(s: str) -> str {
    let s1: str = str_replace(s, "\\", "\\\\")
    let s2: str = str_replace(s1, "\"", "\\\"")
    return str_replace(s2, "\n", " ")
}

pub fn redact_sensitive(raw: str) -> str {
    if str_contains(raw, "sk-proj-") || str_contains(raw, "AKIA") || str_contains(raw, "Bearer ") || str_contains(raw, "postgres://") {
        return "[REDACTED_CREDENTIAL]"
    }
    return raw
}

pub fn make_trace_id(service: str, req_seq: i64, ts_s: i64) -> str {
    let seed: str = str_concat(service, str_concat("|", str_concat(i64_to_str(req_seq), str_concat("|", i64_to_str(ts_s)))))
    return str_slice(crypto_bytes_to_hex(crypto_blake2b(seed)), 0, 32)
}

pub fn format_access_log_jsonl(
    service: str,
    trace_id: str,
    method: str,
    path: str,
    status: i64,
    latency_ms: i64,
    detail: str,
) -> str {
    let safe_detail: str = json_esc(redact_sensitive(detail))
    let p1: str = str_concat("{\"service\":\"", str_concat(json_esc(service), "\",\"trace_id\":\""))
    let p2: str = str_concat(json_esc(trace_id), str_concat("\",\"method\":\"", json_esc(method)))
    let p3: str = str_concat("\",\"path\":\"", str_concat(json_esc(path), "\",\"status\":"))
    let p4: str = str_concat(i64_to_str(status), str_concat(",\"latency_ms\":", i64_to_str(latency_ms)))
    let p5: str = str_concat(",\"detail\":\"", str_concat(safe_detail, "\"}"))
    return str_concat(str_concat(p1, p2), str_concat(str_concat(p3, p4), p5))
}

pub fn render_healthz_json(service: str, lc: Lifecycle) -> str {
    return str_concat(
        "{\"status\":\"ok\",\"service\":\"",
        str_concat(json_esc(service), str_concat("\",\"phase\":\"", str_concat(phase_name(lc), "\"}"))),
    )
}

pub fn render_readyz_json(service: str, lc: Lifecycle, pool: DbPool) -> str {
    let ready: bool = is_ready(lc) && pool.healthy
    let status_str: str = if ready { "ready" } else { "not_ready" }
    let db_str: str = if pool.healthy { "up" } else { "down" }
    return str_concat(
        "{\"status\":\"",
        str_concat(
            status_str,
            str_concat(
                "\",\"service\":\"",
                str_concat(
                    json_esc(service),
                    str_concat(
                        "\",\"phase\":\"",
                        str_concat(
                            phase_name(lc),
                            str_concat(
                                "\",\"db\":\"",
                                str_concat(
                                    db_str,
                                    str_concat(
                                        "\",\"migrations\":",
                                        str_concat(i64_to_str(pool.migration_count), "}"),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )
}

pub fn render_prometheus_metrics(lc: Lifecycle, pool: DbPool, total_5xx: i64, auth_denied: i64, rate_limited: i64, veil_verified: i64, veil_canaries: i64) -> str {
    let l1: str = "# HELP isurus_http_requests_total Total accepted HTTP requests\n# TYPE isurus_http_requests_total counter\n"
    let m1: str = str_concat("isurus_http_requests_total ", str_concat(i64_to_str(lc.total_accepted), "\n"))
    let l2: str = "# HELP isurus_http_requests_in_flight Current in-flight HTTP requests\n# TYPE isurus_http_requests_in_flight gauge\n"
    let m2: str = str_concat("isurus_http_requests_in_flight ", str_concat(i64_to_str(lc.in_flight), "\n"))
    let l3: str = "# HELP isurus_http_rejected_drain_total Requests rejected while draining\n# TYPE isurus_http_rejected_drain_total counter\n"
    let m3: str = str_concat("isurus_http_rejected_drain_total ", str_concat(i64_to_str(lc.total_rejected_drain), "\n"))
    let l4: str = "# HELP isurus_http_errors_5xx_total Total 5xx responses\n# TYPE isurus_http_errors_5xx_total counter\n"
    let m4: str = str_concat("isurus_http_errors_5xx_total ", str_concat(i64_to_str(total_5xx), "\n"))
    let l5: str = "# HELP isurus_db_pool_checked_out Active checked-out database connections\n# TYPE isurus_db_pool_checked_out gauge\n"
    let m5: str = str_concat("isurus_db_pool_checked_out ", str_concat(i64_to_str(pool.checked_out), "\n"))
    let l6: str = "# HELP isurus_db_pool_max_conns Configured maximum database pool connections\n# TYPE isurus_db_pool_max_conns gauge\n"
    let m6: str = str_concat("isurus_db_pool_max_conns ", str_concat(i64_to_str(pool.max_conns), "\n"))
    let l7: str = "# HELP isurus_http_auth_denied_total Requests denied by JWT/OIDC auth middleware\n# TYPE isurus_http_auth_denied_total counter\n"
    let m7: str = str_concat("isurus_http_auth_denied_total ", str_concat(i64_to_str(auth_denied), "\n"))
    let l8: str = "# HELP isurus_http_rate_limited_total Requests rejected by per-IP rate limiter\n# TYPE isurus_http_rate_limited_total counter\n"
    let m8: str = str_concat("isurus_http_rate_limited_total ", str_concat(i64_to_str(rate_limited), "\n"))
    let l9: str = "# HELP isurus_veil_leases_verified_total Ephemeral Veil leases verified\n# TYPE isurus_veil_leases_verified_total counter\n"
    let m9: str = str_concat("isurus_veil_leases_verified_total ", str_concat(i64_to_str(veil_verified), "\n"))
    let l10: str = "# HELP isurus_veil_canary_alerts_total Veil canary tripwire alerts triggered\n# TYPE isurus_veil_canary_alerts_total counter\n"
    let m10: str = str_concat("isurus_veil_canary_alerts_total ", str_concat(i64_to_str(veil_canaries), "\n"))
    let base: str = str_concat(
        str_concat(str_concat(l1, m1), str_concat(l2, m2)),
        str_concat(str_concat(str_concat(l3, m3), str_concat(l4, m4)), str_concat(str_concat(l5, m5), str_concat(l6, m6))),
    )
    let sec: str = str_concat(
        str_concat(str_concat(l7, m7), str_concat(l8, m8)),
        str_concat(str_concat(l9, m9), str_concat(l10, m10)),
    )
    return str_concat(base, sec)
}
