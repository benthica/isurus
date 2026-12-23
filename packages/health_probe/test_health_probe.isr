mod test_health_probe

import lib

pub fn test_status_and_probe_enums() -> bool {
    return health_status_code(HealthStatus.Healthy) == 0
        && health_status_code(HealthStatus.Degraded) == 1
        && health_status_code(HealthStatus.Unhealthy) == 2
        && str_eq(health_status_name(HealthStatus.Healthy), "healthy")
        && str_eq(health_status_name(HealthStatus.Degraded), "degraded")
        && str_eq(health_status_name(HealthStatus.Unhealthy), "unhealthy")
        && str_eq(health_status_code_name(99), "unhealthy")
        && probe_kind_code(ProbeKind.Liveness) == 0
        && probe_kind_code(ProbeKind.Readiness) == 1
        && str_eq(probe_kind_path(ProbeKind.Liveness), "/healthz")
        && str_eq(probe_kind_path(ProbeKind.Readiness), "/readyz")
        && probe_http_status(0) == 200
        && probe_http_status(1) == 200
        && probe_http_status(2) == 503
        && probe_http_status(42) == 503
        && str_eq(probe_http_reason(200), "OK")
        && str_eq(probe_http_reason(503), "Service Unavailable")
}

pub fn test_all_healthy_readiness_and_liveness() -> bool {
    let policy = probe_policy_default()
    let mut r = evaluate_readiness(policy)
    r = probe_add_check(r, component_healthy("postgres", true, 4))
    r = probe_add_check(r, component_healthy("redis", false, 1))
    let mut l = evaluate_liveness(policy)
    l = probe_add_check(l, component_healthy("postgres", true, 4))
    return r.overall_status == 0
        && r.http_status == 200
        && is_probe_ok(r)
        && r.total_checks == 2
        && r.healthy_count == 2
        && r.degraded_count == 0
        && r.unhealthy_count == 0
        && l.overall_status == 0
        && l.http_status == 200
        && is_probe_ok(l)
}

pub fn test_shutting_down_forces_readyz_503_keeps_healthz_200() -> bool {
    let draining = with_shutting_down(probe_policy_default(), true)
    let mut r = evaluate_readiness(draining)
    r = probe_add_check(r, component_healthy("postgres", true, 2))
    let mut l = evaluate_liveness(draining)
    l = probe_add_check(l, component_healthy("postgres", true, 2))
    let r_json = probe_to_json(r)
    let l_json = probe_to_json(l)
    return r.overall_status == 2
        && r.http_status == 503
        && !is_probe_ok(r)
        && str_eq(r.primary_reason, "shutting down")
        && str_contains(r_json, "\"reason\":\"shutting down\"")
        && l.overall_status == 0
        && l.http_status == 200
        && is_probe_ok(l)
        && str_contains(l_json, "\"shutting_down\":true")
        && str_contains(l_json, "\"http_status\":200")
}

pub fn test_not_alive_forces_both_503() -> bool {
    let dead = with_alive(probe_policy_default(), false)
    let r = evaluate_readiness(dead)
    let l = evaluate_liveness(dead)
    return r.overall_status == 2
        && r.http_status == 503
        && l.overall_status == 2
        && l.http_status == 503
        && str_eq(r.primary_reason, "process not alive")
        && str_eq(l.primary_reason, "process not alive")
}

pub fn test_critical_vs_optional_dependency_failures() -> bool {
    let policy = probe_policy_default()

    // Optional dependency Unhealthy -> readiness Degraded (200)
    let mut opt_fail = evaluate_readiness(policy)
    opt_fail = probe_add_check(opt_fail, component_healthy("postgres", true, 3))
    opt_fail = probe_add_check(opt_fail, component_unhealthy("analytics", false, "timeout", 500))
    if opt_fail.overall_status != 1 || opt_fail.http_status != 200 || opt_fail.optional_unhealthy_count != 1 {
        return false
    }

    // Critical dependency Unhealthy -> readiness Unhealthy (503)
    let mut crit_fail = evaluate_readiness(policy)
    crit_fail = probe_add_check(crit_fail, component_unhealthy("postgres", true, "connection refused", 10))
    crit_fail = probe_add_check(crit_fail, component_healthy("cache", false, 1))
    if crit_fail.overall_status != 2 || crit_fail.http_status != 503 || crit_fail.critical_unhealthy_count != 1 {
        return false
    }

    // Critical dependency Unhealthy on liveness -> stays HTTP 200 (Degraded)
    let mut live_dep_fail = evaluate_liveness(policy)
    live_dep_fail = probe_add_check(live_dep_fail, component_unhealthy("postgres", true, "down", 10))
    return live_dep_fail.overall_status == 1
        && live_dep_fail.http_status == 200
        && live_dep_fail.critical_unhealthy_count == 1
}

pub fn test_critical_degraded_policy_flag() -> bool {
    // Default: critical Degraded stays 200
    let mut r_lenient = evaluate_readiness(probe_policy_default())
    r_lenient = probe_add_check(r_lenient, component_degraded("postgres", true, "replica lag", 120))
    if r_lenient.overall_status != 1 || r_lenient.http_status != 200 || r_lenient.critical_degraded_count != 1 {
        return false
    }

    // Strict: fail_on_degraded_critical turns critical Degraded into 503
    let strict = with_fail_on_degraded_critical(probe_policy_default(), true)
    let mut r_strict = evaluate_readiness(strict)
    r_strict = probe_add_check(r_strict, component_degraded("postgres", true, "replica lag", 120))
    return r_strict.overall_status == 2
        && r_strict.http_status == 503
        && !is_probe_ok(r_strict)
        && str_contains(r_strict.primary_reason, "replica lag")
}

pub fn test_json_escaping_and_latency_clamping() -> bool {
    let tricky = component_unhealthy("db\"main\\1\n", true, "err \"quote\"\tline1\nline2", -15)
    let comp_json = format_component_json(tricky)
    let mut r = evaluate_readiness(probe_policy_default())
    r = probe_add_check(r, tricky)
    let full_json = probe_to_json(r)
    return str_contains(comp_json, "\"name\":\"db\\\"main\\\\1\\n\"")
        && str_contains(comp_json, "\"reason\":\"err \\\"quote\\\"\\tline1\\nline2\"")
        && str_contains(comp_json, "\"latency_ms\":0")
        && str_contains(full_json, "\"probe\":\"readiness\"")
        && str_contains(full_json, "\"path\":\"/readyz\"")
        && str_contains(full_json, "\"http_status\":503")
        && str_contains(full_json, "\"ok\":false")
        && str_contains(full_json, "\"components\":[{\"name\":\"db\\\"main\\\\1\\n\"")
}

pub fn test_unknown_status_code_fails_closed() -> bool {
    let unknown_check = ComponentCheck {
        name: "queue",
        status: 77,
        critical: true,
        reason: "",
        latency_ms: 5,
    }
    let mut r = evaluate_readiness(probe_policy_default())
    r = probe_add_check(r, unknown_check)
    let json = probe_to_json(r)
    return r.overall_status == 2
        && r.http_status == 503
        && r.unhealthy_count == 1
        && r.critical_unhealthy_count == 1
        && str_contains(json, "\"status\":\"unhealthy\"")
        && str_contains(json, "\"reason\":\"queue: unhealthy\"")
}
