mod health_probe

// Zero-capability Kubernetes-style /healthz (liveness) and /readyz (readiness)
// probe aggregator with safe JSON serialization and HTTP status mapping.

pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

pub enum ProbeKind {
    Liveness,
    Readiness,
}

// Note: enum fields are stored as i64 in structs because the Isurus C backend
// currently emits struct typedefs before enum typedefs.
pub struct ComponentCheck {
    name: str,
    status: i64,
    critical: bool,
    reason: str,
    latency_ms: i64,
}

pub struct ProbePolicy {
    alive: bool,
    shutting_down: bool,
    fail_on_degraded_critical: bool,
}

pub struct ProbeReport {
    probe_kind: i64,
    overall_status: i64,
    http_status: i64,
    alive: bool,
    shutting_down: bool,
    fail_on_degraded_critical: bool,
    total_checks: i64,
    healthy_count: i64,
    degraded_count: i64,
    unhealthy_count: i64,
    critical_unhealthy_count: i64,
    critical_degraded_count: i64,
    optional_unhealthy_count: i64,
    optional_degraded_count: i64,
    components_json: str,
    primary_reason: str,
}

fn clamp_non_neg(value: i64) -> i64
    uses []
{
    if value < 0 {
        return 0
    }
    return value
}

fn normalize_status_code(code: i64) -> i64
    uses []
{
    if code == 0 {
        return 0
    }
    if code == 1 {
        return 1
    }
    // Fail-closed: unknown status codes are treated as Unhealthy (2).
    return 2
}

// Returns the numeric code for a HealthStatus:
// Healthy = 0, Degraded = 1, Unhealthy = 2.
pub fn health_status_code(status: HealthStatus) -> i64
    uses []
{
    return match status {
        HealthStatus.Healthy => 0,
        HealthStatus.Degraded => 1,
        HealthStatus.Unhealthy => 2,
    }
}

// Returns the typed HealthStatus for a numeric code (fail-closed to Unhealthy).
pub fn health_status_from_code(code: i64) -> HealthStatus
    uses []
{
    if code == 0 {
        return HealthStatus.Healthy
    }
    if code == 1 {
        return HealthStatus.Degraded
    }
    return HealthStatus.Unhealthy
}

// Returns the canonical lowercase string for a HealthStatus.
pub fn health_status_name(status: HealthStatus) -> str
    uses []
{
    return match status {
        HealthStatus.Healthy => "healthy",
        HealthStatus.Degraded => "degraded",
        HealthStatus.Unhealthy => "unhealthy",
    }
}

// Returns the canonical lowercase string for a numeric HealthStatus code.
pub fn health_status_code_name(code: i64) -> str
    uses []
{
    return health_status_name(health_status_from_code(code))
}

// Returns the numeric code for a ProbeKind: Liveness = 0, Readiness = 1.
pub fn probe_kind_code(kind: ProbeKind) -> i64
    uses []
{
    return match kind {
        ProbeKind.Liveness => 0,
        ProbeKind.Readiness => 1,
    }
}

// Returns the canonical probe name ("liveness" or "readiness").
pub fn probe_kind_name(kind: ProbeKind) -> str
    uses []
{
    return match kind {
        ProbeKind.Liveness => "liveness",
        ProbeKind.Readiness => "readiness",
    }
}

pub fn probe_kind_code_name(code: i64) -> str
    uses []
{
    if code == 0 {
        return "liveness"
    }
    return "readiness"
}

// Returns the standard Kubernetes HTTP endpoint path for a probe kind.
pub fn probe_kind_path(kind: ProbeKind) -> str
    uses []
{
    return match kind {
        ProbeKind.Liveness => "/healthz",
        ProbeKind.Readiness => "/readyz",
    }
}

pub fn probe_kind_code_path(code: i64) -> str
    uses []
{
    if code == 0 {
        return "/healthz"
    }
    return "/readyz"
}

// Maps an overall status code to an HTTP status code.
// Healthy (0) and Degraded (1) -> 200; Unhealthy (2) or unknown -> 503.
pub fn probe_http_status(overall_status: i64) -> i64
    uses []
{
    if overall_status == 0 || overall_status == 1 {
        return 200
    }
    return 503
}

// Returns the HTTP reason phrase for probe status codes.
pub fn probe_http_reason(http_status: i64) -> str
    uses []
{
    if http_status == 200 {
        return "OK"
    }
    if http_status == 503 {
        return "Service Unavailable"
    }
    return "Unknown"
}

// Returns true when the probe passed (HTTP 200).
pub fn is_probe_ok(report: ProbeReport) -> bool
    uses []
{
    return report.http_status == 200
}

// Escapes a string safely for JSON output (RFC 8259).
pub fn escape_json(s: str) -> str
    uses []
{
    return json_escape(s)
}

fn json_quote(s: str) -> str
    uses []
{
    return str_concat(str_concat("\"", escape_json(s)), "\"")
}

fn bool_to_json(b: bool) -> str
    uses []
{
    if b {
        return "true"
    }
    return "false"
}

// Constructs a component health check (clamping negative latency to 0).
pub fn component_check_new(
    name: str,
    status: HealthStatus,
    critical: bool,
    reason: str,
    latency_ms: i64,
) -> ComponentCheck
    uses []
{
    return ComponentCheck {
        name: name,
        status: health_status_code(status),
        critical: critical,
        reason: reason,
        latency_ms: clamp_non_neg(latency_ms),
    }
}

pub fn component_healthy(name: str, critical: bool, latency_ms: i64) -> ComponentCheck
    uses []
{
    return component_check_new(name, HealthStatus.Healthy, critical, "", latency_ms)
}

pub fn component_degraded(
    name: str,
    critical: bool,
    reason: str,
    latency_ms: i64,
) -> ComponentCheck
    uses []
{
    return component_check_new(name, HealthStatus.Degraded, critical, reason, latency_ms)
}

pub fn component_unhealthy(
    name: str,
    critical: bool,
    reason: str,
    latency_ms: i64,
) -> ComponentCheck
    uses []
{
    return component_check_new(name, HealthStatus.Unhealthy, critical, reason, latency_ms)
}

// Constructs the default probe policy: alive, not shutting down, degraded critical deps stay 200.
pub fn probe_policy_default() -> ProbePolicy
    uses []
{
    return ProbePolicy {
        alive: true,
        shutting_down: false,
        fail_on_degraded_critical: false,
    }
}

pub fn probe_policy_new(
    alive: bool,
    shutting_down: bool,
    fail_on_degraded_critical: bool,
) -> ProbePolicy
    uses []
{
    return ProbePolicy {
        alive: alive,
        shutting_down: shutting_down,
        fail_on_degraded_critical: fail_on_degraded_critical,
    }
}

pub fn with_shutting_down(policy: ProbePolicy, shutting_down: bool) -> ProbePolicy
    uses []
{
    return ProbePolicy {
        alive: policy.alive,
        shutting_down: shutting_down,
        fail_on_degraded_critical: policy.fail_on_degraded_critical,
    }
}

pub fn with_alive(policy: ProbePolicy, alive: bool) -> ProbePolicy
    uses []
{
    return ProbePolicy {
        alive: alive,
        shutting_down: policy.shutting_down,
        fail_on_degraded_critical: policy.fail_on_degraded_critical,
    }
}

pub fn with_fail_on_degraded_critical(policy: ProbePolicy, fail: bool) -> ProbePolicy
    uses []
{
    return ProbePolicy {
        alive: policy.alive,
        shutting_down: policy.shutting_down,
        fail_on_degraded_critical: fail,
    }
}

// Serializes a single ComponentCheck as a JSON object with escaped name and reason.
pub fn format_component_json(check: ComponentCheck) -> str
    uses []
{
    let code = normalize_status_code(check.status)
    let mut out = "{\"name\":"
    out = str_concat(out, json_quote(check.name))
    out = str_concat(out, ",\"status\":")
    out = str_concat(out, json_quote(health_status_code_name(code)))
    out = str_concat(out, ",\"critical\":")
    out = str_concat(out, bool_to_json(check.critical))
    out = str_concat(out, ",\"latency_ms\":")
    out = str_concat(out, i64_to_str(clamp_non_neg(check.latency_ms)))
    if str_len(check.reason) > 0 {
        out = str_concat(out, ",\"reason\":")
        out = str_concat(out, json_quote(check.reason))
    }
    out = str_concat(out, "}")
    return out
}

// Creates a new ProbeReport initialized from the probe kind and lifecycle policy.
// - Liveness (/healthz): 503 only when !policy.alive; stays 200 during shutdown if alive.
// - Readiness (/readyz): 503 when !policy.alive or policy.shutting_down.
pub fn probe_report_new(kind: ProbeKind, policy: ProbePolicy) -> ProbeReport
    uses []
{
    let kind_code = probe_kind_code(kind)
    let mut overall = 0
    let mut reason = ""
    if !policy.alive {
        overall = 2
        reason = "process not alive"
    } else {
        if kind_code == 1 && policy.shutting_down {
            overall = 2
            reason = "shutting down"
        }
    }
    return ProbeReport {
        probe_kind: kind_code,
        overall_status: overall,
        http_status: probe_http_status(overall),
        alive: policy.alive,
        shutting_down: policy.shutting_down,
        fail_on_degraded_critical: policy.fail_on_degraded_critical,
        total_checks: 0,
        healthy_count: 0,
        degraded_count: 0,
        unhealthy_count: 0,
        critical_unhealthy_count: 0,
        critical_degraded_count: 0,
        optional_unhealthy_count: 0,
        optional_degraded_count: 0,
        components_json: "",
        primary_reason: reason,
    }
}

pub fn evaluate_liveness(policy: ProbePolicy) -> ProbeReport
    uses []
{
    return probe_report_new(ProbeKind.Liveness, policy)
}

pub fn evaluate_readiness(policy: ProbePolicy) -> ProbeReport
    uses []
{
    return probe_report_new(ProbeKind.Readiness, policy)
}

fn format_component_reason_fallback(check: ComponentCheck, status_code: i64) -> str
    uses []
{
    if str_len(check.reason) > 0 {
        return str_concat(str_concat(check.name, ": "), check.reason)
    }
    return str_concat(str_concat(check.name, ": "), health_status_code_name(status_code))
}

// Adds a component check to a ProbeReport and recomputes aggregate status and HTTP code.
// Policy rules:
// - If !alive: stays Unhealthy (503) for both probes.
// - On Liveness (/healthz): shutting_down keeps HTTP 200 if alive; dependency failures
//   mark status Degraded (200) rather than Unhealthy (503) to avoid restart loops.
// - On Readiness (/readyz): shutting_down forces Unhealthy (503); any critical Unhealthy
//   dependency forces Unhealthy (503); critical Degraded forces 503 only when
//   fail_on_degraded_critical is true (otherwise Degraded, 200); optional failures
//   escalate Healthy -> Degraded (200) and never force 503.
pub fn probe_add_check(report: ProbeReport, check: ComponentCheck) -> ProbeReport
    uses []
{
    let code = normalize_status_code(check.status)
    let total = report.total_checks + 1
    let mut healthy_c = report.healthy_count
    let mut degraded_c = report.degraded_count
    let mut unhealthy_c = report.unhealthy_count
    let mut crit_unhealthy = report.critical_unhealthy_count
    let mut crit_degraded = report.critical_degraded_count
    let mut opt_unhealthy = report.optional_unhealthy_count
    let mut opt_degraded = report.optional_degraded_count

    if code == 0 {
        healthy_c = healthy_c + 1
    } else {
        if code == 1 {
            degraded_c = degraded_c + 1
            if check.critical {
                crit_degraded = crit_degraded + 1
            } else {
                opt_degraded = opt_degraded + 1
            }
        } else {
            unhealthy_c = unhealthy_c + 1
            if check.critical {
                crit_unhealthy = crit_unhealthy + 1
            } else {
                opt_unhealthy = opt_unhealthy + 1
            }
        }
    }

    let mut overall = report.overall_status
    let mut reason = report.primary_reason

    if !report.alive {
        overall = 2
        if str_len(reason) == 0 {
            reason = "process not alive"
        }
    } else {
        if report.probe_kind == 0 {
            // Liveness (/healthz): stays 200 while alive; escalate Healthy -> Degraded for visibility.
            if code != 0 && overall < 1 {
                overall = 1
                if str_len(reason) == 0 {
                    reason = format_component_reason_fallback(check, code)
                }
            }
        } else {
            // Readiness (/readyz): shutdown and critical failures force Unhealthy (503).
            if report.shutting_down {
                overall = 2
                if str_len(reason) == 0 {
                    reason = "shutting down"
                }
            } else {
                if code == 2 && check.critical {
                    if overall < 2 {
                        overall = 2
                        reason = format_component_reason_fallback(check, code)
                    }
                } else {
                    if code == 1 && check.critical && report.fail_on_degraded_critical {
                        if overall < 2 {
                            overall = 2
                            reason = format_component_reason_fallback(check, code)
                        }
                    } else {
                        if code != 0 && overall < 1 {
                            overall = 1
                            if str_len(reason) == 0 {
                                reason = format_component_reason_fallback(check, code)
                            }
                        }
                    }
                }
            }
        }
    }

    let entry = format_component_json(check)
    let mut next_components = entry
    if str_len(report.components_json) > 0 {
        next_components = str_concat(str_concat(report.components_json, ","), entry)
    }

    return ProbeReport {
        probe_kind: report.probe_kind,
        overall_status: overall,
        http_status: probe_http_status(overall),
        alive: report.alive,
        shutting_down: report.shutting_down,
        fail_on_degraded_critical: report.fail_on_degraded_critical,
        total_checks: total,
        healthy_count: healthy_c,
        degraded_count: degraded_c,
        unhealthy_count: unhealthy_c,
        critical_unhealthy_count: crit_unhealthy,
        critical_degraded_count: crit_degraded,
        optional_unhealthy_count: opt_unhealthy,
        optional_degraded_count: opt_degraded,
        components_json: next_components,
        primary_reason: reason,
    }
}

// Serializes the aggregated ProbeReport to a safe JSON payload.
pub fn probe_to_json(report: ProbeReport) -> str
    uses []
{
    let mut out = "{\"probe\":"
    out = str_concat(out, json_quote(probe_kind_code_name(report.probe_kind)))
    out = str_concat(out, ",\"path\":")
    out = str_concat(out, json_quote(probe_kind_code_path(report.probe_kind)))
    out = str_concat(out, ",\"status\":")
    out = str_concat(out, json_quote(health_status_code_name(report.overall_status)))
    out = str_concat(out, ",\"http_status\":")
    out = str_concat(out, i64_to_str(report.http_status))
    out = str_concat(out, ",\"ok\":")
    out = str_concat(out, bool_to_json(is_probe_ok(report)))
    out = str_concat(out, ",\"alive\":")
    out = str_concat(out, bool_to_json(report.alive))
    out = str_concat(out, ",\"shutting_down\":")
    out = str_concat(out, bool_to_json(report.shutting_down))
    if str_len(report.primary_reason) > 0 {
        out = str_concat(out, ",\"reason\":")
        out = str_concat(out, json_quote(report.primary_reason))
    }
    out = str_concat(out, ",\"counts\":{\"total\":")
    out = str_concat(out, i64_to_str(report.total_checks))
    out = str_concat(out, ",\"healthy\":")
    out = str_concat(out, i64_to_str(report.healthy_count))
    out = str_concat(out, ",\"degraded\":")
    out = str_concat(out, i64_to_str(report.degraded_count))
    out = str_concat(out, ",\"unhealthy\":")
    out = str_concat(out, i64_to_str(report.unhealthy_count))
    out = str_concat(out, ",\"critical_unhealthy\":")
    out = str_concat(out, i64_to_str(report.critical_unhealthy_count))
    out = str_concat(out, ",\"critical_degraded\":")
    out = str_concat(out, i64_to_str(report.critical_degraded_count))
    out = str_concat(out, ",\"optional_unhealthy\":")
    out = str_concat(out, i64_to_str(report.optional_unhealthy_count))
    out = str_concat(out, ",\"optional_degraded\":")
    out = str_concat(out, i64_to_str(report.optional_degraded_count))
    out = str_concat(out, "},\"components\":[")
    out = str_concat(out, report.components_json)
    out = str_concat(out, "]}")
    return out
}
