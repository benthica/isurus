mod observe_mode

import sliding_window

// Production Hardening Pack 1 — Pillar 3: --observe Audit-Only Mode & Zero-Friction Onboarding
// Pure module (uses []): evaluates requests without breaking live MCP workflows,
// aligns preflight doctor output with `isurus doctor --ai` JSON schema, and generates
// 1-command wrap configs for existing MCP servers.

pub fn mode_observe() -> str {
    return "OBSERVE"
}

pub fn mode_enforce() -> str {
    return "ENFORCE"
}

pub fn is_valid_mode(mode: str) -> bool {
    return str_eq(mode, "OBSERVE") || str_eq(mode, "ENFORCE")
}

pub struct AuditEvent {
    seq: i64,
    request_id: str,
    mode: str,
    raw_decision: str,
    verdict: str,
    allowed_to_pass: bool,
    matched_rule: str,
    detail: str,
}

pub struct ObserveSummary {
    mode: str,
    total_requests: i64,
    passed_count: i64,
    blocked_count: i64,
    tarpit_count: i64,
    would_approve: i64,
    would_block: i64,
    would_tarpit: i64,
}

pub struct ObserveTracker {
    mode: str,
    events_json: vec[str],
    last_verdict: str,
    last_passed: bool,
    summary: ObserveSummary,
}

pub struct DoctorCheck {
    name: str,
    status: str,
    detail: str,
}

pub struct DoctorReport {
    ok: bool,
    version: str,
    mode: str,
    protocol: str,
    checks_json: vec[str],
}

pub struct WrapConfig {
    server_name: str,
    upstream_cmd: str,
    protocol: str,
    mode: str,
    window_overlap: i64,
    max_frame_bytes: i64,
    max_chunk_count: i64,
    min_bytes_per_tick: i64,
}

pub fn json_escape(s: str) -> str {
    let mut out: str = str_replace(s, "\\", "\\\\")
    out = str_replace(out, "\"", "\\\"")
    out = str_replace(out, "\n", "\\n")
    out = str_replace(out, "\r", "\\r")
    out = str_replace(out, "\t", "\\t")
    return out
}

pub fn bool_to_json(b: bool) -> str {
    if b {
        return "true"
    }
    return "false"
}

pub fn new_observe_tracker(mode: str) -> ObserveTracker {
    let mut effective_mode: str = "OBSERVE"
    if is_valid_mode(mode) {
        effective_mode = mode
    }
    return ObserveTracker {
        mode: effective_mode,
        events_json: [],
        last_verdict: "",
        last_passed: false,
        summary: ObserveSummary {
            mode: effective_mode,
            total_requests: 0,
            passed_count: 0,
            blocked_count: 0,
            tarpit_count: 0,
            would_approve: 0,
            would_block: 0,
            would_tarpit: 0,
        },
    }
}

pub fn decision_to_verdict(mode: str, raw_decision: str) -> str {
    if str_eq(mode, "OBSERVE") {
        if str_eq(raw_decision, "ALLOW") {
            return "WOULD_APPROVE"
        }
        if str_eq(raw_decision, "SLOWLORIS_TARPIT") {
            return "WOULD_TARPIT"
        }
        return "WOULD_BLOCK"
    }
    if str_eq(raw_decision, "ALLOW") {
        return "APPROVE"
    }
    if str_eq(raw_decision, "SLOWLORIS_TARPIT") {
        return "TARPIT"
    }
    return "BLOCK"
}

pub fn audit_event_to_json(ev: AuditEvent) -> str {
    let mut s: str = "{\"seq\":"
    s = str_concat(s, i64_to_str(ev.seq))
    s = str_concat(s, ",\"request_id\":\"")
    s = str_concat(s, json_escape(ev.request_id))
    s = str_concat(s, "\",\"mode\":\"")
    s = str_concat(s, json_escape(ev.mode))
    s = str_concat(s, "\",\"raw_decision\":\"")
    s = str_concat(s, json_escape(ev.raw_decision))
    s = str_concat(s, "\",\"verdict\":\"")
    s = str_concat(s, json_escape(ev.verdict))
    s = str_concat(s, "\",\"allowed_to_pass\":")
    s = str_concat(s, bool_to_json(ev.allowed_to_pass))
    s = str_concat(s, ",\"matched_rule\":\"")
    s = str_concat(s, json_escape(ev.matched_rule))
    s = str_concat(s, "\",\"detail\":\"")
    s = str_concat(s, json_escape(ev.detail))
    s = str_concat(s, "\"}")
    return s
}

pub fn record_evaluation(tracker: ObserveTracker, request_id: str, raw_decision: str, matched_rule: str, detail: str) -> ObserveTracker {
    let verdict: str = decision_to_verdict(tracker.mode, raw_decision)
    let is_observe: bool = str_eq(tracker.mode, "OBSERVE")
    let allow_pass: bool = is_observe || str_eq(raw_decision, "ALLOW")
    let seq: i64 = tracker.summary.total_requests + 1

    let ev: AuditEvent = AuditEvent {
        seq: seq,
        request_id: request_id,
        mode: tracker.mode,
        raw_decision: raw_decision,
        verdict: verdict,
        allowed_to_pass: allow_pass,
        matched_rule: matched_rule,
        detail: detail,
    }

    let mut events_json: vec[str] = tracker.events_json
    events_json.push(audit_event_to_json(ev))

    let s: ObserveSummary = tracker.summary
    let mut next_passed: i64 = s.passed_count
    let mut next_blocked: i64 = s.blocked_count
    let mut next_tarpit: i64 = s.tarpit_count
    if allow_pass {
        next_passed = s.passed_count + 1
    } else {
        if str_eq(raw_decision, "SLOWLORIS_TARPIT") {
            next_tarpit = s.tarpit_count + 1
        } else {
            next_blocked = s.blocked_count + 1
        }
    }

    let mut next_wa: i64 = s.would_approve
    let mut next_wt: i64 = s.would_tarpit
    let mut next_wb: i64 = s.would_block
    if str_eq(raw_decision, "ALLOW") {
        next_wa = s.would_approve + 1
    } else {
        if str_eq(raw_decision, "SLOWLORIS_TARPIT") {
            next_wt = s.would_tarpit + 1
        } else {
            next_wb = s.would_block + 1
        }
    }

    return ObserveTracker {
        mode: tracker.mode,
        events_json: events_json,
        last_verdict: verdict,
        last_passed: allow_pass,
        summary: ObserveSummary {
            mode: tracker.mode,
            total_requests: s.total_requests + 1,
            passed_count: next_passed,
            blocked_count: next_blocked,
            tarpit_count: next_tarpit,
            would_approve: next_wa,
            would_block: next_wb,
            would_tarpit: next_wt,
        },
    }
}

pub fn record_inspection(tracker: ObserveTracker, request_id: str, insp: ChunkInspection) -> ObserveTracker {
    return record_evaluation(tracker, request_id, insp.decision, insp.matched_rule, insp.detail)
}

pub fn last_event_verdict(tracker: ObserveTracker) -> str {
    return tracker.last_verdict
}

pub fn last_event_passed(tracker: ObserveTracker) -> bool {
    return tracker.last_passed
}

pub fn summary_to_json(s: ObserveSummary) -> str {
    let mut out: str = "{\"mode\":\""
    out = str_concat(out, json_escape(s.mode))
    out = str_concat(out, "\",\"total_requests\":")
    out = str_concat(out, i64_to_str(s.total_requests))
    out = str_concat(out, ",\"passed_count\":")
    out = str_concat(out, i64_to_str(s.passed_count))
    out = str_concat(out, ",\"blocked_count\":")
    out = str_concat(out, i64_to_str(s.blocked_count))
    out = str_concat(out, ",\"tarpit_count\":")
    out = str_concat(out, i64_to_str(s.tarpit_count))
    out = str_concat(out, ",\"would_approve\":")
    out = str_concat(out, i64_to_str(s.would_approve))
    out = str_concat(out, ",\"would_block\":")
    out = str_concat(out, i64_to_str(s.would_block))
    out = str_concat(out, ",\"would_tarpit\":")
    out = str_concat(out, i64_to_str(s.would_tarpit))
    out = str_concat(out, "}")
    return out
}

pub fn doctor_check_to_json(name: str, status: str, detail: str) -> str {
    let mut out: str = "{\"name\":\""
    out = str_concat(out, json_escape(name))
    out = str_concat(out, "\",\"status\":\"")
    out = str_concat(out, json_escape(status))
    out = str_concat(out, "\",\"detail\":\"")
    out = str_concat(out, json_escape(detail))
    out = str_concat(out, "\"}")
    return out
}

// Preflight doctor check aligned with `isurus doctor --ai` JSON structure.
pub fn run_preflight_doctor(cfg: StreamConfig, mode: str, protocol: str, isurus_version: str) -> DoctorReport {
    let mut checks_json: vec[str] = []
    let mut all_ok: bool = true

    if cfg.window_overlap >= 32 {
        checks_json.push(doctor_check_to_json("window_overlap", "ok", str_concat("overlap_bytes=", i64_to_str(cfg.window_overlap))))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("window_overlap", "fail", str_concat("overlap_bytes too small (<32): ", i64_to_str(cfg.window_overlap))))
    }

    if cfg.max_frame_bytes > 0 && cfg.max_frame_bytes >= cfg.window_overlap {
        checks_json.push(doctor_check_to_json("max_frame_bytes", "ok", str_concat("max_frame_bytes=", i64_to_str(cfg.max_frame_bytes))))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("max_frame_bytes", "fail", "max_frame_bytes must be > 0 and >= window_overlap"))
    }

    if cfg.max_chunk_count > 0 {
        checks_json.push(doctor_check_to_json("max_chunk_count", "ok", str_concat("max_chunk_count=", i64_to_str(cfg.max_chunk_count))))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("max_chunk_count", "fail", "max_chunk_count must be > 0"))
    }

    if cfg.min_bytes_per_tick > 0 {
        checks_json.push(doctor_check_to_json("slowloris_floor", "ok", str_concat("min_bytes_per_tick=", i64_to_str(cfg.min_bytes_per_tick))))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("slowloris_floor", "fail", "min_bytes_per_tick must be > 0"))
    }

    if cfg.max_buffer_bytes >= cfg.window_overlap {
        checks_json.push(doctor_check_to_json("buffer_bound", "ok", str_concat("max_buffer_bytes=", i64_to_str(cfg.max_buffer_bytes))))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("buffer_bound", "fail", "max_buffer_bytes must be >= window_overlap"))
    }

    if is_valid_mode(mode) {
        checks_json.push(doctor_check_to_json("mode", "ok", mode))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("mode", "fail", str_concat("unsupported mode: ", mode)))
    }

    if is_valid_protocol(protocol) {
        checks_json.push(doctor_check_to_json("protocol", "ok", protocol))
    } else {
        all_ok = false
        checks_json.push(doctor_check_to_json("protocol", "fail", str_concat("unsupported protocol: ", protocol)))
    }

    return DoctorReport {
        ok: all_ok,
        version: isurus_version,
        mode: mode,
        protocol: protocol,
        checks_json: checks_json,
    }
}

pub fn doctor_report_to_json(r: DoctorReport) -> str {
    let mut out: str = "{\"ok\":"
    out = str_concat(out, bool_to_json(r.ok))
    out = str_concat(out, ",\"version\":\"")
    out = str_concat(out, json_escape(r.version))
    out = str_concat(out, "\",\"mode\":\"")
    out = str_concat(out, json_escape(r.mode))
    out = str_concat(out, "\",\"protocol\":\"")
    out = str_concat(out, json_escape(r.protocol))
    out = str_concat(out, "\",\"checks\":[")
    let n: i64 = r.checks_json.len()
    let mut i: i64 = 0
    while i < n {
        match r.checks_json.get(i) {
            Some(c) => {
                if i > 0 {
                    out = str_concat(out, ",")
                }
                out = str_concat(out, c)
            }
            None => {}
        }
        i = i + 1
    }
    out = str_concat(out, "]}")
    return out
}

// 1-command wrap config generator for wrapping an existing MCP server.
pub fn generate_wrap_config(wc: WrapConfig) -> str {
    let mut mode_flag: str = "--enforce"
    if str_eq(wc.mode, "OBSERVE") {
        mode_flag = "--observe"
    }
    let mut out: str = "{\"mcpServers\":{\""
    out = str_concat(out, json_escape(wc.server_name))
    out = str_concat(out, "\":{\"command\":\"isurus\",\"args\":[\"run\",\"--manifest\",\"stream_guard/isurus.toml\",\"--\",")
    out = str_concat(out, "\"")
    out = str_concat(out, mode_flag)
    out = str_concat(out, "\",\"--protocol\",\"")
    out = str_concat(out, json_escape(wc.protocol))
    out = str_concat(out, "\",\"--upstream\",\"")
    out = str_concat(out, json_escape(wc.upstream_cmd))
    out = str_concat(out, "\"],\"guardLimits\":{\"window_overlap\":")
    out = str_concat(out, i64_to_str(wc.window_overlap))
    out = str_concat(out, ",\"max_frame_bytes\":")
    out = str_concat(out, i64_to_str(wc.max_frame_bytes))
    out = str_concat(out, ",\"max_chunk_count\":")
    out = str_concat(out, i64_to_str(wc.max_chunk_count))
    out = str_concat(out, ",\"min_bytes_per_tick\":")
    out = str_concat(out, i64_to_str(wc.min_bytes_per_tick))
    out = str_concat(out, "}}}}")
    return out
}
