mod safe_telemetry

// Pure telemetry, guaranteed auto-redaction, metrics aggregation, and
// replayable JSON trace record generation. Zero capabilities required.

pub struct TelemetryEvent {
    ts_ms: i64,
    level: str,
    component: str,
    event_type: str,
    message: str,
    decision: str,
    latency_ms: i64,
    request_id: str,
}

pub struct MetricsSnapshot {
    total_requests: i64,
    blocked_requests: i64,
    active_tarpits: i64,
    le_10ms: i64,
    le_50ms: i64,
    le_100ms: i64,
    le_500ms: i64,
    le_1000ms: i64,
    gt_1000ms: i64,
}

pub struct ReplayRecord {
    seq: i64,
    ts_ms: i64,
    method: str,
    path: str,
    client_id: str,
    policy_ver: i64,
    decision: str,
    latency_ms: i64,
    payload_summary: str,
}

fn is_token_char(ch: str) -> bool {
    let valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
    return str_len(ch) == 1 && str_contains(valid, ch)
}

fn is_ws_char(ch: str) -> bool {
    return str_eq(ch, " ") || str_eq(ch, "\t")
}

// Replaces `<prefix><token_chars>` occurrences with `<prefix>[REDACTED]`.
// Already-masked `<prefix>[REDACTED]` tokens are preserved idempotently.
fn redact_prefix_token(input: str, prefix: str, replacement: str) -> str {
    let n = str_len(input)
    let plen = str_len(prefix)
    if plen == 0 || n < plen {
        return input
    }
    let mut i = 0
    let mut out = ""
    let mut seg_start = 0
    while i <= n - plen {
        let win = str_slice(input, i, i + plen)
        if str_eq(win, prefix) {
            let mut j = i + plen
            // Skip any optional whitespace immediately after "Bearer"
            if str_eq(prefix, "Bearer ") || str_eq(prefix, "bearer ") || str_eq(prefix, "BEARER ") {
                while j < n && is_ws_char(str_slice(input, j, j + 1)) {
                    j = j + 1
                }
            }
            let tok_start = j
            while j < n && is_token_char(str_slice(input, j, j + 1)) {
                j = j + 1
            }
            if j > tok_start {
                if i > seg_start {
                    out = str_concat(out, str_slice(input, seg_start, i))
                }
                out = str_concat(out, replacement)
                i = j
                seg_start = j
            } else {
                i = i + 1
            }
        } else {
            i = i + 1
        }
    }
    if seg_start < n {
        out = str_concat(out, str_slice(input, seg_start, n))
    }
    return out
}

pub fn redact_text(input: str) -> str {
    let mut s = input
    s = redact_prefix_token(s, "Bearer ", "Bearer [REDACTED]")
    s = redact_prefix_token(s, "bearer ", "bearer [REDACTED]")
    s = redact_prefix_token(s, "BEARER ", "BEARER [REDACTED]")
    s = redact_prefix_token(s, "sk-", "sk-[REDACTED]")
    s = redact_prefix_token(s, "ghp_", "ghp_[REDACTED]")
    s = redact_prefix_token(s, "gho_", "gho_[REDACTED]")
    s = redact_prefix_token(s, "github_pat_", "github_pat_[REDACTED]")
    s = redact_prefix_token(s, "AKIA", "AKIA[REDACTED]")
    return s
}

// Controlled redaction sink for `secret[str]` values.
// Never returns raw secret bytes; explicitly drops the tainted value and emits a mask.
pub fn redact_secret_value(val: secret[str]) -> str {
    let _masked_len = str_len(declassify(val))
    return "[REDACTED_SECRET]"
}

// Checks whether a string contains any unredacted secret prefix followed by a token char.
fn has_unredacted_prefix(input: str, prefix: str) -> bool {
    let n = str_len(input)
    let plen = str_len(prefix)
    if plen == 0 || n <= plen {
        return false
    }
    let mut i = 0
    while i <= n - plen - 1 {
        if str_eq(str_slice(input, i, i + plen), prefix) {
            let next_ch = str_slice(input, i + plen, i + plen + 1)
            if is_token_char(next_ch) {
                return true
            }
        }
        i = i + 1
    }
    return false
}

pub fn has_unredacted_secret(input: str) -> bool {
    return has_unredacted_prefix(input, "Bearer ")
        || has_unredacted_prefix(input, "bearer ")
        || has_unredacted_prefix(input, "BEARER ")
        || has_unredacted_prefix(input, "sk-")
        || has_unredacted_prefix(input, "ghp_")
        || has_unredacted_prefix(input, "gho_")
        || has_unredacted_prefix(input, "github_pat_")
        || has_unredacted_prefix(input, "AKIA")
}

// Emits a structured RFC 8259 JSON event line with guaranteed auto-redaction.
pub fn emit_safe_event_json(ev: TelemetryEvent) -> str {
    let mut keys = vec[str]()
    let mut vals = vec[str]()
    keys.push("ts_ms")
    vals.push(i64_to_str(ev.ts_ms))
    keys.push("level")
    vals.push(json_quote(redact_text(ev.level)))
    keys.push("component")
    vals.push(json_quote(redact_text(ev.component)))
    keys.push("event_type")
    vals.push(json_quote(redact_text(ev.event_type)))
    keys.push("message")
    vals.push(json_quote(redact_text(ev.message)))
    keys.push("decision")
    vals.push(json_quote(redact_text(ev.decision)))
    keys.push("latency_ms")
    vals.push(i64_to_str(ev.latency_ms))
    keys.push("request_id")
    vals.push(json_quote(redact_text(ev.request_id)))
    return json_object_build(keys, vals)
}

pub fn emit_safe_event_with_secret(ev: TelemetryEvent, tok: secret[str]) -> str {
    let redacted_tok = redact_secret_value(tok)
    let safe_msg = str_concat(redact_text(ev.message), str_concat(" credential=", redacted_tok))
    let clean_ev = TelemetryEvent {
        ts_ms: ev.ts_ms,
        level: ev.level,
        component: ev.component,
        event_type: ev.event_type,
        message: safe_msg,
        decision: ev.decision,
        latency_ms: ev.latency_ms,
        request_id: ev.request_id,
    }
    return emit_safe_event_json(clean_ev)
}

pub fn metrics_new() -> MetricsSnapshot {
    return MetricsSnapshot {
        total_requests: 0,
        blocked_requests: 0,
        active_tarpits: 0,
        le_10ms: 0,
        le_50ms: 0,
        le_100ms: 0,
        le_500ms: 0,
        le_1000ms: 0,
        gt_1000ms: 0,
    }
}

pub fn metrics_record(
    m: MetricsSnapshot,
    blocked: bool,
    tarpit_delta: i64,
    latency_ms: i64,
) -> MetricsSnapshot {
    let mut next_blocked = m.blocked_requests
    if blocked {
        next_blocked = m.blocked_requests + 1
    }
    let raw_tarpits = m.active_tarpits + tarpit_delta
    let mut next_tarpits = raw_tarpits
    if raw_tarpits < 0 {
        next_tarpits = 0
    }
    let mut b10 = m.le_10ms
    if latency_ms <= 10 {
        b10 = m.le_10ms + 1
    }
    let mut b50 = m.le_50ms
    if latency_ms > 10 && latency_ms <= 50 {
        b50 = m.le_50ms + 1
    }
    let mut b100 = m.le_100ms
    if latency_ms > 50 && latency_ms <= 100 {
        b100 = m.le_100ms + 1
    }
    let mut b500 = m.le_500ms
    if latency_ms > 100 && latency_ms <= 500 {
        b500 = m.le_500ms + 1
    }
    let mut b1000 = m.le_1000ms
    if latency_ms > 500 && latency_ms <= 1000 {
        b1000 = m.le_1000ms + 1
    }
    let mut bgt = m.gt_1000ms
    if latency_ms > 1000 {
        bgt = m.gt_1000ms + 1
    }
    return MetricsSnapshot {
        total_requests: m.total_requests + 1,
        blocked_requests: next_blocked,
        active_tarpits: next_tarpits,
        le_10ms: b10,
        le_50ms: b50,
        le_100ms: b100,
        le_500ms: b500,
        le_1000ms: b1000,
        gt_1000ms: bgt,
    }
}

// Block rate in basis points (0..10000).
pub fn block_rate_bps(m: MetricsSnapshot) -> i64 {
    if m.total_requests <= 0 {
        return 0
    }
    return (m.blocked_requests * 10000) / m.total_requests
}

// Percentile upper-bound latency (ms) computed from histogram buckets.
// Example: pct=50 returns p50 bucket bound, pct=99 returns p99 bucket bound.
pub fn bucket_percentile_ms(m: MetricsSnapshot, pct: i64) -> i64 {
    if m.total_requests <= 0 {
        return 0
    }
    let mut clamped = pct
    if pct < 1 {
        clamped = 1
    } else {
        if pct > 100 {
            clamped = 100
        }
    }
    let rank = ((m.total_requests * clamped) + 99) / 100
    let mut cum = m.le_10ms
    if cum >= rank {
        return 10
    }
    cum = cum + m.le_50ms
    if cum >= rank {
        return 50
    }
    cum = cum + m.le_100ms
    if cum >= rank {
        return 100
    }
    cum = cum + m.le_500ms
    if cum >= rank {
        return 500
    }
    cum = cum + m.le_1000ms
    if cum >= rank {
        return 1000
    }
    return 1001
}

pub fn metrics_to_json(m: MetricsSnapshot) -> str {
    let mut keys = vec[str]()
    let mut vals = vec[str]()
    keys.push("total_requests")
    vals.push(i64_to_str(m.total_requests))
    keys.push("blocked_requests")
    vals.push(i64_to_str(m.blocked_requests))
    keys.push("block_rate_bps")
    vals.push(i64_to_str(block_rate_bps(m)))
    keys.push("active_tarpits")
    vals.push(i64_to_str(m.active_tarpits))
    keys.push("p50_ms")
    vals.push(i64_to_str(bucket_percentile_ms(m, 50)))
    keys.push("p99_ms")
    vals.push(i64_to_str(bucket_percentile_ms(m, 99)))
    return json_object_build(keys, vals)
}

pub fn make_replay_record(
    seq: i64,
    ts_ms: i64,
    method: str,
    path: str,
    client_id: str,
    policy_ver: i64,
    decision: str,
    latency_ms: i64,
    payload_summary: str,
) -> ReplayRecord {
    return ReplayRecord {
        seq: seq,
        ts_ms: ts_ms,
        method: redact_text(method),
        path: redact_text(path),
        client_id: redact_text(client_id),
        policy_ver: policy_ver,
        decision: redact_text(decision),
        latency_ms: latency_ms,
        payload_summary: redact_text(payload_summary),
    }
}

pub fn replay_record_to_json(rec: ReplayRecord) -> str {
    let safe_method = redact_text(rec.method)
    let safe_path = redact_text(rec.path)
    let safe_client = redact_text(rec.client_id)
    let safe_decision = redact_text(rec.decision)
    let safe_summary = redact_text(rec.payload_summary)
    let c1 = str_concat(i64_to_str(rec.seq), "|")
    let c2 = str_concat(c1, str_concat(i64_to_str(rec.ts_ms), "|"))
    let c3 = str_concat(c2, str_concat(safe_method, "|"))
    let c4 = str_concat(c3, str_concat(safe_path, "|"))
    let canonical = str_concat(c4, str_concat(safe_client, str_concat("|", safe_summary)))
    let digest = crypto_bytes_to_hex(crypto_blake2b(canonical))
    let mut keys = vec[str]()
    let mut vals = vec[str]()
    keys.push("schema")
    vals.push(json_quote("ops_telemetry.replay.v1"))
    keys.push("seq")
    vals.push(i64_to_str(rec.seq))
    keys.push("ts_ms")
    vals.push(i64_to_str(rec.ts_ms))
    keys.push("method")
    vals.push(json_quote(safe_method))
    keys.push("path")
    vals.push(json_quote(safe_path))
    keys.push("client_id")
    vals.push(json_quote(safe_client))
    keys.push("policy_ver")
    vals.push(i64_to_str(rec.policy_ver))
    keys.push("decision")
    vals.push(json_quote(safe_decision))
    keys.push("latency_ms")
    vals.push(i64_to_str(rec.latency_ms))
    keys.push("payload_summary")
    vals.push(json_quote(safe_summary))
    keys.push("digest")
    vals.push(json_quote(digest))
    return json_object_build(keys, vals)
}
