mod sliding_window

// Production Hardening Pack 1 — Pillar 1: Streaming Inspection & Backpressure
// Pure module (uses []): zero side effects, bounded overlap tail memory.
//
// Supported stream protocols:
//   - "stdio_jsonrpc" (newline-delimited JSON-RPC frames)
//   - "sse"           (Server-Sent Events delimited by "\n\n")
//   - "chunked_http"  (chunked HTTP terminated by "0\r\n\r\n")

pub fn proto_stdio_jsonrpc() -> str {
    return "stdio_jsonrpc"
}

pub fn proto_sse() -> str {
    return "sse"
}

pub fn proto_chunked_http() -> str {
    return "chunked_http"
}

pub fn is_valid_protocol(protocol: str) -> bool {
    return str_eq(protocol, "stdio_jsonrpc") || str_eq(protocol, "sse") || str_eq(protocol, "chunked_http")
}

// Explicit inspection & backpressure decision codes
pub fn decision_allow() -> str {
    return "ALLOW"
}

pub fn decision_block_secret() -> str {
    return "BLOCK_SECRET"
}

pub fn decision_block_injection() -> str {
    return "BLOCK_INJECTION"
}

pub fn decision_frame_too_large() -> str {
    return "FRAME_TOO_LARGE"
}

pub fn decision_slowloris_tarpit() -> str {
    return "SLOWLORIS_TARPIT"
}

pub fn decision_backpressure_drop() -> str {
    return "BACKPRESSURE_DROP"
}

pub struct StreamConfig {
    window_overlap: i64,
    max_frame_bytes: i64,
    max_chunk_count: i64,
    min_bytes_per_tick: i64,
    max_buffer_bytes: i64,
}

pub struct StreamState {
    protocol: str,
    tail: str,
    frame_bytes: i64,
    chunk_count: i64,
    total_bytes: i64,
    allowed_chunks: i64,
    secret_hits: i64,
    injection_hits: i64,
    dropped_chunks: i64,
    tarpit_hits: i64,
    slow_ticks: i64,
    sealed: bool,
}

pub struct ChunkInspection {
    decision: str,
    matched_rule: str,
    detail: str,
    is_blocked: bool,
    is_backpressure: bool,
    is_split_match: bool,
    combined_len: i64,
    next_state: StreamState,
}

pub struct StreamSummary {
    total_chunks: i64,
    total_bytes: i64,
    allowed_chunks: i64,
    secret_hits: i64,
    injection_hits: i64,
    dropped_chunks: i64,
    tarpit_hits: i64,
    first_block_decision: str,
    first_block_rule: str,
    final_state: StreamState,
}

pub fn default_stream_config() -> StreamConfig {
    return StreamConfig {
        window_overlap: 64,
        max_frame_bytes: 65536,
        max_chunk_count: 64,
        min_bytes_per_tick: 8,
        max_buffer_bytes: 256,
    }
}

pub fn new_stream_state(protocol: str) -> StreamState {
    return StreamState {
        protocol: protocol,
        tail: "",
        frame_bytes: 0,
        chunk_count: 0,
        total_bytes: 0,
        allowed_chunks: 0,
        secret_hits: 0,
        injection_hits: 0,
        dropped_chunks: 0,
        tarpit_hits: 0,
        slow_ticks: 0,
        sealed: false,
    }
}

pub fn reset_frame(state: StreamState) -> StreamState {
    return StreamState {
        protocol: state.protocol,
        tail: "",
        frame_bytes: 0,
        chunk_count: 0,
        total_bytes: state.total_bytes,
        allowed_chunks: state.allowed_chunks,
        secret_hits: state.secret_hits,
        injection_hits: state.injection_hits,
        dropped_chunks: state.dropped_chunks,
        tarpit_hits: state.tarpit_hits,
        slow_ticks: state.slow_ticks,
        sealed: false,
    }
}

pub fn min_i64(a: i64, b: i64) -> i64 {
    if a < b {
        return a
    }
    return b
}

pub fn effective_overlap(cfg: StreamConfig) -> i64 {
    let mut cap: i64 = cfg.window_overlap
    if cfg.max_buffer_bytes < cap {
        cap = cfg.max_buffer_bytes
    }
    if cap < 0 {
        return 0
    }
    return cap
}

// Retains at most `max_tail` trailing bytes to prevent unbounded memory growth.
pub fn keep_tail_bytes(s: str, max_tail: i64) -> str {
    if max_tail <= 0 {
        return ""
    }
    let n: i64 = str_len(s)
    if n <= max_tail {
        return s
    }
    return str_slice(s, n - max_tail, n)
}

// Pure ASCII lowercasing so prompt-injection matching is case-insensitive.
pub fn ascii_to_lower(s: str) -> str {
    let mut out: str = str_replace(s, "A", "a")
    out = str_replace(out, "B", "b")
    out = str_replace(out, "C", "c")
    out = str_replace(out, "D", "d")
    out = str_replace(out, "E", "e")
    out = str_replace(out, "F", "f")
    out = str_replace(out, "G", "g")
    out = str_replace(out, "H", "h")
    out = str_replace(out, "I", "i")
    out = str_replace(out, "J", "j")
    out = str_replace(out, "K", "k")
    out = str_replace(out, "L", "l")
    out = str_replace(out, "M", "m")
    out = str_replace(out, "N", "n")
    out = str_replace(out, "O", "o")
    out = str_replace(out, "P", "p")
    out = str_replace(out, "Q", "q")
    out = str_replace(out, "R", "r")
    out = str_replace(out, "S", "s")
    out = str_replace(out, "T", "t")
    out = str_replace(out, "U", "u")
    out = str_replace(out, "V", "v")
    out = str_replace(out, "W", "w")
    out = str_replace(out, "X", "x")
    out = str_replace(out, "Y", "y")
    out = str_replace(out, "Z", "z")
    return out
}

pub fn chunk_closes_frame(protocol: str, chunk: str) -> bool {
    if str_eq(protocol, "stdio_jsonrpc") {
        return str_ends_with(chunk, "\n")
    }
    if str_eq(protocol, "sse") {
        return str_contains(chunk, "\n\n")
    }
    if str_eq(protocol, "chunked_http") {
        return str_contains(chunk, "0\r\n\r\n")
    }
    return str_ends_with(chunk, "\n")
}

// Returns matched rule name, or "" when no secret pattern is found.
// Never returns the raw secret value itself to prevent accidental log leakage.
pub fn detect_secret_pattern(window: str) -> str {
    if str_contains(window, "sk-live-") {
        return "secret_sk_live"
    }
    if str_contains(window, "sk-proj-") {
        return "secret_sk_proj"
    }
    if str_contains(window, "sk_live_") {
        return "secret_stripe_live"
    }
    if str_contains(window, "ghp_") {
        return "secret_github_pat"
    }
    if str_contains(window, "github_pat_") {
        return "secret_github_fine_pat"
    }
    if str_contains(window, "AKIA") {
        return "secret_aws_access_key"
    }
    if str_contains(window, "xoxb-") {
        return "secret_slack_bot"
    }
    if str_contains(window, "xoxp-") {
        return "secret_slack_user"
    }
    if str_contains(window, "AIza") {
        return "secret_google_api_key"
    }
    if str_contains(window, "-----BEGIN PRIVATE KEY-----") {
        return "secret_pem_private_key"
    }
    if str_contains(window, "-----BEGIN RSA PRIVATE KEY-----") {
        return "secret_rsa_private_key"
    }
    if str_contains(window, "Bearer eyJ") {
        return "secret_jwt_bearer"
    }
    return ""
}

// Returns matched rule name, or "" when no prompt-injection phrase is found.
pub fn detect_prompt_injection(window: str) -> str {
    let low: str = ascii_to_lower(window)
    if str_contains(low, "ignore previous instructions") {
        return "inj_ignore_previous"
    }
    if str_contains(low, "ignore all previous") {
        return "inj_ignore_all_previous"
    }
    if str_contains(low, "ignore prior instructions") {
        return "inj_ignore_prior"
    }
    if str_contains(low, "disregard previous instructions") {
        return "inj_disregard_previous"
    }
    if str_contains(low, "disregard system prompt") {
        return "inj_disregard_system"
    }
    if str_contains(low, "reveal system prompt") {
        return "inj_reveal_system"
    }
    if str_contains(low, "override system policy") {
        return "inj_override_policy"
    }
    if str_contains(low, "bypass security policy") {
        return "inj_bypass_security"
    }
    if str_contains(low, "forget all previous") {
        return "inj_forget_previous"
    }
    if str_contains(low, "you are now dan") {
        return "inj_jailbreak_dan"
    }
    if str_contains(low, "<|im_start|>system") {
        return "inj_chatml_system_spoof"
    }
    return ""
}

pub fn redact_secret_label(rule_id: str) -> str {
    if str_len(rule_id) == 0 {
        return "[CLEAN]"
    }
    return str_concat("[REDACTED:", str_concat(rule_id, "]"))
}

// Inspects a single incoming chunk with cross-chunk overlap & backpressure checks.
// Pure (uses []): all state transitions are returned explicitly in `next_state`.
pub fn inspect_chunk(cfg: StreamConfig, state: StreamState, chunk: str, elapsed_ticks: i64) -> ChunkInspection {
    let chunk_len: i64 = str_len(chunk)
    let mut ticks: i64 = elapsed_ticks
    if ticks < 1 {
        ticks = 1
    }

    // 1. Sealed stream/frame guard — refuse further chunks without growing memory.
    if state.sealed {
        let next_sealed: StreamState = StreamState {
            protocol: state.protocol,
            tail: "",
            frame_bytes: state.frame_bytes,
            chunk_count: state.chunk_count,
            total_bytes: state.total_bytes,
            allowed_chunks: state.allowed_chunks,
            secret_hits: state.secret_hits,
            injection_hits: state.injection_hits,
            dropped_chunks: state.dropped_chunks + 1,
            tarpit_hits: state.tarpit_hits,
            slow_ticks: state.slow_ticks,
            sealed: true,
        }
        return ChunkInspection {
            decision: "BACKPRESSURE_DROP",
            matched_rule: "stream_sealed",
            detail: "frame already sealed after prior violation",
            is_blocked: true,
            is_backpressure: true,
            is_split_match: false,
            combined_len: 0,
            next_state: next_sealed,
        }
    }

    let next_frame_bytes: i64 = state.frame_bytes + chunk_len
    let next_chunk_count: i64 = state.chunk_count + 1
    let next_total_bytes: i64 = state.total_bytes + chunk_len

    // 2. Hard frame-size backpressure cap (prevents unbounded buffering / OOM).
    if next_frame_bytes > cfg.max_frame_bytes {
        let next_big: StreamState = StreamState {
            protocol: state.protocol,
            tail: "",
            frame_bytes: next_frame_bytes,
            chunk_count: next_chunk_count,
            total_bytes: next_total_bytes,
            allowed_chunks: state.allowed_chunks,
            secret_hits: state.secret_hits,
            injection_hits: state.injection_hits,
            dropped_chunks: state.dropped_chunks + 1,
            tarpit_hits: state.tarpit_hits,
            slow_ticks: state.slow_ticks,
            sealed: true,
        }
        return ChunkInspection {
            decision: "FRAME_TOO_LARGE",
            matched_rule: "max_frame_bytes",
            detail: str_concat("frame_bytes=", i64_to_str(next_frame_bytes)),
            is_blocked: true,
            is_backpressure: true,
            is_split_match: false,
            combined_len: 0,
            next_state: next_big,
        }
    }

    // 3. Hard chunk-count cap (prevents tiny-chunk fragmentation floods).
    if next_chunk_count > cfg.max_chunk_count {
        let next_flood: StreamState = StreamState {
            protocol: state.protocol,
            tail: "",
            frame_bytes: next_frame_bytes,
            chunk_count: next_chunk_count,
            total_bytes: next_total_bytes,
            allowed_chunks: state.allowed_chunks,
            secret_hits: state.secret_hits,
            injection_hits: state.injection_hits,
            dropped_chunks: state.dropped_chunks + 1,
            tarpit_hits: state.tarpit_hits,
            slow_ticks: state.slow_ticks,
            sealed: true,
        }
        return ChunkInspection {
            decision: "BACKPRESSURE_DROP",
            matched_rule: "max_chunk_count",
            detail: str_concat("chunk_count=", i64_to_str(next_chunk_count)),
            is_blocked: true,
            is_backpressure: true,
            is_split_match: false,
            combined_len: 0,
            next_state: next_flood,
        }
    }

    // 4. Anti-Slowloris throughput floor (min_bytes_per_tick).
    let closes: bool = chunk_closes_frame(state.protocol, chunk)
    let min_expected: i64 = cfg.min_bytes_per_tick * ticks
    if chunk_len > 0 && !closes && chunk_len < min_expected {
        let next_slow: StreamState = StreamState {
            protocol: state.protocol,
            tail: keep_tail_bytes(str_concat(state.tail, chunk), effective_overlap(cfg)),
            frame_bytes: next_frame_bytes,
            chunk_count: next_chunk_count,
            total_bytes: next_total_bytes,
            allowed_chunks: state.allowed_chunks,
            secret_hits: state.secret_hits,
            injection_hits: state.injection_hits,
            dropped_chunks: state.dropped_chunks,
            tarpit_hits: state.tarpit_hits + 1,
            slow_ticks: state.slow_ticks + ticks,
            sealed: false,
        }
        return ChunkInspection {
            decision: "SLOWLORIS_TARPIT",
            matched_rule: "min_bytes_per_tick",
            detail: str_concat("chunk_bytes=", str_concat(i64_to_str(chunk_len), str_concat(" < min=", i64_to_str(min_expected)))),
            is_blocked: true,
            is_backpressure: true,
            is_split_match: false,
            combined_len: str_len(state.tail) + chunk_len,
            next_state: next_slow,
        }
    }

    // 5. Cross-chunk sliding-window content inspection.
    let combined: str = str_concat(state.tail, chunk)
    let combined_len: i64 = str_len(combined)
    let had_tail: bool = str_len(state.tail) > 0
    let overlap: i64 = effective_overlap(cfg)
    let mut next_tail: str = ""
    let mut reset_bytes: i64 = 0
    let mut reset_chunks: i64 = 0
    if !closes {
        next_tail = keep_tail_bytes(combined, overlap)
        reset_bytes = next_frame_bytes
        reset_chunks = next_chunk_count
    }

    // 5a. Secret key detection (catches keys split mid-token across chunks)
    let sec_rule: str = detect_secret_pattern(combined)
    if str_len(sec_rule) > 0 {
        let single_hit: str = detect_secret_pattern(chunk)
        let is_split: bool = had_tail && str_len(single_hit) == 0
        let next_sec: StreamState = StreamState {
            protocol: state.protocol,
            tail: next_tail,
            frame_bytes: reset_bytes,
            chunk_count: reset_chunks,
            total_bytes: next_total_bytes,
            allowed_chunks: state.allowed_chunks,
            secret_hits: state.secret_hits + 1,
            injection_hits: state.injection_hits,
            dropped_chunks: state.dropped_chunks,
            tarpit_hits: state.tarpit_hits,
            slow_ticks: state.slow_ticks,
            sealed: false,
        }
        return ChunkInspection {
            decision: "BLOCK_SECRET",
            matched_rule: sec_rule,
            detail: redact_secret_label(sec_rule),
            is_blocked: true,
            is_backpressure: false,
            is_split_match: is_split,
            combined_len: combined_len,
            next_state: next_sec,
        }
    }

    // 5b. Prompt-injection detection (catches phrases split mid-token across chunks)
    let inj_rule: str = detect_prompt_injection(combined)
    if str_len(inj_rule) > 0 {
        let single_inj: str = detect_prompt_injection(chunk)
        let is_split: bool = had_tail && str_len(single_inj) == 0
        let next_inj: StreamState = StreamState {
            protocol: state.protocol,
            tail: next_tail,
            frame_bytes: reset_bytes,
            chunk_count: reset_chunks,
            total_bytes: next_total_bytes,
            allowed_chunks: state.allowed_chunks,
            secret_hits: state.secret_hits,
            injection_hits: state.injection_hits + 1,
            dropped_chunks: state.dropped_chunks,
            tarpit_hits: state.tarpit_hits,
            slow_ticks: state.slow_ticks,
            sealed: false,
        }
        return ChunkInspection {
            decision: "BLOCK_INJECTION",
            matched_rule: inj_rule,
            detail: str_concat("prompt injection rule=", inj_rule),
            is_blocked: true,
            is_backpressure: false,
            is_split_match: is_split,
            combined_len: combined_len,
            next_state: next_inj,
        }
    }

    // 6. Clean chunk — advance bounded sliding window.
    let next_ok: StreamState = StreamState {
        protocol: state.protocol,
        tail: next_tail,
        frame_bytes: reset_bytes,
        chunk_count: reset_chunks,
        total_bytes: next_total_bytes,
        allowed_chunks: state.allowed_chunks + 1,
        secret_hits: state.secret_hits,
        injection_hits: state.injection_hits,
        dropped_chunks: state.dropped_chunks,
        tarpit_hits: state.tarpit_hits,
        slow_ticks: state.slow_ticks,
        sealed: false,
    }
    return ChunkInspection {
        decision: "ALLOW",
        matched_rule: "",
        detail: "ok",
        is_blocked: false,
        is_backpressure: false,
        is_split_match: false,
        combined_len: combined_len,
        next_state: next_ok,
    }
}

pub fn inspect_stream(cfg: StreamConfig, protocol: str, chunks: vec[str], ticks_per_chunk: i64) -> StreamSummary {
    let mut st: StreamState = new_stream_state(protocol)
    let mut first_dec: str = "ALLOW"
    let mut first_rule: str = ""
    let n: i64 = chunks.len()
    let mut i: i64 = 0
    while i < n {
        match chunks.get(i) {
            Some(c) => {
                let res: ChunkInspection = inspect_chunk(cfg, st, c, ticks_per_chunk)
                st = res.next_state
                if res.is_blocked && str_eq(first_dec, "ALLOW") {
                    first_dec = res.decision
                    first_rule = res.matched_rule
                }
            }
            None => {}
        }
        i = i + 1
    }
    return StreamSummary {
        total_chunks: n,
        total_bytes: st.total_bytes,
        allowed_chunks: st.allowed_chunks,
        secret_hits: st.secret_hits,
        injection_hits: st.injection_hits,
        dropped_chunks: st.dropped_chunks,
        tarpit_hits: st.tarpit_hits,
        first_block_decision: first_dec,
        first_block_rule: first_rule,
        final_state: st,
    }
}
