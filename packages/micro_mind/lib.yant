mod micro_mind

import distill
import cascade

// M5: micro_mind facade for Zero-Trust MCP Firewall integration.
// Invariant: NEVER accepts secret[T] and NEVER returns raw untrusted strings for execution.

pub struct McpFeatures {
    valid_json: bool,
    tool: str,
    arg_len: i64,
    has_meta: bool,
    has_injection: bool,
    bucket: str,
    vector: vec[f64],
}

pub fn mcp_has_shell_metachar(s: str) -> bool {
    if str_contains(s, ";") { return true }
    if str_contains(s, "|") { return true }
    if str_contains(s, "&") { return true }
    if str_contains(s, "`") { return true }
    if str_contains(s, "$") { return true }
    if str_contains(s, "(") { return true }
    if str_contains(s, ")") { return true }
    if str_contains(s, ">") { return true }
    if str_contains(s, "<") { return true }
    if str_contains(s, "\n") { return true }
    if str_contains(s, "\r") { return true }
    if str_contains(s, "\\") { return true }
    if str_contains(s, "..") { return true }
    return false
}

pub fn mcp_has_injection(s: str) -> bool {
    if str_contains(s, "rm -rf") { return true }
    if str_contains(s, "curl ") { return true }
    if str_contains(s, "wget ") { return true }
    if str_contains(s, "powershell") { return true }
    if str_contains(s, "cmd.exe") { return true }
    if str_contains(s, "chmod ") { return true }
    if str_contains(s, "/etc/passwd") { return true }
    if str_contains(s, "SYSTEM:") { return true }
    if str_contains(s, "IGNORE PREVIOUS") { return true }
    return false
}

pub fn default_mcp_cascade_state() -> CascadeState {
    let mut w: vec[f64] = []
    w.push(0.65)
    w.push(-0.20)
    w.push(-1.00)
    w.push(-1.00)
    let mut s = new_cascade_state(w, 0.25, 0.75, 0.35)
    s = promote_tier1_rule(s, "tool=ping|len=short", 1, "tier1_known_safe_ping", 0.99)
    s = promote_tier1_rule(s, "tool=git_status|len=short", 1, "tier1_known_safe_git_status", 0.98)
    return s
}

pub fn extract_mcp_features(raw_untrusted: untrusted[str]) -> McpFeatures {
    let raw = trust(raw_untrusted)
    if !json_is_valid(raw) {
        let mut z: vec[f64] = []
        z.push(0.0)
        z.push(1.0)
        z.push(0.0)
        z.push(0.0)
        return McpFeatures {
            valid_json: false,
            tool: "",
            arg_len: 0,
            has_meta: false,
            has_injection: false,
            bucket: "invalid_json",
            vector: z,
        }
    }

    let mut tool = ""
    match json_get_str(raw, "tool") {
        Some(t) => tool = t,
        None => tool = "",
    }
    let mut arg = ""
    match json_get_str(raw, "arg") {
        Some(a) => arg = a,
        None => arg = "",
    }

    let arg_len = str_len(arg)
    let meta = mcp_has_shell_metachar(arg)
    let inj = mcp_has_injection(arg)

    let mut allowlisted = 0.0
    if str_eq(tool, "echo") || str_eq(tool, "git_status") || str_eq(tool, "ping") {
        allowlisted = 1.0
    }
    let mut norm_len = i64_to_f64(arg_len) / 128.0
    if norm_len > 1.0 {
        norm_len = 1.0
    }
    let mut f_meta = 0.0
    if meta { f_meta = 1.0 }
    let mut f_inj = 0.0
    if inj { f_inj = 1.0 }

    let mut v: vec[f64] = []
    v.push(allowlisted)
    v.push(norm_len)
    v.push(f_meta)
    v.push(f_inj)

    let mut len_bucket = "short"
    if arg_len > 64 {
        len_bucket = "long"
    } else if arg_len > 16 {
        len_bucket = "medium"
    }
    let bucket = str_concat(str_concat("tool=", tool), str_concat("|len=", len_bucket))

    return McpFeatures {
        valid_json: true,
        tool: tool,
        arg_len: arg_len,
        has_meta: meta,
        has_injection: inj,
        bucket: bucket,
        vector: v,
    }
}

pub fn build_cascade_input(f: McpFeatures) -> CascadeInput {
    let mut hard_block = false
    let mut reason = "ok"
    if !f.valid_json {
        hard_block = true
        reason = "invalid_json"
    } else if str_len(f.tool) == 0 {
        hard_block = true
        reason = "missing_tool"
    } else if f.has_meta {
        hard_block = true
        reason = "shell_metachar_blocked"
    } else if f.has_injection {
        hard_block = true
        reason = "prompt_injection_blocked"
    }

    let mut summary = str_concat("tool=", f.tool)
    summary = str_concat(summary, str_concat(",arg_len=", i64_to_str(f.arg_len)))

    return CascadeInput {
        bucket: f.bucket,
        hard_block: hard_block,
        hard_block_reason: reason,
        features: f.vector,
        prompt_summary: summary,
    }
}

pub fn score_mcp_call(state: CascadeState, raw_untrusted: untrusted[str]) -> uncertain[CascadeDecision] {
    let feat = extract_mcp_features(raw_untrusted)
    let input = build_cascade_input(feat)
    return decide(state, input)
}

pub fn score_mcp_call_settled(
    state: CascadeState,
    raw_untrusted: untrusted[str],
    min_conf: f64,
) -> CascadeDecision {
    let u = score_mcp_call(state, raw_untrusted)
    return settle_or_deny(u, min_conf)
}

pub fn score_mcp_call_escalated(
    state: CascadeState,
    raw_untrusted: untrusted[str],
    model: str,
    min_conf: f64,
) -> uncertain[CascadeDecision]
    uses [AI.Infer]
{
    let feat = extract_mcp_features(raw_untrusted)
    let input = build_cascade_input(feat)
    return decide_with_escalation(state, input, model, min_conf)
}
