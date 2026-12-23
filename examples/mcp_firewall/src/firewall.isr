mod firewall

pub struct FirewallDecision {
    allowed: bool,
    tool: str,
    command: str,
    reason: str,
}

pub struct FirewallBudget {
    used: i64,
    max_steps: i64,
}

pub fn new_budget(max_steps: i64) -> FirewallBudget
    pre max_steps >= 0
{
    return FirewallBudget { used: 0, max_steps: max_steps }
}

pub fn consume_budget(b: FirewallBudget) -> opt[FirewallBudget] {
    if autonomy_budget_check(b.used, b.max_steps) {
        return Some(FirewallBudget { used: b.used + 1, max_steps: b.max_steps })
    }
    return None
}

pub fn has_shell_metachar(s: str) -> bool {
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

pub fn has_injection_pattern(s: str) -> bool {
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

pub fn decode_untrusted_ws(frame_hex: str) -> opt[untrusted[str]] {
    match ws_decode_frame(frame_hex) {
        Some(payload) => return Some(untrusted(payload)),
        None => return None,
    }
    return None
}

pub fn validate_mcp_request(raw_untrusted: untrusted[str]) -> FirewallDecision {
    // Explicit taint boundary: unwrap ONLY inside the validator after inspecting
    // strict RFC 8259 JSON, tool allowlist, shell metacharacters, and injection rules.
    let raw = trust(raw_untrusted)
    if !json_is_valid(raw) {
        return FirewallDecision {
            allowed: false,
            tool: "",
            command: "",
            reason: "invalid_json",
        }
    }

    let mut tool = ""
    match json_get_str(raw, "tool") {
        Some(t) => tool = t,
        None => return FirewallDecision {
            allowed: false,
            tool: "",
            command: "",
            reason: "missing_tool",
        },
    }

    let mut arg = ""
    match json_get_str(raw, "arg") {
        Some(a) => arg = a,
        None => arg = "",
    }

    if has_shell_metachar(arg) {
        return FirewallDecision {
            allowed: false,
            tool: tool,
            command: "",
            reason: "shell_metachar_blocked",
        }
    }

    if has_injection_pattern(arg) {
        return FirewallDecision {
            allowed: false,
            tool: tool,
            command: "",
            reason: "prompt_injection_blocked",
        }
    }

    if str_eq(tool, "echo") {
        if str_len(arg) == 0 {
            return FirewallDecision {
                allowed: false,
                tool: tool,
                command: "",
                reason: "empty_arg",
            }
        }
        return FirewallDecision {
            allowed: true,
            tool: tool,
            command: str_concat("echo ", arg),
            reason: "ok",
        }
    }

    if str_eq(tool, "git_status") {
        return FirewallDecision {
            allowed: true,
            tool: tool,
            command: "git status --short",
            reason: "ok",
        }
    }

    if str_eq(tool, "ping") {
        return FirewallDecision {
            allowed: true,
            tool: tool,
            command: "echo pong",
            reason: "ok",
        }
    }

    return FirewallDecision {
        allowed: false,
        tool: tool,
        command: "",
        reason: "tool_not_allowed",
    }
}

pub fn redact_secrets(text: str) -> str {
    let mut out = text
    out = str_replace(out, "sk-live-", "[REDACTED_SK]-")
    out = str_replace(out, "ghp_", "[REDACTED_GHP]_")
    out = str_replace(out, "AKIA", "[REDACTED_AWS]_")
    out = str_replace(out, "BEARER ", "BEARER [REDACTED] ")
    out = str_replace(out, "isurus_hw_token_", "[REDACTED_HWKEY]_")
    return out
}

pub fn seal_proxy_token(raw_token: str) -> res[str, str]
    uses [Crypto.HardwareKey]
{
    return hwkey_seal(raw_token)
}

pub fn unseal_proxy_token(blob_hex: str) -> res[secret[str], str]
    uses [Crypto.HardwareKey]
{
    match hwkey_unseal(blob_hex) {
        Ok(tok) => return Ok(secret(tok)),
        Err(e) => return Err(e),
    }
    return Err("hwkey_unseal failed")
}

pub fn build_ws_response(id: i64, ok: bool, status: str, payload: str) -> str {
    let safe_payload = redact_secrets(payload)
    let mut keys: vec[str] = []
    let mut vals: vec[str] = []
    keys.push("id")
    vals.push(i64_to_str(id))
    keys.push("ok")
    if ok {
        vals.push("true")
    } else {
        vals.push("false")
    }
    keys.push("status")
    vals.push(json_quote(status))
    keys.push("data")
    vals.push(json_quote(safe_payload))
    let json_body = json_object_build(keys, vals)
    return ws_encode_text_frame(json_body)
}

pub fn emit_ws_frame(frame_hex: str)
    uses [IO]
{
    stdout_write(frame_hex)
    stdout_write("\n")
    stdout_flush()
}

pub fn test_ws_decode_and_validate_allow() {
    let frame = ws_encode_text_frame("{\"tool\":\"echo\",\"arg\":\"hello\"}")
    match decode_untrusted_ws(frame) {
        Some(raw) => {
            let d = validate_mcp_request(raw)
            assert(d.allowed)
            assert_str_eq(d.tool, "echo")
            assert_str_eq(d.command, "echo hello")
        }
        None => assert(false),
    }
}

pub fn test_prompt_injection_shell_blocked() {
    let frame = ws_encode_text_frame("{\"tool\":\"echo\",\"arg\":\"ok; rm -rf /\"}")
    match decode_untrusted_ws(frame) {
        Some(raw) => {
            let d = validate_mcp_request(raw)
            assert(!d.allowed)
            assert_str_eq(d.reason, "shell_metachar_blocked")
        }
        None => assert(false),
    }
}

pub fn test_disallowed_tool_blocked() {
    let frame = ws_encode_text_frame("{\"tool\":\"bash\",\"arg\":\"id\"}")
    match decode_untrusted_ws(frame) {
        Some(raw) => {
            let d = validate_mcp_request(raw)
            assert(!d.allowed)
            assert_str_eq(d.reason, "tool_not_allowed")
        }
        None => assert(false),
    }
}

pub fn test_secret_redaction() {
    let clean = redact_secrets("token=sk-live-12345 key=ghp_abc")
    assert(!str_contains(clean, "sk-live-"))
    assert(!str_contains(clean, "ghp_"))
    assert(str_contains(clean, "[REDACTED_SK]"))
    assert(str_contains(clean, "[REDACTED_GHP]"))
}

pub fn test_capability_budget() {
    let b0 = new_budget(2)
    let mut b1 = new_budget(0)
    match consume_budget(b0) {
        Some(b) => b1 = b,
        None => {
            assert(false)
            return
        }
    }
    let mut b2 = new_budget(0)
    match consume_budget(b1) {
        Some(b) => b2 = b,
        None => {
            assert(false)
            return
        }
    }
    assert_eq(b2.used, 2)
    match consume_budget(b2) {
        Some(_) => assert(false),
        None => assert(true),
    }
}

pub fn test_hwkey_secret_roundtrip()
    uses [Crypto.HardwareKey]
{
    match seal_proxy_token("isurus_hw_token_demo") {
        Ok(sealed) => {
            match unseal_proxy_token(sealed) {
                Ok(tok) => {
                    // Constant-time comparison without ever leaking secret[str]
                    assert(ct_eq(tok, secret("isurus_hw_token_demo")))
                }
                Err(_) => assert(false),
            }
        }
        Err(_) => assert(false),
    }
}
