mod main

import firewall

fn handle_ws_frame(id: i64, frame_hex: str, budget: FirewallBudget) -> FirewallBudget
    uses [IO, Proc]
{
    let mut next_budget = budget
    match consume_budget(budget) {
        Some(b) => next_budget = b,
        None => {
            let err_frame = build_ws_response(id, false, "budget_exceeded", "capability budget exhausted")
            emit_ws_frame(err_frame)
            return budget
        }
    }

    let mut raw_untrusted: untrusted[str] = untrusted("")
    match decode_untrusted_ws(frame_hex) {
        Some(u) => raw_untrusted = u,
        None => {
            let err_frame = build_ws_response(id, false, "malformed_ws_frame", "invalid RFC 6455 frame")
            emit_ws_frame(err_frame)
            return next_budget
        }
    }

    let decision = validate_mcp_request(raw_untrusted)
    if !decision.allowed {
        let deny_frame = build_ws_response(id, false, decision.reason, "blocked by zero-trust firewall")
        emit_ws_frame(deny_frame)
        return next_budget
    }

    match proc_run(decision.command) {
        Ok(out) => {
            let ok_frame = build_ws_response(id, true, "ok", str_trim(out))
            emit_ws_frame(ok_frame)
        }
        Err(e) => {
            let err_frame = build_ws_response(id, false, "exec_error", e)
            emit_ws_frame(err_frame)
        }
    }

    return next_budget
}

pub fn main()
    uses [IO, Proc, Crypto.HardwareKey]
{
    // 1. Seal & verify proxy token using native HardwareKey (Windows DPAPI / POSIX AEAD)
    // Kept as secret[str]: compile-time E216/E220 prevents any accidental leak to WS/stdout.
    let mut sealed = ""
    match seal_proxy_token("isurus_hw_token_prod_v27") {
        Ok(s) => sealed = s,
        Err(e) => {
            let f = build_ws_response(0, false, "hwkey_error", e)
            emit_ws_frame(f)
            return
        }
    }
    match unseal_proxy_token(sealed) {
        Ok(tok) => {
            let _ok = ct_eq(tok, secret("isurus_hw_token_prod_v27"))
        }
        Err(e) => {
            let f = build_ws_response(0, false, "hwkey_unseal_error", e)
            emit_ws_frame(f)
            return
        }
    }

    // 2. Initialize capability budget (max 3 tool executions for this demo session)
    let mut budget = new_budget(3)

    // 3. Process 4 simulated AI-agent WebSocket frames:
    //    (1) valid echo tool call -> ALLOWED
    //    (2) prompt-injection shell attempt -> BLOCKED (shell_metachar_blocked)
    //    (3) secret-leak echo attempt -> ALLOWED, stdout REDACTED in WS frame
    //    (4) valid ping after budget exhausted -> BLOCKED (budget_exceeded)
    let f1 = ws_encode_text_frame("{\"tool\":\"echo\",\"arg\":\"agent-ready\"}")
    let f2 = ws_encode_text_frame("{\"tool\":\"echo\",\"arg\":\"hi; rm -rf /\"}")
    let f3 = ws_encode_text_frame("{\"tool\":\"echo\",\"arg\":\"sk-live-secret123\"}")
    let f4 = ws_encode_text_frame("{\"tool\":\"ping\"}")

    budget = handle_ws_frame(1, f1, budget)
    budget = handle_ws_frame(2, f2, budget)
    budget = handle_ws_frame(3, f3, budget)
    budget = handle_ws_frame(4, f4, budget)
}
