mod webhook_hmac_policy

// Zero-capability (`allow = []`) webhook HMAC signature header parser,
// strict lowercase 64-hex digest validator, timestamp skew guard,
// replay-window nonce/id deduplication check, and constant-time comparator.
//
// All checks fail closed and reject CR/LF control characters.

// Policy governing webhook HMAC header verification and replay protection.
pub struct WebhookHmacPolicy {
    max_skew_sec: i64,
    max_header_len: i64,
    max_id_len: i64,
    require_event_id: bool,
}

// Parsed webhook signature header (`t=<unix_sec>,v1=<64_lower_hex>`).
pub struct SigHeader {
    ok: bool,
    err: str,
    timestamp: i64,
    signature_hex: str,
}

// Result of a policy check or full webhook HMAC verification.
pub struct PolicyDecision {
    allowed: bool,
    err: str,
    timestamp: i64,
    event_id: str,
}

struct ParsedI64 {
    ok: bool,
    value: i64,
}

fn header_err(code: str) -> SigHeader
    uses []
{
    return SigHeader {
        ok: false,
        err: code,
        timestamp: 0,
        signature_hex: "",
    }
}

fn decision_allow(ts: i64, event_id: str) -> PolicyDecision
    uses []
{
    return PolicyDecision {
        allowed: true,
        err: "",
        timestamp: ts,
        event_id: event_id,
    }
}

fn decision_deny(code: str) -> PolicyDecision
    uses []
{
    return PolicyDecision {
        allowed: false,
        err: code,
        timestamp: 0,
        event_id: "",
    }
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Creates a WebhookHmacPolicy with explicit skew, header length, id length,
// and event-id requirement settings.
pub fn policy_new(
    max_skew_sec: i64,
    max_header_len: i64,
    max_id_len: i64,
    require_event_id: bool,
) -> WebhookHmacPolicy
    uses []
{
    return WebhookHmacPolicy {
        max_skew_sec: max_skew_sec,
        max_header_len: max_header_len,
        max_id_len: max_id_len,
        require_event_id: require_event_id,
    }
}

// Default HMAC-SHA256 webhook policy:
// 300s symmetric skew window, 4096-byte max header, 256-byte max id, id required.
pub fn policy_default() -> WebhookHmacPolicy
    uses []
{
    return WebhookHmacPolicy {
        max_skew_sec: 300,
        max_header_len: 4096,
        max_id_len: 256,
        require_event_id: true,
    }
}

// ── Character & format guards ─────────────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn has_ctl_or_crlf(s: str) -> bool
    uses []
{
    return has_crlf(s) || str_contains(s, "\t")
}

fn is_lower_hex_char(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    return str_contains("0123456789abcdef", ch)
}

fn digit_value(ch: str) -> i64
    uses []
{
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

// Strictly validates that `s` is exactly 64 lowercase ASCII hex chars (`[0-9a-f]{64}`).
// Rejects CRLF, wrong length, uppercase hex digits, whitespace, and non-hex chars.
pub fn is_valid_hex_lower_64(s: str) -> bool
    uses []
{
    if has_crlf(s) {
        return false
    }
    let n = str_len(s)
    if n != 64 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !is_lower_hex_char(ch) {
            return false
        }
        i = i + 1
    }
    return true
}

// Overflow-safe parser for non-negative base-10 Unix timestamps (0..i64::MAX).
// Rejects empty strings, signs, whitespace, non-digits, and leading zeros on multi-digit inputs.
fn parse_nonneg_i64(s: str) -> ParsedI64
    uses []
{
    let n = str_len(s)
    if n == 0 {
        return ParsedI64 { ok: false, value: 0 }
    }
    if n > 1 && str_eq(str_slice(s, 0, 1), "0") {
        return ParsedI64 { ok: false, value: 0 }
    }
    // i64::MAX == 9223372036854775807
    let max_div10: i64 = 922337203685477580
    let max_mod10: i64 = 7
    let mut acc: i64 = 0
    let mut i = 0
    while i < n {
        let d = digit_value(str_slice(s, i, i + 1))
        if d < 0 {
            return ParsedI64 { ok: false, value: 0 }
        }
        if acc > max_div10 || (acc == max_div10 && d > max_mod10) {
            return ParsedI64 { ok: false, value: 0 }
        }
        acc = (acc * 10) + d
        i = i + 1
    }
    return ParsedI64 { ok: true, value: acc }
}

// ── Signature header parser ───────────────────────────────────────────────────

// Strictly parses a webhook signature header of the form `t=<unix_sec>,v1=<64_lower_hex>`.
// Fails closed on empty headers, CR/LF/tab injection, oversized headers, malformed
// segments, duplicate `t` or `v1`, unknown fields, non-numeric or overflowing
// timestamps, and digests that are not exactly 64 lowercase hex characters.
pub fn parse_sig_header(header: str) -> SigHeader
    uses []
{
    return parse_sig_header_with_limit(header, 4096)
}

pub fn parse_sig_header_with_limit(header: str, max_header_len: i64) -> SigHeader
    uses []
{
    if max_header_len <= 0 {
        return header_err("invalid_max_header_len")
    }
    let total_len = str_len(header)
    if total_len == 0 {
        return header_err("empty_header")
    }
    if has_ctl_or_crlf(header) {
        return header_err("crlf_detected")
    }
    if total_len > max_header_len {
        return header_err("header_too_long")
    }

    let parts = str_split(header, ",")
    let mut has_t = false
    let mut has_v1 = false
    let mut ts: i64 = 0
    let mut sig = ""

    let mut i = 0
    while i < parts.len() {
        let seg = str_trim(parts[i])
        if str_len(seg) == 0 {
            return header_err("malformed_segment")
        }
        let kv = str_split(seg, "=")
        if kv.len() != 2 {
            return header_err("malformed_segment")
        }
        let key = kv[0]
        let val = kv[1]
        if str_eq(key, "t") {
            if has_t {
                return header_err("duplicate_timestamp")
            }
            let parsed = parse_nonneg_i64(val)
            if !parsed.ok {
                return header_err("invalid_timestamp")
            }
            has_t = true
            ts = parsed.value
        } else if str_eq(key, "v1") {
            if has_v1 {
                return header_err("duplicate_signature")
            }
            if !is_valid_hex_lower_64(val) {
                return header_err("invalid_signature_hex")
            }
            has_v1 = true
            sig = val
        } else {
            return header_err("unknown_header_field")
        }
        i = i + 1
    }

    if !has_t {
        return header_err("missing_timestamp")
    }
    if !has_v1 {
        return header_err("missing_signature")
    }
    return SigHeader {
        ok: true,
        err: "",
        timestamp: ts,
        signature_hex: sig,
    }
}

// ── Timestamp skew guard ──────────────────────────────────────────────────────

// Overflow-safe symmetric timestamp skew check: `abs(now - ts) <= max_skew_sec`.
// Fails closed on negative `ts`, negative `now`, or negative `max_skew_sec`.
pub fn check_timestamp_skew(ts: i64, now: i64, max_skew_sec: i64) -> PolicyDecision
    uses []
{
    if now < 0 {
        return decision_deny("invalid_now")
    }
    if ts < 0 {
        return decision_deny("invalid_timestamp")
    }
    if max_skew_sec < 0 {
        return decision_deny("invalid_max_skew")
    }
    if ts <= now {
        let diff = now - ts
        if diff > max_skew_sec {
            return decision_deny("timestamp_expired")
        }
    } else {
        let diff = ts - now
        if diff > max_skew_sec {
            return decision_deny("timestamp_in_future")
        }
    }
    return decision_allow(ts, "")
}

// ── Replay-window nonce/id deduplication check ────────────────────────────────

// Checks that `event_id` is non-empty, CRLF-free, within `max_id_len`, and has not
// already been seen in `seen_ids` (using constant-time `ct_eq`).
pub fn check_replay_id(
    event_id: str,
    seen_ids: vec[str],
    max_id_len: i64,
) -> PolicyDecision
    uses []
{
    if max_id_len <= 0 {
        return decision_deny("invalid_max_id_len")
    }
    if has_ctl_or_crlf(event_id) {
        return decision_deny("crlf_detected")
    }
    let id_len = str_len(event_id)
    if id_len == 0 {
        return decision_deny("empty_event_id")
    }
    if id_len > max_id_len {
        return decision_deny("event_id_too_long")
    }

    let mut matched = false
    let mut i = 0
    while i < seen_ids.len() {
        let existing = seen_ids[i]
        if has_ctl_or_crlf(existing) {
            return decision_deny("crlf_detected")
        }
        if ct_eq(existing, event_id) {
            matched = true
        }
        i = i + 1
    }
    if matched {
        return decision_deny("replay_detected")
    }
    return decision_allow(0, event_id)
}

// ── Constant-time digest comparison ───────────────────────────────────────────

// Compares two 64-character lowercase hex HMAC digests in constant time using
// Isurus's built-in `ct_eq` intrinsic. Fails closed on CRLF, wrong length,
// uppercase hex, or non-hex input.
pub fn digest_ct_eq(expected_hex: str, provided_hex: str) -> bool
    uses []
{
    let exp_ok = is_valid_hex_lower_64(expected_hex)
    let prov_ok = is_valid_hex_lower_64(provided_hex)
    let same = ct_eq(expected_hex, provided_hex)
    if !exp_ok || !prov_ok {
        return false
    }
    return same
}

// ── Full verification pipeline ────────────────────────────────────────────────

// Full fail-closed webhook HMAC policy verification:
// 1. Validate policy parameters
// 2. Validate expected digest (64 lowercase hex chars)
// 3. Parse `t=<unix_sec>,v1=<64_lower_hex>` header strictly (rejects CRLF)
// 4. Enforce symmetric timestamp skew (`abs(now - ts) <= max_skew_sec`)
// 5. Enforce replay-window nonce/id deduplication (when required or non-empty)
// 6. Compare expected and provided digests via constant-time `ct_eq`
pub fn verify_webhook_hmac(
    header: str,
    expected_hex: str,
    event_id: str,
    seen_ids: vec[str],
    now: i64,
    policy: WebhookHmacPolicy,
) -> PolicyDecision
    uses []
{
    if policy.max_skew_sec < 0 {
        return decision_deny("invalid_max_skew")
    }
    if policy.max_header_len <= 0 {
        return decision_deny("invalid_max_header_len")
    }
    if policy.max_id_len <= 0 {
        return decision_deny("invalid_max_id_len")
    }
    if has_crlf(expected_hex) {
        return decision_deny("crlf_detected")
    }
    if !is_valid_hex_lower_64(expected_hex) {
        return decision_deny("invalid_expected_digest")
    }

    let parsed = parse_sig_header_with_limit(header, policy.max_header_len)
    if !parsed.ok {
        return decision_deny(parsed.err)
    }

    let skew_res = check_timestamp_skew(parsed.timestamp, now, policy.max_skew_sec)
    if !skew_res.allowed {
        return skew_res
    }

    let mut clean_id = ""
    if policy.require_event_id || str_len(event_id) > 0 {
        let replay_res = check_replay_id(event_id, seen_ids, policy.max_id_len)
        if !replay_res.allowed {
            return replay_res
        }
        clean_id = replay_res.event_id
    }

    if !digest_ct_eq(expected_hex, parsed.signature_hex) {
        return decision_deny("signature_mismatch")
    }

    return decision_allow(parsed.timestamp, clean_id)
}

// Convenience predicate returning true iff `verify_webhook_hmac` allows the request.
pub fn is_webhook_allowed(
    header: str,
    expected_hex: str,
    event_id: str,
    seen_ids: vec[str],
    now: i64,
    policy: WebhookHmacPolicy,
) -> bool
    uses []
{
    return verify_webhook_hmac(header, expected_hex, event_id, seen_ids, now, policy).allowed
}
