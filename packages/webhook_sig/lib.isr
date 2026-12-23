mod webhook_sig

// Parsed webhook signature header (`t=<unix_sec>,v1=<hex>`).
pub struct SigHeader {
    ok: bool,
    err: str,
    timestamp: i64,
    signature_hex: str,
}

// Policy governing webhook replay protection, payload sizing, and digest length.
pub struct VerifyPolicy {
    max_age_secs: i64,
    max_future_skew_secs: i64,
    max_payload_bytes: i64,
    expected_hex_len: i64,
}

// Result of webhook signature and replay-window verification.
pub struct VerifyResult {
    ok: bool,
    err: str,
    timestamp: i64,
}

struct ParsedI64 {
    ok: bool,
    value: i64,
}

fn parse_err(code: str) -> SigHeader
    uses []
{
    return SigHeader {
        ok: false,
        err: code,
        timestamp: 0,
        signature_hex: "",
    }
}

fn verify_ok(ts: i64) -> VerifyResult
    uses []
{
    return VerifyResult { ok: true, err: "", timestamp: ts }
}

fn verify_err(code: str) -> VerifyResult
    uses []
{
    return VerifyResult { ok: false, err: code, timestamp: 0 }
}

// Creates a new VerifyPolicy with explicit replay window, future skew,
// payload size cap (bytes), and expected hex digest length.
pub fn policy_new(
    max_age_secs: i64,
    max_future_skew_secs: i64,
    max_payload_bytes: i64,
    expected_hex_len: i64,
) -> VerifyPolicy
    uses []
{
    return VerifyPolicy {
        max_age_secs: max_age_secs,
        max_future_skew_secs: max_future_skew_secs,
        max_payload_bytes: max_payload_bytes,
        expected_hex_len: expected_hex_len,
    }
}

// Default policy for HMAC-SHA256 webhooks:
// 300s max age, 30s future skew, 1 MiB max payload, 64-char hex digest.
pub fn policy_default_sha256() -> VerifyPolicy
    uses []
{
    return VerifyPolicy {
        max_age_secs: 300,
        max_future_skew_secs: 30,
        max_payload_bytes: 1048576,
        expected_hex_len: 64,
    }
}

fn contains_ctl_or_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r")
        || str_contains(s, "\n")
        || str_contains(s, "\t")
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

fn hex_char_lower(ch: str) -> str
    uses []
{
    if str_eq(ch, "0") { return "0" }
    if str_eq(ch, "1") { return "1" }
    if str_eq(ch, "2") { return "2" }
    if str_eq(ch, "3") { return "3" }
    if str_eq(ch, "4") { return "4" }
    if str_eq(ch, "5") { return "5" }
    if str_eq(ch, "6") { return "6" }
    if str_eq(ch, "7") { return "7" }
    if str_eq(ch, "8") { return "8" }
    if str_eq(ch, "9") { return "9" }
    if str_eq(ch, "a") || str_eq(ch, "A") { return "a" }
    if str_eq(ch, "b") || str_eq(ch, "B") { return "b" }
    if str_eq(ch, "c") || str_eq(ch, "C") { return "c" }
    if str_eq(ch, "d") || str_eq(ch, "D") { return "d" }
    if str_eq(ch, "e") || str_eq(ch, "E") { return "e" }
    if str_eq(ch, "f") || str_eq(ch, "F") { return "f" }
    return ""
}

// Returns true iff `s` is non-empty, has even length, and contains only ASCII hex digits.
pub fn is_valid_hex(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n == 0 || (n % 2) != 0 {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_len(hex_char_lower(ch)) == 0 {
            return false
        }
        i = i + 1
    }
    return true
}

fn normalize_hex_lower(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        let lc = hex_char_lower(ch)
        if str_len(lc) == 0 {
            out = str_concat(out, ch)
        } else {
            out = str_concat(out, lc)
        }
        i = i + 1
    }
    return out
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

// Strictly parses a webhook signature header of the form `t=<unix_sec>,v1=<hex>`.
// Fails closed on empty headers, CRLF/tab control characters, oversized headers,
// duplicate `t` or `v1`, unknown fields, empty segments, malformed `k=v` pairs,
// non-numeric/overflowing timestamps, and invalid/non-hex signatures.
pub fn parse_sig_header(header: str) -> SigHeader
    uses []
{
    let total_len = str_len(header)
    if total_len == 0 {
        return parse_err("empty_header")
    }
    if contains_ctl_or_crlf(header) {
        return parse_err("header_injection")
    }
    if total_len > 4096 {
        return parse_err("header_too_long")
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
            return parse_err("malformed_segment")
        }
        let kv = str_split(seg, "=")
        if kv.len() != 2 {
            return parse_err("malformed_segment")
        }
        let key = kv[0]
        let val = kv[1]
        if str_eq(key, "t") {
            if has_t {
                return parse_err("duplicate_timestamp")
            }
            let parsed = parse_nonneg_i64(val)
            if !parsed.ok {
                return parse_err("invalid_timestamp")
            }
            has_t = true
            ts = parsed.value
        } else {
            if str_eq(key, "v1") {
                if has_v1 {
                    return parse_err("duplicate_signature")
                }
                if str_len(val) == 0 {
                    return parse_err("empty_signature")
                }
                if !is_valid_hex(val) {
                    return parse_err("invalid_signature_hex")
                }
                has_v1 = true
                sig = val
            } else {
                return parse_err("unknown_header_field")
            }
        }
        i = i + 1
    }

    if !has_t {
        return parse_err("missing_timestamp")
    }
    if !has_v1 {
        return parse_err("missing_signature")
    }
    return SigHeader {
        ok: true,
        err: "",
        timestamp: ts,
        signature_hex: sig,
    }
}

// Overflow-safe replay-window and future-skew check for non-negative Unix timestamps.
// Rejects negative inputs and enforces:
//   - if ts <= now: (now - ts) <= max_age_secs
//   - if ts > now:  (ts - now) <= max_future_skew_secs
pub fn check_timestamp_window(
    ts: i64,
    now: i64,
    max_age_secs: i64,
    max_future_skew_secs: i64,
) -> VerifyResult
    uses []
{
    if now < 0 {
        return verify_err("invalid_now")
    }
    if ts < 0 {
        return verify_err("invalid_timestamp")
    }
    if max_age_secs < 0 {
        return verify_err("invalid_max_age")
    }
    if max_future_skew_secs < 0 {
        return verify_err("invalid_future_skew")
    }
    if ts <= now {
        let age = now - ts
        if age > max_age_secs {
            return verify_err("timestamp_expired")
        }
    } else {
        let skew = ts - now
        if skew > max_future_skew_secs {
            return verify_err("timestamp_in_future")
        }
    }
    return verify_ok(ts)
}

// Enforces an explicit payload byte size cap before signature verification.
pub fn check_payload_size(payload: str, max_payload_bytes: i64) -> VerifyResult
    uses []
{
    if max_payload_bytes < 0 {
        return verify_err("invalid_max_payload_bytes")
    }
    if str_len(payload) > max_payload_bytes {
        return verify_err("payload_too_large")
    }
    return verify_ok(0)
}

// Constant-time hex digest comparison backed by Isurus's built-in `ct_eq`
// intrinsic (`isurus_ct_eq_str`). Accepts ASCII hex in upper or lower case and
// compares lowercase-normalized digests. Rejects empty or non-hex inputs.
pub fn digest_ct_eq(expected_hex: str, provided_hex: str) -> bool
    uses []
{
    let expected_valid = is_valid_hex(expected_hex)
    let provided_valid = is_valid_hex(provided_hex)
    let same = ct_eq(normalize_hex_lower(expected_hex), normalize_hex_lower(provided_hex))
    if !expected_valid || !provided_valid {
        return false
    }
    return same
}

// Full fail-closed webhook signature verification pipeline:
// 1. Validate policy parameters
// 2. Enforce payload size cap
// 3. Validate expected hex digest format and length
// 4. Parse `t=<unix_sec>,v1=<hex>` header strictly
// 5. Check overflow-safe replay window and future skew
// 6. Compare digest in constant time via `ct_eq`
pub fn verify_webhook_signature(
    header: str,
    payload: str,
    expected_hex: str,
    now: i64,
    policy: VerifyPolicy,
) -> VerifyResult
    uses []
{
    if policy.max_age_secs < 0 {
        return verify_err("invalid_max_age")
    }
    if policy.max_future_skew_secs < 0 {
        return verify_err("invalid_future_skew")
    }
    if policy.max_payload_bytes < 0 {
        return verify_err("invalid_max_payload_bytes")
    }
    if policy.expected_hex_len <= 0 || (policy.expected_hex_len % 2) != 0 {
        return verify_err("invalid_expected_hex_len")
    }

    let size_res = check_payload_size(payload, policy.max_payload_bytes)
    if !size_res.ok {
        return size_res
    }

    if !is_valid_hex(expected_hex) || str_len(expected_hex) != policy.expected_hex_len {
        return verify_err("invalid_expected_digest")
    }

    let parsed = parse_sig_header(header)
    if !parsed.ok {
        return verify_err(parsed.err)
    }

    let ts_res = check_timestamp_window(
        parsed.timestamp,
        now,
        policy.max_age_secs,
        policy.max_future_skew_secs,
    )
    if !ts_res.ok {
        return ts_res
    }

    let matched = digest_ct_eq(expected_hex, parsed.signature_hex)
    if str_len(parsed.signature_hex) != policy.expected_hex_len {
        return verify_err("signature_length_mismatch")
    }
    if !matched {
        return verify_err("signature_mismatch")
    }
    return verify_ok(parsed.timestamp)
}

// Convenience predicate returning true iff `verify_webhook_signature` succeeds.
pub fn is_webhook_valid(
    header: str,
    payload: str,
    expected_hex: str,
    now: i64,
    policy: VerifyPolicy,
) -> bool
    uses []
{
    return verify_webhook_signature(header, payload, expected_hex, now, policy).ok
}
