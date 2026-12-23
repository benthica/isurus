mod audit_event

// Zero-capability (allow = [], no capabilities/FFI) structured security audit event
// builder and canonical JSON serializer with:
// - Required fields: event_id, actor, action, resource, outcome, ts_ms
// - Outcome enum: Allow, Deny, Error
// - Case-insensitive sensitive-key redaction
// - CRLF / ASCII control-character sanitization
// - Safe RFC 8259 JSON escaping via `json_escape`
// - Fail-closed validation on missing required fields or invalid metadata

pub enum AuditOutcome {
    Allow,
    Deny,
    Error,
}

// Note: enum fields are stored as i64 in structs because the Isurus C backend
// currently emits struct typedefs before enum typedefs.
pub struct AuditEvent {
    event_id: str,
    actor: str,
    action: str,
    resource: str,
    outcome: i64,
    ts_ms: i64,
    extra_fields_json: str,
    field_count: i64,
    redacted_count: i64,
}

pub struct AuditSerializeResult {
    ok: bool,
    json: str,
    error: str,
}

// ── Outcome enum helpers ─────────────────────────────────────────────────────

// Returns the numeric code for an AuditOutcome: Allow = 0, Deny = 1, Error = 2.
pub fn outcome_code(outcome: AuditOutcome) -> i64
    uses []
{
    return match outcome {
        AuditOutcome.Allow => 0,
        AuditOutcome.Deny => 1,
        AuditOutcome.Error => 2,
    }
}

// Returns true iff `code` is a valid AuditOutcome numeric code (0..=2).
pub fn is_valid_outcome_code(code: i64) -> bool
    uses []
{
    return code >= 0 && code <= 2
}

// Converts a numeric code into an AuditOutcome; invalid codes fail closed to Error.
pub fn outcome_from_code(code: i64) -> AuditOutcome
    uses []
{
    if code == 0 {
        return AuditOutcome.Allow
    }
    if code == 1 {
        return AuditOutcome.Deny
    }
    return AuditOutcome.Error
}

// Returns the canonical uppercase string name for an AuditOutcome.
pub fn outcome_name(outcome: AuditOutcome) -> str
    uses []
{
    return match outcome {
        AuditOutcome.Allow => "ALLOW",
        AuditOutcome.Deny => "DENY",
        AuditOutcome.Error => "ERROR",
    }
}

// Returns the canonical uppercase string name for a numeric outcome code,
// or "" when the code is invalid.
pub fn outcome_code_name(code: i64) -> str
    uses []
{
    if !is_valid_outcome_code(code) {
        return ""
    }
    return outcome_name(outcome_from_code(code))
}

// ── ASCII case folding & parsing ─────────────────────────────────────────────

fn ascii_char_lower(ch: str) -> str
    uses []
{
    if str_eq(ch, "A") { return "a" }
    if str_eq(ch, "B") { return "b" }
    if str_eq(ch, "C") { return "c" }
    if str_eq(ch, "D") { return "d" }
    if str_eq(ch, "E") { return "e" }
    if str_eq(ch, "F") { return "f" }
    if str_eq(ch, "G") { return "g" }
    if str_eq(ch, "H") { return "h" }
    if str_eq(ch, "I") { return "i" }
    if str_eq(ch, "J") { return "j" }
    if str_eq(ch, "K") { return "k" }
    if str_eq(ch, "L") { return "l" }
    if str_eq(ch, "M") { return "m" }
    if str_eq(ch, "N") { return "n" }
    if str_eq(ch, "O") { return "o" }
    if str_eq(ch, "P") { return "p" }
    if str_eq(ch, "Q") { return "q" }
    if str_eq(ch, "R") { return "r" }
    if str_eq(ch, "S") { return "s" }
    if str_eq(ch, "T") { return "t" }
    if str_eq(ch, "U") { return "u" }
    if str_eq(ch, "V") { return "v" }
    if str_eq(ch, "W") { return "w" }
    if str_eq(ch, "X") { return "x" }
    if str_eq(ch, "Y") { return "y" }
    if str_eq(ch, "Z") { return "z" }
    return ch
}

// Converts ASCII uppercase letters A-Z to lowercase a-z; leaves other bytes unchanged.
pub fn to_lower_ascii(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        out = str_concat(out, ascii_char_lower(ch))
        i = i + 1
    }
    return out
}

// Parses an outcome string (trimmed, case-insensitive) into its numeric code.
// Accepts "ALLOW", "DENY", "ERROR". Returns -1 for unrecognized values.
pub fn parse_outcome(raw: str) -> i64
    uses []
{
    let norm = to_lower_ascii(str_trim(raw))
    if str_eq(norm, "allow") { return 0 }
    if str_eq(norm, "deny") { return 1 }
    if str_eq(norm, "error") { return 2 }
    return -1
}

// ── Control-character & CRLF sanitization ────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if a single-character string is an ASCII control char (0x01..=0x1F or 0x7F).
pub fn is_control_char(ch: str) -> bool
    uses []
{
    if str_len(ch) != 1 {
        return false
    }
    if str_eq(ch, "\x01") || str_eq(ch, "\x02") || str_eq(ch, "\x03") || str_eq(ch, "\x04") { return true }
    if str_eq(ch, "\x05") || str_eq(ch, "\x06") || str_eq(ch, "\x07") || str_eq(ch, "\x08") { return true }
    if str_eq(ch, "\t")   || str_eq(ch, "\n")   || str_eq(ch, "\x0b") || str_eq(ch, "\x0c") { return true }
    if str_eq(ch, "\r")   || str_eq(ch, "\x0e") || str_eq(ch, "\x0f") || str_eq(ch, "\x10") { return true }
    if str_eq(ch, "\x11") || str_eq(ch, "\x12") || str_eq(ch, "\x13") || str_eq(ch, "\x14") { return true }
    if str_eq(ch, "\x15") || str_eq(ch, "\x16") || str_eq(ch, "\x17") || str_eq(ch, "\x18") { return true }
    if str_eq(ch, "\x19") || str_eq(ch, "\x1a") || str_eq(ch, "\x1b") || str_eq(ch, "\x1c") { return true }
    if str_eq(ch, "\x1d") || str_eq(ch, "\x1e") || str_eq(ch, "\x1f") || str_eq(ch, "\x7f") { return true }
    return false
}

// Returns true if `s` contains any ASCII control character (0x01..=0x1F or 0x7F).
pub fn has_control_chars(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        if is_control_char(str_slice(s, i, i + 1)) {
            return true
        }
        i = i + 1
    }
    return false
}

// Sanitizes CR, LF, and other ASCII control characters (0x01..=0x1F, 0x7F):
// - `\r\n` sequences collapse into a single space `" "`.
// - Standalone `\r`, `\n`, and `\t` are replaced with `" "`.
// - All other control characters (e.g. ESC `\x1b`, BEL `\x07`, DEL `\x7f`) are stripped.
pub fn sanitize_text(s: str) -> str
    uses []
{
    let no_crlf = str_replace(s, "\r\n", " ")
    let n = str_len(no_crlf)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(no_crlf, i, i + 1)
        if str_eq(ch, "\r") || str_eq(ch, "\n") || str_eq(ch, "\t") {
            out = str_concat(out, " ")
        } else if is_control_char(ch) {
            out = out
        } else {
            out = str_concat(out, ch)
        }
        i = i + 1
    }
    return out
}

// Sanitizes and trims a required audit field.
fn clean_required_field(s: str) -> str
    uses []
{
    return str_trim(sanitize_text(s))
}

// ── Sensitive-key redaction ──────────────────────────────────────────────────

pub fn redacted_placeholder() -> str
    uses []
{
    return "[REDACTED]"
}

// Returns true if `key` (trimmed, case-insensitive) matches a known sensitive key:
// authorization, cookie, set-cookie, password, token, secret, api_key, x-api-key.
pub fn is_sensitive_key(key: str) -> bool
    uses []
{
    let norm = to_lower_ascii(str_trim(key))
    if str_eq(norm, "authorization") { return true }
    if str_eq(norm, "cookie") { return true }
    if str_eq(norm, "set-cookie") { return true }
    if str_eq(norm, "password") { return true }
    if str_eq(norm, "token") { return true }
    if str_eq(norm, "secret") { return true }
    if str_eq(norm, "api_key") { return true }
    if str_eq(norm, "x-api-key") { return true }
    return false
}

// Returns "[REDACTED]" when `key` is sensitive; otherwise returns `value`.
pub fn redact_value(key: str, value: str) -> str
    uses []
{
    if is_sensitive_key(key) {
        return "[REDACTED]"
    }
    return value
}

// ── Safe JSON escaping & formatting ──────────────────────────────────────────

// Escapes a string safely for JSON output (RFC 8259) via the `json_escape` builtin.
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

fn json_pair_raw(key: str, raw_value: str) -> str
    uses []
{
    return str_concat(str_concat(json_quote(key), ":"), raw_value)
}

fn append_extra_field(event: AuditEvent, key: str, raw_value: str, redacted: bool) -> AuditEvent
    uses []
{
    let pair = json_pair_raw(key, raw_value)
    let mut next_extra = pair
    if str_len(event.extra_fields_json) > 0 {
        next_extra = str_concat(str_concat(event.extra_fields_json, ","), pair)
    }
    let mut next_redacted = event.redacted_count
    if redacted {
        next_redacted = next_redacted + 1
    }
    return AuditEvent {
        event_id: event.event_id,
        actor: event.actor,
        action: event.action,
        resource: event.resource,
        outcome: event.outcome,
        ts_ms: event.ts_ms,
        extra_fields_json: next_extra,
        field_count: event.field_count + 1,
        redacted_count: next_redacted,
    }
}

// ── AuditEvent builders ──────────────────────────────────────────────────────

// Constructs a new AuditEvent with sanitized & trimmed required fields.
pub fn audit_event_new(
    event_id: str,
    actor: str,
    action: str,
    resource: str,
    outcome: AuditOutcome,
    ts_ms: i64
) -> AuditEvent
    uses []
{
    return AuditEvent {
        event_id: clean_required_field(event_id),
        actor: clean_required_field(actor),
        action: clean_required_field(action),
        resource: clean_required_field(resource),
        outcome: outcome_code(outcome),
        ts_ms: ts_ms,
        extra_fields_json: "",
        field_count: 0,
        redacted_count: 0,
    }
}

// Constructs an AuditEvent from a raw numeric outcome code (validated on serialize).
pub fn audit_event_new_raw(
    event_id: str,
    actor: str,
    action: str,
    resource: str,
    outcome_code_val: i64,
    ts_ms: i64
) -> AuditEvent
    uses []
{
    return AuditEvent {
        event_id: clean_required_field(event_id),
        actor: clean_required_field(actor),
        action: clean_required_field(action),
        resource: clean_required_field(resource),
        outcome: outcome_code_val,
        ts_ms: ts_ms,
        extra_fields_json: "",
        field_count: 0,
        redacted_count: 0,
    }
}

// Adds a string metadata field. Redacts sensitive keys to "[REDACTED]" and sanitizes controls/CRLF.
pub fn audit_add_str(event: AuditEvent, key: str, value: str) -> AuditEvent
    uses []
{
    let clean_key = sanitize_text(key)
    let sensitive = is_sensitive_key(clean_key)
    let mut final_val = "[REDACTED]"
    if !sensitive {
        final_val = sanitize_text(value)
    }
    return append_extra_field(event, clean_key, json_quote(final_val), sensitive)
}

// Adds an integer metadata field. Sensitive keys are still redacted to "[REDACTED]".
pub fn audit_add_i64(event: AuditEvent, key: str, value: i64) -> AuditEvent
    uses []
{
    let clean_key = sanitize_text(key)
    if is_sensitive_key(clean_key) {
        return append_extra_field(event, clean_key, json_quote("[REDACTED]"), true)
    }
    return append_extra_field(event, clean_key, i64_to_str(value), false)
}

// Adds a boolean metadata field. Sensitive keys are still redacted to "[REDACTED]".
pub fn audit_add_bool(event: AuditEvent, key: str, value: bool) -> AuditEvent
    uses []
{
    let clean_key = sanitize_text(key)
    if is_sensitive_key(clean_key) {
        return append_extra_field(event, clean_key, json_quote("[REDACTED]"), true)
    }
    return append_extra_field(event, clean_key, bool_to_json(value), false)
}

// ── Fail-closed validation ───────────────────────────────────────────────────

// Validates required fields (`event_id`, `actor`, `action`, `resource`, `outcome`, `ts_ms`).
// Returns "" when valid, or a deterministic error string on failure.
pub fn validate_audit_event(event: AuditEvent) -> str
    uses []
{
    if str_len(clean_required_field(event.event_id)) == 0 {
        return "missing:event_id"
    }
    if str_len(clean_required_field(event.actor)) == 0 {
        return "missing:actor"
    }
    if str_len(clean_required_field(event.action)) == 0 {
        return "missing:action"
    }
    if str_len(clean_required_field(event.resource)) == 0 {
        return "missing:resource"
    }
    if !is_valid_outcome_code(event.outcome) {
        return "invalid:outcome"
    }
    if event.ts_ms < 0 {
        return "invalid:ts_ms"
    }
    return ""
}

// Returns true iff all required fields pass fail-closed validation.
pub fn audit_event_is_valid(event: AuditEvent) -> bool
    uses []
{
    return str_eq(validate_audit_event(event), "")
}

// ── Canonical JSON serialization ─────────────────────────────────────────────

// Serializes a valid AuditEvent into canonical single-line JSON with deterministic field order:
//   {"event_id":...,"ts_ms":...,"actor":...,"action":...,"resource":...,"outcome":...[,...]}
// Fails closed and returns `AuditSerializeResult { ok: false, json: "", error: "..." }`
// if any required field is missing/empty or invalid.
pub fn serialize_audit_event_result(event: AuditEvent) -> AuditSerializeResult
    uses []
{
    let err = validate_audit_event(event)
    if str_len(err) > 0 {
        return AuditSerializeResult {
            ok: false,
            json: "",
            error: err,
        }
    }
    let clean_id = clean_required_field(event.event_id)
    let clean_actor = clean_required_field(event.actor)
    let clean_action = clean_required_field(event.action)
    let clean_resource = clean_required_field(event.resource)
    let out_name = outcome_code_name(event.outcome)

    let mut out = "{"
    out = str_concat(out, json_pair_raw("event_id", json_quote(clean_id)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("ts_ms", i64_to_str(event.ts_ms)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("actor", json_quote(clean_actor)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("action", json_quote(clean_action)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("resource", json_quote(clean_resource)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("outcome", json_quote(out_name)))
    if str_len(event.extra_fields_json) > 0 {
        out = str_concat(out, ",")
        out = str_concat(out, event.extra_fields_json)
    }
    return AuditSerializeResult {
        ok: true,
        json: str_concat(out, "}"),
        error: "",
    }
}

// Serializes an AuditEvent into canonical single-line JSON.
// Fails closed and returns "" if validation fails.
pub fn serialize_audit_event(event: AuditEvent) -> str
    uses []
{
    let res = serialize_audit_event_result(event)
    if !res.ok {
        return ""
    }
    return res.json
}
