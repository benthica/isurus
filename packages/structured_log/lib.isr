mod structured_log

// Zero-capability (allow = [], no capabilities/FFI) structured JSON log formatter
// with threshold-based level filtering, case-insensitive sensitive-key redaction,
// control-character/CRLF sanitization, and safe RFC 8259 JSON escaping.

pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

// Note: enum fields are stored as i64 in structs because the Isurus C backend
// currently emits struct typedefs before enum typedefs.
pub struct LoggerConfig {
    service: str,
    min_level: i64,
    redact_sensitive: bool,
    sanitize_controls: bool,
}

pub struct LogEntry {
    ts_ms: i64,
    level: i64,
    service: str,
    message: str,
    extra_fields_json: str,
    field_count: i64,
    redacted_count: i64,
}

// ── Log levels & threshold filtering ─────────────────────────────────────────

// Returns the numeric severity code for a LogLevel:
// Debug = 0, Info = 1, Warn = 2, Error = 3, Fatal = 4.
pub fn level_code(level: LogLevel) -> i64
    uses []
{
    return match level {
        LogLevel.Debug => 0,
        LogLevel.Info => 1,
        LogLevel.Warn => 2,
        LogLevel.Error => 3,
        LogLevel.Fatal => 4,
    }
}

// Clamps an arbitrary numeric level code into [0, 4] and returns the typed LogLevel.
pub fn level_from_code(code: i64) -> LogLevel
    uses []
{
    if code <= 0 {
        return LogLevel.Debug
    }
    if code == 1 {
        return LogLevel.Info
    }
    if code == 2 {
        return LogLevel.Warn
    }
    if code == 3 {
        return LogLevel.Error
    }
    return LogLevel.Fatal
}

// Returns the canonical uppercase string name for a LogLevel.
pub fn level_name(level: LogLevel) -> str
    uses []
{
    return match level {
        LogLevel.Debug => "DEBUG",
        LogLevel.Info => "INFO",
        LogLevel.Warn => "WARN",
        LogLevel.Error => "ERROR",
        LogLevel.Fatal => "FATAL",
    }
}

// Returns the canonical uppercase string name for a numeric level code.
// Unknown codes above 4 clamp to "FATAL"; codes below 0 clamp to "DEBUG".
pub fn level_code_name(code: i64) -> str
    uses []
{
    return level_name(level_from_code(code))
}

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

// Parses a level name (case-insensitive, trimmed) into its numeric code.
// Accepts "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL".
// Returns -1 for unrecognized values.
pub fn parse_level(raw: str) -> i64
    uses []
{
    let norm = to_lower_ascii(str_trim(raw))
    if str_eq(norm, "debug") { return 0 }
    if str_eq(norm, "info") { return 1 }
    if str_eq(norm, "warn") || str_eq(norm, "warning") { return 2 }
    if str_eq(norm, "error") { return 3 }
    if str_eq(norm, "fatal") { return 4 }
    return -1
}

// Parses a level name, falling back to `fallback` when unrecognized.
pub fn parse_level_or_default(raw: str, fallback: LogLevel) -> i64
    uses []
{
    let parsed = parse_level(raw)
    if parsed < 0 {
        return level_code(fallback)
    }
    return parsed
}

// Returns true when `entry_level` meets or exceeds the `min_level` threshold.
pub fn should_log(min_level: LogLevel, entry_level: LogLevel) -> bool
    uses []
{
    return level_code(entry_level) >= level_code(min_level)
}

// Numeric variant of `should_log`.
pub fn should_log_code(min_level_code: i64, entry_level_code: i64) -> bool
    uses []
{
    return entry_level_code >= min_level_code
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
pub fn sanitize_log_text(s: str) -> str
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
            // Strip non-whitespace control characters (ANSI ESC, BEL, BS, DEL, etc.).
            out = out
        } else {
            out = str_concat(out, ch)
        }
        i = i + 1
    }
    return out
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

fn append_extra_field(entry: LogEntry, key: str, raw_value: str, redacted: bool) -> LogEntry
    uses []
{
    let pair = json_pair_raw(key, raw_value)
    let mut next_extra = pair
    if str_len(entry.extra_fields_json) > 0 {
        next_extra = str_concat(str_concat(entry.extra_fields_json, ","), pair)
    }
    let mut next_redacted = entry.redacted_count
    if redacted {
        next_redacted = next_redacted + 1
    }
    return LogEntry {
        ts_ms: entry.ts_ms,
        level: entry.level,
        service: entry.service,
        message: entry.message,
        extra_fields_json: next_extra,
        field_count: entry.field_count + 1,
        redacted_count: next_redacted,
    }
}

// ── Logger configuration ─────────────────────────────────────────────────────

// Default logger config: min_level = INFO, redaction on, control sanitization on.
pub fn logger_config_default(service: str) -> LoggerConfig
    uses []
{
    return LoggerConfig {
        service: sanitize_log_text(service),
        min_level: 1,
        redact_sensitive: true,
        sanitize_controls: true,
    }
}

// Constructs a logger config with a specific minimum threshold level.
pub fn logger_config_new(service: str, min_level: LogLevel) -> LoggerConfig
    uses []
{
    return LoggerConfig {
        service: sanitize_log_text(service),
        min_level: level_code(min_level),
        redact_sensitive: true,
        sanitize_controls: true,
    }
}

pub fn with_min_level(cfg: LoggerConfig, min_level: LogLevel) -> LoggerConfig
    uses []
{
    return LoggerConfig {
        service: cfg.service,
        min_level: level_code(min_level),
        redact_sensitive: cfg.redact_sensitive,
        sanitize_controls: cfg.sanitize_controls,
    }
}

pub fn with_redact_sensitive(cfg: LoggerConfig, enabled: bool) -> LoggerConfig
    uses []
{
    return LoggerConfig {
        service: cfg.service,
        min_level: cfg.min_level,
        redact_sensitive: enabled,
        sanitize_controls: cfg.sanitize_controls,
    }
}

pub fn with_sanitize_controls(cfg: LoggerConfig, enabled: bool) -> LoggerConfig
    uses []
{
    return LoggerConfig {
        service: cfg.service,
        min_level: cfg.min_level,
        redact_sensitive: cfg.redact_sensitive,
        sanitize_controls: enabled,
    }
}

// ── LogEntry builders ────────────────────────────────────────────────────────

// Constructs a new LogEntry with sanitized service and message text.
pub fn log_entry_new(ts_ms: i64, level: LogLevel, service: str, message: str) -> LogEntry
    uses []
{
    return LogEntry {
        ts_ms: ts_ms,
        level: level_code(level),
        service: sanitize_log_text(service),
        message: sanitize_log_text(message),
        extra_fields_json: "",
        field_count: 0,
        redacted_count: 0,
    }
}

// Adds a string field. Redacts sensitive keys to "[REDACTED]" and sanitizes control chars/CRLF.
pub fn log_add_str(entry: LogEntry, key: str, value: str) -> LogEntry
    uses []
{
    let clean_key = sanitize_log_text(key)
    let sensitive = is_sensitive_key(clean_key)
    let mut final_val = "[REDACTED]"
    if !sensitive {
        final_val = sanitize_log_text(value)
    }
    return append_extra_field(entry, clean_key, json_quote(final_val), sensitive)
}

// Adds an integer field. Sensitive keys are still redacted to "[REDACTED]".
pub fn log_add_i64(entry: LogEntry, key: str, value: i64) -> LogEntry
    uses []
{
    let clean_key = sanitize_log_text(key)
    if is_sensitive_key(clean_key) {
        return append_extra_field(entry, clean_key, json_quote("[REDACTED]"), true)
    }
    return append_extra_field(entry, clean_key, i64_to_str(value), false)
}

// Adds a boolean field. Sensitive keys are still redacted to "[REDACTED]".
pub fn log_add_bool(entry: LogEntry, key: str, value: bool) -> LogEntry
    uses []
{
    let clean_key = sanitize_log_text(key)
    if is_sensitive_key(clean_key) {
        return append_extra_field(entry, clean_key, json_quote("[REDACTED]"), true)
    }
    return append_extra_field(entry, clean_key, bool_to_json(value), false)
}

// Adds a string field using explicit policy flags from `cfg`.
pub fn log_add_str_with_config(cfg: LoggerConfig, entry: LogEntry, key: str, value: str) -> LogEntry
    uses []
{
    let mut clean_key = key
    if cfg.sanitize_controls {
        clean_key = sanitize_log_text(key)
    }
    if cfg.redact_sensitive && is_sensitive_key(clean_key) {
        return append_extra_field(entry, clean_key, json_quote("[REDACTED]"), true)
    }
    let mut final_val = value
    if cfg.sanitize_controls {
        final_val = sanitize_log_text(value)
    }
    return append_extra_field(entry, clean_key, json_quote(final_val), false)
}

// ── Formatting & emission ────────────────────────────────────────────────────

// Formats a LogEntry as a single-line JSON object.
pub fn format_entry_json(entry: LogEntry) -> str
    uses []
{
    let mut out = "{"
    out = str_concat(out, json_pair_raw("ts_ms", i64_to_str(entry.ts_ms)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("level", json_quote(level_code_name(entry.level))))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("service", json_quote(entry.service)))
    out = str_concat(out, ",")
    out = str_concat(out, json_pair_raw("msg", json_quote(entry.message)))
    if str_len(entry.extra_fields_json) > 0 {
        out = str_concat(out, ",")
        out = str_concat(out, entry.extra_fields_json)
    }
    return str_concat(out, "}")
}

// Formats `entry` as JSON if its severity meets `cfg.min_level`; otherwise returns "".
pub fn emit_log(cfg: LoggerConfig, entry: LogEntry) -> str
    uses []
{
    if !should_log_code(cfg.min_level, entry.level) {
        return ""
    }
    return format_entry_json(entry)
}

// Convenience helper for single-line formatted logs respecting `cfg.min_level`.
pub fn format_log(cfg: LoggerConfig, ts_ms: i64, level: LogLevel, message: str) -> str
    uses []
{
    let mut msg = message
    if !cfg.sanitize_controls {
        let entry = LogEntry {
            ts_ms: ts_ms,
            level: level_code(level),
            service: cfg.service,
            message: msg,
            extra_fields_json: "",
            field_count: 0,
            redacted_count: 0,
        }
        return emit_log(cfg, entry)
    }
    return emit_log(cfg, log_entry_new(ts_ms, level, cfg.service, msg))
}

pub fn log_debug(cfg: LoggerConfig, ts_ms: i64, message: str) -> str
    uses []
{
    return format_log(cfg, ts_ms, LogLevel.Debug, message)
}

pub fn log_info(cfg: LoggerConfig, ts_ms: i64, message: str) -> str
    uses []
{
    return format_log(cfg, ts_ms, LogLevel.Info, message)
}

pub fn log_warn(cfg: LoggerConfig, ts_ms: i64, message: str) -> str
    uses []
{
    return format_log(cfg, ts_ms, LogLevel.Warn, message)
}

pub fn log_error(cfg: LoggerConfig, ts_ms: i64, message: str) -> str
    uses []
{
    return format_log(cfg, ts_ms, LogLevel.Error, message)
}

pub fn log_fatal(cfg: LoggerConfig, ts_ms: i64, message: str) -> str
    uses []
{
    return format_log(cfg, ts_ms, LogLevel.Fatal, message)
}
