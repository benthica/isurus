mod email_header_guard

// Zero-capability (allow = [], no capabilities/FFI) CRLF-safe email header
// validator, single-address checker, and display-name sanitizer for Isurus.
//
// Features:
// - CRLF (\r, \n) and ASCII control/non-printable byte rejection across all
//   header names, header values, subjects, and email addresses
// - Header name token validation ([A-Za-z0-9-], length 1..=64) and
//   case-insensitive allowlist enforcement
// - RFC-bounded single email address validation (exact single '@', non-empty
//   local 1..=64 and domain <=253, total <=254, dot required in domain, valid
//   label chars/length/hyphens, alphabetic TLD >=2, no whitespace/quotes/angle
//   brackets/multi-recipient delimiters)
// - Safe display-name sanitizer (strips controls, quotes, angle brackets,
//   separators; collapses whitespace; trims; caps length at 78)
// - Fail-closed header line and mailbox formatters

pub struct HeaderCheckResult {
    ok: bool,
    name: str,
    reason: str,
}

pub struct EmailCheckResult {
    ok: bool,
    local: str,
    domain: str,
    reason: str,
}

// ── Constants ────────────────────────────────────────────────────────────────

pub fn max_header_name_len() -> i64
    uses []
{
    return 64
}

pub fn max_header_value_len() -> i64
    uses []
{
    return 998
}

pub fn max_subject_len() -> i64
    uses []
{
    return 255
}

pub fn max_email_len() -> i64
    uses []
{
    return 254
}

pub fn max_local_part_len() -> i64
    uses []
{
    return 64
}

pub fn max_domain_len() -> i64
    uses []
{
    return 253
}

pub fn max_label_len() -> i64
    uses []
{
    return 63
}

pub fn max_display_name_len() -> i64
    uses []
{
    return 78
}

// ── ASCII classification & case helpers ──────────────────────────────────────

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

// Converts ASCII uppercase A-Z to lowercase a-z; leaves other bytes unchanged.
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

// Maps printable ASCII (0x20..0x7E) to its code, or -1 otherwise.
fn ascii_printable_code(ch: str) -> i64
    uses []
{
    if str_eq(ch, " ") { return 32 }
    if str_eq(ch, "!") { return 33 }
    if str_eq(ch, "\"") { return 34 }
    if str_eq(ch, "#") { return 35 }
    if str_eq(ch, "$") { return 36 }
    if str_eq(ch, "%") { return 37 }
    if str_eq(ch, "&") { return 38 }
    if str_eq(ch, "'") { return 39 }
    if str_eq(ch, "(") { return 40 }
    if str_eq(ch, ")") { return 41 }
    if str_eq(ch, "*") { return 42 }
    if str_eq(ch, "+") { return 43 }
    if str_eq(ch, ",") { return 44 }
    if str_eq(ch, "-") { return 45 }
    if str_eq(ch, ".") { return 46 }
    if str_eq(ch, "/") { return 47 }
    if str_eq(ch, "0") { return 48 }
    if str_eq(ch, "1") { return 49 }
    if str_eq(ch, "2") { return 50 }
    if str_eq(ch, "3") { return 51 }
    if str_eq(ch, "4") { return 52 }
    if str_eq(ch, "5") { return 53 }
    if str_eq(ch, "6") { return 54 }
    if str_eq(ch, "7") { return 55 }
    if str_eq(ch, "8") { return 56 }
    if str_eq(ch, "9") { return 57 }
    if str_eq(ch, ":") { return 58 }
    if str_eq(ch, ";") { return 59 }
    if str_eq(ch, "<") { return 60 }
    if str_eq(ch, "=") { return 61 }
    if str_eq(ch, ">") { return 62 }
    if str_eq(ch, "?") { return 63 }
    if str_eq(ch, "@") { return 64 }
    if str_eq(ch, "A") { return 65 }
    if str_eq(ch, "B") { return 66 }
    if str_eq(ch, "C") { return 67 }
    if str_eq(ch, "D") { return 68 }
    if str_eq(ch, "E") { return 69 }
    if str_eq(ch, "F") { return 70 }
    if str_eq(ch, "G") { return 71 }
    if str_eq(ch, "H") { return 72 }
    if str_eq(ch, "I") { return 73 }
    if str_eq(ch, "J") { return 74 }
    if str_eq(ch, "K") { return 75 }
    if str_eq(ch, "L") { return 76 }
    if str_eq(ch, "M") { return 77 }
    if str_eq(ch, "N") { return 78 }
    if str_eq(ch, "O") { return 79 }
    if str_eq(ch, "P") { return 80 }
    if str_eq(ch, "Q") { return 81 }
    if str_eq(ch, "R") { return 82 }
    if str_eq(ch, "S") { return 83 }
    if str_eq(ch, "T") { return 84 }
    if str_eq(ch, "U") { return 85 }
    if str_eq(ch, "V") { return 86 }
    if str_eq(ch, "W") { return 87 }
    if str_eq(ch, "X") { return 88 }
    if str_eq(ch, "Y") { return 89 }
    if str_eq(ch, "Z") { return 90 }
    if str_eq(ch, "[") { return 91 }
    if str_eq(ch, "\\") { return 92 }
    if str_eq(ch, "]") { return 93 }
    if str_eq(ch, "^") { return 94 }
    if str_eq(ch, "_") { return 95 }
    if str_eq(ch, "`") { return 96 }
    if str_eq(ch, "a") { return 97 }
    if str_eq(ch, "b") { return 98 }
    if str_eq(ch, "c") { return 99 }
    if str_eq(ch, "d") { return 100 }
    if str_eq(ch, "e") { return 101 }
    if str_eq(ch, "f") { return 102 }
    if str_eq(ch, "g") { return 103 }
    if str_eq(ch, "h") { return 104 }
    if str_eq(ch, "i") { return 105 }
    if str_eq(ch, "j") { return 106 }
    if str_eq(ch, "k") { return 107 }
    if str_eq(ch, "l") { return 108 }
    if str_eq(ch, "m") { return 109 }
    if str_eq(ch, "n") { return 110 }
    if str_eq(ch, "o") { return 111 }
    if str_eq(ch, "p") { return 112 }
    if str_eq(ch, "q") { return 113 }
    if str_eq(ch, "r") { return 114 }
    if str_eq(ch, "s") { return 115 }
    if str_eq(ch, "t") { return 116 }
    if str_eq(ch, "u") { return 117 }
    if str_eq(ch, "v") { return 118 }
    if str_eq(ch, "w") { return 119 }
    if str_eq(ch, "x") { return 120 }
    if str_eq(ch, "y") { return 121 }
    if str_eq(ch, "z") { return 122 }
    if str_eq(ch, "{") { return 123 }
    if str_eq(ch, "|") { return 124 }
    if str_eq(ch, "}") { return 125 }
    if str_eq(ch, "~") { return 126 }
    return -1
}

fn is_printable_ascii(ch: str) -> bool
    uses []
{
    return ascii_printable_code(ch) >= 32
}

fn is_ascii_alpha(ch: str) -> bool
    uses []
{
    let c = ascii_printable_code(ch)
    return (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    let c = ascii_printable_code(ch)
    return c >= 48 && c <= 57
}

fn is_ascii_alnum(ch: str) -> bool
    uses []
{
    return is_ascii_alpha(ch) || is_ascii_digit(ch)
}

fn is_header_token_char(ch: str) -> bool
    uses []
{
    return is_ascii_alnum(ch) || str_eq(ch, "-")
}

fn is_local_part_char(ch: str) -> bool
    uses []
{
    if is_ascii_alnum(ch) { return true }
    if str_eq(ch, ".") { return true }
    if str_eq(ch, "_") { return true }
    if str_eq(ch, "%") { return true }
    if str_eq(ch, "+") { return true }
    if str_eq(ch, "-") { return true }
    return false
}

fn is_domain_label_char(ch: str) -> bool
    uses []
{
    return is_ascii_alnum(ch) || str_eq(ch, "-")
}

// ── CRLF & control character checks ──────────────────────────────────────────

// Returns true if `s` contains CR (\r) or LF (\n).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `s` contains any byte outside printable ASCII (0x20..0x7E),
// including CR, LF, NUL, TAB, C0 controls, DEL, and non-ASCII bytes.
pub fn has_control_chars(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !is_printable_ascii(ch) {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns "" when clean, "crlf_rejected" on CR/LF, or "control_char" otherwise.
fn check_controls(s: str) -> str
    uses []
{
    if has_crlf(s) {
        return "crlf_rejected"
    }
    if has_control_chars(s) {
        return "control_char"
    }
    return ""
}

// ── Header name token & allowlist validation ─────────────────────────────────

fn make_header_result(ok: bool, name: str, reason: str) -> HeaderCheckResult
    uses []
{
    return HeaderCheckResult {
        ok: ok,
        name: name,
        reason: reason,
    }
}

// Returns true iff `name` is a non-empty [A-Za-z0-9-] token within max_header_name_len()
// and does not start or end with '-'.
pub fn is_valid_header_token(name: str) -> bool
    uses []
{
    let n = str_len(name)
    if n == 0 || n > max_header_name_len() {
        return false
    }
    if str_len(check_controls(name)) > 0 {
        return false
    }
    let first = str_slice(name, 0, 1)
    let last = str_slice(name, n - 1, n)
    if str_eq(first, "-") || str_eq(last, "-") {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(name, i, i + 1)
        if !is_header_token_char(ch) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true iff `name` (case-insensitive) is in the safe email header allowlist.
pub fn is_allowed_header_name(name: str) -> bool
    uses []
{
    if !is_valid_header_token(name) {
        return false
    }
    let norm = to_lower_ascii(name)
    if str_eq(norm, "from") { return true }
    if str_eq(norm, "to") { return true }
    if str_eq(norm, "cc") { return true }
    if str_eq(norm, "bcc") { return true }
    if str_eq(norm, "reply-to") { return true }
    if str_eq(norm, "subject") { return true }
    if str_eq(norm, "date") { return true }
    if str_eq(norm, "message-id") { return true }
    if str_eq(norm, "in-reply-to") { return true }
    if str_eq(norm, "references") { return true }
    if str_eq(norm, "mime-version") { return true }
    if str_eq(norm, "content-type") { return true }
    if str_eq(norm, "content-transfer-encoding") { return true }
    if str_eq(norm, "list-unsubscribe") { return true }
    if str_eq(norm, "list-unsubscribe-post") { return true }
    if str_eq(norm, "auto-submitted") { return true }
    if str_eq(norm, "precedence") { return true }
    if str_eq(norm, "x-mailer") { return true }
    if str_eq(norm, "x-correlation-id") { return true }
    if str_eq(norm, "x-request-id") { return true }
    if str_eq(norm, "x-entity-ref-id") { return true }
    return false
}

// Validates a header name against CRLF/controls, token syntax, and the allowlist.
pub fn validate_header_name(name: str) -> HeaderCheckResult
    uses []
{
    let ctl = check_controls(name)
    if str_len(ctl) > 0 {
        return make_header_result(false, "", ctl)
    }
    let n = str_len(name)
    if n == 0 {
        return make_header_result(false, "", "empty_header_name")
    }
    if n > max_header_name_len() {
        return make_header_result(false, "", "header_name_too_long")
    }
    if !is_valid_header_token(name) {
        return make_header_result(false, "", "invalid_header_token")
    }
    if !is_allowed_header_name(name) {
        return make_header_result(false, to_lower_ascii(name), "header_not_allowed")
    }
    return make_header_result(true, to_lower_ascii(name), "ok")
}

// Validates a header name and value pair. Rejects CRLF, control bytes, empty
// values, disallowed header names, and values exceeding 998 chars.
pub fn validate_header_value(name: str, value: str) -> HeaderCheckResult
    uses []
{
    let name_res = validate_header_name(name)
    if !name_res.ok {
        return name_res
    }
    let ctl = check_controls(value)
    if str_len(ctl) > 0 {
        return make_header_result(false, name_res.name, ctl)
    }
    if str_len(value) > max_header_value_len() {
        return make_header_result(false, name_res.name, "header_value_too_long")
    }
    let trimmed = str_trim(value)
    if str_len(trimmed) == 0 {
        return make_header_result(false, name_res.name, "empty_header_value")
    }
    return make_header_result(true, name_res.name, "ok")
}

// Validates an email Subject value with CRLF/control rejection and length cap.
pub fn validate_subject(subject: str) -> HeaderCheckResult
    uses []
{
    let ctl = check_controls(subject)
    if str_len(ctl) > 0 {
        return make_header_result(false, "subject", ctl)
    }
    if str_len(subject) > max_subject_len() {
        return make_header_result(false, "subject", "subject_too_long")
    }
    if str_len(str_trim(subject)) == 0 {
        return make_header_result(false, "subject", "empty_subject")
    }
    return make_header_result(true, "subject", "ok")
}

// Formats `"Name: value"` if both name and value pass validation; returns `""` otherwise.
pub fn format_header_line(name: str, value: str) -> str
    uses []
{
    let res = validate_header_value(name, value)
    if !res.ok {
        return ""
    }
    return str_concat(str_concat(name, ": "), str_trim(value))
}

// ── Single email address validation ──────────────────────────────────────────

fn make_email_result(ok: bool, local: str, domain: str, reason: str) -> EmailCheckResult
    uses []
{
    return EmailCheckResult {
        ok: ok,
        local: local,
        domain: domain,
        reason: reason,
    }
}

fn has_forbidden_email_delim(raw: str) -> bool
    uses []
{
    if str_contains(raw, " ") { return true }
    if str_contains(raw, "\"") { return true }
    if str_contains(raw, "'") { return true }
    if str_contains(raw, "<") { return true }
    if str_contains(raw, ">") { return true }
    if str_contains(raw, ",") { return true }
    if str_contains(raw, ";") { return true }
    if str_contains(raw, ":") { return true }
    if str_contains(raw, "\\") { return true }
    return false
}

// Validates a domain name label-by-label. Returns "" if valid, or error code.
fn check_domain_labels(domain: str) -> str
    uses []
{
    let dlen = str_len(domain)
    if dlen == 0 {
        return "empty_domain"
    }
    if dlen > max_domain_len() {
        return "domain_too_long"
    }
    if !str_contains(domain, ".") {
        return "domain_missing_dot"
    }
    let mut dot_count = 0
    let mut label_len = 0
    let mut label_start = 0
    let mut i = 0
    while i < dlen {
        let ch = str_slice(domain, i, i + 1)
        if str_eq(ch, ".") {
            if label_len == 0 {
                return "empty_domain_label"
            }
            if label_len > max_label_len() {
                return "domain_label_too_long"
            }
            let first = str_slice(domain, label_start, label_start + 1)
            let last = str_slice(domain, i - 1, i)
            if str_eq(first, "-") || str_eq(last, "-") {
                return "invalid_domain_hyphen"
            }
            dot_count = dot_count + 1
            label_len = 0
            label_start = i + 1
        } else {
            if !is_domain_label_char(ch) {
                return "invalid_domain_char"
            }
            label_len = label_len + 1
        }
        i = i + 1
    }
    // Check final label (TLD)
    if label_len == 0 {
        return "empty_domain_label"
    }
    if label_len > max_label_len() {
        return "domain_label_too_long"
    }
    if dot_count == 0 {
        return "domain_missing_dot"
    }
    if label_len < 2 {
        return "invalid_tld"
    }
    let mut j = label_start
    while j < dlen {
        let tch = str_slice(domain, j, j + 1)
        if !is_ascii_alpha(tch) {
            return "invalid_tld"
        }
        j = j + 1
    }
    return ""
}

// Validates a single email address strictly:
// - No CRLF or ASCII control/non-printable bytes
// - Total length 3..=254
// - No whitespace, quotes, angle brackets, commas, semicolons, colons, backslashes
// - Exactly one '@'
// - Non-empty local part (1..=64), [A-Za-z0-9._%+-], no leading/trailing '.', no '..'
// - Non-empty domain (<=253), must contain '.', valid labels (1..=63, [A-Za-z0-9-],
//   no leading/trailing '-'), alphabetic TLD length >= 2
pub fn validate_email_address(raw: str) -> EmailCheckResult
    uses []
{
    let ctl = check_controls(raw)
    if str_len(ctl) > 0 {
        return make_email_result(false, "", "", ctl)
    }
    let n = str_len(raw)
    if n == 0 {
        return make_email_result(false, "", "", "empty_address")
    }
    if n > max_email_len() {
        return make_email_result(false, "", "", "address_too_long")
    }
    if has_forbidden_email_delim(raw) {
        return make_email_result(false, "", "", "forbidden_char")
    }

    // Find '@' and ensure there is exactly one.
    let mut at_index = -1
    let mut at_count = 0
    let mut i = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        if str_eq(ch, "@") {
            at_count = at_count + 1
            at_index = i
        }
        i = i + 1
    }
    if at_count == 0 {
        return make_email_result(false, "", "", "missing_at")
    }
    if at_count > 1 {
        return make_email_result(false, "", "", "multiple_at")
    }

    let local = str_slice(raw, 0, at_index)
    let domain = str_slice(raw, at_index + 1, n)

    let llen = str_len(local)
    if llen == 0 {
        return make_email_result(false, "", domain, "empty_local")
    }
    if llen > max_local_part_len() {
        return make_email_result(false, "", domain, "local_too_long")
    }
    if str_eq(str_slice(local, 0, 1), ".") || str_eq(str_slice(local, llen - 1, llen), ".") {
        return make_email_result(false, local, domain, "invalid_local_dot")
    }
    if str_contains(local, "..") {
        return make_email_result(false, local, domain, "invalid_local_dot")
    }
    let mut k = 0
    while k < llen {
        let lch = str_slice(local, k, k + 1)
        if !is_local_part_char(lch) {
            return make_email_result(false, local, domain, "invalid_local_char")
        }
        k = k + 1
    }

    let dom_err = check_domain_labels(domain)
    if str_len(dom_err) > 0 {
        return make_email_result(false, local, domain, dom_err)
    }

    return make_email_result(true, local, to_lower_ascii(domain), "ok")
}

// Convenience boolean wrapper over validate_email_address.
pub fn is_valid_email_address(raw: str) -> bool
    uses []
{
    let res = validate_email_address(raw)
    return res.ok
}

// ── Safe display-name sanitizer ──────────────────────────────────────────────

fn is_forbidden_display_char(ch: str) -> bool
    uses []
{
    if str_eq(ch, "\"") { return true }
    if str_eq(ch, "<") { return true }
    if str_eq(ch, ">") { return true }
    if str_eq(ch, "\\") { return true }
    if str_eq(ch, ",") { return true }
    if str_eq(ch, ";") { return true }
    if str_eq(ch, ":") { return true }
    return false
}

// Sanitizes a display name for safe use in From/To/Cc headers:
// - Removes CR, LF, and all non-printable/control bytes
// - Removes quotes, angle brackets, backslashes, commas, semicolons, colons
// - Collapses repeated whitespace to a single ASCII space and trims edges
// - Caps output length to max_display_name_len() (78)
pub fn sanitize_display_name(raw: str) -> str
    uses []
{
    let n = str_len(raw)
    let mut out = ""
    let mut out_len = 0
    let mut last_was_space = true
    let mut i = 0
    while i < n {
        let ch = str_slice(raw, i, i + 1)
        if str_eq(ch, " ") || str_eq(ch, "\t") || str_eq(ch, "\r") || str_eq(ch, "\n") {
            if !last_was_space && out_len < max_display_name_len() {
                out = str_concat(out, " ")
                out_len = out_len + 1
                last_was_space = true
            }
        } else if is_printable_ascii(ch) && !is_forbidden_display_char(ch) {
            if out_len < max_display_name_len() {
                out = str_concat(out, ch)
                out_len = out_len + 1
                last_was_space = false
            }
        }
        i = i + 1
    }
    return str_trim(out)
}

// Formats a safe single mailbox header value from an optional display name and address.
// Returns "" if the address fails single-address validation (fail closed).
pub fn format_mailbox(display_name: str, address: str) -> str
    uses []
{
    let email_res = validate_email_address(address)
    if !email_res.ok {
        return ""
    }
    let clean_name = sanitize_display_name(display_name)
    let normalized_addr = str_concat(str_concat(email_res.local, "@"), email_res.domain)
    if str_len(clean_name) == 0 {
        return normalized_addr
    }
    return str_concat(str_concat(str_concat(clean_name, " <"), normalized_addr), ">")
}
