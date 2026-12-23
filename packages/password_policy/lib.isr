mod password_policy

// Zero-capability (`allow = []`) NIST SP 800-63B-aligned password policy
// validator. Pure deterministic policy evaluation — no I/O, network, hashing,
// or ambient state.
//
// Enforces:
// - Configurable inclusive length bounds (default 12..=128)
// - CRLF (`\r`, `\n`) and ASCII control character (`0x01..=0x1F`, `0x7F`) rejection
// - Case-insensitive check against a built-in common weak passwords list
// - Case-insensitive rejection when password contains username or email local-part
//   (for identifiers with trimmed length >= 3)
// - Rejection of passwords consisting of a single repeated character
// - Strength tier classification: "Reject", "Fair", or "Strong"

// Policy configuration for password validation and strength tiering.
pub struct PasswordPolicy {
    min_len: i64,
    max_len: i64,
    reject_username: bool,
    reject_common: bool,
    reject_repeated: bool,
    strong_min_len: i64,
}

// Optional user context used to prevent passwords containing personal identifiers.
pub struct PasswordContext {
    username: str,
    email: str,
}

// Validation result with fail-closed error code and strength tier classification.
pub struct PasswordDecision {
    allowed: bool,
    err: str,
    tier: str,
    score: i64,
    length: i64,
}

fn decision_reject(code: str, length: i64) -> PasswordDecision
    uses []
{
    return PasswordDecision {
        allowed: false,
        err: code,
        tier: "Reject",
        score: 0,
        length: length,
    }
}

fn decision_allow(tier: str, score: i64, length: i64) -> PasswordDecision
    uses []
{
    return PasswordDecision {
        allowed: true,
        err: "",
        tier: tier,
        score: score,
        length: length,
    }
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Creates a new PasswordPolicy with explicit configuration.
pub fn password_policy_new(
    min_len: i64,
    max_len: i64,
    reject_username: bool,
    reject_common: bool,
    reject_repeated: bool,
    strong_min_len: i64,
) -> PasswordPolicy
    uses []
{
    return PasswordPolicy {
        min_len: min_len,
        max_len: max_len,
        reject_username: reject_username,
        reject_common: reject_common,
        reject_repeated: reject_repeated,
        strong_min_len: strong_min_len,
    }
}

// Creates the default NIST SP 800-63B-aligned policy:
// length 12..=128, all protections enabled, strong_min_len = 16.
pub fn policy_default() -> PasswordPolicy
    uses []
{
    return password_policy_new(12, 128, true, true, true, 16)
}

// Creates a PasswordContext with username and email strings.
pub fn context_new(username: str, email: str) -> PasswordContext
    uses []
{
    return PasswordContext {
        username: username,
        email: email,
    }
}

// Returns an empty PasswordContext with no user identifiers.
pub fn context_empty() -> PasswordContext
    uses []
{
    return PasswordContext {
        username: "",
        email: "",
    }
}

// ── ASCII helpers ─────────────────────────────────────────────────────────────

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

fn ascii_lower(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        out = str_concat(out, ascii_char_lower(str_slice(s, i, i + 1)))
        i = i + 1
    }
    return out
}

fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_ascii_upper(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

// Case-insensitive ASCII substring check. Returns false for empty needle.
pub fn contains_ascii_ci(haystack: str, needle: str) -> bool
    uses []
{
    if str_len(needle) == 0 {
        return false
    }
    let h = ascii_lower(haystack)
    let n = ascii_lower(needle)
    return str_contains(h, n)
}

// ── Character & control guards ────────────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

// Returns true if `s` contains any ASCII control character (0x01..=0x1F or 0x7F),
// including CR, LF, tab, ESC, and DEL. (Embedded NUL 0x00 is rejected by the lexer/runtime.)
pub fn has_control_char(s: str) -> bool
    uses []
{
    if str_contains(s, "\x01") { return true }
    if str_contains(s, "\x02") { return true }
    if str_contains(s, "\x03") { return true }
    if str_contains(s, "\x04") { return true }
    if str_contains(s, "\x05") { return true }
    if str_contains(s, "\x06") { return true }
    if str_contains(s, "\x07") { return true }
    if str_contains(s, "\x08") { return true }
    if str_contains(s, "\t") { return true }
    if str_contains(s, "\n") { return true }
    if str_contains(s, "\x0b") { return true }
    if str_contains(s, "\x0c") { return true }
    if str_contains(s, "\r") { return true }
    if str_contains(s, "\x0e") { return true }
    if str_contains(s, "\x0f") { return true }
    if str_contains(s, "\x10") { return true }
    if str_contains(s, "\x11") { return true }
    if str_contains(s, "\x12") { return true }
    if str_contains(s, "\x13") { return true }
    if str_contains(s, "\x14") { return true }
    if str_contains(s, "\x15") { return true }
    if str_contains(s, "\x16") { return true }
    if str_contains(s, "\x17") { return true }
    if str_contains(s, "\x18") { return true }
    if str_contains(s, "\x19") { return true }
    if str_contains(s, "\x1a") { return true }
    if str_contains(s, "\x1b") { return true }
    if str_contains(s, "\x1c") { return true }
    if str_contains(s, "\x1d") { return true }
    if str_contains(s, "\x1e") { return true }
    if str_contains(s, "\x1f") { return true }
    if str_contains(s, "\x7f") { return true }
    return false
}

// ── Pattern & dictionary checks ───────────────────────────────────────────────

// Returns true if `s` has length >= 2 and every byte equals the first byte.
pub fn is_all_repeated_char(s: str) -> bool
    uses []
{
    let n = str_len(s)
    if n < 2 {
        return false
    }
    let first = str_slice(s, 0, 1)
    let mut i = 1
    while i < n {
        if !str_eq(str_slice(s, i, i + 1), first) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true if `password` matches the built-in common weak passwords list
// (ASCII case-insensitive exact match).
pub fn is_common_password(password: str) -> bool
    uses []
{
    let p = ascii_lower(password)
    if str_eq(p, "password") { return true }
    if str_eq(p, "password1") { return true }
    if str_eq(p, "password123") { return true }
    if str_eq(p, "password1234") { return true }
    if str_eq(p, "password12345") { return true }
    if str_eq(p, "password!123") { return true }
    if str_eq(p, "passwordpassword") { return true }
    if str_eq(p, "passw0rd") { return true }
    if str_eq(p, "passw0rd1234") { return true }
    if str_eq(p, "p@ssw0rd") { return true }
    if str_eq(p, "p@ssword1234") { return true }
    if str_eq(p, "123456") { return true }
    if str_eq(p, "12345678") { return true }
    if str_eq(p, "123456789") { return true }
    if str_eq(p, "1234567890") { return true }
    if str_eq(p, "123456789012") { return true }
    if str_eq(p, "123456123456") { return true }
    if str_eq(p, "1q2w3e4r5t6y") { return true }
    if str_eq(p, "qwerty") { return true }
    if str_eq(p, "qwerty123") { return true }
    if str_eq(p, "qwerty123456") { return true }
    if str_eq(p, "qwertyuiop") { return true }
    if str_eq(p, "qwertyuiop12") { return true }
    if str_eq(p, "asdfghjkl") { return true }
    if str_eq(p, "asdfghjkl123") { return true }
    if str_eq(p, "zxcvbnm12345") { return true }
    if str_eq(p, "zaq12wsx") { return true }
    if str_eq(p, "letmein") { return true }
    if str_eq(p, "letmein12345") { return true }
    if str_eq(p, "welcome") { return true }
    if str_eq(p, "welcome12345") { return true }
    if str_eq(p, "admin") { return true }
    if str_eq(p, "admin123") { return true }
    if str_eq(p, "admin1234567") { return true }
    if str_eq(p, "administrator") { return true }
    if str_eq(p, "iloveyou") { return true }
    if str_eq(p, "iloveyou1234") { return true }
    if str_eq(p, "changeme") { return true }
    if str_eq(p, "changeme1234") { return true }
    if str_eq(p, "trustno1") { return true }
    if str_eq(p, "superman1234") { return true }
    if str_eq(p, "monkey123456") { return true }
    if str_eq(p, "dragon123456") { return true }
    if str_eq(p, "sunshine1234") { return true }
    if str_eq(p, "princess1234") { return true }
    if str_eq(p, "football1234") { return true }
    if str_eq(p, "baseball1234") { return true }
    if str_eq(p, "secret123456") { return true }
    if str_eq(p, "master123456") { return true }
    if str_eq(p, "shadow123456") { return true }
    if str_eq(p, "abc123abc123") { return true }
    if str_eq(p, "correcthorse") { return true }
    return false
}

// Extracts the local-part of an email address (substring before the first `@`).
// Returns "" if there is no `@` or if the local-part is empty.
pub fn email_local_part(email: str) -> str
    uses []
{
    let n = str_len(email)
    let mut i = 0
    while i < n {
        if str_eq(str_slice(email, i, i + 1), "@") {
            if i == 0 {
                return ""
            }
            return str_slice(email, 0, i)
        }
        i = i + 1
    }
    return ""
}

// ── Strength scoring ──────────────────────────────────────────────────────────

// Counts how many of the 4 character classes appear in `s`:
// ASCII lowercase, ASCII uppercase, ASCII digit, and other (symbols/spaces/non-ASCII).
pub fn char_class_count(s: str) -> i64
    uses []
{
    let mut has_lower = false
    let mut has_upper = false
    let mut has_digit = false
    let mut has_other = false
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if is_ascii_lower(ch) {
            has_lower = true
        } else if is_ascii_upper(ch) {
            has_upper = true
        } else if is_ascii_digit(ch) {
            has_digit = true
        } else {
            has_other = true
        }
        i = i + 1
    }
    let mut total = 0
    if has_lower { total = total + 1 }
    if has_upper { total = total + 1 }
    if has_digit { total = total + 1 }
    if has_other { total = total + 1 }
    return total
}

// Counts distinct single-byte characters in `s`.
pub fn unique_char_count(s: str) -> i64
    uses []
{
    let mut seen = ""
    let mut count = 0
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if !str_contains(seen, ch) {
            seen = str_concat(seen, ch)
            count = count + 1
        }
        i = i + 1
    }
    return count
}

fn compute_score(password: str, policy: PasswordPolicy) -> i64
    uses []
{
    let n = str_len(password)
    let mut score = 0
    if n >= policy.min_len {
        score = score + 1
    }
    if n >= policy.strong_min_len {
        score = score + 1
    }
    if char_class_count(password) >= 3 {
        score = score + 1
    }
    if unique_char_count(password) >= 8 {
        score = score + 1
    }
    return score
}

// ── Full policy validation ────────────────────────────────────────────────────

// Validates `password` against `policy` and `ctx` in strict fail-closed order:
// 1. Policy bounds validity (`min_len >= 1` and `max_len >= min_len`)
// 2. CRLF rejection (`\r`, `\n`) across password, username, and email
// 3. ASCII control char rejection (`0x01..=0x1F`, `0x7F`) across all inputs
// 4. Empty / min_len / max_len checks
// 5. All-repeated single-character check (when `policy.reject_repeated`)
// 6. Common weak password list check (when `policy.reject_common`)
// 7. Username and email local-part containment check (when `policy.reject_username`,
//    for trimmed identifiers of length >= 3)
// 8. Strength tier classification: "Strong" (score >= 3), "Fair" (score < 3),
//    or "Reject" (on any failure).
pub fn validate_password(
    password: str,
    ctx: PasswordContext,
    policy: PasswordPolicy,
) -> PasswordDecision
    uses []
{
    let n = str_len(password)
    if policy.min_len < 1 || policy.max_len < policy.min_len {
        return decision_reject("invalid_policy_bounds", n)
    }
    if has_crlf(password) || has_crlf(ctx.username) || has_crlf(ctx.email) {
        return decision_reject("crlf_detected", n)
    }
    if has_control_char(password) || has_control_char(ctx.username) || has_control_char(ctx.email) {
        return decision_reject("control_char_detected", n)
    }
    if n == 0 {
        return decision_reject("empty_password", n)
    }
    if n < policy.min_len {
        return decision_reject("password_too_short", n)
    }
    if n > policy.max_len {
        return decision_reject("password_too_long", n)
    }
    if policy.reject_repeated && is_all_repeated_char(password) {
        return decision_reject("all_repeated_char", n)
    }
    if policy.reject_common && is_common_password(password) {
        return decision_reject("common_weak_password", n)
    }
    if policy.reject_username {
        let user = str_trim(ctx.username)
        if str_len(user) >= 3 && contains_ascii_ci(password, user) {
            return decision_reject("contains_username", n)
        }
        let local = str_trim(email_local_part(ctx.email))
        if str_len(local) >= 3 && contains_ascii_ci(password, local) {
            return decision_reject("contains_email_local_part", n)
        }
    }
    let score = compute_score(password, policy)
    if score >= 3 {
        return decision_allow("Strong", score, n)
    }
    return decision_allow("Fair", score, n)
}

// Validates `password` using `policy_default()` (12..=128, all checks enabled).
pub fn validate_password_default(password: str, ctx: PasswordContext) -> PasswordDecision
    uses []
{
    return validate_password(password, ctx, policy_default())
}

// Convenience predicate returning true iff `validate_password` allows.
pub fn is_password_allowed(
    password: str,
    ctx: PasswordContext,
    policy: PasswordPolicy,
) -> bool
    uses []
{
    return validate_password(password, ctx, policy).allowed
}

// Returns the strength tier ("Reject", "Fair", or "Strong") for `password`.
pub fn classify_tier(
    password: str,
    ctx: PasswordContext,
    policy: PasswordPolicy,
) -> str
    uses []
{
    return validate_password(password, ctx, policy).tier
}
