mod db_retry

// Pure 0-cap database error classifier, bounded exponential backoff with
// deterministic jitter, retry decision policy, and idempotency key validator.
// All functions are pure (uses [], allow = []).

pub enum DbErrorClass {
    TransientSerialization,
    TransientDeadlock,
    TransientConnection,
    TransientLock,
    FatalSyntax,
    FatalConstraint,
    FatalUnknown,
}

pub struct RetryPolicy {
    max_attempts: i64,
    base_delay_ms: i64,
    max_delay_ms: i64,
    jitter_pct: i64,
    require_idempotency: bool,
}

pub struct RetryDecision {
    should_retry: bool,
    delay_ms: i64,
    attempt: i64,
    next_attempt: i64,
    error_class: str,
    reason: str,
}

pub struct KeyValidation {
    valid: bool,
    reason: str,
}

fn is_ascii_digit(ch: str) -> bool {
    return str_eq(ch, "0") || str_eq(ch, "1") || str_eq(ch, "2") || str_eq(ch, "3")
        || str_eq(ch, "4") || str_eq(ch, "5") || str_eq(ch, "6") || str_eq(ch, "7")
        || str_eq(ch, "8") || str_eq(ch, "9")
}

fn is_ascii_lower(ch: str) -> bool {
    return str_eq(ch, "a") || str_eq(ch, "b") || str_eq(ch, "c") || str_eq(ch, "d")
        || str_eq(ch, "e") || str_eq(ch, "f") || str_eq(ch, "g") || str_eq(ch, "h")
        || str_eq(ch, "i") || str_eq(ch, "j") || str_eq(ch, "k") || str_eq(ch, "l")
        || str_eq(ch, "m") || str_eq(ch, "n") || str_eq(ch, "o") || str_eq(ch, "p")
        || str_eq(ch, "q") || str_eq(ch, "r") || str_eq(ch, "s") || str_eq(ch, "t")
        || str_eq(ch, "u") || str_eq(ch, "v") || str_eq(ch, "w") || str_eq(ch, "x")
        || str_eq(ch, "y") || str_eq(ch, "z")
}

fn is_ascii_upper(ch: str) -> bool {
    return str_eq(ch, "A") || str_eq(ch, "B") || str_eq(ch, "C") || str_eq(ch, "D")
        || str_eq(ch, "E") || str_eq(ch, "F") || str_eq(ch, "G") || str_eq(ch, "H")
        || str_eq(ch, "I") || str_eq(ch, "J") || str_eq(ch, "K") || str_eq(ch, "L")
        || str_eq(ch, "M") || str_eq(ch, "N") || str_eq(ch, "O") || str_eq(ch, "P")
        || str_eq(ch, "Q") || str_eq(ch, "R") || str_eq(ch, "S") || str_eq(ch, "T")
        || str_eq(ch, "U") || str_eq(ch, "V") || str_eq(ch, "W") || str_eq(ch, "X")
        || str_eq(ch, "Y") || str_eq(ch, "Z")
}

fn ascii_char_upper(ch: str) -> str {
    if str_eq(ch, "a") { return "A" }
    if str_eq(ch, "b") { return "B" }
    if str_eq(ch, "c") { return "C" }
    if str_eq(ch, "d") { return "D" }
    if str_eq(ch, "e") { return "E" }
    if str_eq(ch, "f") { return "F" }
    if str_eq(ch, "g") { return "G" }
    if str_eq(ch, "h") { return "H" }
    if str_eq(ch, "i") { return "I" }
    if str_eq(ch, "j") { return "J" }
    if str_eq(ch, "k") { return "K" }
    if str_eq(ch, "l") { return "L" }
    if str_eq(ch, "m") { return "M" }
    if str_eq(ch, "n") { return "N" }
    if str_eq(ch, "o") { return "O" }
    if str_eq(ch, "p") { return "P" }
    if str_eq(ch, "q") { return "Q" }
    if str_eq(ch, "r") { return "R" }
    if str_eq(ch, "s") { return "S" }
    if str_eq(ch, "t") { return "T" }
    if str_eq(ch, "u") { return "U" }
    if str_eq(ch, "v") { return "V" }
    if str_eq(ch, "w") { return "W" }
    if str_eq(ch, "x") { return "X" }
    if str_eq(ch, "y") { return "Y" }
    if str_eq(ch, "z") { return "Z" }
    return ch
}

fn str_eq_ci(a: str, b: str) -> bool {
    let la = str_len(a)
    let lb = str_len(b)
    if la != lb {
        return false
    }
    let mut i = 0
    while i < la {
        let ca = ascii_char_upper(str_slice(a, i, i + 1))
        let cb = ascii_char_upper(str_slice(b, i, i + 1))
        if !str_eq(ca, cb) {
            return false
        }
        i = i + 1
    }
    return true
}

fn str_starts_with_ci(s: str, prefix: str) -> bool {
    let ls = str_len(s)
    let lp = str_len(prefix)
    if ls < lp {
        return false
    }
    let mut i = 0
    while i < lp {
        let cs = ascii_char_upper(str_slice(s, i, i + 1))
        let cp = ascii_char_upper(str_slice(prefix, i, i + 1))
        if !str_eq(cs, cp) {
            return false
        }
        i = i + 1
    }
    return true
}

fn is_sqlstate_alnum(ch: str) -> bool {
    return is_ascii_digit(ch) || is_ascii_upper(ch) || is_ascii_lower(ch)
}

fn is_valid_sqlstate_shape(code: str) -> bool {
    if str_len(code) != 5 {
        return false
    }
    let mut i = 0
    while i < 5 {
        if !is_sqlstate_alnum(str_slice(code, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Classifies a PostgreSQL SQLSTATE code or SQLite error code/name into a
// structured DbErrorClass. Unknown codes fail closed as FatalUnknown.
pub fn classify_sqlstate(code: str) -> DbErrorClass {
    let trimmed = str_trim(code)
    if str_len(trimmed) == 0 {
        return DbErrorClass.FatalUnknown
    }

    // Transient SQLSTATE codes (case-insensitive for alphanumeric SQLSTATE).
    if str_eq_ci(trimmed, "40001") {
        return DbErrorClass.TransientSerialization
    }
    if str_eq_ci(trimmed, "40P01") {
        return DbErrorClass.TransientDeadlock
    }
    if str_eq_ci(trimmed, "08000")
        || str_eq_ci(trimmed, "08001")
        || str_eq_ci(trimmed, "08003")
        || str_eq_ci(trimmed, "08004")
        || str_eq_ci(trimmed, "08006")
        || str_eq_ci(trimmed, "08007")
        || str_eq_ci(trimmed, "08P01") {
        return DbErrorClass.TransientConnection
    }
    if str_eq_ci(trimmed, "55P03") {
        return DbErrorClass.TransientLock
    }

    // Transient SQLite primary and extended error names/codes.
    if str_eq_ci(trimmed, "BUSY")
        || str_eq_ci(trimmed, "LOCKED")
        || str_eq_ci(trimmed, "SQLITE_BUSY")
        || str_eq_ci(trimmed, "SQLITE_LOCKED")
        || str_starts_with_ci(trimmed, "SQLITE_BUSY_")
        || str_starts_with_ci(trimmed, "SQLITE_LOCKED_")
        || str_eq(trimmed, "5")
        || str_eq(trimmed, "6") {
        return DbErrorClass.TransientLock
    }

    // Fatal integrity constraint violations (SQLite & SQLSTATE class 23).
    if str_eq_ci(trimmed, "CONSTRAINT")
        || str_eq_ci(trimmed, "SQLITE_CONSTRAINT")
        || str_starts_with_ci(trimmed, "SQLITE_CONSTRAINT_")
        || str_eq(trimmed, "19") {
        return DbErrorClass.FatalConstraint
    }
    if is_valid_sqlstate_shape(trimmed) && str_starts_with(trimmed, "23") {
        return DbErrorClass.FatalConstraint
    }

    // Fatal syntax error or access rule violation (SQLSTATE class 42).
    if is_valid_sqlstate_shape(trimmed) && str_starts_with(trimmed, "42") {
        return DbErrorClass.FatalSyntax
    }
    if str_eq_ci(trimmed, "SQLITE_ERROR") {
        return DbErrorClass.FatalSyntax
    }

    return DbErrorClass.FatalUnknown
}

pub fn is_transient_class(cls: DbErrorClass) -> bool {
    match cls {
        DbErrorClass.TransientSerialization => { return true }
        DbErrorClass.TransientDeadlock => { return true }
        DbErrorClass.TransientConnection => { return true }
        DbErrorClass.TransientLock => { return true }
        DbErrorClass.FatalSyntax => { return false }
        DbErrorClass.FatalConstraint => { return false }
        DbErrorClass.FatalUnknown => { return false }
    }
}

pub fn is_retryable_sqlstate(code: str) -> bool {
    return is_transient_class(classify_sqlstate(code))
}

pub fn error_class_name(cls: DbErrorClass) -> str {
    match cls {
        DbErrorClass.TransientSerialization => { return "transient_serialization" }
        DbErrorClass.TransientDeadlock => { return "transient_deadlock" }
        DbErrorClass.TransientConnection => { return "transient_connection" }
        DbErrorClass.TransientLock => { return "transient_lock" }
        DbErrorClass.FatalSyntax => { return "fatal_syntax" }
        DbErrorClass.FatalConstraint => { return "fatal_constraint" }
        DbErrorClass.FatalUnknown => { return "fatal_unknown" }
    }
}

// Constructs a RetryPolicy, clamping invalid negative delays to 0,
// jitter_pct to [0, 100], max_delay_ms >= base_delay_ms (when both >= 0),
// and negative max_attempts to 0 (which fails closed).
pub fn retry_policy_new(
    max_attempts: i64,
    base_delay_ms: i64,
    max_delay_ms: i64,
    jitter_pct: i64,
    require_idempotency: bool,
) -> RetryPolicy {
    let mut safe_max_attempts = max_attempts
    if safe_max_attempts < 0 {
        safe_max_attempts = 0
    }
    let mut safe_base = base_delay_ms
    if safe_base < 0 {
        safe_base = 0
    }
    let mut safe_cap = max_delay_ms
    if safe_cap < 0 {
        safe_cap = 0
    }
    if safe_cap < safe_base {
        safe_base = safe_cap
    }
    let mut safe_jitter = jitter_pct
    if safe_jitter < 0 {
        safe_jitter = 0
    }
    if safe_jitter > 100 {
        safe_jitter = 100
    }
    return RetryPolicy {
        max_attempts: safe_max_attempts,
        base_delay_ms: safe_base,
        max_delay_ms: safe_cap,
        jitter_pct: safe_jitter,
        require_idempotency: require_idempotency,
    }
}

pub fn default_retry_policy() -> RetryPolicy {
    return retry_policy_new(3, 50, 2000, 20, true)
}

// Pure, overflow-safe deterministic jitter bucket in [0, 100] derived from
// `(seed, attempt)`. Uses bounded modular arithmetic so it never overflows i64.
pub fn deterministic_jitter_bucket(seed: i64, attempt: i64) -> i64 {
    let modulus = 2147483647
    let mut s = seed % modulus
    if s < 0 {
        s = s + modulus
    }
    let mut a = attempt % modulus
    if a < 0 {
        a = a + modulus
    }
    // Linear congruential mixing with bounded intermediates (max product < 2^62).
    let step1 = (s * 48271) % modulus
    let step2 = (a * 16807) % modulus
    let combined = (step1 + step2 + 12345) % modulus
    let mixed = (combined * 48271) % modulus
    return mixed % 101
}

// Computes bounded exponential backoff delay (ms) with deterministic additive
// jitter, strictly guaranteed to lie within [0, policy.max_delay_ms].
// `attempt` is 1-based (1 = delay after first failed attempt).
pub fn compute_backoff_ms(policy: RetryPolicy, attempt: i64, seed: i64) -> i64 {
    if policy.base_delay_ms <= 0 || policy.max_delay_ms <= 0 {
        return 0
    }
    let mut safe_attempt = attempt
    if safe_attempt < 1 {
        safe_attempt = 1
    }

    // Overflow-safe exponential doubling capped at policy.max_delay_ms.
    let mut exp_delay = policy.base_delay_ms
    if exp_delay > policy.max_delay_ms {
        exp_delay = policy.max_delay_ms
    }
    let mut i = 1
    while i < safe_attempt {
        if exp_delay >= policy.max_delay_ms {
            exp_delay = policy.max_delay_ms
            break
        }
        let half_cap = policy.max_delay_ms / 2
        if exp_delay > half_cap {
            exp_delay = policy.max_delay_ms
            break
        }
        exp_delay = exp_delay * 2
        i = i + 1
    }

    if policy.jitter_pct <= 0 {
        return exp_delay
    }

    // Compute maximum additive jitter without multiplying large i64 values.
    let max_jitter = (exp_delay / 100) * policy.jitter_pct
        + ((exp_delay % 100) * policy.jitter_pct) / 100
    let bucket = deterministic_jitter_bucket(seed, safe_attempt)
    let jitter_add = (max_jitter / 100) * bucket
        + ((max_jitter % 100) * bucket) / 100

    let remaining = policy.max_delay_ms - exp_delay
    if jitter_add >= remaining {
        return policy.max_delay_ms
    }
    return exp_delay + jitter_add
}

fn is_valid_idempotency_char(ch: str) -> bool {
    return is_ascii_digit(ch)
        || is_ascii_lower(ch)
        || is_ascii_upper(ch)
        || str_eq(ch, "-")
        || str_eq(ch, "_")
        || str_eq(ch, ":")
        || str_eq(ch, ".")
}

// Validates an idempotency key against caller-supplied length bounds and the
// allowed ASCII character set `[A-Za-z0-9._:-]`.
pub fn validate_idempotency_key_bounds(key: str, min_len: i64, max_len: i64) -> KeyValidation {
    if min_len < 1 || max_len < min_len {
        return KeyValidation { valid: false, reason: "invalid_bounds" }
    }
    let n = str_len(key)
    if n == 0 {
        return KeyValidation { valid: false, reason: "empty_key" }
    }
    if n < min_len {
        return KeyValidation { valid: false, reason: "key_too_short" }
    }
    if n > max_len {
        return KeyValidation { valid: false, reason: "key_too_long" }
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(key, i, i + 1)
        if !is_valid_idempotency_char(ch) {
            return KeyValidation { valid: false, reason: "invalid_character" }
        }
        i = i + 1
    }
    return KeyValidation { valid: true, reason: "ok" }
}

// Validates an idempotency key using default length bounds [8, 128].
pub fn validate_idempotency_key(key: str) -> KeyValidation {
    return validate_idempotency_key_bounds(key, 8, 128)
}

pub fn is_valid_idempotency_key(key: str) -> bool {
    let res = validate_idempotency_key(key)
    return res.valid
}

// Evaluates whether a failed database operation should be retried.
// Enforces max_attempts, transient SQLSTATE classification, and idempotency.
pub fn decide_retry(
    policy: RetryPolicy,
    error_code: str,
    attempt: i64,
    is_idempotent: bool,
    seed: i64,
) -> RetryDecision {
    let cls = classify_sqlstate(error_code)
    let cls_name = error_class_name(cls)
    if policy.max_attempts <= 0 || policy.base_delay_ms < 0 || policy.max_delay_ms < 0 {
        return RetryDecision {
            should_retry: false,
            delay_ms: 0,
            attempt: attempt,
            next_attempt: attempt,
            error_class: cls_name,
            reason: "invalid_policy",
        }
    }
    if attempt < 1 {
        return RetryDecision {
            should_retry: false,
            delay_ms: 0,
            attempt: attempt,
            next_attempt: attempt,
            error_class: cls_name,
            reason: "invalid_attempt",
        }
    }
    if attempt >= policy.max_attempts {
        return RetryDecision {
            should_retry: false,
            delay_ms: 0,
            attempt: attempt,
            next_attempt: attempt,
            error_class: cls_name,
            reason: "max_attempts_exceeded",
        }
    }
    if !is_transient_class(cls) {
        return RetryDecision {
            should_retry: false,
            delay_ms: 0,
            attempt: attempt,
            next_attempt: attempt,
            error_class: cls_name,
            reason: "non_transient_error",
        }
    }
    if policy.require_idempotency && !is_idempotent {
        return RetryDecision {
            should_retry: false,
            delay_ms: 0,
            attempt: attempt,
            next_attempt: attempt,
            error_class: cls_name,
            reason: "non_idempotent_operation",
        }
    }
    let delay = compute_backoff_ms(policy, attempt, seed)
    return RetryDecision {
        should_retry: true,
        delay_ms: delay,
        attempt: attempt,
        next_attempt: attempt + 1,
        error_class: cls_name,
        reason: "retry_transient",
    }
}

// Evaluates retry decision while also enforcing idempotency key validation
// whenever idempotency is required by policy or asserted by the caller.
pub fn decide_retry_with_key(
    policy: RetryPolicy,
    error_code: str,
    attempt: i64,
    is_idempotent: bool,
    idempotency_key: str,
    seed: i64,
) -> RetryDecision {
    let base = decide_retry(policy, error_code, attempt, is_idempotent, seed)
    if !base.should_retry {
        return base
    }
    if policy.require_idempotency || is_idempotent {
        let kv = validate_idempotency_key(idempotency_key)
        if !kv.valid {
            return RetryDecision {
                should_retry: false,
                delay_ms: 0,
                attempt: attempt,
                next_attempt: attempt,
                error_class: base.error_class,
                reason: "invalid_idempotency_key",
            }
        }
    }
    return base
}
