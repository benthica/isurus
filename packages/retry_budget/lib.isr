mod retry_budget

// Pure 0-cap outbound HTTP/RPC retry budget and retry-storm prevention guard.
// All functions are pure (uses [], [policy] allow = []).

pub enum HttpStatusClass {
    RetryableRateLimit,
    RetryableUpstream,
    FatalSuccess,
    FatalRedirect,
    FatalClientError,
    FatalServerOther,
    FatalUnknown,
}

pub struct RetryBudgetConfig {
    window_ms: i64,
    min_retries: i64,
    retry_ratio_pct: i64,
}

pub struct RetryBudgetState {
    epoch_start_ms: i64,
    requests: i64,
    retries: i64,
    prev_requests: i64,
    prev_retries: i64,
}

pub struct BudgetRatioCheck {
    within_budget: bool,
    requests: i64,
    retries: i64,
    allowed_retries: i64,
    remaining_retries: i64,
    reason: str,
}

pub struct BudgetCheckResult {
    allowed: bool,
    state: RetryBudgetState,
    effective_requests: i64,
    effective_retries: i64,
    allowed_retries: i64,
    remaining_retries: i64,
    reason: str,
}

pub struct DeadlineCheck {
    allowed: bool,
    remaining_ms: i64,
    min_attempt_ms: i64,
    reason: str,
}

pub struct KeyValidation {
    valid: bool,
    reason: str,
}

pub struct MethodPolicyResult {
    allowed: bool,
    method: str,
    idempotent_by_method: bool,
    requires_key: bool,
    reason: str,
}

pub struct RetryGuardDecision {
    should_retry: bool,
    reason: str,
    status_class: str,
    state: RetryBudgetState,
    remaining_ms: i64,
    allowed_retries: i64,
}

// ---------------------------------------------------------------------------
// Overflow-safe arithmetic helpers
// ---------------------------------------------------------------------------

fn i64_max() -> i64
    uses []
{
    return 9223372036854775807
}

fn clamp_non_negative(v: i64) -> i64
    uses []
    post(r) => r >= 0
{
    if v < 0 {
        return 0
    }
    return v
}

fn sat_add(a: i64, b: i64) -> i64
    uses []
{
    let sa = clamp_non_negative(a)
    let sb = clamp_non_negative(b)
    let max_v = i64_max()
    if sa > max_v - sb {
        return max_v
    }
    return sa + sb
}

// Computes floor(base * pct / 100) without overflowing i64 for large base.
fn mul_pct_floor(base: i64, pct: i64) -> i64
    uses []
{
    let b = clamp_non_negative(base)
    let mut p = pct
    if p <= 0 {
        return 0
    }
    if p > 100 {
        p = 100
    }
    let whole = (b / 100) * p
    let rem = ((b % 100) * p) / 100
    return sat_add(whole, rem)
}

// Computes floor(a * num / den) for non-negative inputs and den > 0,
// avoiding intermediate overflow using quotient/remainder decomposition.
fn mul_div_floor(a: i64, num: i64, den: i64) -> i64
    uses []
{
    let sa = clamp_non_negative(a)
    let mut sn = clamp_non_negative(num)
    if den <= 0 || sa == 0 || sn == 0 {
        return 0
    }
    if sn >= den {
        sn = den
    }
    let q = sa / den
    let r = sa % den
    // For large values where r * sn could overflow, halve numerator/denominator
    // resolution conservatively by scaling r.
    let max_v = i64_max()
    let part1 = q * sn
    let part2 = 0
    if r <= max_v / sn {
        return sat_add(part1, (r * sn) / den)
    }
    // Fallback for extreme 64-bit values: scale by 1000 to avoid overflow.
    let scaled_den = den / 1000
    if scaled_den > 0 {
        let approx = (r / 1000) * sn
        return sat_add(part1, approx / scaled_den)
    }
    return sat_add(part1, part2)
}

// ---------------------------------------------------------------------------
// ASCII string helpers (pure, zero-cap)
// ---------------------------------------------------------------------------

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_eq(ch, "0") || str_eq(ch, "1") || str_eq(ch, "2") || str_eq(ch, "3")
        || str_eq(ch, "4") || str_eq(ch, "5") || str_eq(ch, "6") || str_eq(ch, "7")
        || str_eq(ch, "8") || str_eq(ch, "9")
}

fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_eq(ch, "a") || str_eq(ch, "b") || str_eq(ch, "c") || str_eq(ch, "d")
        || str_eq(ch, "e") || str_eq(ch, "f") || str_eq(ch, "g") || str_eq(ch, "h")
        || str_eq(ch, "i") || str_eq(ch, "j") || str_eq(ch, "k") || str_eq(ch, "l")
        || str_eq(ch, "m") || str_eq(ch, "n") || str_eq(ch, "o") || str_eq(ch, "p")
        || str_eq(ch, "q") || str_eq(ch, "r") || str_eq(ch, "s") || str_eq(ch, "t")
        || str_eq(ch, "u") || str_eq(ch, "v") || str_eq(ch, "w") || str_eq(ch, "x")
        || str_eq(ch, "y") || str_eq(ch, "z")
}

fn is_ascii_upper(ch: str) -> bool
    uses []
{
    return str_eq(ch, "A") || str_eq(ch, "B") || str_eq(ch, "C") || str_eq(ch, "D")
        || str_eq(ch, "E") || str_eq(ch, "F") || str_eq(ch, "G") || str_eq(ch, "H")
        || str_eq(ch, "I") || str_eq(ch, "J") || str_eq(ch, "K") || str_eq(ch, "L")
        || str_eq(ch, "M") || str_eq(ch, "N") || str_eq(ch, "O") || str_eq(ch, "P")
        || str_eq(ch, "Q") || str_eq(ch, "R") || str_eq(ch, "S") || str_eq(ch, "T")
        || str_eq(ch, "U") || str_eq(ch, "V") || str_eq(ch, "W") || str_eq(ch, "X")
        || str_eq(ch, "Y") || str_eq(ch, "Z")
}

fn ascii_char_upper(ch: str) -> str
    uses []
{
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

fn str_to_upper_ascii(s: str) -> str
    uses []
{
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = ascii_char_upper(str_slice(s, i, i + 1))
        out = str_concat(out, ch)
        i = i + 1
    }
    return out
}

// ---------------------------------------------------------------------------
// 1. Sliding / Epoch Retry Budget Ratio (retries <= min_retries + pct * requests)
// ---------------------------------------------------------------------------

// Constructs a bounded RetryBudgetConfig.
// - window_ms clamped to >= 1000? No, keep >= 1 so callers can test sub-second
//   windows cleanly; clamp <= 0 to 1000 (or leave 0 to fail closed in checks?
//   Better: clamp negative/zero window_ms to 0 so invalid configs fail closed).
// - min_retries clamped to >= 0.
// - retry_ratio_pct clamped to [0, 100].
pub fn budget_config_new(
    window_ms: i64,
    min_retries: i64,
    retry_ratio_pct: i64,
) -> RetryBudgetConfig
    uses []
{
    let mut safe_window = window_ms
    if safe_window < 0 {
        safe_window = 0
    }
    let safe_min = clamp_non_negative(min_retries)
    let mut safe_pct = retry_ratio_pct
    if safe_pct < 0 {
        safe_pct = 0
    }
    if safe_pct > 100 {
        safe_pct = 100
    }
    return RetryBudgetConfig {
        window_ms: safe_window,
        min_retries: safe_min,
        retry_ratio_pct: safe_pct,
    }
}

// Safe default: 10s window, 10 min retries, 20% retry ratio (Envoy/Finagle style).
pub fn default_budget_config() -> RetryBudgetConfig
    uses []
{
    return budget_config_new(10000, 10, 20)
}

pub fn budget_state_new(now_ms: i64) -> RetryBudgetState
    uses []
{
    return RetryBudgetState {
        epoch_start_ms: clamp_non_negative(now_ms),
        requests: 0,
        retries: 0,
        prev_requests: 0,
        prev_retries: 0,
    }
}

// Computes allowed retries for a given request count:
// min_retries + floor(retry_ratio_pct * requests / 100).
pub fn budget_allowed_retries(cfg: RetryBudgetConfig, requests: i64) -> i64
    uses []
{
    let ratio_allowance = mul_pct_floor(requests, cfg.retry_ratio_pct)
    return sat_add(cfg.min_retries, ratio_allowance)
}

// Stateless ratio check: verifies retries <= min_retries + pct * requests / 100.
pub fn budget_check_ratio(
    cfg: RetryBudgetConfig,
    requests: i64,
    retries: i64,
) -> BudgetRatioCheck
    uses []
{
    let req = clamp_non_negative(requests)
    let ret = clamp_non_negative(retries)
    let allowed = budget_allowed_retries(cfg, req)
    if ret <= allowed {
        return BudgetRatioCheck {
            within_budget: true,
            requests: req,
            retries: ret,
            allowed_retries: allowed,
            remaining_retries: allowed - ret,
            reason: "within_budget",
        }
    }
    return BudgetRatioCheck {
        within_budget: false,
        requests: req,
        retries: ret,
        allowed_retries: allowed,
        remaining_retries: 0,
        reason: "budget_exceeded",
    }
}

// Advances epoch counters if now_ms has moved past one or more window boundaries.
// Guards against backward clock jumps by leaving state unchanged.
pub fn budget_advance(
    cfg: RetryBudgetConfig,
    state: RetryBudgetState,
    now_ms: i64,
) -> RetryBudgetState
    uses []
{
    if cfg.window_ms <= 0 {
        return state
    }
    let t = clamp_non_negative(now_ms)
    if t <= state.epoch_start_ms {
        return state
    }
    let elapsed = t - state.epoch_start_ms
    if elapsed < cfg.window_ms {
        return state
    }
    let epochs = elapsed / cfg.window_ms
    if epochs >= 2 {
        return RetryBudgetState {
            epoch_start_ms: sat_add(state.epoch_start_ms, epochs * cfg.window_ms),
            requests: 0,
            retries: 0,
            prev_requests: 0,
            prev_retries: 0,
        }
    }
    return RetryBudgetState {
        epoch_start_ms: sat_add(state.epoch_start_ms, cfg.window_ms),
        requests: 0,
        retries: 0,
        prev_requests: clamp_non_negative(state.requests),
        prev_retries: clamp_non_negative(state.retries),
    }
}

// Computes sliding-window weighted effective requests using the current epoch
// plus the decaying fraction of the previous epoch.
pub fn budget_effective_requests(
    cfg: RetryBudgetConfig,
    state: RetryBudgetState,
    now_ms: i64,
) -> i64
    uses []
{
    let cur = budget_advance(cfg, state, now_ms)
    if cfg.window_ms <= 0 {
        return clamp_non_negative(cur.requests)
    }
    let t = clamp_non_negative(now_ms)
    let mut elapsed = 0
    if t > cur.epoch_start_ms {
        elapsed = t - cur.epoch_start_ms
    }
    if elapsed > cfg.window_ms {
        elapsed = cfg.window_ms
    }
    let prev_weight = cfg.window_ms - elapsed
    let prev_contrib = mul_div_floor(cur.prev_requests, prev_weight, cfg.window_ms)
    return sat_add(cur.requests, prev_contrib)
}

// Computes sliding-window weighted effective retries.
pub fn budget_effective_retries(
    cfg: RetryBudgetConfig,
    state: RetryBudgetState,
    now_ms: i64,
) -> i64
    uses []
{
    let cur = budget_advance(cfg, state, now_ms)
    if cfg.window_ms <= 0 {
        return clamp_non_negative(cur.retries)
    }
    let t = clamp_non_negative(now_ms)
    let mut elapsed = 0
    if t > cur.epoch_start_ms {
        elapsed = t - cur.epoch_start_ms
    }
    if elapsed > cfg.window_ms {
        elapsed = cfg.window_ms
    }
    let prev_weight = cfg.window_ms - elapsed
    let prev_contrib = mul_div_floor(cur.prev_retries, prev_weight, cfg.window_ms)
    return sat_add(cur.retries, prev_contrib)
}

// Records a primary outbound request (non-retry) into the current epoch.
pub fn budget_record_request(
    cfg: RetryBudgetConfig,
    state: RetryBudgetState,
    now_ms: i64,
) -> RetryBudgetState
    uses []
{
    let cur = budget_advance(cfg, state, now_ms)
    return RetryBudgetState {
        epoch_start_ms: cur.epoch_start_ms,
        requests: sat_add(cur.requests, 1),
        retries: cur.retries,
        prev_requests: cur.prev_requests,
        prev_retries: cur.prev_retries,
    }
}

// Attempts to consume one retry token from the sliding/epoch budget.
// Enforces: effective_retries + 1 <= min_retries + floor(pct * effective_requests / 100).
// Fails closed if window_ms <= 0 or budget is exhausted; never mutates state on deny.
pub fn budget_try_consume_retry(
    cfg: RetryBudgetConfig,
    state: RetryBudgetState,
    now_ms: i64,
) -> BudgetCheckResult
    uses []
{
    if cfg.window_ms <= 0 {
        return BudgetCheckResult {
            allowed: false,
            state: state,
            effective_requests: clamp_non_negative(state.requests),
            effective_retries: clamp_non_negative(state.retries),
            allowed_retries: 0,
            remaining_retries: 0,
            reason: "invalid_window",
        }
    }
    let cur = budget_advance(cfg, state, now_ms)
    let eff_req = budget_effective_requests(cfg, cur, now_ms)
    let eff_ret = budget_effective_retries(cfg, cur, now_ms)
    let allowed = budget_allowed_retries(cfg, eff_req)
    if eff_ret >= allowed {
        return BudgetCheckResult {
            allowed: false,
            state: cur,
            effective_requests: eff_req,
            effective_retries: eff_ret,
            allowed_retries: allowed,
            remaining_retries: 0,
            reason: "budget_exhausted",
        }
    }
    let next_state = RetryBudgetState {
        epoch_start_ms: cur.epoch_start_ms,
        requests: cur.requests,
        retries: sat_add(cur.retries, 1),
        prev_requests: cur.prev_requests,
        prev_retries: cur.prev_retries,
    }
    let next_eff_ret = sat_add(eff_ret, 1)
    let mut rem = 0
    if allowed > next_eff_ret {
        rem = allowed - next_eff_ret
    }
    return BudgetCheckResult {
        allowed: true,
        state: next_state,
        effective_requests: eff_req,
        effective_retries: next_eff_ret,
        allowed_retries: allowed,
        remaining_retries: rem,
        reason: "ok",
    }
}

// ---------------------------------------------------------------------------
// 2. Deadline Propagation Check (remaining_ms > min_attempt_ms)
// ---------------------------------------------------------------------------

pub fn check_deadline(
    deadline_ms: i64,
    now_ms: i64,
    min_attempt_ms: i64,
) -> DeadlineCheck
    uses []
{
    if min_attempt_ms < 0 {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: 0,
            min_attempt_ms: min_attempt_ms,
            reason: "invalid_min_attempt_ms",
        }
    }
    if deadline_ms <= 0 {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: 0,
            min_attempt_ms: min_attempt_ms,
            reason: "deadline_expired",
        }
    }
    if now_ms >= deadline_ms {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: 0,
            min_attempt_ms: min_attempt_ms,
            reason: "deadline_expired",
        }
    }
    let remaining = deadline_ms - now_ms
    if remaining <= min_attempt_ms {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: remaining,
            min_attempt_ms: min_attempt_ms,
            reason: "deadline_insufficient",
        }
    }
    return DeadlineCheck {
        allowed: true,
        remaining_ms: remaining,
        min_attempt_ms: min_attempt_ms,
        reason: "ok",
    }
}

// Checks whether there is enough deadline remaining after waiting backoff_ms
// so that (remaining_ms - backoff_ms) > min_attempt_ms.
pub fn check_deadline_with_backoff(
    deadline_ms: i64,
    now_ms: i64,
    backoff_ms: i64,
    min_attempt_ms: i64,
) -> DeadlineCheck
    uses []
{
    if backoff_ms < 0 {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: 0,
            min_attempt_ms: min_attempt_ms,
            reason: "invalid_backoff_ms",
        }
    }
    let base = check_deadline(deadline_ms, now_ms, min_attempt_ms)
    if !base.allowed {
        return base
    }
    if base.remaining_ms <= backoff_ms {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: base.remaining_ms,
            min_attempt_ms: min_attempt_ms,
            reason: "backoff_exceeds_deadline",
        }
    }
    let after_backoff = base.remaining_ms - backoff_ms
    if after_backoff <= min_attempt_ms {
        return DeadlineCheck {
            allowed: false,
            remaining_ms: after_backoff,
            min_attempt_ms: min_attempt_ms,
            reason: "backoff_exceeds_deadline",
        }
    }
    return DeadlineCheck {
        allowed: true,
        remaining_ms: after_backoff,
        min_attempt_ms: min_attempt_ms,
        reason: "ok",
    }
}

// ---------------------------------------------------------------------------
// 3. HTTP Method Idempotency Policy & Idempotency-Key Validation
// ---------------------------------------------------------------------------

fn is_valid_idempotency_char(ch: str) -> bool
    uses []
{
    return is_ascii_digit(ch)
        || is_ascii_lower(ch)
        || is_ascii_upper(ch)
        || str_eq(ch, "-")
        || str_eq(ch, "_")
        || str_eq(ch, ":")
        || str_eq(ch, ".")
}

// Validates an Idempotency-Key header value against [min_len, max_len] and
// allowed ASCII charset `[A-Za-z0-9._:-]`.
pub fn validate_idempotency_key_bounds(
    key: str,
    min_len: i64,
    max_len: i64,
) -> KeyValidation
    uses []
{
    if min_len < 1 || max_len < min_len {
        return KeyValidation { valid: false, reason: "invalid_bounds" }
    }
    let trimmed = str_trim(key)
    let n = str_len(trimmed)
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
        let ch = str_slice(trimmed, i, i + 1)
        if !is_valid_idempotency_char(ch) {
            return KeyValidation { valid: false, reason: "invalid_character" }
        }
        i = i + 1
    }
    return KeyValidation { valid: true, reason: "ok" }
}

pub fn validate_idempotency_key(key: str) -> KeyValidation
    uses []
{
    return validate_idempotency_key_bounds(key, 8, 128)
}

pub fn is_valid_idempotency_key(key: str) -> bool
    uses []
{
    let kv = validate_idempotency_key(key)
    return kv.valid
}

// Returns true for RFC-idempotent HTTP methods allowed to retry without a key:
// GET, HEAD, OPTIONS, PUT, DELETE.
pub fn is_method_idempotent(method: str) -> bool
    uses []
{
    let norm = str_to_upper_ascii(str_trim(method))
    return str_eq(norm, "GET")
        || str_eq(norm, "HEAD")
        || str_eq(norm, "OPTIONS")
        || str_eq(norm, "PUT")
        || str_eq(norm, "DELETE")
}

// Evaluates HTTP method retry idempotency policy:
// - GET, HEAD, OPTIONS, PUT, DELETE: allowed without Idempotency-Key.
// - POST: allowed only when a valid Idempotency-Key is supplied.
// - Any other or empty method: denied (fail closed).
pub fn check_method_idempotency(
    method: str,
    idempotency_key: str,
) -> MethodPolicyResult
    uses []
{
    let norm = str_to_upper_ascii(str_trim(method))
    if str_len(norm) == 0 {
        return MethodPolicyResult {
            allowed: false,
            method: "",
            idempotent_by_method: false,
            requires_key: false,
            reason: "empty_method",
        }
    }
    if is_method_idempotent(norm) {
        return MethodPolicyResult {
            allowed: true,
            method: norm,
            idempotent_by_method: true,
            requires_key: false,
            reason: "idempotent_method",
        }
    }
    if str_eq(norm, "POST") {
        let kv = validate_idempotency_key(idempotency_key)
        if !kv.valid {
            return MethodPolicyResult {
                allowed: false,
                method: norm,
                idempotent_by_method: false,
                requires_key: true,
                reason: "post_missing_or_invalid_idempotency_key",
            }
        }
        return MethodPolicyResult {
            allowed: true,
            method: norm,
            idempotent_by_method: false,
            requires_key: true,
            reason: "post_with_idempotency_key",
        }
    }
    return MethodPolicyResult {
        allowed: false,
        method: norm,
        idempotent_by_method: false,
        requires_key: false,
        reason: "method_not_retryable",
    }
}

// ---------------------------------------------------------------------------
// 4. Retryable HTTP Status Classifier
// ---------------------------------------------------------------------------

// Classifies an HTTP status code:
// - 429 -> RetryableRateLimit
// - 502, 503, 504 -> RetryableUpstream
// - 200..299 -> FatalSuccess
// - 300..399 -> FatalRedirect
// - 400..499 (except 429, including 400/401/403/404) -> FatalClientError
// - 500..599 (except 502/503/504) -> FatalServerOther
// - Anything else -> FatalUnknown
pub fn classify_http_status(status: i64) -> HttpStatusClass
    uses []
{
    if status == 429 {
        return HttpStatusClass.RetryableRateLimit
    }
    if status == 502 || status == 503 || status == 504 {
        return HttpStatusClass.RetryableUpstream
    }
    if status >= 200 && status <= 299 {
        return HttpStatusClass.FatalSuccess
    }
    if status >= 300 && status <= 399 {
        return HttpStatusClass.FatalRedirect
    }
    if status >= 400 && status <= 499 {
        return HttpStatusClass.FatalClientError
    }
    if status >= 500 && status <= 599 {
        return HttpStatusClass.FatalServerOther
    }
    return HttpStatusClass.FatalUnknown
}

pub fn is_retryable_status_class(cls: HttpStatusClass) -> bool
    uses []
{
    match cls {
        HttpStatusClass.RetryableRateLimit => { return true }
        HttpStatusClass.RetryableUpstream => { return true }
        HttpStatusClass.FatalSuccess => { return false }
        HttpStatusClass.FatalRedirect => { return false }
        HttpStatusClass.FatalClientError => { return false }
        HttpStatusClass.FatalServerOther => { return false }
        HttpStatusClass.FatalUnknown => { return false }
    }
}

pub fn is_retryable_status(status: i64) -> bool
    uses []
{
    return is_retryable_status_class(classify_http_status(status))
}

pub fn status_class_name(cls: HttpStatusClass) -> str
    uses []
{
    match cls {
        HttpStatusClass.RetryableRateLimit => { return "retryable_rate_limit" }
        HttpStatusClass.RetryableUpstream => { return "retryable_upstream" }
        HttpStatusClass.FatalSuccess => { return "fatal_success" }
        HttpStatusClass.FatalRedirect => { return "fatal_redirect" }
        HttpStatusClass.FatalClientError => { return "fatal_client_error" }
        HttpStatusClass.FatalServerOther => { return "fatal_server_other" }
        HttpStatusClass.FatalUnknown => { return "fatal_unknown" }
    }
}

// ---------------------------------------------------------------------------
// 5. Combined Retry Guard Evaluation
// ---------------------------------------------------------------------------

// Evaluates all four guards in fail-closed order:
// 1. Retryable HTTP status (429, 502, 503, 504)
// 2. Method idempotency policy (GET/HEAD/OPTIONS/PUT/DELETE, or POST + valid key)
// 3. Deadline propagation (remaining_ms - backoff_ms > min_attempt_ms)
// 4. Sliding/epoch retry budget ratio (consumes 1 retry token only if allowed)
pub fn evaluate_retry(
    cfg: RetryBudgetConfig,
    state: RetryBudgetState,
    method: str,
    idempotency_key: str,
    status: i64,
    now_ms: i64,
    deadline_ms: i64,
    backoff_ms: i64,
    min_attempt_ms: i64,
) -> RetryGuardDecision
    uses []
{
    let cls = classify_http_status(status)
    let cls_name = status_class_name(cls)
    if !is_retryable_status_class(cls) {
        return RetryGuardDecision {
            should_retry: false,
            reason: "non_retryable_status",
            status_class: cls_name,
            state: state,
            remaining_ms: 0,
            allowed_retries: 0,
        }
    }

    let mp = check_method_idempotency(method, idempotency_key)
    if !mp.allowed {
        return RetryGuardDecision {
            should_retry: false,
            reason: mp.reason,
            status_class: cls_name,
            state: state,
            remaining_ms: 0,
            allowed_retries: 0,
        }
    }

    let dl = check_deadline_with_backoff(deadline_ms, now_ms, backoff_ms, min_attempt_ms)
    if !dl.allowed {
        return RetryGuardDecision {
            should_retry: false,
            reason: dl.reason,
            status_class: cls_name,
            state: state,
            remaining_ms: dl.remaining_ms,
            allowed_retries: 0,
        }
    }

    let br = budget_try_consume_retry(cfg, state, now_ms)
    if !br.allowed {
        return RetryGuardDecision {
            should_retry: false,
            reason: br.reason,
            status_class: cls_name,
            state: br.state,
            remaining_ms: dl.remaining_ms,
            allowed_retries: br.allowed_retries,
        }
    }

    return RetryGuardDecision {
        should_retry: true,
        reason: "retry_allowed",
        status_class: cls_name,
        state: br.state,
        remaining_ms: dl.remaining_ms,
        allowed_retries: br.allowed_retries,
    }
}
