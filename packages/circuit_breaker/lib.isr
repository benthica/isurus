mod circuit_breaker

// Pure 0-cap resilience circuit breaker state machine (Closed, Open, HalfOpen).
// All functions are pure (uses [], [policy] allow = []).

pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

pub struct BreakerConfig {
    failure_threshold: i64,
    success_threshold: i64,
    cooldown_ms: i64,
    half_open_max_probes: i64,
}

pub struct BreakerSnapshot {
    state: BreakerState,
    consecutive_failures: i64,
    half_open_successes: i64,
    half_open_in_flight: i64,
    opened_at_ms: i64,
    last_now_ms: i64,
    total_allowed: i64,
    total_rejected: i64,
    total_successes: i64,
    total_failures: i64,
}

pub struct AllowDecision {
    allowed: bool,
    is_probe: bool,
    reason: str,
    state_name: str,
    remaining_cooldown_ms: i64,
    snapshot: BreakerSnapshot,
}

pub struct OutcomeResult {
    transitioned: bool,
    reason: str,
    state_name: str,
    snapshot: BreakerSnapshot,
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
    post(r) => r >= 0
{
    let sa = clamp_non_negative(a)
    let sb = clamp_non_negative(b)
    let max_v = i64_max()
    if sa > max_v - sb {
        return max_v
    }
    return sa + sb
}

fn sat_sub(a: i64, b: i64) -> i64
    uses []
    post(r) => r >= 0
{
    let sa = clamp_non_negative(a)
    let sb = clamp_non_negative(b)
    if sb >= sa {
        return 0
    }
    return sa - sb
}

fn sat_inc(v: i64) -> i64
    uses []
    post(r) => r >= 0
{
    return sat_add(v, 1)
}

fn sat_dec(v: i64) -> i64
    uses []
    post(r) => r >= 0
{
    return sat_sub(v, 1)
}

// Monotonic clock guard: prevents backward clock jumps from regressing
// last_now_ms or extending/breaking cooldown calculations.
fn safe_now(snap: BreakerSnapshot, now_ms: i64) -> i64
    uses []
    post(r) => r >= 0
{
    let t = clamp_non_negative(now_ms)
    let anchor = clamp_non_negative(snap.last_now_ms)
    if t < anchor {
        return anchor
    }
    return t
}

// ---------------------------------------------------------------------------
// Config & state helpers
// ---------------------------------------------------------------------------

pub fn state_name(s: BreakerState) -> str
    uses []
{
    match s {
        BreakerState.Closed => { return "closed" }
        BreakerState.Open => { return "open" }
        BreakerState.HalfOpen => { return "half_open" }
    }
}

pub fn is_closed(snap: BreakerSnapshot) -> bool
    uses []
{
    match snap.state {
        BreakerState.Closed => { return true }
        BreakerState.Open => { return false }
        BreakerState.HalfOpen => { return false }
    }
}

pub fn is_open(snap: BreakerSnapshot) -> bool
    uses []
{
    match snap.state {
        BreakerState.Closed => { return false }
        BreakerState.Open => { return true }
        BreakerState.HalfOpen => { return false }
    }
}

pub fn is_half_open(snap: BreakerSnapshot) -> bool
    uses []
{
    match snap.state {
        BreakerState.Closed => { return false }
        BreakerState.Open => { return false }
        BreakerState.HalfOpen => { return true }
    }
}

// Constructs a bounded BreakerConfig. Negative values are clamped to 0,
// which causes is_valid_config to return false and breaker_allow to fail closed.
pub fn breaker_config_new(
    failure_threshold: i64,
    success_threshold: i64,
    cooldown_ms: i64,
    half_open_max_probes: i64,
) -> BreakerConfig
    uses []
{
    return BreakerConfig {
        failure_threshold: clamp_non_negative(failure_threshold),
        success_threshold: clamp_non_negative(success_threshold),
        cooldown_ms: clamp_non_negative(cooldown_ms),
        half_open_max_probes: clamp_non_negative(half_open_max_probes),
    }
}

// Safe default: trip after 5 consecutive failures, recover after 2 probe
// successes, 30s cooldown, max 2 concurrent half-open probes.
pub fn default_breaker_config() -> BreakerConfig
    uses []
{
    return breaker_config_new(5, 2, 30000, 2)
}

pub fn is_valid_config(cfg: BreakerConfig) -> bool
    uses []
{
    return cfg.failure_threshold > 0
        && cfg.success_threshold > 0
        && cfg.cooldown_ms > 0
        && cfg.half_open_max_probes > 0
}

pub fn breaker_new(now_ms: i64) -> BreakerSnapshot
    uses []
{
    let t = clamp_non_negative(now_ms)
    return BreakerSnapshot {
        state: BreakerState.Closed,
        consecutive_failures: 0,
        half_open_successes: 0,
        half_open_in_flight: 0,
        opened_at_ms: 0,
        last_now_ms: t,
        total_allowed: 0,
        total_rejected: 0,
        total_successes: 0,
        total_failures: 0,
    }
}

pub fn breaker_reset(now_ms: i64) -> BreakerSnapshot
    uses []
{
    return breaker_new(now_ms)
}

pub fn breaker_force_open(snap: BreakerSnapshot, now_ms: i64) -> BreakerSnapshot
    uses []
{
    let t = safe_now(snap, now_ms)
    return BreakerSnapshot {
        state: BreakerState.Open,
        consecutive_failures: clamp_non_negative(snap.consecutive_failures),
        half_open_successes: 0,
        half_open_in_flight: 0,
        opened_at_ms: t,
        last_now_ms: t,
        total_allowed: clamp_non_negative(snap.total_allowed),
        total_rejected: clamp_non_negative(snap.total_rejected),
        total_successes: clamp_non_negative(snap.total_successes),
        total_failures: clamp_non_negative(snap.total_failures),
    }
}

pub fn breaker_remaining_cooldown_ms(
    cfg: BreakerConfig,
    snap: BreakerSnapshot,
    now_ms: i64,
) -> i64
    uses []
    post(r) => r >= 0
{
    if !is_open(snap) {
        return 0
    }
    let t = safe_now(snap, now_ms)
    let elapsed = sat_sub(t, snap.opened_at_ms)
    return sat_sub(cfg.cooldown_ms, elapsed)
}

pub fn breaker_can_transition_half_open(
    cfg: BreakerConfig,
    snap: BreakerSnapshot,
    now_ms: i64,
) -> bool
    uses []
{
    if !is_valid_config(cfg) {
        return false
    }
    if !is_open(snap) {
        return false
    }
    let t = safe_now(snap, now_ms)
    let elapsed = sat_sub(t, snap.opened_at_ms)
    return elapsed >= cfg.cooldown_ms
}

// ---------------------------------------------------------------------------
// Core state machine transitions
// ---------------------------------------------------------------------------

// Evaluates whether a request is allowed to execute at now_ms.
// - Invalid config fails closed.
// - Closed: allows request.
// - Open: rejects fail-closed while elapsed < cooldown_ms; transitions to
//   HalfOpen and admits the first probe once elapsed >= cooldown_ms.
// - HalfOpen: admits bounded probes up to half_open_max_probes, then rejects.
pub fn breaker_allow(
    cfg: BreakerConfig,
    snap: BreakerSnapshot,
    now_ms: i64,
) -> AllowDecision
    uses []
{
    let t = safe_now(snap, now_ms)
    if !is_valid_config(cfg) {
        let next = BreakerSnapshot {
            state: snap.state,
            consecutive_failures: clamp_non_negative(snap.consecutive_failures),
            half_open_successes: clamp_non_negative(snap.half_open_successes),
            half_open_in_flight: clamp_non_negative(snap.half_open_in_flight),
            opened_at_ms: clamp_non_negative(snap.opened_at_ms),
            last_now_ms: t,
            total_allowed: clamp_non_negative(snap.total_allowed),
            total_rejected: sat_inc(snap.total_rejected),
            total_successes: clamp_non_negative(snap.total_successes),
            total_failures: clamp_non_negative(snap.total_failures),
        }
        return AllowDecision {
            allowed: false,
            is_probe: false,
            reason: "invalid_config",
            state_name: state_name(next.state),
            remaining_cooldown_ms: 0,
            snapshot: next,
        }
    }

    match snap.state {
        BreakerState.Closed => {
            let next = BreakerSnapshot {
                state: BreakerState.Closed,
                consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: sat_inc(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: clamp_non_negative(snap.total_successes),
                total_failures: clamp_non_negative(snap.total_failures),
            }
            return AllowDecision {
                allowed: true,
                is_probe: false,
                reason: "closed_allow",
                state_name: "closed",
                remaining_cooldown_ms: 0,
                snapshot: next,
            }
        }
        BreakerState.Open => {
            let elapsed = sat_sub(t, snap.opened_at_ms)
            if elapsed >= cfg.cooldown_ms {
                let next = BreakerSnapshot {
                    state: BreakerState.HalfOpen,
                    consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                    half_open_successes: 0,
                    half_open_in_flight: 1,
                    opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                    last_now_ms: t,
                    total_allowed: sat_inc(snap.total_allowed),
                    total_rejected: clamp_non_negative(snap.total_rejected),
                    total_successes: clamp_non_negative(snap.total_successes),
                    total_failures: clamp_non_negative(snap.total_failures),
                }
                return AllowDecision {
                    allowed: true,
                    is_probe: true,
                    reason: "half_open_probe_allowed",
                    state_name: "half_open",
                    remaining_cooldown_ms: 0,
                    snapshot: next,
                }
            }
            let rem = sat_sub(cfg.cooldown_ms, elapsed)
            let next = BreakerSnapshot {
                state: BreakerState.Open,
                consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: sat_inc(snap.total_rejected),
                total_successes: clamp_non_negative(snap.total_successes),
                total_failures: clamp_non_negative(snap.total_failures),
            }
            return AllowDecision {
                allowed: false,
                is_probe: false,
                reason: "open_circuit_rejected",
                state_name: "open",
                remaining_cooldown_ms: rem,
                snapshot: next,
            }
        }
        BreakerState.HalfOpen => {
            let in_flight = clamp_non_negative(snap.half_open_in_flight)
            if in_flight < cfg.half_open_max_probes {
                let next = BreakerSnapshot {
                    state: BreakerState.HalfOpen,
                    consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                    half_open_successes: clamp_non_negative(snap.half_open_successes),
                    half_open_in_flight: sat_inc(in_flight),
                    opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                    last_now_ms: t,
                    total_allowed: sat_inc(snap.total_allowed),
                    total_rejected: clamp_non_negative(snap.total_rejected),
                    total_successes: clamp_non_negative(snap.total_successes),
                    total_failures: clamp_non_negative(snap.total_failures),
                }
                return AllowDecision {
                    allowed: true,
                    is_probe: true,
                    reason: "half_open_probe_allowed",
                    state_name: "half_open",
                    remaining_cooldown_ms: 0,
                    snapshot: next,
                }
            }
            let next = BreakerSnapshot {
                state: BreakerState.HalfOpen,
                consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                half_open_successes: clamp_non_negative(snap.half_open_successes),
                half_open_in_flight: in_flight,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: sat_inc(snap.total_rejected),
                total_successes: clamp_non_negative(snap.total_successes),
                total_failures: clamp_non_negative(snap.total_failures),
            }
            return AllowDecision {
                allowed: false,
                is_probe: false,
                reason: "half_open_probe_quota_exhausted",
                state_name: "half_open",
                remaining_cooldown_ms: 0,
                snapshot: next,
            }
        }
    }
}

// Records a successful call outcome at now_ms.
// - Closed: resets consecutive_failures to 0.
// - Open: ignores late success (stays Open).
// - HalfOpen: decrements in-flight probe count, increments half_open_successes,
//   and transitions to Closed once half_open_successes >= success_threshold.
pub fn breaker_record_success(
    cfg: BreakerConfig,
    snap: BreakerSnapshot,
    now_ms: i64,
) -> OutcomeResult
    uses []
{
    let t = safe_now(snap, now_ms)
    match snap.state {
        BreakerState.Closed => {
            let next = BreakerSnapshot {
                state: BreakerState.Closed,
                consecutive_failures: 0,
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: sat_inc(snap.total_successes),
                total_failures: clamp_non_negative(snap.total_failures),
            }
            return OutcomeResult {
                transitioned: false,
                reason: "closed_success_recorded",
                state_name: "closed",
                snapshot: next,
            }
        }
        BreakerState.Open => {
            let next = BreakerSnapshot {
                state: BreakerState.Open,
                consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: sat_inc(snap.total_successes),
                total_failures: clamp_non_negative(snap.total_failures),
            }
            return OutcomeResult {
                transitioned: false,
                reason: "open_ignored_late_success",
                state_name: "open",
                snapshot: next,
            }
        }
        BreakerState.HalfOpen => {
            let next_in_flight = sat_dec(snap.half_open_in_flight)
            let next_succ = sat_inc(snap.half_open_successes)
            if is_valid_config(cfg) && next_succ >= cfg.success_threshold {
                let next = BreakerSnapshot {
                    state: BreakerState.Closed,
                    consecutive_failures: 0,
                    half_open_successes: 0,
                    half_open_in_flight: 0,
                    opened_at_ms: 0,
                    last_now_ms: t,
                    total_allowed: clamp_non_negative(snap.total_allowed),
                    total_rejected: clamp_non_negative(snap.total_rejected),
                    total_successes: sat_inc(snap.total_successes),
                    total_failures: clamp_non_negative(snap.total_failures),
                }
                return OutcomeResult {
                    transitioned: true,
                    reason: "half_open_recovered_closed",
                    state_name: "closed",
                    snapshot: next,
                }
            }
            let next = BreakerSnapshot {
                state: BreakerState.HalfOpen,
                consecutive_failures: clamp_non_negative(snap.consecutive_failures),
                half_open_successes: next_succ,
                half_open_in_flight: next_in_flight,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: sat_inc(snap.total_successes),
                total_failures: clamp_non_negative(snap.total_failures),
            }
            return OutcomeResult {
                transitioned: false,
                reason: "half_open_success_recorded",
                state_name: "half_open",
                snapshot: next,
            }
        }
    }
}

// Records a failed call outcome at now_ms.
// - Closed: increments consecutive_failures; trips to Open when >= failure_threshold.
// - Open: records failure without resetting opened_at_ms (prevents starvation).
// - HalfOpen: any failure immediately re-opens the circuit and anchors opened_at_ms.
pub fn breaker_record_failure(
    cfg: BreakerConfig,
    snap: BreakerSnapshot,
    now_ms: i64,
) -> OutcomeResult
    uses []
{
    let t = safe_now(snap, now_ms)
    let next_total_fail = sat_inc(snap.total_failures)
    let next_consec_fail = sat_inc(snap.consecutive_failures)

    match snap.state {
        BreakerState.Closed => {
            if is_valid_config(cfg) && next_consec_fail >= cfg.failure_threshold {
                let next = BreakerSnapshot {
                    state: BreakerState.Open,
                    consecutive_failures: next_consec_fail,
                    half_open_successes: 0,
                    half_open_in_flight: 0,
                    opened_at_ms: t,
                    last_now_ms: t,
                    total_allowed: clamp_non_negative(snap.total_allowed),
                    total_rejected: clamp_non_negative(snap.total_rejected),
                    total_successes: clamp_non_negative(snap.total_successes),
                    total_failures: next_total_fail,
                }
                return OutcomeResult {
                    transitioned: true,
                    reason: "threshold_tripped_open",
                    state_name: "open",
                    snapshot: next,
                }
            }
            let next = BreakerSnapshot {
                state: BreakerState.Closed,
                consecutive_failures: next_consec_fail,
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: clamp_non_negative(snap.total_successes),
                total_failures: next_total_fail,
            }
            return OutcomeResult {
                transitioned: false,
                reason: "closed_failure_recorded",
                state_name: "closed",
                snapshot: next,
            }
        }
        BreakerState.Open => {
            let next = BreakerSnapshot {
                state: BreakerState.Open,
                consecutive_failures: next_consec_fail,
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: clamp_non_negative(snap.opened_at_ms),
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: clamp_non_negative(snap.total_successes),
                total_failures: next_total_fail,
            }
            return OutcomeResult {
                transitioned: false,
                reason: "open_failure_recorded",
                state_name: "open",
                snapshot: next,
            }
        }
        BreakerState.HalfOpen => {
            let next = BreakerSnapshot {
                state: BreakerState.Open,
                consecutive_failures: next_consec_fail,
                half_open_successes: 0,
                half_open_in_flight: 0,
                opened_at_ms: t,
                last_now_ms: t,
                total_allowed: clamp_non_negative(snap.total_allowed),
                total_rejected: clamp_non_negative(snap.total_rejected),
                total_successes: clamp_non_negative(snap.total_successes),
                total_failures: next_total_fail,
            }
            return OutcomeResult {
                transitioned: true,
                reason: "half_open_probe_failed_open",
                state_name: "open",
                snapshot: next,
            }
        }
    }
}
