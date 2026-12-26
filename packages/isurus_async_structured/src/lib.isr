mod isurus_async_structured

// Ergonomic Retry/Backoff Policies, Deadline Budgets, Fan-Out/Fan-In Batch
// Partitioning, Cooperative Cancellation, Supervisor Escalation, and
// Circuit-Breaker State Machine for Isurus (0-capability pure library).

// ---------------------------------------------------------------------------
// 1. RetryPolicy & deterministic exponential backoff with jitter
// ---------------------------------------------------------------------------

pub struct RetryPolicy {
    max_attempts: i64,
    base_delay_ms: i64,
    max_delay_ms: i64,
    jitter_pct: i64,
    jitter_seed: i64,
}

pub fn retry_policy_new(
    max_attempts: i64,
    base_delay_ms: i64,
    max_delay_ms: i64,
    jitter_pct: i64,
    jitter_seed: i64,
) -> RetryPolicy
    uses []
    pre max_attempts >= 1
    pre base_delay_ms >= 0
    pre max_delay_ms >= base_delay_ms
    pre jitter_pct >= 0 && jitter_pct <= 100
{
    return RetryPolicy {
        max_attempts: max_attempts,
        base_delay_ms: base_delay_ms,
        max_delay_ms: max_delay_ms,
        jitter_pct: jitter_pct,
        jitter_seed: jitter_seed,
    }
}

pub fn retry_policy_default() -> RetryPolicy
    uses []
{
    return retry_policy_new(4, 100, 5000, 20, 1337)
}

pub fn should_retry(policy: RetryPolicy, attempt: i64, retryable: bool) -> bool
    uses []
    pre attempt >= 0
{
    if !retryable {
        return false
    }
    return attempt < policy.max_attempts
}

fn deterministic_jitter_unit(seed: i64, attempt: i64) -> i64
    uses []
{
    // Pure deterministic mixer returning value in 0..=99.
    let mut x = seed * 1103515 + attempt * 12345 + 97
    if x < 0 {
        x = 0 - x
    }
    return x % 100
}

pub fn backoff_delay_ms(policy: RetryPolicy, attempt: i64) -> i64
    uses []
    pre attempt >= 0
    post (delay) => delay >= 0 && delay <= policy.max_delay_ms
{
    if policy.base_delay_ms == 0 || policy.max_delay_ms == 0 {
        return 0
    }
    let mut delay = policy.base_delay_ms
    let mut step = 0
    while step < attempt {
        if delay >= policy.max_delay_ms {
            delay = policy.max_delay_ms
            break
        }
        let next = delay * 2
        if next > policy.max_delay_ms || next < delay {
            delay = policy.max_delay_ms
            break
        }
        delay = next
        step = step + 1
    }

    if policy.jitter_pct == 0 {
        return delay
    }

    let max_jitter = (delay * policy.jitter_pct) / 100
    if max_jitter <= 0 {
        return delay
    }
    let unit = deterministic_jitter_unit(policy.jitter_seed, attempt)
    let jitter = (max_jitter * unit) / 100
    let candidate = delay - jitter
    if candidate < 0 {
        return 0
    }
    if candidate > policy.max_delay_ms {
        return policy.max_delay_ms
    }
    return candidate
}

// ---------------------------------------------------------------------------
// 2. DeadlineBudget
// ---------------------------------------------------------------------------

pub struct DeadlineBudget {
    deadline_ms: i64,
    label: str,
}

pub fn deadline_new(deadline_ms: i64, label: str) -> DeadlineBudget
    uses []
    pre deadline_ms >= 0
{
    return DeadlineBudget {
        deadline_ms: deadline_ms,
        label: label,
    }
}

pub fn deadline_from_budget(now_ms: i64, duration_ms: i64, label: str) -> DeadlineBudget
    uses []
    pre now_ms >= 0
    pre duration_ms > 0
{
    return DeadlineBudget {
        deadline_ms: now_ms + duration_ms,
        label: label,
    }
}

pub fn deadline_unbounded(label: str) -> DeadlineBudget
    uses []
{
    return DeadlineBudget {
        deadline_ms: 0,
        label: label,
    }
}

pub fn budget_expired(budget: DeadlineBudget, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    if budget.deadline_ms <= 0 {
        return false
    }
    return now_ms >= budget.deadline_ms
}

pub fn budget_remaining_ms(budget: DeadlineBudget, now_ms: i64) -> i64
    uses []
    pre now_ms >= 0
    post (rem) => rem >= 0
{
    if budget.deadline_ms <= 0 {
        return 0
    }
    if now_ms >= budget.deadline_ms {
        return 0
    }
    return budget.deadline_ms - now_ms
}

pub fn budget_child_cap(
    parent: DeadlineBudget,
    now_ms: i64,
    requested_ms: i64,
    child_label: str,
) -> DeadlineBudget
    uses []
    pre now_ms >= 0
    pre requested_ms >= 0
{
    let req_deadline = now_ms + requested_ms
    if parent.deadline_ms <= 0 {
        if requested_ms == 0 {
            return deadline_unbounded(child_label)
        }
        return deadline_new(req_deadline, child_label)
    }
    if requested_ms == 0 {
        return deadline_new(parent.deadline_ms, child_label)
    }
    if req_deadline < parent.deadline_ms {
        return deadline_new(req_deadline, child_label)
    }
    return deadline_new(parent.deadline_ms, child_label)
}

// ---------------------------------------------------------------------------
// 3. BatchPlan & fan_out_chunks (bounded concurrency partitioning)
// ---------------------------------------------------------------------------

pub struct BatchPlan {
    total_items: i64,
    workers: i64,
    max_concurrency: i64,
    chunk_size: i64,
    chunk_count: i64,
}

pub fn fan_out_chunks(total_items: i64, workers: i64, max_concurrency: i64) -> BatchPlan
    uses []
    pre total_items >= 0
    pre workers >= 1
    pre max_concurrency >= 1
{
    let mut effective_workers = workers
    if effective_workers > max_concurrency {
        effective_workers = max_concurrency
    }
    if total_items == 0 {
        return BatchPlan {
            total_items: 0,
            workers: effective_workers,
            max_concurrency: max_concurrency,
            chunk_size: 0,
            chunk_count: 0,
        }
    }
    if effective_workers > total_items {
        effective_workers = total_items
    }
    let chunk_size = (total_items + effective_workers - 1) / effective_workers
    let chunk_count = (total_items + chunk_size - 1) / chunk_size
    return BatchPlan {
        total_items: total_items,
        workers: effective_workers,
        max_concurrency: max_concurrency,
        chunk_size: chunk_size,
        chunk_count: chunk_count,
    }
}

pub fn chunk_start(plan: BatchPlan, index: i64) -> i64
    uses []
    pre index >= 0
{
    if index >= plan.chunk_count {
        return plan.total_items
    }
    return index * plan.chunk_size
}

pub fn chunk_len(plan: BatchPlan, index: i64) -> i64
    uses []
    pre index >= 0
{
    if index >= plan.chunk_count {
        return 0
    }
    let start = index * plan.chunk_size
    let remaining = plan.total_items - start
    if remaining < plan.chunk_size {
        return remaining
    }
    return plan.chunk_size
}

pub fn total_waves(plan: BatchPlan) -> i64
    uses []
{
    if plan.chunk_count == 0 {
        return 0
    }
    return (plan.chunk_count + plan.max_concurrency - 1) / plan.max_concurrency
}

// ---------------------------------------------------------------------------
// 4. CancelState (cooperative cancellation tracker)
// ---------------------------------------------------------------------------

pub struct CancelState {
    cancelled: bool,
    reason: str,
    requested_at_ms: i64,
    generation: i64,
}

pub fn cancel_new() -> CancelState
    uses []
{
    return CancelState {
        cancelled: false,
        reason: "",
        requested_at_ms: 0,
        generation: 0,
    }
}

pub fn cancel_request(state: CancelState, reason: str, now_ms: i64) -> CancelState
    uses []
    pre now_ms >= 0
{
    if state.cancelled {
        return state
    }
    return CancelState {
        cancelled: true,
        reason: reason,
        requested_at_ms: now_ms,
        generation: state.generation + 1,
    }
}

pub fn cancel_is_requested(state: CancelState) -> bool
    uses []
{
    return state.cancelled
}

pub fn cancel_should_abort(state: CancelState, budget: DeadlineBudget, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    if state.cancelled {
        return true
    }
    return budget_expired(budget, now_ms)
}

// ---------------------------------------------------------------------------
// 5. SupervisorPolicy (restart budget & escalation decision)
// ---------------------------------------------------------------------------

pub enum SupervisorAction {
    Restart,
    Escalate,
    Stop,
}

pub struct SupervisorPolicy {
    max_restarts: i64,
    window_ms: i64,
    restarts_in_window: i64,
    window_start_ms: i64,
    escalate_on_exhaust: bool,
}

pub struct SupervisorDecision {
    policy: SupervisorPolicy,
    action: SupervisorAction,
    delay_ms: i64,
}

pub fn supervisor_new(
    max_restarts: i64,
    window_ms: i64,
    escalate_on_exhaust: bool,
) -> SupervisorPolicy
    uses []
    pre max_restarts >= 0
    pre window_ms >= 0
{
    return SupervisorPolicy {
        max_restarts: max_restarts,
        window_ms: window_ms,
        restarts_in_window: 0,
        window_start_ms: 0,
        escalate_on_exhaust: escalate_on_exhaust,
    }
}

pub fn supervisor_action_name(action: SupervisorAction) -> str
    uses []
{
    match action {
        SupervisorAction.Restart => return "RESTART",
        SupervisorAction.Escalate => return "ESCALATE",
        SupervisorAction.Stop => return "STOP",
    }
}

pub fn supervisor_record_crash(
    policy: SupervisorPolicy,
    now_ms: i64,
    retry: RetryPolicy,
) -> SupervisorDecision
    uses []
    pre now_ms >= 0
{
    let mut start = policy.window_start_ms
    let mut count = policy.restarts_in_window
    if count == 0 || (policy.window_ms > 0 && now_ms - start >= policy.window_ms) {
        start = now_ms
        count = 0
    }

    if count < policy.max_restarts {
        let delay = backoff_delay_ms(retry, count)
        let next_policy = SupervisorPolicy {
            max_restarts: policy.max_restarts,
            window_ms: policy.window_ms,
            restarts_in_window: count + 1,
            window_start_ms: start,
            escalate_on_exhaust: policy.escalate_on_exhaust,
        }
        return SupervisorDecision {
            policy: next_policy,
            action: SupervisorAction.Restart,
            delay_ms: delay,
        }
    }

    let exhausted_policy = SupervisorPolicy {
        max_restarts: policy.max_restarts,
        window_ms: policy.window_ms,
        restarts_in_window: count,
        window_start_ms: start,
        escalate_on_exhaust: policy.escalate_on_exhaust,
    }
    if policy.escalate_on_exhaust {
        return SupervisorDecision {
            policy: exhausted_policy,
            action: SupervisorAction.Escalate,
            delay_ms: 0,
        }
    }
    return SupervisorDecision {
        policy: exhausted_policy,
        action: SupervisorAction.Stop,
        delay_ms: 0,
    }
}

// ---------------------------------------------------------------------------
// 6. CircuitBreaker state machine
// ---------------------------------------------------------------------------

pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

pub struct CircuitBreaker {
    state: BreakerState,
    failure_threshold: i64,
    success_threshold: i64,
    cooldown_ms: i64,
    failure_count: i64,
    success_count: i64,
    opened_at_ms: i64,
}

pub fn breaker_new(
    failure_threshold: i64,
    success_threshold: i64,
    cooldown_ms: i64,
) -> CircuitBreaker
    uses []
    pre failure_threshold >= 1
    pre success_threshold >= 1
    pre cooldown_ms >= 0
{
    return CircuitBreaker {
        state: BreakerState.Closed,
        failure_threshold: failure_threshold,
        success_threshold: success_threshold,
        cooldown_ms: cooldown_ms,
        failure_count: 0,
        success_count: 0,
        opened_at_ms: 0,
    }
}

pub fn breaker_state_name(state: BreakerState) -> str
    uses []
{
    match state {
        BreakerState.Closed => return "CLOSED",
        BreakerState.Open => return "OPEN",
        BreakerState.HalfOpen => return "HALF_OPEN",
    }
}

pub fn breaker_allow(cb: CircuitBreaker, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    match cb.state {
        BreakerState.Closed => return true,
        BreakerState.HalfOpen => return true,
        BreakerState.Open => return now_ms - cb.opened_at_ms >= cb.cooldown_ms,
    }
}

pub fn breaker_record_success(cb: CircuitBreaker) -> CircuitBreaker
    uses []
{
    match cb.state {
        BreakerState.Closed => return CircuitBreaker {
            state: BreakerState.Closed,
            failure_threshold: cb.failure_threshold,
            success_threshold: cb.success_threshold,
            cooldown_ms: cb.cooldown_ms,
            failure_count: 0,
            success_count: 0,
            opened_at_ms: 0,
        },
        BreakerState.HalfOpen => {
            let next_ok = cb.success_count + 1
            if next_ok >= cb.success_threshold {
                return CircuitBreaker {
                    state: BreakerState.Closed,
                    failure_threshold: cb.failure_threshold,
                    success_threshold: cb.success_threshold,
                    cooldown_ms: cb.cooldown_ms,
                    failure_count: 0,
                    success_count: 0,
                    opened_at_ms: 0,
                }
            }
            return CircuitBreaker {
                state: BreakerState.HalfOpen,
                failure_threshold: cb.failure_threshold,
                success_threshold: cb.success_threshold,
                cooldown_ms: cb.cooldown_ms,
                failure_count: 0,
                success_count: next_ok,
                opened_at_ms: cb.opened_at_ms,
            }
        },
        BreakerState.Open => return CircuitBreaker {
            state: BreakerState.HalfOpen,
            failure_threshold: cb.failure_threshold,
            success_threshold: cb.success_threshold,
            cooldown_ms: cb.cooldown_ms,
            failure_count: 0,
            success_count: 1,
            opened_at_ms: cb.opened_at_ms,
        },
    }
}

pub fn breaker_record_failure(cb: CircuitBreaker, now_ms: i64) -> CircuitBreaker
    uses []
    pre now_ms >= 0
{
    match cb.state {
        BreakerState.Closed => {
            let next_fail = cb.failure_count + 1
            if next_fail >= cb.failure_threshold {
                return CircuitBreaker {
                    state: BreakerState.Open,
                    failure_threshold: cb.failure_threshold,
                    success_threshold: cb.success_threshold,
                    cooldown_ms: cb.cooldown_ms,
                    failure_count: next_fail,
                    success_count: 0,
                    opened_at_ms: now_ms,
                }
            }
            return CircuitBreaker {
                state: BreakerState.Closed,
                failure_threshold: cb.failure_threshold,
                success_threshold: cb.success_threshold,
                cooldown_ms: cb.cooldown_ms,
                failure_count: next_fail,
                success_count: 0,
                opened_at_ms: 0,
            }
        },
        BreakerState.HalfOpen => return CircuitBreaker {
            state: BreakerState.Open,
            failure_threshold: cb.failure_threshold,
            success_threshold: cb.success_threshold,
            cooldown_ms: cb.cooldown_ms,
            failure_count: cb.failure_count + 1,
            success_count: 0,
            opened_at_ms: now_ms,
        },
        BreakerState.Open => return CircuitBreaker {
            state: BreakerState.Open,
            failure_threshold: cb.failure_threshold,
            success_threshold: cb.success_threshold,
            cooldown_ms: cb.cooldown_ms,
            failure_count: cb.failure_count + 1,
            success_count: 0,
            opened_at_ms: now_ms,
        },
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

pub fn test_retry_backoff_no_jitter_and_cap() {
    let p = retry_policy_new(4, 100, 350, 0, 42)
    assert_eq(backoff_delay_ms(p, 0), 100)
    assert_eq(backoff_delay_ms(p, 1), 200)
    assert_eq(backoff_delay_ms(p, 2), 350)
    assert_eq(backoff_delay_ms(p, 5), 350)

    assert(should_retry(p, 0, true))
    assert(should_retry(p, 3, true))
    assert(!should_retry(p, 4, true))
    assert(!should_retry(p, 0, false))
}

pub fn test_retry_backoff_deterministic_jitter() {
    let p = retry_policy_new(5, 200, 2000, 25, 999)
    let d1 = backoff_delay_ms(p, 2)
    let d2 = backoff_delay_ms(p, 2)
    assert_eq(d1, d2)
    // Raw exponential delay at attempt 2 is 800ms; with 25% downward jitter: [600, 800]
    assert(d1 >= 600 && d1 <= 800)

    let def = retry_policy_default()
    let d0 = backoff_delay_ms(def, 0)
    assert(d0 >= 80 && d0 <= 100)
}

pub fn test_deadline_budget_and_child_cap() {
    let parent = deadline_from_budget(1000, 500, "req")
    assert_eq(budget_remaining_ms(parent, 1200), 300)
    assert(!budget_expired(parent, 1499))
    assert(budget_expired(parent, 1500))
    assert_eq(budget_remaining_ms(parent, 1600), 0)

    // Child requests 1000ms but must be capped at parent deadline (1500ms)
    let capped = budget_child_cap(parent, 1100, 1000, "db")
    assert_eq(capped.deadline_ms, 1500)

    // Child requests 200ms which is tighter than parent deadline
    let tighter = budget_child_cap(parent, 1100, 200, "cache")
    assert_eq(tighter.deadline_ms, 1300)

    // Unbounded parent never expires
    let unb = deadline_unbounded("bg")
    assert(!budget_expired(unb, 999999))
    assert_eq(budget_remaining_ms(unb, 999999), 0)
}

pub fn test_fan_out_chunks_partitioning() {
    let plan = fan_out_chunks(10, 8, 4)
    assert_eq(plan.workers, 4)
    assert_eq(plan.chunk_size, 3)
    assert_eq(plan.chunk_count, 4)
    assert_eq(chunk_start(plan, 0), 0)
    assert_eq(chunk_len(plan, 0), 3)
    assert_eq(chunk_start(plan, 3), 9)
    assert_eq(chunk_len(plan, 3), 1)
    assert_eq(chunk_len(plan, 4), 0)
    assert_eq(total_waves(plan), 1)

    let empty = fan_out_chunks(0, 4, 4)
    assert_eq(empty.chunk_count, 0)
    assert_eq(total_waves(empty), 0)
}

pub fn test_cancel_state_and_deadline_abort() {
    let budget = deadline_from_budget(100, 50, "op")
    let c0 = cancel_new()
    assert(!cancel_is_requested(c0))
    assert(!cancel_should_abort(c0, budget, 120))
    assert(cancel_should_abort(c0, budget, 150))

    let c1 = cancel_request(c0, "shutdown", 110)
    assert(cancel_is_requested(c1))
    assert_str_eq(c1.reason, "shutdown")
    assert_eq(c1.generation, 1)
    assert(cancel_should_abort(c1, budget, 120))

    // Idempotent second cancel preserves original reason & generation
    let c2 = cancel_request(c1, "duplicate", 130)
    assert_str_eq(c2.reason, "shutdown")
    assert_eq(c2.generation, 1)
}

pub fn test_supervisor_restart_budget_and_escalation() {
    let retry = retry_policy_new(5, 50, 500, 0, 1)
    let sup0 = supervisor_new(2, 1000, true)

    let d1 = supervisor_record_crash(sup0, 100, retry)
    assert_str_eq(supervisor_action_name(d1.action), "RESTART")
    assert_eq(d1.delay_ms, 50)

    let d2 = supervisor_record_crash(d1.policy, 200, retry)
    assert_str_eq(supervisor_action_name(d2.action), "RESTART")
    assert_eq(d2.delay_ms, 100)

    // Third crash inside window exceeds budget -> Escalate
    let d3 = supervisor_record_crash(d2.policy, 300, retry)
    assert_str_eq(supervisor_action_name(d3.action), "ESCALATE")
    assert_eq(d3.delay_ms, 0)

    // Crash after window expires resets budget
    let d4 = supervisor_record_crash(d3.policy, 1200, retry)
    assert_str_eq(supervisor_action_name(d4.action), "RESTART")
    assert_eq(d4.delay_ms, 50)
}

pub fn test_circuit_breaker_transitions() {
    let cb0 = breaker_new(2, 2, 500)
    assert_str_eq(breaker_state_name(cb0.state), "CLOSED")
    assert(breaker_allow(cb0, 0))

    let cb1 = breaker_record_failure(cb0, 100)
    assert_str_eq(breaker_state_name(cb1.state), "CLOSED")

    let cb2 = breaker_record_failure(cb1, 200)
    assert_str_eq(breaker_state_name(cb2.state), "OPEN")
    assert(!breaker_allow(cb2, 400))
    assert(breaker_allow(cb2, 700))

    // Probe success moves OPEN -> HALF_OPEN -> CLOSED
    let cb3 = breaker_record_success(cb2)
    assert_str_eq(breaker_state_name(cb3.state), "HALF_OPEN")
    let cb4 = breaker_record_success(cb3)
    assert_str_eq(breaker_state_name(cb4.state), "CLOSED")

    // Failure while HALF_OPEN immediately re-opens
    let cb_half = breaker_record_success(cb2)
    let cb_reopen = breaker_record_failure(cb_half, 800)
    assert_str_eq(breaker_state_name(cb_reopen.state), "OPEN")
}
