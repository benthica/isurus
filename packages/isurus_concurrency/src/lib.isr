mod isurus_concurrency

// Structured Concurrency & Reactor Ergonomics for Isurus (0-capability pure library).
//
// Building blocks:
//   - DeadlineBudget: monotonic deadline tracking, remaining ms, child clamping
//   - CancelToken: parent-child hierarchical cancellation propagation & reason tracking
//   - TaskGroup: nursery state machine with bounded concurrency, fail-fast, and drain check
//   - BackpressureQueue: bounded queue depth, 503 load-shedding, retry-after calculation
//   - FanOutPlan: parallel batch partitioner & quorum evaluator

// ---------------------------------------------------------------------------
// 1. DeadlineBudget
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct DeadlineBudget {
    deadline_ms: i64,
    label: str,
}

pub fn deadline_new(deadline_ms: i64, label: str) -> DeadlineBudget
    uses []
    pre deadline_ms >= 0
    post (d) => d.deadline_ms == deadline_ms
{
    return DeadlineBudget {
        deadline_ms: deadline_ms,
        label: label,
    }
}

pub fn deadline_from_budget(now_ms: i64, budget_ms: i64, label: str) -> DeadlineBudget
    uses []
    pre now_ms >= 0
    pre budget_ms > 0
    post (d) => d.deadline_ms == now_ms + budget_ms
{
    return DeadlineBudget {
        deadline_ms: now_ms + budget_ms,
        label: label,
    }
}

pub fn deadline_unbounded(label: str) -> DeadlineBudget
    uses []
    post (d) => d.deadline_ms == 0
{
    return DeadlineBudget {
        deadline_ms: 0,
        label: label,
    }
}

pub fn deadline_is_bounded(d: DeadlineBudget) -> bool
    uses []
{
    return d.deadline_ms > 0
}

pub fn deadline_is_expired(d: DeadlineBudget, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    if d.deadline_ms <= 0 {
        return false
    }
    return now_ms >= d.deadline_ms
}

pub fn deadline_remaining_ms(d: DeadlineBudget, now_ms: i64) -> i64
    uses []
    pre now_ms >= 0
    post (rem) => rem >= 0
{
    if d.deadline_ms <= 0 {
        return 0
    }
    if now_ms >= d.deadline_ms {
        return 0
    }
    return d.deadline_ms - now_ms
}

#[no_heap]
pub fn clamp_deadline_ms(parent_ms: i64, requested_ms: i64) -> i64
    uses []
    pre parent_ms >= 0
    pre requested_ms >= 0
    post (out) => out >= 0
{
    if parent_ms == 0 {
        return requested_ms
    }
    if requested_ms == 0 {
        return parent_ms
    }
    if parent_ms < requested_ms {
        return parent_ms
    }
    return requested_ms
}

pub fn deadline_child(parent: DeadlineBudget, requested_deadline_ms: i64, child_label: str) -> DeadlineBudget
    uses []
    pre requested_deadline_ms >= 0
    post (child) => child.deadline_ms >= 0
{
    let clamped: i64 = clamp_deadline_ms(parent.deadline_ms, requested_deadline_ms)
    return DeadlineBudget {
        deadline_ms: clamped,
        label: child_label,
    }
}

pub fn deadline_child_budget(
    parent: DeadlineBudget,
    now_ms: i64,
    child_budget_ms: i64,
    child_label: str,
) -> DeadlineBudget
    uses []
    pre now_ms >= 0
    pre child_budget_ms >= 0
    post (child) => child.deadline_ms >= 0
{
    let mut requested: i64 = 0
    if child_budget_ms > 0 {
        requested = now_ms + child_budget_ms
    }
    let clamped: i64 = clamp_deadline_ms(parent.deadline_ms, requested)
    return DeadlineBudget {
        deadline_ms: clamped,
        label: child_label,
    }
}

// ---------------------------------------------------------------------------
// 2. CancelToken
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct CancelToken {
    id: str,
    parent_id: str,
    cancelled: bool,
    propagated: bool,
    reason: str,
}

pub fn cancel_root(id: str) -> CancelToken
    uses []
{
    return CancelToken {
        id: id,
        parent_id: "",
        cancelled: false,
        propagated: false,
        reason: "",
    }
}

pub fn cancel_child(parent: CancelToken, child_id: str) -> CancelToken
    uses []
{
    if parent.cancelled {
        return CancelToken {
            id: child_id,
            parent_id: parent.id,
            cancelled: true,
            propagated: true,
            reason: parent.reason,
        }
    }
    return CancelToken {
        id: child_id,
        parent_id: parent.id,
        cancelled: false,
        propagated: false,
        reason: "",
    }
}

pub fn cancel_trigger(tok: CancelToken, reason: str) -> CancelToken
    uses []
{
    if tok.cancelled {
        return tok
    }
    return CancelToken {
        id: tok.id,
        parent_id: tok.parent_id,
        cancelled: true,
        propagated: tok.propagated,
        reason: reason,
    }
}

pub fn cancel_sync(parent: CancelToken, child: CancelToken) -> CancelToken
    uses []
{
    if child.cancelled {
        return child
    }
    if parent.cancelled {
        return CancelToken {
            id: child.id,
            parent_id: child.parent_id,
            cancelled: true,
            propagated: true,
            reason: parent.reason,
        }
    }
    return child
}

pub fn cancel_is_cancelled(tok: CancelToken) -> bool
    uses []
{
    return tok.cancelled
}

pub fn cancel_effective_reason(tok: CancelToken) -> str
    uses []
{
    return tok.reason
}

// ---------------------------------------------------------------------------
// 3. TaskGroup / Nursery state machine
// ---------------------------------------------------------------------------

#[derive(Json)]
pub enum GroupPhase {
    Open,
    Draining,
    Cancelling,
    Closed,
}

#[derive(Json)]
pub enum TaskOutcome {
    Succeeded,
    Failed(str),
    Cancelled,
}

#[derive(Json)]
pub struct TaskGroup {
    name: str,
    phase: GroupPhase,
    max_concurrency: i64,
    active: i64,
    completed: i64,
    failed: i64,
    cancelled: i64,
    fail_fast: bool,
    first_error: str,
    cancel_token: CancelToken,
    deadline: DeadlineBudget,
}

#[derive(Json)]
pub struct SpawnDecision {
    allowed: bool,
    reason: str,
    group: TaskGroup,
}

pub fn group_phase_code(phase: GroupPhase) -> i64
    uses []
{
    match phase {
        GroupPhase.Open => return 0,
        GroupPhase.Draining => return 1,
        GroupPhase.Cancelling => return 2,
        GroupPhase.Closed => return 3,
    }
}

pub fn group_new(
    name: str,
    max_concurrency: i64,
    fail_fast: bool,
    deadline: DeadlineBudget,
    root_cancel: CancelToken,
) -> TaskGroup
    uses []
    pre max_concurrency > 0
{
    let mut initial_phase: GroupPhase = GroupPhase.Open
    if root_cancel.cancelled {
        initial_phase = GroupPhase.Closed
    }
    return TaskGroup {
        name: name,
        phase: initial_phase,
        max_concurrency: max_concurrency,
        active: 0,
        completed: 0,
        failed: 0,
        cancelled: 0,
        fail_fast: fail_fast,
        first_error: root_cancel.reason,
        cancel_token: root_cancel,
        deadline: deadline,
    }
}

pub fn group_can_spawn(g: TaskGroup, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    if group_phase_code(g.phase) != 0 {
        return false
    }
    if g.cancel_token.cancelled {
        return false
    }
    if deadline_is_expired(g.deadline, now_ms) {
        return false
    }
    return g.active < g.max_concurrency
}

pub fn group_spawn(g: TaskGroup, now_ms: i64) -> SpawnDecision
    uses []
    pre now_ms >= 0
{
    if g.cancel_token.cancelled {
        return SpawnDecision {
            allowed: false,
            reason: "group cancelled",
            group: g,
        }
    }
    if deadline_is_expired(g.deadline, now_ms) {
        let next_tok = cancel_trigger(g.cancel_token, "deadline expired")
        let mut next_phase: GroupPhase = GroupPhase.Cancelling
        if g.active == 0 {
            next_phase = GroupPhase.Closed
        }
        let mut next_err: str = g.first_error
        if str_len(next_err) == 0 {
            next_err = "deadline expired"
        }
        return SpawnDecision {
            allowed: false,
            reason: "deadline expired",
            group: TaskGroup {
                name: g.name,
                phase: next_phase,
                max_concurrency: g.max_concurrency,
                active: g.active,
                completed: g.completed,
                failed: g.failed,
                cancelled: g.cancelled,
                fail_fast: g.fail_fast,
                first_error: next_err,
                cancel_token: next_tok,
                deadline: g.deadline,
            },
        }
    }
    if group_phase_code(g.phase) != 0 {
        return SpawnDecision {
            allowed: false,
            reason: "group not open",
            group: g,
        }
    }
    if g.active >= g.max_concurrency {
        return SpawnDecision {
            allowed: false,
            reason: "concurrency limit reached",
            group: g,
        }
    }
    return SpawnDecision {
        allowed: true,
        reason: "ok",
        group: TaskGroup {
            name: g.name,
            phase: g.phase,
            max_concurrency: g.max_concurrency,
            active: g.active + 1,
            completed: g.completed,
            failed: g.failed,
            cancelled: g.cancelled,
            fail_fast: g.fail_fast,
            first_error: g.first_error,
            cancel_token: g.cancel_token,
            deadline: g.deadline,
        },
    }
}

pub fn group_complete(g: TaskGroup, outcome: TaskOutcome) -> TaskGroup
    uses []
{
    let mut next_active: i64 = 0
    if g.active > 0 {
        next_active = g.active - 1
    }
    let mut next_completed: i64 = g.completed
    let mut next_failed: i64 = g.failed
    let mut next_cancelled: i64 = g.cancelled
    let mut next_err: str = g.first_error
    let mut next_tok: CancelToken = g.cancel_token
    let mut next_phase: GroupPhase = g.phase

    match outcome {
        TaskOutcome.Succeeded => {
            next_completed = next_completed + 1
        }
        TaskOutcome.Failed(err) => {
            next_failed = next_failed + 1
            if str_len(next_err) == 0 {
                next_err = err
            }
            if g.fail_fast {
                next_tok = cancel_trigger(next_tok, err)
                next_phase = GroupPhase.Cancelling
            }
        }
        TaskOutcome.Cancelled => {
            next_cancelled = next_cancelled + 1
        }
    }

    let pcode: i64 = group_phase_code(next_phase)
    if next_active == 0 && (pcode == 1 || pcode == 2) {
        next_phase = GroupPhase.Closed
    }

    return TaskGroup {
        name: g.name,
        phase: next_phase,
        max_concurrency: g.max_concurrency,
        active: next_active,
        completed: next_completed,
        failed: next_failed,
        cancelled: next_cancelled,
        fail_fast: g.fail_fast,
        first_error: next_err,
        cancel_token: next_tok,
        deadline: g.deadline,
    }
}

pub fn group_begin_drain(g: TaskGroup) -> TaskGroup
    uses []
{
    if group_phase_code(g.phase) != 0 {
        return g
    }
    let mut next_phase: GroupPhase = GroupPhase.Draining
    if g.active == 0 {
        next_phase = GroupPhase.Closed
    }
    return TaskGroup {
        name: g.name,
        phase: next_phase,
        max_concurrency: g.max_concurrency,
        active: g.active,
        completed: g.completed,
        failed: g.failed,
        cancelled: g.cancelled,
        fail_fast: g.fail_fast,
        first_error: g.first_error,
        cancel_token: g.cancel_token,
        deadline: g.deadline,
    }
}

pub fn group_cancel(g: TaskGroup, reason: str) -> TaskGroup
    uses []
{
    let next_tok = cancel_trigger(g.cancel_token, reason)
    let mut next_err: str = g.first_error
    if str_len(next_err) == 0 {
        next_err = reason
    }
    let mut next_phase: GroupPhase = GroupPhase.Cancelling
    if g.active == 0 {
        next_phase = GroupPhase.Closed
    }
    return TaskGroup {
        name: g.name,
        phase: next_phase,
        max_concurrency: g.max_concurrency,
        active: g.active,
        completed: g.completed,
        failed: g.failed,
        cancelled: g.cancelled,
        fail_fast: g.fail_fast,
        first_error: next_err,
        cancel_token: next_tok,
        deadline: g.deadline,
    }
}

pub fn group_is_drained(g: TaskGroup) -> bool
    uses []
{
    return g.active == 0 && group_phase_code(g.phase) == 3
}

pub fn group_total_finished(g: TaskGroup) -> i64
    uses []
    post (n) => n >= 0
{
    return g.completed + g.failed + g.cancelled
}

// ---------------------------------------------------------------------------
// 4. BackpressureQueue
// ---------------------------------------------------------------------------

#[derive(Json)]
pub enum AdmitVerdict {
    Admit,
    ShedLoad,
    RejectedClosed,
    RejectedExpired,
}

#[derive(Json)]
pub struct BackpressureQueue {
    max_depth: i64,
    depth: i64,
    high_watermark: i64,
    avg_service_ms: i64,
    accepted_total: i64,
    shed_total: i64,
    closed: bool,
}

#[derive(Json)]
pub struct EnqueueDecision {
    verdict: AdmitVerdict,
    http_status: i64,
    retry_after_ms: i64,
    queue: BackpressureQueue,
}

pub fn admit_verdict_code(v: AdmitVerdict) -> i64
    uses []
{
    match v {
        AdmitVerdict.Admit => return 0,
        AdmitVerdict.ShedLoad => return 1,
        AdmitVerdict.RejectedClosed => return 2,
        AdmitVerdict.RejectedExpired => return 3,
    }
}

pub fn bp_queue_new(max_depth: i64, high_watermark: i64, avg_service_ms: i64) -> BackpressureQueue
    uses []
    pre max_depth > 0
    pre high_watermark >= 1 && high_watermark <= max_depth
    pre avg_service_ms >= 1
{
    return BackpressureQueue {
        max_depth: max_depth,
        depth: 0,
        high_watermark: high_watermark,
        avg_service_ms: avg_service_ms,
        accepted_total: 0,
        shed_total: 0,
        closed: false,
    }
}

#[no_heap]
pub fn bp_retry_after_ms(depth: i64, avg_service_ms: i64) -> i64
    uses []
    pre depth >= 0
    pre avg_service_ms >= 1
    post (ms) => ms >= avg_service_ms
{
    return (depth + 1) * avg_service_ms
}

pub fn bp_should_shed(q: BackpressureQueue) -> bool
    uses []
{
    return q.depth >= q.max_depth
}

pub fn bp_is_pressured(q: BackpressureQueue) -> bool
    uses []
{
    return q.depth >= q.high_watermark
}

pub fn bp_enqueue(
    q: BackpressureQueue,
    deadline: DeadlineBudget,
    now_ms: i64,
    cancelled: bool,
) -> EnqueueDecision
    uses []
    pre now_ms >= 0
{
    if q.closed {
        let retry_closed: i64 = bp_retry_after_ms(q.depth, q.avg_service_ms)
        return EnqueueDecision {
            verdict: AdmitVerdict.RejectedClosed,
            http_status: 503,
            retry_after_ms: retry_closed,
            queue: BackpressureQueue {
                max_depth: q.max_depth,
                depth: q.depth,
                high_watermark: q.high_watermark,
                avg_service_ms: q.avg_service_ms,
                accepted_total: q.accepted_total,
                shed_total: q.shed_total + 1,
                closed: true,
            },
        }
    }
    if cancelled || deadline_is_expired(deadline, now_ms) {
        return EnqueueDecision {
            verdict: AdmitVerdict.RejectedExpired,
            http_status: 504,
            retry_after_ms: 0,
            queue: BackpressureQueue {
                max_depth: q.max_depth,
                depth: q.depth,
                high_watermark: q.high_watermark,
                avg_service_ms: q.avg_service_ms,
                accepted_total: q.accepted_total,
                shed_total: q.shed_total + 1,
                closed: q.closed,
            },
        }
    }
    if bp_should_shed(q) {
        let retry_ms: i64 = bp_retry_after_ms(q.depth, q.avg_service_ms)
        return EnqueueDecision {
            verdict: AdmitVerdict.ShedLoad,
            http_status: 503,
            retry_after_ms: retry_ms,
            queue: BackpressureQueue {
                max_depth: q.max_depth,
                depth: q.depth,
                high_watermark: q.high_watermark,
                avg_service_ms: q.avg_service_ms,
                accepted_total: q.accepted_total,
                shed_total: q.shed_total + 1,
                closed: q.closed,
            },
        }
    }
    return EnqueueDecision {
        verdict: AdmitVerdict.Admit,
        http_status: 200,
        retry_after_ms: 0,
        queue: BackpressureQueue {
            max_depth: q.max_depth,
            depth: q.depth + 1,
            high_watermark: q.high_watermark,
            avg_service_ms: q.avg_service_ms,
            accepted_total: q.accepted_total + 1,
            shed_total: q.shed_total,
            closed: q.closed,
        },
    }
}

pub fn bp_dequeue(q: BackpressureQueue) -> BackpressureQueue
    uses []
{
    let mut next_depth: i64 = 0
    if q.depth > 0 {
        next_depth = q.depth - 1
    }
    return BackpressureQueue {
        max_depth: q.max_depth,
        depth: next_depth,
        high_watermark: q.high_watermark,
        avg_service_ms: q.avg_service_ms,
        accepted_total: q.accepted_total,
        shed_total: q.shed_total,
        closed: q.closed,
    }
}

pub fn bp_close(q: BackpressureQueue) -> BackpressureQueue
    uses []
{
    return BackpressureQueue {
        max_depth: q.max_depth,
        depth: q.depth,
        high_watermark: q.high_watermark,
        avg_service_ms: q.avg_service_ms,
        accepted_total: q.accepted_total,
        shed_total: q.shed_total,
        closed: true,
    }
}

// ---------------------------------------------------------------------------
// 5. FanOutPlan
// ---------------------------------------------------------------------------

#[derive(Json)]
pub enum QuorumStatus {
    Pending,
    Reached,
    Impossible,
}

#[derive(Json)]
pub struct FanOutPlan {
    total_items: i64,
    batch_size: i64,
    batch_count: i64,
    quorum: i64,
}

pub fn quorum_status_code(status: QuorumStatus) -> i64
    uses []
{
    match status {
        QuorumStatus.Pending => return 0,
        QuorumStatus.Reached => return 1,
        QuorumStatus.Impossible => return 2,
    }
}

pub fn fanout_plan_new(total_items: i64, batch_size: i64, quorum: i64) -> FanOutPlan
    uses []
    pre total_items >= 0
    pre batch_size > 0
    pre quorum >= 0 && quorum <= total_items
    post (p) => p.batch_count >= 0
{
    let mut batches: i64 = 0
    if total_items > 0 {
        batches = (total_items + batch_size - 1) / batch_size
    }
    return FanOutPlan {
        total_items: total_items,
        batch_size: batch_size,
        batch_count: batches,
        quorum: quorum,
    }
}

pub fn fanout_batch_start(plan: FanOutPlan, batch_index: i64) -> i64
    uses []
    pre batch_index >= 0
    post (start) => start >= 0
{
    return batch_index * plan.batch_size
}

pub fn fanout_batch_size_at(plan: FanOutPlan, batch_index: i64) -> i64
    uses []
    pre batch_index >= 0
    post (sz) => sz >= 0 && sz <= plan.batch_size
{
    let start: i64 = batch_index * plan.batch_size
    if start >= plan.total_items {
        return 0
    }
    let rem: i64 = plan.total_items - start
    if rem < plan.batch_size {
        return rem
    }
    return plan.batch_size
}

pub fn fanout_eval_quorum(plan: FanOutPlan, succeeded: i64, failed: i64) -> QuorumStatus
    uses []
    pre succeeded >= 0
    pre failed >= 0
{
    if succeeded >= plan.quorum {
        return QuorumStatus.Reached
    }
    let max_possible: i64 = plan.total_items - failed
    if max_possible < plan.quorum {
        return QuorumStatus.Impossible
    }
    return QuorumStatus.Pending
}

// ---------------------------------------------------------------------------
// Built-in unit tests (run via `isurus test`)
// ---------------------------------------------------------------------------

pub fn test_deadline_budget_and_clamping() {
    let parent = deadline_from_budget(1000, 500, "http-req")
    assert_eq(parent.deadline_ms, 1500)
    assert(deadline_is_bounded(parent))
    assert(!deadline_is_expired(parent, 1499))
    assert(deadline_is_expired(parent, 1500))
    assert_eq(deadline_remaining_ms(parent, 1200), 300)
    assert_eq(deadline_remaining_ms(parent, 1600), 0)

    // Child requesting a longer deadline is clamped to parent's 1500ms.
    let child_clamped = deadline_child_budget(parent, 1100, 800, "db-query")
    assert_eq(child_clamped.deadline_ms, 1500)

    // Child requesting a shorter deadline keeps its own tighter bound.
    let child_tighter = deadline_child_budget(parent, 1100, 150, "cache-get")
    assert_eq(child_tighter.deadline_ms, 1250)

    // Unbounded parent adopts child deadline.
    let unb = deadline_unbounded("bg-root")
    assert(!deadline_is_bounded(unb))
    assert(!deadline_is_expired(unb, 999999))
    let child_from_unb = deadline_child(unb, 2000, "bg-step")
    assert_eq(child_from_unb.deadline_ms, 2000)
}

pub fn test_cancel_token_hierarchy() {
    let root = cancel_root("req-1")
    let child = cancel_child(root, "req-1/db")
    assert(!cancel_is_cancelled(root))
    assert(!cancel_is_cancelled(child))

    let root_cancelled = cancel_trigger(root, "client disconnect")
    assert(cancel_is_cancelled(root_cancelled))
    assert_str_eq(cancel_effective_reason(root_cancelled), "client disconnect")

    // Triggering again preserves the original cancellation reason.
    let root_again = cancel_trigger(root_cancelled, "second reason")
    assert_str_eq(cancel_effective_reason(root_again), "client disconnect")

    // Propagate parent cancellation to existing child.
    let child_synced = cancel_sync(root_cancelled, child)
    assert(cancel_is_cancelled(child_synced))
    assert(child_synced.propagated)
    assert_str_eq(cancel_effective_reason(child_synced), "client disconnect")

    // New child spawned from an already-cancelled parent starts cancelled.
    let late_child = cancel_child(root_cancelled, "req-1/late")
    assert(cancel_is_cancelled(late_child))
    assert(late_child.propagated)
}

pub fn test_task_group_bounded_concurrency_and_drain() {
    let dl = deadline_from_budget(100, 1000, "nursery")
    let tok = cancel_root("nursery-1")
    let g0 = group_new("workers", 2, false, dl, tok)

    let s1 = group_spawn(g0, 100)
    assert(s1.allowed)
    assert_eq(s1.group.active, 1)

    let s2 = group_spawn(s1.group, 100)
    assert(s2.allowed)
    assert_eq(s2.group.active, 2)

    // Third concurrent task blocked by max_concurrency = 2.
    let s3 = group_spawn(s2.group, 100)
    assert(!s3.allowed)
    assert_str_eq(s3.reason, "concurrency limit reached")

    // Begin drain rejects new tasks even after a slot frees.
    let draining = group_begin_drain(s3.group)
    assert_eq(group_phase_code(draining.phase), 1)
    let after_one = group_complete(draining, TaskOutcome.Succeeded)
    assert_eq(after_one.active, 1)
    assert(!group_is_drained(after_one))
    let s4 = group_spawn(after_one, 120)
    assert(!s4.allowed)

    let done = group_complete(after_one, TaskOutcome.Succeeded)
    assert(group_is_drained(done))
    assert_eq(group_total_finished(done), 2)
}

pub fn test_task_group_fail_fast_cancellation() {
    let dl = deadline_from_budget(0, 500, "ff-group")
    let tok = cancel_root("ff-root")
    let g0 = group_new("fanout", 3, true, dl, tok)

    let s1 = group_spawn(g0, 10)
    let s2 = group_spawn(s1.group, 10)
    assert_eq(s2.group.active, 2)

    let failed = group_complete(s2.group, TaskOutcome.Failed("upstream 500"))
    assert(failed.cancel_token.cancelled)
    assert_str_eq(failed.first_error, "upstream 500")
    assert_eq(group_phase_code(failed.phase), 2)
    assert(!group_can_spawn(failed, 20))

    let closed = group_complete(failed, TaskOutcome.Cancelled)
    assert(group_is_drained(closed))
    assert_eq(closed.failed, 1)
    assert_eq(closed.cancelled, 1)
}

pub fn test_backpressure_queue_shed_load_and_retry_after() {
    let dl = deadline_from_budget(100, 500, "req")
    let q0 = bp_queue_new(2, 1, 25)
    assert(!bp_is_pressured(q0))
    assert(!bp_should_shed(q0))

    let d1 = bp_enqueue(q0, dl, 100, false)
    assert_eq(admit_verdict_code(d1.verdict), 0)
    assert_eq(d1.http_status, 200)
    assert(bp_is_pressured(d1.queue))

    let d2 = bp_enqueue(d1.queue, dl, 100, false)
    assert_eq(admit_verdict_code(d2.verdict), 0)
    assert(bp_should_shed(d2.queue))

    // Queue full -> 503 with Retry-After = (2 + 1) * 25 = 75ms.
    let d3 = bp_enqueue(d2.queue, dl, 100, false)
    assert_eq(admit_verdict_code(d3.verdict), 1)
    assert_eq(d3.http_status, 503)
    assert_eq(d3.retry_after_ms, 75)
    assert_eq(d3.queue.shed_total, 1)

    // Expired deadline -> 504.
    let d4 = bp_enqueue(d3.queue, dl, 600, false)
    assert_eq(admit_verdict_code(d4.verdict), 3)
    assert_eq(d4.http_status, 504)

    // Dequeue opens a slot; closing rejects with 503.
    let q_deq = bp_dequeue(d4.queue)
    assert_eq(q_deq.depth, 1)
    let q_closed = bp_close(q_deq)
    let d5 = bp_enqueue(q_closed, dl, 100, false)
    assert_eq(admit_verdict_code(d5.verdict), 2)
    assert_eq(d5.http_status, 503)
}

pub fn test_fanout_plan_batches_and_quorum() {
    let plan = fanout_plan_new(10, 4, 7)
    assert_eq(plan.batch_count, 3)
    assert_eq(fanout_batch_start(plan, 0), 0)
    assert_eq(fanout_batch_size_at(plan, 0), 4)
    assert_eq(fanout_batch_start(plan, 1), 4)
    assert_eq(fanout_batch_size_at(plan, 1), 4)
    assert_eq(fanout_batch_start(plan, 2), 8)
    assert_eq(fanout_batch_size_at(plan, 2), 2)
    assert_eq(fanout_batch_size_at(plan, 3), 0)

    assert_eq(quorum_status_code(fanout_eval_quorum(plan, 5, 2)), 0)
    assert_eq(quorum_status_code(fanout_eval_quorum(plan, 7, 1)), 1)
    assert_eq(quorum_status_code(fanout_eval_quorum(plan, 2, 4)), 2)
}

pub fn test_json_serde_roundtrip_primitives() {
    let dl = deadline_from_budget(1000, 250, "rpc")
    let dl_json = DeadlineBudget_to_json(dl)
    match DeadlineBudget_from_json(dl_json) {
        Ok(decoded) => {
            assert_eq(decoded.deadline_ms, 1250)
            assert_str_eq(decoded.label, "rpc")
        }
        Err(_e) => assert(false),
    }

    let tok = cancel_trigger(cancel_root("t-1"), "timeout")
    let tok_json = CancelToken_to_json(tok)
    match CancelToken_from_json(tok_json) {
        Ok(decoded_tok) => {
            assert(decoded_tok.cancelled)
            assert_str_eq(decoded_tok.reason, "timeout")
        }
        Err(_e) => assert(false),
    }
}
