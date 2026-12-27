mod isurus_async_std

// Pure zero-capability structured async primitives matching runtime/isurus_async_runtime.h.
//
// Primitives:
//   - TimeoutBudget: monotonic deadline clamping & remaining budget calculation
//   - CancelToken: parent->child hierarchical cancellation propagation
//   - TaskGroup: bounded structured task nursery with drain/cancel state machine
//   - BoundedChannel: bounded MPMC queue backpressure & graceful close state model
//   - SelectOutcome: outcome classification for multi-handle select_first races

// ---------------------------------------------------------------------------
// 1. TimeoutBudget
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct TimeoutBudget {
    deadline_ms: i64,
    label: str,
}

pub fn timeout_new(deadline_ms: i64, label: str) -> TimeoutBudget
    uses []
    pre deadline_ms >= 0
    post (b) => b.deadline_ms == deadline_ms
{
    return TimeoutBudget {
        deadline_ms: deadline_ms,
        label: label,
    }
}

pub fn timeout_from_now(now_ms: i64, budget_ms: i64, label: str) -> TimeoutBudget
    uses []
    pre now_ms >= 0
    pre budget_ms > 0
    post (b) => b.deadline_ms == now_ms + budget_ms
{
    return TimeoutBudget {
        deadline_ms: now_ms + budget_ms,
        label: label,
    }
}

pub fn timeout_unbounded(label: str) -> TimeoutBudget
    uses []
    post (b) => b.deadline_ms == 0
{
    return TimeoutBudget {
        deadline_ms: 0,
        label: label,
    }
}

pub fn timeout_is_bounded(b: TimeoutBudget) -> bool
    uses []
{
    return b.deadline_ms > 0
}

pub fn timeout_is_expired(b: TimeoutBudget, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    if b.deadline_ms <= 0 {
        return false
    }
    return now_ms >= b.deadline_ms
}

pub fn timeout_remaining_ms(b: TimeoutBudget, now_ms: i64) -> i64
    uses []
    pre now_ms >= 0
    post (rem) => rem >= 0
{
    if b.deadline_ms <= 0 {
        return 0
    }
    if now_ms >= b.deadline_ms {
        return 0
    }
    return b.deadline_ms - now_ms
}

#[no_heap]
pub fn timeout_clamp_ms(parent_ms: i64, child_ms: i64) -> i64
    uses []
    pre parent_ms >= 0
    pre child_ms >= 0
    post (out) => out >= 0
{
    if parent_ms == 0 {
        return child_ms
    }
    if child_ms == 0 {
        return parent_ms
    }
    if parent_ms < child_ms {
        return parent_ms
    }
    return child_ms
}

pub fn timeout_derive_child(parent: TimeoutBudget, requested_ms: i64, child_label: str) -> TimeoutBudget
    uses []
    pre requested_ms >= 0
    post (child) => child.deadline_ms >= 0
{
    let clamped: i64 = timeout_clamp_ms(parent.deadline_ms, requested_ms)
    return TimeoutBudget {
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
    deadline_ms: i64,
}

pub fn cancel_token_root(id: str, deadline_ms: i64) -> CancelToken
    uses []
    pre deadline_ms >= 0
    post (t) => !t.cancelled && t.deadline_ms == deadline_ms
{
    return CancelToken {
        id: id,
        parent_id: "",
        cancelled: false,
        propagated: false,
        reason: "",
        deadline_ms: deadline_ms,
    }
}

pub fn async_cancel_token_child(parent: CancelToken, child_id: str, requested_deadline_ms: i64) -> CancelToken
    uses []
    pre requested_deadline_ms >= 0
    post (c) => c.deadline_ms >= 0
{
    let clamped: i64 = timeout_clamp_ms(parent.deadline_ms, requested_deadline_ms)
    if parent.cancelled {
        return CancelToken {
            id: child_id,
            parent_id: parent.id,
            cancelled: true,
            propagated: true,
            reason: parent.reason,
            deadline_ms: clamped,
        }
    }
    return CancelToken {
        id: child_id,
        parent_id: parent.id,
        cancelled: false,
        propagated: false,
        reason: "",
        deadline_ms: clamped,
    }
}

pub fn cancel_token_trigger(tok: CancelToken, reason: str) -> CancelToken
    uses []
    post (out) => out.cancelled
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
        deadline_ms: tok.deadline_ms,
    }
}

pub fn cancel_token_propagate(parent: CancelToken, child: CancelToken) -> CancelToken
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
            deadline_ms: timeout_clamp_ms(parent.deadline_ms, child.deadline_ms),
        }
    }
    return CancelToken {
        id: child.id,
        parent_id: child.parent_id,
        cancelled: false,
        propagated: child.propagated,
        reason: child.reason,
        deadline_ms: timeout_clamp_ms(parent.deadline_ms, child.deadline_ms),
    }
}

pub fn cancel_token_is_effective(tok: CancelToken, now_ms: i64) -> bool
    uses []
    pre now_ms >= 0
{
    if tok.cancelled {
        return true
    }
    if tok.deadline_ms > 0 && now_ms >= tok.deadline_ms {
        return true
    }
    return false
}

// ---------------------------------------------------------------------------
// 3. TaskGroup
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct TaskGroup {
    name: str,
    max_concurrency: i64,
    in_flight: i64,
    completed: i64,
    cancelled: i64,
    draining: bool,
    closed: bool,
}

pub fn task_group_new(name: str, max_concurrency: i64) -> TaskGroup
    uses []
    pre max_concurrency > 0
    post (g) => g.in_flight == 0 && !g.closed && g.max_concurrency == max_concurrency
{
    return TaskGroup {
        name: name,
        max_concurrency: max_concurrency,
        in_flight: 0,
        completed: 0,
        cancelled: 0,
        draining: false,
        closed: false,
    }
}

pub fn task_group_can_spawn(g: TaskGroup) -> bool
    uses []
{
    if g.closed || g.draining {
        return false
    }
    return g.in_flight < g.max_concurrency
}

pub fn task_group_spawn(g: TaskGroup) -> TaskGroup
    uses []
    pre g.in_flight >= 0
    pre g.in_flight < g.max_concurrency
    pre !g.closed
    pre !g.draining
    post (out) => out.in_flight == g.in_flight + 1
{
    return TaskGroup {
        name: g.name,
        max_concurrency: g.max_concurrency,
        in_flight: g.in_flight + 1,
        completed: g.completed,
        cancelled: g.cancelled,
        draining: g.draining,
        closed: g.closed,
    }
}

pub fn task_group_complete_one(g: TaskGroup) -> TaskGroup
    uses []
    pre g.in_flight > 0
    post (out) => out.in_flight == g.in_flight - 1 && out.completed == g.completed + 1
{
    return TaskGroup {
        name: g.name,
        max_concurrency: g.max_concurrency,
        in_flight: g.in_flight - 1,
        completed: g.completed + 1,
        cancelled: g.cancelled,
        draining: g.draining,
        closed: g.closed,
    }
}

pub fn task_group_cancel_one(g: TaskGroup) -> TaskGroup
    uses []
    pre g.in_flight > 0
    post (out) => out.in_flight == g.in_flight - 1 && out.cancelled == g.cancelled + 1
{
    return TaskGroup {
        name: g.name,
        max_concurrency: g.max_concurrency,
        in_flight: g.in_flight - 1,
        completed: g.completed,
        cancelled: g.cancelled + 1,
        draining: g.draining,
        closed: g.closed,
    }
}

pub fn task_group_begin_drain(g: TaskGroup) -> TaskGroup
    uses []
    post (out) => out.draining
{
    return TaskGroup {
        name: g.name,
        max_concurrency: g.max_concurrency,
        in_flight: g.in_flight,
        completed: g.completed,
        cancelled: g.cancelled,
        draining: true,
        closed: g.closed,
    }
}

pub fn task_group_is_drained(g: TaskGroup) -> bool
    uses []
{
    return g.in_flight == 0
}

pub fn task_group_close(g: TaskGroup) -> TaskGroup
    uses []
    pre g.in_flight == 0
    post (out) => out.closed
{
    return TaskGroup {
        name: g.name,
        max_concurrency: g.max_concurrency,
        in_flight: 0,
        completed: g.completed,
        cancelled: g.cancelled,
        draining: true,
        closed: true,
    }
}

// ---------------------------------------------------------------------------
// 4. BoundedChannel
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct BoundedChannel {
    capacity: i64,
    depth: i64,
    sent_total: i64,
    recv_total: i64,
    closed: bool,
}

pub fn channel_new(capacity: i64) -> BoundedChannel
    uses []
    pre capacity > 0
    post (c) => c.capacity == capacity && c.depth == 0 && !c.closed
{
    return BoundedChannel {
        capacity: capacity,
        depth: 0,
        sent_total: 0,
        recv_total: 0,
        closed: false,
    }
}

pub fn channel_can_send(c: BoundedChannel) -> bool
    uses []
{
    if c.closed {
        return false
    }
    return c.depth < c.capacity
}

pub fn channel_can_recv(c: BoundedChannel) -> bool
    uses []
{
    return c.depth > 0
}

pub fn channel_is_closed_empty(c: BoundedChannel) -> bool
    uses []
{
    return c.closed && c.depth == 0
}

pub fn channel_push(c: BoundedChannel) -> BoundedChannel
    uses []
    pre !c.closed
    pre c.depth >= 0
    pre c.depth < c.capacity
    post (out) => out.depth == c.depth + 1 && out.sent_total == c.sent_total + 1
{
    return BoundedChannel {
        capacity: c.capacity,
        depth: c.depth + 1,
        sent_total: c.sent_total + 1,
        recv_total: c.recv_total,
        closed: c.closed,
    }
}

pub fn channel_pop(c: BoundedChannel) -> BoundedChannel
    uses []
    pre c.depth > 0
    post (out) => out.depth == c.depth - 1 && out.recv_total == c.recv_total + 1
{
    return BoundedChannel {
        capacity: c.capacity,
        depth: c.depth - 1,
        sent_total: c.sent_total,
        recv_total: c.recv_total + 1,
        closed: c.closed,
    }
}

pub fn channel_close(c: BoundedChannel) -> BoundedChannel
    uses []
    post (out) => out.closed
{
    return BoundedChannel {
        capacity: c.capacity,
        depth: c.depth,
        sent_total: c.sent_total,
        recv_total: c.recv_total,
        closed: true,
    }
}

// ---------------------------------------------------------------------------
// 5. SelectOutcome
// ---------------------------------------------------------------------------

#[derive(Json)]
pub enum SelectOutcome {
    Ready(i64),
    TimedOut,
    Cancelled,
    Closed,
}

pub fn select_outcome_ready(branch_index: i64) -> SelectOutcome
    uses []
    pre branch_index >= 0
{
    return SelectOutcome.Ready(branch_index)
}

pub fn select_outcome_timeout() -> SelectOutcome
    uses []
{
    return SelectOutcome.TimedOut
}

pub fn select_outcome_cancelled() -> SelectOutcome
    uses []
{
    return SelectOutcome.Cancelled
}

pub fn select_outcome_closed() -> SelectOutcome
    uses []
{
    return SelectOutcome.Closed
}

pub fn select_outcome_is_ready(o: SelectOutcome) -> bool
    uses []
{
    match o {
        SelectOutcome.Ready(idx) => { return idx >= 0 }
        SelectOutcome.TimedOut => { return false }
        SelectOutcome.Cancelled => { return false }
        SelectOutcome.Closed => { return false }
    }
}

pub fn select_outcome_code(o: SelectOutcome) -> i64
    uses []
{
    match o {
        SelectOutcome.Ready(idx) => { return idx }
        SelectOutcome.TimedOut => { return -1 }
        SelectOutcome.Cancelled => { return -2 }
        SelectOutcome.Closed => { return -3 }
    }
}

// ---------------------------------------------------------------------------
// Unit tests for isurus_async_std (TimeoutBudget, CancelToken, TaskGroup,
// BoundedChannel, SelectOutcome)
// ---------------------------------------------------------------------------

pub fn test_timeout_budget_clamping_and_expiry() -> bool {
    let parent = timeout_from_now(1000, 500, "parent")
    let tighter = timeout_derive_child(parent, 1200, "tighter")
    let looser = timeout_derive_child(parent, 2500, "looser")
    let unb = timeout_unbounded("none")

    return timeout_is_bounded(parent)
        && !timeout_is_bounded(unb)
        && timeout_remaining_ms(parent, 1200) == 300
        && timeout_remaining_ms(parent, 1500) == 0
        && timeout_is_expired(parent, 1500)
        && !timeout_is_expired(parent, 1499)
        && tighter.deadline_ms == 1200
        && looser.deadline_ms == 1500
}

pub fn test_cancel_token_hierarchy() -> bool {
    let root = cancel_token_root("root", 2000)
    let child = async_cancel_token_child(root, "child", 5000)
    let root_cancelled = cancel_token_trigger(root, "shutdown")
    let child_after = cancel_token_propagate(root_cancelled, child)

    return !cancel_token_is_effective(root, 1500)
        && cancel_token_is_effective(root, 2000)
        && child.deadline_ms == 2000
        && child_after.cancelled
        && child_after.propagated
        && str_eq(child_after.reason, "shutdown")
}

pub fn test_task_group_lifecycle() -> bool {
    let g0 = task_group_new("workers", 2)
    let g1 = task_group_spawn(g0)
    let g2 = task_group_spawn(g1)
    let full = !task_group_can_spawn(g2)
    let g3 = task_group_begin_drain(g2)
    let g4 = task_group_complete_one(g3)
    let g5 = task_group_cancel_one(g4)
    let g6 = task_group_close(g5)

    return full
        && !task_group_can_spawn(g3)
        && task_group_is_drained(g5)
        && g6.closed
        && g6.completed == 1
        && g6.cancelled == 1
}

pub fn test_bounded_channel_backpressure_and_close() -> bool {
    let c0 = channel_new(2)
    let c1 = channel_push(c0)
    let c2 = channel_push(c1)
    let full = !channel_can_send(c2)
    let c3 = channel_close(c2)
    let c4 = channel_pop(c3)
    let c5 = channel_pop(c4)

    return full
        && !channel_can_send(c3)
        && channel_can_recv(c3)
        && channel_is_closed_empty(c5)
        && c5.sent_total == 2
        && c5.recv_total == 2
}

pub fn test_select_outcome_codes() -> bool {
    let r = select_outcome_ready(3)
    let t = select_outcome_timeout()
    let c = select_outcome_cancelled()
    let x = select_outcome_closed()

    return select_outcome_is_ready(r)
        && select_outcome_code(r) == 3
        && !select_outcome_is_ready(t)
        && select_outcome_code(t) == -1
        && select_outcome_code(c) == -2
        && select_outcome_code(x) == -3
}
