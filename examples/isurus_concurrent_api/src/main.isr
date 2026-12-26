mod isurus_concurrent_api

// Concurrent Request Pipeline Example (Structured Concurrency & Reactor Ergonomics)
//
// Models a production HTTP API request pipeline using:
//   - DeadlineBudget with child clamping (ingress -> auth -> db -> downstream)
//   - CancelToken parent-child propagation & idempotent first-reason tracking
//   - BackpressureQueue admission control (200 Admit, 503 ShedLoad + Retry-After, 504 Expired)
//   - TaskGroup / Nursery bounded concurrency, fail-fast cancellation, and graceful drain
//   - Built-in `pub fn test_*()` unit tests runnable with `isurus test`

// ---------------------------------------------------------------------------
// Core structured concurrency types
// ---------------------------------------------------------------------------

#[derive(Json)]
pub struct DeadlineBudget {
    deadline_ms: i64,
    label: str,
}

#[derive(Json)]
pub struct CancelToken {
    id: str,
    parent_id: str,
    cancelled: bool,
    propagated: bool,
    reason: str,
}

#[derive(Json)]
pub enum PipelineStatus {
    Ok200,
    ShedLoad503,
    Timeout504,
    Cancelled499,
    Draining503,
}

#[derive(Json)]
pub struct RequestEnvelope {
    req_id: str,
    route: str,
    received_ms: i64,
    budget_ms: i64,
    child_budget_ms: i64,
}

#[derive(Json)]
pub struct PipelineResult {
    req_id: str,
    http_status: i64,
    status: PipelineStatus,
    retry_after_ms: i64,
    effective_deadline_ms: i64,
    remaining_ms: i64,
    reason: str,
}

pub struct PipelineState {
    queue_max: i64,
    queue_depth: i64,
    avg_service_ms: i64,
    max_concurrency: i64,
    active_workers: i64,
    completed: i64,
    shed_503: i64,
    timeout_504: i64,
    cancelled_499: i64,
    draining: bool,
    root_cancel: CancelToken,
}

pub struct StepOutput {
    result: PipelineResult,
    state: PipelineState,
}

// ---------------------------------------------------------------------------
// Pure #[no_heap] verified helpers
// ---------------------------------------------------------------------------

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

#[no_heap]
pub fn remaining_ms(deadline_ms: i64, now_ms: i64) -> i64
    uses []
    pre deadline_ms >= 0
    pre now_ms >= 0
    post (rem) => rem >= 0
{
    if deadline_ms == 0 || now_ms >= deadline_ms {
        return 0
    }
    return deadline_ms - now_ms
}

#[no_heap]
pub fn retry_after_ms(depth: i64, avg_service_ms: i64) -> i64
    uses []
    pre depth >= 0
    pre avg_service_ms >= 1
    post (ms) => ms >= avg_service_ms
{
    return (depth + 1) * avg_service_ms
}

// ---------------------------------------------------------------------------
// Cancellation & pipeline transitions
// ---------------------------------------------------------------------------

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

pub fn pipeline_init(queue_max: i64, max_concurrency: i64, avg_service_ms: i64) -> PipelineState
    uses []
    pre queue_max > 0
    pre max_concurrency > 0
    pre avg_service_ms >= 1
{
    return PipelineState {
        queue_max: queue_max,
        queue_depth: 0,
        avg_service_ms: avg_service_ms,
        max_concurrency: max_concurrency,
        active_workers: 0,
        completed: 0,
        shed_503: 0,
        timeout_504: 0,
        cancelled_499: 0,
        draining: false,
        root_cancel: cancel_root("api-gateway"),
    }
}

pub fn pipeline_admit(st: PipelineState, req: RequestEnvelope, now_ms: i64) -> StepOutput
    uses []
    pre now_ms >= 0
    pre req.received_ms >= 0
    pre req.budget_ms > 0
    pre req.child_budget_ms > 0
{
    let parent_dl_ms: i64 = req.received_ms + req.budget_ms
    let req_child_dl_ms: i64 = now_ms + req.child_budget_ms
    let eff_dl_ms: i64 = clamp_deadline_ms(parent_dl_ms, req_child_dl_ms)
    let rem: i64 = remaining_ms(eff_dl_ms, now_ms)
    let child_tok: CancelToken = cancel_child(st.root_cancel, req.req_id)

    if st.draining {
        let retry_d: i64 = retry_after_ms(st.queue_depth, st.avg_service_ms)
        return StepOutput {
            result: PipelineResult {
                req_id: req.req_id,
                http_status: 503,
                status: PipelineStatus.Draining503,
                retry_after_ms: retry_d,
                effective_deadline_ms: eff_dl_ms,
                remaining_ms: rem,
                reason: "graceful shutdown draining",
            },
            state: PipelineState {
                queue_max: st.queue_max,
                queue_depth: st.queue_depth,
                avg_service_ms: st.avg_service_ms,
                max_concurrency: st.max_concurrency,
                active_workers: st.active_workers,
                completed: st.completed,
                shed_503: st.shed_503 + 1,
                timeout_504: st.timeout_504,
                cancelled_499: st.cancelled_499,
                draining: st.draining,
                root_cancel: st.root_cancel,
            },
        }
    }

    if child_tok.cancelled {
        return StepOutput {
            result: PipelineResult {
                req_id: req.req_id,
                http_status: 499,
                status: PipelineStatus.Cancelled499,
                retry_after_ms: 0,
                effective_deadline_ms: eff_dl_ms,
                remaining_ms: rem,
                reason: child_tok.reason,
            },
            state: PipelineState {
                queue_max: st.queue_max,
                queue_depth: st.queue_depth,
                avg_service_ms: st.avg_service_ms,
                max_concurrency: st.max_concurrency,
                active_workers: st.active_workers,
                completed: st.completed,
                shed_503: st.shed_503,
                timeout_504: st.timeout_504,
                cancelled_499: st.cancelled_499 + 1,
                draining: st.draining,
                root_cancel: st.root_cancel,
            },
        }
    }

    if rem == 0 {
        return StepOutput {
            result: PipelineResult {
                req_id: req.req_id,
                http_status: 504,
                status: PipelineStatus.Timeout504,
                retry_after_ms: 0,
                effective_deadline_ms: eff_dl_ms,
                remaining_ms: 0,
                reason: "deadline budget exhausted",
            },
            state: PipelineState {
                queue_max: st.queue_max,
                queue_depth: st.queue_depth,
                avg_service_ms: st.avg_service_ms,
                max_concurrency: st.max_concurrency,
                active_workers: st.active_workers,
                completed: st.completed,
                shed_503: st.shed_503,
                timeout_504: st.timeout_504 + 1,
                cancelled_499: st.cancelled_499,
                draining: st.draining,
                root_cancel: st.root_cancel,
            },
        }
    }

    if st.queue_depth >= st.queue_max || st.active_workers >= st.max_concurrency {
        let retry_q: i64 = retry_after_ms(st.queue_depth, st.avg_service_ms)
        return StepOutput {
            result: PipelineResult {
                req_id: req.req_id,
                http_status: 503,
                status: PipelineStatus.ShedLoad503,
                retry_after_ms: retry_q,
                effective_deadline_ms: eff_dl_ms,
                remaining_ms: rem,
                reason: "backpressure load shed",
            },
            state: PipelineState {
                queue_max: st.queue_max,
                queue_depth: st.queue_depth,
                avg_service_ms: st.avg_service_ms,
                max_concurrency: st.max_concurrency,
                active_workers: st.active_workers,
                completed: st.completed,
                shed_503: st.shed_503 + 1,
                timeout_504: st.timeout_504,
                cancelled_499: st.cancelled_499,
                draining: st.draining,
                root_cancel: st.root_cancel,
            },
        }
    }

    return StepOutput {
        result: PipelineResult {
            req_id: req.req_id,
            http_status: 200,
            status: PipelineStatus.Ok200,
            retry_after_ms: 0,
            effective_deadline_ms: eff_dl_ms,
            remaining_ms: rem,
            reason: "admitted",
        },
        state: PipelineState {
            queue_max: st.queue_max,
            queue_depth: st.queue_depth + 1,
            avg_service_ms: st.avg_service_ms,
            max_concurrency: st.max_concurrency,
            active_workers: st.active_workers + 1,
            completed: st.completed,
            shed_503: st.shed_503,
            timeout_504: st.timeout_504,
            cancelled_499: st.cancelled_499,
            draining: st.draining,
            root_cancel: st.root_cancel,
        },
    }
}

pub fn pipeline_complete_one(st: PipelineState) -> PipelineState
    uses []
{
    let mut next_q: i64 = 0
    if st.queue_depth > 0 {
        next_q = st.queue_depth - 1
    }
    let mut next_w: i64 = 0
    if st.active_workers > 0 {
        next_w = st.active_workers - 1
    }
    return PipelineState {
        queue_max: st.queue_max,
        queue_depth: next_q,
        avg_service_ms: st.avg_service_ms,
        max_concurrency: st.max_concurrency,
        active_workers: next_w,
        completed: st.completed + 1,
        shed_503: st.shed_503,
        timeout_504: st.timeout_504,
        cancelled_499: st.cancelled_499,
        draining: st.draining,
        root_cancel: st.root_cancel,
    }
}

pub fn pipeline_begin_drain(st: PipelineState) -> PipelineState
    uses []
{
    return PipelineState {
        queue_max: st.queue_max,
        queue_depth: st.queue_depth,
        avg_service_ms: st.avg_service_ms,
        max_concurrency: st.max_concurrency,
        active_workers: st.active_workers,
        completed: st.completed,
        shed_503: st.shed_503,
        timeout_504: st.timeout_504,
        cancelled_499: st.cancelled_499,
        draining: true,
        root_cancel: st.root_cancel,
    }
}

pub fn pipeline_cancel_all(st: PipelineState, reason: str) -> PipelineState
    uses []
{
    return PipelineState {
        queue_max: st.queue_max,
        queue_depth: st.queue_depth,
        avg_service_ms: st.avg_service_ms,
        max_concurrency: st.max_concurrency,
        active_workers: st.active_workers,
        completed: st.completed,
        shed_503: st.shed_503,
        timeout_504: st.timeout_504,
        cancelled_499: st.cancelled_499,
        draining: true,
        root_cancel: cancel_trigger(st.root_cancel, reason),
    }
}

pub fn pipeline_is_drained(st: PipelineState) -> bool
    uses []
{
    return st.queue_depth == 0 && st.active_workers == 0
}

// ---------------------------------------------------------------------------
// Built-in unit tests (run via `isurus test`)
// ---------------------------------------------------------------------------

pub fn test_admission_and_backpressure_503() {
    let st0 = pipeline_init(2, 2, 20)
    let req1 = RequestEnvelope {
        req_id: "r1",
        route: "/v1/orders",
        received_ms: 1000,
        budget_ms: 300,
        child_budget_ms: 500,
    }
    let out1 = pipeline_admit(st0, req1, 1050)
    assert_eq(out1.result.http_status, 200)
    // Child requested 1050+500=1550, clamped to parent 1000+300=1300.
    assert_eq(out1.result.effective_deadline_ms, 1300)
    assert_eq(out1.result.remaining_ms, 250)

    let req2 = RequestEnvelope {
        req_id: "r2",
        route: "/v1/orders",
        received_ms: 1000,
        budget_ms: 300,
        child_budget_ms: 100,
    }
    let out2 = pipeline_admit(out1.state, req2, 1050)
    assert_eq(out2.result.http_status, 200)
    assert_eq(out2.result.effective_deadline_ms, 1150)

    // Third request hits backpressure (depth == max == 2) -> 503 with Retry-After=60ms.
    let req3 = RequestEnvelope {
        req_id: "r3",
        route: "/v1/orders",
        received_ms: 1050,
        budget_ms: 300,
        child_budget_ms: 100,
    }
    let out3 = pipeline_admit(out2.state, req3, 1060)
    assert_eq(out3.result.http_status, 503)
    assert_eq(out3.result.retry_after_ms, 60)
}

pub fn test_deadline_expiry_and_cancel_propagation() {
    let st0 = pipeline_init(4, 4, 15)
    let expired_req = RequestEnvelope {
        req_id: "r-exp",
        route: "/v1/search",
        received_ms: 100,
        budget_ms: 50,
        child_budget_ms: 100,
    }
    let out_exp = pipeline_admit(st0, expired_req, 150)
    assert_eq(out_exp.result.http_status, 504)
    assert_eq(out_exp.result.remaining_ms, 0)

    let st_canc = pipeline_cancel_all(out_exp.state, "SIGTERM")
    assert(st_canc.root_cancel.cancelled)
    assert_str_eq(st_canc.root_cancel.reason, "SIGTERM")

    let drain_req = RequestEnvelope {
        req_id: "r-drain",
        route: "/v1/search",
        received_ms: 200,
        budget_ms: 200,
        child_budget_ms: 100,
    }
    let out_drain = pipeline_admit(st_canc, drain_req, 210)
    assert_eq(out_drain.result.http_status, 503)
    assert_str_eq(out_drain.result.reason, "graceful shutdown draining")
}

pub fn test_graceful_drain_and_json_output() {
    let st0 = pipeline_init(2, 2, 10)
    let r1 = RequestEnvelope {
        req_id: "r-ok",
        route: "/v1/profile",
        received_ms: 500,
        budget_ms: 200,
        child_budget_ms: 80,
    }
    let admitted = pipeline_admit(st0, r1, 510)
    assert(!pipeline_is_drained(admitted.state))
    let draining = pipeline_begin_drain(admitted.state)
    let finished = pipeline_complete_one(draining)
    assert(pipeline_is_drained(finished))
    assert_eq(finished.completed, 1)

    let encoded = PipelineResult_to_json(admitted.result)
    assert(str_contains(encoded, "\"req_id\":\"r-ok\""))
    assert(str_contains(encoded, "\"http_status\":200"))
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

pub fn main() -> i64
    uses [IO, Clock]
{
    let st0 = pipeline_init(2, 2, 20)

    let r1 = RequestEnvelope {
        req_id: "req-101",
        route: "/api/v1/checkout",
        received_ms: 1000,
        budget_ms: 400,
        child_budget_ms: 600,
    }
    let o1 = pipeline_admit(st0, r1, 1020)

    let r2 = RequestEnvelope {
        req_id: "req-102",
        route: "/api/v1/inventory",
        received_ms: 1010,
        budget_ms: 300,
        child_budget_ms: 120,
    }
    let o2 = pipeline_admit(o1.state, r2, 1030)

    // Load shedding when queue is full.
    let r3 = RequestEnvelope {
        req_id: "req-103",
        route: "/api/v1/inventory",
        received_ms: 1030,
        budget_ms: 300,
        child_budget_ms: 120,
    }
    let o3 = pipeline_admit(o2.state, r3, 1035)

    // Expired request before admission.
    let r4 = RequestEnvelope {
        req_id: "req-104",
        route: "/api/v1/search",
        received_ms: 900,
        budget_ms: 50,
        child_budget_ms: 100,
    }
    let o4 = pipeline_admit(o3.state, r4, 1040)

    // Begin graceful shutdown and reject new traffic.
    let draining = pipeline_begin_drain(o4.state)
    let r5 = RequestEnvelope {
        req_id: "req-105",
        route: "/api/v1/checkout",
        received_ms: 1050,
        budget_ms: 300,
        child_budget_ms: 100,
    }
    let o5 = pipeline_admit(draining, r5, 1055)

    // Complete in-flight tasks and confirm full drain.
    let st_after_1 = pipeline_complete_one(o5.state)
    let st_drained = pipeline_complete_one(st_after_1)
    assert(pipeline_is_drained(st_drained))
    assert_eq(o1.result.http_status, 200)
    assert_eq(o2.result.http_status, 200)
    assert_eq(o3.result.http_status, 503)
    assert_eq(o4.result.http_status, 504)
    assert_eq(o5.result.http_status, 503)

    let j1 = PipelineResult_to_json(o1.result)
    let j3 = PipelineResult_to_json(o3.result)
    print(f"isurus_concurrent_api: req1={j1}")
    print(f"isurus_concurrent_api: req3={j3}")
    print(f"isurus_concurrent_api: drained=true completed={st_drained.completed} shed_503={st_drained.shed_503} timeout_504={st_drained.timeout_504}")
    return 0
}
