mod test_worker_scheduler

import lib

pub fn test_backpressure_and_shutdown() -> bool
    uses []
{
    let cfg: SchedulerConfig = default_config(2, 2)
    let st0: SchedulerState = scheduler_new(cfg)

    let r1: SubmitResult = submit_decision(st0, 0, 100, false)
    assert(status_code(r1.status) == 0)

    let r2: SubmitResult = submit_decision(r1.state, 500, 100, false)
    assert(status_code(r2.status) == 0)

    // Queue is now full (max_queue = 2) -> backpressure load shedding.
    let r3: SubmitResult = submit_decision(r2.state, 0, 100, false)
    assert(status_code(r3.status) == 1)
    assert(r3.state.stats.rejected_full == 1)

    // Expired deadline -> rejected before enqueue.
    let r4: SubmitResult = submit_decision(r3.state, 50, 100, false)
    assert(status_code(r4.status) == 3)
    assert(r4.state.stats.expired == 1)

    // Parent cancellation -> rejected as expired.
    let r5: SubmitResult = submit_decision(r4.state, 0, 100, true)
    assert(status_code(r5.status) == 3)
    assert(r5.state.stats.expired == 2)

    // Graceful shutdown rejects further submissions.
    let sd: SchedulerState = begin_shutdown(r5.state, false)
    let r6: SubmitResult = submit_decision(sd, 0, 100, false)
    assert(status_code(r6.status) == 2)
    assert(r6.state.stats.rejected_shutdown == 1)
    return true
}

pub fn test_min_deadline_propagation() -> bool
    uses []
{
    assert(min_deadline(0, 0) == 0)
    assert(min_deadline(0, 200) == 200)
    assert(min_deadline(150, 0) == 150)
    assert(min_deadline(150, 200) == 150)
    assert(min_deadline(300, 200) == 200)
    return true
}
