mod worker_scheduler

// Pure 0-cap admission-control, backpressure, and deadline-propagation wrapper
// mirroring runtime/isurus_scheduler.h (ISURUS_SCHED_* status codes).

pub enum SchedStatus {
    Ok,
    Full,
    Shutdown,
    Expired,
}

pub struct SchedulerConfig {
    num_workers: i64,
    max_queue: i64,
}

pub struct SchedulerStats {
    submitted: i64,
    executed: i64,
    rejected_full: i64,
    rejected_shutdown: i64,
    expired: i64,
    queue_depth: i64,
    active_workers: i64,
}

pub struct SchedulerState {
    config: SchedulerConfig,
    shutdown: bool,
    cancel_all: bool,
    stats: SchedulerStats,
}

pub struct SubmitResult {
    status: SchedStatus,
    state: SchedulerState,
}

pub fn default_config(num_workers: i64, max_queue: i64) -> SchedulerConfig
    uses []
    pre num_workers > 0
    pre max_queue > 0
{
    return SchedulerConfig {
        num_workers: num_workers,
        max_queue: max_queue,
    }
}

pub fn scheduler_new(cfg: SchedulerConfig) -> SchedulerState
    uses []
{
    let empty_stats: SchedulerStats = SchedulerStats {
        submitted: 0,
        executed: 0,
        rejected_full: 0,
        rejected_shutdown: 0,
        expired: 0,
        queue_depth: 0,
        active_workers: 0,
    }
    return SchedulerState {
        config: cfg,
        shutdown: false,
        cancel_all: false,
        stats: empty_stats,
    }
}

pub fn status_code(s: SchedStatus) -> i64
    uses []
{
    match s {
        SchedStatus.Ok => return 0,
        SchedStatus.Full => return 1,
        SchedStatus.Shutdown => return 2,
        SchedStatus.Expired => return 3,
    }
}

pub fn is_deadline_expired(deadline_ms: i64, now_ms: i64) -> bool
    uses []
{
    if deadline_ms <= 0 {
        return false
    }
    return now_ms >= deadline_ms
}

pub fn min_deadline(a: i64, b: i64) -> i64
    uses []
{
    if a <= 0 {
        if b > 0 {
            return b
        }
        return 0
    }
    if b <= 0 {
        return a
    }
    if a < b {
        return a
    }
    return b
}

pub fn submit_decision(
    st: SchedulerState,
    deadline_ms: i64,
    now_ms: i64,
    parent_cancelled: bool,
) -> SubmitResult
    uses []
{
    let s: SchedulerStats = st.stats
    if st.shutdown {
        let next_stats: SchedulerStats = SchedulerStats {
            submitted: s.submitted,
            executed: s.executed,
            rejected_full: s.rejected_full,
            rejected_shutdown: s.rejected_shutdown + 1,
            expired: s.expired,
            queue_depth: s.queue_depth,
            active_workers: s.active_workers,
        }
        return SubmitResult {
            status: SchedStatus.Shutdown,
            state: SchedulerState {
                config: st.config,
                shutdown: st.shutdown,
                cancel_all: st.cancel_all,
                stats: next_stats,
            },
        }
    }
    if parent_cancelled || is_deadline_expired(deadline_ms, now_ms) {
        let next_stats: SchedulerStats = SchedulerStats {
            submitted: s.submitted,
            executed: s.executed,
            rejected_full: s.rejected_full,
            rejected_shutdown: s.rejected_shutdown,
            expired: s.expired + 1,
            queue_depth: s.queue_depth,
            active_workers: s.active_workers,
        }
        return SubmitResult {
            status: SchedStatus.Expired,
            state: SchedulerState {
                config: st.config,
                shutdown: st.shutdown,
                cancel_all: st.cancel_all,
                stats: next_stats,
            },
        }
    }
    if s.queue_depth >= st.config.max_queue {
        let next_stats: SchedulerStats = SchedulerStats {
            submitted: s.submitted,
            executed: s.executed,
            rejected_full: s.rejected_full + 1,
            rejected_shutdown: s.rejected_shutdown,
            expired: s.expired,
            queue_depth: s.queue_depth,
            active_workers: s.active_workers,
        }
        return SubmitResult {
            status: SchedStatus.Full,
            state: SchedulerState {
                config: st.config,
                shutdown: st.shutdown,
                cancel_all: st.cancel_all,
                stats: next_stats,
            },
        }
    }
    let next_stats: SchedulerStats = SchedulerStats {
        submitted: s.submitted + 1,
        executed: s.executed,
        rejected_full: s.rejected_full,
        rejected_shutdown: s.rejected_shutdown,
        expired: s.expired,
        queue_depth: s.queue_depth + 1,
        active_workers: s.active_workers,
    }
    return SubmitResult {
        status: SchedStatus.Ok,
        state: SchedulerState {
            config: st.config,
            shutdown: st.shutdown,
            cancel_all: st.cancel_all,
            stats: next_stats,
        },
    }
}

pub fn begin_shutdown(st: SchedulerState, cancel_queued: bool) -> SchedulerState
    uses []
{
    return SchedulerState {
        config: st.config,
        shutdown: true,
        cancel_all: cancel_queued,
        stats: st.stats,
    }
}

pub fn is_drained(st: SchedulerState) -> bool
    uses []
{
    return st.stats.queue_depth == 0 && st.stats.active_workers == 0
}
