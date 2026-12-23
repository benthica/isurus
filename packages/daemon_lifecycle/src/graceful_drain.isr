mod graceful_drain

// Pure deterministic SIGTERM lifecycle state machine (uses []).
// Transitions: RUNNING -> DRAINING -> FLUSHING_WAL -> STOPPED.

pub struct DrainState {
    phase: i64,
    accepting: bool,
    inflight_count: i64,
    rejected_during_drain: i64,
    deadline_ms: i64,
    elapsed_ms: i64,
    timed_out: bool,
    wal_flush_signal: str,
    wal_flushed: bool,
    exit_code: i64,
    transition_log: str,
}

pub struct AdmitResult {
    accepted: bool,
    state: DrainState,
}

pub fn drain_phase_name(phase: i64) -> str {
    if phase == 0 {
        return "RUNNING"
    }
    if phase == 1 {
        return "DRAINING"
    }
    if phase == 2 {
        return "FLUSHING_WAL"
    }
    if phase == 3 {
        return "STOPPED"
    }
    return "UNKNOWN"
}

pub fn drain_init(initial_inflight: i64, deadline_ms: i64) -> DrainState {
    let mut safe_inflight: i64 = initial_inflight
    if safe_inflight < 0 {
        safe_inflight = 0
    }
    let mut safe_deadline: i64 = deadline_ms
    if safe_deadline < 0 {
        safe_deadline = 0
    }
    return DrainState {
        phase: 0,
        accepting: true,
        inflight_count: safe_inflight,
        rejected_during_drain: 0,
        deadline_ms: safe_deadline,
        elapsed_ms: 0,
        timed_out: false,
        wal_flush_signal: "",
        wal_flushed: false,
        exit_code: -1,
        transition_log: "RUNNING",
    }
}

pub fn drain_on_sigterm(st: DrainState) -> DrainState {
    if st.phase != 0 {
        return st
    }
    if st.inflight_count == 0 {
        return DrainState {
            phase: 2,
            accepting: false,
            inflight_count: 0,
            rejected_during_drain: st.rejected_during_drain,
            deadline_ms: st.deadline_ms,
            elapsed_ms: st.elapsed_ms,
            timed_out: false,
            wal_flush_signal: st.wal_flush_signal,
            wal_flushed: false,
            exit_code: -1,
            transition_log: str_concat(st.transition_log, "->DRAINING->FLUSHING_WAL"),
        }
    }
    return DrainState {
        phase: 1,
        accepting: false,
        inflight_count: st.inflight_count,
        rejected_during_drain: st.rejected_during_drain,
        deadline_ms: st.deadline_ms,
        elapsed_ms: st.elapsed_ms,
        timed_out: false,
        wal_flush_signal: st.wal_flush_signal,
        wal_flushed: false,
        exit_code: -1,
        transition_log: str_concat(st.transition_log, "->DRAINING"),
    }
}

pub fn drain_admit_request(st: DrainState) -> AdmitResult {
    if st.phase == 0 && st.accepting {
        let next_st: DrainState = DrainState {
            phase: st.phase,
            accepting: true,
            inflight_count: st.inflight_count + 1,
            rejected_during_drain: st.rejected_during_drain,
            deadline_ms: st.deadline_ms,
            elapsed_ms: st.elapsed_ms,
            timed_out: st.timed_out,
            wal_flush_signal: st.wal_flush_signal,
            wal_flushed: st.wal_flushed,
            exit_code: st.exit_code,
            transition_log: st.transition_log,
        }
        return AdmitResult { accepted: true, state: next_st }
    }
    let rej_st: DrainState = DrainState {
        phase: st.phase,
        accepting: false,
        inflight_count: st.inflight_count,
        rejected_during_drain: st.rejected_during_drain + 1,
        deadline_ms: st.deadline_ms,
        elapsed_ms: st.elapsed_ms,
        timed_out: st.timed_out,
        wal_flush_signal: st.wal_flush_signal,
        wal_flushed: st.wal_flushed,
        exit_code: st.exit_code,
        transition_log: st.transition_log,
    }
    return AdmitResult { accepted: false, state: rej_st }
}

pub fn drain_complete_request(st: DrainState, dt_ms: i64) -> DrainState {
    let mut step_ms: i64 = dt_ms
    if step_ms < 0 {
        step_ms = 0
    }
    let mut next_inflight: i64 = 0
    if st.inflight_count > 0 {
        next_inflight = st.inflight_count - 1
    }
    let next_elapsed: i64 = st.elapsed_ms + step_ms

    if st.phase == 1 {
        if next_inflight == 0 {
            return DrainState {
                phase: 2,
                accepting: false,
                inflight_count: 0,
                rejected_during_drain: st.rejected_during_drain,
                deadline_ms: st.deadline_ms,
                elapsed_ms: next_elapsed,
                timed_out: st.timed_out,
                wal_flush_signal: st.wal_flush_signal,
                wal_flushed: false,
                exit_code: -1,
                transition_log: str_concat(st.transition_log, "->FLUSHING_WAL"),
            }
        }
        if next_elapsed >= st.deadline_ms {
            return DrainState {
                phase: 2,
                accepting: false,
                inflight_count: next_inflight,
                rejected_during_drain: st.rejected_during_drain,
                deadline_ms: st.deadline_ms,
                elapsed_ms: next_elapsed,
                timed_out: true,
                wal_flush_signal: st.wal_flush_signal,
                wal_flushed: false,
                exit_code: -1,
                transition_log: str_concat(st.transition_log, "->FLUSHING_WAL"),
            }
        }
    }

    return DrainState {
        phase: st.phase,
        accepting: st.accepting,
        inflight_count: next_inflight,
        rejected_during_drain: st.rejected_during_drain,
        deadline_ms: st.deadline_ms,
        elapsed_ms: next_elapsed,
        timed_out: st.timed_out,
        wal_flush_signal: st.wal_flush_signal,
        wal_flushed: st.wal_flushed,
        exit_code: st.exit_code,
        transition_log: st.transition_log,
    }
}

pub fn drain_tick(st: DrainState, dt_ms: i64) -> DrainState {
    let mut step_ms: i64 = dt_ms
    if step_ms < 0 {
        step_ms = 0
    }
    let next_elapsed: i64 = st.elapsed_ms + step_ms
    if st.phase == 1 && next_elapsed >= st.deadline_ms {
        return DrainState {
            phase: 2,
            accepting: false,
            inflight_count: st.inflight_count,
            rejected_during_drain: st.rejected_during_drain,
            deadline_ms: st.deadline_ms,
            elapsed_ms: next_elapsed,
            timed_out: st.inflight_count > 0,
            wal_flush_signal: st.wal_flush_signal,
            wal_flushed: false,
            exit_code: -1,
            transition_log: str_concat(st.transition_log, "->FLUSHING_WAL"),
        }
    }
    return DrainState {
        phase: st.phase,
        accepting: st.accepting,
        inflight_count: st.inflight_count,
        rejected_during_drain: st.rejected_during_drain,
        deadline_ms: st.deadline_ms,
        elapsed_ms: next_elapsed,
        timed_out: st.timed_out,
        wal_flush_signal: st.wal_flush_signal,
        wal_flushed: st.wal_flushed,
        exit_code: st.exit_code,
        transition_log: st.transition_log,
    }
}

pub fn drain_emit_wal_flush(st: DrainState) -> DrainState {
    if st.phase != 2 {
        return st
    }
    return DrainState {
        phase: 2,
        accepting: false,
        inflight_count: st.inflight_count,
        rejected_during_drain: st.rejected_during_drain,
        deadline_ms: st.deadline_ms,
        elapsed_ms: st.elapsed_ms,
        timed_out: st.timed_out,
        wal_flush_signal: "PRAGMA wal_checkpoint(TRUNCATE);",
        wal_flushed: false,
        exit_code: -1,
        transition_log: st.transition_log,
    }
}

pub fn drain_finish_wal_flush(st: DrainState, ok: bool) -> DrainState {
    if st.phase != 2 {
        return st
    }
    let mut code: i64 = 0
    if !ok {
        code = 74
    } else if st.timed_out {
        code = 124
    }
    return DrainState {
        phase: 3,
        accepting: false,
        inflight_count: st.inflight_count,
        rejected_during_drain: st.rejected_during_drain,
        deadline_ms: st.deadline_ms,
        elapsed_ms: st.elapsed_ms,
        timed_out: st.timed_out,
        wal_flush_signal: st.wal_flush_signal,
        wal_flushed: ok,
        exit_code: code,
        transition_log: str_concat(st.transition_log, "->STOPPED"),
    }
}

pub fn test_graceful_drain_clean_sequence() -> bool {
    let s0: DrainState = drain_init(2, 5000)
    let s1: DrainState = drain_on_sigterm(s0)
    let adm: AdmitResult = drain_admit_request(s1)
    let s2: DrainState = drain_complete_request(adm.state, 100)
    let s3: DrainState = drain_complete_request(s2, 150)
    let s4: DrainState = drain_emit_wal_flush(s3)
    let s5: DrainState = drain_finish_wal_flush(s4, true)
    return !adm.accepted && s1.phase == 1 && !s1.accepting && s1.rejected_during_drain == 0 && s2.phase == 1 && s3.phase == 2 && s3.inflight_count == 0 && str_eq(s4.wal_flush_signal, "PRAGMA wal_checkpoint(TRUNCATE);") && s5.phase == 3 && s5.wal_flushed && !s5.timed_out && s5.exit_code == 0 && s5.rejected_during_drain == 1 && str_eq(s5.transition_log, "RUNNING->DRAINING->FLUSHING_WAL->STOPPED")
}

pub fn test_graceful_drain_timeout_and_wal_error() -> bool {
    let s0: DrainState = drain_init(3, 500)
    let s1: DrainState = drain_on_sigterm(s0)
    let s2: DrainState = drain_tick(s1, 600)
    let s3: DrainState = drain_emit_wal_flush(s2)
    let s_timeout: DrainState = drain_finish_wal_flush(s3, true)
    let s_wal_err: DrainState = drain_finish_wal_flush(s3, false)
    return s2.phase == 2 && s2.timed_out && s_timeout.exit_code == 124 && s_wal_err.exit_code == 74 && !s_wal_err.wal_flushed
}
