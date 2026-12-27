mod lifecycle

// Production service lifecycle & graceful shutdown state machine:
//   0 = STARTING
//   1 = READY
//   2 = DRAINING (rejects new traffic with 503 while in-flight requests finish)
//   3 = STOPPED

pub struct Lifecycle {
    phase: i64,
    in_flight: i64,
    max_in_flight: i64,
    total_accepted: i64,
    total_rejected_drain: i64,
    total_rejected_overload: i64,
}

pub struct AdmitResult {
    accepted: bool,
    status_code: i64,
    reason: str,
    lifecycle: Lifecycle,
}

pub fn new_lifecycle(max_in_flight: i64) -> Lifecycle {
    let cap: i64 = if max_in_flight > 0 { max_in_flight } else { 128 }
    return Lifecycle {
        phase: 0,
        in_flight: 0,
        max_in_flight: cap,
        total_accepted: 0,
        total_rejected_drain: 0,
        total_rejected_overload: 0,
    }
}

pub fn mark_ready(lc: Lifecycle) -> Lifecycle {
    return Lifecycle {
        phase: 1,
        in_flight: lc.in_flight,
        max_in_flight: lc.max_in_flight,
        total_accepted: lc.total_accepted,
        total_rejected_drain: lc.total_rejected_drain,
        total_rejected_overload: lc.total_rejected_overload,
    }
}

pub fn initiate_drain(lc: Lifecycle) -> Lifecycle {
    let next_phase: i64 = if lc.in_flight <= 0 { 3 } else { 2 }
    return Lifecycle {
        phase: next_phase,
        in_flight: lc.in_flight,
        max_in_flight: lc.max_in_flight,
        total_accepted: lc.total_accepted,
        total_rejected_drain: lc.total_rejected_drain,
        total_rejected_overload: lc.total_rejected_overload,
    }
}

pub fn is_ready(lc: Lifecycle) -> bool {
    return lc.phase == 1
}

pub fn is_draining(lc: Lifecycle) -> bool {
    return lc.phase == 2
}

pub fn is_stopped(lc: Lifecycle) -> bool {
    return lc.phase == 3
}

pub fn phase_name(lc: Lifecycle) -> str {
    if lc.phase == 0 {
        return "STARTING"
    }
    if lc.phase == 1 {
        return "READY"
    }
    if lc.phase == 2 {
        return "DRAINING"
    }
    return "STOPPED"
}

pub fn begin_request(lc: Lifecycle) -> AdmitResult {
    if lc.phase != 1 {
        let next_lc: Lifecycle = Lifecycle {
            phase: lc.phase,
            in_flight: lc.in_flight,
            max_in_flight: lc.max_in_flight,
            total_accepted: lc.total_accepted,
            total_rejected_drain: lc.total_rejected_drain + 1,
            total_rejected_overload: lc.total_rejected_overload,
        }
        return AdmitResult {
            accepted: false,
            status_code: 503,
            reason: "service_not_ready_or_draining",
            lifecycle: next_lc,
        }
    }
    if lc.in_flight >= lc.max_in_flight {
        let next_lc: Lifecycle = Lifecycle {
            phase: lc.phase,
            in_flight: lc.in_flight,
            max_in_flight: lc.max_in_flight,
            total_accepted: lc.total_accepted,
            total_rejected_drain: lc.total_rejected_drain,
            total_rejected_overload: lc.total_rejected_overload + 1,
        }
        return AdmitResult {
            accepted: false,
            status_code: 429,
            reason: "max_in_flight_exceeded",
            lifecycle: next_lc,
        }
    }
    let next_lc: Lifecycle = Lifecycle {
        phase: lc.phase,
        in_flight: lc.in_flight + 1,
        max_in_flight: lc.max_in_flight,
        total_accepted: lc.total_accepted + 1,
        total_rejected_drain: lc.total_rejected_drain,
        total_rejected_overload: lc.total_rejected_overload,
    }
    return AdmitResult {
        accepted: true,
        status_code: 200,
        reason: "ok",
        lifecycle: next_lc,
    }
}

pub fn finish_request(lc: Lifecycle) -> Lifecycle {
    let next_inflight: i64 = if lc.in_flight > 0 { lc.in_flight - 1 } else { 0 }
    let next_phase: i64 = if lc.phase == 2 && next_inflight == 0 { 3 } else { lc.phase }
    return Lifecycle {
        phase: next_phase,
        in_flight: next_inflight,
        max_in_flight: lc.max_in_flight,
        total_accepted: lc.total_accepted,
        total_rejected_drain: lc.total_rejected_drain,
        total_rejected_overload: lc.total_rejected_overload,
    }
}
