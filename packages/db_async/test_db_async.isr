mod test_db_async

import db_async

fn must_session(max_queue: i64) -> DbSession {
    match session_new(max_queue) {
        Ok(v) => { return v }
        Err(_) => {
            return DbSession {
                next_req_id: 0,
                last_issued_req_id: 0,
                in_flight: 0,
                max_queue: 0,
                cancelled: true,
                tx_state: -1,
                tx_id: -1,
                tx_deadline_ms: 0,
            }
        }
    }
}

pub fn test_session_new_bounds() -> bool {
    let mut ok = true
    match session_new(0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match session_new(-4) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match session_new(4) {
        Ok(s) => {
            if s.next_req_id != 1
                || s.last_issued_req_id != 0
                || s.in_flight != 0
                || s.max_queue != 4
                || s.cancelled
                || s.tx_state != tx_idle() {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_req_id_monotonic_and_queue_bounds() -> bool {
    let mut ok = is_req_id_monotonic(0, 1)
        && is_req_id_monotonic(5, 6)
        && !is_req_id_monotonic(5, 5)
        && !is_req_id_monotonic(5, 4)
        && !is_req_id_monotonic(-1, 1)

    let mut s = must_session(2)
    if s.max_queue != 2 { return false }
    let mut id1 = 0
    let mut id2 = 0

    match enqueue_request(s, "SELECT * FROM users WHERE id = $1", 1, 100, 500) {
        Ok(res1) => {
            s = res1.session
            id1 = res1.request.req_id
            if id1 != 1 || s.in_flight != 1 || !res1.request.idempotent {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }

    match enqueue_request(s, "INSERT INTO logs(msg) VALUES ($1)", 1, 110, 500) {
        Ok(res2) => {
            s = res2.session
            id2 = res2.request.req_id
            if id2 != 2 || id2 <= id1 || s.in_flight != 2 || res2.request.idempotent {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }

    // Queue is full (2/2): third enqueue must fail.
    match enqueue_request(s, "SELECT 1", 0, 120, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    // Invalid request id completion must fail.
    match complete_request(s, 0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match complete_request(s, 99) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    // Completing req 1 frees one slot and allows req 3 with strictly larger id.
    match complete_request(s, id1) {
        Ok(s2) => {
            s = s2
            if s.in_flight != 1 { ok = false }
        }
        Err(_) => { ok = false }
    }
    match enqueue_request(s, "SELECT 2", 0, 130, 500) {
        Ok(res3) => {
            s = res3.session
            if res3.request.req_id != 3 || res3.request.req_id <= id2 || s.in_flight != 2 {
                ok = false
            }
        }
        Err(_) => { ok = false }
    }

    // Drain remaining and verify underflow rejected.
    match complete_request(s, 2) {
        Ok(s2) => { s = s2 }
        Err(_) => { ok = false }
    }
    match complete_request(s, 3) {
        Ok(s2) => { s = s2 }
        Err(_) => { ok = false }
    }
    match complete_request(s, 3) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_cancellation_behavior() -> bool {
    let mut ok = true
    let s0 = must_session(4)
    if s0.max_queue != 4 { return false }

    // Begin a tx, then cancel the session.
    let mut s_in_tx = s0
    match tx_begin(s0, 10, 1000) {
        Ok(v) => { s_in_tx = v }
        Err(_) => { return false }
    }
    let s_cancelled = cancel_session(s_in_tx)

    // Enqueue and commit must be rejected while cancelled.
    match enqueue_request(s_cancelled, "SELECT 1", 0, 20, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_commit(s_cancelled, 20) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    // Rollback must still succeed so open transactions can be safely cleaned up.
    match tx_rollback(s_cancelled) {
        Ok(s_rb) => {
            if s_rb.tx_state != tx_rolled_back() {
                ok = false
            }
            match tx_reset(s_rb) {
                Ok(s_reset) => {
                    // Session remains cancelled so tx_begin must still fail.
                    match tx_begin(s_reset, 30, 1000) {
                        Ok(_) => { ok = false }
                        Err(_) => {}
                    }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_deadline_expiry() -> bool {
    let mut ok = !is_deadline_expired(100, 0)
        && !is_deadline_expired(99, 100)
        && is_deadline_expired(100, 100)
        && is_deadline_expired(101, 100)
        && remaining_ms(100, 0) == -1
        && remaining_ms(75, 100) == 25
        && remaining_ms(100, 100) == 0
        && remaining_ms(150, 100) == 0

    let s0 = must_session(4)
    if s0.max_queue != 4 { return false }

    // Expired deadline and negative timestamps rejected on enqueue.
    match enqueue_request(s0, "SELECT 1", 0, 500, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match enqueue_request(s0, "SELECT 1", 0, 600, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match enqueue_request(s0, "SELECT 1", 0, -1, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    // No deadline (0) succeeds.
    match enqueue_request(s0, "SELECT 1", 0, 100, 0) {
        Ok(_) => {}
        Err(_) => { ok = false }
    }

    // Transaction deadline expiry blocks enqueue and commit, but allows rollback.
    let mut s_tx = s0
    match tx_begin(s0, 100, 200) {
        Ok(v) => { s_tx = v }
        Err(_) => { return false }
    }
    match enqueue_request(s_tx, "SELECT 1", 0, 200, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_commit(s_tx, 200) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_rollback(s_tx) {
        Ok(s_rb) => {
            if s_rb.tx_state != tx_rolled_back() { ok = false }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_retry_safety_policy() -> bool {
    let mut ok = is_sql_idempotent("SELECT * FROM users WHERE id = 1")
        && is_sql_idempotent("  -- comment\n  select 1;")
        && is_sql_idempotent("/* lead */ EXPLAIN SELECT 1")
        && is_sql_idempotent("SHOW TABLES")
        && !is_sql_idempotent("INSERT INTO users(name) VALUES ('a')")
        && !is_sql_idempotent("UPDATE users SET active = 1")
        && !is_sql_idempotent("DELETE FROM users WHERE id = 1")
        && !is_sql_idempotent("DROP TABLE users")
        && !is_sql_idempotent("SELECT 1; DELETE FROM users")
        && !is_sql_idempotent("")

    let s0 = must_session(4)
    if s0.max_queue != 4 { return false }
    let mut read_req = DbRequest {
        req_id: 0,
        sql: "",
        param_count: 0,
        idempotent: false,
        deadline_ms: 0,
        cancelled: true,
        tx_id: 0,
    }
    let mut write_req = read_req

    match enqueue_request(s0, "SELECT id FROM users WHERE id = $1", 1, 100, 500) {
        Ok(r) => { read_req = r.request }
        Err(_) => { return false }
    }
    match enqueue_request(s0, "INSERT INTO users(id) VALUES ($1)", 1, 100, 500) {
        Ok(r) => { write_req = r.request }
        Err(_) => { return false }
    }

    // Safe retry: idempotent + transient + idle + unexpired + not cancelled + within budget.
    if !should_retry(read_req, err_transient_network(), 0, 3, 200, tx_idle()) { ok = false }
    if !should_retry(read_req, err_timeout(), 1, 3, 200, tx_idle()) { ok = false }
    if !should_retry(read_req, err_deadlock(), 2, 3, 200, tx_idle()) { ok = false }

    // Unsafe retries must all be rejected.
    if should_retry(read_req, err_transient_network(), 3, 3, 200, tx_idle()) { ok = false }
    if should_retry(read_req, err_syntax(), 0, 3, 200, tx_idle()) { ok = false }
    if should_retry(read_req, err_constraint(), 0, 3, 200, tx_idle()) { ok = false }
    if should_retry(read_req, err_auth(), 0, 3, 200, tx_idle()) { ok = false }
    if should_retry(read_req, err_transient_network(), 0, 3, 500, tx_idle()) { ok = false }
    if should_retry(read_req, err_transient_network(), 0, 3, 200, tx_in_tx()) { ok = false }
    if should_retry(cancel_request(read_req), err_transient_network(), 0, 3, 200, tx_idle()) { ok = false }
    if should_retry(write_req, err_transient_network(), 0, 3, 200, tx_idle()) { ok = false }

    // Backoff progression and capping.
    if retry_backoff_ms(0, 100, 1000) != 100 { ok = false }
    if retry_backoff_ms(1, 100, 1000) != 200 { ok = false }
    if retry_backoff_ms(3, 100, 1000) != 800 { ok = false }
    if retry_backoff_ms(4, 100, 1000) != 1000 { ok = false }
    if retry_backoff_ms(10, 100, 500) != 500 { ok = false }
    return ok
}

pub fn test_placeholder_validation_and_rejection() -> bool {
    let mut ok = true
    match validate_placeholders("SELECT 1", 0) {
        Ok(c) => { if c != 0 { ok = false } }
        Err(_) => { ok = false }
    }
    match validate_placeholders("SELECT * FROM t WHERE a = ? AND b = ?", 2) {
        Ok(c) => { if c != 2 { ok = false } }
        Err(_) => { ok = false }
    }
    // Question marks inside quotes and comments must be ignored.
    match validate_placeholders("SELECT '?' AS q, \"col?\" FROM t -- ?\n/* ? */ WHERE a = ?", 1) {
        Ok(c) => { if c != 1 { ok = false } }
        Err(_) => { ok = false }
    }
    // Escaped quotes inside string literal.
    match validate_placeholders("SELECT 'it''s ?' FROM t WHERE a = $1 AND b = $2 AND c = $1", 2) {
        Ok(c) => { if c != 2 { ok = false } }
        Err(_) => { ok = false }
    }
    // Mismatch cases must fail.
    match validate_placeholders("SELECT * FROM t WHERE a = ? AND b = ?", 1) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_placeholders("SELECT * FROM t WHERE a = $1 AND b = $2", 3) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    // Mixed styles, $0, gaps, negative param_count, unclosed literals must fail.
    match validate_placeholders("SELECT * FROM t WHERE a = ? AND b = $1", 2) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_placeholders("SELECT * FROM t WHERE a = $0", 1) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_placeholders("SELECT * FROM t WHERE a = $1 AND b = $3", 3) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_placeholders("SELECT 1", -1) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_placeholders("SELECT 'unterminated", 0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match validate_placeholders("SELECT /* unterminated", 0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    // enqueue_request must reject placeholder mismatch.
    let s0 = must_session(4)
    if s0.max_queue != 4 { return false }
    match enqueue_request(s0, "SELECT * FROM t WHERE id = $1", 2, 10, 500) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}

pub fn test_transaction_state_machine() -> bool {
    let mut ok = str_eq(tx_state_name(tx_idle()), "idle")
        && str_eq(tx_state_name(tx_in_tx()), "in_tx")
        && str_eq(tx_state_name(tx_committed()), "committed")
        && str_eq(tx_state_name(tx_rolled_back()), "rolled_back")

    let s0 = must_session(4)
    if s0.max_queue != 4 { return false }

    // Invalid transitions from idle.
    match tx_commit(s0, 10) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_rollback(s0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_reset(s0) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    // Valid path 1: idle -> in_tx -> committed -> idle.
    let mut s1 = s0
    match tx_begin(s0, 10, 1000) {
        Ok(v) => { s1 = v }
        Err(_) => { return false }
    }
    if s1.tx_state != tx_in_tx() || s1.tx_id != 1 { ok = false }

    // Double begin and reset while in_tx must fail.
    match tx_begin(s1, 20, 1000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_reset(s1) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    let mut s2 = s1
    match tx_commit(s1, 50) {
        Ok(v) => { s2 = v }
        Err(_) => { return false }
    }
    if s2.tx_state != tx_committed() { ok = false }

    // Cannot enqueue, begin, commit, or rollback in committed state until reset.
    match enqueue_request(s2, "SELECT 1", 0, 60, 1000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_commit(s2, 60) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_rollback(s2) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_begin(s2, 60, 1000) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }

    let mut s3 = s2
    match tx_reset(s2) {
        Ok(v) => { s3 = v }
        Err(_) => { return false }
    }
    if s3.tx_state != tx_idle() { ok = false }

    // Valid path 2: idle -> in_tx -> rolled_back -> idle.
    let mut s4 = s3
    match tx_begin(s3, 100, 1000) {
        Ok(v) => { s4 = v }
        Err(_) => { return false }
    }
    if s4.tx_id != 2 { ok = false }

    let mut s5 = s4
    match tx_rollback(s4) {
        Ok(v) => { s5 = v }
        Err(_) => { return false }
    }
    if s5.tx_state != tx_rolled_back() { ok = false }

    // Cannot commit/rollback/begin from rolled_back until reset.
    match tx_commit(s5, 110) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_rollback(s5) {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    match tx_reset(s5) {
        Ok(s6) => {
            if s6.tx_state != tx_idle() { ok = false }
        }
        Err(_) => { ok = false }
    }
    return ok
}
