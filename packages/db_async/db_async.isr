mod db_async

// Transaction state machine constants:
//   idle (0) -> in_tx (1) -> committed (2) | rolled_back (3)
pub fn tx_idle() -> i64 { return 0 }
pub fn tx_in_tx() -> i64 { return 1 }
pub fn tx_committed() -> i64 { return 2 }
pub fn tx_rolled_back() -> i64 { return 3 }

// Error classification constants for retry policy.
pub fn err_none() -> i64 { return 0 }
pub fn err_transient_network() -> i64 { return 1 }
pub fn err_timeout() -> i64 { return 2 }
pub fn err_deadlock() -> i64 { return 3 }
pub fn err_syntax() -> i64 { return 4 }
pub fn err_constraint() -> i64 { return 5 }
pub fn err_auth() -> i64 { return 6 }
pub fn err_cancelled() -> i64 { return 7 }
pub fn err_protocol() -> i64 { return 8 }

pub struct DbRequest {
    req_id: i64,
    sql: str,
    param_count: i64,
    idempotent: bool,
    deadline_ms: i64,
    cancelled: bool,
    tx_id: i64,
}

pub struct DbSession {
    next_req_id: i64,
    last_issued_req_id: i64,
    in_flight: i64,
    max_queue: i64,
    cancelled: bool,
    tx_state: i64,
    tx_id: i64,
    tx_deadline_ms: i64,
}

pub struct EnqueueResult {
    session: DbSession,
    request: DbRequest,
}

// Returns a human-readable label for a transaction state code.
pub fn tx_state_name(state: i64) -> str {
    if state == tx_idle() { return "idle" }
    if state == tx_in_tx() { return "in_tx" }
    if state == tx_committed() { return "committed" }
    if state == tx_rolled_back() { return "rolled_back" }
    return "unknown"
}

// Constructs a new async DB protocol session in the idle transaction state.
// Rejects non-positive max_queue bounds.
pub fn session_new(max_queue: i64) -> res[DbSession, str] {
    if max_queue <= 0 {
        return Err("session_new: max_queue must be positive")
    }
    return Ok(DbSession {
        next_req_id: 1,
        last_issued_req_id: 0,
        in_flight: 0,
        max_queue: max_queue,
        cancelled: false,
        tx_state: tx_idle(),
        tx_id: 0,
        tx_deadline_ms: 0,
    })
}

// Returns true when next_id strictly increases past prev_id.
pub fn is_req_id_monotonic(prev_id: i64, next_id: i64) -> bool {
    return prev_id >= 0 && next_id > prev_id
}

// Marks the session as cancelled. New enqueues, begins, and commits will be rejected.
// Rollback remains allowed so an active transaction can always be cleaned up.
pub fn cancel_session(s: DbSession) -> DbSession {
    return DbSession {
        next_req_id: s.next_req_id,
        last_issued_req_id: s.last_issued_req_id,
        in_flight: s.in_flight,
        max_queue: s.max_queue,
        cancelled: true,
        tx_state: s.tx_state,
        tx_id: s.tx_id,
        tx_deadline_ms: s.tx_deadline_ms,
    }
}

// Marks an individual request as cancelled.
pub fn cancel_request(req: DbRequest) -> DbRequest {
    return DbRequest {
        req_id: req.req_id,
        sql: req.sql,
        param_count: req.param_count,
        idempotent: req.idempotent,
        deadline_ms: req.deadline_ms,
        cancelled: true,
        tx_id: req.tx_id,
    }
}

// Returns true if deadline_ms > 0 and now_ms has reached or passed deadline_ms.
// deadline_ms == 0 means no deadline is set.
pub fn is_deadline_expired(now_ms: i64, deadline_ms: i64) -> bool {
    if deadline_ms <= 0 {
        return false
    }
    return now_ms >= deadline_ms
}

// Returns remaining milliseconds until deadline_ms, or 0 if expired.
// Returns -1 when no deadline is configured (deadline_ms <= 0).
pub fn remaining_ms(now_ms: i64, deadline_ms: i64) -> i64 {
    if deadline_ms <= 0 {
        return -1
    }
    if now_ms >= deadline_ms {
        return 0
    }
    return deadline_ms - now_ms
}

// Returns true only for transient error kinds safe to consider for retry.
pub fn is_transient_error(err_kind: i64) -> bool {
    return err_kind == err_transient_network()
        || err_kind == err_timeout()
        || err_kind == err_deadlock()
}

fn ascii_char_upper(ch: str) -> str {
    if str_eq(ch, "a") { return "A" }
    if str_eq(ch, "b") { return "B" }
    if str_eq(ch, "c") { return "C" }
    if str_eq(ch, "d") { return "D" }
    if str_eq(ch, "e") { return "E" }
    if str_eq(ch, "f") { return "F" }
    if str_eq(ch, "g") { return "G" }
    if str_eq(ch, "h") { return "H" }
    if str_eq(ch, "i") { return "I" }
    if str_eq(ch, "j") { return "J" }
    if str_eq(ch, "k") { return "K" }
    if str_eq(ch, "l") { return "L" }
    if str_eq(ch, "m") { return "M" }
    if str_eq(ch, "n") { return "N" }
    if str_eq(ch, "o") { return "O" }
    if str_eq(ch, "p") { return "P" }
    if str_eq(ch, "q") { return "Q" }
    if str_eq(ch, "r") { return "R" }
    if str_eq(ch, "s") { return "S" }
    if str_eq(ch, "t") { return "T" }
    if str_eq(ch, "u") { return "U" }
    if str_eq(ch, "v") { return "V" }
    if str_eq(ch, "w") { return "W" }
    if str_eq(ch, "x") { return "X" }
    if str_eq(ch, "y") { return "Y" }
    if str_eq(ch, "z") { return "Z" }
    return ch
}

fn is_ws(ch: str) -> bool {
    return str_eq(ch, " ")
        || str_eq(ch, "\t")
        || str_eq(ch, "\r")
        || str_eq(ch, "\n")
}

fn digit_value(ch: str) -> i64 {
    if str_eq(ch, "0") { return 0 }
    if str_eq(ch, "1") { return 1 }
    if str_eq(ch, "2") { return 2 }
    if str_eq(ch, "3") { return 3 }
    if str_eq(ch, "4") { return 4 }
    if str_eq(ch, "5") { return 5 }
    if str_eq(ch, "6") { return 6 }
    if str_eq(ch, "7") { return 7 }
    if str_eq(ch, "8") { return 8 }
    if str_eq(ch, "9") { return 9 }
    return -1
}

fn is_ident_char(ch: str) -> bool {
    let u = ascii_char_upper(ch)
    if str_eq(u, "_") { return true }
    if digit_value(ch) >= 0 { return true }
    return str_eq(u, "A") || str_eq(u, "B") || str_eq(u, "C") || str_eq(u, "D")
        || str_eq(u, "E") || str_eq(u, "F") || str_eq(u, "G") || str_eq(u, "H")
        || str_eq(u, "I") || str_eq(u, "J") || str_eq(u, "K") || str_eq(u, "L")
        || str_eq(u, "M") || str_eq(u, "N") || str_eq(u, "O") || str_eq(u, "P")
        || str_eq(u, "Q") || str_eq(u, "R") || str_eq(u, "S") || str_eq(u, "T")
        || str_eq(u, "U") || str_eq(u, "V") || str_eq(u, "W") || str_eq(u, "X")
        || str_eq(u, "Y") || str_eq(u, "Z")
}

// Skips whitespace and SQL comments starting at pos, returning the next code index.
fn skip_ws_and_comments(sql: str, start: i64) -> i64 {
    let n = str_len(sql)
    let mut i = start
    while i < n {
        let ch = str_slice(sql, i, i + 1)
        if is_ws(ch) {
            i = i + 1
        } else if str_eq(ch, "-") && (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "-") {
            i = i + 2
            while i < n && !str_eq(str_slice(sql, i, i + 1), "\n") {
                i = i + 1
            }
        } else if str_eq(ch, "/") && (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "*") {
            i = i + 2
            let mut closed = false
            while (i + 1) < n && !closed {
                if str_eq(str_slice(sql, i, i + 1), "*") && str_eq(str_slice(sql, i + 1, i + 2), "/") {
                    i = i + 2
                    closed = true
                } else {
                    i = i + 1
                }
            }
            if !closed {
                return n
            }
        } else {
            return i
        }
    }
    return n
}

// Returns true if sql contains an unquoted semicolon followed by non-whitespace/non-comment content.
fn has_trailing_statement(sql: str) -> bool {
    let n = str_len(sql)
    let mut i = 0
    let mut in_single = false
    let mut in_double = false
    while i < n {
        let ch = str_slice(sql, i, i + 1)
        if in_single {
            if str_eq(ch, "'") {
                if (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "'") {
                    i = i + 2
                } else {
                    in_single = false
                    i = i + 1
                }
            } else {
                i = i + 1
            }
        } else if in_double {
            if str_eq(ch, "\"") {
                if (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "\"") {
                    i = i + 2
                } else {
                    in_double = false
                    i = i + 1
                }
            } else {
                i = i + 1
            }
        } else if str_eq(ch, "-") && (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "-") {
            i = i + 2
            while i < n && !str_eq(str_slice(sql, i, i + 1), "\n") {
                i = i + 1
            }
        } else if str_eq(ch, "/") && (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "*") {
            i = i + 2
            let mut closed = false
            while (i + 1) < n && !closed {
                if str_eq(str_slice(sql, i, i + 1), "*") && str_eq(str_slice(sql, i + 1, i + 2), "/") {
                    i = i + 2
                    closed = true
                } else {
                    i = i + 1
                }
            }
            if !closed {
                return false
            }
        } else if str_eq(ch, "'") {
            in_single = true
            i = i + 1
        } else if str_eq(ch, "\"") {
            in_double = true
            i = i + 1
        } else if str_eq(ch, ";") {
            let after = skip_ws_and_comments(sql, i + 1)
            if after < n {
                return true
            }
            i = i + 1
        } else {
            i = i + 1
        }
    }
    return false
}

// Conservatively classifies a single SQL statement as idempotent (safe for retry).
// Allows only single-statement read-only queries starting with SELECT, SHOW,
// EXPLAIN, DESCRIBE, or VALUES. Rejects multi-statement SQL and writes/DDL.
pub fn is_sql_idempotent(sql: str) -> bool {
    if str_len(str_trim(sql)) == 0 {
        return false
    }
    if has_trailing_statement(sql) {
        return false
    }
    let start = skip_ws_and_comments(sql, 0)
    let n = str_len(sql)
    if start >= n {
        return false
    }
    let mut i = start
    let mut kw = ""
    while i < n && is_ident_char(str_slice(sql, i, i + 1)) {
        kw = str_concat(kw, ascii_char_upper(str_slice(sql, i, i + 1)))
        i = i + 1
    }
    return str_eq(kw, "SELECT")
        || str_eq(kw, "SHOW")
        || str_eq(kw, "EXPLAIN")
        || str_eq(kw, "DESCRIBE")
        || str_eq(kw, "VALUES")
}

// Determines whether a failed request may be safely retried.
// Requires ALL of:
// - request is not cancelled
// - attempt >= 0 and attempt < max_retries
// - deadline has not expired at now_ms
// - error kind is transient (network, timeout, deadlock)
// - query is marked idempotent
// - transaction state is idle (no silent retry inside an open/terminal transaction)
pub fn should_retry(
    req: DbRequest,
    err_kind: i64,
    attempt: i64,
    max_retries: i64,
    now_ms: i64,
    tx_state: i64
) -> bool {
    if req.cancelled {
        return false
    }
    if max_retries <= 0 || attempt < 0 || attempt >= max_retries {
        return false
    }
    if is_deadline_expired(now_ms, req.deadline_ms) {
        return false
    }
    if !is_transient_error(err_kind) {
        return false
    }
    if !req.idempotent {
        return false
    }
    if tx_state != tx_idle() {
        return false
    }
    return true
}

// Deterministic capped exponential backoff in milliseconds.
pub fn retry_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64 {
    if base_ms <= 0 || max_ms <= 0 {
        return 0
    }
    if attempt <= 0 {
        if base_ms > max_ms { return max_ms }
        return base_ms
    }
    let mut delay = base_ms
    let mut i = 0
    while i < attempt && delay < max_ms {
        if delay > (max_ms / 2) {
            return max_ms
        }
        delay = delay * 2
        i = i + 1
    }
    if delay > max_ms {
        return max_ms
    }
    return delay
}

fn contains_i64(xs: vec[i64], target: i64) -> bool {
    let mut i = 0
    while i < xs.len() {
        if xs[i] == target {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates SQL bind placeholder counts against param_count.
// Ignores single-quoted strings ('', escaped ''), double-quoted identifiers (""),
// line comments (-- ... \n), and block comments (/* ... */).
// Supports '?' positional style and '$1..$N' numbered style, rejecting:
// - negative param_count
// - mixing '?' and '$N' in the same query
// - '$0' placeholder
// - non-contiguous '$N' numbering (gaps between 1 and max N)
// - unclosed string literal or block comment
// - mismatch between required placeholder count and param_count
// Returns Ok(expected_count) on success.
pub fn validate_placeholders(sql: str, param_count: i64) -> res[i64, str] {
    if param_count < 0 {
        return Err("validate_placeholders: negative param_count")
    }
    let n = str_len(sql)
    let mut i = 0
    let mut in_single = false
    let mut in_double = false
    let mut qmark_count = 0
    let mut dollar_seen: vec[i64] = []
    let mut dollar_max = 0

    while i < n {
        let ch = str_slice(sql, i, i + 1)
        if in_single {
            if str_eq(ch, "'") {
                if (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "'") {
                    i = i + 2
                } else {
                    in_single = false
                    i = i + 1
                }
            } else {
                i = i + 1
            }
        } else if in_double {
            if str_eq(ch, "\"") {
                if (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "\"") {
                    i = i + 2
                } else {
                    in_double = false
                    i = i + 1
                }
            } else {
                i = i + 1
            }
        } else if str_eq(ch, "-") && (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "-") {
            i = i + 2
            while i < n && !str_eq(str_slice(sql, i, i + 1), "\n") {
                i = i + 1
            }
        } else if str_eq(ch, "/") && (i + 1) < n && str_eq(str_slice(sql, i + 1, i + 2), "*") {
            i = i + 2
            let mut closed = false
            while (i + 1) < n && !closed {
                if str_eq(str_slice(sql, i, i + 1), "*") && str_eq(str_slice(sql, i + 1, i + 2), "/") {
                    i = i + 2
                    closed = true
                } else {
                    i = i + 1
                }
            }
            if !closed {
                return Err("validate_placeholders: unclosed block comment")
            }
        } else if str_eq(ch, "'") {
            in_single = true
            i = i + 1
        } else if str_eq(ch, "\"") {
            in_double = true
            i = i + 1
        } else if str_eq(ch, "?") {
            qmark_count = qmark_count + 1
            i = i + 1
        } else if str_eq(ch, "$") && (i + 1) < n && digit_value(str_slice(sql, i + 1, i + 2)) >= 0 {
            let mut j = i + 1
            let mut idx_val = 0
            while j < n && digit_value(str_slice(sql, j, j + 1)) >= 0 {
                let d = digit_value(str_slice(sql, j, j + 1))
                idx_val = (idx_val * 10) + d
                j = j + 1
            }
            if idx_val == 0 {
                return Err("validate_placeholders: $0 is not a valid placeholder")
            }
            if !contains_i64(dollar_seen, idx_val) {
                dollar_seen.push(idx_val)
            }
            if idx_val > dollar_max {
                dollar_max = idx_val
            }
            i = j
        } else {
            i = i + 1
        }
    }

    if in_single {
        return Err("validate_placeholders: unclosed single-quoted string")
    }
    if in_double {
        return Err("validate_placeholders: unclosed double-quoted identifier")
    }
    if qmark_count > 0 && dollar_max > 0 {
        return Err("validate_placeholders: mixed '?' and '$N' placeholder styles")
    }

    let mut expected = qmark_count
    if dollar_max > 0 {
        if dollar_seen.len() != dollar_max {
            return Err("validate_placeholders: gap in numbered '$N' placeholders")
        }
        expected = dollar_max
    }

    if expected != param_count {
        return Err("validate_placeholders: placeholder count mismatch")
    }
    return Ok(expected)
}

// Enqueues a query request on the session after enforcing:
// - session not cancelled
// - pipeline queue bound (in_flight < max_queue)
// - valid timestamps and unexpired deadline
// - valid SQL placeholder count
// - strictly monotonic request ID assignment
pub fn enqueue_request(
    s: DbSession,
    sql: str,
    param_count: i64,
    now_ms: i64,
    deadline_ms: i64
) -> res[EnqueueResult, str] {
    if s.cancelled {
        return Err("enqueue_request: session cancelled")
    }
    if str_len(str_trim(sql)) == 0 {
        return Err("enqueue_request: empty sql")
    }
    if s.in_flight >= s.max_queue {
        return Err("enqueue_request: pipeline queue full")
    }
    if now_ms < 0 || deadline_ms < 0 {
        return Err("enqueue_request: negative timestamp")
    }
    if is_deadline_expired(now_ms, deadline_ms) {
        return Err("enqueue_request: deadline expired")
    }
    if s.tx_state == tx_committed() || s.tx_state == tx_rolled_back() {
        return Err("enqueue_request: transaction already finished; call tx_reset")
    }
    if s.tx_state == tx_in_tx() && is_deadline_expired(now_ms, s.tx_deadline_ms) {
        return Err("enqueue_request: transaction deadline expired")
    }
    match validate_placeholders(sql, param_count) {
        Ok(_) => {}
        Err(msg) => { return Err(msg) }
    }
    let req_id = s.next_req_id
    if !is_req_id_monotonic(s.last_issued_req_id, req_id) {
        return Err("enqueue_request: request id monotonicity violation")
    }
    let req = DbRequest {
        req_id: req_id,
        sql: sql,
        param_count: param_count,
        idempotent: is_sql_idempotent(sql),
        deadline_ms: deadline_ms,
        cancelled: false,
        tx_id: s.tx_id,
    }
    let next_session = DbSession {
        next_req_id: req_id + 1,
        last_issued_req_id: req_id,
        in_flight: s.in_flight + 1,
        max_queue: s.max_queue,
        cancelled: s.cancelled,
        tx_state: s.tx_state,
        tx_id: s.tx_id,
        tx_deadline_ms: s.tx_deadline_ms,
    }
    return Ok(EnqueueResult {
        session: next_session,
        request: req,
    })
}

// Acknowledges completion of an in-flight request, freeing one pipeline queue slot.
pub fn complete_request(s: DbSession, req_id: i64) -> res[DbSession, str] {
    if s.in_flight <= 0 {
        return Err("complete_request: no in-flight requests")
    }
    if req_id <= 0 || req_id > s.last_issued_req_id {
        return Err("complete_request: invalid request id")
    }
    return Ok(DbSession {
        next_req_id: s.next_req_id,
        last_issued_req_id: s.last_issued_req_id,
        in_flight: s.in_flight - 1,
        max_queue: s.max_queue,
        cancelled: s.cancelled,
        tx_state: s.tx_state,
        tx_id: s.tx_id,
        tx_deadline_ms: s.tx_deadline_ms,
    })
}

// Transaction transition: idle -> in_tx.
pub fn tx_begin(s: DbSession, now_ms: i64, tx_deadline_ms: i64) -> res[DbSession, str] {
    if s.cancelled {
        return Err("tx_begin: session cancelled")
    }
    if s.tx_state != tx_idle() {
        return Err("tx_begin: invalid state transition; expected idle")
    }
    if now_ms < 0 || tx_deadline_ms < 0 {
        return Err("tx_begin: negative timestamp")
    }
    if is_deadline_expired(now_ms, tx_deadline_ms) {
        return Err("tx_begin: transaction deadline expired")
    }
    return Ok(DbSession {
        next_req_id: s.next_req_id,
        last_issued_req_id: s.last_issued_req_id,
        in_flight: s.in_flight,
        max_queue: s.max_queue,
        cancelled: s.cancelled,
        tx_state: tx_in_tx(),
        tx_id: s.tx_id + 1,
        tx_deadline_ms: tx_deadline_ms,
    })
}

// Transaction transition: in_tx -> committed.
pub fn tx_commit(s: DbSession, now_ms: i64) -> res[DbSession, str] {
    if s.cancelled {
        return Err("tx_commit: session cancelled")
    }
    if s.tx_state != tx_in_tx() {
        return Err("tx_commit: invalid state transition; expected in_tx")
    }
    if now_ms < 0 {
        return Err("tx_commit: negative timestamp")
    }
    if is_deadline_expired(now_ms, s.tx_deadline_ms) {
        return Err("tx_commit: transaction deadline expired")
    }
    return Ok(DbSession {
        next_req_id: s.next_req_id,
        last_issued_req_id: s.last_issued_req_id,
        in_flight: s.in_flight,
        max_queue: s.max_queue,
        cancelled: s.cancelled,
        tx_state: tx_committed(),
        tx_id: s.tx_id,
        tx_deadline_ms: s.tx_deadline_ms,
    })
}

// Transaction transition: in_tx -> rolled_back.
// Permitted even after session cancellation or deadline expiry for safe cleanup.
pub fn tx_rollback(s: DbSession) -> res[DbSession, str] {
    if s.tx_state != tx_in_tx() {
        return Err("tx_rollback: invalid state transition; expected in_tx")
    }
    return Ok(DbSession {
        next_req_id: s.next_req_id,
        last_issued_req_id: s.last_issued_req_id,
        in_flight: s.in_flight,
        max_queue: s.max_queue,
        cancelled: s.cancelled,
        tx_state: tx_rolled_back(),
        tx_id: s.tx_id,
        tx_deadline_ms: 0,
    })
}

// Transaction transition: committed | rolled_back -> idle.
pub fn tx_reset(s: DbSession) -> res[DbSession, str] {
    if s.tx_state != tx_committed() && s.tx_state != tx_rolled_back() {
        return Err("tx_reset: invalid state transition; expected committed or rolled_back")
    }
    return Ok(DbSession {
        next_req_id: s.next_req_id,
        last_issued_req_id: s.last_issued_req_id,
        in_flight: s.in_flight,
        max_queue: s.max_queue,
        cancelled: s.cancelled,
        tx_state: tx_idle(),
        tx_id: s.tx_id,
        tx_deadline_ms: 0,
    })
}
