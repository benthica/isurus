mod db_tx

// Transaction lifecycle status.
pub enum TxStatus {
    Idle,
    Active,
    Committed,
    RolledBack,
    Aborted,
}

// Transaction state machine record.
// `status` stores the enum tag from `tx_status_to_i64(TxStatus.*)`
// to avoid Isurus C codegen struct-before-enum ordering issues.
pub struct TxState {
    status: i64,
    savepoints: vec[str],
    depth: i64,
    last_error: str,
}

// Result of a state transition or guarded SQL operation.
pub struct TxResult {
    tx: TxState,
    ok: bool,
    sql: str,
    err: str,
}

// Converts a TxStatus variant to its integer tag.
pub fn tx_status_to_i64(s: TxStatus) -> i64
    uses []
{
    match s {
        TxStatus.Idle => return 0,
        TxStatus.Active => return 1,
        TxStatus.Committed => return 2,
        TxStatus.RolledBack => return 3,
        TxStatus.Aborted => return 4,
    }
}

// Converts an integer tag back to a TxStatus variant.
// Unknown tags fail closed to TxStatus.Aborted.
pub fn tx_status_from_i64(tag: i64) -> TxStatus
    uses []
{
    if tag == 0 {
        return TxStatus.Idle
    }
    if tag == 1 {
        return TxStatus.Active
    }
    if tag == 2 {
        return TxStatus.Committed
    }
    if tag == 3 {
        return TxStatus.RolledBack
    }
    return TxStatus.Aborted
}

// Returns the human-readable name for a TxStatus variant.
pub fn tx_status_name(s: TxStatus) -> str
    uses []
{
    match s {
        TxStatus.Idle => return "Idle",
        TxStatus.Active => return "Active",
        TxStatus.Committed => return "Committed",
        TxStatus.RolledBack => return "RolledBack",
        TxStatus.Aborted => return "Aborted",
    }
}

// Returns the current TxStatus of `tx`.
pub fn tx_status(tx: TxState) -> TxStatus
    uses []
{
    return tx_status_from_i64(tx.status)
}

// Status predicates.
pub fn tx_is_idle(tx: TxState) -> bool
    uses []
{
    return tx.status == 0
}

pub fn tx_is_active(tx: TxState) -> bool
    uses []
{
    return tx.status == 1
}

pub fn tx_is_committed(tx: TxState) -> bool
    uses []
{
    return tx.status == 2
}

pub fn tx_is_rolled_back(tx: TxState) -> bool
    uses []
{
    return tx.status == 3
}

pub fn tx_is_aborted(tx: TxState) -> bool
    uses []
{
    return tx.status == 4
}

pub fn tx_is_terminal(tx: TxState) -> bool
    uses []
{
    return tx.status == 2 || tx.status == 3
}

// Returns the current savepoint nesting depth.
pub fn tx_depth(tx: TxState) -> i64
    uses []
    pre tx.depth >= 0
    post(r) => r >= 0
{
    return tx.depth
}

// Validates that a savepoint name is a safe non-empty ASCII SQL identifier:
// [A-Za-z_][A-Za-z0-9_]* (max 64 chars).
pub fn is_valid_savepoint_name(name: str) -> bool
    uses []
{
    let n = str_len(name)
    if n <= 0 || n > 64 {
        return false
    }
    let start_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
    let ident_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    let first = str_slice(name, 0, 1)
    if !str_contains(start_chars, first) {
        return false
    }
    let mut i = 1
    while i < n {
        let ch = str_slice(name, i, i + 1)
        if !str_contains(ident_chars, ch) {
            return false
        }
        i = i + 1
    }
    return true
}

fn find_savepoint_index(savepoints: vec[str], name: str) -> i64
    uses []
{
    let mut i = 0
    while i < savepoints.len() {
        if str_eq(savepoints[i], name) {
            return i
        }
        i = i + 1
    }
    return -1
}

// Returns true if `name` is currently on the active savepoint stack.
pub fn tx_has_savepoint(tx: TxState, name: str) -> bool
    uses []
{
    return find_savepoint_index(tx.savepoints, name) >= 0
}

// SQL statement builders (zero-cap, pure strings).
pub fn sql_begin() -> str
    uses []
{
    return "BEGIN"
}

pub fn sql_commit() -> str
    uses []
{
    return "COMMIT"
}

pub fn sql_rollback() -> str
    uses []
{
    return "ROLLBACK"
}

// Returns "SAVEPOINT <name>" or "" if `name` is not a valid SQL identifier.
pub fn sql_savepoint(name: str) -> str
    uses []
{
    if !is_valid_savepoint_name(name) {
        return ""
    }
    return str_concat("SAVEPOINT ", name)
}

// Returns "RELEASE SAVEPOINT <name>" or "" if `name` is not a valid SQL identifier.
pub fn sql_release_savepoint(name: str) -> str
    uses []
{
    if !is_valid_savepoint_name(name) {
        return ""
    }
    return str_concat("RELEASE SAVEPOINT ", name)
}

// Returns "ROLLBACK TO SAVEPOINT <name>" or "" if `name` is not a valid SQL identifier.
pub fn sql_rollback_to_savepoint(name: str) -> str
    uses []
{
    if !is_valid_savepoint_name(name) {
        return ""
    }
    return str_concat("ROLLBACK TO SAVEPOINT ", name)
}

// Creates a new transaction state machine in the Idle state.
pub fn tx_new() -> TxState
    uses []
    post(r) => r.status == 0 && r.depth == 0
{
    let empty_sp: vec[str] = []
    return TxState {
        status: 0,
        savepoints: empty_sp,
        depth: 0,
        last_error: "",
    }
}

fn empty_savepoints() -> vec[str]
    uses []
{
    let out: vec[str] = []
    return out
}

// Transitions Idle -> Active and emits "BEGIN".
pub fn begin(tx: TxState) -> TxResult
    uses []
{
    if tx.status == 1 {
        return TxResult { tx: tx, ok: false, sql: "", err: "already_active" }
    }
    if tx.status == 2 {
        return TxResult { tx: tx, ok: false, sql: "", err: "already_committed" }
    }
    if tx.status == 3 {
        return TxResult { tx: tx, ok: false, sql: "", err: "already_rolled_back" }
    }
    if tx.status == 4 {
        return TxResult { tx: tx, ok: false, sql: "", err: "tx_aborted" }
    }
    let next = TxState {
        status: 1,
        savepoints: empty_savepoints(),
        depth: 0,
        last_error: "",
    }
    return TxResult { tx: next, ok: true, sql: sql_begin(), err: "" }
}

// Transitions Active -> Committed and emits "COMMIT".
// Guards against double-commit, commit-after-rollback, commit-when-idle, and commit-when-aborted.
pub fn commit(tx: TxState) -> TxResult
    uses []
{
    if tx.status == 0 {
        return TxResult { tx: tx, ok: false, sql: "", err: "not_active" }
    }
    if tx.status == 2 {
        return TxResult { tx: tx, ok: false, sql: "", err: "double_commit" }
    }
    if tx.status == 3 {
        return TxResult { tx: tx, ok: false, sql: "", err: "commit_after_rollback" }
    }
    if tx.status == 4 {
        return TxResult { tx: tx, ok: false, sql: "", err: "tx_aborted" }
    }
    let next = TxState {
        status: 2,
        savepoints: empty_savepoints(),
        depth: 0,
        last_error: "",
    }
    return TxResult { tx: next, ok: true, sql: sql_commit(), err: "" }
}

// Transitions Active or Aborted -> RolledBack and emits "ROLLBACK".
// Guards against rollback-when-idle, rollback-after-commit, and double-rollback.
pub fn rollback(tx: TxState) -> TxResult
    uses []
{
    if tx.status == 0 {
        return TxResult { tx: tx, ok: false, sql: "", err: "not_active" }
    }
    if tx.status == 2 {
        return TxResult { tx: tx, ok: false, sql: "", err: "rollback_after_commit" }
    }
    if tx.status == 3 {
        return TxResult { tx: tx, ok: false, sql: "", err: "double_rollback" }
    }
    let next = TxState {
        status: 3,
        savepoints: empty_savepoints(),
        depth: 0,
        last_error: "",
    }
    return TxResult { tx: next, ok: true, sql: sql_rollback(), err: "" }
}

// Transitions Active -> Aborted (e.g. after a statement error requiring rollback).
pub fn abort(tx: TxState, reason: str) -> TxResult
    uses []
{
    if tx.status != 1 {
        return TxResult { tx: tx, ok: false, sql: "", err: "not_active" }
    }
    let next = TxState {
        status: 4,
        savepoints: empty_savepoints(),
        depth: 0,
        last_error: reason,
    }
    return TxResult { tx: next, ok: true, sql: "", err: "" }
}

// Creates a nested savepoint while Active and emits "SAVEPOINT <name>".
pub fn savepoint(tx: TxState, name: str) -> TxResult
    uses []
{
    if tx.status != 1 {
        return TxResult { tx: tx, ok: false, sql: "", err: "not_active" }
    }
    if !is_valid_savepoint_name(name) {
        return TxResult { tx: tx, ok: false, sql: "", err: "invalid_savepoint_name" }
    }
    if find_savepoint_index(tx.savepoints, name) >= 0 {
        return TxResult { tx: tx, ok: false, sql: "", err: "duplicate_savepoint" }
    }
    let mut next_sp: vec[str] = []
    let mut i = 0
    while i < tx.savepoints.len() {
        next_sp.push(tx.savepoints[i])
        i = i + 1
    }
    next_sp.push(name)
    let next = TxState {
        status: 1,
        savepoints: next_sp,
        depth: next_sp.len(),
        last_error: tx.last_error,
    }
    return TxResult { tx: next, ok: true, sql: sql_savepoint(name), err: "" }
}

// Releases `name` and any savepoints nested inside it while Active.
// Emits "RELEASE SAVEPOINT <name>".
pub fn release_savepoint(tx: TxState, name: str) -> TxResult
    uses []
{
    if tx.status != 1 {
        return TxResult { tx: tx, ok: false, sql: "", err: "not_active" }
    }
    if !is_valid_savepoint_name(name) {
        return TxResult { tx: tx, ok: false, sql: "", err: "invalid_savepoint_name" }
    }
    let idx = find_savepoint_index(tx.savepoints, name)
    if idx < 0 {
        return TxResult { tx: tx, ok: false, sql: "", err: "savepoint_not_found" }
    }
    let mut next_sp: vec[str] = []
    let mut i = 0
    while i < idx {
        next_sp.push(tx.savepoints[i])
        i = i + 1
    }
    let next = TxState {
        status: 1,
        savepoints: next_sp,
        depth: next_sp.len(),
        last_error: tx.last_error,
    }
    return TxResult { tx: next, ok: true, sql: sql_release_savepoint(name), err: "" }
}

// Rolls back to `name`, discarding savepoints strictly nested inside it while keeping `name`.
// Emits "ROLLBACK TO SAVEPOINT <name>".
pub fn rollback_to_savepoint(tx: TxState, name: str) -> TxResult
    uses []
{
    if tx.status != 1 {
        return TxResult { tx: tx, ok: false, sql: "", err: "not_active" }
    }
    if !is_valid_savepoint_name(name) {
        return TxResult { tx: tx, ok: false, sql: "", err: "invalid_savepoint_name" }
    }
    let idx = find_savepoint_index(tx.savepoints, name)
    if idx < 0 {
        return TxResult { tx: tx, ok: false, sql: "", err: "savepoint_not_found" }
    }
    let mut next_sp: vec[str] = []
    let mut i = 0
    while i <= idx {
        next_sp.push(tx.savepoints[i])
        i = i + 1
    }
    let next = TxState {
        status: 1,
        savepoints: next_sp,
        depth: next_sp.len(),
        last_error: tx.last_error,
    }
    return TxResult { tx: next, ok: true, sql: sql_rollback_to_savepoint(name), err: "" }
}

// Resets a terminal transaction state (Committed or RolledBack) back to Idle for reuse.
pub fn reset(tx: TxState) -> TxResult
    uses []
{
    if !tx_is_terminal(tx) {
        return TxResult { tx: tx, ok: false, sql: "", err: "cannot_reset_non_terminal" }
    }
    return TxResult { tx: tx_new(), ok: true, sql: "", err: "" }
}
