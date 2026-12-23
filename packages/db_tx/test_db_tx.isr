mod test_db_tx

import lib

pub fn test_initial_state_and_status_tags() -> bool {
    let tx = tx_new()
    let roundtrip_ok = tx_status_to_i64(tx_status_from_i64(0)) == 0
        && tx_status_to_i64(tx_status_from_i64(1)) == 1
        && tx_status_to_i64(tx_status_from_i64(2)) == 2
        && tx_status_to_i64(tx_status_from_i64(3)) == 3
        && tx_status_to_i64(tx_status_from_i64(4)) == 4
        && tx_status_to_i64(tx_status_from_i64(99)) == 4
    let names_ok = str_eq(tx_status_name(TxStatus.Idle), "Idle")
        && str_eq(tx_status_name(TxStatus.Active), "Active")
        && str_eq(tx_status_name(TxStatus.Committed), "Committed")
        && str_eq(tx_status_name(TxStatus.RolledBack), "RolledBack")
        && str_eq(tx_status_name(TxStatus.Aborted), "Aborted")
    return tx_is_idle(tx)
        && !tx_is_active(tx)
        && !tx_is_terminal(tx)
        && tx_depth(tx) == 0
        && roundtrip_ok
        && names_ok
}

pub fn test_begin_commit_happy_path() -> bool {
    let r1 = begin(tx_new())
    if !r1.ok || !tx_is_active(r1.tx) || !str_eq(r1.sql, "BEGIN") {
        return false
    }
    let r2 = commit(r1.tx)
    return r2.ok
        && tx_is_committed(r2.tx)
        && tx_is_terminal(r2.tx)
        && tx_depth(r2.tx) == 0
        && str_eq(r2.sql, "COMMIT")
        && str_eq(r2.err, "")
}

pub fn test_begin_rollback_happy_path() -> bool {
    let r1 = begin(tx_new())
    let r2 = rollback(r1.tx)
    return r1.ok
        && r2.ok
        && tx_is_rolled_back(r2.tx)
        && tx_is_terminal(r2.tx)
        && str_eq(r2.sql, "ROLLBACK")
}

pub fn test_invalid_double_commit_and_commit_after_rollback() -> bool {
    let r_begin = begin(tx_new())
    let r_commit = commit(r_begin.tx)
    let r_double = commit(r_commit.tx)
    let r_rb_after_commit = rollback(r_commit.tx)

    let r_begin2 = begin(tx_new())
    let r_rb = rollback(r_begin2.tx)
    let r_commit_after_rb = commit(r_rb.tx)
    let r_double_rb = rollback(r_rb.tx)

    return !r_double.ok
        && str_eq(r_double.err, "double_commit")
        && str_eq(r_double.sql, "")
        && tx_is_committed(r_double.tx)
        && !r_rb_after_commit.ok
        && str_eq(r_rb_after_commit.err, "rollback_after_commit")
        && !r_commit_after_rb.ok
        && str_eq(r_commit_after_rb.err, "commit_after_rollback")
        && str_eq(r_commit_after_rb.sql, "")
        && tx_is_rolled_back(r_commit_after_rb.tx)
        && !r_double_rb.ok
        && str_eq(r_double_rb.err, "double_rollback")
}

pub fn test_idle_and_double_begin_guards() -> bool {
    let idle = tx_new()
    let r_c = commit(idle)
    let r_rb = rollback(idle)
    let r_sp = savepoint(idle, "sp1")
    let r_rel = release_savepoint(idle, "sp1")
    let r_rb_sp = rollback_to_savepoint(idle, "sp1")
    let r_ab = abort(idle, "boom")
    let r_active = begin(idle)
    let r_begin2 = begin(r_active.tx)
    return !r_c.ok && str_eq(r_c.err, "not_active")
        && !r_rb.ok && str_eq(r_rb.err, "not_active")
        && !r_sp.ok && str_eq(r_sp.err, "not_active")
        && !r_rel.ok && str_eq(r_rel.err, "not_active")
        && !r_rb_sp.ok && str_eq(r_rb_sp.err, "not_active")
        && !r_ab.ok && str_eq(r_ab.err, "not_active")
        && !r_begin2.ok && str_eq(r_begin2.err, "already_active")
}

pub fn test_abort_requires_rollback() -> bool {
    let r1 = begin(tx_new())
    let r_sp = savepoint(r1.tx, "sp1")
    let r_ab = abort(r_sp.tx, "constraint_violation")
    let r_commit = commit(r_ab.tx)
    let r_begin = begin(r_ab.tx)
    let r_save = savepoint(r_ab.tx, "sp2")
    let r_reset = reset(r_ab.tx)
    let r_rb = rollback(r_ab.tx)
    return r_ab.ok
        && tx_is_aborted(r_ab.tx)
        && tx_depth(r_ab.tx) == 0
        && str_eq(r_ab.tx.last_error, "constraint_violation")
        && !r_commit.ok && str_eq(r_commit.err, "tx_aborted")
        && !r_begin.ok && str_eq(r_begin.err, "tx_aborted")
        && !r_save.ok && str_eq(r_save.err, "not_active")
        && !r_reset.ok && str_eq(r_reset.err, "cannot_reset_non_terminal")
        && r_rb.ok && tx_is_rolled_back(r_rb.tx) && str_eq(r_rb.sql, "ROLLBACK")
}

pub fn test_nested_savepoints_release_and_rollback_to() -> bool {
    let r0 = begin(tx_new())
    let r1 = savepoint(r0.tx, "sp1")
    let r2 = savepoint(r1.tx, "sp2")
    let r3 = savepoint(r2.tx, "sp3")
    if !r1.ok || !r2.ok || !r3.ok || tx_depth(r3.tx) != 3 {
        return false
    }
    if !str_eq(r1.sql, "SAVEPOINT sp1") || !str_eq(r3.sql, "SAVEPOINT sp3") {
        return false
    }
    let r_dup = savepoint(r3.tx, "sp2")
    if r_dup.ok || !str_eq(r_dup.err, "duplicate_savepoint") {
        return false
    }
    // ROLLBACK TO sp2 drops sp3 but keeps sp2 active.
    let r_rb_to = rollback_to_savepoint(r3.tx, "sp2")
    if !r_rb_to.ok
        || !str_eq(r_rb_to.sql, "ROLLBACK TO SAVEPOINT sp2")
        || tx_depth(r_rb_to.tx) != 2
        || !tx_has_savepoint(r_rb_to.tx, "sp1")
        || !tx_has_savepoint(r_rb_to.tx, "sp2")
        || tx_has_savepoint(r_rb_to.tx, "sp3") {
        return false
    }
    // RELEASE sp1 removes sp1 and nested sp2.
    let r_rel = release_savepoint(r_rb_to.tx, "sp1")
    let r_missing = release_savepoint(r_rel.tx, "sp1")
    let r_commit = commit(r_rel.tx)
    return r_rel.ok
        && str_eq(r_rel.sql, "RELEASE SAVEPOINT sp1")
        && tx_depth(r_rel.tx) == 0
        && !tx_has_savepoint(r_rel.tx, "sp1")
        && !r_missing.ok && str_eq(r_missing.err, "savepoint_not_found")
        && r_commit.ok && tx_is_committed(r_commit.tx)
}

pub fn test_sql_builders_and_identifier_validation() -> bool {
    let valid = is_valid_savepoint_name("sp1")
        && is_valid_savepoint_name("_inner_2")
        && is_valid_savepoint_name("A_z_9")
    let invalid = !is_valid_savepoint_name("")
        && !is_valid_savepoint_name("1sp")
        && !is_valid_savepoint_name("sp; DROP TABLE users")
        && !is_valid_savepoint_name("sp-1")
        && !is_valid_savepoint_name("sp 1")
    let sql_ok = str_eq(sql_begin(), "BEGIN")
        && str_eq(sql_commit(), "COMMIT")
        && str_eq(sql_rollback(), "ROLLBACK")
        && str_eq(sql_savepoint("sp_a"), "SAVEPOINT sp_a")
        && str_eq(sql_release_savepoint("sp_a"), "RELEASE SAVEPOINT sp_a")
        && str_eq(sql_rollback_to_savepoint("sp_a"), "ROLLBACK TO SAVEPOINT sp_a")
        && str_eq(sql_savepoint("bad;name"), "")
        && str_eq(sql_release_savepoint("1bad"), "")
        && str_eq(sql_rollback_to_savepoint(""), "")
    let r_active = begin(tx_new())
    let r_bad_sp = savepoint(r_active.tx, "x; --")
    return valid && invalid && sql_ok && !r_bad_sp.ok && str_eq(r_bad_sp.err, "invalid_savepoint_name")
}

pub fn test_reset_from_terminal_states() -> bool {
    let r_active = begin(tx_new())
    let r_reset_active = reset(r_active.tx)
    let r_committed = commit(r_active.tx)
    let r_reset_committed = reset(r_committed.tx)
    let r_reused = begin(r_reset_committed.tx)
    let r_rb = rollback(r_reused.tx)
    let r_reset_rb = reset(r_rb.tx)
    return !r_reset_active.ok && str_eq(r_reset_active.err, "cannot_reset_non_terminal")
        && r_reset_committed.ok && tx_is_idle(r_reset_committed.tx)
        && r_reused.ok && tx_is_active(r_reused.tx)
        && r_reset_rb.ok && tx_is_idle(r_reset_rb.tx)
}
