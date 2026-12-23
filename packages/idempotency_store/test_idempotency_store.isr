mod test_idempotency_store

import lib

pub fn test_state_and_action_tags() -> bool {
    let states_ok = idem_state_to_i64(idem_state_from_i64(0)) == 0
        && idem_state_to_i64(idem_state_from_i64(1)) == 1
        && idem_state_to_i64(idem_state_from_i64(2)) == 2
        && idem_state_to_i64(idem_state_from_i64(99)) == 1
        && str_eq(idem_state_name(IdemState.Empty), "Empty")
        && str_eq(idem_state_name(IdemState.InFlight), "InFlight")
        && str_eq(idem_state_name(IdemState.Completed), "Completed")
    let actions_ok = begin_action_to_i64(begin_action_from_i64(0)) == 0
        && begin_action_to_i64(begin_action_from_i64(1)) == 1
        && begin_action_to_i64(begin_action_from_i64(2)) == 2
        && begin_action_to_i64(begin_action_from_i64(3)) == 3
        && begin_action_to_i64(begin_action_from_i64(4)) == 4
        && begin_action_to_i64(begin_action_from_i64(42)) == 4
        && str_eq(begin_action_name(BeginAction.Execute), "Execute")
        && str_eq(begin_action_name(BeginAction.Replay), "Replay")
        && str_eq(begin_action_name(BeginAction.Conflict), "Conflict")
        && str_eq(begin_action_name(BeginAction.InFlight), "InFlight")
        && str_eq(begin_action_name(BeginAction.Invalid), "Invalid")
    return states_ok && actions_ok
}

pub fn test_key_and_hash_validation() -> bool {
    let valid = is_valid_key("req-001")
        && is_valid_key("order_123:v1.2~a")
        && is_valid_request_hash("sha256:abcdef0123456789")
    let invalid = !is_valid_key("")
        && !is_valid_key("bad key")
        && !is_valid_key("bad\nkey")
        && !is_valid_key("bad\rkey")
        && !is_valid_key("bad\r\nkey")
        && !is_valid_key("bad\tkey")
        && !is_valid_key("key;drop")
        && !is_valid_key("key\"quote")
        && !is_valid_request_hash("")
        && !is_valid_request_hash("has space")
        && !is_valid_request_hash("line\nbreak")
    // Build a 129-char key to verify max length bound.
    let chunk = "aaaaaaaaaaaaaaaa"
    let c32 = str_concat(chunk, chunk)
    let c64 = str_concat(c32, c32)
    let c128 = str_concat(c64, c64)
    let c129 = str_concat(c128, "a")
    return valid && invalid && is_valid_key(c128) && !is_valid_key(c129)
}

pub fn test_execute_complete_replay_happy_path() -> bool {
    let s0 = store_new(5000, 10)
    let b1 = begin_request(s0, "k1", "hash-a", 1000)
    if !b1.ok
        || b1.action != 0
        || store_len(b1.store) != 1
        || idem_state_to_i64(store_get_state(b1.store, "k1")) != 1 {
        return false
    }
    let c1 = complete_request(b1.store, "k1", 201, "created", 1200)
    if !c1.ok
        || idem_state_to_i64(store_get_state(c1.store, "k1")) != 2
        || c1.entry.status_code != 201
        || !str_eq(c1.entry.response_body, "created")
        || c1.entry.expires_at_ms != 6200 {
        return false
    }
    let b2 = begin_request(c1.store, "k1", "hash-a", 2000)
    return b2.ok
        && b2.action == 1
        && b2.entry.status_code == 201
        && str_eq(b2.entry.response_body, "created")
        && str_eq(b2.err, "")
}

pub fn test_conflict_and_inflight_reject() -> bool {
    let s0 = store_new(5000, 10)
    let b1 = begin_request(s0, "pay-1", "hash-1", 1000)
    let b_same = begin_request(b1.store, "pay-1", "hash-1", 1100)
    let b_diff_inflight = begin_request(b1.store, "pay-1", "hash-2", 1100)
    let c1 = complete_request(b1.store, "pay-1", 200, "ok", 1300)
    let b_diff_done = begin_request(c1.store, "pay-1", "hash-2", 1400)
    return !b_same.ok
        && b_same.action == 3
        && str_eq(b_same.err, "request_in_flight")
        && !b_diff_inflight.ok
        && b_diff_inflight.action == 2
        && str_eq(b_diff_inflight.err, "request_hash_mismatch")
        && !b_diff_done.ok
        && b_diff_done.action == 2
        && str_eq(b_diff_done.err, "request_hash_mismatch")
}

pub fn test_abort_request_allows_retry() -> bool {
    let s0 = store_new(5000, 10)
    let b1 = begin_request(s0, "k-abort", "h1", 1000)
    let a1 = abort_request(b1.store, "k-abort")
    let b_retry = begin_request(a1.store, "k-abort", "h2", 1100)
    let c1 = complete_request(b_retry.store, "k-abort", 200, "ok", 1200)
    let a_done = abort_request(c1.store, "k-abort")
    let a_missing = abort_request(s0, "nope")
    return a1.ok
        && store_len(a1.store) == 0
        && !store_has_key(a1.store, "k-abort")
        && idem_state_to_i64(store_get_state(a1.store, "k-abort")) == 0
        && b_retry.ok
        && b_retry.action == 0
        && c1.ok
        && !a_done.ok
        && str_eq(a_done.err, "already_completed")
        && !a_missing.ok
        && str_eq(a_missing.err, "key_not_found")
}

pub fn test_complete_guards() -> bool {
    let s0 = store_new(5000, 10)
    let c_missing = complete_request(s0, "missing", 200, "ok", 1000)
    let b1 = begin_request(s0, "k1", "h1", 1000)
    let c1 = complete_request(b1.store, "k1", 200, "ok", 1200)
    let c_double = complete_request(c1.store, "k1", 200, "dup", 1300)
    return !c_missing.ok
        && str_eq(c_missing.err, "key_not_found")
        && c1.ok
        && !c_double.ok
        && str_eq(c_double.err, "already_completed")
}

pub fn test_ttl_expiry_and_eviction() -> bool {
    let s0 = store_new(1000, 10)
    let b1 = begin_request(s0, "k1", "h1", 1000)
    let c1 = complete_request(b1.store, "k1", 200, "r1", 1000)
    let b2 = begin_request(c1.store, "k2", "h2", 1500)
    let c2 = complete_request(b2.store, "k2", 200, "r2", 1500)

    // At 1999ms neither key is expired.
    let e_none = evict_expired(c2.store, 1999)
    // At 2000ms k1 is expired, k2 still active.
    let e_one = evict_expired(e_none.store, 2000)
    // Expired k1 can be re-executed with a new request hash.
    let b_reexec = begin_request(c1.store, "k1", "h-new", 2000)
    return e_none.ok
        && e_none.evicted == 0
        && store_len(e_none.store) == 2
        && e_one.ok
        && e_one.evicted == 1
        && store_len(e_one.store) == 1
        && !store_has_key(e_one.store, "k1")
        && store_has_key(e_one.store, "k2")
        && b_reexec.ok
        && b_reexec.action == 0
        && str_eq(b_reexec.entry.request_hash, "h-new")
}

pub fn test_clock_regression_fails_closed() -> bool {
    let s0 = store_new(1000, 10)
    let b1 = begin_request(s0, "k1", "h1", 5000)
    let c1 = complete_request(b1.store, "k1", 200, "ok", 5200)

    // Regressed clock must NOT expire, evict, complete, or allow re-execute.
    let e_reg = evict_expired(c1.store, 4999)
    let b_reg = begin_request(c1.store, "k1", "h1", 4999)
    let c_reg = complete_request(b1.store, "k1", 200, "ok", 4999)
    let b_neg = begin_request(s0, "k2", "h2", -1)
    let e_neg = evict_expired(c1.store, -5)
    return !e_reg.ok
        && str_eq(e_reg.err, "clock_regression")
        && e_reg.evicted == 0
        && store_len(e_reg.store) == 1
        && !b_reg.ok
        && b_reg.action == 4
        && str_eq(b_reg.err, "clock_regression")
        && !c_reg.ok
        && str_eq(c_reg.err, "clock_regression")
        && !b_neg.ok
        && str_eq(b_neg.err, "invalid_clock")
        && !e_neg.ok
        && str_eq(e_neg.err, "invalid_clock")
}

pub fn test_capacity_and_invalid_inputs() -> bool {
    let s0 = store_new(1000, 1)
    let b1 = begin_request(s0, "k1", "h1", 100)
    let b_full = begin_request(b1.store, "k2", "h2", 100)
    let b_bad_key = begin_request(s0, "bad key\n", "h1", 100)
    let b_bad_hash = begin_request(s0, "k1", "bad\rhash", 100)
    let s_bad_ttl = store_new(0, 10)
    let b_bad_ttl = begin_request(s_bad_ttl, "k1", "h1", 100)
    return b1.ok
        && !b_full.ok
        && b_full.action == 4
        && str_eq(b_full.err, "store_full")
        && !b_bad_key.ok
        && str_eq(b_bad_key.err, "invalid_key")
        && !b_bad_hash.ok
        && str_eq(b_bad_hash.err, "invalid_request_hash")
        && !b_bad_ttl.ok
        && str_eq(b_bad_ttl.err, "invalid_ttl")
}
