mod hot_reload

// Pure atomic policy hot-reload manager (uses []).
// Maintains immutable PolicyVersion snapshots with generation counters and
// BLAKE2b-256 digests so invalid candidate policies never disrupt active sessions.

pub struct PolicyVersion {
    generation: i64,
    allowlist_csv: str,
    blocklist_csv: str,
    digest_hex: str,
}

pub struct PolicySnapshotManager {
    active: PolicyVersion,
    previous: PolicyVersion,
    has_previous: bool,
    total_reloads: i64,
    total_rejections: i64,
    last_status: str,
}

pub fn policy_canonical_payload(generation: i64, allowlist_csv: str, blocklist_csv: str) -> str {
    let p1: str = str_concat("isurus-policy-v1|gen=", i64_to_str(generation))
    let p2: str = str_concat(p1, "|allow=")
    let p3: str = str_concat(p2, allowlist_csv)
    let p4: str = str_concat(p3, "|block=")
    return str_concat(p4, blocklist_csv)
}

pub fn policy_compute_digest(generation: i64, allowlist_csv: str, blocklist_csv: str) -> str {
    let payload: str = policy_canonical_payload(generation, allowlist_csv, blocklist_csv)
    return crypto_bytes_to_hex(crypto_blake2b(payload))
}

pub fn policy_verify_digest(v: PolicyVersion) -> bool {
    let expected: str = policy_compute_digest(v.generation, v.allowlist_csv, v.blocklist_csv)
    return ct_eq(v.digest_hex, expected)
}

fn token_is_safe(tok: str) -> bool {
    let t: str = str_trim(tok)
    if str_len(t) == 0 {
        return false
    }
    if str_contains(t, ";") || str_contains(t, "\n") || str_contains(t, "\r") || str_contains(t, "\t") || str_contains(t, " ") || str_contains(t, "..") {
        return false
    }
    return true
}

fn csv_contains_token(csv: str, target: str) -> bool {
    let norm_target: str = str_trim(target)
    if str_len(norm_target) == 0 {
        return false
    }
    let wrapped_csv: str = str_concat(",", str_concat(csv, ","))
    let wrapped_tok: str = str_concat(",", str_concat(norm_target, ","))
    return str_contains(wrapped_csv, wrapped_tok)
}

fn csv_has_bad_char(csv: str) -> bool {
    return str_contains(csv, ";") || str_contains(csv, "\n") || str_contains(csv, "\r") || str_contains(csv, "\t") || str_contains(csv, "..") || str_contains(csv, ",,")
}

fn csv_has_allow_block_conflict(allow_csv: str, block_csv: str) -> bool {
    let trimmed_allow: str = str_trim(allow_csv)
    let trimmed_block: str = str_trim(block_csv)
    if str_len(trimmed_allow) == 0 || str_len(trimmed_block) == 0 {
        return false
    }
    let total: i64 = str_len(trimmed_allow)
    let mut start: i64 = 0
    let mut idx: i64 = 0
    while idx <= total {
        let mut at_delim: bool = false
        if idx == total {
            at_delim = true
        } else {
            let ch: str = str_slice(trimmed_allow, idx, idx + 1)
            if str_eq(ch, ",") {
                at_delim = true
            }
        }
        if at_delim {
            let tok: str = str_trim(str_slice(trimmed_allow, start, idx))
            if str_len(tok) > 0 && csv_contains_token(trimmed_block, tok) {
                return true
            }
            start = idx + 1
        }
        idx = idx + 1
    }
    return false
}

fn validate_csv_tokens(csv: str, require_non_empty: bool) -> bool {
    let trimmed: str = str_trim(csv)
    if str_len(trimmed) == 0 {
        return !require_non_empty
    }
    if csv_has_bad_char(trimmed) {
        return false
    }
    let total: i64 = str_len(trimmed)
    let mut start: i64 = 0
    let mut idx: i64 = 0
    let mut count: i64 = 0
    while idx <= total {
        let mut at_delim: bool = false
        if idx == total {
            at_delim = true
        } else {
            let ch: str = str_slice(trimmed, idx, idx + 1)
            if str_eq(ch, ",") {
                at_delim = true
            }
        }
        if at_delim {
            let tok: str = str_trim(str_slice(trimmed, start, idx))
            if !token_is_safe(tok) {
                return false
            }
            count = count + 1
            start = idx + 1
        }
        idx = idx + 1
    }
    if require_non_empty && count == 0 {
        return false
    }
    return true
}

pub fn policy_manager_init(allowlist_csv: str, blocklist_csv: str) -> PolicySnapshotManager {
    let clean_allow: str = str_trim(allowlist_csv)
    let clean_block: str = str_trim(blocklist_csv)
    let digest: str = policy_compute_digest(1, clean_allow, clean_block)
    let v1: PolicyVersion = PolicyVersion {
        generation: 1,
        allowlist_csv: clean_allow,
        blocklist_csv: clean_block,
        digest_hex: digest,
    }
    return PolicySnapshotManager {
        active: v1,
        previous: v1,
        has_previous: false,
        total_reloads: 0,
        total_rejections: 0,
        last_status: "INIT_OK",
    }
}

pub fn policy_try_reload(mgr: PolicySnapshotManager, candidate_allow: str, candidate_block: str) -> PolicySnapshotManager {
    let clean_allow: str = str_trim(candidate_allow)
    let clean_block: str = str_trim(candidate_block)

    if str_len(clean_allow) == 0 {
        return PolicySnapshotManager {
            active: mgr.active,
            previous: mgr.previous,
            has_previous: mgr.has_previous,
            total_reloads: mgr.total_reloads,
            total_rejections: mgr.total_rejections + 1,
            last_status: "RELOAD_REJECTED_EMPTY_ALLOWLIST",
        }
    }
    if !validate_csv_tokens(clean_allow, true) || !validate_csv_tokens(clean_block, false) {
        return PolicySnapshotManager {
            active: mgr.active,
            previous: mgr.previous,
            has_previous: mgr.has_previous,
            total_reloads: mgr.total_reloads,
            total_rejections: mgr.total_rejections + 1,
            last_status: "RELOAD_REJECTED_BAD_ENTRY",
        }
    }
    if csv_has_allow_block_conflict(clean_allow, clean_block) {
        return PolicySnapshotManager {
            active: mgr.active,
            previous: mgr.previous,
            has_previous: mgr.has_previous,
            total_reloads: mgr.total_reloads,
            total_rejections: mgr.total_rejections + 1,
            last_status: "RELOAD_REJECTED_CONFLICT",
        }
    }

    let next_gen: i64 = mgr.active.generation + 1
    let new_digest: str = policy_compute_digest(next_gen, clean_allow, clean_block)
    let same_content_digest: str = policy_compute_digest(mgr.active.generation, clean_allow, clean_block)
    if ct_eq(mgr.active.digest_hex, same_content_digest) {
        return PolicySnapshotManager {
            active: mgr.active,
            previous: mgr.previous,
            has_previous: mgr.has_previous,
            total_reloads: mgr.total_reloads,
            total_rejections: mgr.total_rejections + 1,
            last_status: "RELOAD_REJECTED_NO_CHANGE",
        }
    }

    let candidate: PolicyVersion = PolicyVersion {
        generation: next_gen,
        allowlist_csv: clean_allow,
        blocklist_csv: clean_block,
        digest_hex: new_digest,
    }
    return PolicySnapshotManager {
        active: candidate,
        previous: mgr.active,
        has_previous: true,
        total_reloads: mgr.total_reloads + 1,
        total_rejections: mgr.total_rejections,
        last_status: "RELOAD_ACCEPTED",
    }
}

pub fn policy_rollback(mgr: PolicySnapshotManager) -> PolicySnapshotManager {
    if !mgr.has_previous {
        return PolicySnapshotManager {
            active: mgr.active,
            previous: mgr.previous,
            has_previous: false,
            total_reloads: mgr.total_reloads,
            total_rejections: mgr.total_rejections,
            last_status: "ROLLBACK_UNAVAILABLE",
        }
    }
    return PolicySnapshotManager {
        active: mgr.previous,
        previous: mgr.active,
        has_previous: true,
        total_reloads: mgr.total_reloads,
        total_rejections: mgr.total_rejections,
        last_status: "ROLLBACK_APPLIED",
    }
}

pub fn policy_is_allowed(mgr: PolicySnapshotManager, item: str) -> bool {
    let norm: str = str_trim(item)
    if !token_is_safe(norm) {
        return false
    }
    if csv_contains_token(mgr.active.blocklist_csv, norm) {
        return false
    }
    return csv_contains_token(mgr.active.allowlist_csv, norm)
}

pub fn test_hot_reload_accept_and_digest() -> bool {
    let m0: PolicySnapshotManager = policy_manager_init("api.read,api.write", "admin.drop")
    let m1: PolicySnapshotManager = policy_try_reload(m0, "api.read,api.write,metrics.get", "admin.drop,debug.shell")
    return str_eq(m1.last_status, "RELOAD_ACCEPTED") && m1.active.generation == 2 && m1.previous.generation == 1 && m1.has_previous && m1.total_reloads == 1 && policy_verify_digest(m1.active) && !ct_eq(m1.active.digest_hex, m1.previous.digest_hex) && policy_is_allowed(m1, "metrics.get") && !policy_is_allowed(m1, "debug.shell")
}

pub fn test_hot_reload_rejects_without_disruption() -> bool {
    let m0: PolicySnapshotManager = policy_manager_init("api.read,api.write", "admin.drop")
    let r_empty: PolicySnapshotManager = policy_try_reload(m0, "", "admin.drop")
    let r_conflict: PolicySnapshotManager = policy_try_reload(m0, "api.read,admin.drop", "admin.drop")
    let r_bad: PolicySnapshotManager = policy_try_reload(m0, "api.read;rm", "admin.drop")
    let r_same: PolicySnapshotManager = policy_try_reload(m0, "api.read,api.write", "admin.drop")
    return str_eq(r_empty.last_status, "RELOAD_REJECTED_EMPTY_ALLOWLIST") && str_eq(r_conflict.last_status, "RELOAD_REJECTED_CONFLICT") && str_eq(r_bad.last_status, "RELOAD_REJECTED_BAD_ENTRY") && str_eq(r_same.last_status, "RELOAD_REJECTED_NO_CHANGE") && r_conflict.active.generation == 1 && ct_eq(r_conflict.active.digest_hex, m0.active.digest_hex) && policy_is_allowed(r_bad, "api.read")
}

pub fn test_hot_reload_instant_rollback() -> bool {
    let m0: PolicySnapshotManager = policy_manager_init("api.read", "admin.drop")
    let no_rb: PolicySnapshotManager = policy_rollback(m0)
    let m1: PolicySnapshotManager = policy_try_reload(m0, "api.read,api.export", "admin.drop")
    let rb: PolicySnapshotManager = policy_rollback(m1)
    return str_eq(no_rb.last_status, "ROLLBACK_UNAVAILABLE") && str_eq(rb.last_status, "ROLLBACK_APPLIED") && rb.active.generation == 1 && ct_eq(rb.active.digest_hex, m0.active.digest_hex) && !policy_is_allowed(rb, "api.export") && policy_is_allowed(rb, "api.read")
}
