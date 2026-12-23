mod test_feature_flags

import lib

pub fn test_kill_switch_overrides_all() -> bool
    uses []
{
    let flag = flag_new("new_checkout", false, 100, ["banned"], ["vip"])
    let d_vip = evaluate_flag(flag, "vip")
    let d_banned = evaluate_flag(flag, "banned")
    let d_other = evaluate_flag(flag, "user-42")
    let ks = flag_kill_switch("emergency")
    let d_ks = evaluate_flag(ks, "user-1")

    return !d_vip.enabled
        && str_eq(d_vip.reason, "kill_switch_off")
        && str_eq(d_vip.err, "")
        && !d_banned.enabled
        && str_eq(d_banned.reason, "kill_switch_off")
        && !d_other.enabled
        && str_eq(d_other.reason, "kill_switch_off")
        && !d_ks.enabled
        && str_eq(d_ks.reason, "kill_switch_off")
}

pub fn test_denylist_precedes_allowlist() -> bool
    uses []
{
    let flag = flag_new(
        "dark_mode",
        true,
        100,
        ["alice", "bob"],
        ["alice", "carol"],
    )
    let d_alice = evaluate_flag(flag, "alice")
    let d_bob = evaluate_flag(flag, "bob")
    let d_carol = evaluate_flag(flag, "carol")

    return !d_alice.enabled
        && str_eq(d_alice.reason, "denylist_match")
        && str_eq(d_alice.err, "")
        && !d_bob.enabled
        && str_eq(d_bob.reason, "denylist_match")
        && d_carol.enabled
        && str_eq(d_carol.reason, "allowlist_match")
        && str_eq(d_carol.err, "")
}

pub fn test_allowlist_and_denylist_exact_match() -> bool
    uses []
{
    let flag = flag_new("beta_api", true, 0, ["user-1"], ["user-2"])
    let d_deny_prefix = evaluate_flag(flag, "user-10")
    let d_allow_prefix = evaluate_flag(flag, "user-20")
    let d_allow_exact = evaluate_flag(flag, "user-2")

    return !d_deny_prefix.enabled
        && str_eq(d_deny_prefix.reason, "rollout_zero")
        && !d_allow_prefix.enabled
        && str_eq(d_allow_prefix.reason, "rollout_zero")
        && d_allow_exact.enabled
        && str_eq(d_allow_exact.reason, "allowlist_match")
}

pub fn test_hash_bucket_deterministic_and_bounded() -> bool
    uses []
{
    let b1 = hash_bucket("search_v2", "user-123")
    let b2 = hash_bucket("search_v2", "user-123")
    let b_ab_c = hash_bucket("ab", "c")
    let b_a_bc = hash_bucket("a", "bc")

    return b1 >= 0
        && b1 <= 99
        && b1 == b2
        && b_ab_c >= 0
        && b_ab_c <= 99
        && b_a_bc >= 0
        && b_a_bc <= 99
        && b_ab_c != b_a_bc
}

pub fn test_rollout_monotonic_and_boundaries() -> bool
    uses []
{
    let subject = "tenant-alpha-42"
    let b = hash_bucket("billing_v3", subject)
    let f0 = flag_rollout("billing_v3", 0)
    let f100 = flag_rollout("billing_v3", 100)
    let f_at = flag_rollout("billing_v3", b)
    let f_above = flag_rollout("billing_v3", b + 1)

    let d0 = evaluate_flag(f0, subject)
    let d100 = evaluate_flag(f100, subject)
    let d_at = evaluate_flag(f_at, subject)
    let d_above = evaluate_flag(f_above, subject)

    return b >= 0
        && b <= 99
        && !d0.enabled
        && str_eq(d0.reason, "rollout_zero")
        && d100.enabled
        && str_eq(d100.reason, "rollout_full")
        && !d_at.enabled
        && d_at.bucket == b
        && d_above.enabled
        && d_above.bucket == b
}

pub fn test_invalid_percentage_fail_closed_and_clamping() -> bool
    uses []
{
    let f_neg = flag_rollout("exp_a", -5)
    let f_over = flag_rollout("exp_a", 101)
    let f_max = flag_rollout("exp_a", 9223372036854775807)

    let d_neg = evaluate_flag(f_neg, "u1")
    let d_over = evaluate_flag(f_over, "u1")
    let d_max = evaluate_flag(f_max, "u1")

    let c_neg = evaluate_flag_clamped(f_neg, "u1")
    let c_over = evaluate_flag_clamped(f_over, "u1")
    let clamped_flag = flag_new_clamped("exp_a", true, 150, [], [])

    return !is_valid_pct(-1)
        && !is_valid_pct(101)
        && is_valid_pct(0)
        && is_valid_pct(100)
        && clamp_pct(-42) == 0
        && clamp_pct(142) == 100
        && !d_neg.enabled
        && str_eq(d_neg.err, "invalid_rollout_pct")
        && !d_over.enabled
        && str_eq(d_over.err, "invalid_rollout_pct")
        && !d_max.enabled
        && str_eq(d_max.err, "invalid_rollout_pct")
        && !c_neg.enabled
        && str_eq(c_neg.reason, "rollout_zero")
        && c_over.enabled
        && str_eq(c_over.reason, "rollout_full")
        && clamped_flag.rollout_pct == 100
}

pub fn test_crlf_and_empty_input_rejected() -> bool
    uses []
{
    let f_ok = flag_rollout("valid_flag", 100)
    let f_bad_name = flag_rollout("bad\r\nflag", 100)
    let f_bad_deny = flag_new("ok", true, 100, ["evil\nuser"], [])
    let f_bad_allow = flag_new("ok", true, 100, [], ["good\ruser"])
    let f_empty = flag_rollout("", 100)

    let d_subj_cr = evaluate_flag(f_ok, "u\r1")
    let d_subj_lf = evaluate_flag(f_ok, "u\n1")
    let d_name = evaluate_flag(f_bad_name, "u1")
    let d_deny = evaluate_flag(f_bad_deny, "u1")
    let d_allow = evaluate_flag(f_bad_allow, "u1")
    let d_empty_flag = evaluate_flag(f_empty, "u1")
    let d_empty_subj = evaluate_flag(f_ok, "")
    let b_crlf = hash_bucket("f\n", "u")

    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("clean")
        && !d_subj_cr.enabled
        && str_eq(d_subj_cr.err, "crlf_detected")
        && !d_subj_lf.enabled
        && str_eq(d_subj_lf.err, "crlf_detected")
        && !d_name.enabled
        && str_eq(d_name.err, "crlf_detected")
        && !d_deny.enabled
        && str_eq(d_deny.err, "crlf_detected")
        && !d_allow.enabled
        && str_eq(d_allow.err, "crlf_detected")
        && !d_empty_flag.enabled
        && str_eq(d_empty_flag.err, "empty_flag_name")
        && !d_empty_subj.enabled
        && str_eq(d_empty_subj.err, "empty_subject_id")
        && b_crlf == -1
}

pub fn test_batch_and_is_enabled_consistency() -> bool
    uses []
{
    let flag = flag_new("feed_rank", true, 50, ["u3"], ["u1"])
    let subjects = ["u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"]
    let results = evaluate_batch(flag, subjects)
    let cnt = count_enabled(flag, subjects)

    let mut manual = 0
    let mut i = 0
    let mut all_match = results.len() == subjects.len()
    while i < subjects.len() {
        let single = evaluate_flag(flag, subjects[i])
        if results[i].enabled != single.enabled || is_enabled(flag, subjects[i]) != single.enabled {
            all_match = false
        }
        if single.enabled {
            manual = manual + 1
        }
        i = i + 1
    }

    return all_match
        && cnt == manual
        && results[0].enabled
        && !results[2].enabled
        && str_eq(results[2].reason, "denylist_match")
}
