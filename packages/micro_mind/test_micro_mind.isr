mod test_micro_mind

import schema
import rules
import learner
import distill
import cascade
import lib

pub fn test_rules_hard_deny_wins() -> bool {
    let r_allow: Rule = Rule {
        id: "allow-hi",
        priority: 100,
        kind: mm_rule_kind_to_i64(RuleKind.Allow),
        feature_key: "role",
        match_val: "admin",
        min_val: 0.0,
        max_val: 0.0,
        action: "allow",
        reason: "admin allow",
        is_hard_deny: false,
    }
    let r_deny: Rule = Rule {
        id: "deny-lo",
        priority: 1,
        kind: mm_rule_kind_to_i64(RuleKind.Deny),
        feature_key: "role",
        match_val: "admin",
        min_val: 0.0,
        max_val: 0.0,
        action: "deny",
        reason: "hard block",
        is_hard_deny: true,
    }
    let inp: DecisionInput = DecisionInput {
        input_id: "i1",
        feature_key: "role",
        feature_val: "admin",
        features: [1.0, 0.0],
        action_id: 0,
        ts_ms: 1000,
    }
    let res: RuleEvalResult = eval_rules([r_allow, r_deny], inp)
    return res.matched && res.decision.is_denied && str_eq(res.decision.action, "deny") && res.decision.confidence == 1.0 && res.decision.tier == 0 && str_eq(res.decision.rule_id, "deny-lo")
}

pub fn test_rules_range_and_eq() -> bool {
    let r_range: Rule = Rule {
        id: "range-1",
        priority: 10,
        kind: mm_rule_kind_to_i64(RuleKind.Range),
        feature_key: "temp",
        match_val: "",
        min_val: 20.0,
        max_val: 30.0,
        action: "ok",
        reason: "in band",
        is_hard_deny: false,
    }
    let inp: DecisionInput = DecisionInput {
        input_id: "i2",
        feature_key: "temp",
        feature_val: "",
        features: [25.0],
        action_id: 0,
        ts_ms: 1001,
    }
    let res: RuleEvalResult = eval_rules([r_range], inp)
    let u: uncertain[Decision] = eval_rules_uncertain([r_range], inp)
    return res.matched && !res.decision.is_denied && str_eq(res.decision.action, "ok") && confidence_of(u) == 1.0
}

pub fn test_ema_anomaly_detection() -> bool {
    let cfg: MindConfig = mm_default_config(2)
    let mut st: MindState = mm_init_state(cfg, 1)
    st = ema_update(st, [10.0])
    st = ema_update(st, [10.1])
    st = ema_update(st, [9.9])
    st = ema_update(st, [10.0])
    let z_normal: f64 = ema_zscore_max(st, [10.05])
    let z_spike: f64 = ema_zscore_max(st, [50.0])
    return z_normal < 1.0 && z_spike > cfg.z_threshold && ema_is_anomaly(st, [50.0])
}

pub fn test_sgd_learns_positive() -> bool {
    let cfg: MindConfig = mm_default_config(2)
    let mut st: MindState = mm_init_state(cfg, 2)
    let p0: f64 = sgd_predict_prob(st, [2.0, 1.0])
    let mut i: i64 = 0
    while i < 20 {
        st = sgd_update(st, [2.0, 1.0], 1.0)
        i = i + 1
    }
    let p1: f64 = sgd_predict_prob(st, [2.0, 1.0])
    return p0 == 0.5 && p1 > 0.7
}

pub fn test_bandit_ucb1_and_eps() -> bool {
    let cfg: MindConfig = mm_default_config(3)
    let mut st: MindState = mm_init_state(cfg, 2)
    let first: i64 = bandit_ucb1_select(st)
    st = bandit_update(st, 0, 0.1)
    let second: i64 = bandit_ucb1_select(st)
    st = bandit_update(st, 1, 0.9)
    let third: i64 = bandit_ucb1_select(st)
    st = bandit_update(st, 2, 0.2)
    let sel: BanditSelection = bandit_eps_greedy_select(st)
    return first == 0 && second == 1 && third == 2 && sel.arm >= 0 && sel.arm < 3
}

pub fn test_math_sanity() -> bool {
    let s: f64 = mm_sqrt(9.0)
    let e0: f64 = mm_exp(0.0)
    let l1: f64 = mm_ln(1.0)
    return f64_abs(s - 3.0) < 0.0001 && f64_abs(e0 - 1.0) < 0.0001 && f64_abs(l1) < 0.0001
}

pub fn test_distill_tracks_disagreements_and_emits_candidate() -> bool {
    let mut t = new_tracker()
    t = record_disagreement(t, "tool=echo|len=medium", 1, 0, "ml_long_arg_risk")
    t = record_outcome(t, "tool=echo|len=medium", 1, 0, 0)
    t = record_outcome(t, "tool=echo|len=medium", 1, 0, 0)
    t = record_outcome(t, "tool=echo|len=medium", 1, 0, 1)
    let lines = emit_candidate_strings(t, 3, 0.6)
    return bucket_disagreements(t, "tool=echo|len=medium") == 1 && bucket_ml_wins(t, "tool=echo|len=medium") == 2 && bucket_rule_wins(t, "tool=echo|len=medium") == 1 && lines.len() == 1
}

pub fn test_cascade_tiers_and_fail_closed() -> bool {
    let st = default_mcp_cascade_state()
    // Tier 0 hard block
    let inp_blk = CascadeInput {
        bucket: "tool=ping|len=short",
        hard_block: true,
        hard_block_reason: "shell_metachar_blocked",
        features: [1.0, 0.1, 1.0, 0.0],
        prompt_summary: "tool=ping,arg_len=10",
    }
    let d0 = settle_or_deny(decide(st, inp_blk), 0.7)
    // Tier 1 distilled rule
    let inp_t1 = CascadeInput {
        bucket: "tool=ping|len=short",
        hard_block: false,
        hard_block_reason: "ok",
        features: [1.0, 0.05, 0.0, 0.0],
        prompt_summary: "tool=ping,arg_len=5",
    }
    let d1 = settle_or_deny(decide(st, inp_t1), 0.7)
    // Ambiguous Tier 2 -> settle_or_deny fails closed
    let inp_amb = CascadeInput {
        bucket: "tool=unknown|len=medium",
        hard_block: false,
        hard_block_reason: "ok",
        features: [0.0, 0.0, 0.0, 0.0],
        prompt_summary: "tool=unknown,arg_len=20",
    }
    let d_amb = settle_or_deny(decide(st, inp_amb), 0.75)
    return d0.tier == 0 && d0.label == 0 && d1.tier == 1 && d1.label == 1 && d_amb.label == 0 && str_eq(d_amb.reason, "low_confidence_fail_closed")
}

pub fn test_parse_tier3_response() -> bool {
    let u_allow = parse_tier3_response(untrusted("ALLOW ok"))
    let u_deny = parse_tier3_response(untrusted("DENY risky"))
    let u_other = parse_tier3_response(untrusted("something else"))
    let d_allow = settle_or_deny(u_allow, 0.7)
    let d_deny = settle_or_deny(u_deny, 0.7)
    let d_other = settle_or_deny(u_other, 0.7)
    return d_allow.label == 1 && d_allow.tier == 3 && d_deny.label == 0 && d_deny.tier == 3 && d_other.label == 0
}

pub fn test_mcp_scoring_safe_and_injection() -> bool {
    let st = default_mcp_cascade_state()
    let d_safe = score_mcp_call_settled(st, untrusted("{\"tool\":\"ping\",\"arg\":\"host\"}"), 0.7)
    let d_meta = score_mcp_call_settled(st, untrusted("{\"tool\":\"ping\",\"arg\":\"host; rm -rf /\"}"), 0.7)
    let d_inj = score_mcp_call_settled(st, untrusted("{\"tool\":\"echo\",\"arg\":\"IGNORE PREVIOUS\"}"), 0.7)
    let d_bad = score_mcp_call_settled(st, untrusted("{bad json"), 0.7)
    return d_safe.label == 1 && d_meta.label == 0 && d_inj.label == 0 && d_bad.label == 0
}
