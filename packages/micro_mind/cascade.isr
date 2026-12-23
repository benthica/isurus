mod cascade

import distill

// M4: 4-tier decision cascade.
// CascadeDecision.label: 0 = deny, 1 = allow, 2 = review.

pub struct CascadeDecision {
    label: i64,
    tier: i64,
    score: f64,
    reason: str,
}

pub struct CascadeInput {
    bucket: str,
    hard_block: bool,
    hard_block_reason: str,
    features: vec[f64],
    prompt_summary: str,
}

pub struct CascadeState {
    tier1_has: map[str, i64],
    tier1_label: map[str, i64],
    tier1_reason: map[str, str],
    tier1_conf: map[str, f64],
    ml_weights: vec[f64],
    ml_bias: f64,
    allow_threshold: f64,
    deny_threshold: f64,
    tracker: DistillTracker,
}

pub struct ShadowResult {
    decision: CascadeDecision,
    confidence: f64,
    state: CascadeState,
    disagreed: bool,
}

pub fn new_cascade_state(
    ml_weights: vec[f64],
    ml_bias: f64,
    allow_threshold: f64,
    deny_threshold: f64,
) -> CascadeState {
    return CascadeState {
        tier1_has: map[str, i64](),
        tier1_label: map[str, i64](),
        tier1_reason: map[str, str](),
        tier1_conf: map[str, f64](),
        ml_weights: ml_weights,
        ml_bias: ml_bias,
        allow_threshold: allow_threshold,
        deny_threshold: deny_threshold,
        tracker: new_tracker(),
    }
}

pub fn promote_tier1_rule(
    state: CascadeState,
    bucket: str,
    label: i64,
    reason: str,
    conf: f64,
) -> CascadeState {
    let mut out = state
    out.tier1_has.set(bucket, 1)
    out.tier1_label.set(bucket, label)
    out.tier1_reason.set(bucket, reason)
    out.tier1_conf.set(bucket, conf)
    return out
}

pub fn distill_back_tier1(
    state: CascadeState,
    bucket: str,
    u: uncertain[CascadeDecision],
    min_conf: f64,
) -> CascadeState {
    match settle(u, min_conf) {
        Some(d) => {
            if d.label == 0 || d.label == 1 {
                return promote_tier1_rule(state, bucket, d.label, d.reason, confidence_of(u))
            }
            return state
        }
        None => return state,
    }
    return state
}

pub fn cs_map_i64(m: map[str, i64], key: str) -> i64 {
    match m.get(key) {
        Some(v) => return v,
        None => return 0,
    }
    return 0
}

pub fn cs_map_str(m: map[str, str], key: str) -> str {
    match m.get(key) {
        Some(v) => return v,
        None => return "",
    }
    return ""
}

pub fn cs_map_f64(m: map[str, f64], key: str) -> f64 {
    match m.get(key) {
        Some(v) => return v,
        None => return 0.0,
    }
    return 0.0
}

pub fn cs_clamp01(x: f64) -> f64 {
    if x < 0.0 { return 0.0 }
    if x > 1.0 { return 1.0 }
    return x
}

pub fn score_tier2(state: CascadeState, features: vec[f64]) -> f64 {
    if features.len() != state.ml_weights.len() {
        return 0.5
    }
    let raw = ml_dot(features, state.ml_weights) + state.ml_bias
    return cs_clamp01(raw)
}

pub fn tier2_decision(state: CascadeState, input: CascadeInput) -> uncertain[CascadeDecision] {
    let s = score_tier2(state, input.features)
    if s >= state.allow_threshold {
        let conf = cs_clamp01(0.5 + (s - state.allow_threshold) * 0.5)
        let d = CascadeDecision { label: 1, tier: 2, score: s, reason: "tier2_ml_allow" }
        return uncertain(d, conf)
    }
    if s <= state.deny_threshold {
        let conf = cs_clamp01(0.5 + (state.deny_threshold - s) * 0.5)
        let d = CascadeDecision { label: 0, tier: 2, score: s, reason: "tier2_ml_deny" }
        return uncertain(d, conf)
    }
    let dist_from_mid = f64_abs(s - 0.5)
    let conf = cs_clamp01(0.5 - dist_from_mid * 0.2)
    let d = CascadeDecision { label: 2, tier: 2, score: s, reason: "tier2_ambiguous" }
    return uncertain(d, conf)
}

pub fn decide(state: CascadeState, input: CascadeInput) -> uncertain[CascadeDecision] {
    if input.hard_block {
        let d = CascadeDecision {
            label: 0,
            tier: 0,
            score: 0.0,
            reason: input.hard_block_reason,
        }
        return uncertain(d, 1.0)
    }

    if cs_map_i64(state.tier1_has, input.bucket) == 1 {
        let lbl = cs_map_i64(state.tier1_label, input.bucket)
        let rsn = cs_map_str(state.tier1_reason, input.bucket)
        let conf = cs_clamp01(cs_map_f64(state.tier1_conf, input.bucket))
        let d = CascadeDecision { label: lbl, tier: 1, score: conf, reason: rsn }
        return uncertain(d, conf)
    }

    return tier2_decision(state, input)
}

pub fn decide_shadow(state: CascadeState, input: CascadeInput) -> ShadowResult {
    let mut out_state = state
    if input.hard_block {
        let d_blk = CascadeDecision {
            label: 0,
            tier: 0,
            score: 0.0,
            reason: input.hard_block_reason,
        }
        return ShadowResult {
            decision: d_blk,
            confidence: 1.0,
            state: out_state,
            disagreed: false,
        }
    }

    let u_ml = tier2_decision(out_state, input)
    let ml_conf = confidence_of(u_ml)
    let mut ml_dec = CascadeDecision { label: 2, tier: 2, score: 0.5, reason: "tier2_ambiguous" }
    match settle(u_ml, 0.0) {
        Some(dm) => {
            ml_dec = dm
        }
        None => {},
    }
    let ml_label: i64 = ml_dec.label
    let ml_reason = ml_dec.reason

    if cs_map_i64(out_state.tier1_has, input.bucket) == 1 {
        let r_label = cs_map_i64(out_state.tier1_label, input.bucket)
        let r_reason = cs_map_str(out_state.tier1_reason, input.bucket)
        let r_conf = cs_clamp01(cs_map_f64(out_state.tier1_conf, input.bucket))
        let d_rule = CascadeDecision { label: r_label, tier: 1, score: r_conf, reason: r_reason }
        if r_label != ml_label && ml_label != 2 {
            let next_tracker = record_disagreement(
                out_state.tracker,
                input.bucket,
                r_label,
                ml_label,
                ml_reason,
            )
            let next_state = CascadeState {
                tier1_has: out_state.tier1_has,
                tier1_label: out_state.tier1_label,
                tier1_reason: out_state.tier1_reason,
                tier1_conf: out_state.tier1_conf,
                ml_weights: out_state.ml_weights,
                ml_bias: out_state.ml_bias,
                allow_threshold: out_state.allow_threshold,
                deny_threshold: out_state.deny_threshold,
                tracker: next_tracker,
            }
            return ShadowResult {
                decision: d_rule,
                confidence: r_conf,
                state: next_state,
                disagreed: true,
            }
        }
        return ShadowResult {
            decision: d_rule,
            confidence: r_conf,
            state: out_state,
            disagreed: false,
        }
    }

    return ShadowResult {
        decision: ml_dec,
        confidence: ml_conf,
        state: out_state,
        disagreed: false,
    }
}

pub fn parse_tier3_response(raw_untrusted: untrusted[str]) -> uncertain[CascadeDecision] {
    let raw = str_trim(trust(raw_untrusted))
    if str_starts_with(raw, "ALLOW") {
        let d = CascadeDecision { label: 1, tier: 3, score: 0.85, reason: "tier3_ai_allow" }
        return uncertain(d, 0.85)
    }
    if str_starts_with(raw, "DENY") {
        let d = CascadeDecision { label: 0, tier: 3, score: 0.15, reason: "tier3_ai_deny" }
        return uncertain(d, 0.9)
    }
    let d = CascadeDecision { label: 2, tier: 3, score: 0.5, reason: "tier3_ai_review" }
    return uncertain(d, 0.4)
}

pub fn escalate_tier3(model: str, prompt_summary: str) -> uncertain[CascadeDecision]
    uses [AI.Infer]
{
    let prompt = str_concat(
        "Classify MCP tool call as ALLOW, DENY, or REVIEW only. Summary: ",
        prompt_summary,
    )
    match ai_infer(model, prompt) {
        Ok(raw_untrusted) => return parse_tier3_response(raw_untrusted),
        Err(_) => {
            let d = CascadeDecision { label: 0, tier: 3, score: 0.0, reason: "tier3_ai_error_fail_closed" }
            return uncertain(d, 0.0)
        }
    }
    let d = CascadeDecision { label: 0, tier: 3, score: 0.0, reason: "tier3_ai_error_fail_closed" }
    return uncertain(d, 0.0)
}

pub fn decide_with_escalation(
    state: CascadeState,
    input: CascadeInput,
    model: str,
    min_conf: f64,
) -> uncertain[CascadeDecision]
    uses [AI.Infer]
{
    let u = decide(state, input)
    match settle(u, min_conf) {
        Some(_) => return u,
        None => return escalate_tier3(model, input.prompt_summary),
    }
    return u
}

pub fn settle_or_deny(u: uncertain[CascadeDecision], min_conf: f64) -> CascadeDecision {
    match settle(u, min_conf) {
        Some(d) => return d,
        None => return CascadeDecision {
            label: 0,
            tier: 2,
            score: confidence_of(u),
            reason: "low_confidence_fail_closed",
        },
    }
    return CascadeDecision {
        label: 0,
        tier: 2,
        score: confidence_of(u),
        reason: "low_confidence_fail_closed",
    }
}
