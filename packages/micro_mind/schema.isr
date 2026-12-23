mod schema

// micro_mind M1 schema: pure-Isurus data types (uses [], zero external deps).

pub enum MindMode {
    RulesOnly,
    Shadow,
    Active,
    Frozen,
}

pub enum RuleKind {
    Eq,
    Range,
    Allow,
    Deny,
}

pub struct DecisionInput {
    input_id: str,
    feature_key: str,
    feature_val: str,
    features: vec[f64],
    action_id: i64,
    ts_ms: i64,
}

pub struct Rule {
    id: str,
    priority: i64,
    // Enum tag via mm_rule_kind_to_i64(RuleKind.*) (avoids Isurus C codegen struct-before-enum ordering).
    kind: i64,
    feature_key: str,
    match_val: str,
    min_val: f64,
    max_val: f64,
    action: str,
    reason: str,
    is_hard_deny: bool,
}

pub struct Decision {
    action: str,
    confidence: f64,
    tier: i64,
    rule_id: str,
    reason: str,
    is_denied: bool,
    anomaly_z: f64,
    ml_prob: f64,
    bandit_arm: i64,
}

pub struct MindConfig {
    // Enum tag via mm_mode_to_i64(MindMode.*) (avoids Isurus C codegen struct-before-enum ordering).
    mode: i64,
    min_confidence: f64,
    ema_alpha: f64,
    z_threshold: f64,
    sgd_lr: f64,
    sgd_l2: f64,
    bandit_epsilon: f64,
    bandit_c: f64,
    num_arms: i64,
    rng_state: i64,
}

pub struct OutcomeRecord {
    input_id: str,
    arm: i64,
    label: f64,
    reward: f64,
    features: vec[f64],
    ts_ms: i64,
}

pub struct MindState {
    config: MindConfig,
    samples_seen: i64,
    ema_mean: vec[f64],
    ema_var: vec[f64],
    sgd_weights: vec[f64],
    sgd_bias: f64,
    arm_counts: vec[i64],
    arm_rewards: vec[f64],
    total_pulls: i64,
}

// Plain wrapper to avoid opt[struct-with-RC-fields] drop edge cases.
pub struct RuleEvalResult {
    matched: bool,
    decision: Decision,
}

pub fn mm_vec_f64_zeros(n: i64) -> vec[f64] {
    let mut out: vec[f64] = []
    let mut i: i64 = 0
    while i < n {
        out.push(0.0)
        i = i + 1
    }
    return out
}

pub fn mm_vec_f64_fill(n: i64, val: f64) -> vec[f64] {
    let mut out: vec[f64] = []
    let mut i: i64 = 0
    while i < n {
        out.push(val)
        i = i + 1
    }
    return out
}

pub fn mm_vec_i64_zeros(n: i64) -> vec[i64] {
    let mut out: vec[i64] = []
    let mut i: i64 = 0
    while i < n {
        out.push(0)
        i = i + 1
    }
    return out
}

pub fn mm_mode_to_i64(m: MindMode) -> i64 {
    match m {
        MindMode.RulesOnly => return 0,
        MindMode.Shadow => return 1,
        MindMode.Active => return 2,
        MindMode.Frozen => return 3,
    }
}

pub fn mm_mode_from_i64(tag: i64) -> MindMode {
    if tag == 0 {
        return MindMode.RulesOnly
    }
    if tag == 1 {
        return MindMode.Shadow
    }
    if tag == 3 {
        return MindMode.Frozen
    }
    return MindMode.Active
}

pub fn mm_rule_kind_to_i64(k: RuleKind) -> i64 {
    match k {
        RuleKind.Eq => return 0,
        RuleKind.Range => return 1,
        RuleKind.Allow => return 2,
        RuleKind.Deny => return 3,
    }
}

pub fn mm_rule_kind_from_i64(tag: i64) -> RuleKind {
    if tag == 0 {
        return RuleKind.Eq
    }
    if tag == 1 {
        return RuleKind.Range
    }
    if tag == 3 {
        return RuleKind.Deny
    }
    return RuleKind.Allow
}

pub fn mm_default_config(num_arms: i64) -> MindConfig {
    let mut arms: i64 = num_arms
    if arms < 1 {
        arms = 1
    }
    return MindConfig {
        mode: mm_mode_to_i64(MindMode.Active),
        min_confidence: 0.7,
        ema_alpha: 0.2,
        z_threshold: 3.0,
        sgd_lr: 0.05,
        sgd_l2: 0.001,
        bandit_epsilon: 0.1,
        bandit_c: 1.4142135623730951,
        num_arms: arms,
        rng_state: 88172645463325252,
    }
}

pub fn mm_init_state(cfg: MindConfig, num_features: i64) -> MindState {
    let mut dim: i64 = num_features
    if dim < 0 {
        dim = 0
    }
    return MindState {
        config: cfg,
        samples_seen: 0,
        ema_mean: mm_vec_f64_zeros(dim),
        ema_var: mm_vec_f64_fill(dim, 1.0),
        sgd_weights: mm_vec_f64_zeros(dim),
        sgd_bias: 0.0,
        arm_counts: mm_vec_i64_zeros(cfg.num_arms),
        arm_rewards: mm_vec_f64_zeros(cfg.num_arms),
        total_pulls: 0,
    }
}

pub fn mm_empty_decision() -> Decision {
    return Decision {
        action: "abstain",
        confidence: 0.0,
        tier: -1,
        rule_id: "",
        reason: "no rule matched",
        is_denied: false,
        anomaly_z: 0.0,
        ml_prob: 0.5,
        bandit_arm: -1,
    }
}

pub fn mm_decision_uncertain(d: Decision) -> uncertain[Decision] {
    return uncertain(d, d.confidence)
}

pub fn mm_mode_is_frozen(m: MindMode) -> bool {
    match m {
        MindMode.Frozen => return true,
        MindMode.RulesOnly => return false,
        MindMode.Shadow => return false,
        MindMode.Active => return false,
    }
}

pub fn mm_mode_allows_ml(m: MindMode) -> bool {
    match m {
        MindMode.RulesOnly => return false,
        MindMode.Shadow => return true,
        MindMode.Active => return true,
        MindMode.Frozen => return true,
    }
}
