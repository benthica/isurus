mod learner

import schema

// Tier 1 online-learnable micro-ML (pure Isurus, zero external deps):
//   1. EMA Z-Score anomaly scorer
//   2. Online SGD logistic regression scorer (with L2 decay)
//   3. UCB1 and Epsilon-Greedy multi-armed bandit (deterministic LCG PRNG)

pub struct BanditSelection {
    arm: i64,
    next_state: MindState,
}

pub fn mm_clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        return lo
    }
    if x > hi {
        return hi
    }
    return x
}

pub fn mm_sqrt(x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0
    }
    let mut g: f64 = x
    if x < 1.0 {
        g = 1.0
    }
    let mut i: i64 = 0
    while i < 24 {
        g = 0.5 * (g + x / g)
        i = i + 1
    }
    return g
}

pub fn mm_exp(x: f64) -> f64 {
    let xc: f64 = mm_clamp_f64(x, -40.0, 40.0)
    let mut neg: bool = false
    let mut v: f64 = xc
    if v < 0.0 {
        neg = true
        v = -v
    }
    let mut k: i64 = 0
    while v > 1.0 {
        v = v * 0.5
        k = k + 1
    }
    let mut term: f64 = 1.0
    let mut sum: f64 = 1.0
    let mut n: i64 = 1
    while n <= 12 {
        term = term * v / i64_to_f64(n)
        sum = sum + term
        n = n + 1
    }
    let mut s: i64 = 0
    while s < k {
        sum = sum * sum
        s = s + 1
    }
    if neg {
        return 1.0 / sum
    }
    return sum
}

pub fn mm_ln(x: f64) -> f64 {
    if x <= 0.0 {
        return -1000000.0
    }
    let ln2: f64 = 0.6931471805599453
    let mut v: f64 = x
    let mut k: i64 = 0
    while v >= 2.0 {
        v = v * 0.5
        k = k + 1
    }
    while v < 0.5 {
        v = v * 2.0
        k = k - 1
    }
    let y: f64 = (v - 1.0) / (v + 1.0)
    let y2: f64 = y * y
    let mut term: f64 = y
    let mut sum: f64 = y
    let mut i: i64 = 1
    while i <= 12 {
        term = term * y2
        sum = sum + term / i64_to_f64(2 * i + 1)
        i = i + 1
    }
    return i64_to_f64(k) * ln2 + 2.0 * sum
}

pub fn mm_sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        let e: f64 = mm_exp(-z)
        return 1.0 / (1.0 + e)
    }
    let e2: f64 = mm_exp(z)
    return e2 / (1.0 + e2)
}

pub fn mm_get_f64(v: vec[f64], idx: i64, fallback: f64) -> f64 {
    match v.get(idx) {
        Some(x) => return x,
        None => return fallback,
    }
}

pub fn mm_get_i64(v: vec[i64], idx: i64, fallback: i64) -> i64 {
    match v.get(idx) {
        Some(x) => return x,
        None => return fallback,
    }
}

pub fn mm_lcg_next(state: i64) -> i64 {
    let a: i64 = 6364136223846793005
    let c: i64 = 1442695040888963407
    let next: i64 = wrapping_add(wrapping_mul(state, a), c)
    if next == 0 {
        return 1
    }
    return next
}

pub fn mm_lcg_unit(state: i64) -> f64 {
    let masked: i64 = state & 2147483647
    return i64_to_f64(masked) / 2147483647.0
}

pub fn ema_zscore_max(state: MindState, features: vec[f64]) -> f64 {
    if state.samples_seen < 2 {
        return 0.0
    }
    let mut n: i64 = features.len()
    if state.ema_mean.len() < n {
        n = state.ema_mean.len()
    }
    let eps: f64 = 0.000001
    let mut max_z: f64 = 0.0
    let mut i: i64 = 0
    while i < n {
        let x: f64 = mm_get_f64(features, i, 0.0)
        let m: f64 = mm_get_f64(state.ema_mean, i, 0.0)
        let v: f64 = mm_get_f64(state.ema_var, i, 1.0)
        let std: f64 = mm_sqrt(v + eps)
        let z: f64 = f64_abs(x - m) / std
        if z > max_z {
            max_z = z
        }
        i = i + 1
    }
    return max_z
}

pub fn ema_is_anomaly(state: MindState, features: vec[f64]) -> bool {
    return ema_zscore_max(state, features) >= state.config.z_threshold
}

pub fn ema_update(state: MindState, features: vec[f64]) -> MindState {
    if mm_mode_is_frozen(mm_mode_from_i64(state.config.mode)) {
        return state
    }
    let alpha: f64 = mm_clamp_f64(state.config.ema_alpha, 0.001, 1.0)
    let one_minus: f64 = 1.0 - alpha
    let n: i64 = state.ema_mean.len()
    let mut new_mean: vec[f64] = []
    let mut new_var: vec[f64] = []
    let mut i: i64 = 0
    while i < n {
        let x: f64 = mm_get_f64(features, i, mm_get_f64(state.ema_mean, i, 0.0))
        if state.samples_seen == 0 {
            new_mean.push(x)
            new_var.push(1.0)
        } else {
            let old_m: f64 = mm_get_f64(state.ema_mean, i, 0.0)
            let old_v: f64 = mm_get_f64(state.ema_var, i, 1.0)
            let next_m: f64 = one_minus * old_m + alpha * x
            let diff: f64 = x - old_m
            let next_v: f64 = one_minus * old_v + alpha * diff * diff
            new_mean.push(next_m)
            new_var.push(next_v)
        }
        i = i + 1
    }
    return MindState {
        config: state.config,
        samples_seen: state.samples_seen + 1,
        ema_mean: new_mean,
        ema_var: new_var,
        sgd_weights: state.sgd_weights,
        sgd_bias: state.sgd_bias,
        arm_counts: state.arm_counts,
        arm_rewards: state.arm_rewards,
        total_pulls: state.total_pulls,
    }
}

pub fn sgd_predict_prob(state: MindState, features: vec[f64]) -> f64 {
    let mut z: f64 = state.sgd_bias
    let w_len: i64 = state.sgd_weights.len()
    let f_len: i64 = features.len()
    if w_len == f_len && w_len > 0 {
        z = z + ml_dot(state.sgd_weights, features)
    } else {
        let mut n: i64 = w_len
        if f_len < n {
            n = f_len
        }
        let mut i: i64 = 0
        while i < n {
            z = z + mm_get_f64(state.sgd_weights, i, 0.0) * mm_get_f64(features, i, 0.0)
            i = i + 1
        }
    }
    return mm_sigmoid(z)
}

pub fn sgd_update(state: MindState, features: vec[f64], label: f64) -> MindState {
    if mm_mode_is_frozen(mm_mode_from_i64(state.config.mode)) {
        return state
    }
    let y: f64 = mm_clamp_f64(label, 0.0, 1.0)
    let pred: f64 = sgd_predict_prob(state, features)
    let err: f64 = pred - y
    let lr: f64 = state.config.sgd_lr
    let l2: f64 = state.config.sgd_l2

    let w_len: i64 = state.sgd_weights.len()
    let mut new_w: vec[f64] = []
    let mut i: i64 = 0
    while i < w_len {
        let wi: f64 = mm_get_f64(state.sgd_weights, i, 0.0)
        let xi: f64 = mm_get_f64(features, i, 0.0)
        let grad: f64 = err * xi + l2 * wi
        new_w.push(wi - lr * grad)
        i = i + 1
    }
    let new_b: f64 = state.sgd_bias - lr * err

    return MindState {
        config: state.config,
        samples_seen: state.samples_seen,
        ema_mean: state.ema_mean,
        ema_var: state.ema_var,
        sgd_weights: new_w,
        sgd_bias: new_b,
        arm_counts: state.arm_counts,
        arm_rewards: state.arm_rewards,
        total_pulls: state.total_pulls,
    }
}

pub fn bandit_ucb1_select(state: MindState) -> i64 {
    let k: i64 = state.arm_counts.len()
    if k <= 1 {
        return 0
    }
    let mut i: i64 = 0
    while i < k {
        if mm_get_i64(state.arm_counts, i, 0) == 0 {
            return i
        }
        i = i + 1
    }
    let total_f: f64 = i64_to_f64(state.total_pulls)
    let ln_t: f64 = mm_ln(total_f)
    let c: f64 = state.config.bandit_c
    let mut best_arm: i64 = 0
    let mut best_score: f64 = -1000000000.0
    let mut a: i64 = 0
    while a < k {
        let cnt: f64 = i64_to_f64(mm_get_i64(state.arm_counts, a, 1))
        let mean: f64 = mm_get_f64(state.arm_rewards, a, 0.0) / cnt
        let bonus: f64 = c * mm_sqrt(ln_t / cnt)
        let score: f64 = mean + bonus
        if score > best_score {
            best_score = score
            best_arm = a
        }
        a = a + 1
    }
    return best_arm
}

pub fn bandit_eps_greedy_select(state: MindState) -> BanditSelection {
    let k: i64 = state.arm_counts.len()
    if k <= 1 {
        return BanditSelection { arm: 0, next_state: state }
    }
    let next_rng: i64 = mm_lcg_next(state.config.rng_state)
    let u: f64 = mm_lcg_unit(next_rng)
    let next_cfg: MindConfig = MindConfig {
        mode: state.config.mode,
        min_confidence: state.config.min_confidence,
        ema_alpha: state.config.ema_alpha,
        z_threshold: state.config.z_threshold,
        sgd_lr: state.config.sgd_lr,
        sgd_l2: state.config.sgd_l2,
        bandit_epsilon: state.config.bandit_epsilon,
        bandit_c: state.config.bandit_c,
        num_arms: state.config.num_arms,
        rng_state: next_rng,
    }
    let next_state: MindState = MindState {
        config: next_cfg,
        samples_seen: state.samples_seen,
        ema_mean: state.ema_mean,
        ema_var: state.ema_var,
        sgd_weights: state.sgd_weights,
        sgd_bias: state.sgd_bias,
        arm_counts: state.arm_counts,
        arm_rewards: state.arm_rewards,
        total_pulls: state.total_pulls,
    }
    if u < state.config.bandit_epsilon {
        let explore_rng: i64 = mm_lcg_next(next_rng)
        let raw_idx: i64 = explore_rng & 2147483647
        let chosen: i64 = raw_idx % k
        return BanditSelection { arm: chosen, next_state: next_state }
    }
    let mut best_arm: i64 = 0
    let mut best_mean: f64 = -1000000000.0
    let mut a: i64 = 0
    while a < k {
        let cnt: i64 = mm_get_i64(state.arm_counts, a, 0)
        let mut mean: f64 = 0.0
        if cnt > 0 {
            mean = mm_get_f64(state.arm_rewards, a, 0.0) / i64_to_f64(cnt)
        }
        if mean > best_mean {
            best_mean = mean
            best_arm = a
        }
        a = a + 1
    }
    return BanditSelection { arm: best_arm, next_state: next_state }
}

pub fn bandit_update(state: MindState, arm: i64, reward: f64) -> MindState {
    if mm_mode_is_frozen(mm_mode_from_i64(state.config.mode)) {
        return state
    }
    let k: i64 = state.arm_counts.len()
    if arm < 0 || arm >= k {
        return state
    }
    let mut new_counts: vec[i64] = []
    let mut new_rewards: vec[f64] = []
    let mut i: i64 = 0
    while i < k {
        if i == arm {
            new_counts.push(mm_get_i64(state.arm_counts, i, 0) + 1)
            new_rewards.push(mm_get_f64(state.arm_rewards, i, 0.0) + reward)
        } else {
            new_counts.push(mm_get_i64(state.arm_counts, i, 0))
            new_rewards.push(mm_get_f64(state.arm_rewards, i, 0.0))
        }
        i = i + 1
    }
    return MindState {
        config: state.config,
        samples_seen: state.samples_seen,
        ema_mean: state.ema_mean,
        ema_var: state.ema_var,
        sgd_weights: state.sgd_weights,
        sgd_bias: state.sgd_bias,
        arm_counts: new_counts,
        arm_rewards: new_rewards,
        total_pulls: state.total_pulls + 1,
    }
}

pub fn learner_score(state: MindState, input: DecisionInput) -> Decision {
    let z: f64 = ema_zscore_max(state, input.features)
    let prob: f64 = sgd_predict_prob(state, input.features)
    let arm: i64 = bandit_ucb1_select(state)
    let anom: bool = z >= state.config.z_threshold
    let mut action: str = "allow"
    let mut reason: str = "ml nominal"
    let mut conf: f64 = prob
    if prob < 0.5 {
        conf = 1.0 - prob
    }
    if anom {
        action = "review"
        reason = "ema z-score anomaly"
        conf = mm_clamp_f64(z / (z + state.config.z_threshold), 0.5, 0.99)
    } else if prob < 0.5 {
        action = "deny"
        reason = "sgd risk score below threshold"
    }
    return Decision {
        action: action,
        confidence: conf,
        tier: 1,
        rule_id: "",
        reason: reason,
        is_denied: str_eq(action, "deny"),
        anomaly_z: z,
        ml_prob: prob,
        bandit_arm: arm,
    }
}

pub fn learner_observe(state: MindState, outcome: OutcomeRecord) -> MindState {
    let s1: MindState = ema_update(state, outcome.features)
    let s2: MindState = sgd_update(s1, outcome.features, outcome.label)
    return bandit_update(s2, outcome.arm, outcome.reward)
}
