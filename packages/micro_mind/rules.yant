mod rules

import schema

// Tier 0 deterministic rule evaluator.
// Invariants:
//   - Hard deny (RuleKind.Deny or rule.is_hard_deny) ALWAYS wins over allow/eq/range.
//   - Within hard denies, highest priority wins (tie-break: first in list).
//   - Without a hard deny, highest priority matching rule wins (tie-break: first in list).
//   - Every matched Tier 0 decision carries confidence = 1.0 and tier = 0.

pub fn mm_key_matches(rule_key: str, input_key: str) -> bool {
    if str_len(rule_key) == 0 || str_eq(rule_key, "*") {
        return true
    }
    return str_eq(rule_key, input_key)
}

pub fn mm_val_matches(rule_val: str, input_val: str) -> bool {
    if str_eq(rule_val, "*") {
        return true
    }
    return str_eq(rule_val, input_val)
}

pub fn mm_in_range(rule: Rule, features: vec[f64]) -> bool {
    if features.len() == 0 {
        return false
    }
    let mut x: f64 = 0.0
    match features.get(0) {
        Some(v) => { x = v }
        None => return false,
    }
    return x >= rule.min_val && x <= rule.max_val
}

pub fn rule_matches(rule: Rule, input: DecisionInput) -> bool {
    if !mm_key_matches(rule.feature_key, input.feature_key) {
        return false
    }
    match mm_rule_kind_from_i64(rule.kind) {
        RuleKind.Eq => {
            return mm_val_matches(rule.match_val, input.feature_val)
        }
        RuleKind.Range => {
            return mm_in_range(rule, input.features)
        }
        RuleKind.Allow => {
            if str_len(rule.match_val) > 0 {
                return mm_val_matches(rule.match_val, input.feature_val)
            }
            return true
        }
        RuleKind.Deny => {
            if str_len(rule.match_val) > 0 {
                return mm_val_matches(rule.match_val, input.feature_val)
            }
            if rule.max_val > rule.min_val {
                return mm_in_range(rule, input.features)
            }
            return true
        }
    }
}

pub fn rule_is_deny(rule: Rule) -> bool {
    if rule.is_hard_deny {
        return true
    }
    match mm_rule_kind_from_i64(rule.kind) {
        RuleKind.Deny => return true,
        RuleKind.Eq => return false,
        RuleKind.Range => return false,
        RuleKind.Allow => return false,
    }
}

pub fn eval_rules(rules: vec[Rule], input: DecisionInput) -> RuleEvalResult {
    let mut has_deny: bool = false
    let mut deny_pri: i64 = 0
    let mut deny_id: str = ""
    let mut deny_reason: str = ""

    let mut has_allow: bool = false
    let mut allow_pri: i64 = 0
    let mut allow_id: str = ""
    let mut allow_action: str = ""
    let mut allow_reason: str = ""

    let n: i64 = rules.len()
    let mut i: i64 = 0
    while i < n {
        match rules.get(i) {
            Some(r) => {
                if rule_matches(r, input) {
                    if rule_is_deny(r) {
                        if !has_deny || r.priority > deny_pri {
                            has_deny = true
                            deny_pri = r.priority
                            deny_id = r.id
                            deny_reason = r.reason
                        }
                    } else {
                        if !has_allow || r.priority > allow_pri {
                            has_allow = true
                            allow_pri = r.priority
                            allow_id = r.id
                            allow_action = r.action
                            allow_reason = r.reason
                        }
                    }
                }
            }
            None => {}
        }
        i = i + 1
    }

    if has_deny {
        return RuleEvalResult {
            matched: true,
            decision: Decision {
                action: "deny",
                confidence: 1.0,
                tier: 0,
                rule_id: deny_id,
                reason: deny_reason,
                is_denied: true,
                anomaly_z: 0.0,
                ml_prob: 0.0,
                bandit_arm: -1,
            },
        }
    }

    if has_allow {
        return RuleEvalResult {
            matched: true,
            decision: Decision {
                action: allow_action,
                confidence: 1.0,
                tier: 0,
                rule_id: allow_id,
                reason: allow_reason,
                is_denied: false,
                anomaly_z: 0.0,
                ml_prob: 1.0,
                bandit_arm: -1,
            },
        }
    }

    return RuleEvalResult {
        matched: false,
        decision: mm_empty_decision(),
    }
}

pub fn eval_rules_uncertain(rules: vec[Rule], input: DecisionInput) -> uncertain[Decision] {
    let res: RuleEvalResult = eval_rules(rules, input)
    return mm_decision_uncertain(res.decision)
}
