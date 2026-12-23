mod distill

// M3: Tier 2 shadow co-evolution tracker.
// Labels: 0 = deny, 1 = allow, 2 = review.

pub struct DistillCandidate {
    bucket: str,
    label: i64,
    reason: str,
    ml_wins: i64,
    total_labeled: i64,
    win_rate: f64,
    rule_text: str,
}

pub struct DistillTracker {
    buckets: vec[str],
    seen_flag: map[str, i64],
    disagree_count: map[str, i64],
    ml_wins: map[str, i64],
    rule_wins: map[str, i64],
    last_ml_label: map[str, i64],
    last_ml_reason: map[str, str],
    total_disagreements: i64,
}

pub fn new_tracker() -> DistillTracker {
    let b: vec[str] = []
    return DistillTracker {
        buckets: b,
        seen_flag: map[str, i64](),
        disagree_count: map[str, i64](),
        ml_wins: map[str, i64](),
        rule_wins: map[str, i64](),
        last_ml_label: map[str, i64](),
        last_ml_reason: map[str, str](),
        total_disagreements: 0,
    }
}

pub fn distill_map_get_i64(m: map[str, i64], key: str) -> i64 {
    match m.get(key) {
        Some(v) => return v,
        None => return 0,
    }
    return 0
}

pub fn distill_map_get_str(m: map[str, str], key: str) -> str {
    match m.get(key) {
        Some(v) => return v,
        None => return "",
    }
    return ""
}

pub fn distill_ensure_bucket(t: DistillTracker, bucket: str) -> DistillTracker {
    let mut out = t
    if distill_map_get_i64(out.seen_flag, bucket) == 0 {
        out.seen_flag.set(bucket, 1)
        out.buckets.push(bucket)
    }
    return out
}

pub fn record_disagreement(
    t: DistillTracker,
    bucket: str,
    rule_label: i64,
    ml_label: i64,
    ml_reason: str,
) -> DistillTracker {
    if rule_label == ml_label {
        return t
    }
    let mut out = distill_ensure_bucket(t, bucket)
    let prev = distill_map_get_i64(out.disagree_count, bucket)
    out.disagree_count.set(bucket, prev + 1)
    out.last_ml_label.set(bucket, ml_label)
    out.last_ml_reason.set(bucket, ml_reason)
    return DistillTracker {
        buckets: out.buckets,
        seen_flag: out.seen_flag,
        disagree_count: out.disagree_count,
        ml_wins: out.ml_wins,
        rule_wins: out.rule_wins,
        last_ml_label: out.last_ml_label,
        last_ml_reason: out.last_ml_reason,
        total_disagreements: out.total_disagreements + 1,
    }
}

pub fn record_outcome(
    t: DistillTracker,
    bucket: str,
    rule_label: i64,
    ml_label: i64,
    actual_label: i64,
) -> DistillTracker {
    if rule_label == ml_label {
        return t
    }
    let mut out = distill_ensure_bucket(t, bucket)
    if ml_label == actual_label {
        let w = distill_map_get_i64(out.ml_wins, bucket)
        out.ml_wins.set(bucket, w + 1)
    } else if rule_label == actual_label {
        let rw = distill_map_get_i64(out.rule_wins, bucket)
        out.rule_wins.set(bucket, rw + 1)
    }
    return out
}

pub fn bucket_disagreements(t: DistillTracker, bucket: str) -> i64 {
    return distill_map_get_i64(t.disagree_count, bucket)
}

pub fn bucket_ml_wins(t: DistillTracker, bucket: str) -> i64 {
    return distill_map_get_i64(t.ml_wins, bucket)
}

pub fn bucket_rule_wins(t: DistillTracker, bucket: str) -> i64 {
    return distill_map_get_i64(t.rule_wins, bucket)
}

pub fn bucket_win_rate(t: DistillTracker, bucket: str) -> f64 {
    let mw = distill_map_get_i64(t.ml_wins, bucket)
    let rw = distill_map_get_i64(t.rule_wins, bucket)
    let total = mw + rw
    if total <= 0 {
        return 0.0
    }
    return i64_to_f64(mw) / i64_to_f64(total)
}

pub fn label_name(label: i64) -> str {
    if label == 0 { return "deny" }
    if label == 1 { return "allow" }
    return "review"
}

pub fn format_candidate_rule(
    bucket: str,
    label: i64,
    reason: str,
    ml_wins: i64,
    total_labeled: i64,
    win_rate: f64,
) -> str {
    let mut s = "RULE IF bucket="
    s = str_concat(s, bucket)
    s = str_concat(s, " THEN ")
    s = str_concat(s, label_name(label))
    s = str_concat(s, " REASON=")
    s = str_concat(s, reason)
    s = str_concat(s, " STATS=")
    s = str_concat(s, i64_to_str(ml_wins))
    s = str_concat(s, "/")
    s = str_concat(s, i64_to_str(total_labeled))
    s = str_concat(s, " WIN_RATE=")
    s = str_concat(s, f64_to_str(win_rate))
    return s
}

pub fn emit_candidates(
    t: DistillTracker,
    min_labeled: i64,
    min_win_rate: f64,
) -> vec[DistillCandidate] {
    let mut out: vec[DistillCandidate] = []
    let mut i: i64 = 0
    while i < t.buckets.len() {
        let mut bucket = ""
        match t.buckets.get(i) {
            Some(b) => bucket = b,
            None => bucket = "",
        }
        if str_len(bucket) > 0 {
            let mw = distill_map_get_i64(t.ml_wins, bucket)
            let rw = distill_map_get_i64(t.rule_wins, bucket)
            let total = mw + rw
            if total >= min_labeled {
                let wr = i64_to_f64(mw) / i64_to_f64(total)
                if wr >= min_win_rate {
                    let lbl = distill_map_get_i64(t.last_ml_label, bucket)
                    let mut rsn = distill_map_get_str(t.last_ml_reason, bucket)
                    if str_len(rsn) == 0 {
                        rsn = "shadow_ml_win"
                    }
                    let text = format_candidate_rule(bucket, lbl, rsn, mw, total, wr)
                    out.push(DistillCandidate {
                        bucket: bucket,
                        label: lbl,
                        reason: rsn,
                        ml_wins: mw,
                        total_labeled: total,
                        win_rate: wr,
                        rule_text: text,
                    })
                }
            }
        }
        i = i + 1
    }
    return out
}

pub fn emit_candidate_strings(
    t: DistillTracker,
    min_labeled: i64,
    min_win_rate: f64,
) -> vec[str] {
    let cands = emit_candidates(t, min_labeled, min_win_rate)
    let mut lines: vec[str] = []
    let mut i: i64 = 0
    while i < cands.len() {
        match cands.get(i) {
            Some(c) => lines.push(c.rule_text),
            None => {},
        }
        i = i + 1
    }
    return lines
}
