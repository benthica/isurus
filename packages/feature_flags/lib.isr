mod feature_flags

// Pure 0-cap deterministic feature-flag and percentage rollout evaluator.
// All functions are pure (uses [], [policy] allow = []) and fail closed.
//
// Evaluation precedence:
//   1. CRLF injection rejection (flag name, subject ID, denylist, allowlist)
//   2. Non-empty flag name and subject ID validation
//   3. Global kill-switch (`enabled == false` overrides all)
//   4. Exact denylist (checked strictly before allowlist)
//   5. Exact allowlist
//   6. Percentage rollout bounds (`0..=100`; invalid fails closed in
//      `evaluate_flag`, or clamps via `flag_new_clamped` / `evaluate_flag_clamped`)
//   7. Deterministic overflow-safe hash bucketing on `(flag_name, subject_id)`

// Configuration for a single feature flag.
pub struct FeatureFlag {
    name: str,
    enabled: bool,
    rollout_pct: i64,
    denylist: vec[str],
    allowlist: vec[str],
}

// Structured result of evaluating a feature flag for a subject.
pub struct EvalDecision {
    enabled: bool,
    bucket: i64,
    reason: str,
    err: str,
}

fn decision_make(enabled: bool, bucket: i64, reason: str, err: str) -> EvalDecision
    uses []
{
    return EvalDecision {
        enabled: enabled,
        bucket: bucket,
        reason: reason,
        err: err,
    }
}

fn decision_fail_closed(code: str) -> EvalDecision
    uses []
{
    return decision_make(false, -1, code, code)
}

// ---------------------------------------------------------------------------
// Guards & validation helpers
// ---------------------------------------------------------------------------

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn vec_has_crlf(items: vec[str]) -> bool
    uses []
{
    let mut i = 0
    while i < items.len() {
        if has_crlf(items[i]) {
            return true
        }
        i = i + 1
    }
    return false
}

fn vec_contains_exact(items: vec[str], target: str) -> bool
    uses []
{
    let mut i = 0
    while i < items.len() {
        if str_eq(items[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns true iff `pct` is within inclusive `[0, 100]`.
pub fn is_valid_pct(pct: i64) -> bool
    uses []
{
    return pct >= 0 && pct <= 100
}

// Clamps a percentage into inclusive `[0, 100]`.
pub fn clamp_pct(pct: i64) -> i64
    uses []
    post(r) => r >= 0 && r <= 100
{
    if pct < 0 {
        return 0
    }
    if pct > 100 {
        return 100
    }
    return pct
}

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

// Constructs a FeatureFlag preserving `rollout_pct` as given so callers can
// detect out-of-range values and fail closed in `evaluate_flag`.
pub fn flag_new(
    name: str,
    enabled: bool,
    rollout_pct: i64,
    denylist: vec[str],
    allowlist: vec[str],
) -> FeatureFlag
    uses []
{
    return FeatureFlag {
        name: name,
        enabled: enabled,
        rollout_pct: rollout_pct,
        denylist: denylist,
        allowlist: allowlist,
    }
}

// Constructs a FeatureFlag with `rollout_pct` clamped to `[0, 100]`.
pub fn flag_new_clamped(
    name: str,
    enabled: bool,
    rollout_pct: i64,
    denylist: vec[str],
    allowlist: vec[str],
) -> FeatureFlag
    uses []
{
    return FeatureFlag {
        name: name,
        enabled: enabled,
        rollout_pct: clamp_pct(rollout_pct),
        denylist: denylist,
        allowlist: allowlist,
    }
}

// Constructs a globally disabled (kill-switched) flag.
pub fn flag_kill_switch(name: str) -> FeatureFlag
    uses []
{
    return flag_new(name, false, 0, [], [])
}

// Constructs an enabled percentage-rollout flag with empty deny/allow lists.
pub fn flag_rollout(name: str, rollout_pct: i64) -> FeatureFlag
    uses []
{
    return flag_new(name, true, rollout_pct, [], [])
}

// ---------------------------------------------------------------------------
// Overflow-safe deterministic hash bucketing
// ---------------------------------------------------------------------------

// Maps a single character slice to a stable integer code without relying on
// native byte/ord builtins. Printable ASCII maps to 32..=126; tab maps to 9;
// any other character maps to a deterministic fallback sentinel (257).
fn char_code(ch: str) -> i64
    uses []
    post(r) => r >= 0 && r <= 257
{
    if str_len(ch) != 1 {
        return 0
    }
    if str_eq(ch, "\t") {
        return 9
    }
    let table = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    let tn = str_len(table)
    let mut i = 0
    while i < tn {
        if str_eq(ch, str_slice(table, i, i + 1)) {
            return 32 + i
        }
        i = i + 1
    }
    return 257
}

// Overflow-safe polynomial step modulo M = 2147483647 (2^31 - 1).
// Max intermediate: 2147483646 * 131 + 257 = 281_325_764_883 << i64::MAX.
fn hash_step(acc: i64, code: i64) -> i64
    uses []
    post(r) => r >= 0 && r < 2147483647
{
    let modulus = 2147483647
    let mut pos_acc = acc % modulus
    if pos_acc < 0 {
        pos_acc = pos_acc + modulus
    }
    let mut pos_code = code % modulus
    if pos_code < 0 {
        pos_code = pos_code + modulus
    }
    return (pos_acc * 131 + pos_code) % modulus
}

// Overflow-safe Park-Miller mixing round modulo M = 2147483647.
// Max intermediate: 2147483646 * 48271 = 103_659_936_959_666 << i64::MAX.
fn hash_mix(h: i64) -> i64
    uses []
    post(r) => r >= 0 && r < 2147483647
{
    let modulus = 2147483647
    let mut pos_h = h % modulus
    if pos_h < 0 {
        pos_h = pos_h + modulus
    }
    return (pos_h * 48271) % modulus
}

fn hash_feed_str(acc: i64, s: str) -> i64
    uses []
    post(r) => r >= 0 && r < 2147483647
{
    let mut h = acc
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let code = char_code(str_slice(s, i, i + 1))
        h = hash_step(h, code)
        h = hash_step(h, (i + 1) % 251)
        i = i + 1
    }
    return h
}

// Computes a deterministic rollout bucket in `0..=99` for `(flag_name, subject_id)`.
// Uses domain separation (sentinel 256) between `flag_name` and `subject_id` so
// boundary shifts like ("ab", "c") vs ("a", "bc") hash differently.
// Returns -1 if either input contains CR or LF.
pub fn hash_bucket(flag_name: str, subject_id: str) -> i64
    uses []
    post(r) => r >= -1 && r <= 99
{
    if has_crlf(flag_name) || has_crlf(subject_id) {
        return -1
    }
    let mut h = 216613626
    h = hash_feed_str(h, flag_name)
    // Domain separator cannot occur in char_code output (0..=257 except 256).
    h = hash_step(h, 256)
    h = hash_step(h, str_len(flag_name))
    h = hash_feed_str(h, subject_id)
    h = hash_step(h, str_len(subject_id))
    h = hash_mix(h)
    h = hash_mix(h)
    h = hash_mix(h)
    return h % 100
}

// ---------------------------------------------------------------------------
// Core evaluator
// ---------------------------------------------------------------------------

// Evaluates `flag` for `subject_id` fail-closed.
// Invalid `rollout_pct` outside `[0, 100]` fails closed with `invalid_rollout_pct`.
pub fn evaluate_flag(flag: FeatureFlag, subject_id: str) -> EvalDecision
    uses []
{
    if has_crlf(flag.name) || has_crlf(subject_id) || vec_has_crlf(flag.denylist) || vec_has_crlf(flag.allowlist) {
        return decision_fail_closed("crlf_detected")
    }
    if str_len(flag.name) == 0 {
        return decision_fail_closed("empty_flag_name")
    }
    if str_len(subject_id) == 0 {
        return decision_fail_closed("empty_subject_id")
    }
    // Global kill-switch overrides denylist, allowlist, and rollout percentage.
    if !flag.enabled {
        return decision_make(false, -1, "kill_switch_off", "")
    }
    // Exact denylist takes strict precedence over allowlist.
    if vec_contains_exact(flag.denylist, subject_id) {
        return decision_make(false, -1, "denylist_match", "")
    }
    if vec_contains_exact(flag.allowlist, subject_id) {
        return decision_make(true, -1, "allowlist_match", "")
    }
    if !is_valid_pct(flag.rollout_pct) {
        return decision_fail_closed("invalid_rollout_pct")
    }
    let bucket = hash_bucket(flag.name, subject_id)
    if bucket < 0 {
        return decision_fail_closed("crlf_detected")
    }
    if flag.rollout_pct == 0 {
        return decision_make(false, bucket, "rollout_zero", "")
    }
    if flag.rollout_pct == 100 {
        return decision_make(true, bucket, "rollout_full", "")
    }
    if bucket < flag.rollout_pct {
        return decision_make(true, bucket, "rollout_included", "")
    }
    return decision_make(false, bucket, "rollout_excluded", "")
}

// Variant that clamps out-of-range `rollout_pct` into `[0, 100]` before
// evaluation instead of failing closed on invalid percentages.
// CRLF injection, empty identifiers, kill-switch, and denylist precedence are
// still strictly enforced.
pub fn evaluate_flag_clamped(flag: FeatureFlag, subject_id: str) -> EvalDecision
    uses []
{
    let clamped = flag_new_clamped(
        flag.name,
        flag.enabled,
        flag.rollout_pct,
        flag.denylist,
        flag.allowlist,
    )
    return evaluate_flag(clamped, subject_id)
}

// Convenience boolean wrapper over `evaluate_flag`.
pub fn is_enabled(flag: FeatureFlag, subject_id: str) -> bool
    uses []
{
    return evaluate_flag(flag, subject_id).enabled
}

// Evaluates `flag` across a list of subjects in order.
pub fn evaluate_batch(flag: FeatureFlag, subjects: vec[str]) -> vec[EvalDecision]
    uses []
{
    let mut out: vec[EvalDecision] = []
    let mut i = 0
    while i < subjects.len() {
        out.push(evaluate_flag(flag, subjects[i]))
        i = i + 1
    }
    return out
}

// Counts how many subjects in `subjects` evaluate to `enabled == true`.
pub fn count_enabled(flag: FeatureFlag, subjects: vec[str]) -> i64
    uses []
    post(r) => r >= 0
{
    let mut count = 0
    let mut i = 0
    while i < subjects.len() {
        if evaluate_flag(flag, subjects[i]).enabled {
            count = count + 1
        }
        i = i + 1
    }
    return count
}
