# `feature_flags`

Pure 0-cap deterministic feature-flag and percentage rollout evaluator for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `feature_flags` are **pure** (`uses []`) and require zero capabilities.

## Evaluation Precedence

1. **CRLF rejection**: Any CR (`\r`) or LF (`\n`) in `flag.name`, `subject_id`, `denylist`, or `allowlist` fails closed with `crlf_detected`.
2. **Non-empty identifiers**: Empty `flag.name` or `subject_id` fails closed (`empty_flag_name` / `empty_subject_id`).
3. **Global kill-switch**: `enabled = false` overrides denylist, allowlist, and rollout percentage (`kill_switch_off`).
4. **Exact denylist before allowlist**: Exact match in `denylist` denies access (`denylist_match`) even when also present in `allowlist`.
5. **Exact allowlist**: Exact match in `allowlist` grants access (`allowlist_match`).
6. **Percentage rollout bounds (`0..=100`)**: Out-of-range percentages fail closed (`invalid_rollout_pct`) in `evaluate_flag`, or clamp to `[0, 100]` in `evaluate_flag_clamped` / `flag_new_clamped`.
7. **Deterministic overflow-safe hash bucketing**: Pure modular polynomial hashing + Park-Miller mixing modulo `2147483647` (`2^31 - 1`) over `(flag_name, subject_id)` with domain separation maps subjects deterministically into `0..=99`.

## API Reference

| Function | Description |
| --- | --- |
| `flag_new(name, enabled, rollout_pct, denylist, allowlist)` | Constructs a `FeatureFlag` preserving `rollout_pct` for fail-closed validation. |
| `flag_new_clamped(name, enabled, rollout_pct, denylist, allowlist)` | Constructs a `FeatureFlag` with `rollout_pct` clamped to `[0, 100]`. |
| `flag_kill_switch(name)` | Constructs a globally disabled flag. |
| `flag_rollout(name, rollout_pct)` | Constructs an enabled percentage-rollout flag with empty lists. |
| `has_crlf(s)` | Returns `true` if `s` contains `\r` or `\n`. |
| `is_valid_pct(pct)` / `clamp_pct(pct)` | Validates or clamps rollout percentages to `[0, 100]`. |
| `hash_bucket(flag_name, subject_id)` | Returns deterministic bucket `0..=99`, or `-1` on CRLF. |
| `evaluate_flag(flag, subject_id)` | Evaluates flag fail-closed and returns `EvalDecision`. |
| `evaluate_flag_clamped(flag, subject_id)` | Clamps `rollout_pct` to `[0, 100]` then evaluates. |
| `is_enabled(flag, subject_id)` | Convenience boolean wrapper over `evaluate_flag`. |
| `evaluate_batch(flag, subjects)` | Evaluates `flag` across a list of subjects in order. |
| `count_enabled(flag, subjects)` | Counts subjects enabled by `flag`. |

## Verification

```sh
cd /tmp/phase_j_agents/j08/feature_flags
/tmp/isurus_320/target/release/isurus check --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus audit --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus test
```
