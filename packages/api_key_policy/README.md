# api_key_policy

Zero-capability (`allow = []`) API key format/prefix validator, environment-mismatch guard, constant-time equality comparator, and safe redaction masker for Isurus. Pure policy evaluation only — no I/O, network, or ambient state.

## Types

- `ApiKeyPolicy`: `expected_prefix: str`, `env: str`, `min_body_len: i64`, `max_body_len: i64`, `min_total_len: i64`, `max_total_len: i64`
- `ApiKeyDecision`: `allowed: bool`, `err: str`, `env: str`, `prefix: str`
- `ApiKeyMaskResult`: `ok: bool`, `masked: str`, `err: str`

## API

- Constructors:
  - `api_key_policy_new(expected_prefix, env, min_body_len, max_body_len, min_total_len, max_total_len) -> ApiKeyPolicy`
  - `policy_live_default() -> ApiKeyPolicy` (`sk_live_`, `prod`, body 24–128 chars, total 32–136 chars)
  - `policy_test_default() -> ApiKeyPolicy` (`sk_test_`, `test`, body 24–128 chars, total 32–136 chars)
  - `policy_custom(prefix, env, min_body_len, max_body_len) -> ApiKeyPolicy`
- Character & environment guards:
  - `has_crlf(s) -> bool`
  - `is_valid_prefix(prefix) -> bool` — enforces non-empty, CRLF-free `[A-Za-z0-9_-]`.
  - `validate_body_charset(body) -> bool` — enforces non-empty, CRLF-free `[A-Za-z0-9_-]`.
  - `detect_key_env(key) -> str` — returns `"prod"`, `"test"`, or `"unknown"`.
- Validation (fail-closed):
  - `validate_api_key(key, policy) -> ApiKeyDecision` — checks policy validity, CRLF rejection, total/body min/max bounds, environment mismatch (rejects `sk_test_` in `prod`, `sk_live_` in `test`, or either under a mismatched custom policy), expected prefix, and `[A-Za-z0-9_-]` body charset.
  - `is_valid_api_key(key, policy) -> bool`
  - `validate_live_key(key) -> ApiKeyDecision`
  - `validate_test_key(key) -> ApiKeyDecision`
- Constant-time comparison:
  - `api_key_ct_eq(expected, provided) -> bool` — uses Isurus's built-in `ct_eq` (`isurus_ct_eq_str`); rejects empty and CRLF inputs.
  - `verify_api_key(expected, provided, policy) -> ApiKeyDecision` — validates both keys against `policy` before constant-time comparison.
- Safe masked display:
  - `mask_api_key(key, prefix) -> ApiKeyMaskResult` — returns `<prefix>****<last4>` when body length >= 8, `<prefix>****` for shorter bodies, or `"****"` (`ok: false`) on CRLF, empty input, or unmatched prefix. Auto-detects `sk_live_` / `sk_test_` when `prefix` is empty.
  - `mask_api_key_str(key, prefix) -> str` — returns `"****"` on any failure.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
