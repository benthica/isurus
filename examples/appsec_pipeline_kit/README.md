# appsec_pipeline_kit

Zero-capability (`[policy] allow = []`, all functions `uses []`) AppSec startup + request gate integration example composing Wave J packages and `http_problem`.

## Composed Packages

Directly imported (7 packages):
- `secrets_env_guard` — startup required env, port, timeout, secret min-length checks, and redacted diagnostic report
- `feature_flags` — deterministic rollout bucketing, kill-switch (`503`), and denylist-over-allowlist (`403`)
- `http_basic_auth` — RFC 7617 Basic Auth parsing and constant-time credential verification (`ct_eq`)
- `api_key_policy` — prefix/env binding guard, constant-time verification (`ct_eq`), and safe key masking
- `sql_guard` — single-quoted string-aware SQL safety & read-only guard
- `http_redirect_guard` — open-redirect prevention (relative paths & allowlisted `https://` hosts)
- `http_problem` — RFC 9457 `application/problem+json` error payloads and HTTP/1.1 responses

Inline fallback (1 package):
- `password_policy` — **blocked from direct import** alongside `api_key_policy` due to `E263_SYMBOL_CONFLICT`.

## Symbol Conflict Details (`E263_SYMBOL_CONFLICT`)

Importing both `api_key_policy` and `password_policy` in the same module fails `isurus check`:

```
[E263_SYMBOL_CONFLICT] /tmp/isurus_320/packages/password_policy/lib.isr:68:1: conflicting function 'policy_new' exported by '/tmp/isurus_320/packages/api_key_policy/lib.isr' and '/tmp/isurus_320/packages/password_policy/lib.isr'
  hint: rename function 'policy_new' in one of the conflicting modules or keep identical signatures for diamond dependencies
```

Exact conflicting signatures:
- `packages/api_key_policy/lib.isr:79`:
  `pub fn policy_new(expected_prefix: str, env: str, min_body_len: i64, max_body_len: i64, min_total_len: i64, max_total_len: i64) -> ApiKeyPolicy`
- `packages/password_policy/lib.isr:68`:
  `pub fn policy_new(min_len: i64, max_len: i64, reject_username: bool, reject_common: bool, reject_repeated: bool, strong_min_len: i64) -> PasswordPolicy`

Note: `pub fn has_crlf(s: str) -> bool` is exported by 4 packages (`api_key_policy`, `password_policy`, `feature_flags`, `secrets_env_guard`) with identical signatures, so Isurus allows it without raising `E263_SYMBOL_CONFLICT`.

### Recommended Upstream Fix
Rename `policy_new` in one or both packages (e.g. `api_key_policy_new` and `password_policy_new`) so both can be imported together.

## Pipeline Stages

1. **Startup Gate** (`check_startup`) — `secrets_env_guard` validates `APP_ENV`, `PORT`, `REQUEST_TIMEOUT_MS`, and `SIGNING_SECRET`, returning a redacted report or HTTP 500 RFC 9457 error.
2. **Feature Flag Rollout** (`feature_flags`) — kill-switch returns `503`, malformed flag/subject returns `400`, denylist/rollout exclusion returns `403`.
3. **Credential Check** (`http_basic_auth` / `api_key_policy`) — constant-time verification; invalid credentials, env mismatch (`sk_test_` in `prod`), or unsupported `auth_mode` return `401` with masked key output for API keys.
4. **Password Policy** (inline fallback `validate_password_inline`) — enforced when `require_password_check` is `true` or `new_password` is non-empty; rejects short/long, CRLF/control, repeated, common weak, username/email local-part passwords with `422`.
5. **SQL Safety** (`sql_guard`) — read-only lexical scan rejecting write keywords, comments, and multi-statement semicolons with `400`.
6. **Redirect Safety** (`http_redirect_guard`) — rejects protocol-relative, backslash bypass, dangerous schemes, and non-allowlisted hosts with `400`.
7. **RFC 9457 Errors** (`http_problem`) — every denial includes `content_type = "application/problem+json"`, `problem_json`, and `http_response`.
