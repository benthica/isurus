# appsec_pipeline_kit

Zero-capability (`[policy] allow = []`, all functions `uses []`) AppSec startup + request gate integration example composing Wave J packages and `http_problem`.

## Composed Packages

Directly imported (8 packages):
- `secrets_env_guard` — startup required env, port, timeout, secret min-length checks, and redacted diagnostic report
- `feature_flags` — deterministic rollout bucketing, kill-switch (`503`), and denylist-over-allowlist (`403`)
- `http_basic_auth` — RFC 7617 Basic Auth parsing and constant-time credential verification (`ct_eq`)
- `api_key_policy` — prefix/env binding guard, constant-time verification (`ct_eq`), and safe key masking
- `password_policy` — NIST SP 800-63B-aligned password validation and strength tiering (`validate_password`)
- `sql_guard` — single-quoted string-aware SQL safety & read-only guard
- `http_redirect_guard` — open-redirect prevention (relative paths & allowlisted `https://` hosts)
- `http_problem` — RFC 9457 `application/problem+json` error payloads and HTTP/1.1 responses

Note: `password_policy` previously collided with `api_key_policy` on `pub fn policy_new` (`E263_SYMBOL_CONFLICT`); this was resolved in Wave L by renaming `password_policy`'s constructor to `password_policy_new`. `pub fn has_crlf(s: str) -> bool` is exported by 4 packages (`api_key_policy`, `password_policy`, `feature_flags`, `secrets_env_guard`) with identical signatures, so Isurus allows it.

## Pipeline Stages

1. **Startup Gate** (`check_startup`) — `secrets_env_guard` validates `APP_ENV`, `PORT`, `REQUEST_TIMEOUT_MS`, and `SIGNING_SECRET`, returning a redacted report or HTTP 500 RFC 9457 error.
2. **Feature Flag Rollout** (`feature_flags`) — kill-switch returns `503`, malformed flag/subject returns `400`, denylist/rollout exclusion returns `403`.
3. **Credential Check** (`http_basic_auth` / `api_key_policy`) — constant-time verification; invalid credentials, env mismatch (`sk_test_` in `prod`), or unsupported `auth_mode` return `401` with masked key output for API keys.
4. **Password Policy** (`password_policy`, `validate_password`) — enforced when `require_password_check` is `true` or `new_password` is non-empty; rejects short/long, CRLF/control, repeated, common weak, username/email local-part passwords with `422`.
5. **SQL Safety** (`sql_guard`) — read-only lexical scan rejecting write keywords, comments, and multi-statement semicolons with `400`.
6. **Redirect Safety** (`http_redirect_guard`) — rejects protocol-relative, backslash bypass, dangerous schemes, and non-allowlisted hosts with `400`.
7. **RFC 9457 Errors** (`http_problem`) — every denial includes `content_type = "application/problem+json"`, `problem_json`, and `http_response`.
