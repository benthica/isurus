# auth_claims

Zero-capability (`allow = []`) pure JWT claims validation, constant-time token comparison, and RBAC scope/role matcher package for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Types

- `Claims`: `alg: str`, `iss: str`, `aud: str`, `sub: str`, `exp: i64`, `nbf: i64`, `iat: i64`, `has_exp: bool`, `has_nbf: bool`, `scopes: vec[str]`, `roles: vec[str]`
- `ClaimPolicy`: `expected_iss: str`, `expected_aud: str`, `allowed_algs: vec[str]`, `leeway_secs: i64`, `require_nbf: bool`
- `ValidationResult`: `ok: bool`, `err: str`

## API

- Constructors:
  - `policy_new(expected_iss, expected_aud, allowed_algs, leeway_secs, require_nbf) -> ClaimPolicy`
  - `claims_empty() -> Claims`
- Algorithm checks (fail-closed):
  - `is_alg_none_or_missing(alg) -> bool` — rejects empty or case-insensitive `"none"` (e.g. `"none"`, `"NONE"`, `"nOnE"`).
  - `is_alg_allowed(alg, allowed_algs) -> bool` — rejects empty allowlist and `"none"` even if listed in `allowed_algs`.
- Constant-time comparison:
  - `token_ct_eq(expected, provided) -> bool` — backed by Isurus's built-in `ct_eq` (`isurus_ct_eq_str`); rejects empty `expected` secrets.
- Strict claim validation:
  - `validate_claims(claims, policy, now) -> ValidationResult`
  - `is_claims_valid(claims, policy, now) -> bool`
  - Enforces `exp > now - leeway_secs`, `nbf <= now + leeway_secs` (when present, and requires `nbf` when `policy.require_nbf` is `true`), exact `iss` and `aud` match, non-negative `now` and `leeway_secs`, and allowed non-`none` `alg`.
- RBAC matchers:
  - `has_scope(claims, required_scope) -> bool`
  - `has_all_scopes(claims, required_scopes) -> bool` (returns `true` for empty `required_scopes`; returns `false` if any entry is empty or missing)
  - `has_role(claims, required_role) -> bool`
  - `has_any_role(claims, allowed_roles) -> bool` (fails closed and returns `false` for empty `allowed_roles`)

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
