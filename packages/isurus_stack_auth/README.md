# isurus_stack_auth

Zero-capability (`allow = []`) native Isurus (`.isr`) zero-trust authentication, multi-tenant RBAC/ABAC policy, SSRF guard, and brute-force backoff package.

## Types

All core types derive JSON serialization (`#[derive(Json)]`):

- `AuthClaims`: `sub`, `tenant_id`, `role`, `iss`, `aud`, `exp`, `nbf`, `iat`, `token_version`, `clearance_level`, `mfa_verified`, `scopes`
- `PolicyDecision`: `allowed`, `reason`, `status_code`, `role_rank`, `tenant_matched`
- `TenantContext`: `actor_tenant`, `resource_tenant`, `actor_role`, `required_role`, `actor_clearance`, `required_clearance`, `mfa_verified`, `require_mfa`

## API

- **Role hierarchy & pure contract-verified helpers** (`#[no_heap]`, `pre`/`post`):
  - `role_rank(role: str) -> i64` (`admin` = 3, `editor` = 2, `viewer` = 1, unknown = 0)
  - `is_role_rank_sufficient(actor_rank: i64, required_rank: i64) -> bool`
  - `is_token_time_valid(now: i64, nbf: i64, exp: i64, leeway: i64) -> bool`
  - `is_valid_tenant_id(tenant_id: str) -> bool`
  - `has_crlf(s: str) -> bool`
  - `has_scope(scopes: vec[str], required_scope: str) -> bool`
- **Multi-tenant RBAC/ABAC policy evaluator** (default-deny):
  - `evaluate_policy(ctx: TenantContext) -> PolicyDecision`
  - `evaluate_claims_access(claims, resource_tenant, required_role, required_scope, expected_iss, expected_aud, required_clearance, require_mfa, now, leeway) -> PolicyDecision`
- **Constant-time equality**:
  - `constant_time_eq(expected: str, provided: str) -> bool` — backed by built-in `ct_eq`; fails closed on empty `expected`.
- **SSRF URL blocker**:
  - `is_ssrf_blocked_url(raw_url: str) -> bool` — allows only `http`/`https`, rejects CRLF, userinfo (`@`/`%40`), backslashes, `localhost`/`.local`/`.internal`/cloud metadata hosts, RFC1918/loopback/link-local/CGNAT IPv4, loopback/ULA/link-local/IPv4-mapped IPv6, and obfuscated decimal/hex/octal IPs.
- **Brute-force exponential backoff & lockout**:
  - `backoff_delay_secs(failed_attempts, base_delay_secs, max_delay_secs) -> i64`
  - `is_locked_out(failed_attempts, max_attempts) -> bool`
  - `lockout_remaining_secs(failed_attempts, max_attempts, base_delay_secs, max_delay_secs, secs_since_last_failure) -> i64`

## Verification

```sh
isurus check packages/isurus_stack_auth/src/lib.isr
isurus test packages/isurus_stack_auth/src/lib.isr
```

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
