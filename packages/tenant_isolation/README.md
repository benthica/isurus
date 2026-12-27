# tenant_isolation

Zero-capability (`allow = []`) multi-tenant authorization and cross-tenant isolation guard for Isurus. Pure policy evaluation only — no I/O, network, or ambient state.

## Types

- `TenantContext`: `actor_tenant: str`, `resource_tenant: str`, `actor_role: str`, `actor_scopes: vec[str]`, `platform_admin_break_glass: bool`, `audit_reason: str`
- `TenantPolicy`: `min_tenant_len: i64`, `max_tenant_len: i64`, `allowed_roles: vec[str]`, `required_scopes: vec[str]`, `allow_break_glass: bool`, `min_audit_reason_len: i64`, `max_audit_reason_len: i64`
- `IsolationDecision`: `allowed: bool`, `err: str`, `break_glass_used: bool`, `audit_reason: str`

## API

- Constructors:
  - `policy_new(min_tenant_len, max_tenant_len, allowed_roles, required_scopes, allow_break_glass, min_audit_reason_len, max_audit_reason_len) -> TenantPolicy`
  - `policy_strict(allowed_roles, required_scopes, allow_break_glass) -> TenantPolicy` (`min_tenant_len = 2`, `max_tenant_len = 64`, `min_audit_reason_len = 8`, `max_audit_reason_len = 256`)
  - `context_empty() -> TenantContext`
- Injection guard:
  - `has_crlf(s) -> bool` — rejects `\r` and `\n` across tenant IDs, roles, scopes, and audit reasons.
- Tenant ID validation:
  - `validate_tenant_id(tenant_id, min_len, max_len) -> IsolationDecision` — enforces `^[a-z0-9][a-z0-9_-]*$`, inclusive length bounds, and no CRLF.
  - `validate_tenant_pair(actor_tenant, resource_tenant, min_len, max_len) -> IsolationDecision` — validates both IDs and fails closed with `cross_tenant_denied` unless exact match.
- Role & scope authorization:
  - `validate_role_and_scopes(actor_role, actor_scopes, allowed_roles, required_scopes) -> IsolationDecision` — exact non-empty role match and exact presence of every required scope.
- Break-glass override:
  - `validate_break_glass(audit_reason, allow_break_glass, min_reason_len, max_reason_len) -> IsolationDecision` — requires policy opt-in and a CRLF-free trimmed audit reason within length bounds; returns `break_glass_used = true` and the trimmed `audit_reason`.
- Full authorization check:
  - `authorize_tenant_access(ctx, policy) -> IsolationDecision`
  - `is_tenant_access_allowed(ctx, policy) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
