# `isurus_saas_api`

Production-style multi-tenant SaaS Order API written in pure Isurus (`.isr`).

## Features

- **Typed JSON Models (`#[derive(Json)]`)**: `OrderStatus`, `SaaSOrder`, `QueryPlan`, `ProblemDetails` (RFC 9457), `ApiResponse`.
- **Parameterized PostgreSQL SQL Generation**: `$1, $2, ...` placeholders with bound parameter lists and strict identifier/tenant allowlist validation rejecting SQL injection tokens.
- **Multi-Tenant Isolation**: `check_tenant_access` enforces caller-tenant == path-tenant, returning HTTP `401` (missing/invalid credential) or `403` (cross-tenant denial) formatted as RFC 9457 `application/problem+json`.
- **Path Traversal Guard**: Blocks `..`, `\`, `%2e`/`%2E`, `%00`, and CR/LF with HTTP `400` RFC 9457 errors.
- **Formal `pre`/`post` Contracts**: `compute_order_total` and `is_valid_page` annotated with `#[no_heap]` and verified bounds contracts.
- **Built-in Unit Tests**:
  - `test_tenant_isolation_and_rfc9457`
  - `test_create_order_emits_parameterized_sql`
  - `test_list_and_get_order_sql_plans`
  - `test_security_guards_path_traversal_and_sqli`

## Usage

```bash
isurus check examples/isurus_saas_api/src/main.isr
isurus test examples/isurus_saas_api/src/main.isr
isurus build examples/isurus_saas_api/src/main.isr
```
