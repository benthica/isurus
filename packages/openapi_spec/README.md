# `openapi_spec`

Zero-capability (`allow = []`, `uses []`) OpenAPI 3.1.0 JSON specification builder for Isurus.

## Types

- `OpenApiInfo { title: str, version: str, description: str, server_url: str }`
- `OpenApiRoute { method: str, path: str, summary: str, operation_id: str, tag: str, requires_auth: bool, rate_limited: bool, success_status: i64, success_desc: str }`

## API

- `openapi_info(title, version, description, server_url) -> OpenApiInfo`
- `openapi_route(method, path, summary, operation_id, tag, requires_auth, rate_limited, success_status, success_desc) -> OpenApiRoute`
- `normalize_openapi_path(path: str) -> str` — converts `:param` router segments to `{param}` OpenAPI templates.
- `extract_path_params(path: str) -> vec[str]` — extracts parameter names from `:param` or `{param}` segments.
- `encode_openapi_json(info: OpenApiInfo, routes: vec[OpenApiRoute]) -> str` — renders a complete OpenAPI 3.1.0 JSON document using built-in `json_quote` for safe escaping, with:
  - `servers` array (when `server_url` is non-empty)
  - path grouping and lowercased HTTP methods
  - path `parameters` (`in: "path"`, `required: true`, `schema: { type: "string" }`)
  - `components.securitySchemes.bearerAuth` (`type: "http"`, `scheme: "bearer"`, `bearerFormat: "JWT"`)
  - `security: [{"bearerAuth": []}]` and standard `401`/`403` responses when `requires_auth` is `true`
  - standard `429` response when `rate_limited` is `true`

## Verification

```sh
isurus check --manifest isurus.toml lib.isr
isurus fmt --check lib.isr test_openapi_spec.isr
isurus test --manifest isurus.toml test_openapi_spec.isr
```

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
