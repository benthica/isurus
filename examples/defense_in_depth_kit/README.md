# defense_in_depth_kit

Pure 0-capability (`[policy] allow = []`) Isurus integration example composing a defense-in-depth API gate:

1. **Source IP allow/denylist** (`ip_cidr`) -> `403 Forbidden`
2. **OAuth 2.0 scope check** (`oauth_scope`) -> `403 Forbidden`
3. **Webhook URL SSRF check** (`url_ssrf_guard`) -> `400 Bad Request`
4. **JSON Patch safety** (`json_patch_guard`) -> `400 Bad Request`
5. **GraphQL depth & introspection** (`graphql_guard`) -> `400 Bad Request`
6. **SBOM metadata check** (`sbom_manifest`) -> `400 Bad Request`
7. **Canonical redacted audit event** (`audit_event`) -> redacts sensitive keys (`token` -> `"[REDACTED]"`)
8. **RFC 9457 error responses** (`http_problem`) -> `application/problem+json`

All 8 packages are wired directly with zero symbol conflicts (`sbom_manifest` exports `SbomValidationResult`, distinct from `json_patch_guard`'s `PatchValidationResult`).

## Verification

In a scratch mirror with `packages -> /tmp/isurus_320/packages` and `examples/defense_in_depth_kit`:

```bash
isurus lock
isurus check
isurus audit
isurus test
```
