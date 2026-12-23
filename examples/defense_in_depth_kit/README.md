# defense_in_depth_kit

Pure 0-capability (`[policy] allow = []`) Isurus integration example composing a defense-in-depth API gate:

1. **Source IP allow/denylist** (`ip_cidr`) -> `403 Forbidden`
2. **OAuth 2.0 scope check** (`oauth_scope`) -> `403 Forbidden`
3. **Webhook URL SSRF check** (`url_ssrf_guard`) -> `400 Bad Request`
4. **JSON Patch safety** (`json_patch_guard`) -> `400 Bad Request`
5. **GraphQL depth & introspection** (`graphql_guard`) -> `400 Bad Request`
6. **SBOM metadata check** (inline fallback — see conflict note below) -> `400 Bad Request`
7. **Canonical redacted audit event** (`audit_event`) -> redacts sensitive keys (`token` -> `"[REDACTED]"`)
8. **RFC 9457 error responses** (`http_problem`) -> `application/problem+json`

## `E263_SYMBOL_CONFLICT` Note (`sbom_manifest` vs `json_patch_guard`)

Importing both `json_patch_guard` and `sbom_manifest` in the same compilation unit fails with:

```text
[E263_SYMBOL_CONFLICT] /tmp/isurus_320/packages/sbom_manifest/lib.isr:11:1:
conflicting struct 'ValidationResult' exported by
'/tmp/isurus_320/packages/json_patch_guard/lib.isr' and
'/tmp/isurus_320/packages/sbom_manifest/lib.isr'
```

- `packages/json_patch_guard/lib.isr:12`: `pub struct ValidationResult { ok: bool, err: str }`
- `packages/sbom_manifest/lib.isr:11`: `pub struct ValidationResult { valid: bool, error: str }`

All other 7-package combinations pass with zero conflicts. Renaming `ValidationResult` in either package (e.g., `PatchValidationResult` or `SbomValidationResult`) unblocks direct import of `sbom_manifest`.

## Verification

In a scratch mirror with `packages -> /tmp/isurus_320/packages` and `examples/defense_in_depth_kit`:

```bash
isurus lock
isurus check
isurus audit
isurus test
```
