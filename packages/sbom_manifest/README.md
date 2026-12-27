# sbom_manifest

Zero-capability (`allow = []`, no capabilities/FFI) CycloneDX 1.5 and SPDX-lite 2.3 deterministic JSON SBOM metadata validator and builder for Isurus packages.

## API

- **Package name validation** (`validate_package_name`, `is_valid_package_name`): lowercase ASCII `[a-z][a-z0-9_-]*`, max 64 chars, no trailing `-`/`_`, rejects CR/LF.
- **SemVer 2.0.0 validation** (`validate_semver`, `is_valid_semver`): `MAJOR.MINOR.PATCH` with optional `-prerelease` and `+build` metadata, rejects leading zeros on numeric components and CR/LF.
- **SHA-256 hex digest validation** (`normalize_sha256`, `is_valid_sha256`): exact 64 hex characters (no prefix, no CR/LF), normalized to lowercase.
- **Capability summary formatting** (`is_zero_cap`, `format_cap_summary`): formats empty/`[]`/`none` as `0-cap pure`, or comma-separated capabilities as `caps: <cap1>, <cap2>, ...`.
- **SPDX license allowlist** (`is_allowed_spdx_license`, `validate_spdx_license`): exact-match allowlist for common permissive/copyleft SPDX IDs (e.g., `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `CC0-1.0`, `Apache-2.0 OR MIT`).
- **CRLF rejection** (`has_crlf`): enforced across all validation and manifest builder inputs.
- **Deterministic JSON serialization** (`format_component_json`, `sbom_to_cyclonedx_json`, `sbom_to_spdx_lite_json`, `sbom_to_json`, `build_sbom_json`): fixed field ordering with RFC 8259 string escaping via `json_escape`.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
