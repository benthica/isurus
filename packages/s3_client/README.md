# s3_client

Pure-Isurus AWS S3 / Cloudflare R2 / MinIO Signature Version 4 (SigV4) canonical request, `Authorization` header, and presigned URL builder (aligned with `runtime/isurus_s3_sigv4.h`).

## API

- `empty_payload_sha256() -> str` / `unsigned_payload_token() -> str`
- `is_valid_bucket_name(bucket: str) -> bool`
- `is_valid_object_key(key: str) -> bool`
- `is_valid_amz_date(amz_date: str) -> bool`
- `is_valid_expires(expires_sec: i64) -> bool`
- `encode_uri_component(s: str, encode_slash: bool) -> str`
- `encode_uri_path(path: str) -> str`
- `build_credential_scope(amz_date: str, region: str, service: str) -> res[str, str]`
- `build_canonical_request(...) -> res[str, str]`
- `build_string_to_sign(...) -> res[str, str]`
- `build_authorization_header(...) -> res[str, str]`
- `build_presigned_query(...) -> res[str, str]`
- `build_presigned_url(...) -> res[str, str]`

## Capabilities

None (`allow = []`). All validators, RFC 3986 encoders, and SigV4/presigned URL builders are pure deterministic functions with path-traversal, CRLF, and expiry-bound guards.
