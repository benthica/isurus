mod s3_client

// Pure-Isurus AWS S3 / Cloudflare R2 / MinIO SigV4 & Presigned URL Builder
// Aligned with runtime/isurus_s3_sigv4.h semantics:
//   - DNS-compliant bucket validation & safe object-key validation (traversal/CRLF defense)
//   - RFC 3986 URI path & query encoding
//   - AWS SigV4 Credential Scope, CanonicalRequest, StringToSign, Authorization header
//   - Presigned URL query & full URL builder with 1..=604800s expiry bounds

pub fn empty_payload_sha256() -> str {
    return "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}

pub fn unsigned_payload_token() -> str {
    return "UNSIGNED-PAYLOAD"
}

pub fn has_crlf(s: str) -> bool {
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn is_lower_alpha(ch: str) -> bool {
    return str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_upper_alpha(ch: str) -> bool {
    return str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_digit(ch: str) -> bool {
    return str_contains("0123456789", ch)
}

fn is_hex_lower(ch: str) -> bool {
    return str_contains("0123456789abcdef", ch)
}

fn is_unreserved_uri_char(ch: str) -> bool {
    return is_lower_alpha(ch) || is_upper_alpha(ch) || is_digit(ch)
        || str_eq(ch, "-") || str_eq(ch, "_") || str_eq(ch, ".") || str_eq(ch, "~")
}

fn is_valid_hex64(s: str) -> bool {
    if str_len(s) != 64 {
        return false
    }
    let mut i = 0
    while i < 64 {
        if !is_hex_lower(str_slice(s, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates an S3/R2/MinIO bucket name (DNS-safe, 3..=63 chars, lowercase alnum/hyphen/dot).
pub fn is_valid_bucket_name(bucket: str) -> bool {
    let n = str_len(bucket)
    if n < 3 || n > 63 || has_crlf(bucket) {
        return false
    }
    let first = str_slice(bucket, 0, 1)
    let last = str_slice(bucket, n - 1, n)
    if !(is_lower_alpha(first) || is_digit(first)) {
        return false
    }
    if !(is_lower_alpha(last) || is_digit(last)) {
        return false
    }
    if str_contains(bucket, "..") {
        return false
    }
    let mut i = 0
    while i < n {
        let ch = str_slice(bucket, i, i + 1)
        if !(is_lower_alpha(ch) || is_digit(ch) || str_eq(ch, "-") || str_eq(ch, ".")) {
            return false
        }
        i = i + 1
    }
    return true
}

// Validates an object key (non-empty, <= 1024 bytes, no leading '/', no CR/LF/NUL, no '..' segment).
pub fn is_valid_object_key(key: str) -> bool {
    let n = str_len(key)
    if n == 0 || n > 1024 || has_crlf(key) {
        return false
    }
    if str_starts_with(key, "/") {
        return false
    }
    if str_eq(key, "..") || str_starts_with(key, "../") || str_ends_with(key, "/..") || str_contains(key, "/../") {
        return false
    }
    return true
}

// Validates an AWS SigV4 timestamp in exact `YYYYMMDDTHHMMSSZ` format (16 chars).
pub fn is_valid_amz_date(amz_date: str) -> bool {
    if str_len(amz_date) != 16 {
        return false
    }
    if !str_eq(str_slice(amz_date, 8, 9), "T") || !str_eq(str_slice(amz_date, 15, 16), "Z") {
        return false
    }
    let mut i = 0
    while i < 8 {
        if !is_digit(str_slice(amz_date, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    let mut j = 9
    while j < 15 {
        if !is_digit(str_slice(amz_date, j, j + 1)) {
            return false
        }
        j = j + 1
    }
    return true
}

// AWS SigV4 presigned URL expiry must be between 1 second and 7 days (604800s).
pub fn is_valid_expires(expires_sec: i64) -> bool {
    return expires_sec >= 1 && expires_sec <= 604800
}

fn pct_encode_char(ch: str) -> str {
    if str_eq(ch, " ") { return "%20" }
    if str_eq(ch, "/") { return "%2F" }
    if str_eq(ch, ":") { return "%3A" }
    if str_eq(ch, "+") { return "%2B" }
    if str_eq(ch, "=") { return "%3D" }
    if str_eq(ch, "&") { return "%26" }
    if str_eq(ch, "?") { return "%3F" }
    if str_eq(ch, "#") { return "%23" }
    if str_eq(ch, "%") { return "%25" }
    if str_eq(ch, "@") { return "%40" }
    if str_eq(ch, "!") { return "%21" }
    if str_eq(ch, "$") { return "%24" }
    if str_eq(ch, "'") { return "%27" }
    if str_eq(ch, "(") { return "%28" }
    if str_eq(ch, ")") { return "%29" }
    if str_eq(ch, "*") { return "%2A" }
    if str_eq(ch, ",") { return "%2C" }
    if str_eq(ch, ";") { return "%3B" }
    if str_eq(ch, "[") { return "%5B" }
    if str_eq(ch, "]") { return "%5D" }
    return ch
}

// RFC 3986 percent-encoding for AWS SigV4 URI paths and query components.
pub fn encode_uri_component(s: str, encode_slash: bool) -> str {
    let n = str_len(s)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if is_unreserved_uri_char(ch) {
            out = str_concat(out, ch)
        } else if !encode_slash && str_eq(ch, "/") {
            out = str_concat(out, "/")
        } else {
            out = str_concat(out, pct_encode_char(ch))
        }
        i = i + 1
    }
    return out
}

pub fn encode_uri_path(path: str) -> str {
    if str_len(path) == 0 {
        return "/"
    }
    let encoded = encode_uri_component(path, false)
    if str_starts_with(encoded, "/") {
        return encoded
    }
    return str_concat("/", encoded)
}

// Builds `<YYYYMMDD>/<region>/<service>/aws4_request`.
pub fn build_credential_scope(amz_date: str, region: str, service: str) -> res[str, str] {
    if !is_valid_amz_date(amz_date) {
        return Err("invalid amz_date: expected YYYYMMDDTHHMMSSZ")
    }
    if str_len(region) == 0 || has_crlf(region) || str_contains(region, "/") {
        return Err("invalid AWS region")
    }
    if str_len(service) == 0 || has_crlf(service) || str_contains(service, "/") {
        return Err("invalid AWS service")
    }
    let date_stamp = str_slice(amz_date, 0, 8)
    let p1 = str_concat(date_stamp, str_concat("/", region))
    let p2 = str_concat(p1, str_concat("/", service))
    return Ok(str_concat(p2, "/aws4_request"))
}

// Builds an AWS SigV4 CanonicalRequest block.
pub fn build_canonical_request(
    method: str,
    uri_path: str,
    canonical_query: str,
    canonical_headers: str,
    signed_headers: str,
    payload_hash_hex: str,
) -> res[str, str] {
    if str_len(method) == 0 || has_crlf(method) || str_contains(method, " ") {
        return Err("invalid HTTP method")
    }
    if has_crlf(uri_path) || has_crlf(canonical_query) || has_crlf(signed_headers) {
        return Err("CRLF injection detected in canonical request")
    }
    if str_len(signed_headers) == 0 {
        return Err("signed_headers cannot be empty")
    }
    if !str_eq(payload_hash_hex, unsigned_payload_token()) && !is_valid_hex64(payload_hash_hex) {
        return Err("invalid payload hash: expected 64-char lowercase hex or UNSIGNED-PAYLOAD")
    }
    let norm_path = encode_uri_path(uri_path)
    let mut out = str_concat(method, "\n")
    out = str_concat(out, str_concat(norm_path, "\n"))
    out = str_concat(out, str_concat(canonical_query, "\n"))
    out = str_concat(out, str_concat(canonical_headers, "\n"))
    out = str_concat(out, str_concat(signed_headers, "\n"))
    out = str_concat(out, payload_hash_hex)
    return Ok(out)
}

// Builds the AWS SigV4 StringToSign.
pub fn build_string_to_sign(
    amz_date: str,
    credential_scope: str,
    canonical_request_sha256_hex: str,
) -> res[str, str] {
    if !is_valid_amz_date(amz_date) {
        return Err("invalid amz_date")
    }
    if str_len(credential_scope) == 0 || has_crlf(credential_scope) {
        return Err("invalid credential_scope")
    }
    if !is_valid_hex64(canonical_request_sha256_hex) {
        return Err("invalid canonical request SHA-256 hex")
    }
    let mut out = "AWS4-HMAC-SHA256\n"
    out = str_concat(out, str_concat(amz_date, "\n"))
    out = str_concat(out, str_concat(credential_scope, "\n"))
    out = str_concat(out, canonical_request_sha256_hex)
    return Ok(out)
}

// Formats the SigV4 `Authorization` HTTP header value.
pub fn build_authorization_header(
    access_key: str,
    credential_scope: str,
    signed_headers: str,
    signature_hex: str,
) -> res[str, str] {
    if str_len(access_key) == 0 || has_crlf(access_key) || str_contains(access_key, "/") {
        return Err("invalid access_key")
    }
    if str_len(credential_scope) == 0 || has_crlf(credential_scope) {
        return Err("invalid credential_scope")
    }
    if str_len(signed_headers) == 0 || has_crlf(signed_headers) {
        return Err("invalid signed_headers")
    }
    if !is_valid_hex64(signature_hex) {
        return Err("invalid SigV4 signature hex")
    }
    let mut out = "AWS4-HMAC-SHA256 Credential="
    out = str_concat(out, access_key)
    out = str_concat(out, "/")
    out = str_concat(out, credential_scope)
    out = str_concat(out, ", SignedHeaders=")
    out = str_concat(out, signed_headers)
    out = str_concat(out, ", Signature=")
    out = str_concat(out, signature_hex)
    return Ok(out)
}

// Builds the canonical sorted SigV4 presigned query string (prior to appending X-Amz-Signature).
pub fn build_presigned_query(
    access_key: str,
    region: str,
    service: str,
    amz_date: str,
    expires_sec: i64,
    signed_headers: str,
    security_token: str,
) -> res[str, str] {
    if str_len(access_key) == 0 || has_crlf(access_key) || str_contains(access_key, "/") {
        return Err("invalid access_key")
    }
    if !is_valid_expires(expires_sec) {
        return Err("expires_sec must be between 1 and 604800")
    }
    if str_len(signed_headers) == 0 || has_crlf(signed_headers) {
        return Err("invalid signed_headers")
    }
    if has_crlf(security_token) {
        return Err("invalid security_token")
    }
    match build_credential_scope(amz_date, region, service) {
        Err(e) => { return Err(e) }
        Ok(cred_scope) => {
            let cred_raw = str_concat(access_key, str_concat("/", cred_scope))
            let cred_enc = encode_uri_component(cred_raw, true)
            let sh_enc = encode_uri_component(signed_headers, true)
            let mut q = "X-Amz-Algorithm=AWS4-HMAC-SHA256"
            q = str_concat(q, str_concat("&X-Amz-Credential=", cred_enc))
            q = str_concat(q, str_concat("&X-Amz-Date=", amz_date))
            q = str_concat(q, str_concat("&X-Amz-Expires=", i64_to_str(expires_sec)))
            if str_len(security_token) > 0 {
                q = str_concat(q, str_concat("&X-Amz-Security-Token=", encode_uri_component(security_token, true)))
            }
            q = str_concat(q, str_concat("&X-Amz-SignedHeaders=", sh_enc))
            return Ok(q)
        }
    }
}

// Builds a complete path-style S3 / R2 / MinIO presigned URL.
pub fn build_presigned_url(
    scheme: str,
    host: str,
    bucket: str,
    key: str,
    presigned_query: str,
    signature_hex: str,
) -> res[str, str] {
    if !str_eq(scheme, "https") && !str_eq(scheme, "http") {
        return Err("scheme must be https or http")
    }
    if str_len(host) == 0 || has_crlf(host) || str_contains(host, "/") || str_contains(host, " ") {
        return Err("invalid host")
    }
    if !is_valid_bucket_name(bucket) {
        return Err("invalid bucket name")
    }
    if !is_valid_object_key(key) {
        return Err("invalid object key")
    }
    if str_len(presigned_query) == 0 || has_crlf(presigned_query) {
        return Err("invalid presigned_query")
    }
    if !is_valid_hex64(signature_hex) {
        return Err("invalid SigV4 signature hex")
    }
    let path = encode_uri_path(str_concat(bucket, str_concat("/", key)))
    let mut url = str_concat(scheme, str_concat("://", host))
    url = str_concat(url, path)
    url = str_concat(url, "?")
    url = str_concat(url, presigned_query)
    url = str_concat(url, "&X-Amz-Signature=")
    url = str_concat(url, signature_hex)
    return Ok(url)
}
