mod jwt_policy

// Zero-capability (`allow = []`) strict JWT header, token syntax, and claims
// policy validator. Performs pure policy checks only (no cryptographic signing
// or signature verification).

// Parsed JWT header fields used for algorithm and metadata policy checks.
pub struct JwtHeader {
    alg: str,
    typ: str,
    kid: str,
}

// Parsed JWT claims used for strict policy evaluation.
pub struct JwtClaims {
    iss: str,
    aud: str,
    sub: str,
    jti: str,
    exp: i64,
    nbf: i64,
    iat: i64,
    has_exp: bool,
    has_nbf: bool,
    has_iat: bool,
}

// Policy governing strict JWT syntax, algorithm, issuer/audience, temporal,
// and token-ID validation.
pub struct JwtPolicy {
    allowed_algs: vec[str],
    expected_key_alg: str,
    allowed_iss: vec[str],
    allowed_aud: vec[str],
    clock_skew_secs: i64,
    max_clock_skew_secs: i64,
    max_ttl_secs: i64,
    require_nbf: bool,
    require_iat: bool,
    require_jti: bool,
    max_token_len: i64,
    jti_min_len: i64,
    jti_max_len: i64,
}

// Result of a JWT policy validation check.
pub struct ValidationResult {
    ok: bool,
    err: str,
}

fn validation_ok() -> ValidationResult
    uses []
{
    return ValidationResult { ok: true, err: "" }
}

fn validation_err(code: str) -> ValidationResult
    uses []
{
    return ValidationResult { ok: false, err: code }
}

// ── Constructors ──────────────────────────────────────────────────────────────

// Creates a new JwtPolicy with explicit bounds for every check.
pub fn policy_new(
    allowed_algs: vec[str],
    expected_key_alg: str,
    allowed_iss: vec[str],
    allowed_aud: vec[str],
    clock_skew_secs: i64,
    max_clock_skew_secs: i64,
    max_ttl_secs: i64,
    require_nbf: bool,
    require_iat: bool,
    require_jti: bool,
    max_token_len: i64,
    jti_min_len: i64,
    jti_max_len: i64,
) -> JwtPolicy
    uses []
{
    return JwtPolicy {
        allowed_algs: allowed_algs,
        expected_key_alg: expected_key_alg,
        allowed_iss: allowed_iss,
        allowed_aud: allowed_aud,
        clock_skew_secs: clock_skew_secs,
        max_clock_skew_secs: max_clock_skew_secs,
        max_ttl_secs: max_ttl_secs,
        require_nbf: require_nbf,
        require_iat: require_iat,
        require_jti: require_jti,
        max_token_len: max_token_len,
        jti_min_len: jti_min_len,
        jti_max_len: jti_max_len,
    }
}

// Creates a strict default JwtPolicy (max clock skew 300s, max TTL 3600s,
// max token length 8192 bytes, require nbf/iat/jti, jti length 8..=128).
pub fn policy_strict(
    allowed_algs: vec[str],
    expected_key_alg: str,
    allowed_iss: vec[str],
    allowed_aud: vec[str],
) -> JwtPolicy
    uses []
{
    return policy_new(
        allowed_algs,
        expected_key_alg,
        allowed_iss,
        allowed_aud,
        30,
        300,
        3600,
        true,
        true,
        true,
        8192,
        8,
        128,
    )
}

// Returns an empty fail-closed JwtHeader.
pub fn header_empty() -> JwtHeader
    uses []
{
    return JwtHeader { alg: "", typ: "", kid: "" }
}

// Returns an empty fail-closed JwtClaims record.
pub fn claims_empty() -> JwtClaims
    uses []
{
    return JwtClaims {
        iss: "",
        aud: "",
        sub: "",
        jti: "",
        exp: 0,
        nbf: 0,
        iat: 0,
        has_exp: false,
        has_nbf: false,
        has_iat: false,
    }
}

// ── Character & injection guards ──────────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn char_eq_ci(ch: str, lower: str, upper: str) -> bool
    uses []
{
    return str_eq(ch, lower) || str_eq(ch, upper)
}

fn is_ascii_digit(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("0123456789", ch)
}

fn is_ascii_lower(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("abcdefghijklmnopqrstuvwxyz", ch)
}

fn is_ascii_upper(ch: str) -> bool
    uses []
{
    return str_len(ch) == 1 && str_contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", ch)
}

fn is_ascii_alnum(ch: str) -> bool
    uses []
{
    return is_ascii_lower(ch) || is_ascii_upper(ch) || is_ascii_digit(ch)
}

fn is_base64url_char(ch: str) -> bool
    uses []
{
    return is_ascii_alnum(ch) || str_eq(ch, "-") || str_eq(ch, "_")
}

fn is_jti_char(ch: str) -> bool
    uses []
{
    return is_ascii_alnum(ch) || str_eq(ch, "-") || str_eq(ch, "_") || str_eq(ch, ".")
}

fn is_base64url_segment(seg: str) -> bool
    uses []
{
    let n = str_len(seg)
    if n == 0 {
        return false
    }
    let mut i = 0
    while i < n {
        if !is_base64url_char(str_slice(seg, i, i + 1)) {
            return false
        }
        i = i + 1
    }
    return true
}

// ── Algorithm policy & confusion guards ───────────────────────────────────────

// Returns true if `alg` is empty (after trimming) or any case-insensitive
// variant of "none" (e.g. "none", "NONE", "None", "nOnE").
pub fn is_alg_none_or_missing(alg: str) -> bool
    uses []
{
    let trimmed = str_trim(alg)
    let n = str_len(trimmed)
    if n == 0 {
        return true
    }
    if n == 4 {
        let is_none = char_eq_ci(str_slice(trimmed, 0, 1), "n", "N")
            && char_eq_ci(str_slice(trimmed, 1, 2), "o", "O")
            && char_eq_ci(str_slice(trimmed, 2, 3), "n", "N")
            && char_eq_ci(str_slice(trimmed, 3, 4), "e", "E")
        if is_none {
            return true
        }
    }
    return false
}

// Classifies standard JWS signing algorithms into key families to help detect
// algorithm-confusion mismatches (e.g. HMAC vs RSA/ECDSA/EdDSA).
pub fn alg_family(alg: str) -> str
    uses []
{
    if str_eq(alg, "HS256") || str_eq(alg, "HS384") || str_eq(alg, "HS512") {
        return "hmac"
    }
    if str_eq(alg, "RS256") || str_eq(alg, "RS384") || str_eq(alg, "RS512") {
        return "rsa"
    }
    if str_eq(alg, "PS256") || str_eq(alg, "PS384") || str_eq(alg, "PS512") {
        return "rsa_pss"
    }
    if str_eq(alg, "ES256") || str_eq(alg, "ES384") || str_eq(alg, "ES512") {
        return "ecdsa"
    }
    if str_eq(alg, "EdDSA") {
        return "eddsa"
    }
    return "unknown"
}

// Returns true if `alg` is non-empty, free of CRLF, not "none"
// (case-insensitive), and matches an entry in `allowed_algs` exactly.
pub fn is_alg_allowed(alg: str, allowed_algs: vec[str]) -> bool
    uses []
{
    if has_crlf(alg) || is_alg_none_or_missing(alg) {
        return false
    }
    if allowed_algs.len() == 0 {
        return false
    }
    let mut i = 0
    while i < allowed_algs.len() {
        let candidate = allowed_algs[i]
        if !has_crlf(candidate) && !is_alg_none_or_missing(candidate) && str_eq(alg, candidate) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates the token header algorithm against `allowed_algs` and optionally
// against the key's expected algorithm (`expected_key_alg`) to prevent
// algorithm-confusion attacks (e.g. HS256 token verified with an RS256 key).
pub fn validate_alg(alg: str, expected_key_alg: str, allowed_algs: vec[str]) -> ValidationResult
    uses []
{
    if has_crlf(alg) || has_crlf(expected_key_alg) {
        return validation_err("crlf_detected")
    }
    if is_alg_none_or_missing(alg) {
        return validation_err("alg_none_or_missing")
    }
    if allowed_algs.len() == 0 {
        return validation_err("empty_allowed_algs")
    }
    if !is_alg_allowed(alg, allowed_algs) {
        return validation_err("alg_not_allowed")
    }
    if str_len(expected_key_alg) > 0 {
        if is_alg_none_or_missing(expected_key_alg) {
            return validation_err("key_alg_none")
        }
        if !str_eq(alg, expected_key_alg) {
            return validation_err("alg_confusion_mismatch")
        }
    }
    return validation_ok()
}

// ── Exact allowlist matching (iss / aud) ──────────────────────────────────────

fn vec_contains_exact_non_empty(items: vec[str], target: str) -> bool
    uses []
{
    if str_len(target) == 0 || has_crlf(target) {
        return false
    }
    let mut i = 0
    while i < items.len() {
        let candidate = items[i]
        if str_len(candidate) > 0 && !has_crlf(candidate) && str_eq(candidate, target) {
            return true
        }
        i = i + 1
    }
    return false
}

// Validates `iss` and `aud` against exact non-empty allowlists.
pub fn validate_iss_aud(
    iss: str,
    aud: str,
    allowed_iss: vec[str],
    allowed_aud: vec[str],
) -> ValidationResult
    uses []
{
    if has_crlf(iss) || has_crlf(aud) {
        return validation_err("crlf_detected")
    }
    if allowed_iss.len() == 0 {
        return validation_err("empty_allowed_iss")
    }
    if str_len(iss) == 0 {
        return validation_err("missing_iss")
    }
    if !vec_contains_exact_non_empty(allowed_iss, iss) {
        return validation_err("iss_not_allowed")
    }
    if allowed_aud.len() == 0 {
        return validation_err("empty_allowed_aud")
    }
    if str_len(aud) == 0 {
        return validation_err("missing_aud")
    }
    if !vec_contains_exact_non_empty(allowed_aud, aud) {
        return validation_err("aud_not_allowed")
    }
    return validation_ok()
}

// ── Token syntax & length validation ──────────────────────────────────────────

// Validates that `token` is non-empty, free of CRLF, at most `max_len` bytes,
// and consists of exactly 3 non-empty unpadded base64url segments separated
// by single '.' characters (header.payload.signature).
pub fn validate_token_syntax(token: str, max_len: i64) -> ValidationResult
    uses []
{
    if max_len <= 0 {
        return validation_err("invalid_max_token_len")
    }
    if has_crlf(token) {
        return validation_err("crlf_detected")
    }
    let n = str_len(token)
    if n == 0 {
        return validation_err("empty_token")
    }
    if n > max_len {
        return validation_err("token_too_long")
    }
    let mut dot1 = -1
    let mut dot2 = -1
    let mut dots = 0
    let mut i = 0
    while i < n {
        let ch = str_slice(token, i, i + 1)
        if str_eq(ch, ".") {
            dots = dots + 1
            if dots == 1 {
                dot1 = i
            } else if dots == 2 {
                dot2 = i
            } else {
                return validation_err("invalid_segment_count")
            }
        }
        i = i + 1
    }
    if dots != 2 {
        return validation_err("invalid_segment_count")
    }
    let header_seg = str_slice(token, 0, dot1)
    let payload_seg = str_slice(token, dot1 + 1, dot2)
    let sig_seg = str_slice(token, dot2 + 1, n)
    if str_len(header_seg) == 0 {
        return validation_err("empty_header_segment")
    }
    if str_len(payload_seg) == 0 {
        return validation_err("empty_payload_segment")
    }
    if str_len(sig_seg) == 0 {
        return validation_err("empty_signature_segment")
    }
    if !is_base64url_segment(header_seg) {
        return validation_err("invalid_base64url")
    }
    if !is_base64url_segment(payload_seg) {
        return validation_err("invalid_base64url")
    }
    if !is_base64url_segment(sig_seg) {
        return validation_err("invalid_base64url")
    }
    return validation_ok()
}

// ── jti format validation ─────────────────────────────────────────────────────

// Validates the `jti` (JWT ID) claim format. Allows ASCII alphanumeric plus
// `-`, `_`, and `.` within [min_len, max_len], and rejects CRLF.
pub fn validate_jti(jti: str, require_jti: bool, min_len: i64, max_len: i64) -> ValidationResult
    uses []
{
    if has_crlf(jti) {
        return validation_err("crlf_detected")
    }
    if min_len < 1 || max_len < min_len {
        return validation_err("invalid_jti_bounds")
    }
    let n = str_len(jti)
    if n == 0 {
        if require_jti {
            return validation_err("missing_jti")
        }
        return validation_ok()
    }
    if n < min_len {
        return validation_err("jti_too_short")
    }
    if n > max_len {
        return validation_err("jti_too_long")
    }
    let mut i = 0
    while i < n {
        if !is_jti_char(str_slice(jti, i, i + 1)) {
            return validation_err("invalid_jti_format")
        }
        i = i + 1
    }
    return validation_ok()
}

// ── Temporal validation (exp / nbf / iat + skew + max TTL) ────────────────────

// Validates `exp`, `nbf`, and `iat` at Unix timestamp `now` (seconds) with
// bounded clock-skew leeway and maximum token TTL enforcement.
pub fn validate_temporal(
    claims: JwtClaims,
    clock_skew_secs: i64,
    max_clock_skew_secs: i64,
    max_ttl_secs: i64,
    require_nbf: bool,
    require_iat: bool,
    now: i64,
) -> ValidationResult
    uses []
{
    if max_clock_skew_secs < 0 {
        return validation_err("invalid_max_clock_skew")
    }
    if clock_skew_secs < 0 || clock_skew_secs > max_clock_skew_secs {
        return validation_err("invalid_clock_skew")
    }
    if max_ttl_secs <= 0 {
        return validation_err("invalid_max_ttl")
    }
    if now < 0 {
        return validation_err("invalid_now")
    }
    if !claims.has_exp || claims.exp <= 0 {
        return validation_err("missing_or_invalid_exp")
    }
    if !(claims.exp > now - clock_skew_secs) {
        return validation_err("token_expired")
    }
    if require_nbf && !claims.has_nbf {
        return validation_err("missing_nbf")
    }
    if claims.has_nbf {
        if claims.nbf < 0 {
            return validation_err("invalid_nbf")
        }
        if !(claims.nbf <= now + clock_skew_secs) {
            return validation_err("token_not_yet_valid")
        }
        if !(claims.exp > claims.nbf) {
            return validation_err("exp_not_after_nbf")
        }
    }
    if require_iat && !claims.has_iat {
        return validation_err("missing_iat")
    }
    if claims.has_iat {
        if claims.iat < 0 {
            return validation_err("invalid_iat")
        }
        if !(claims.iat <= now + clock_skew_secs) {
            return validation_err("iat_in_future")
        }
        if !(claims.exp > claims.iat) {
            return validation_err("exp_not_after_iat")
        }
        if claims.exp - claims.iat > max_ttl_secs {
            return validation_err("ttl_exceeds_max")
        }
    } else if claims.has_nbf {
        if claims.exp - claims.nbf > max_ttl_secs {
            return validation_err("ttl_exceeds_max")
        }
    }
    return validation_ok()
}

// ── Full policy validation ────────────────────────────────────────────────────

// Runs all strict JWT policy checks in order:
// 1. CRLF guard across header and claim string fields
// 2. Token length cap & 3-segment unpadded base64url syntax
// 3. Algorithm allowlist & confusion guard (no `none`, no empty, key alg match)
// 4. Exact `iss` and `aud` allowlist matching
// 5. Temporal checks (`exp`, `nbf`, `iat`, bounded clock skew, max TTL)
// 6. `jti` format check
pub fn validate_jwt_policy(
    token: str,
    header: JwtHeader,
    claims: JwtClaims,
    policy: JwtPolicy,
    now: i64,
) -> ValidationResult
    uses []
{
    if has_crlf(token)
        || has_crlf(header.alg)
        || has_crlf(header.typ)
        || has_crlf(header.kid)
        || has_crlf(claims.iss)
        || has_crlf(claims.aud)
        || has_crlf(claims.sub)
        || has_crlf(claims.jti)
    {
        return validation_err("crlf_detected")
    }
    let syntax_res = validate_token_syntax(token, policy.max_token_len)
    if !syntax_res.ok {
        return syntax_res
    }
    let alg_res = validate_alg(header.alg, policy.expected_key_alg, policy.allowed_algs)
    if !alg_res.ok {
        return alg_res
    }
    let iss_aud_res = validate_iss_aud(claims.iss, claims.aud, policy.allowed_iss, policy.allowed_aud)
    if !iss_aud_res.ok {
        return iss_aud_res
    }
    let temp_res = validate_temporal(
        claims,
        policy.clock_skew_secs,
        policy.max_clock_skew_secs,
        policy.max_ttl_secs,
        policy.require_nbf,
        policy.require_iat,
        now,
    )
    if !temp_res.ok {
        return temp_res
    }
    let jti_res = validate_jti(claims.jti, policy.require_jti, policy.jti_min_len, policy.jti_max_len)
    if !jti_res.ok {
        return jti_res
    }
    return validation_ok()
}

// Convenience predicate returning true iff `validate_jwt_policy` succeeds.
pub fn is_jwt_policy_valid(
    token: str,
    header: JwtHeader,
    claims: JwtClaims,
    policy: JwtPolicy,
    now: i64,
) -> bool
    uses []
{
    return validate_jwt_policy(token, header, claims, policy, now).ok
}
