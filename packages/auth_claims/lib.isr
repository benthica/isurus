mod auth_claims

// Parsed JWT claims used for policy evaluation.
pub struct Claims {
    alg: str,
    iss: str,
    aud: str,
    sub: str,
    exp: i64,
    nbf: i64,
    iat: i64,
    has_exp: bool,
    has_nbf: bool,
    scopes: vec[str],
    roles: vec[str],
}

// Validation policy governing strict JWT claim verification.
pub struct ClaimPolicy {
    expected_iss: str,
    expected_aud: str,
    allowed_algs: vec[str],
    leeway_secs: i64,
    require_nbf: bool,
}

// Result of a claim validation check.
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

// Creates a new ClaimPolicy with the specified issuer, audience, allowed
// signing algorithms, clock-skew leeway (seconds), and nbf requirement.
pub fn policy_new(
    expected_iss: str,
    expected_aud: str,
    allowed_algs: vec[str],
    leeway_secs: i64,
    require_nbf: bool,
) -> ClaimPolicy
    uses []
{
    return ClaimPolicy {
        expected_iss: expected_iss,
        expected_aud: expected_aud,
        allowed_algs: allowed_algs,
        leeway_secs: leeway_secs,
        require_nbf: require_nbf,
    }
}

// Returns an empty fail-closed Claims record.
pub fn claims_empty() -> Claims
    uses []
{
    let empty_scopes: vec[str] = []
    let empty_roles: vec[str] = []
    return Claims {
        alg: "",
        iss: "",
        aud: "",
        sub: "",
        exp: 0,
        nbf: 0,
        iat: 0,
        has_exp: false,
        has_nbf: false,
        scopes: empty_scopes,
        roles: empty_roles,
    }
}

// Case-insensitive single ASCII character equality helper.
fn char_eq_ci(ch: str, lower: str, upper: str) -> bool
    uses []
{
    return str_eq(ch, lower) || str_eq(ch, upper)
}

// Returns true if `alg` is empty or any case-insensitive variant of "none".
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

// Returns true if `alg` is non-empty, not "none" (case-insensitive), and
// matches an entry in `allowed_algs`.
pub fn is_alg_allowed(alg: str, allowed_algs: vec[str]) -> bool
    uses []
{
    if is_alg_none_or_missing(alg) {
        return false
    }
    if allowed_algs.len() == 0 {
        return false
    }
    let mut i = 0
    while i < allowed_algs.len() {
        let candidate = allowed_algs[i]
        if !is_alg_none_or_missing(candidate) && str_eq(alg, candidate) {
            return true
        }
        i = i + 1
    }
    return false
}

// Constant-time token/secret comparison backed by Isurus's built-in `ct_eq`
// intrinsic (`isurus_ct_eq_str`). Rejects empty `expected` secrets.
pub fn token_ct_eq(expected: str, provided: str) -> bool
    uses []
{
    let same = ct_eq(expected, provided)
    if str_len(expected) == 0 {
        return false
    }
    return same
}

// Validates a Claims record strictly against `policy` at timestamp `now`
// (Unix epoch seconds). Fails closed on missing/invalid fields, `alg == "none"`,
// empty policy expectations, expired tokens (`exp > now - leeway`), not-yet-valid
// tokens (`nbf <= now + leeway`), and exact `iss`/`aud` mismatches.
pub fn validate_claims(claims: Claims, policy: ClaimPolicy, now: i64) -> ValidationResult
    uses []
{
    if policy.leeway_secs < 0 {
        return validation_err("invalid_leeway")
    }
    if now < 0 {
        return validation_err("invalid_now")
    }
    if is_alg_none_or_missing(claims.alg) {
        return validation_err("alg_none_or_missing")
    }
    if policy.allowed_algs.len() == 0 {
        return validation_err("empty_allowed_algs")
    }
    if !is_alg_allowed(claims.alg, policy.allowed_algs) {
        return validation_err("alg_not_allowed")
    }
    if str_len(policy.expected_iss) == 0 {
        return validation_err("empty_expected_iss")
    }
    if !str_eq(claims.iss, policy.expected_iss) {
        return validation_err("iss_mismatch")
    }
    if str_len(policy.expected_aud) == 0 {
        return validation_err("empty_expected_aud")
    }
    if !str_eq(claims.aud, policy.expected_aud) {
        return validation_err("aud_mismatch")
    }
    if !claims.has_exp || claims.exp <= 0 {
        return validation_err("missing_or_invalid_exp")
    }
    if !(claims.exp > now - policy.leeway_secs) {
        return validation_err("token_expired")
    }
    if policy.require_nbf && !claims.has_nbf {
        return validation_err("missing_nbf")
    }
    if claims.has_nbf {
        if claims.nbf < 0 {
            return validation_err("invalid_nbf")
        }
        if !(claims.nbf <= now + policy.leeway_secs) {
            return validation_err("token_not_yet_valid")
        }
    }
    return validation_ok()
}

// Convenience predicate returning true iff `validate_claims` succeeds.
pub fn is_claims_valid(claims: Claims, policy: ClaimPolicy, now: i64) -> bool
    uses []
{
    return validate_claims(claims, policy, now).ok
}

fn vec_contains_exact(items: vec[str], target: str) -> bool
    uses []
{
    if str_len(target) == 0 {
        return false
    }
    let mut i = 0
    while i < items.len() {
        if str_eq(items[i], target) {
            return true
        }
        i = i + 1
    }
    return false
}

// Returns true if `claims.scopes` contains an exact match for `required_scope`.
// Rejects empty `required_scope`.
pub fn has_scope(claims: Claims, required_scope: str) -> bool
    uses []
{
    return vec_contains_exact(claims.scopes, required_scope)
}

// Returns true if `claims.scopes` contains every scope in `required_scopes`.
// Returns false if any required scope is empty or missing.
// Returns true when `required_scopes` is empty (no additional scopes required).
pub fn has_all_scopes(claims: Claims, required_scopes: vec[str]) -> bool
    uses []
{
    let mut i = 0
    while i < required_scopes.len() {
        if !has_scope(claims, required_scopes[i]) {
            return false
        }
        i = i + 1
    }
    return true
}

// Returns true if `claims.roles` contains an exact match for `required_role`.
// Rejects empty `required_role`.
pub fn has_role(claims: Claims, required_role: str) -> bool
    uses []
{
    return vec_contains_exact(claims.roles, required_role)
}

// Returns true if `claims.roles` contains at least one non-empty role listed
// in `allowed_roles`. Fails closed (returns false) when `allowed_roles` is empty.
pub fn has_any_role(claims: Claims, allowed_roles: vec[str]) -> bool
    uses []
{
    if allowed_roles.len() == 0 {
        return false
    }
    let mut i = 0
    while i < allowed_roles.len() {
        if has_role(claims, allowed_roles[i]) {
            return true
        }
        i = i + 1
    }
    return false
}
