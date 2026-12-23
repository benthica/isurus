mod test_auth_claims

import lib

fn default_policy() -> ClaimPolicy {
    let mut algs: vec[str] = []
    algs.push("RS256")
    algs.push("EdDSA")
    return policy_new("https://auth.example.com", "api://orders", algs, 30, true)
}

fn valid_claims() -> Claims {
    let mut scopes: vec[str] = []
    scopes.push("orders:read")
    scopes.push("orders:write")
    let mut roles: vec[str] = []
    roles.push("viewer")
    roles.push("operator")
    return Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "user-123",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: scopes,
        roles: roles,
    }
}

pub fn test_valid_claims_happy_path() -> bool {
    let p = default_policy()
    let c = valid_claims()
    let res = validate_claims(c, p, 1500)
    return res.ok && str_eq(res.err, "") && is_claims_valid(c, p, 1500)
}

pub fn test_exp_boundary_with_leeway() -> bool {
    let p = default_policy() // leeway = 30
    let c = valid_claims()   // exp = 2000
    // Strict inequality: exp > now - leeway
    // At now = 2029: 2000 > 1999 => ok
    // At now = 2030: 2000 > 2000 => false (expired)
    let r_ok = validate_claims(c, p, 2029)
    let r_eq = validate_claims(c, p, 2030)
    let r_after = validate_claims(c, p, 2031)
    return r_ok.ok
        && !r_eq.ok && str_eq(r_eq.err, "token_expired")
        && !r_after.ok && str_eq(r_after.err, "token_expired")
}

pub fn test_nbf_boundary_with_leeway() -> bool {
    let p = default_policy() // leeway = 30
    let c = valid_claims()   // nbf = 1000
    // Inclusive inequality: nbf <= now + leeway
    // At now = 970: 1000 <= 1000 => ok
    // At now = 969: 1000 <= 999  => false (not yet valid)
    let r_ok = validate_claims(c, p, 970)
    let r_early = validate_claims(c, p, 969)
    return r_ok.ok
        && !r_early.ok && str_eq(r_early.err, "token_not_yet_valid")
}

pub fn test_missing_or_invalid_exp_and_nbf() -> bool {
    let p = default_policy()
    let c_no_exp = Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 0,
        nbf: 1000,
        iat: 1000,
        has_exp: false,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let c_zero_exp = Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 0,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let c_no_nbf = Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: 0,
        iat: 1000,
        has_exp: true,
        has_nbf: false,
        scopes: [],
        roles: [],
    }
    let c_neg_nbf = Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: -1,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let p_opt_nbf = policy_new("https://auth.example.com", "api://orders", ["RS256"], 30, false)
    let r1 = validate_claims(c_no_exp, p, 1500)
    let r2 = validate_claims(c_zero_exp, p, 1500)
    let r3 = validate_claims(c_no_nbf, p, 1500)
    let r4 = validate_claims(c_neg_nbf, p, 1500)
    let r5 = validate_claims(c_no_nbf, p_opt_nbf, 1500)
    return !r1.ok && str_eq(r1.err, "missing_or_invalid_exp")
        && !r2.ok && str_eq(r2.err, "missing_or_invalid_exp")
        && !r3.ok && str_eq(r3.err, "missing_nbf")
        && !r4.ok && str_eq(r4.err, "invalid_nbf")
        && r5.ok
}

pub fn test_alg_none_and_disallowed_fail_closed() -> bool {
    let p = default_policy()
    let c_none = Claims {
        alg: "none",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let c_none_upper = Claims {
        alg: "NONE",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let c_none_mixed = Claims {
        alg: "nOnE",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let c_empty = claims_empty()
    let c_hs256 = Claims {
        alg: "HS256",
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let p_with_none = policy_new("https://auth.example.com", "api://orders", ["none"], 0, false)
    let p_empty_algs = policy_new("https://auth.example.com", "api://orders", [], 0, false)

    let r1 = validate_claims(c_none, p, 1500)
    let r2 = validate_claims(c_none_upper, p, 1500)
    let r3 = validate_claims(c_none_mixed, p, 1500)
    let r4 = validate_claims(c_empty, p, 1500)
    let r5 = validate_claims(c_hs256, p, 1500)
    let r6 = validate_claims(c_none, p_with_none, 1500)
    let r7 = validate_claims(valid_claims(), p_empty_algs, 1500)
    return !r1.ok && str_eq(r1.err, "alg_none_or_missing")
        && !r2.ok && str_eq(r2.err, "alg_none_or_missing")
        && !r3.ok && str_eq(r3.err, "alg_none_or_missing")
        && !r4.ok && str_eq(r4.err, "alg_none_or_missing")
        && !r5.ok && str_eq(r5.err, "alg_not_allowed")
        && !r6.ok && str_eq(r6.err, "alg_none_or_missing")
        && !r7.ok && str_eq(r7.err, "empty_allowed_algs")
        && !is_alg_allowed("none", ["none", "RS256"])
}

pub fn test_iss_and_aud_exact_match() -> bool {
    let p = default_policy()
    let c_bad_iss = Claims {
        alg: "RS256",
        iss: "https://auth.example.com/",
        aud: "api://orders",
        sub: "u",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let c_bad_aud = Claims {
        alg: "RS256",
        iss: "https://auth.example.com",
        aud: "api://orders-admin",
        sub: "u",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        scopes: [],
        roles: [],
    }
    let p_empty_iss = policy_new("", "api://orders", ["RS256"], 0, false)
    let p_empty_aud = policy_new("https://auth.example.com", "", ["RS256"], 0, false)
    let r1 = validate_claims(c_bad_iss, p, 1500)
    let r2 = validate_claims(c_bad_aud, p, 1500)
    let r3 = validate_claims(valid_claims(), p_empty_iss, 1500)
    let r4 = validate_claims(valid_claims(), p_empty_aud, 1500)
    return !r1.ok && str_eq(r1.err, "iss_mismatch")
        && !r2.ok && str_eq(r2.err, "aud_mismatch")
        && !r3.ok && str_eq(r3.err, "empty_expected_iss")
        && !r4.ok && str_eq(r4.err, "empty_expected_aud")
}

pub fn test_negative_leeway_and_now_rejected() -> bool {
    let c = valid_claims()
    let p_neg = policy_new("https://auth.example.com", "api://orders", ["RS256"], -1, true)
    let r1 = validate_claims(c, p_neg, 1500)
    let r2 = validate_claims(c, default_policy(), -10)
    return !r1.ok && str_eq(r1.err, "invalid_leeway")
        && !r2.ok && str_eq(r2.err, "invalid_now")
}

pub fn test_token_ct_eq() -> bool {
    let ok = token_ct_eq("sec_tok_123456", "sec_tok_123456")
    let diff_char = !token_ct_eq("sec_tok_123456", "sec_tok_123457")
    let diff_len = !token_ct_eq("sec_tok_123456", "sec_tok_12345")
    let empty_expected = !token_ct_eq("", "") && !token_ct_eq("", "abc")
    let empty_provided = !token_ct_eq("abc", "")
    return ok && diff_char && diff_len && empty_expected && empty_provided
}

pub fn test_rbac_scopes_and_roles() -> bool {
    let c = valid_claims()
    let single_ok = has_scope(c, "orders:read") && has_scope(c, "orders:write")
    let single_miss = !has_scope(c, "orders:delete") && !has_scope(c, "") && !has_scope(c, "orders")
    let all_ok = has_all_scopes(c, ["orders:read", "orders:write"])
    let all_empty = has_all_scopes(c, [])
    let all_miss = !has_all_scopes(c, ["orders:read", "admin"])
    let all_with_empty = !has_all_scopes(c, ["orders:read", ""])
    let role_single = has_role(c, "operator") && !has_role(c, "admin") && !has_role(c, "")
    let any_role_ok = has_any_role(c, ["admin", "operator"])
    let any_role_miss = !has_any_role(c, ["admin", "superuser"])
    let any_role_empty = !has_any_role(c, [])
    return single_ok && single_miss
        && all_ok && all_empty && all_miss && all_with_empty
        && role_single && any_role_ok && any_role_miss && any_role_empty
}
