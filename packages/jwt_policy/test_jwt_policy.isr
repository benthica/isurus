mod test_jwt_policy

import lib

fn sample_token() -> str {
    return "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
}

fn default_policy() -> JwtPolicy {
    let mut algs: vec[str] = []
    algs.push("RS256")
    algs.push("EdDSA")
    let mut issuers: vec[str] = []
    issuers.push("https://auth.example.com")
    issuers.push("https://auth2.example.com")
    let mut audiences: vec[str] = []
    audiences.push("api://orders")
    audiences.push("api://billing")
    return policy_strict(algs, "RS256", issuers, audiences)
}

fn valid_header() -> JwtHeader {
    return JwtHeader { alg: "RS256", typ: "JWT", kid: "key-2026-01" }
}

fn valid_claims() -> JwtClaims {
    return JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "user-123",
        jti: "tok_2026-12-23.abc123",
        exp: 2000,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        has_iat: true,
    }
}

pub fn test_happy_path_valid_jwt_policy() -> bool {
    let res = validate_jwt_policy(sample_token(), valid_header(), valid_claims(), default_policy(), 1500)
    return res.ok
        && str_eq(res.err, "")
        && is_jwt_policy_valid(sample_token(), valid_header(), valid_claims(), default_policy(), 1500)
}

pub fn test_alg_none_case_variants_and_empty_rejected() -> bool {
    let p = default_policy()
    let r_none = validate_alg("none", "", ["RS256"])
    let r_upper = validate_alg("NONE", "", ["RS256"])
    let r_mixed = validate_alg("nOnE", "", ["RS256"])
    let r_spaced = validate_alg("  NoNe  ", "", ["RS256"])
    let r_empty = validate_alg("", "", ["RS256"])
    let r_ws = validate_alg("   ", "", ["RS256"])
    let r_in_allow = validate_alg("none", "", ["none", "RS256"])
    let r_empty_allow = validate_alg("RS256", "", [])
    let r_full_none = validate_jwt_policy(
        sample_token(),
        JwtHeader { alg: "NONE", typ: "JWT", kid: "k1" },
        valid_claims(),
        p,
        1500,
    )
    return !r_none.ok && str_eq(r_none.err, "alg_none_or_missing")
        && !r_upper.ok && str_eq(r_upper.err, "alg_none_or_missing")
        && !r_mixed.ok && str_eq(r_mixed.err, "alg_none_or_missing")
        && !r_spaced.ok && str_eq(r_spaced.err, "alg_none_or_missing")
        && !r_empty.ok && str_eq(r_empty.err, "alg_none_or_missing")
        && !r_ws.ok && str_eq(r_ws.err, "alg_none_or_missing")
        && !r_in_allow.ok && str_eq(r_in_allow.err, "alg_none_or_missing")
        && !r_empty_allow.ok && str_eq(r_empty_allow.err, "empty_allowed_algs")
        && !r_full_none.ok && str_eq(r_full_none.err, "alg_none_or_missing")
        && !is_alg_allowed("none", ["none", "RS256"])
}

pub fn test_alg_confusion_and_family_checks() -> bool {
    let r_hs_on_rs = validate_alg("HS256", "RS256", ["HS256", "RS256"])
    let r_ed_on_rs = validate_alg("EdDSA", "RS256", ["EdDSA", "RS256"])
    let r_rs384_on_rs256 = validate_alg("RS384", "RS256", ["RS256", "RS384"])
    let r_key_none = validate_alg("RS256", "none", ["RS256"])
    let r_not_allowed = validate_alg("HS256", "", ["RS256", "EdDSA"])
    let r_ok = validate_alg("RS256", "RS256", ["RS256", "EdDSA"])
    let r_no_key_constraint = validate_alg("EdDSA", "", ["RS256", "EdDSA"])
    return !r_hs_on_rs.ok && str_eq(r_hs_on_rs.err, "alg_confusion_mismatch")
        && !r_ed_on_rs.ok && str_eq(r_ed_on_rs.err, "alg_confusion_mismatch")
        && !r_rs384_on_rs256.ok && str_eq(r_rs384_on_rs256.err, "alg_confusion_mismatch")
        && !r_key_none.ok && str_eq(r_key_none.err, "key_alg_none")
        && !r_not_allowed.ok && str_eq(r_not_allowed.err, "alg_not_allowed")
        && r_ok.ok
        && r_no_key_constraint.ok
        && str_eq(alg_family("HS256"), "hmac")
        && str_eq(alg_family("RS256"), "rsa")
        && str_eq(alg_family("PS256"), "rsa_pss")
        && str_eq(alg_family("ES256"), "ecdsa")
        && str_eq(alg_family("EdDSA"), "eddsa")
        && str_eq(alg_family("FOO"), "unknown")
}

pub fn test_iss_and_aud_exact_allowlist() -> bool {
    let p = default_policy()
    let r_ok_second = validate_iss_aud(
        "https://auth2.example.com",
        "api://billing",
        p.allowed_iss,
        p.allowed_aud,
    )
    let r_slash = validate_iss_aud(
        "https://auth.example.com/",
        "api://orders",
        p.allowed_iss,
        p.allowed_aud,
    )
    let r_aud_suffix = validate_iss_aud(
        "https://auth.example.com",
        "api://orders-admin",
        p.allowed_iss,
        p.allowed_aud,
    )
    let r_iss_case = validate_iss_aud(
        "https://AUTH.example.com",
        "api://orders",
        p.allowed_iss,
        p.allowed_aud,
    )
    let r_missing_iss = validate_iss_aud("", "api://orders", p.allowed_iss, p.allowed_aud)
    let r_missing_aud = validate_iss_aud("https://auth.example.com", "", p.allowed_iss, p.allowed_aud)
    let r_empty_iss_list = validate_iss_aud("https://auth.example.com", "api://orders", [], p.allowed_aud)
    let r_empty_aud_list = validate_iss_aud("https://auth.example.com", "api://orders", p.allowed_iss, [])
    let r_empty_entry = validate_iss_aud("", "api://orders", [""], p.allowed_aud)
    return r_ok_second.ok
        && !r_slash.ok && str_eq(r_slash.err, "iss_not_allowed")
        && !r_aud_suffix.ok && str_eq(r_aud_suffix.err, "aud_not_allowed")
        && !r_iss_case.ok && str_eq(r_iss_case.err, "iss_not_allowed")
        && !r_missing_iss.ok && str_eq(r_missing_iss.err, "missing_iss")
        && !r_missing_aud.ok && str_eq(r_missing_aud.err, "missing_aud")
        && !r_empty_iss_list.ok && str_eq(r_empty_iss_list.err, "empty_allowed_iss")
        && !r_empty_aud_list.ok && str_eq(r_empty_aud_list.err, "empty_allowed_aud")
        && !r_empty_entry.ok && str_eq(r_empty_entry.err, "missing_iss")
}

pub fn test_temporal_exp_nbf_iat_with_bounded_skew() -> bool {
    let c = valid_claims() // exp=2000, nbf=1000, iat=1000
    // skew=30, max_skew=300, max_ttl=3600
    let r_exp_ok = validate_temporal(c, 30, 300, 3600, true, true, 2029)
    let r_exp_eq = validate_temporal(c, 30, 300, 3600, true, true, 2030)
    let r_nbf_ok = validate_temporal(c, 30, 300, 3600, true, true, 970)
    let r_nbf_early = validate_temporal(c, 30, 300, 3600, true, true, 969)
    let r_skew_too_big = validate_temporal(c, 301, 300, 3600, true, true, 1500)
    let r_skew_neg = validate_temporal(c, -1, 300, 3600, true, true, 1500)
    let r_max_skew_neg = validate_temporal(c, 0, -5, 3600, true, true, 1500)
    let r_now_neg = validate_temporal(c, 30, 300, 3600, true, true, -1)
    let c_iat_future = JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        jti: "tok_12345678",
        exp: 2000,
        nbf: 1000,
        iat: 1531,
        has_exp: true,
        has_nbf: true,
        has_iat: true,
    }
    let r_iat_future = validate_temporal(c_iat_future, 30, 300, 3600, true, true, 1500)
    return r_exp_ok.ok
        && !r_exp_eq.ok && str_eq(r_exp_eq.err, "token_expired")
        && r_nbf_ok.ok
        && !r_nbf_early.ok && str_eq(r_nbf_early.err, "token_not_yet_valid")
        && !r_skew_too_big.ok && str_eq(r_skew_too_big.err, "invalid_clock_skew")
        && !r_skew_neg.ok && str_eq(r_skew_neg.err, "invalid_clock_skew")
        && !r_max_skew_neg.ok && str_eq(r_max_skew_neg.err, "invalid_max_clock_skew")
        && !r_now_neg.ok && str_eq(r_now_neg.err, "invalid_now")
        && !r_iat_future.ok && str_eq(r_iat_future.err, "iat_in_future")
}

pub fn test_temporal_max_ttl_and_missing_claims() -> bool {
    let c_ttl_ok = JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        jti: "tok_12345678",
        exp: 4600,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        has_iat: true,
    }
    let c_ttl_over = JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        jti: "tok_12345678",
        exp: 4601,
        nbf: 1000,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        has_iat: true,
    }
    let c_no_iat_ttl_over = JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        jti: "tok_12345678",
        exp: 4601,
        nbf: 1000,
        iat: 0,
        has_exp: true,
        has_nbf: true,
        has_iat: false,
    }
    let c_exp_le_nbf = JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        jti: "tok_12345678",
        exp: 1500,
        nbf: 1500,
        iat: 1000,
        has_exp: true,
        has_nbf: true,
        has_iat: true,
    }
    let c_no_exp = claims_empty()
    let c_no_nbf = JwtClaims {
        iss: "https://auth.example.com",
        aud: "api://orders",
        sub: "u",
        jti: "tok_12345678",
        exp: 2000,
        nbf: 0,
        iat: 1000,
        has_exp: true,
        has_nbf: false,
        has_iat: true,
    }
    let r_ok = validate_temporal(c_ttl_ok, 30, 300, 3600, true, true, 1500)
    let r_over = validate_temporal(c_ttl_over, 30, 300, 3600, true, true, 1500)
    let r_nbf_over = validate_temporal(c_no_iat_ttl_over, 30, 300, 3600, true, false, 1500)
    let r_bad_ttl = validate_temporal(c_ttl_ok, 30, 300, 0, true, true, 1500)
    let r_exp_le_nbf = validate_temporal(c_exp_le_nbf, 30, 300, 3600, true, true, 1490)
    let r_no_exp = validate_temporal(c_no_exp, 30, 300, 3600, true, true, 1500)
    let r_no_nbf = validate_temporal(c_no_nbf, 30, 300, 3600, true, true, 1500)
    let r_no_iat = validate_temporal(c_no_iat_ttl_over, 30, 300, 3600, true, true, 1500)
    return r_ok.ok
        && !r_over.ok && str_eq(r_over.err, "ttl_exceeds_max")
        && !r_nbf_over.ok && str_eq(r_nbf_over.err, "ttl_exceeds_max")
        && !r_bad_ttl.ok && str_eq(r_bad_ttl.err, "invalid_max_ttl")
        && !r_exp_le_nbf.ok && str_eq(r_exp_le_nbf.err, "exp_not_after_nbf")
        && !r_no_exp.ok && str_eq(r_no_exp.err, "missing_or_invalid_exp")
        && !r_no_nbf.ok && str_eq(r_no_nbf.err, "missing_nbf")
        && !r_no_iat.ok && str_eq(r_no_iat.err, "missing_iat")
}

pub fn test_token_syntax_length_and_base64url() -> bool {
    let tok = sample_token()
    let r_ok = validate_token_syntax(tok, 256)
    let r_empty = validate_token_syntax("", 256)
    let r_too_long = validate_token_syntax(tok, 10)
    let r_bad_max = validate_token_syntax(tok, 0)
    let r_two_seg = validate_token_syntax("abc.def", 256)
    let r_four_seg = validate_token_syntax("a.b.c.d", 256)
    let r_empty_hdr = validate_token_syntax(".def.ghi", 256)
    let r_empty_pay = validate_token_syntax("abc..ghi", 256)
    let r_empty_sig = validate_token_syntax("abc.def.", 256)
    let r_padding = validate_token_syntax("abc=.def.ghi", 256)
    let r_plus = validate_token_syntax("abc.d+ef.ghi", 256)
    let r_slash = validate_token_syntax("abc.def.g/hi", 256)
    let r_space = validate_token_syntax("abc.def.g hi", 256)
    let r_b64url_syms = validate_token_syntax("ab-c_0.de-f_1.gh-i_2", 256)
    return r_ok.ok
        && !r_empty.ok && str_eq(r_empty.err, "empty_token")
        && !r_too_long.ok && str_eq(r_too_long.err, "token_too_long")
        && !r_bad_max.ok && str_eq(r_bad_max.err, "invalid_max_token_len")
        && !r_two_seg.ok && str_eq(r_two_seg.err, "invalid_segment_count")
        && !r_four_seg.ok && str_eq(r_four_seg.err, "invalid_segment_count")
        && !r_empty_hdr.ok && str_eq(r_empty_hdr.err, "empty_header_segment")
        && !r_empty_pay.ok && str_eq(r_empty_pay.err, "empty_payload_segment")
        && !r_empty_sig.ok && str_eq(r_empty_sig.err, "empty_signature_segment")
        && !r_padding.ok && str_eq(r_padding.err, "invalid_base64url")
        && !r_plus.ok && str_eq(r_plus.err, "invalid_base64url")
        && !r_slash.ok && str_eq(r_slash.err, "invalid_base64url")
        && !r_space.ok && str_eq(r_space.err, "invalid_base64url")
        && r_b64url_syms.ok
}

pub fn test_jti_format_and_bounds() -> bool {
    let r_ok = validate_jti("tok_2026-12-23.abc", true, 8, 64)
    let r_opt_empty = validate_jti("", false, 8, 64)
    let r_req_empty = validate_jti("", true, 8, 64)
    let r_short = validate_jti("abc", true, 8, 64)
    let r_long = validate_jti("abcdefghijklm", true, 4, 8)
    let r_space = validate_jti("tok 123456", true, 4, 64)
    let r_slash = validate_jti("tok/123456", true, 4, 64)
    let r_semi = validate_jti("tok;123456", true, 4, 64)
    let r_bounds = validate_jti("tok_1234", true, 10, 5)
    return r_ok.ok
        && r_opt_empty.ok
        && !r_req_empty.ok && str_eq(r_req_empty.err, "missing_jti")
        && !r_short.ok && str_eq(r_short.err, "jti_too_short")
        && !r_long.ok && str_eq(r_long.err, "jti_too_long")
        && !r_space.ok && str_eq(r_space.err, "invalid_jti_format")
        && !r_slash.ok && str_eq(r_slash.err, "invalid_jti_format")
        && !r_semi.ok && str_eq(r_semi.err, "invalid_jti_format")
        && !r_bounds.ok && str_eq(r_bounds.err, "invalid_jti_bounds")
}

pub fn test_crlf_rejected_everywhere() -> bool {
    let p = default_policy()
    let r_tok = validate_jwt_policy("abc.def.ghi\r\n", valid_header(), valid_claims(), p, 1500)
    let r_alg = validate_jwt_policy(
        sample_token(),
        JwtHeader { alg: "RS256\n", typ: "JWT", kid: "k1" },
        valid_claims(),
        p,
        1500,
    )
    let r_kid = validate_jwt_policy(
        sample_token(),
        JwtHeader { alg: "RS256", typ: "JWT", kid: "k1\rX-Evil: 1" },
        valid_claims(),
        p,
        1500,
    )
    let r_iss = validate_jwt_policy(
        sample_token(),
        valid_header(),
        JwtClaims {
            iss: "https://auth.example.com\n",
            aud: "api://orders",
            sub: "u",
            jti: "tok_12345678",
            exp: 2000,
            nbf: 1000,
            iat: 1000,
            has_exp: true,
            has_nbf: true,
            has_iat: true,
        },
        p,
        1500,
    )
    let r_jti = validate_jti("tok_1234\r\n56", true, 8, 64)
    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("abc")
        && !r_tok.ok && str_eq(r_tok.err, "crlf_detected")
        && !r_alg.ok && str_eq(r_alg.err, "crlf_detected")
        && !r_kid.ok && str_eq(r_kid.err, "crlf_detected")
        && !r_iss.ok && str_eq(r_iss.err, "crlf_detected")
        && !r_jti.ok && str_eq(r_jti.err, "crlf_detected")
}
