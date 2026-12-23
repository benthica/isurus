mod test_http_basic_auth

import lib

// Reference base64 test vectors:
// - "Aladdin:open sesame"  -> "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
// - "alice:s3cr3t:with:colons" -> "YWxpY2U6czNjcjN0OndpdGg6Y29sb25z"
// - "user:pass" -> "dXNlcjpwYXNz"
// - "user:" -> "dXNlcjo="
// - ":pass" -> "OnBhc3M="
// - "userpass" -> "dXNlcnBhc3M="
// - "a:b" -> "YTpi"
// - "ab:c" -> "YWI6Yw=="
// - "a:bc" -> "YTpiYw=="
// - "user:p\r\nass" -> "dXNlcjpwDQphc3M="
// - "user:p\nass" -> "dXNlcjpwCmFzcw=="
// - "user:p\x00ass" -> "dXNlcjpwAGFzcw=="
// - "user:p\x7fass" -> "dXNlcjpwf2Fzcw=="

pub fn test_valid_rfc7617_and_case_insensitive_scheme() -> bool
    uses []
{
    let c_std = parse_basic_auth_header("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==", 1024)
    let c_lower = parse_basic_auth_header("basic dXNlcjpwYXNz", 1024)
    let c_upper = parse_basic_auth_header("BASIC dXNlcjpwYXNz", 1024)
    let c_mixed = parse_basic_auth_header("bAsIc dXNlcjpwYXNz", 1024)

    return c_std.ok
        && str_eq(c_std.username, "Aladdin")
        && str_eq(c_std.password, "open sesame")
        && c_lower.ok
        && str_eq(c_lower.username, "user")
        && str_eq(c_lower.password, "pass")
        && c_upper.ok && str_eq(c_upper.username, "user")
        && c_mixed.ok && str_eq(c_mixed.password, "pass")
}

pub fn test_scheme_and_single_space_enforcement() -> bool
    uses []
{
    let d_bearer = parse_basic_auth_header("Bearer dXNlcjpwYXNz", 1024)
    let d_no_space = parse_basic_auth_header("BasicdXNlcjpwYXNz", 1024)
    let d_double_space = parse_basic_auth_header("Basic  dXNlcjpwYXNz", 1024)
    let d_tab = parse_basic_auth_header("Basic\tdXNlcjpwYXNz", 1024)
    let d_trailing_sp = parse_basic_auth_header("Basic dXNlcjpwYXNz ", 1024)
    let d_leading_sp = parse_basic_auth_header(" Basic dXNlcjpwYXNz", 1024)
    let d_empty = parse_basic_auth_header("", 1024)
    let d_short = parse_basic_auth_header("Basic ", 1024)

    return !d_bearer.ok && str_eq(d_bearer.error, "invalid_scheme")
        && !d_no_space.ok && str_eq(d_no_space.error, "invalid_scheme_separator")
        && !d_double_space.ok && str_eq(d_double_space.error, "unexpected_whitespace")
        && !d_tab.ok && str_eq(d_tab.error, "crlf_or_control_char")
        && !d_trailing_sp.ok && str_eq(d_trailing_sp.error, "unexpected_whitespace")
        && !d_leading_sp.ok && str_eq(d_leading_sp.error, "invalid_scheme")
        && !d_empty.ok && str_eq(d_empty.error, "empty_header")
        && !d_short.ok && str_eq(d_short.error, "malformed_header")
}

pub fn test_strict_base64_and_padding_validation() -> bool
    uses []
{
    let r_nopad = decode_base64_strict("YTpi")
    let r_pad2 = decode_base64_strict("YWI6Yw==")
    let r_pad1 = decode_base64_strict("dXNlcjo=")
    let r_unpadded_bad = decode_base64_strict("dXNlcjo")
    let r_mid_pad = decode_base64_strict("YWI=YWI=")
    let r_triple_pad = decode_base64_strict("Y===")
    let r_quad_pad = decode_base64_strict("====")
    let r_bad_char = decode_base64_strict("YWJ!")
    let r_url_safe = decode_base64_strict("YW-_")
    // Non-canonical padding bits:
    // "YWI6Yw==" -> 'w' is 48 (0b110000); 'x' is 49 (0b110001, non-zero low 4 bits)
    let r_non_canon_2 = decode_base64_strict("YWI6Yx==")
    // "dXNlcjo=" -> 'o' is 40 (0b101000); 'p' is 41 (0b101001, non-zero low 2 bits)
    let r_non_canon_1 = decode_base64_strict("dXNlcjp=")

    return r_nopad.ok && str_eq(r_nopad.value, "a:b")
        && r_pad2.ok && str_eq(r_pad2.value, "ab:c")
        && r_pad1.ok && str_eq(r_pad1.value, "user:")
        && is_valid_base64("YTpiYw==")
        && !r_unpadded_bad.ok && str_eq(r_unpadded_bad.error, "invalid_base64_length")
        && !r_mid_pad.ok && str_eq(r_mid_pad.error, "invalid_padding")
        && !r_triple_pad.ok && str_eq(r_triple_pad.error, "invalid_padding")
        && !r_quad_pad.ok && str_eq(r_quad_pad.error, "invalid_padding")
        && !r_bad_char.ok && str_eq(r_bad_char.error, "invalid_base64_char")
        && !r_url_safe.ok && str_eq(r_url_safe.error, "invalid_base64_char")
        && !r_non_canon_2.ok && str_eq(r_non_canon_2.error, "non_canonical_padding")
        && !r_non_canon_1.ok && str_eq(r_non_canon_1.error, "non_canonical_padding")
}

pub fn test_split_on_first_colon_only() -> bool
    uses []
{
    let c_colons = parse_basic_auth_header("Basic YWxpY2U6czNjcjN0OndpdGg6Y29sb25z", 1024)
    let c_no_colon = parse_basic_auth_header("Basic dXNlcnBhc3M=", 1024)
    let c_empty_user = parse_basic_auth_header("Basic OnBhc3M=", 1024)
    let c_empty_pass = parse_basic_auth_header("Basic dXNlcjo=", 1024)

    return c_colons.ok
        && str_eq(c_colons.username, "alice")
        && str_eq(c_colons.password, "s3cr3t:with:colons")
        && !c_no_colon.ok && str_eq(c_no_colon.error, "missing_colon")
        && !c_empty_user.ok && str_eq(c_empty_user.error, "empty_username")
        && c_empty_pass.ok
        && str_eq(c_empty_pass.username, "user")
        && str_eq(c_empty_pass.password, "")
}

pub fn test_max_length_caps() -> bool
    uses []
{
    let p_hdr = basic_auth_policy_new(16, 64, 64, false)
    let p_user = basic_auth_policy_new(1024, 3, 64, false)
    let p_pass = basic_auth_policy_new(1024, 64, 3, false)
    let p_bad_hdr = basic_auth_policy_new(6, 64, 64, false)
    let p_bad_user = basic_auth_policy_new(1024, 0, 64, false)

    let d_hdr_too_long = validate_basic_auth(p_hdr, "Basic dXNlcjpwYXNz", "user", "pass")
    let d_user_too_long = validate_basic_auth(p_user, "Basic dXNlcjpwYXNz", "user", "pass")
    let d_pass_too_long = validate_basic_auth(p_pass, "Basic dXNlcjpwYXNz", "user", "pass")
    let d_bad_policy = validate_basic_auth(p_bad_hdr, "Basic dXNlcjpwYXNz", "user", "pass")

    return !is_policy_valid(p_bad_hdr)
        && !is_policy_valid(p_bad_user)
        && !d_hdr_too_long.allowed && d_hdr_too_long.status == 401 && str_eq(d_hdr_too_long.reason, "header_too_long")
        && !d_user_too_long.allowed && d_user_too_long.status == 401 && str_eq(d_user_too_long.reason, "username_too_long")
        && !d_pass_too_long.allowed && d_pass_too_long.status == 401 && str_eq(d_pass_too_long.reason, "password_too_long")
        && !d_bad_policy.allowed && str_eq(d_bad_policy.reason, "invalid_policy")
}

pub fn test_crlf_and_control_char_rejection() -> bool
    uses []
{
    let d_raw_crlf = parse_basic_auth_header("Basic dXNlcjpwYXNz\r\nX-Injected: 1", 1024)
    let d_raw_lf = parse_basic_auth_header("Basic dXNlcjpwYXNz\n", 1024)
    let d_raw_cr = parse_basic_auth_header("Basic dXNlcjpwYXNz\r", 1024)
    let d_dec_crlf = parse_basic_auth_header("Basic dXNlcjpwDQphc3M=", 1024)
    let d_dec_lf = parse_basic_auth_header("Basic dXNlcjpwCmFzcw==", 1024)
    let d_dec_nul = parse_basic_auth_header("Basic dXNlcjpwAGFzcw==", 1024)
    let d_dec_del = parse_basic_auth_header("Basic dXNlcjpwf2Fzcw==", 1024)

    return has_crlf_or_ctl("a\rb")
        && has_crlf_or_ctl("a\nb")
        && has_crlf_or_ctl("a\tb")
        && !has_crlf_or_ctl("Basic dXNlcjpwYXNz")
        && !d_raw_crlf.ok && str_eq(d_raw_crlf.error, "crlf_or_control_char")
        && !d_raw_lf.ok && str_eq(d_raw_lf.error, "crlf_or_control_char")
        && !d_raw_cr.ok && str_eq(d_raw_cr.error, "crlf_or_control_char")
        && !d_dec_crlf.ok && str_eq(d_dec_crlf.error, "control_char_in_credentials")
        && !d_dec_lf.ok && str_eq(d_dec_lf.error, "control_char_in_credentials")
        && !d_dec_nul.ok && str_eq(d_dec_nul.error, "control_char_in_credentials")
        && !d_dec_del.ok && str_eq(d_dec_del.error, "control_char_in_credentials")
}

pub fn test_constant_time_matching_and_full_pipeline() -> bool
    uses []
{
    let p_strict = basic_auth_policy_default()
    let p_allow_empty = basic_auth_policy_new(1024, 256, 512, true)

    let ok = validate_basic_auth(p_strict, "Basic dXNlcjpwYXNz", "user", "pass")
    let ok_colons = validate_basic_auth(p_strict, "Basic YWxpY2U6czNjcjN0OndpdGg6Y29sb25z", "alice", "s3cr3t:with:colons")
    let wrong_pass = validate_basic_auth(p_strict, "Basic dXNlcjpwYXNz", "user", "pasS")
    let wrong_user = validate_basic_auth(p_strict, "Basic dXNlcjpwYXNz", "User", "pass")
    let empty_pass_denied = validate_basic_auth(p_strict, "Basic dXNlcjo=", "user", "")
    let empty_pass_allowed = validate_basic_auth(p_allow_empty, "Basic dXNlcjo=", "user", "")
    let bad_expected = validate_basic_auth(p_strict, "Basic dXNlcjpwYXNz", "user\r\n", "pass")

    return credentials_match_ct("user", "pass", "user", "pass")
        && !credentials_match_ct("user", "pass", "user", "pasX")
        && !credentials_match_ct("user", "pass", "useX", "pass")
        && !credentials_match_ct("", "pass", "", "pass")
        && !credentials_match_ct("user\n", "pass", "user\n", "pass")
        && ok.allowed && ok.status == 200 && str_eq(ok.username, "user")
        && ok_colons.allowed && ok_colons.status == 200 && str_eq(ok_colons.username, "alice")
        && !wrong_pass.allowed && wrong_pass.status == 401 && str_eq(wrong_pass.reason, "invalid_credentials")
        && !wrong_user.allowed && wrong_user.status == 401 && str_eq(wrong_user.reason, "invalid_credentials")
        && !empty_pass_denied.allowed && empty_pass_denied.status == 401 && str_eq(empty_pass_denied.reason, "empty_password")
        && empty_pass_allowed.allowed && empty_pass_allowed.status == 200
        && !bad_expected.allowed && str_eq(bad_expected.reason, "invalid_expected_credentials")
}
