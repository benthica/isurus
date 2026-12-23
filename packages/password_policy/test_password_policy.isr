mod test_password_policy

import lib

pub fn test_default_policy_constants() -> bool
    uses []
{
    let pol = policy_default()
    return pol.min_len == 12
        && pol.max_len == 128
        && pol.reject_username
        && pol.reject_common
        && pol.reject_repeated
        && pol.strong_min_len == 16
}

pub fn test_length_bounds_default_and_exact() -> bool
    uses []
{
    let ctx = context_empty()
    let pol = policy_default()
    let r_empty = validate_password("", ctx, pol)
    let r_short = validate_password("shortPass1!", ctx, pol)
    let r_min_exact = validate_password("ValidPass!12", ctx, pol)
    let s128 = "Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!"
    let s129 = str_concat(s128, "x")
    let r_max_exact = validate_password(s128, ctx, pol)
    let r_too_long = validate_password(s129, ctx, pol)
    return !r_empty.allowed && str_eq(r_empty.err, "empty_password") && str_eq(r_empty.tier, "Reject")
        && !r_short.allowed && str_eq(r_short.err, "password_too_short") && r_short.length == 11
        && r_min_exact.allowed && str_eq(r_min_exact.err, "") && r_min_exact.length == 12
        && r_max_exact.allowed && r_max_exact.length == 128
        && !r_too_long.allowed && str_eq(r_too_long.err, "password_too_long") && r_too_long.length == 129
}

pub fn test_custom_policy_bounds_and_invalid_bounds() -> bool
    uses []
{
    let ctx = context_empty()
    let pol_custom = password_policy_new(8, 20, true, true, true, 14)
    let r_ok = validate_password("Abcd1234", ctx, pol_custom)
    let r_short = validate_password("Abcd123", ctx, pol_custom)
    let r_long = validate_password("Abcd12345678901234567", ctx, pol_custom)
    let pol_bad1 = password_policy_new(0, 128, true, true, true, 16)
    let pol_bad2 = password_policy_new(20, 10, true, true, true, 24)
    let r_bad1 = validate_password("ValidPass!123456", ctx, pol_bad1)
    let r_bad2 = validate_password("ValidPass!123456", ctx, pol_bad2)
    return r_ok.allowed
        && !r_short.allowed && str_eq(r_short.err, "password_too_short")
        && !r_long.allowed && str_eq(r_long.err, "password_too_long")
        && !r_bad1.allowed && str_eq(r_bad1.err, "invalid_policy_bounds")
        && !r_bad2.allowed && str_eq(r_bad2.err, "invalid_policy_bounds")
}

pub fn test_crlf_rejected_in_password_and_context() -> bool
    uses []
{
    let pol = policy_default()
    let r_cr = validate_password("GoodPass\r12345!", context_empty(), pol)
    let r_lf = validate_password("GoodPass\n12345!", context_empty(), pol)
    let r_crlf = validate_password("GoodPass\r\n12345!", context_empty(), pol)
    let r_user = validate_password("GoodPass12345!", context_new("alice\r\n", ""), pol)
    let r_email = validate_password("GoodPass12345!", context_new("", "a\nb@example.com"), pol)
    return has_crlf("a\rb")
        && has_crlf("a\nb")
        && !has_crlf("plain safe")
        && !r_cr.allowed && str_eq(r_cr.err, "crlf_detected")
        && !r_lf.allowed && str_eq(r_lf.err, "crlf_detected")
        && !r_crlf.allowed && str_eq(r_crlf.err, "crlf_detected")
        && !r_user.allowed && str_eq(r_user.err, "crlf_detected")
        && !r_email.allowed && str_eq(r_email.err, "crlf_detected")
}

pub fn test_control_chars_rejected() -> bool
    uses []
{
    let pol = policy_default()
    let r_soh = validate_password("GoodPass\x0112345!", context_empty(), pol)
    let r_tab = validate_password("GoodPass\t12345!", context_empty(), pol)
    let r_esc = validate_password("GoodPass\x1b12345!", context_empty(), pol)
    let r_del = validate_password("GoodPass\x7f12345!", context_empty(), pol)
    let r_ctx_ctl = validate_password("GoodPass12345!", context_new("al\x07ice", ""), pol)
    let r_space = validate_password("correct horse battery staple", context_empty(), pol)
    return has_control_char("a\x01b")
        && has_control_char("a\tb")
        && has_control_char("a\x1fb")
        && has_control_char("a\x7fb")
        && !has_control_char("normal printable !\"\\@#$")
        && !r_soh.allowed && str_eq(r_soh.err, "control_char_detected")
        && !r_tab.allowed && str_eq(r_tab.err, "control_char_detected")
        && !r_esc.allowed && str_eq(r_esc.err, "control_char_detected")
        && !r_del.allowed && str_eq(r_del.err, "control_char_detected")
        && !r_ctx_ctl.allowed && str_eq(r_ctx_ctl.err, "control_char_detected")
        && r_space.allowed
}

pub fn test_common_weak_passwords_case_insensitive() -> bool
    uses []
{
    let ctx = context_empty()
    let pol = policy_default()
    let r_pw = validate_password("Password1234", ctx, pol)
    let r_qwerty = validate_password("QWERTY123456", ctx, pol)
    let r_admin = validate_password("Admin1234567", ctx, pol)
    let r_leet = validate_password("P@SSWORD1234", ctx, pol)
    let r_seq = validate_password("123456789012", ctx, pol)
    let pol_no_common = password_policy_new(12, 128, true, false, true, 16)
    let r_allowed_when_disabled = validate_password("Password1234", ctx, pol_no_common)
    return is_common_password("password")
        && is_common_password("PASSWORD123")
        && !is_common_password("Tr0ub4dor&3!xZ9")
        && !r_pw.allowed && str_eq(r_pw.err, "common_weak_password")
        && !r_qwerty.allowed && str_eq(r_qwerty.err, "common_weak_password")
        && !r_admin.allowed && str_eq(r_admin.err, "common_weak_password")
        && !r_leet.allowed && str_eq(r_leet.err, "common_weak_password")
        && !r_seq.allowed && str_eq(r_seq.err, "common_weak_password")
        && r_allowed_when_disabled.allowed
}

pub fn test_all_repeated_single_char_rejected() -> bool
    uses []
{
    let ctx = context_empty()
    let pol = policy_default()
    let r_a = validate_password("aaaaaaaaaaaa", ctx, pol)
    let r_bang = validate_password("!!!!!!!!!!!!", ctx, pol)
    let r_one = validate_password("111111111111", ctx, pol)
    let pol_no_rep = password_policy_new(12, 128, true, true, false, 16)
    let r_rep_ok = validate_password("aaaaaaaaaaaa", ctx, pol_no_rep)
    return !is_all_repeated_char("")
        && !is_all_repeated_char("a")
        && is_all_repeated_char("aa")
        && !is_all_repeated_char("ab")
        && !r_a.allowed && str_eq(r_a.err, "all_repeated_char")
        && !r_bang.allowed && str_eq(r_bang.err, "all_repeated_char")
        && !r_one.allowed && str_eq(r_one.err, "all_repeated_char")
        && r_rep_ok.allowed
}

pub fn test_rejects_username_and_email_local_part() -> bool
    uses []
{
    let pol = policy_default()
    let ctx_user = context_new("AliceSmith", "other@example.com")
    let r_user_exact = validate_password("My!AliceSmith!99", ctx_user, pol)
    let r_user_ci = validate_password("My!alicesmith!99", ctx_user, pol)
    let ctx_email = context_new("bob", "John.Doe@example.org")
    let r_email_local = validate_password("Secret_john.doe_2026!", ctx_email, pol)
    let r_email_domain_ok = validate_password("Correct_example.org_9!", ctx_email, pol)
    let ctx_short_id = context_new("ab", "xy@example.com")
    let r_short_id_ok = validate_password("MyAbXySafePass!99", ctx_short_id, pol)
    let pol_no_user = password_policy_new(12, 128, false, true, true, 16)
    let r_user_disabled = validate_password("My!AliceSmith!99", ctx_user, pol_no_user)
    return str_eq(email_local_part("John.Doe@example.org"), "John.Doe")
        && str_eq(email_local_part("no-at-sign"), "")
        && str_eq(email_local_part("@domain.com"), "")
        && !r_user_exact.allowed && str_eq(r_user_exact.err, "contains_username")
        && !r_user_ci.allowed && str_eq(r_user_ci.err, "contains_username")
        && !r_email_local.allowed && str_eq(r_email_local.err, "contains_email_local_part")
        && r_email_domain_ok.allowed
        && r_short_id_ok.allowed
        && r_user_disabled.allowed
}

pub fn test_strength_tier_classification() -> bool
    uses []
{
    let ctx = context_empty()
    let pol = policy_default()
    let r_reject = validate_password_default("tooShort1!", ctx)
    let r_fair = validate_password_default("abababababab", ctx)
    let r_strong_complex = validate_password_default("Tr0ub4dor&3!x", ctx)
    let r_strong_phrase = validate_password_default("correct horse battery staple", ctx)
    return str_eq(r_reject.tier, "Reject") && r_reject.score == 0
        && r_fair.allowed && str_eq(r_fair.tier, "Fair") && r_fair.score == 1
        && r_strong_complex.allowed && str_eq(r_strong_complex.tier, "Strong") && r_strong_complex.score == 3
        && r_strong_phrase.allowed && str_eq(r_strong_phrase.tier, "Strong") && r_strong_phrase.score == 3
        && str_eq(classify_tier("tooShort1!", ctx, pol), "Reject")
        && str_eq(classify_tier("abababababab", ctx, pol), "Fair")
        && str_eq(classify_tier("correct horse battery staple", ctx, pol), "Strong")
        && !is_password_allowed("tooShort1!", ctx, pol)
        && is_password_allowed("correct horse battery staple", ctx, pol)
}
