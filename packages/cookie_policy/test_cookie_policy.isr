mod test_cookie_policy

import lib

pub fn test_session_cookie_strict_defaults() -> bool {
    let opts = session_cookie_options("sid", "abc123")
    let res = build_set_cookie_value(opts)
    let expected = "sid=abc123; Path=/; HttpOnly; Secure; SameSite=Strict"
    return res.ok && str_eq(res.value, expected)
}

pub fn test_host_session_cookie_preset() -> bool {
    let o1 = host_session_cookie_options("sid", "tok_1")
    let o2 = host_session_cookie_options("__Host-csrf", "tok_2")
    let r1 = build_set_cookie_value(o1)
    let r2 = build_set_cookie_value(o2)
    return r1.ok
        && str_eq(r1.value, "__Host-sid=tok_1; Path=/; HttpOnly; Secure; SameSite=Strict")
        && r2.ok
        && str_eq(r2.value, "__Host-csrf=tok_2; Path=/; HttpOnly; Secure; SameSite=Strict")
}

pub fn test_host_prefix_enforcement() -> bool {
    let no_sec = build_set_cookie_value(
        cookie_options_new("__Host-id", "1", "/", "", None, false, true, "Strict"),
    )
    let bad_path = build_set_cookie_value(
        cookie_options_new("__Host-id", "1", "/app", "", None, true, true, "Strict"),
    )
    let empty_path = build_set_cookie_value(
        cookie_options_new("__Host-id", "1", "", "", None, true, true, "Strict"),
    )
    let with_domain = build_set_cookie_value(
        cookie_options_new("__Host-id", "1", "/", "example.com", None, true, true, "Strict"),
    )
    return !no_sec.ok && str_eq(no_sec.err, "host_prefix_requires_secure")
        && !bad_path.ok && str_eq(bad_path.err, "host_prefix_requires_root_path")
        && !empty_path.ok && str_eq(empty_path.err, "host_prefix_requires_root_path")
        && !with_domain.ok && str_eq(with_domain.err, "host_prefix_forbids_domain")
}

pub fn test_secure_prefix_and_samesite_none_require_secure() -> bool {
    let sec_prefix_bad = build_set_cookie_value(
        cookie_options_new("__Secure-sid", "x", "/", "", None, false, true, "Lax"),
    )
    let samesite_none_bad = build_set_cookie_value(
        cookie_options_new("theme", "dark", "/", "", None, false, false, "None"),
    )
    let samesite_none_ok = build_set_cookie_value(
        cookie_options_new("theme", "dark", "/", "", None, true, false, "None"),
    )
    let samesite_bad = build_set_cookie_value(
        cookie_options_new("theme", "dark", "/", "", None, true, true, "Invalid"),
    )
    let samesite_lower = build_set_cookie_value(
        cookie_options_new("theme", "dark", "/", "", None, true, true, "strict"),
    )
    return !sec_prefix_bad.ok && str_eq(sec_prefix_bad.err, "secure_prefix_requires_secure")
        && !samesite_none_bad.ok && str_eq(samesite_none_bad.err, "samesite_none_requires_secure")
        && samesite_none_ok.ok && str_eq(samesite_none_ok.value, "theme=dark; Path=/; Secure; SameSite=None")
        && !samesite_bad.ok && str_eq(samesite_bad.err, "invalid_same_site")
        && !samesite_lower.ok && str_eq(samesite_lower.err, "invalid_same_site")
}

pub fn test_max_age_and_delete_cookie() -> bool {
    let ok_age = build_set_cookie_value(
        cookie_options_new("pref", "compact", "/", "example.com", Some(3600), true, true, "Lax"),
    )
    let neg_age = build_set_cookie_value(
        cookie_options_new("pref", "compact", "/", "", Some(-10), true, true, "Lax"),
    )
    let del = build_set_cookie_value(
        delete_cookie_options("sid", "/", "", true, true, "Strict"),
    )
    return ok_age.ok
        && str_eq(ok_age.value, "pref=compact; Path=/; Domain=example.com; Max-Age=3600; HttpOnly; Secure; SameSite=Lax")
        && !neg_age.ok && str_eq(neg_age.err, "invalid_max_age")
        && del.ok
        && str_eq(del.value, "sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict")
}

pub fn test_rejects_crlf_and_semicolon_injection() -> bool {
    let name_crlf = build_set_cookie_value(session_cookie_options("sid\r\nX-Evil", "1"))
    let name_semi = build_set_cookie_value(session_cookie_options("sid;evil", "1"))
    let name_eq = build_set_cookie_value(session_cookie_options("a=b", "1"))
    let val_crlf = build_set_cookie_value(session_cookie_options("sid", "1\r\nSet-Cookie: a=b"))
    let val_lf = build_set_cookie_value(session_cookie_options("sid", "1\n2"))
    let val_semi = build_set_cookie_value(session_cookie_options("sid", "1; Path=/admin"))
    let val_space = build_set_cookie_value(session_cookie_options("sid", "a b"))
    let path_semi = build_set_cookie_value(
        cookie_options_new("sid", "1", "/; Secure", "", None, false, true, "Lax"),
    )
    let path_rel = build_set_cookie_value(
        cookie_options_new("sid", "1", "relative", "", None, true, true, "Lax"),
    )
    let dom_crlf = build_set_cookie_value(
        cookie_options_new("sid", "1", "/", "example.com\r\n", None, true, true, "Lax"),
    )
    let dom_bad = build_set_cookie_value(
        cookie_options_new("sid", "1", "/", "-bad.example", None, true, true, "Lax"),
    )
    return !name_crlf.ok && str_eq(name_crlf.err, "invalid_name")
        && !name_semi.ok && str_eq(name_semi.err, "invalid_name")
        && !name_eq.ok && str_eq(name_eq.err, "invalid_name")
        && !val_crlf.ok && str_eq(val_crlf.err, "invalid_value")
        && !val_lf.ok && str_eq(val_lf.err, "invalid_value")
        && !val_semi.ok && str_eq(val_semi.err, "invalid_value")
        && !val_space.ok && str_eq(val_space.err, "invalid_value")
        && !path_semi.ok && str_eq(path_semi.err, "invalid_path")
        && !path_rel.ok && str_eq(path_rel.err, "invalid_path")
        && !dom_crlf.ok && str_eq(dom_crlf.err, "invalid_domain")
        && !dom_bad.ok && str_eq(dom_bad.err, "invalid_domain")
}

pub fn test_set_cookie_header_and_format() -> bool {
    let h_ok = set_cookie_header(session_cookie_options("sid", "xyz"))
    let h_bad = set_cookie_header(
        cookie_options_new("__Host-sid", "xyz", "/sub", "", None, true, true, "Strict"),
    )
    let mut ok_valid = false
    match h_ok {
        Some(h) => {
            ok_valid = str_eq(h.name, "Set-Cookie")
                && str_eq(format_header_line(h), "Set-Cookie: sid=xyz; Path=/; HttpOnly; Secure; SameSite=Strict")
        },
        None => { ok_valid = false },
    }
    let mut ok_none = false
    match h_bad {
        Some(_) => { ok_none = false },
        None => { ok_none = true },
    }
    return ok_valid && ok_none
}

pub fn test_parse_cookie_header_and_lookup() -> bool {
    let hdr = "sid=abc123; theme=dark; token=a=b=c; empty=; ; badsegment; invalid name=1"
    let pairs = parse_cookie_header(hdr)
    if pairs.len() != 4 {
        return false
    }
    let mut sid_ok = false
    match get_cookie(hdr, "sid") {
        Some(v) => { sid_ok = str_eq(v, "abc123") },
        None => { sid_ok = false },
    }
    let mut tok_ok = false
    match get_cookie(hdr, "token") {
        Some(v) => { tok_ok = str_eq(v, "a=b=c") },
        None => { tok_ok = false },
    }
    let mut empty_ok = false
    match get_cookie(hdr, "empty") {
        Some(v) => { empty_ok = str_eq(v, "") },
        None => { empty_ok = false },
    }
    let missing = !has_cookie(hdr, "missing")
    let case_sensitive = !has_cookie(hdr, "SID")
    return sid_ok && tok_ok && empty_ok && missing && case_sensitive && has_cookie(hdr, "theme")
}

pub fn test_parse_cookie_header_rejects_crlf() -> bool {
    let bad = "sid=abc\r\nX-Injected: 1; theme=dark"
    let pairs = parse_cookie_header(bad)
    return pairs.len() == 0 && !has_cookie(bad, "sid") && !has_cookie(bad, "theme")
}

pub fn test_parse_cookie_header_duplicate_returns_first() -> bool {
    let hdr = "a=first; b=2; a=second"
    match get_cookie(hdr, "a") {
        Some(v) => return str_eq(v, "first"),
        None => return false,
    }
}
