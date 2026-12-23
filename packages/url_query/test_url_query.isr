mod test_url_query

import lib

pub fn test_unreserved_chars_preserved() -> bool {
    let unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return str_eq(percent_encode(unreserved), unreserved)
        && is_unreserved_char("A")
        && is_unreserved_char("z")
        && is_unreserved_char("0")
        && is_unreserved_char("-")
        && is_unreserved_char(".")
        && is_unreserved_char("_")
        && is_unreserved_char("~")
        && !is_unreserved_char(" ")
        && !is_unreserved_char("+")
        && !is_unreserved_char("/")
        && !is_unreserved_char("%")
        && !is_unreserved_char("=")
        && !is_unreserved_char("&")
}

pub fn test_percent_encode_reserved_and_special() -> bool {
    return str_eq(percent_encode("hello world"), "hello%20world")
        && str_eq(percent_encode("a+b=c&d"), "a%2Bb%3Dc%26d")
        && str_eq(percent_encode("/path?x=1#frag"), "%2Fpath%3Fx%3D1%23frag")
        && str_eq(percent_encode("100%"), "100%25")
        && str_eq(percent_encode("line1\r\nline2"), "line1%0D%0Aline2")
        && str_eq(percent_encode(""), "")
}

pub fn test_percent_decode_valid_and_case_insensitive_hex() -> bool {
    let d1 = percent_decode("hello%20world")
    let d2 = percent_decode("a%2bb%3Dc%26d%7e")
    let d3 = percent_decode("a+b")
    let d4 = percent_decode("")
    let d5 = percent_decode("plain-text_1.2~")
    return d1.ok && str_eq(d1.value, "hello world") && str_eq(d1.error, "")
        && d2.ok && str_eq(d2.value, "a+b=c&d~")
        && d3.ok && str_eq(d3.value, "a+b")
        && d4.ok && str_eq(d4.value, "")
        && d5.ok && str_eq(d5.value, "plain-text_1.2~")
}

pub fn test_percent_decode_rejects_truncated_invalid_and_null() -> bool {
    let trunc1 = percent_decode("%")
    let trunc2 = percent_decode("abc%")
    let trunc3 = percent_decode("abc%2")
    let bad1 = percent_decode("%ZZ")
    let bad2 = percent_decode("%2G")
    let bad3 = percent_decode("%g1")
    let nul1 = percent_decode("%00")
    let nul2 = percent_decode("admin%00.png")
    let non_ascii = percent_decode("%C3%A9")
    let ctl = percent_decode("%07")

    return !trunc1.ok && str_eq(trunc1.error, "truncated_percent")
        && !trunc2.ok && str_eq(trunc2.error, "truncated_percent")
        && !trunc3.ok && str_eq(trunc3.error, "truncated_percent")
        && !bad1.ok && str_eq(bad1.error, "invalid_hex")
        && !bad2.ok && str_eq(bad2.error, "invalid_hex")
        && !bad3.ok && str_eq(bad3.error, "invalid_hex")
        && !nul1.ok && str_eq(nul1.error, "null_byte")
        && !nul2.ok && str_eq(nul2.error, "null_byte")
        && !non_ascii.ok && str_eq(non_ascii.error, "non_ascii_byte")
        && !ctl.ok && str_eq(ctl.error, "unsupported_control_byte")
}

pub fn test_parse_query_basic_and_leading_question_mark() -> bool {
    let r = parse_query("?name=Alice%20Smith&eq=a%3Db&raw=x=y&flag")
    let params = parse_query_params("?name=Alice%20Smith&eq=a%3Db&raw=x=y&flag")
    return r.ok
        && str_eq(r.error, "")
        && r.count == 4
        && str_eq(r.query, "name=Alice%20Smith&eq=a%3Db&raw=x%3Dy&flag=")
        && params.len() == 4
        && str_eq(get_param(params, "name", ""), "Alice Smith")
        && str_eq(get_param(params, "eq", ""), "a=b")
        && str_eq(get_param(params, "raw", ""), "x=y")
        && str_eq(get_param(params, "flag", "missing"), "")
        && param_exists(params, "flag")
}

pub fn test_parse_query_empty_and_empty_segments() -> bool {
    let r1 = parse_query("")
    let r2 = parse_query("?")
    let r3 = parse_query("&&a=1&&b=2&")
    let p3 = parse_query_params("&&a=1&&b=2&")
    return r1.ok && r1.count == 0 && str_eq(r1.query, "")
        && r2.ok && r2.count == 0 && str_eq(r2.query, "")
        && r3.ok && r3.count == 2 && str_eq(r3.query, "a=1&b=2")
        && p3.len() == 2
        && str_eq(get_param(p3, "a", ""), "1")
        && str_eq(get_param(p3, "b", ""), "2")
}

pub fn test_parse_query_rejects_caps_crlf_empty_key_and_null() -> bool {
    let lim_len = query_limits_new(10, 10)
    let lim_cnt = query_limits_new(100, 2)

    let too_long = parse_query_with_limits("a=123456789", lim_len)
    let too_many = parse_query_with_limits("a=1&b=2&c=3", lim_cnt)
    let crlf_lit = parse_query("a=1\r\nInjected=2")
    let lf_lit = parse_query("a=1\nInjected=2")
    let crlf_enc = parse_query("a=1%0D%0AInjected%3D2")
    let crlf_key = parse_query("a%0Ab=1")
    let empty_key = parse_query("=orphan")
    let null_val = parse_query("file=test%00.txt")
    let bad_hex = parse_query("k=%2X")
    let trunc = parse_query("k=abc%")

    return !too_long.ok && str_eq(too_long.error, "query_too_long")
        && !too_many.ok && str_eq(too_many.error, "too_many_params")
        && !crlf_lit.ok && str_eq(crlf_lit.error, "crlf_injection")
        && !lf_lit.ok && str_eq(lf_lit.error, "crlf_injection")
        && !crlf_enc.ok && str_eq(crlf_enc.error, "crlf_injection")
        && !crlf_key.ok && str_eq(crlf_key.error, "crlf_injection")
        && !empty_key.ok && str_eq(empty_key.error, "empty_key")
        && !null_val.ok && str_eq(null_val.error, "null_byte")
        && !bad_hex.ok && str_eq(bad_hex.error, "invalid_hex")
        && !trunc.ok && str_eq(trunc.error, "truncated_percent")
}

pub fn test_build_query_and_deterministic_sorting() -> bool {
    let mut p1: vec[QueryParam] = []
    p1.push(query_param_new("z", "last"))
    p1.push(query_param_new("a", "2"))
    p1.push(query_param_new("m", "hello world"))
    p1.push(query_param_new("a", "1"))

    let mut p2: vec[QueryParam] = []
    p2.push(query_param_new("a", "1"))
    p2.push(query_param_new("m", "hello world"))
    p2.push(query_param_new("z", "last"))
    p2.push(query_param_new("a", "2"))

    let raw_built = build_query(p1)
    let s1 = build_query_sorted(p1)
    let s2 = build_query_sorted(p2)
    let empty_params: vec[QueryParam] = []

    return str_eq(raw_built, "z=last&a=2&m=hello%20world&a=1")
        && str_eq(s1, "a=1&a=2&m=hello%20world&z=last")
        && str_eq(s1, s2)
        && str_eq(build_query(empty_params), "")
        && str_eq(build_query_sorted(empty_params), "")
}

pub fn test_roundtrip_encode_parse_build() -> bool {
    let mut params: vec[QueryParam] = []
    params.push(query_param_new("redirect", "https://example.com/a?b=1&c=2"))
    params.push(query_param_new("note", "100% pure + safe~ok"))

    let qs = build_query_sorted(params)
    let res = parse_query(qs)
    let parsed = parse_query_params(qs)
    return res.ok
        && res.count == 2
        && parsed.len() == 2
        && str_eq(get_param(parsed, "redirect", ""), "https://example.com/a?b=1&c=2")
        && str_eq(get_param(parsed, "note", ""), "100% pure + safe~ok")
        && str_eq(build_query_sorted(parsed), qs)
}

pub fn test_safe_param_lookup_and_duplicates() -> bool {
    let res = parse_query("tag=alpha&empty=&tag=beta")
    let params = parse_query_params("tag=alpha&empty=&tag=beta")
    let strict_tag = get_param_strict(params, "tag")
    let strict_empty = get_param_strict(params, "empty")
    let strict_missing = get_param_strict(params, "missing")
    let all_tags = get_all_params(params, "tag")

    return res.ok
        && param_exists(params, "tag")
        && !param_exists(params, "missing")
        && count_param(params, "tag") == 2
        && count_param(params, "empty") == 1
        && count_param(params, "missing") == 0
        && str_eq(get_param(params, "missing", "fallback"), "fallback")
        && strict_tag.found && strict_tag.duplicate && str_eq(strict_tag.value, "alpha")
        && strict_empty.found && !strict_empty.duplicate && str_eq(strict_empty.value, "")
        && !strict_missing.found && !strict_missing.duplicate && str_eq(strict_missing.value, "")
        && all_tags.len() == 2
        && str_eq(all_tags[0], "alpha")
        && str_eq(all_tags[1], "beta")
}
