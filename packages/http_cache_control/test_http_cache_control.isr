mod test_http_cache_control

import lib

pub fn test_preset_no_store_private() -> bool {
    let res = cc_build(no_store_private())
    let h = no_store_private_header()
    return res.ok
        && str_eq(res.value, "private, no-store, no-cache, must-revalidate, max-age=0")
        && str_eq(h.name, "Cache-Control")
        && str_eq(h.value, "private, no-store, no-cache, must-revalidate, max-age=0")
}

pub fn test_preset_immutable_asset() -> bool {
    let res = cc_build(immutable_asset(31536000))
    let res_year = cc_build(immutable_asset_one_year())
    let bad = cc_build(immutable_asset(-1))
    let mut header_ok = false
    match immutable_asset_header(86400) {
        Some(h) => {
            header_ok = str_eq(h.name, "Cache-Control")
                && str_eq(h.value, "public, max-age=86400, immutable")
        },
        None => { header_ok = false },
    }
    return res.ok
        && str_eq(res.value, "public, max-age=31536000, immutable")
        && res_year.ok
        && str_eq(res_year.value, "public, max-age=31536000, immutable")
        && !bad.ok
        && str_eq(bad.err, "negative_max_age")
        && header_ok
}

pub fn test_preset_revalidate_public() -> bool {
    let res = cc_build(revalidate_public(60, 300))
    let bad_s = cc_build(revalidate_public(60, -5))
    let mut header_ok = false
    match revalidate_public_header(120, 600) {
        Some(h) => {
            header_ok = str_eq(h.name, "Cache-Control")
                && str_eq(h.value, "public, must-revalidate, max-age=120, s-maxage=600")
        },
        None => { header_ok = false },
    }
    return res.ok
        && str_eq(res.value, "public, must-revalidate, max-age=60, s-maxage=300")
        && !bad_s.ok
        && str_eq(bad_s.err, "negative_s_maxage")
        && header_ok
}

pub fn test_builder_stale_and_flags() -> bool {
    let mut b = cc_new()
    b = cc_public(b)
    b = cc_max_age(b, 60)
    b = cc_s_maxage(b, 120)
    b = cc_stale_while_revalidate(b, 30)
    b = cc_stale_if_error(b, 600)
    b = cc_no_transform(b)
    let res = cc_build(b)
    return res.ok
        && str_eq(res.value, "public, no-transform, max-age=60, s-maxage=120, stale-while-revalidate=30, stale-if-error=600")
}

pub fn test_builder_rejects_conflicts_and_empty() -> bool {
    let pub_priv = cc_build(cc_private(cc_public(cc_new())))
    let priv_pub = cc_build(cc_public(cc_private(cc_new())))
    let pub_ns = cc_build(cc_no_store(cc_public(cc_new())))
    let ns_pub = cc_build(cc_public(cc_no_store(cc_new())))
    let empty = cc_build(cc_new())
    return !pub_priv.ok && str_eq(pub_priv.err, "conflict_public_private")
        && !priv_pub.ok && str_eq(priv_pub.err, "conflict_public_private")
        && !pub_ns.ok && str_eq(pub_ns.err, "conflict_public_no_store")
        && !ns_pub.ok && str_eq(ns_pub.err, "conflict_public_no_store")
        && !empty.ok && str_eq(empty.err, "empty_policy")
}

pub fn test_delta_seconds_bounds_and_overflow_safety() -> bool {
    let ok_zero = cc_build(cc_max_age(cc_new(), 0))
    let ok_max = cc_build(cc_max_age(cc_new(), max_delta_seconds()))
    let neg_max_age = cc_build(cc_max_age(cc_new(), -1))
    let ovf_max_age = cc_build(cc_max_age(cc_new(), 2147483648))
    let neg_swr = cc_build(cc_stale_while_revalidate(cc_new(), -10))
    let ovf_swr = cc_build(cc_stale_while_revalidate(cc_new(), 2147483648))
    let ovf_smax = cc_build(cc_s_maxage(cc_new(), 2147483648))

    let mut parse_zero_ok = false
    match parse_delta_seconds("0") {
        Some(v) => { parse_zero_ok = v == 0 },
        None => { parse_zero_ok = false },
    }
    let mut parse_max_ok = false
    match parse_delta_seconds("2147483647") {
        Some(v) => { parse_max_ok = v == 2147483647 },
        None => { parse_max_ok = false },
    }
    let mut parse_ovf_none = false
    match parse_delta_seconds("2147483648") {
        Some(_) => { parse_ovf_none = false },
        None => { parse_ovf_none = true },
    }
    let mut parse_huge_none = false
    match parse_delta_seconds("999999999999999999999999999999") {
        Some(_) => { parse_huge_none = false },
        None => { parse_huge_none = true },
    }
    let mut parse_neg_none = false
    match parse_delta_seconds("-1") {
        Some(_) => { parse_neg_none = false },
        None => { parse_neg_none = true },
    }

    return ok_zero.ok
        && ok_max.ok
        && !neg_max_age.ok && str_eq(neg_max_age.err, "negative_max_age")
        && !ovf_max_age.ok && str_eq(ovf_max_age.err, "overflow_max_age")
        && !neg_swr.ok && str_eq(neg_swr.err, "negative_stale_while_revalidate")
        && !ovf_swr.ok && str_eq(ovf_swr.err, "overflow_stale_while_revalidate")
        && !ovf_smax.ok && str_eq(ovf_smax.err, "overflow_s_maxage")
        && parse_zero_ok
        && parse_max_ok
        && parse_ovf_none
        && parse_huge_none
        && parse_neg_none
}

pub fn test_parser_and_query_helpers() -> bool {
    let parsed = parse_cache_control("Public, max-age=300, S-MaxAge=\"600\", stale-while-revalidate=30, immutable")
    let mut ma_ok = false
    match get_delta_seconds(parsed, "max-age") {
        Some(v) => { ma_ok = v == 300 },
        None => { ma_ok = false },
    }
    let mut sm_ok = false
    match get_delta_seconds(parsed, "s-maxage") {
        Some(v) => { sm_ok = v == 600 },
        None => { sm_ok = false },
    }
    let mut swr_ok = false
    match get_delta_seconds(parsed, "stale-while-revalidate") {
        Some(v) => { swr_ok = v == 30 },
        None => { swr_ok = false },
    }
    return parsed.ok
        && has_directive(parsed, "public")
        && has_directive(parsed, "MAX-AGE")
        && is_cacheable_public(parsed)
        && is_immutable(parsed)
        && !is_no_store(parsed)
        && ma_ok
        && sm_ok
        && swr_ok
}

pub fn test_parser_rejects_crlf_and_conflicts_and_bad_values() -> bool {
    let r_crlf = parse_cache_control("public, max-age=60\r\nX-Injected: 1")
    let r_lf = parse_cache_control("no-store\nX-Bad: 1")
    let r_cr = parse_cache_control("no-store\rX-Bad: 1")
    let r_conflict1 = parse_cache_control("public, private, max-age=0")
    let r_conflict2 = parse_cache_control("public, no-store")
    let r_neg = parse_cache_control("max-age=-10")
    let r_ovf = parse_cache_control("s-maxage=99999999999999999999")
    let r_empty = parse_cache_control("   ,  ,  ")
    let r_unclosed = parse_cache_control("private=\"Set-Cookie")
    let r_valid = validate_cache_control_header("private, no-store, max-age=0")
    let r_invalid = validate_cache_control_header("public, no-store\r\nEvil: 1")
    return !r_crlf.ok && str_eq(r_crlf.err, "crlf_injection")
        && !r_lf.ok && str_eq(r_lf.err, "crlf_injection")
        && !r_cr.ok && str_eq(r_cr.err, "crlf_injection")
        && !r_conflict1.ok && str_eq(r_conflict1.err, "conflict_public_private")
        && !r_conflict2.ok && str_eq(r_conflict2.err, "conflict_public_no_store")
        && !r_neg.ok && str_eq(r_neg.err, "invalid_delta_seconds")
        && !r_ovf.ok && str_eq(r_ovf.err, "invalid_delta_seconds")
        && !r_empty.ok && str_eq(r_empty.err, "empty_header")
        && !r_unclosed.ok && str_eq(r_unclosed.err, "unclosed_quote")
        && r_valid.ok && str_eq(r_valid.value, "private, no-store, max-age=0")
        && !r_invalid.ok && str_eq(r_invalid.err, "crlf_injection")
}

pub fn test_parser_quoted_field_list_and_format() -> bool {
    let parsed = parse_cache_control("private=\"Set-Cookie, Authorization\", no-store")
    let mut priv_val_ok = false
    match get_directive_value(parsed, "private") {
        Some(v) => { priv_val_ok = str_eq(v, "Set-Cookie, Authorization") },
        None => { priv_val_ok = false },
    }
    let line = format_header_line(no_store_private_header())
    return parsed.ok
        && is_no_store(parsed)
        && !is_cacheable_public(parsed)
        && priv_val_ok
        && str_eq(line, "Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0")
}
