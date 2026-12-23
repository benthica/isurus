mod test_http_etag

import lib

pub fn test_parse_and_format_strong_etag() -> bool {
    let parsed = parse_etag("\"abc-123\"")
    let formatted = format_strong_etag("abc-123")
    return parsed.ok
        && !parsed.etag.weak
        && str_eq(parsed.etag.opaque, "abc-123")
        && formatted.ok
        && str_eq(formatted.value, "\"abc-123\"")
}

pub fn test_parse_and_format_weak_etag() -> bool {
    let parsed = parse_etag("W/\"v42\"")
    let formatted = format_weak_etag("v42")
    let empty_weak = parse_etag("W/\"\"")
    let empty_strong = parse_etag("\"\"")
    return parsed.ok
        && parsed.etag.weak
        && str_eq(parsed.etag.opaque, "v42")
        && formatted.ok
        && str_eq(formatted.value, "W/\"v42\"")
        && empty_weak.ok && empty_weak.etag.weak && str_eq(empty_weak.etag.opaque, "")
        && empty_strong.ok && !empty_strong.etag.weak && str_eq(empty_strong.etag.opaque, "")
}

pub fn test_rejects_malformed_and_crlf_etags() -> bool {
    let unquoted = parse_etag("abc")
    let lower_w = parse_etag("w/\"abc\"")
    let crlf = parse_etag("\"abc\r\nX-Evil: 1\"")
    let lf = parse_etag("\"a\nb\"")
    let inner_quote = parse_etag("\"a\"b\"")
    let space = parse_etag("\"a b\"")
    let unclosed = parse_etag("\"abc")
    let format_bad = format_strong_etag("bad\r\n")
    let format_space = format_weak_etag("has space")
    return !unquoted.ok
        && !lower_w.ok
        && !crlf.ok && str_eq(crlf.err, "crlf_injection")
        && !lf.ok && str_eq(lf.err, "crlf_injection")
        && !inner_quote.ok
        && !space.ok
        && !unclosed.ok
        && !format_bad.ok
        && !format_space.ok
}

pub fn test_etag_header_and_format_line() -> bool {
    let h_ok = etag_header(ETag { weak: false, opaque: "r1" })
    let h_bad = etag_header(ETag { weak: true, opaque: "r1\r\n" })
    let mut ok_valid = false
    match h_ok {
        Some(h) => {
            ok_valid = str_eq(h.name, "ETag")
                && str_eq(format_header_line(h), "ETag: \"r1\"")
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

pub fn test_strong_vs_weak_comparison() -> bool {
    // RFC 9110 §8.8.3.2 comparison table
    let ss_same = strong_match("\"1\"", "\"1\"") && weak_match("\"1\"", "\"1\"")
    let sw_same = !strong_match("\"1\"", "W/\"1\"") && weak_match("\"1\"", "W/\"1\"")
    let ws_same = !strong_match("W/\"1\"", "\"1\"") && weak_match("W/\"1\"", "\"1\"")
    let ww_same = !strong_match("W/\"1\"", "W/\"1\"") && weak_match("W/\"1\"", "W/\"1\"")
    let diff = !strong_match("\"1\"", "\"2\"") && !weak_match("\"1\"", "\"2\"")
    let malformed = !strong_match("bad", "bad") && !weak_match("W/\"1\"", "bad")
    return ss_same && sw_same && ws_same && ww_same && diff && malformed
}

pub fn test_parse_etag_list_and_quoted_comma() -> bool {
    let check = validate_etag_list("\"a,b\", W/\"c\", \"d\"")
    let tags = parse_etag_list("\"a,b\", W/\"c\", \"d\"")
    let wild = validate_etag_list("  *  ")
    let empty = validate_etag_list("")
    let mixed = validate_etag_list("*, \"a\"")
    let unclosed = validate_etag_list("\"a\", \"b")
    let crlf = validate_etag_list("\"a\"\r\n, \"b\"")
    let only_commas = validate_etag_list(" , , ")
    let bad_tags = parse_etag_list("\"a\"\r\n, \"b\"")
    return check.ok && !check.is_wildcard && check.count == 3
        && tags.len() == 3
        && str_eq(tags[0].opaque, "a,b")
        && tags[1].weak && str_eq(tags[1].opaque, "c")
        && !tags[2].weak && str_eq(tags[2].opaque, "d")
        && wild.ok && wild.is_wildcard && wild.count == 0
        && empty.ok && !empty.is_wildcard && empty.count == 0
        && !mixed.ok && str_eq(mixed.err, "wildcard_in_list")
        && !unclosed.ok && str_eq(unclosed.err, "unclosed_quote")
        && !crlf.ok && str_eq(crlf.err, "crlf_injection")
        && !only_commas.ok && str_eq(only_commas.err, "empty_etag_list")
        && bad_tags.len() == 0
}

pub fn test_if_none_match_weak_and_wildcard() -> bool {
    let absent = eval_if_none_match("", "\"v1\"")
    let strong_hit = eval_if_none_match("\"v0\", \"v1\"", "\"v1\"")
    let weak_hit = eval_if_none_match("W/\"v1\"", "\"v1\"")
    let weak_cur_hit = eval_if_none_match("\"v1\"", "W/\"v1\"")
    let wild_hit = eval_if_none_match("*", "\"v1\"")
    let miss = eval_if_none_match("\"v0\", \"v2\"", "\"v1\"")
    return absent.ok && absent.status == 200 && !absent.matched
        && strong_hit.ok && strong_hit.status == 304 && strong_hit.matched
        && weak_hit.ok && weak_hit.status == 304 && weak_hit.matched
        && weak_cur_hit.ok && weak_cur_hit.status == 304 && weak_cur_hit.matched
        && wild_hit.ok && wild_hit.status == 304 && wild_hit.matched
        && miss.ok && miss.status == 200 && !miss.matched
}

pub fn test_if_none_match_method_awareness() -> bool {
    let get_hit = eval_if_none_match_method("GET", "\"v1\"", "\"v1\"")
    let head_hit = eval_if_none_match_method("HEAD", "W/\"v1\"", "\"v1\"")
    let put_hit = eval_if_none_match_method("PUT", "\"v1\"", "\"v1\"")
    let put_miss = eval_if_none_match_method("PUT", "\"v0\"", "\"v1\"")
    return get_hit.ok && get_hit.status == 304 && get_hit.matched
        && head_hit.ok && head_hit.status == 304 && head_hit.matched
        && put_hit.ok && put_hit.status == 412 && put_hit.matched
        && put_miss.ok && put_miss.status == 200 && !put_miss.matched
}

pub fn test_if_match_strong_comparison() -> bool {
    let absent = eval_if_match("", "\"v1\"")
    let wild = eval_if_match("*", "W/\"v1\"")
    let strong_hit = eval_if_match("\"v0\", \"v1\"", "\"v1\"")
    let weak_hdr_miss = eval_if_match("W/\"v1\"", "\"v1\"")
    let weak_cur_miss = eval_if_match("\"v1\"", "W/\"v1\"")
    let both_weak_miss = eval_if_match("W/\"v1\"", "W/\"v1\"")
    let miss = eval_if_match("\"v0\"", "\"v1\"")
    return absent.ok && absent.status == 200 && !absent.matched
        && wild.ok && wild.status == 200 && wild.matched
        && strong_hit.ok && strong_hit.status == 200 && strong_hit.matched
        && weak_hdr_miss.ok && weak_hdr_miss.status == 412 && !weak_hdr_miss.matched
        && weak_cur_miss.ok && weak_cur_miss.status == 412 && !weak_cur_miss.matched
        && both_weak_miss.ok && both_weak_miss.status == 412 && !both_weak_miss.matched
        && miss.ok && miss.status == 412 && !miss.matched
}

pub fn test_evaluators_reject_crlf_and_malformed() -> bool {
    let inm_crlf = eval_if_none_match("\"v1\"\r\n", "\"v1\"")
    let inm_bad_cur = eval_if_none_match("\"v1\"", "bad")
    let inm_bad_list = eval_if_none_match("w/\"v1\"", "\"v1\"")
    let im_crlf = eval_if_match("\"v1\"\n", "\"v1\"")
    let im_bad_cur = eval_if_match("\"v1\"", "\"v1\r\n\"")
    let im_mixed = eval_if_match("*, \"v1\"", "\"v1\"")
    return !inm_crlf.ok && inm_crlf.status == 400
        && !inm_bad_cur.ok && inm_bad_cur.status == 400
        && !inm_bad_list.ok && inm_bad_list.status == 400
        && !im_crlf.ok && im_crlf.status == 400
        && !im_bad_cur.ok && im_bad_cur.status == 400
        && !im_mixed.ok && im_mixed.status == 400
}
