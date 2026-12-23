mod test_content_negotiation

import lib

pub fn test_parse_qvalue_valid() -> bool {
    return parse_qvalue("0") == 0
        && parse_qvalue("1") == 1000
        && parse_qvalue("0.") == 0
        && parse_qvalue("1.") == 1000
        && parse_qvalue("0.8") == 800
        && parse_qvalue("0.85") == 850
        && parse_qvalue("0.123") == 123
        && parse_qvalue("0.000") == 0
        && parse_qvalue("1.0") == 1000
        && parse_qvalue("1.00") == 1000
        && parse_qvalue("1.000") == 1000
}

pub fn test_parse_qvalue_rejects_invalid() -> bool {
    return parse_qvalue("") == -1
        && parse_qvalue("0.1234") == -1
        && parse_qvalue("1.001") == -1
        && parse_qvalue("1.5") == -1
        && parse_qvalue("2") == -1
        && parse_qvalue("-0.5") == -1
        && parse_qvalue(".5") == -1
        && parse_qvalue("0.a") == -1
        && parse_qvalue("1.0a") == -1
        && parse_qvalue("abc") == -1
        && parse_qvalue(" 0.5") == -1
}

pub fn test_parse_accept_basic_and_specificity() -> bool {
    let hdr = "Text/HTML;level=1;q=0.9, text/*;q=0.8, */*;q=0.5"
    let r = parse_accept(hdr)
    let ranges = parse_accept_ranges(hdr)
    if !r.ok || r.count != 3 || ranges.len() != 3 {
        return false
    }
    let a = ranges[0]
    let b = ranges[1]
    let c = ranges[2]
    return str_eq(a.media_type, "text")
        && str_eq(a.subtype, "html")
        && a.q == 900
        && a.specificity == 3
        && a.param_count == 1
        && a.position == 0
        && str_eq(b.media_type, "text")
        && str_eq(b.subtype, "*")
        && b.q == 800
        && b.specificity == 2
        && b.param_count == 0
        && b.position == 1
        && str_eq(c.media_type, "*")
        && str_eq(c.subtype, "*")
        && c.q == 500
        && c.specificity == 1
        && c.position == 2
}

pub fn test_parse_accept_rejects_invalid_and_crlf() -> bool {
    let crlf = parse_accept("application/json\r\nX-Evil: 1")
    let lf = parse_accept("application/json\nX-Evil: 1")
    let bad_q = parse_accept("application/json;q=1.5")
    let dup_q = parse_accept("application/json;q=0.5;q=0.9")
    let bad_wild = parse_accept("*/json")
    let no_slash = parse_accept("json")
    let bad_param = parse_accept("application/json;novalue")
    return !crlf.ok && str_eq(crlf.error, "crlf_injection")
        && !lf.ok && str_eq(lf.error, "crlf_injection")
        && !bad_q.ok && str_eq(bad_q.error, "invalid_q")
        && !dup_q.ok && str_eq(dup_q.error, "duplicate_q")
        && !bad_wild.ok && str_eq(bad_wild.error, "invalid_media_range")
        && !no_slash.ok && str_eq(no_slash.error, "invalid_media_range")
        && !bad_param.ok && str_eq(bad_param.error, "invalid_param")
}

pub fn test_negotiate_media_specificity_and_q_zero() -> bool {
    let mut offered: vec[str] = []
    offered.push("text/html")
    offered.push("application/json")
    offered.push("text/plain")

    // Exact type/subtype beats wildcard at equal q.
    let r1 = negotiate_media("*/*, application/json", offered)
    // Explicit q=0 excludes text/html even though text/* matches.
    let r2 = negotiate_media("text/*;q=0.9, text/html;q=0, application/json;q=0.5", offered)
    // Higher q wins over lower specificity.
    let r3 = negotiate_media("text/html;q=0.4, */*;q=0.8", offered)

    return r1.ok && r1.matched && str_eq(r1.value, "application/json") && r1.specificity == 3 && r1.q == 1000
        && r2.ok && r2.matched && str_eq(r2.value, "text/plain") && r2.q == 900
        && r3.ok && r3.matched && str_eq(r3.value, "application/json") && r3.specificity == 1 && r3.q == 800
}

pub fn test_negotiate_media_deterministic_tie_breaking() -> bool {
    let mut offered: vec[str] = []
    offered.push("application/xml")
    offered.push("application/json")

    // Equal q and specificity -> header position wins (json is position 0).
    let r1 = negotiate_media("application/json;q=0.8, application/xml;q=0.8", offered)
    // Equal q, specificity, and range (wildcard) -> offered order wins.
    let r2 = negotiate_media("*/*", offered)
    // Equal q and specificity -> more non-q parameters wins.
    let r3 = negotiate_media("application/xml;q=0.8, application/json;version=2;q=0.8", offered)
    // Empty Accept matches first offered.
    let r4 = negotiate_media("", offered)
    // No match returns ok=true, matched=false.
    let r5 = negotiate_media("image/png", offered)

    return r1.ok && r1.matched && str_eq(r1.value, "application/json")
        && r2.ok && r2.matched && str_eq(r2.value, "application/xml")
        && r3.ok && r3.matched && str_eq(r3.value, "application/json")
        && r4.ok && r4.matched && str_eq(r4.value, "application/xml")
        && r5.ok && !r5.matched && str_eq(r5.value, "")
}

pub fn test_negotiate_media_rejects_crlf_offered() -> bool {
    let mut bad_offered: vec[str] = []
    bad_offered.push("application/json\r\nInjected: 1")
    let r = negotiate_media("*/*", bad_offered)
    return !r.ok && str_eq(r.error, "crlf_injection")
}

pub fn test_parse_accept_language_and_validation() -> bool {
    let hdr = "en-US, en;q=0.8, fr-CA;q=0.5, *;q=0.1"
    let ok = parse_accept_language(hdr)
    let ranges = parse_accept_language_ranges(hdr)
    let crlf = parse_accept_language("en-US\r\nX-Bad: 1")
    let bad_tag = parse_accept_language("en--US")
    let bad_q = parse_accept_language("en;q=2.0")
    let bad_param = parse_accept_language("en;level=1")
    return ok.ok && ok.count == 4 && ranges.len() == 4
        && str_eq(ranges[0].tag, "en-us") && ranges[0].q == 1000
        && str_eq(ranges[1].tag, "en") && ranges[1].q == 800
        && str_eq(ranges[3].tag, "*") && ranges[3].q == 100
        && !crlf.ok && str_eq(crlf.error, "crlf_injection")
        && !bad_tag.ok && str_eq(bad_tag.error, "invalid_language_tag")
        && !bad_q.ok && str_eq(bad_q.error, "invalid_q")
        && !bad_param.ok && str_eq(bad_param.error, "invalid_param")
}

pub fn test_negotiate_language_exact_prefix_and_base() -> bool {
    let mut offered1: vec[str] = []
    offered1.push("fr")
    offered1.push("en")
    offered1.push("en-US")

    // Exact en-US beats prefix en.
    let r1 = negotiate_language("en, en-US", offered1)
    // Offered base tag `en` matches requested `en-US` when exact absent.
    let mut offered2: vec[str] = []
    offered2.push("de")
    offered2.push("en")
    let r2 = negotiate_language("en-US, fr;q=0.5", offered2)
    // Requested `en` matches offered `en-US` prefix when base absent.
    let mut offered3: vec[str] = []
    offered3.push("ja")
    offered3.push("en-US")
    let r3 = negotiate_language("en", offered3)
    // Explicit q=0 excludes exact tag while allowing non-excluded sibling? (only offered fr/en-US).
    let r4 = negotiate_language("en-US;q=0, en;q=0.7", offered1)
    // Case-insensitive match preserves original offered casing.
    let r5 = negotiate_language("EN-us", offered1)

    return r1.ok && r1.matched && str_eq(r1.value, "en-US") && r1.specificity == 4
        && r2.ok && r2.matched && str_eq(r2.value, "en") && r2.specificity == 2
        && r3.ok && r3.matched && str_eq(r3.value, "en-US") && r3.specificity == 3
        && r4.ok && r4.matched && str_eq(r4.value, "en") && r4.q == 700
        && r5.ok && r5.matched && str_eq(r5.value, "en-US") && r5.specificity == 4
}

pub fn test_vary_helper_and_crlf() -> bool {
    let mut adds: vec[str] = []
    adds.push("accept")
    adds.push("Accept-Language")
    adds.push("Origin")
    let v1 = vary_merge("Accept, Cookie", adds)
    let v2 = vary_add("Accept", "Accept-Encoding")
    let v3 = vary_add("Accept", "*")
    let v4 = vary_add("Accept\r\nX-Evil: 1", "Origin")
    let v5 = vary_add("Accept", "Origin\nBad")
    let v6 = vary_add("Accept", "Bad Header")
    return v1.ok && str_eq(v1.value, "Accept, Cookie, Accept-Language, Origin")
        && v2.ok && str_eq(v2.value, "Accept, Accept-Encoding")
        && v3.ok && str_eq(v3.value, "*")
        && !v4.ok && str_eq(v4.error, "crlf_injection")
        && !v5.ok && str_eq(v5.error, "crlf_injection")
        && !v6.ok && str_eq(v6.error, "invalid_vary_token")
}
