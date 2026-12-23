mod test_http_range

import lib

pub fn test_parse_closed_open_and_suffix() -> bool {
    let closed = parse_range_default("bytes=0-99")
    let open = parse_range_default("bytes=100-")
    let suffix = parse_range_default("bytes=-50")
    let upper = parse_range_default("BYTES=10-20")

    return closed.ok && closed.count == 1 && str_eq(closed.unit, "bytes")
        && str_eq(closed.kind, "closed") && closed.start == 0 && closed.end == 99
        && open.ok && open.count == 1
        && str_eq(open.kind, "open") && open.start == 100
        && suffix.ok && suffix.count == 1
        && str_eq(suffix.kind, "suffix") && suffix.suffix_len == 50
        && upper.ok && str_eq(upper.unit, "bytes") && str_eq(upper.kind, "closed") && upper.start == 10 && upper.end == 20
}

pub fn test_resolve_206_partial_content() -> bool {
    let r_closed = parse_and_resolve_first("bytes=0-99", 1000, 16)
    let r_clamp = parse_and_resolve_first("bytes=950-5000", 1000, 16)
    let r_open = parse_and_resolve_first("bytes=100-", 1000, 16)
    let r_suffix = parse_and_resolve_first("bytes=-50", 1000, 16)
    let r_suffix_big = parse_and_resolve_first("bytes=-5000", 1000, 16)

    return r_closed.ok && r_closed.status == 206 && r_closed.start == 0 && r_closed.end == 99
        && r_closed.length == 100 && str_eq(r_closed.content_range, "bytes 0-99/1000")
        && r_clamp.ok && r_clamp.status == 206 && r_clamp.start == 950 && r_clamp.end == 999
        && r_clamp.length == 50 && str_eq(r_clamp.content_range, "bytes 950-999/1000")
        && r_open.ok && r_open.status == 206 && r_open.start == 100 && r_open.end == 999
        && r_open.length == 900 && str_eq(r_open.content_range, "bytes 100-999/1000")
        && r_suffix.ok && r_suffix.status == 206 && r_suffix.start == 950 && r_suffix.end == 999
        && r_suffix.length == 50 && str_eq(r_suffix.content_range, "bytes 950-999/1000")
        && r_suffix_big.ok && r_suffix_big.status == 206 && r_suffix_big.start == 0 && r_suffix_big.end == 999
        && r_suffix_big.length == 1000 && str_eq(r_suffix_big.content_range, "bytes 0-999/1000")
}

pub fn test_resolve_416_unsatisfiable_and_formatters() -> bool {
    let r_oob = parse_and_resolve_first("bytes=1000-1200", 1000, 16)
    let r_open_oob = parse_and_resolve_first("bytes=1000-", 1000, 16)
    let r_empty_file = parse_and_resolve_first("bytes=0-0", 0, 16)
    let r_zero_suffix = parse_and_resolve_first("bytes=-0", 1000, 16)

    let h206 = format_content_range_header(0, 99, 1000)
    let h416 = format_unsatisfiable_header(1000)

    return !r_oob.ok && r_oob.status == 416 && str_eq(r_oob.content_range, "bytes */1000")
        && !r_open_oob.ok && r_open_oob.status == 416 && str_eq(r_open_oob.content_range, "bytes */1000")
        && !r_empty_file.ok && r_empty_file.status == 416 && str_eq(r_empty_file.content_range, "bytes */0")
        && !r_zero_suffix.ok && r_zero_suffix.status == 416 && str_eq(r_zero_suffix.content_range, "bytes */1000")
        && str_eq(h206, "Content-Range: bytes 0-99/1000")
        && str_eq(h416, "Content-Range: bytes */1000")
}

pub fn test_overflow_safe_resolution_and_parsing() -> bool {
    let huge: i64 = 9223372036854775807
    let r_near_max = parse_and_resolve_first("bytes=9223372036854775800-9223372036854775806", huge, 16)
    let r_huge_suffix = parse_and_resolve_first("bytes=-9223372036854775807", 500, 16)
    let p_overflow = parse_range_default("bytes=0-99999999999999999999999")
    let r_neg_total = resolve_range_spec(ByteRangeSpec { kind: "closed", start: 0, end: 1, suffix_len: 0 }, -1)

    return r_near_max.ok && r_near_max.status == 206
        && r_near_max.start == 9223372036854775800
        && r_near_max.end == 9223372036854775806
        && r_near_max.length == 7
        && r_huge_suffix.ok && r_huge_suffix.start == 0 && r_huge_suffix.end == 499 && r_huge_suffix.length == 500
        && !p_overflow.ok && str_eq(p_overflow.err, "integer_overflow")
        && !r_neg_total.ok && str_eq(r_neg_total.err, "invalid_total_len")
}

pub fn test_reject_non_bytes_units() -> bool {
    let r1 = parse_range_default("items=0-10")
    let r2 = parse_range_default("chars=1-5")
    let r3 = parse_range_default("=0-10")
    let r4 = parse_range_default("byte=0-10")

    return !r1.ok && str_eq(r1.err, "unsupported_unit")
        && !r2.ok && str_eq(r2.err, "unsupported_unit")
        && !r3.ok && str_eq(r3.err, "unsupported_unit")
        && !r4.ok && str_eq(r4.err, "unsupported_unit")
}

pub fn test_reject_reversed_and_malformed_ranges() -> bool {
    let rev = parse_range_default("bytes=100-50")
    let both_empty = parse_range_default("bytes=-")
    let no_dash = parse_range_default("bytes=100")
    let double_dash = parse_range_default("bytes=10-20-30")
    let alpha = parse_range_default("bytes=0-abc")
    let no_eq = parse_range_default("bytes 0-99")
    let empty_hdr = parse_range_default("")
    let empty_set = parse_range_default("bytes=")

    return !rev.ok && str_eq(rev.err, "reversed_range")
        && !both_empty.ok && str_eq(both_empty.err, "empty_range_bounds")
        && !no_dash.ok && str_eq(no_dash.err, "missing_dash")
        && !double_dash.ok && str_eq(double_dash.err, "invalid_range_syntax")
        && !alpha.ok && str_eq(alpha.err, "invalid_digit")
        && !no_eq.ok && str_eq(no_eq.err, "missing_equals")
        && !empty_hdr.ok && str_eq(empty_hdr.err, "empty_header")
        && !empty_set.ok && str_eq(empty_set.err, "empty_range_set")
}

pub fn test_multi_range_and_cap() -> bool {
    let ok_multi = parse_and_resolve_all("bytes=0-9, 20-29, -5", 100, 3)
    let r0 = resolve_range_at("bytes=0-9, 20-29, -5", 100, 3, 0)
    let r1 = resolve_range_at("bytes=0-9, 20-29, -5", 100, 3, 1)
    let r2 = resolve_range_at("bytes=0-9, 20-29, -5", 100, 3, 2)
    let r_oob_idx = resolve_range_at("bytes=0-9, 20-29, -5", 100, 3, 3)
    let over_cap = parse_range("bytes=0-1, 2-3, 4-5, 6-7", 3)
    let single_reject = parse_single_range("bytes=0-1, 2-3")
    let bad_cap = parse_range("bytes=0-1", 0)
    let partial_oob = parse_and_resolve_all("bytes=0-9, 200-210", 100, 4)

    return ok_multi.ok && ok_multi.status == 206 && ok_multi.count == 3
        && r0.ok && str_eq(r0.content_range, "bytes 0-9/100")
        && r1.ok && str_eq(r1.content_range, "bytes 20-29/100")
        && r2.ok && str_eq(r2.content_range, "bytes 95-99/100")
        && !r_oob_idx.ok && str_eq(r_oob_idx.err, "index_out_of_bounds")
        && !over_cap.ok && str_eq(over_cap.err, "too_many_ranges")
        && !single_reject.ok && str_eq(single_reject.err, "too_many_ranges")
        && !bad_cap.ok && str_eq(bad_cap.err, "invalid_max_ranges")
        && !partial_oob.ok && partial_oob.status == 416 && str_eq(partial_oob.content_range, "bytes */100")
}

pub fn test_reject_crlf_injection() -> bool {
    let r1 = parse_range_default("bytes=0-99\r\nX-Evil: 1")
    let r2 = parse_range_default("bytes=0-99\n")
    let r3 = parse_range_default("bytes\r=0-99")
    return has_crlf("a\rb") && has_crlf("a\nb") && !has_crlf("bytes=0-99")
        && !r1.ok && str_eq(r1.err, "crlf_detected")
        && !r2.ok && str_eq(r2.err, "crlf_detected")
        && !r3.ok && str_eq(r3.err, "crlf_detected")
}
