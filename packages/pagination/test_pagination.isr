mod test_pagination

import lib

pub fn test_clamp_limit_bounds_and_inversion() -> bool {
    return clamp_limit(0, 1, 100) == 1
        && clamp_limit(-10, 5, 50) == 5
        && clamp_limit(25, 5, 50) == 25
        && clamp_limit(100, 5, 50) == 50
        && clamp_limit(5, 0, 10) == 5
        && clamp_limit(0, 0, 10) == 1
        && clamp_limit(50, 20, 10) == 20
}

pub fn test_compute_offset_basic_and_invalid_page() -> bool {
    let r1 = compute_offset(1, 20, 1, 100)
    let r2 = compute_offset(3, 20, 1, 100)
    let r3 = compute_offset(2, 500, 1, 100)
    let r_zero = compute_offset(0, 20, 1, 100)
    let r_neg = compute_offset(-2, 20, 1, 100)
    return r1.ok && r1.offset == 0 && r1.limit == 20
        && r2.ok && r2.offset == 40 && r2.limit == 20
        && r3.ok && r3.offset == 100 && r3.limit == 100
        && !r_zero.ok && str_eq(r_zero.err, "invalid_page")
        && !r_neg.ok && str_eq(r_neg.err, "invalid_page")
}

pub fn test_compute_offset_overflow_protection() -> bool {
    let huge_page: i64 = 9223372036854775807
    let r1 = compute_offset(huge_page, 2, 1, 100)
    let r2 = compute_offset(1000000000000000000, 10, 1, 100)
    let r_ok = compute_offset(huge_page, 1, 1, 100)
    return !r1.ok && str_eq(r1.err, "offset_overflow")
        && !r2.ok && str_eq(r2.err, "offset_overflow")
        && r_ok.ok && r_ok.offset == 9223372036854775806
}

pub fn test_total_pages_edge_and_overflow() -> bool {
    return total_pages(0, 10) == 0
        && total_pages(-5, 10) == 0
        && total_pages(10, 0) == 0
        && total_pages(1, 10) == 1
        && total_pages(10, 10) == 1
        && total_pages(11, 10) == 2
        && total_pages(9223372036854775807, 10) == 922337203685477581
}

pub fn test_validate_cursor_valid_and_rejections() -> bool {
    let ok1 = validate_cursor("abcXYZ_0123-456.789~==", 64)
    let bad_empty = validate_cursor("", 64)
    let bad_len = validate_cursor("abcdef", 5)
    let bad_max = validate_cursor("abc", 0)
    let bad_crlf_r = validate_cursor("abc\rdef", 64)
    let bad_crlf_n = validate_cursor("abc\ndef", 64)
    let bad_space = validate_cursor("abc def", 64)
    let bad_punct = validate_cursor("abc;drop", 64)
    let bad_amp = validate_cursor("a&b=c", 64)
    return ok1.ok && str_eq(ok1.cursor, "abcXYZ_0123-456.789~==") && is_valid_cursor("tok_1", 16)
        && !bad_empty.ok && str_eq(bad_empty.err, "empty_cursor")
        && !bad_len.ok && str_eq(bad_len.err, "cursor_too_long")
        && !bad_max.ok && str_eq(bad_max.err, "invalid_max_len")
        && !bad_crlf_r.ok && str_eq(bad_crlf_r.err, "crlf_detected")
        && !bad_crlf_n.ok && str_eq(bad_crlf_n.err, "crlf_detected")
        && !bad_space.ok && str_eq(bad_space.err, "invalid_cursor_char")
        && !bad_punct.ok && str_eq(bad_punct.err, "invalid_cursor_char")
        && !bad_amp.ok && str_eq(bad_amp.err, "invalid_cursor_char")
}

pub fn test_page_meta_states() -> bool {
    let first = build_page_meta(1, 10, 1, 100, 25)
    let mid = build_page_meta(2, 10, 1, 100, 25)
    let last = build_page_meta(3, 10, 1, 100, 25)
    let empty = build_page_meta(1, 10, 1, 100, 0)
    let neg = build_page_meta(1, 10, 1, 100, -1)

    let first_ok = first.ok && first.offset == 0 && first.total_pages == 3
        && !first.has_prev && first.prev_page == 0
        && first.has_next && first.next_page == 2
    let mid_ok = mid.ok && mid.offset == 10 && mid.total_pages == 3
        && mid.has_prev && mid.prev_page == 1
        && mid.has_next && mid.next_page == 3
    let last_ok = last.ok && last.offset == 20 && last.total_pages == 3
        && last.has_prev && last.prev_page == 2
        && !last.has_next && last.next_page == 0
    let empty_ok = empty.ok && empty.total_pages == 0 && !empty.has_next && !empty.has_prev && empty.next_page == 0
    let neg_ok = !neg.ok && str_eq(neg.err, "invalid_total_items")
    return first_ok && mid_ok && last_ok && empty_ok && neg_ok
}

pub fn test_link_header_builder_offset_and_query_sep() -> bool {
    let mid = build_page_meta(2, 10, 1, 100, 30)
    let res = build_link_header_value("https://api.example.com/items", mid)
    let expected = "<https://api.example.com/items?page=1&limit=10>; rel=\"first\", <https://api.example.com/items?page=1&limit=10>; rel=\"prev\", <https://api.example.com/items?page=3&limit=10>; rel=\"next\", <https://api.example.com/items?page=3&limit=10>; rel=\"last\""
    let full = format_link_header("https://api.example.com/items", mid)

    let with_q = build_link_header_value("https://api.example.com/items?sort=asc", build_page_meta(1, 5, 1, 100, 10))
    let expected_q = "<https://api.example.com/items?sort=asc&page=1&limit=5>; rel=\"first\", <https://api.example.com/items?sort=asc&page=2&limit=5>; rel=\"next\", <https://api.example.com/items?sort=asc&page=2&limit=5>; rel=\"last\""

    let empty = build_link_header_value("https://api.example.com/items", build_page_meta(1, 10, 1, 100, 0))
    let bad_url = build_link_header_value("https://api.example.com/items\r\nX-Inject: 1", mid)

    return res.ok && str_eq(res.value, expected)
        && full.ok && str_eq(full.value, str_concat("Link: ", expected))
        && with_q.ok && str_eq(with_q.value, expected_q)
        && empty.ok && str_eq(empty.value, "")
        && !bad_url.ok && str_eq(bad_url.err, "invalid_base_url")
}

pub fn test_cursor_link_header_builder() -> bool {
    let ok = build_cursor_link_header_value("https://api.example.com/events", "prev_1", "next_2", 25, default_max_cursor_len())
    let expected = "<https://api.example.com/events?cursor=prev_1&limit=25>; rel=\"prev\", <https://api.example.com/events?cursor=next_2&limit=25>; rel=\"next\""
    let only_next = build_cursor_link_header_value("https://api.example.com/events?type=log", "", "abc_123", 10, 32)
    let expected_next = "<https://api.example.com/events?type=log&cursor=abc_123&limit=10>; rel=\"next\""
    let bad_cursor = build_cursor_link_header_value("https://api.example.com/events", "", "bad\r\ncursor", 10, 32)
    let bad_limit = build_cursor_link_header_value("https://api.example.com/events", "", "ok_1", 0, 32)
    return ok.ok && str_eq(ok.value, expected)
        && only_next.ok && str_eq(only_next.value, expected_next)
        && !bad_cursor.ok && str_eq(bad_cursor.err, "crlf_detected")
        && !bad_limit.ok && str_eq(bad_limit.err, "invalid_limit")
}
