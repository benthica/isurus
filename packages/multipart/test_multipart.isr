mod test_multipart

import lib

fn none_str(o: opt[str]) -> bool {
    match o {
        Some(_) => { return false },
        None => { return true },
    }
    return true
}

pub fn test_boundary_validation() -> bool {
    return is_valid_boundary("abc123")
        && is_valid_boundary("----WebKitFormBoundary7MA4YWxkTrZu0gW")
        && is_valid_boundary("a b")
        && !is_valid_boundary("")
        && !is_valid_boundary("trailing ")
        && !is_valid_boundary("bad;boundary")
        && !is_valid_boundary("bad\\boundary")
        && !is_valid_boundary("bad\rboundary")
        && !is_valid_boundary("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
}

pub fn test_boundary_extraction() -> bool {
    let b1 = multipart_boundary("multipart/form-data; boundary=abc123")
    let b2 = multipart_boundary("Multipart/Form-Data; charset=utf-8; boundary=\"quoted-b\"; x=y")
    let b3 = multipart_boundary("multipart/form-data; boundary=\"trailing \"")
    let b4 = multipart_boundary("application/json")
    let b5 = multipart_boundary("multipart/form-data")
    let b6 = multipart_boundary("multipart/form-data; boundary=a\r\nX: y")
    let b7 = multipart_boundary("multipart/form-data; boundary=a; boundary=b")
    let mut ok1 = false
    match b1 { Some(v) => { ok1 = str_eq(v, "abc123") }, None => { ok1 = false } }
    let mut ok2 = false
    match b2 { Some(v) => { ok2 = str_eq(v, "quoted-b") }, None => { ok2 = false } }
    return ok1 && ok2 && none_str(b3) && none_str(b4) && none_str(b5) && none_str(b6) && none_str(b7)
}

pub fn test_parse_text_and_file_parts() -> bool {
    let body = "--b1\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHello world\r\n--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\nline1\r\nline2\r\n--b1--\r\n"
    let r = multipart_parse(body, "b1", multipart_default_limits())
    return r.ok
        && r.parts.len() == 2
        && str_eq(r.parts[0].name, "title")
        && str_eq(r.parts[0].filename, "")
        && str_eq(r.parts[0].content_type, "application/octet-stream")
        && str_eq(r.parts[0].data, "Hello world")
        && str_eq(r.parts[1].name, "file")
        && str_eq(r.parts[1].filename, "notes.txt")
        && str_eq(r.parts[1].content_type, "text/plain")
        && str_eq(r.parts[1].data, "line1\r\nline2")
}

pub fn test_parse_preamble_epilogue_and_empty_parts() -> bool {
    let body = "preamble ignored\r\n--xyz\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n--xyz\r\nContent-Disposition: form-data; name=\"a\"; filename=\"semi;colon.txt\"\r\n\r\nx\r\n--xyz--\r\nepilogue"
    let r = multipart_parse(body, "xyz", multipart_default_limits())
    let empty = multipart_parse("--xyz--", "xyz", multipart_default_limits())
    let empty_lf = multipart_parse("--xyz--\r\n", "xyz", multipart_default_limits())
    return r.ok
        && r.parts.len() == 2
        && str_eq(r.parts[0].data, "")
        && str_eq(r.parts[1].data, "x")
        && str_eq(r.parts[1].filename, "semi;colon.txt")
        && empty.ok && empty.parts.len() == 0
        && empty_lf.ok && empty_lf.parts.len() == 0
}

pub fn test_boundary_like_data_is_not_delimiter() -> bool {
    let body = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nbefore\r\n--bXYZ\r\nafter\r\n--b--"
    let r = multipart_parse(body, "b", multipart_default_limits())
    return r.ok
        && r.parts.len() == 1
        && str_eq(r.parts[0].data, "before\r\n--bXYZ\r\nafter")
}

pub fn test_rejects_malformed_inputs() -> bool {
    let lim = multipart_default_limits()
    let missing_boundary = multipart_parse("no boundary here", "b", lim)
    let bad_boundary = multipart_parse("--b\r\n", "bad boundary ", lim)
    let missing_close = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue", "b", lim)
    let no_disp = multipart_parse("--b\r\nContent-Type: text/plain\r\n\r\nv\r\n--b--", "b", lim)
    let wrong_disp = multipart_parse("--b\r\nContent-Disposition: attachment; name=\"a\"\r\n\r\nv\r\n--b--", "b", lim)
    let no_name = multipart_parse("--b\r\nContent-Disposition: form-data; filename=\"a.txt\"\r\n\r\nv\r\n--b--", "b", lim)
    let dup_disp = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nv\r\n--b--", "b", lim)
    let traversal = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../evil.txt\"\r\n\r\nv\r\n--b--", "b", lim)
    let backslash_name = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\\\\b.txt\"\r\n\r\nv\r\n--b--", "b", lim)
    let lf_only = multipart_parse("--b\nContent-Disposition: form-data; name=\"a\"\n\nv\n--b--", "b", lim)
    let quoted_crlf = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\r\nX: y\"\r\n\r\nv\r\n--b--", "b", lim)
    return !missing_boundary.ok && str_eq(missing_boundary.error, "missing_boundary")
        && !bad_boundary.ok && str_eq(bad_boundary.error, "invalid_boundary")
        && !missing_close.ok && str_eq(missing_close.error, "missing_closing_boundary")
        && !no_disp.ok && str_eq(no_disp.error, "missing_content_disposition")
        && !wrong_disp.ok && str_eq(wrong_disp.error, "invalid_disposition")
        && !no_name.ok && str_eq(no_name.error, "missing_name_parameter")
        && !dup_disp.ok && str_eq(dup_disp.error, "duplicate_content_disposition")
        && !traversal.ok && str_eq(traversal.error, "invalid_filename")
        && !backslash_name.ok && str_eq(backslash_name.error, "invalid_filename")
        && !lf_only.ok
        && !quoted_crlf.ok
}

pub fn test_limits_and_duplicate_params() -> bool {
    let small = MultipartLimits {
        max_body_bytes: 200,
        max_parts: 1,
        max_header_bytes: 64,
        max_part_bytes: 5,
        max_name_bytes: 4,
        max_filename_bytes: 4,
    }
    let one = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n12345\r\n--b--"
    let ok_one = multipart_parse(one, "b", small)
    let too_big = multipart_parse(str_concat(one, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), "b", small)
    let too_many = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--b--", "b", small)
    let big_part = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n123456\r\n--b--", "b", small)
    let long_name = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"abcde\"\r\n\r\n1\r\n--b--", "b", small)
    let long_file = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"abcde\"\r\n\r\n1\r\n--b--", "b", small)
    let long_headers = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"; x=\"yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\"\r\n\r\n1\r\n--b--", "b", small)
    let dup_param = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\n1\r\n--b--", "b", multipart_default_limits())
    let unterminated = multipart_parse("--b\r\nContent-Disposition: form-data; name=\"a\r\n\r\n1\r\n--b--", "b", multipart_default_limits())
    return ok_one.ok
        && ok_one.parts.len() == 1
        && str_eq(ok_one.parts[0].data, "12345")
        && !too_big.ok && str_eq(too_big.error, "body_too_large")
        && !too_many.ok && str_eq(too_many.error, "too_many_parts")
        && !big_part.ok && str_eq(big_part.error, "part_too_large")
        && !long_name.ok && str_eq(long_name.error, "name_too_long")
        && !long_file.ok && str_eq(long_file.error, "invalid_filename")
        && !long_headers.ok && str_eq(long_headers.error, "headers_too_large")
        && !dup_param.ok && str_eq(dup_param.error, "duplicate_name_parameter")
        && !unterminated.ok && str_eq(unterminated.error, "unterminated_quoted_string")
}
