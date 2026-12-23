mod test_mime_sniff

import lib

pub fn test_lookup_mime_by_ext_allowlist() -> bool {
    let r1 = lookup_mime_by_ext("png")
    let r2 = lookup_mime_by_ext(".JPG")
    let r3 = lookup_mime_by_ext("pdf")
    let r4 = lookup_mime_by_ext(".csv")
    let r5 = lookup_mime_by_ext("json")
    let r6 = lookup_mime_by_ext("mp4")
    return r1.ok && str_eq(r1.mime, "image/png")
        && r2.ok && str_eq(r2.mime, "image/jpeg")
        && r3.ok && str_eq(r3.mime, "application/pdf")
        && r4.ok && str_eq(r4.mime, "text/csv")
        && r5.ok && str_eq(r5.mime, "application/json")
        && r6.ok && str_eq(r6.mime, "video/mp4")
}

pub fn test_lookup_mime_rejects_active_and_unknown_ext() -> bool {
    let h = lookup_mime_by_ext("html")
    let s = lookup_mime_by_ext(".SVG")
    let j = lookup_mime_by_ext("js")
    let x = lookup_mime_by_ext("xhtml")
    let u = lookup_mime_by_ext("exe")
    let e = lookup_mime_by_ext("")
    let c = lookup_mime_by_ext("png\r\nX-Evil: 1")
    return !h.ok && str_eq(h.error, "denied_active_content")
        && !s.ok && str_eq(s.error, "denied_active_content")
        && !j.ok && str_eq(j.error, "denied_active_content")
        && !x.ok && str_eq(x.error, "denied_active_content")
        && !u.ok && str_eq(u.error, "unknown_extension")
        && !e.ok && str_eq(e.error, "no_extension")
        && !c.ok && str_eq(c.error, "crlf_injection")
}

pub fn test_lookup_mime_for_filename() -> bool {
    let r1 = lookup_mime_for_filename("/var/uploads/avatar.PNG")
    let r2 = lookup_mime_for_filename("C:\\Users\\alice\\report.pdf")
    let r3 = lookup_mime_for_filename("shell.php.jpg")
    let r4 = lookup_mime_for_filename("index.html")
    let r5 = lookup_mime_for_filename("README")
    let r6 = lookup_mime_for_filename("")
    let r7 = lookup_mime_for_filename("bad.png\nX-Hdr: 1")
    return r1.ok && str_eq(r1.mime, "image/png")
        && r2.ok && str_eq(r2.mime, "application/pdf")
        && r3.ok && str_eq(r3.mime, "image/jpeg")
        && !r4.ok && str_eq(r4.error, "denied_active_content")
        && !r5.ok && str_eq(r5.error, "no_extension")
        && !r6.ok && str_eq(r6.error, "empty_filename")
        && !r7.ok && str_eq(r7.error, "crlf_injection")
}

pub fn test_dangerous_active_mime_denied() -> bool {
    let m1 = validate_upload_mime("text/html")
    let m2 = validate_upload_mime("Text/HTML; charset=utf-8")
    let m3 = validate_upload_mime("application/xhtml+xml")
    let m4 = validate_upload_mime("image/svg+xml")
    let m5 = validate_upload_mime("application/javascript")
    let m6 = validate_upload_mime("text/javascript")
    return is_dangerous_mime("text/html")
        && is_dangerous_mime("application/xhtml+xml")
        && is_dangerous_mime("image/svg+xml")
        && is_dangerous_mime("application/javascript")
        && is_dangerous_mime("text/javascript")
        && !is_dangerous_mime("image/png")
        && !m1.ok && str_eq(m1.error, "denied_active_content")
        && !m2.ok && str_eq(m2.error, "denied_active_content")
        && !m3.ok && str_eq(m3.error, "denied_active_content")
        && !m4.ok && str_eq(m4.error, "denied_active_content")
        && !m5.ok && str_eq(m5.error, "denied_active_content")
        && !m6.ok && str_eq(m6.error, "denied_active_content")
}

pub fn test_validate_upload_mime_allowlist_and_invalid() -> bool {
    let ok1 = validate_upload_mime("image/png")
    let ok2 = validate_upload_mime("Application/PDF; charset=binary")
    let bad_list = validate_upload_mime("application/octet-stream")
    let bad_fmt = validate_upload_mime("notamime")
    let bad_wild = validate_upload_mime("image/*")
    let crlf = validate_upload_mime("image/png\r\nX-Evil: 1")
    return ok1.ok && str_eq(ok1.mime, "image/png")
        && ok2.ok && str_eq(ok2.mime, "application/pdf")
        && !bad_list.ok && str_eq(bad_list.error, "not_allowlisted")
        && !bad_fmt.ok && str_eq(bad_fmt.error, "invalid_mime")
        && !bad_wild.ok && str_eq(bad_wild.error, "invalid_mime")
        && !crlf.ok && str_eq(crlf.error, "crlf_injection")
}

pub fn test_is_safe_upload_matches_ext_and_mime() -> bool {
    let ok = is_safe_upload("photo.jpg", "image/jpeg")
    let mismatch = is_safe_upload("photo.jpg", "image/png")
    let spoof_html = is_safe_upload("evil.html", "image/png")
    let spoof_mime = is_safe_upload("photo.png", "image/svg+xml")
    return ok.ok && str_eq(ok.mime, "image/jpeg")
        && !mismatch.ok && str_eq(mismatch.error, "mime_mismatch")
        && !spoof_html.ok && str_eq(spoof_html.error, "denied_active_content")
        && !spoof_mime.ok && str_eq(spoof_mime.error, "denied_active_content")
}

pub fn test_sanitize_filename_strips_dangerous_chars() -> bool {
    let s1 = sanitize_filename("../../etc/passwd")
    let s2 = sanitize_filename("..\\..\\evil\"file;name\r\nX-Bad:1.txt")
    let s3 = sanitize_filename("report..final.pdf")
    let s4 = sanitize_filename("  ...hello_world-1.png...  ")
    let s5 = sanitize_filename("a/b/c/safe name.csv")
    return str_eq(s1, "passwd")
        && str_eq(s2, "evilfilenameX-Bad1.txt")
        && str_eq(s3, "reportfinal.pdf")
        && str_eq(s4, "hello_world-1.png")
        && str_eq(s5, "safe name.csv")
}

pub fn test_content_disposition_attachment() -> bool {
    let d1 = content_disposition_attachment("dir/my \"report\"\r\n.pdf")
    let d2 = content_disposition_attachment("../../../")
    let d3 = content_disposition_attachment("")
    let d4 = content_disposition_attachment("summary_2026.csv")
    return d1.ok
        && str_eq(d1.filename, "my report.pdf")
        && str_eq(d1.header_value, "attachment; filename=\"my report.pdf\"")
        && !d2.ok && str_eq(d2.error, "no_safe_chars")
        && !d3.ok && str_eq(d3.error, "empty_filename")
        && d4.ok && str_eq(d4.header_value, "attachment; filename=\"summary_2026.csv\"")
}

pub fn test_nosniff_policy() -> bool {
    let c1 = check_nosniff("nosniff")
    let c2 = check_nosniff("  NoSniff\t ")
    let c3 = check_nosniff("")
    let c4 = check_nosniff("   ")
    let c5 = check_nosniff("nosniff\r\nX-Evil: 1")
    let c6 = check_nosniff("sniff")
    return str_eq(nosniff_header_value(), "nosniff")
        && c1.ok && str_eq(c1.value, "nosniff")
        && c2.ok && str_eq(c2.value, "nosniff")
        && !c3.ok && str_eq(c3.error, "missing_header")
        && !c4.ok && str_eq(c4.error, "missing_header")
        && !c5.ok && str_eq(c5.error, "crlf_injection")
        && !c6.ok && str_eq(c6.error, "invalid_nosniff")
        && is_nosniff_valid("nosniff")
        && !is_nosniff_valid("sniff")
}
