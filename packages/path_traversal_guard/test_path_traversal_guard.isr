mod test_path_traversal_guard

import lib

pub fn test_valid_paths_and_normalization() -> bool uses [] {
    let r1 = validate_path("logo.png")
    let r2 = validate_path("./assets//img/./logo.PNG")
    let r3 = validate_path("docs/2026/guide.pdf")
    let r4 = validate_path("assets/sub/")
    let r5 = validate_path("assets/a..b/file..v2.txt")
    let r6 = validate_path(".gitignore")

    return r1.ok && str_eq(r1.normalized, "logo.png") && r1.depth == 1 && str_eq(r1.extension, "png") && str_eq(r1.error, "")
        && r2.ok && str_eq(r2.normalized, "assets/img/logo.PNG") && r2.depth == 3 && str_eq(r2.extension, "png")
        && r3.ok && str_eq(r3.normalized, "docs/2026/guide.pdf") && r3.depth == 3 && str_eq(r3.extension, "pdf")
        && r4.ok && str_eq(r4.normalized, "assets/sub") && r4.depth == 2 && str_eq(r4.extension, "")
        && r5.ok && str_eq(r5.normalized, "assets/a..b/file..v2.txt") && r5.depth == 3 && str_eq(r5.extension, "txt")
        && r6.ok && str_eq(r6.normalized, ".gitignore") && r6.depth == 1 && str_eq(r6.extension, "")
        && is_safe_path("assets/app.js")
        && str_eq(normalize_safe_path("./static//css/./main.css", "fallback.css"), "static/css/main.css")
}

pub fn test_rejects_empty_and_dot_only_paths() -> bool uses [] {
    let e1 = validate_path("")
    let e2 = validate_path(".")
    let e3 = validate_path("./")
    let e4 = validate_path("././/.")

    return !e1.ok && str_eq(e1.error, "empty_path")
        && !e2.ok && str_eq(e2.error, "empty_path")
        && !e3.ok && str_eq(e3.error, "empty_path")
        && !e4.ok && str_eq(e4.error, "empty_path")
        && str_eq(normalize_safe_path("./.", "default.txt"), "default.txt")
}

pub fn test_rejects_absolute_and_backslash_paths() -> bool uses [] {
    let a1 = validate_path("/etc/passwd")
    let a2 = validate_path("/")
    let a3 = validate_path("C:/Windows/win.ini")
    let a4 = validate_path("c:secret.txt")
    let a5 = validate_path("D:/data/file.csv")
    let b1 = validate_path("assets\\logo.png")
    let b2 = validate_path("..\\secret.txt")
    let b3 = validate_path("C:\\Windows\\win.ini")
    let b4 = validate_path("assets%5csecret.txt")
    let b5 = validate_path("assets%5Csecret.txt")

    return !a1.ok && str_eq(a1.error, "absolute_path")
        && !a2.ok && str_eq(a2.error, "absolute_path")
        && !a3.ok && str_eq(a3.error, "absolute_path")
        && !a4.ok && str_eq(a4.error, "absolute_path")
        && !a5.ok && str_eq(a5.error, "absolute_path")
        && !b1.ok && str_eq(b1.error, "backslash_not_allowed")
        && !b2.ok && str_eq(b2.error, "backslash_not_allowed")
        && !b3.ok && str_eq(b3.error, "backslash_not_allowed")
        && !b4.ok && str_eq(b4.error, "backslash_not_allowed")
        && !b5.ok && str_eq(b5.error, "backslash_not_allowed")
        && !is_safe_path("/etc/passwd")
}

pub fn test_rejects_parent_encoded_and_double_encoded_traversal() -> bool uses [] {
    let t1 = validate_path("..")
    let t2 = validate_path("../secret.txt")
    let t3 = validate_path("assets/../../etc/passwd")
    let t4 = validate_path("assets/img/..")
    let e1 = validate_path("%2e%2e/secret.txt")
    let e2 = validate_path("%2E%2E/secret.txt")
    let e3 = validate_path("assets/%2e%2e/secret.txt")
    let e4 = validate_path("..%2fsecret.txt")
    let e5 = validate_path("..%2Fsecret.txt")
    let e6 = validate_path("assets%2flogo.png")
    let d1 = validate_path("%252e%252e/secret.txt")
    let d2 = validate_path("assets/%252f/logo.png")

    return !t1.ok && str_eq(t1.error, "parent_traversal")
        && !t2.ok && str_eq(t2.error, "parent_traversal")
        && !t3.ok && str_eq(t3.error, "parent_traversal")
        && !t4.ok && str_eq(t4.error, "parent_traversal")
        && !e1.ok && str_eq(e1.error, "encoded_traversal")
        && !e2.ok && str_eq(e2.error, "encoded_traversal")
        && !e3.ok && str_eq(e3.error, "encoded_traversal")
        && !e4.ok && str_eq(e4.error, "encoded_traversal")
        && !e5.ok && str_eq(e5.error, "encoded_traversal")
        && !e6.ok && str_eq(e6.error, "encoded_traversal")
        && !d1.ok && str_eq(d1.error, "double_encoding")
        && !d2.ok && str_eq(d2.error, "double_encoding")
}

pub fn test_rejects_crlf_and_control_characters() -> bool uses [] {
    let c1 = validate_path("assets/a\r\nb.png")
    let c2 = validate_path("assets/a\nb.png")
    let c3 = validate_path("assets/a\tb.png")
    let c4 = validate_path("assets/a%0d%0ab.png")
    let c5 = validate_path("assets/a%0Ab.png")
    let c6 = validate_path("assets/a%00b.png")

    return !c1.ok && str_eq(c1.error, "crlf_injection")
        && !c2.ok && str_eq(c2.error, "crlf_injection")
        && !c3.ok && str_eq(c3.error, "control_char")
        && !c4.ok && str_eq(c4.error, "crlf_injection")
        && !c5.ok && str_eq(c5.error, "crlf_injection")
        && !c6.ok && str_eq(c6.error, "control_char")
}

pub fn test_caps_and_extension_allowlist() -> bool uses [] {
    let mut exts: vec[str] = []
    exts.push(".png")
    exts.push("JPG")
    exts.push("svg")

    let ext_policy = path_policy_with_extensions(exts)
    let ok1 = validate_path_with_policy("images/banner.PNG", ext_policy)
    let ok2 = validate_path_with_policy("images/photo.jpg", ext_policy)
    let bad_ext1 = validate_path_with_policy("images/shell.php", ext_policy)
    let bad_ext2 = validate_path_with_policy("images/noext", ext_policy)

    let empty_exts: vec[str] = []
    let tight = path_policy_new(12, 2, empty_exts)
    let ok_tight = validate_path_with_policy("a/b.png", tight)
    let too_long = validate_path_with_policy("assets/very_long_file.png", tight)
    let too_deep = validate_path_with_policy("a/b/c.png", tight)
    let neg_caps = path_policy_new(-1, -2, empty_exts)
    let bad_neg = validate_path_with_policy("a.png", neg_caps)

    return ok1.ok && str_eq(ok1.extension, "png")
        && ok2.ok && str_eq(ok2.extension, "jpg")
        && !bad_ext1.ok && str_eq(bad_ext1.error, "disallowed_extension")
        && !bad_ext2.ok && str_eq(bad_ext2.error, "disallowed_extension")
        && is_safe_path_with_policy("icons/home.SVG", ext_policy)
        && !is_safe_path_with_policy("icons/home.exe", ext_policy)
        && has_allowed_extension("assets/pic.JpG", exts)
        && !has_allowed_extension(".gitignore", exts)
        && str_eq(extract_extension("dir.v1/readme"), "")
        && str_eq(extract_extension("dir.v1/archive.tar.GZ"), "gz")
        && ok_tight.ok && ok_tight.depth == 2
        && !too_long.ok && str_eq(too_long.error, "path_too_long")
        && !too_deep.ok && str_eq(too_deep.error, "max_depth_exceeded")
        && !bad_neg.ok && str_eq(bad_neg.error, "path_too_long")
}
