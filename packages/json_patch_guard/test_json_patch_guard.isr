mod test_json_patch_guard

import lib

pub fn test_pointer_empty_and_leading_slash() -> bool uses [] {
    let r_empty = validate_pointer("", 8)
    let r_root = validate_pointer("/", 8)
    let r_ok = validate_pointer("/users/0/name", 8)
    let r_no_slash = validate_pointer("users/0/name", 8)
    let r_bare_key = validate_pointer("foo", 8)
    return r_empty.ok
        && r_root.ok
        && r_ok.ok
        && !r_no_slash.ok && str_eq(r_no_slash.err, "invalid_pointer_prefix")
        && !r_bare_key.ok && str_eq(r_bare_key.err, "invalid_pointer_prefix")
}

pub fn test_pointer_escape_validation() -> bool uses [] {
    let r_tilde0 = validate_pointer("/a~0b", 8)
    let r_tilde1 = validate_pointer("/a~1b", 8)
    let r_tilde01 = validate_pointer("/m~0n/x~1y/~01", 8)
    let r_bare_end = validate_pointer("/a~", 8)
    let r_bare_only = validate_pointer("/~", 8)
    let r_bad_digit = validate_pointer("/a~2b", 8)
    let r_bad_alpha = validate_pointer("/a~xb", 8)
    let r_double_tilde = validate_pointer("/a~~0", 8)
    return r_tilde0.ok
        && r_tilde1.ok
        && r_tilde01.ok
        && !r_bare_end.ok && str_eq(r_bare_end.err, "invalid_pointer_escape")
        && !r_bare_only.ok && str_eq(r_bare_only.err, "invalid_pointer_escape")
        && !r_bad_digit.ok && str_eq(r_bad_digit.err, "invalid_pointer_escape")
        && !r_bad_alpha.ok && str_eq(r_bad_alpha.err, "invalid_pointer_escape")
        && !r_double_tilde.ok && str_eq(r_double_tilde.err, "invalid_pointer_escape")
}

pub fn test_escape_and_unescape_single_pass() -> bool uses [] {
    let dec01 = unescape_segment("~01")
    let dec1 = unescape_segment("a~1b")
    let dec0 = unescape_segment("a~0b")
    let enc = escape_segment("a/b~c")
    let segs = parse_pointer_segments("/a~1b/m~0n/~01/")
    return str_eq(dec01, "~1")
        && str_eq(dec1, "a/b")
        && str_eq(dec0, "a~b")
        && str_eq(enc, "a~1b~0c")
        && segs.len() == 4
        && str_eq(segs[0], "a/b")
        && str_eq(segs[1], "m~n")
        && str_eq(segs[2], "~1")
        && str_eq(segs[3], "")
}

pub fn test_pointer_depth_cap() -> bool uses [] {
    let d_empty = pointer_depth("")
    let d_root = pointer_depth("/")
    let d_three = pointer_depth("/a/b/c")
    let d_bad = pointer_depth("no_slash")
    let r_exact = validate_pointer("/a/b/c", 3)
    let r_over = validate_pointer("/a/b/c/d", 3)
    let r_neg_cap = validate_pointer("/a", -1)
    let r_zero_ok = validate_pointer("", 0)
    let r_zero_fail = validate_pointer("/", 0)
    return d_empty == 0
        && d_root == 1
        && d_three == 3
        && d_bad == -1
        && r_exact.ok
        && !r_over.ok && str_eq(r_over.err, "pointer_depth_exceeded")
        && !r_neg_cap.ok && str_eq(r_neg_cap.err, "invalid_max_depth")
        && r_zero_ok.ok
        && !r_zero_fail.ok && str_eq(r_zero_fail.err, "pointer_depth_exceeded")
}

pub fn test_forbidden_prototype_segments() -> bool uses [] {
    let r_proto = validate_pointer("/__proto__/polluted", 8)
    let r_ctor = validate_pointer("/a/constructor/b", 8)
    let r_prototype = validate_pointer("/prototype", 8)
    let r_safe = validate_pointer("/__proto_ok/constructor_name/prototypes", 8)
    return !r_proto.ok && str_eq(r_proto.err, "forbidden_segment")
        && !r_ctor.ok && str_eq(r_ctor.err, "forbidden_segment")
        && !r_prototype.ok && str_eq(r_prototype.err, "forbidden_segment")
        && has_forbidden_segment("/x/__proto__")
        && !has_forbidden_segment("/x/y")
        && r_safe.ok
}

pub fn test_operation_allowlist() -> bool uses [] {
    let ok_all = is_allowed_op("add")
        && is_allowed_op("remove")
        && is_allowed_op("replace")
        && is_allowed_op("test")
        && is_allowed_op("move")
        && is_allowed_op("copy")
    let bad_case = !is_allowed_op("ADD")
    let bad_merge = !is_allowed_op("merge")
    let bad_del = !is_allowed_op("delete")
    let bad_empty = !is_allowed_op("")

    let mut custom: vec[str] = []
    custom.push("add")
    custom.push("replace")
    let r_custom_ok = validate_operation_with_allowlist("add", custom)
    let r_custom_denied = validate_operation_with_allowlist("remove", custom)
    let r_custom_invalid = validate_operation_with_allowlist("bogus", custom)
    return ok_all && bad_case && bad_merge && bad_del && bad_empty
        && r_custom_ok.ok
        && !r_custom_denied.ok && str_eq(r_custom_denied.err, "operation_not_allowed")
        && !r_custom_invalid.ok && str_eq(r_custom_invalid.err, "invalid_operation")
}

pub fn test_crlf_rejection_everywhere() -> bool uses [] {
    let r_ptr_cr = validate_pointer("/a\rb", 8)
    let r_ptr_lf = validate_pointer("/a\nb", 8)
    let r_ptr_crlf = validate_pointer("/a\r\nb", 8)
    let r_op_crlf = validate_operation("add\r\n")
    let r_from_crlf = validate_patch_op(patch_op_new("copy", "/dst", "/src\n"), 8)
    let r_depth_crlf = pointer_depth("/a\nb")
    return !r_ptr_cr.ok && str_eq(r_ptr_cr.err, "crlf_forbidden")
        && !r_ptr_lf.ok && str_eq(r_ptr_lf.err, "crlf_forbidden")
        && !r_ptr_crlf.ok && str_eq(r_ptr_crlf.err, "crlf_forbidden")
        && !r_op_crlf.ok && str_eq(r_op_crlf.err, "crlf_forbidden")
        && !r_from_crlf.ok && str_eq(r_from_crlf.err, "crlf_forbidden")
        && r_depth_crlf == -1
}

pub fn test_move_copy_from_and_prefix_guard() -> bool uses [] {
    let r_copy_ok = validate_patch_op(patch_op_new("copy", "/b", "/a"), 8)
    let r_copy_root_from = validate_patch_op(patch_op_new("copy", "/backup", ""), 8)
    let r_move_bad_from_esc = validate_patch_op(patch_op_new("move", "/b", "/a~2"), 8)
    let r_move_proto_from = validate_patch_op(patch_op_new("move", "/b", "/__proto__"), 8)
    let r_move_desc = validate_patch_op(patch_op_new("move", "/a/b", "/a"), 8)
    let r_move_sibling = validate_patch_op(patch_op_new("move", "/ab", "/a"), 8)
    let r_move_root_desc = validate_patch_op(patch_op_new("move", "/child", ""), 8)
    return r_copy_ok.ok
        && r_copy_root_from.ok
        && !r_move_bad_from_esc.ok && str_eq(r_move_bad_from_esc.err, "invalid_pointer_escape")
        && !r_move_proto_from.ok && str_eq(r_move_proto_from.err, "forbidden_segment")
        && !r_move_desc.ok && str_eq(r_move_desc.err, "move_into_descendant")
        && r_move_sibling.ok
        && !r_move_root_desc.ok && str_eq(r_move_root_desc.err, "move_into_descendant")
}

pub fn test_patch_batch_validation() -> bool uses [] {
    let mut ops_ok: vec[PatchOp] = []
    ops_ok.push(simple_patch_op("test", "/version"))
    ops_ok.push(simple_patch_op("replace", "/users/0/role"))
    ops_ok.push(simple_patch_op("add", "/tags/-"))

    let mut ops_bad: vec[PatchOp] = []
    ops_bad.push(simple_patch_op("add", "/safe"))
    ops_bad.push(simple_patch_op("replace", "/nested/constructor"))

    let mut allowed: vec[str] = []
    allowed.push("test")
    allowed.push("replace")

    let r_ok = validate_patch_batch(ops_ok, 8)
    let r_bad = validate_patch_batch(ops_bad, 8)
    let r_restrict = validate_patch_batch_with_allowlist(ops_ok, allowed, 8)
    return r_ok.ok
        && !r_bad.ok && str_eq(r_bad.err, "forbidden_segment")
        && !r_restrict.ok && str_eq(r_restrict.err, "operation_not_allowed")
}

pub fn test_default_depth_helper() -> bool uses [] {
    let r_ok = validate_pointer_default("/a/b/c")
    return default_max_depth() == 16
        && r_ok.ok
        && is_valid_pointer("/x/y", 2)
        && !is_valid_pointer("/x/y/z", 2)
}
