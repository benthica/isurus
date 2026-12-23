mod json_patch_guard

// RFC 6902 JSON Patch operation & RFC 6901 JSON Pointer validator.
// Zero-capability (`allow = []`) pure package enforcing:
// - RFC 6901 pointer syntax (empty or leading `/`, strict `~0`/`~1` escapes)
// - Configurable path segment depth cap
// - RFC 6902 operation allowlist (`add`, `remove`, `replace`, `test`, `move`, `copy`)
// - Forbidden prototype/sensitive segments (`__proto__`, `constructor`, `prototype`)
// - CRLF rejection across operations, pointers, and `from` fields
// - RFC 6902 §4.4 move self-descendant prevention

pub struct PatchValidationResult {
    ok: bool,
    err: str,
}

pub struct PatchOp {
    op: str,
    path: str,
    from: str,
}

fn val_ok() -> PatchValidationResult
    uses []
{
    return PatchValidationResult { ok: true, err: "" }
}

fn val_err(code: str) -> PatchValidationResult
    uses []
{
    return PatchValidationResult { ok: false, err: code }
}

// Default maximum JSON Pointer segment depth.
pub fn default_max_depth() -> i64
    uses []
{
    return 16
}

// Constructors for PatchOp.
pub fn patch_op_new(op: str, path: str, from: str) -> PatchOp
    uses []
{
    return PatchOp { op: op, path: path, from: from }
}

pub fn simple_patch_op(op: str, path: str) -> PatchOp
    uses []
{
    return PatchOp { op: op, path: path, from: "" }
}

// ── Character & injection guards ──────────────────────────────────────────────

// Returns true if `s` contains CR (`\r`) or LF (`\n`).
pub fn has_crlf(s: str) -> bool
    uses []
{
    return str_contains(s, "\r") || str_contains(s, "\n")
}

fn starts_with(s: str, prefix: str) -> bool
    uses []
{
    let n = str_len(s)
    let p = str_len(prefix)
    if p > n {
        return false
    }
    return str_eq(str_slice(s, 0, p), prefix)
}

// ── RFC 6901 escape helpers ───────────────────────────────────────────────────

// Validates that every `~` in `s` is strictly followed by `0` (`~0`) or `1` (`~1`).
// Rejects bare trailing `~` and invalid escapes such as `~2`, `~a`, or `~~`.
pub fn has_valid_escapes(s: str) -> bool
    uses []
{
    let n = str_len(s)
    let mut i = 0
    while i < n {
        let ch = str_slice(s, i, i + 1)
        if str_eq(ch, "~") {
            if i + 1 >= n {
                return false
            }
            let next = str_slice(s, i + 1, i + 2)
            if !str_eq(next, "0") && !str_eq(next, "1") {
                return false
            }
            i = i + 2
        } else {
            i = i + 1
        }
    }
    return true
}

// Unescapes a single RFC 6901 reference token in one pass (`~1` -> `/`, `~0` -> `~`).
// Single-pass decoding prevents `~01` from being erroneously decoded as `/`.
pub fn unescape_segment(seg: str) -> str
    uses []
{
    let n = str_len(seg)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(seg, i, i + 1)
        if str_eq(ch, "~") && i + 1 < n {
            let next = str_slice(seg, i + 1, i + 2)
            if str_eq(next, "1") {
                out = str_concat(out, "/")
                i = i + 2
            } else if str_eq(next, "0") {
                out = str_concat(out, "~")
                i = i + 2
            } else {
                out = str_concat(out, ch)
                i = i + 1
            }
        } else {
            out = str_concat(out, ch)
            i = i + 1
        }
    }
    return out
}

// Escapes a raw segment into an RFC 6901 reference token (`~` -> `~0`, `/` -> `~1`).
pub fn escape_segment(seg: str) -> str
    uses []
{
    let n = str_len(seg)
    let mut out = ""
    let mut i = 0
    while i < n {
        let ch = str_slice(seg, i, i + 1)
        if str_eq(ch, "~") {
            out = str_concat(out, "~0")
        } else if str_eq(ch, "/") {
            out = str_concat(out, "~1")
        } else {
            out = str_concat(out, ch)
        }
        i = i + 1
    }
    return out
}

// ── Forbidden segment policy ──────────────────────────────────────────────────

// Returns true if a decoded segment name targets prototype-pollution or sensitive keys.
pub fn is_forbidden_segment(seg: str) -> bool
    uses []
{
    return str_eq(seg, "__proto__")
        || str_eq(seg, "constructor")
        || str_eq(seg, "prototype")
}

// Splits a syntactically valid RFC 6901 pointer into unescaped reference tokens.
// Empty string `""` returns an empty vec (depth 0).
// `"/"` returns `[""]` (depth 1).
// Returns an empty vec if the pointer is invalid or contains CRLF.
pub fn parse_pointer_segments(ptr: str) -> vec[str]
    uses []
{
    let mut segs: vec[str] = []
    let n = str_len(ptr)
    if n == 0 || has_crlf(ptr) || !starts_with(ptr, "/") || !has_valid_escapes(ptr) {
        return segs
    }

    let mut start = 1
    let mut i = 1
    while i <= n {
        let at_end = i == n
        let mut is_sep = at_end
        if !at_end {
            is_sep = str_eq(str_slice(ptr, i, i + 1), "/")
        }
        if is_sep {
            let raw = str_slice(ptr, start, i)
            segs.push(unescape_segment(raw))
            start = i + 1
        }
        i = i + 1
    }
    return segs
}

// Returns the number of path segments in a valid RFC 6901 pointer.
// Empty string `""` has depth 0. Returns -1 for invalid pointers or CRLF.
pub fn pointer_depth(ptr: str) -> i64
    uses []
{
    let n = str_len(ptr)
    if has_crlf(ptr) {
        return -1
    }
    if n == 0 {
        return 0
    }
    if !starts_with(ptr, "/") || !has_valid_escapes(ptr) {
        return -1
    }
    let mut count = 0
    let mut i = 0
    while i < n {
        if str_eq(str_slice(ptr, i, i + 1), "/") {
            count = count + 1
        }
        i = i + 1
    }
    return count
}

// Returns true if any decoded segment in `ptr` is forbidden.
pub fn has_forbidden_segment(ptr: str) -> bool
    uses []
{
    let segs = parse_pointer_segments(ptr)
    let count = segs.len()
    let mut i = 0
    while i < count {
        if is_forbidden_segment(segs[i]) {
            return true
        }
        i = i + 1
    }
    return false
}

// ── RFC 6901 pointer validation ───────────────────────────────────────────────

// Validates an RFC 6901 JSON Pointer against:
// - CRLF rejection (`crlf_forbidden`)
// - Non-negative depth cap (`invalid_max_depth`)
// - Leading `/` requirement for non-empty pointers (`invalid_pointer_prefix`)
// - Strict `~0` / `~1` escape sequences (`invalid_pointer_escape`)
// - Segment depth cap (`pointer_depth_exceeded`)
// - Forbidden prototype/sensitive segments (`forbidden_segment`)
pub fn validate_pointer(ptr: str, max_depth: i64) -> PatchValidationResult
    uses []
{
    if has_crlf(ptr) {
        return val_err("crlf_forbidden")
    }
    if max_depth < 0 {
        return val_err("invalid_max_depth")
    }
    if str_len(ptr) == 0 {
        return val_ok()
    }
    if !starts_with(ptr, "/") {
        return val_err("invalid_pointer_prefix")
    }
    if !has_valid_escapes(ptr) {
        return val_err("invalid_pointer_escape")
    }
    let segs = parse_pointer_segments(ptr)
    let depth = segs.len()
    if depth > max_depth {
        return val_err("pointer_depth_exceeded")
    }
    let mut i = 0
    while i < depth {
        if is_forbidden_segment(segs[i]) {
            return val_err("forbidden_segment")
        }
        i = i + 1
    }
    return val_ok()
}

pub fn validate_pointer_default(ptr: str) -> PatchValidationResult
    uses []
{
    return validate_pointer(ptr, default_max_depth())
}

pub fn is_valid_pointer(ptr: str, max_depth: i64) -> bool
    uses []
{
    return validate_pointer(ptr, max_depth).ok
}

// Returns true if `prefix` is a proper RFC 6901 ancestor of `target`
// on segment boundaries (e.g. `""` < `"/a"`, `"/a"` < `"/a/b"`, NOT `"/a"` < `"/ab"`).
pub fn is_proper_prefix(prefix: str, target: str) -> bool
    uses []
{
    let pn = str_len(prefix)
    let tn = str_len(target)
    if tn <= pn {
        return false
    }
    if pn == 0 {
        return starts_with(target, "/")
    }
    if !starts_with(target, prefix) {
        return false
    }
    return str_eq(str_slice(target, pn, pn + 1), "/")
}

// ── RFC 6902 operation allowlist ──────────────────────────────────────────────

// Returns true if `op` is one of the 6 standard RFC 6902 operations (case-sensitive).
pub fn is_allowed_op(op: str) -> bool
    uses []
{
    if has_crlf(op) {
        return false
    }
    return str_eq(op, "add")
        || str_eq(op, "remove")
        || str_eq(op, "replace")
        || str_eq(op, "test")
        || str_eq(op, "move")
        || str_eq(op, "copy")
}

// Returns true if `op` requires a `from` JSON Pointer (`move` or `copy`).
pub fn op_requires_from(op: str) -> bool
    uses []
{
    return str_eq(op, "move") || str_eq(op, "copy")
}

pub fn validate_operation(op: str) -> PatchValidationResult
    uses []
{
    if has_crlf(op) {
        return val_err("crlf_forbidden")
    }
    if !is_allowed_op(op) {
        return val_err("invalid_operation")
    }
    return val_ok()
}

pub fn validate_operation_with_allowlist(op: str, allowed: vec[str]) -> PatchValidationResult
    uses []
{
    let base = validate_operation(op)
    if !base.ok {
        return base
    }
    let count = allowed.len()
    let mut i = 0
    while i < count {
        if str_eq(allowed[i], op) {
            return val_ok()
        }
        i = i + 1
    }
    return val_err("operation_not_allowed")
}

// ── RFC 6902 patch operation & batch validation ───────────────────────────────

pub fn validate_patch_op(patch: PatchOp, max_depth: i64) -> PatchValidationResult
    uses []
{
    let op_res = validate_operation(patch.op)
    if !op_res.ok {
        return op_res
    }
    let path_res = validate_pointer(patch.path, max_depth)
    if !path_res.ok {
        return path_res
    }
    if has_crlf(patch.from) {
        return val_err("crlf_forbidden")
    }
    if op_requires_from(patch.op) {
        let from_res = validate_pointer(patch.from, max_depth)
        if !from_res.ok {
            return from_res
        }
        if str_eq(patch.op, "move") && is_proper_prefix(patch.from, patch.path) {
            return val_err("move_into_descendant")
        }
    } else if str_len(patch.from) > 0 {
        let from_res = validate_pointer(patch.from, max_depth)
        if !from_res.ok {
            return from_res
        }
    }
    return val_ok()
}

pub fn validate_patch_op_with_allowlist(
    patch: PatchOp,
    allowed_ops: vec[str],
    max_depth: i64,
) -> PatchValidationResult
    uses []
{
    let op_res = validate_operation_with_allowlist(patch.op, allowed_ops)
    if !op_res.ok {
        return op_res
    }
    return validate_patch_op(patch, max_depth)
}

pub fn validate_patch_batch(ops: vec[PatchOp], max_depth: i64) -> PatchValidationResult
    uses []
{
    let count = ops.len()
    let mut i = 0
    while i < count {
        let res = validate_patch_op(ops[i], max_depth)
        if !res.ok {
            return res
        }
        i = i + 1
    }
    return val_ok()
}

pub fn validate_patch_batch_with_allowlist(
    ops: vec[PatchOp],
    allowed_ops: vec[str],
    max_depth: i64,
) -> PatchValidationResult
    uses []
{
    let count = ops.len()
    let mut i = 0
    while i < count {
        let res = validate_patch_op_with_allowlist(ops[i], allowed_ops, max_depth)
        if !res.ok {
            return res
        }
        i = i + 1
    }
    return val_ok()
}
