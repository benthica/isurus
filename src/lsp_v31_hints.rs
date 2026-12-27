// Isurus v3.1 Track 2 (Ecosystem & Tooling) — LSP Hover & Inlay Hints Helpers
// Zero external dependencies (std only).
//
// Displays:
//   - Inferred `uses [...]` capabilities (highlighting undeclared vs pure)
//   - `#[no_heap]` status (explicit or inferred)
//   - Perceus borrowed-parameter badges (`&borrowed`) for RC-typed parameters
//
// Matches the JSON-RPC 2.0 conventions of `src/lsp.rs` (see `INTEGRATION.md`).

use crate::diag::json_escape;
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct ParamHint {
    pub name: String,
    pub ty: String,
    /// Zero-based line of the parameter declaration.
    pub line_zero: usize,
    /// Zero-based character offset immediately after the parameter type (where badge attaches).
    pub end_char: usize,
    #[allow(dead_code)]
    pub is_rc_like: bool,
    pub is_borrowed: bool,
    pub borrow_note: String,
}

#[derive(Debug, Clone)]
pub struct FnHintInfo {
    pub name: String,
    /// Zero-based line of the `fn` signature.
    pub line_zero: usize,
    /// Zero-based end character offset of the signature header line.
    pub header_end_char: usize,
    pub ret_ty: String,
    pub params: Vec<ParamHint>,
    pub declared_uses: Vec<String>,
    pub inferred_uses: Vec<String>,
    pub explicit_no_heap: bool,
    pub inferred_no_heap: bool,
    pub no_heap_reason: String,
}

const CAP_PREFIXES: &[(&str, &str)] = &[
    ("fs.", "fs"),
    ("net.", "net"),
    ("env.", "env"),
    ("proc.", "proc"),
    ("io.", "io"),
    ("clock.", "clock"),
    ("rand.", "rand"),
    ("gpu.", "gpu"),
    ("ffi.", "ffi"),
];

const V34_CALL_CAPS: &[(&str, &str)] = &[
    ("fs_read(", "FS.Read"),
    ("fs_write(", "FS.Write"),
    ("http_get(", "Net.Http"),
    ("http_post(", "Net.Http"),
    ("httpd_listen(", "Net.Listen"),
    ("http_server_bind(", "Net.Listen"),
    ("print(", "IO"),
    ("println(", "IO"),
    ("env_get(", "Env"),
    ("clock_now_ms(", "Clock"),
    ("csprng_u64(", "Crypto.Rng"),
    ("pqc_mldsa_keygen(", "Crypto.Rng"),
    ("pqc_mlkem_keygen(", "Crypto.Rng"),
    ("pqc_xwing_keygen(", "Crypto.Rng"),
    ("pg_pool(", "Net"),
    ("pg_exec(", "Net"),
];

fn is_rc_like_type(ty: &str) -> bool {
    let t = ty.trim();
    if matches!(t, "i64" | "u8" | "u32" | "u64" | "f32" | "f64" | "bool" | "unit") {
        return false;
    }
    t.starts_with("vec[")
        || t.starts_with("map[")
        || t.starts_with("tensor[")
        || t.starts_with("bytes[")
        || t == "str"
        || t.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn strip_comments_and_strings(body: &str) -> String {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            out.push(' ');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }
        if let Some(ch) = body[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn infer_uses(body: &str) -> Vec<String> {
    let cleaned = strip_comments_and_strings(body);
    let mut caps = BTreeSet::new();
    for (prefix, cap) in CAP_PREFIXES {
        if cleaned.contains(prefix) {
            caps.insert((*cap).to_string());
        }
    }
    for (call, cap) in V34_CALL_CAPS {
        if cleaned.contains(call) {
            caps.insert((*cap).to_string());
        }
    }
    caps.into_iter().collect()
}

fn infer_no_heap_status(ret_ty: &str, body: &str, explicit: bool) -> (bool, String) {
    if explicit {
        return (true, "explicit #[no_heap]".to_string());
    }
    if ret_ty.starts_with("vec[") || ret_ty.starts_with("map[") {
        return (false, format!("returns heap type `{}`", ret_ty));
    }
    for marker in ["vec_new(", "map_new(", "spawn(", "str_concat(", "alloc("] {
        if body.contains(marker) {
            return (false, format!("calls `{}`", marker.trim_end_matches('(')));
        }
    }
    (true, "no heap allocations detected".to_string())
}

fn is_param_consumed_or_escaped(param_name: &str, body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.is_empty() {
            continue;
        }
        // Returned directly
        if let Some(ret_expr) = trimmed.strip_prefix("return ") {
            let expr = ret_expr.trim_end_matches(';').trim();
            if expr == param_name {
                return Some("returned by value (owned)".to_string());
            }
        }
        // Moved into mutating call or container push
        for sink in ["push(", "insert(", "drop(", "move("] {
            if let Some(idx) = trimmed.find(sink) {
                let args = &trimmed[idx + sink.len()..];
                if contains_ident(args, param_name) {
                    return Some(format!("passed to `{}` (owned)", sink.trim_end_matches('(')));
                }
            }
        }
    }
    None
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(ident) {
        let idx = start + rel;
        let end = idx + ident.len();
        let prev_ok = idx == 0
            || !haystack.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && haystack.as_bytes()[idx - 1] != b'_';
        let next_ok = end == haystack.len()
            || !haystack.as_bytes()[end].is_ascii_alphanumeric()
                && haystack.as_bytes()[end] != b'_';
        if prev_ok && next_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn extract_block(src: &str, open_brace_idx: usize) -> (String, usize) {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = open_brace_idx;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
        } else if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return (src[open_brace_idx + 1..i].to_string(), i + 1);
            }
        }
        i += 1;
    }
    (src[open_brace_idx + 1..].to_string(), src.len())
}

fn line_and_col_zero(src: &str, byte_idx: usize) -> (usize, usize) {
    let prefix = &src[..byte_idx];
    let line = prefix.bytes().filter(|&b| b == b'\n').count();
    let col = prefix.rfind('\n').map(|nl| byte_idx - nl - 1).unwrap_or(byte_idx);
    (line, col)
}

fn parse_uses_clause(sig_tail: &str) -> Vec<String> {
    let Some(u_idx) = sig_tail.find("uses") else {
        return Vec::new();
    };
    let rest = &sig_tail[u_idx + 4..];
    let Some(open) = rest.find('[') else {
        return Vec::new();
    };
    let Some(close) = rest[open + 1..].find(']') else {
        return Vec::new();
    };
    rest[open + 1..open + 1 + close]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn analyze_module_hints(text: &str) -> Vec<FnHintInfo> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut pending_no_heap = false;

    while pos < text.len() {
        let line_end = text[pos..].find('\n').map(|i| pos + i).unwrap_or(text.len());
        let line = text[pos..line_end].trim();

        if line.is_empty() || line.starts_with("//") {
            pos = (line_end + 1).min(text.len());
            continue;
        }
        if line.starts_with("#[no_heap]") {
            pending_no_heap = true;
            pos = (line_end + 1).min(text.len());
            continue;
        }
        if line.starts_with("#[") {
            pos = (line_end + 1).min(text.len());
            continue;
        }

        if let Some(after_fn) = line
            .strip_prefix("pub async fn ")
            .or_else(|| line.strip_prefix("async fn "))
            .or_else(|| line.strip_prefix("pub fn "))
            .or_else(|| line.strip_prefix("fn "))
        {
            let line_zero = line_and_col_zero(text, pos).0;
            let header_end_char = text[pos..line_end].trim_end_matches('\r').len();
            let name: String = after_fn
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if let Some(rel_lparen) = text[pos..].find('(') {
                let lparen = pos + rel_lparen;
                let Some(rel_rparen) = text[lparen..].find(')') else {
                    pos = (line_end + 1).min(text.len());
                    continue;
                };
                let rparen = lparen + rel_rparen;
                let Some(rel_open) = text[rparen..].find('{') else {
                    pos = (line_end + 1).min(text.len());
                    continue;
                };
                let open_idx = rparen + rel_open;
                let sig_tail = text[rparen + 1..open_idx].trim();
                let (ret_ty, declared_uses) = if let Some(arrow) = sig_tail.find("->") {
                    let after_arrow = sig_tail[arrow + 2..].trim();
                    let find_clause = |s: &str, kw: &str| -> Option<usize> {
                        let mut from = 0;
                        while let Some(rel) = s[from..].find(kw) {
                            let idx = from + rel;
                            let end = idx + kw.len();
                            let prev_ok = idx == 0
                                || (!s.as_bytes()[idx - 1].is_ascii_alphanumeric()
                                    && s.as_bytes()[idx - 1] != b'_');
                            let next_ok = end == s.len()
                                || (!s.as_bytes()[end].is_ascii_alphanumeric()
                                    && s.as_bytes()[end] != b'_');
                            if prev_ok && next_ok {
                                return Some(idx);
                            }
                            from = idx + 1;
                        }
                        None
                    };
                    let ret_end = [
                        find_clause(after_arrow, "uses"),
                        find_clause(after_arrow, "pre"),
                        find_clause(after_arrow, "post"),
                    ]
                    .into_iter()
                    .flatten()
                    .min()
                    .unwrap_or(after_arrow.len());
                    (
                        after_arrow[..ret_end].trim().to_string(),
                        parse_uses_clause(&after_arrow[ret_end..]),
                    )
                } else {
                    ("unit".to_string(), parse_uses_clause(sig_tail))
                };

                let (body, next_pos) = extract_block(text, open_idx);
                let inferred_uses = infer_uses(&body);
                let (inferred_no_heap, no_heap_reason) =
                    infer_no_heap_status(&ret_ty, &body, pending_no_heap);

                // Parse params with exact positions
                let params_src = &text[lparen + 1..rparen];
                let mut params = Vec::new();
                let mut depth = 0usize;
                let mut seg_start = 0usize;
                for (i, ch) in params_src.char_indices() {
                    match ch {
                        '[' | '(' | '<' => depth += 1,
                        ']' | ')' | '>' => depth = depth.saturating_sub(1),
                        ',' if depth == 0 => {
                            if let Some(p) = build_param_hint(
                                text,
                                lparen + 1 + seg_start,
                                &params_src[seg_start..i],
                                &body,
                            ) {
                                params.push(p);
                            }
                            seg_start = i + 1;
                        }
                        _ => {}
                    }
                }
                if let Some(p) = build_param_hint(
                    text,
                    lparen + 1 + seg_start,
                    &params_src[seg_start..],
                    &body,
                ) {
                    params.push(p);
                }

                out.push(FnHintInfo {
                    name,
                    line_zero,
                    header_end_char,
                    ret_ty,
                    params,
                    declared_uses,
                    inferred_uses,
                    explicit_no_heap: pending_no_heap,
                    inferred_no_heap,
                    no_heap_reason,
                });
                pending_no_heap = false;
                pos = next_pos;
                continue;
            }
        }

        pending_no_heap = false;
        pos = (line_end + 1).min(text.len());
    }
    out
}

fn build_param_hint(full_src: &str, seg_abs_start: usize, seg: &str, body: &str) -> Option<ParamHint> {
    let trimmed = seg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lead_ws = seg.find(trimmed).unwrap_or(0);
    let colon = trimmed.find(':')?;
    let name = trimmed[..colon].trim().to_string();
    let ty = trimmed[colon + 1..].trim().to_string();
    if name.is_empty() || ty.is_empty() {
        return None;
    }
    let abs_end = seg_abs_start + lead_ws + trimmed.len();
    let (line_zero, end_char) = line_and_col_zero(full_src, abs_end);
    let is_rc_like = is_rc_like_type(&ty);
    let (is_borrowed, borrow_note) = if !is_rc_like {
        (false, "copy scalar".to_string())
    } else if let Some(reason) = is_param_consumed_or_escaped(&name, body) {
        (false, reason)
    } else {
        (true, "Perceus borrowed (read-only, no RC bump)".to_string())
    };
    Some(ParamHint {
        name,
        ty,
        line_zero,
        end_char,
        is_rc_like,
        is_borrowed,
        borrow_note,
    })
}

/// Extended markdown hover string augmenting `src/lsp.rs::format_fn_hover`.
pub fn format_v31_fn_hover(info: &FnHintInfo) -> String {
    let declared = if info.declared_uses.is_empty() {
        "pure".to_string()
    } else {
        format!("uses [{}]", info.declared_uses.join(", "))
    };
    let inferred = if info.inferred_uses.is_empty() {
        "pure".to_string()
    } else {
        format!("uses [{}]", info.inferred_uses.join(", "))
    };
    let heap_badge = if info.inferred_no_heap {
        if info.explicit_no_heap {
            "`#[no_heap]` (verified)".to_string()
        } else {
            "`#[no_heap]` (eligible)".to_string()
        }
    } else {
        format!("`heap` ({})", info.no_heap_reason)
    };

    let param_sig: Vec<String> = info
        .params
        .iter()
        .map(|p| {
            if p.is_borrowed {
                format!("{}: {} /* &borrowed */", p.name, p.ty)
            } else {
                format!("{}: {}", p.name, p.ty)
            }
        })
        .collect();

    let mut md = format!(
        "fn {} ({}) — inferred: {}\n\nMemory: {}\n\n`fn {}({}) -> {}`",
        info.name,
        declared,
        inferred,
        heap_badge,
        info.name,
        param_sig.join(", "),
        info.ret_ty
    );

    let borrowed: Vec<&str> = info
        .params
        .iter()
        .filter(|p| p.is_borrowed)
        .map(|p| p.name.as_str())
        .collect();
    if !borrowed.is_empty() {
        md.push_str(&format!("\n\nPerceus borrowed params: `{}`", borrowed.join("`, `")));
    }
    md
}

/// Advertised server capability fragment for `src/lsp.rs` `initialize`.
pub fn v31_server_capabilities_fragment() -> &'static str {
    r#""inlayHintProvider":true"#
}

fn infer_let_expr_type(
    expr: &str,
    env: &std::collections::HashMap<String, String>,
    fn_rets: &std::collections::HashMap<String, String>,
) -> Option<String> {
    let e = expr.trim().trim_end_matches(';').trim();
    if e.is_empty() {
        return None;
    }
    // Strip outer parentheses
    if e.starts_with('(') && e.ends_with(')') && e.len() > 2 {
        return infer_let_expr_type(&e[1..e.len() - 1], env, fn_rets);
    }
    // await expr
    if let Some(rest) = e.strip_prefix("await ") {
        let inner = infer_let_expr_type(rest, env, fn_rets)?;
        if let Some(t) = inner.strip_prefix("Task[").and_then(|s| s.strip_suffix(']')) {
            return Some(t.to_string());
        }
        return Some(inner);
    }
    // spawn expr
    if e.starts_with("spawn ") || e.starts_with("spawn(") {
        return Some("Task[_]".to_string());
    }
    // String / f-string literal
    if (e.starts_with('"') && e.ends_with('"') && e.len() >= 2)
        || (e.starts_with("f\"") && e.ends_with('"') && e.len() >= 3)
    {
        return Some("str".to_string());
    }
    // Boolean literal
    if e == "true" || e == "false" {
        return Some("bool".to_string());
    }
    // None
    if e == "None" || e == "none" {
        return Some("opt[_]".to_string());
    }
    // Some(x) / Ok(x) / Err(x)
    for (prefix, wrap_open, wrap_close) in [
        ("Some(", "opt[", "]"),
        ("some(", "opt[", "]"),
        ("Ok(", "res[", ", _]"),
        ("ok(", "res[", ", _]"),
        ("Err(", "res[_, ", "]"),
        ("err(", "res[_, ", "]"),
    ] {
        if let Some(inner) = e.strip_prefix(prefix).and_then(|s| s.strip_suffix(')')) {
            let inner_ty =
                infer_let_expr_type(inner, env, fn_rets).unwrap_or_else(|| "_".to_string());
            return Some(format!("{}{}{}", wrap_open, inner_ty, wrap_close));
        }
    }
    // Array / Vec literal
    if e.starts_with('[') && e.ends_with(']') {
        let inner = e[1..e.len() - 1].trim();
        if inner.is_empty() {
            return Some("vec[_]".to_string());
        }
        let first = inner.split(',').next().unwrap_or("").trim();
        let elem_ty = infer_let_expr_type(first, env, fn_rets).unwrap_or_else(|| "_".to_string());
        return Some(format!("vec[{}]", elem_ty));
    }
    // Float literal
    let num_candidate = e.strip_prefix('-').unwrap_or(e);
    if !num_candidate.is_empty()
        && num_candidate.contains('.')
        && num_candidate
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '_')
        && num_candidate.matches('.').count() == 1
    {
        return Some("f64".to_string());
    }
    // Integer literal
    if !num_candidate.is_empty()
        && num_candidate
            .chars()
            .all(|c| c.is_ascii_digit() || c == '_')
        && num_candidate.chars().any(|c| c.is_ascii_digit())
    {
        return Some("i64".to_string());
    }
    // Known boolean expressions (comparisons / logical ops outside quotes)
    if !e.starts_with('"')
        && (e.contains(" == ")
            || e.contains(" != ")
            || e.contains(" <= ")
            || e.contains(" >= ")
            || e.contains(" && ")
            || e.contains(" || ")
            || e.starts_with('!'))
    {
        return Some("bool".to_string());
    }
    // Variable reference in local env
    if e.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        if let Some(ty) = env.get(e) {
            return Some(ty.clone());
        }
    }
    // Function call `name(...)`
    if let Some(lparen) = e.find('(') {
        if e.ends_with(')') {
            let callee = e[..lparen].trim();
            if callee == "vec_new" || callee == "Vec::new" {
                return Some("vec[_]".to_string());
            }
            if callee == "map_new" || callee == "Map::new" {
                return Some("map[str, _]".to_string());
            }
            if matches!(callee, "len" | "str_len" | "vec_len" | "map_len") {
                return Some("i64".to_string());
            }
            if matches!(callee, "str_concat" | "to_string" | "read_file" | "http_get") {
                return Some("str".to_string());
            }
            if let Some(ret) = fn_rets.get(callee) {
                return Some(ret.clone());
            }
        }
    }
    // Struct literal `TypeName { ... }`
    if let Some(brace) = e.find('{') {
        let name = e[..brace].trim();
        if !name.is_empty()
            && name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some(name.to_string());
        }
    }
    // Simple arithmetic fallback
    if e.contains(" + ") || e.contains(" - ") || e.contains(" * ") || e.contains(" / ") || e.contains(" % ") {
        let lhs = e.split(['+', '-', '*', '/', '%']).next().unwrap_or("").trim();
        if let Some(lhs_ty) = infer_let_expr_type(lhs, env, fn_rets) {
            return Some(lhs_ty);
        }
    }
    None
}

fn collect_let_type_hints(
    text: &str,
    hints_info: &[FnHintInfo],
    start_line_zero: usize,
    end_line_zero: usize,
    items: &mut Vec<String>,
) {
    let mut fn_rets = std::collections::HashMap::new();
    let mut fn_params_by_line = std::collections::HashMap::new();
    for f in hints_info {
        fn_rets.insert(f.name.clone(), f.ret_ty.clone());
        let mut pmap = std::collections::HashMap::new();
        for p in &f.params {
            pmap.insert(p.name.clone(), p.ty.clone());
        }
        fn_params_by_line.insert(f.line_zero, pmap);
    }

    let mut env = std::collections::HashMap::new();
    for (line_idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(pmap) = fn_params_by_line.get(&line_idx) {
            env = pmap.clone();
        }
        let Some(after_let_kw) = trimmed.strip_prefix("let ") else {
            continue;
        };
        let after_mut = after_let_kw.strip_prefix("mut ").unwrap_or(after_let_kw);
        let ident: String = after_mut
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if ident.is_empty() || ident == "_" {
            continue;
        }
        let rest = after_mut[ident.len()..].trim_start();
        // Skip explicitly typed bindings: `let x: T = ...`
        if rest.starts_with(':') {
            if let Some(eq_idx) = rest.find('=') {
                let ty = rest[1..eq_idx].trim();
                if !ty.is_empty() {
                    env.insert(ident, ty.to_string());
                }
            }
            continue;
        }
        let Some(rhs) = rest.strip_prefix('=') else {
            continue;
        };
        // Avoid matching `==`
        if rhs.starts_with('=') {
            continue;
        }
        if let Some(inferred_ty) = infer_let_expr_type(rhs, &env, &fn_rets) {
            env.insert(ident.clone(), inferred_ty.clone());
            if line_idx >= start_line_zero && line_idx <= end_line_zero {
                let leading_ws = raw_line.len() - trimmed.len();
                let let_prefix_len = if after_let_kw.starts_with("mut ") {
                    8 // "let mut "
                } else {
                    4 // "let "
                };
                let end_char = leading_ws + let_prefix_len + ident.len();
                let label = format!(": {}", inferred_ty);
                let tooltip = format!("Inferred type for `{}`: `{}`", ident, inferred_ty);
                items.push(format!(
                    "{{\"position\":{{\"line\":{},\"character\":{}}},\"label\":\"{}\",\"kind\":1,\"paddingLeft\":false,\"paddingRight\":false,\"tooltip\":\"{}\"}}",
                    line_idx,
                    end_char,
                    json_escape(&label),
                    json_escape(&tooltip)
                ));
            }
        }
    }
}

/// Produce LSP 3.17 `InlayHint[]` JSON filtered to `[start_line_zero, end_line_zero]`.
pub fn inlay_hints_json(text: &str, start_line_zero: usize, end_line_zero: usize) -> String {
    let hints_info = analyze_module_hints(text);
    let mut items = Vec::new();

    for f in &hints_info {
        // Perceus borrowed-parameter badges
        for p in &f.params {
            if p.is_borrowed && p.line_zero >= start_line_zero && p.line_zero <= end_line_zero {
                items.push(format!(
                    "{{\"position\":{{\"line\":{},\"character\":{}}},\"label\":\" &borrowed\",\"kind\":1,\"paddingLeft\":false,\"paddingRight\":false,\"tooltip\":\"{}\"}}",
                    p.line_zero,
                    p.end_char,
                    json_escape(&p.borrow_note)
                ));
            }
        }

        // Signature-level inferred uses + #[no_heap] badge
        if f.line_zero >= start_line_zero && f.line_zero <= end_line_zero {
            let inferred_label = if f.inferred_uses.is_empty() {
                "pure".to_string()
            } else {
                format!("uses [{}]", f.inferred_uses.join(", "))
            };
            let heap_label = if f.inferred_no_heap {
                "#[no_heap]"
            } else {
                "heap"
            };
            let declared_set: BTreeSet<&str> = f.declared_uses.iter().map(|s| s.as_str()).collect();
            let undeclared: Vec<&str> = f
                .inferred_uses
                .iter()
                .map(|s| s.as_str())
                .filter(|c| !declared_set.contains(c))
                .collect();
            let warn_suffix = if undeclared.is_empty() {
                String::new()
            } else {
                format!(" !undeclared:[{}]", undeclared.join(", "))
            };
            let label = format!(" // {} | {}{}", inferred_label, heap_label, warn_suffix);
            let tooltip = format!(
                "Inferred capabilities: {}; Memory: {}",
                inferred_label, f.no_heap_reason
            );
            items.push(format!(
                "{{\"position\":{{\"line\":{},\"character\":{}}},\"label\":\"{}\",\"kind\":1,\"paddingLeft\":true,\"paddingRight\":false,\"tooltip\":\"{}\"}}",
                f.line_zero,
                f.header_end_char,
                json_escape(&label),
                json_escape(&tooltip)
            ));
        }
    }

    // Type inlay hints for untyped `let` bindings
    collect_let_type_hints(text, &hints_info, start_line_zero, end_line_zero, &mut items);

    format!("[{}]", items.join(","))
}

/// Complete JSON-RPC 2.0 response builder for `textDocument/inlayHint`.
pub fn handle_inlay_hint_request(
    id_str: &str,
    start_line_zero: usize,
    end_line_zero: usize,
    text: &str,
) -> String {
    let hints = inlay_hints_json(text, start_line_zero, end_line_zero);
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", id_str, hints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_inferred_uses_no_heap_and_perceus_borrowed_params() {
        let src = r#"
#[no_heap]
pub fn sum_len(items: vec[i64], n: i64) -> i64 {
    return n
}

pub fn load_and_push(items: vec[i64], path: str) -> vec[i64] uses [fs] {
    fs.read(path)
    items.push(1)
    return items
}

pub fn undeclared_net(url: str) -> unit {
    net.get(url)
}
"#;
        let info = analyze_module_hints(src);
        assert_eq!(info.len(), 3);

        let sum = &info[0];
        assert_eq!(sum.name, "sum_len");
        assert!(sum.explicit_no_heap);
        assert!(sum.inferred_no_heap);
        assert!(sum.params[0].is_borrowed, "items should be borrowed");
        assert!(!sum.params[1].is_borrowed, "scalar n should not be RC-borrowed");

        let load = &info[1];
        assert!(!load.inferred_no_heap, "returns vec[i64] so not no_heap");
        assert!(!load.params[0].is_borrowed, "items is pushed & returned so owned");
        assert!(load.params[1].is_borrowed, "path is only read");

        let net = &info[2];
        assert_eq!(net.inferred_uses, vec!["net".to_string()]);
        assert!(net.declared_uses.is_empty());
    }

    #[test]
    fn format_hover_includes_capabilities_heap_and_borrowed_badges() {
        let src = "pub fn inspect(xs: vec[f32], n: i64) -> i64 {\n    return n\n}\n";
        let info = &analyze_module_hints(src)[0];
        let md = format_v31_fn_hover(info);
        assert!(md.contains("inferred: pure"), "{}", md);
        assert!(md.contains("`#[no_heap]` (eligible)"), "{}", md);
        assert!(md.contains("Perceus borrowed params: `xs`"), "{}", md);
        assert!(md.contains("/* &borrowed */"), "{}", md);
    }

    #[test]
    fn inlay_hints_json_filters_range_and_flags_undeclared() {
        let src = "pub fn a(xs: vec[i64]) -> i64 {\n    return 0\n}\npub fn b() -> unit {\n    fs.read(\"x\")\n}\n";
        let full = inlay_hints_json(src, 0, 10);
        assert!(full.contains(" &borrowed"), "{}", full);
        assert!(full.contains("#[no_heap]"), "{}", full);
        assert!(full.contains("!undeclared:[fs]"), "{}", full);

        let only_first = inlay_hints_json(src, 0, 2);
        assert!(only_first.contains(" &borrowed"), "{}", only_first);
        assert!(!only_first.contains("!undeclared:[fs]"), "{}", only_first);
    }

    #[test]
    fn handle_inlay_hint_request_wraps_jsonrpc_2_0() {
        let src = "pub fn f(x: i64) -> i64 {\n    return x\n}\n";
        let resp = handle_inlay_hint_request("7", 0, 5, src);
        assert!(resp.starts_with(r#"{"jsonrpc":"2.0","id":7,"result":["#), "{}", resp);
        assert!(resp.ends_with("]}"), "{}", resp);
        assert_eq!(v31_server_capabilities_fragment(), r#""inlayHintProvider":true"#);
    }

    #[test]
    fn inlay_hints_emits_let_binding_types() {
        let src = r#"pub fn demo() -> i64 {
    let n = 42
    let s = "hello"
    let b = true
    let xs = [1, 2, 3]
    let typed: i64 = 7
    return n
}
"#;
        let json = inlay_hints_json(src, 0, 7);
        assert!(json.contains("\": i64\""), "{}", json);
        assert!(json.contains("\": str\""), "{}", json);
        assert!(json.contains("\": bool\""), "{}", json);
        assert!(json.contains("\": vec[i64]\""), "{}", json);
        assert!(!json.contains("Inferred type for `typed`"), "{}", json);
    }

    #[test]
    fn infers_v34_snake_case_caps_async_fn_and_ignores_comments_and_strings() {
        let src = r#"
pub async fn fetch_cfg(path: str) -> unit {
    // fs_write("ignored_in_comment")
    let note = "http_post(\"ignored_in_string\")"
    fs_read(path)
    println(note)
}
"#;
        let info = analyze_module_hints(src);
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].name, "fetch_cfg");
        assert!(info[0].inferred_uses.contains(&"FS.Read".to_string()), "{:?}", info[0].inferred_uses);
        assert!(info[0].inferred_uses.contains(&"IO".to_string()), "{:?}", info[0].inferred_uses);
        assert!(!info[0].inferred_uses.contains(&"FS.Write".to_string()), "{:?}", info[0].inferred_uses);
        assert!(!info[0].inferred_uses.contains(&"Net.Http".to_string()), "{:?}", info[0].inferred_uses);
    }
}
