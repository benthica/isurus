use crate::ast::{FStrPart, FnDecl, Module};
use crate::diag::json_escape;
use std::collections::{BTreeMap, BTreeSet};

pub fn render_audit(module: &Module) -> String {
    let mut out = String::new();
    let mut all_caps = BTreeSet::new();
    let mut ffi_scopes = BTreeSet::new();
    for f in &module.functions {
        for c in &f.uses {
            all_caps.insert(c.as_str());
            let (base, scope) = crate::checker::split_cap(c);
            if base == "FFI" {
                if let Some(id) = scope {
                    ffi_scopes.insert(id);
                }
            }
        }
    }

    out.push_str(&format!("AUDIT mod {}\n", module.name));
    if all_caps.is_empty() {
        out.push_str("  capabilities: [none — pure module]\n\n");
    } else {
        let caps: Vec<&str> = all_caps.into_iter().collect();
        out.push_str(&format!("  capabilities: [{}]\n", caps.join(", ")));
        if !ffi_scopes.is_empty() {
            let scopes: Vec<&str> = ffi_scopes.into_iter().collect();
            out.push_str(&format!("  ffi_scopes: [{}]\n", scopes.join(", ")));
        }
        out.push('\n');
    }

    for s in &module.structs {
        let vis = if s.is_pub { "pub struct" } else { "struct" };
        let fields: Vec<String> = s
            .fields
            .iter()
            .map(|f| format!("{}: {}", f.name, f.ty.display()))
            .collect();
        out.push_str(&format!("{} {} {{ {} }}\n", vis, s.name, fields.join(", ")));
    }
    if !module.structs.is_empty() {
        out.push('\n');
    }

    for e in &module.enums {
        let vis = if e.is_pub { "pub enum" } else { "enum" };
        let variants: Vec<String> = e
            .variants
            .iter()
            .map(|v| match &v.payload {
                Some(ty) => format!("{}({})", v.name, ty.display()),
                None => v.name.clone(),
            })
            .collect();
        out.push_str(&format!(
            "{} {} {{ {} }}\n",
            vis,
            e.name,
            variants.join(", ")
        ));
    }
    if !module.enums.is_empty() {
        out.push('\n');
    }

    for f in &module.functions {
        let vis = if f.is_pub { "pub fn" } else { "fn" };
        let params: Vec<String> = f
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty.display()))
            .collect();
        out.push_str(&format!(
            "{} {}({}) -> {}\n",
            vis,
            f.name,
            params.join(", "),
            f.ret_ty.display()
        ));
        if !f.uses.is_empty() {
            out.push_str(&format!("    uses [{}]\n", f.uses.join(", ")));
        }
        for pre in &f.pre {
            out.push_str(&format!("    pre  {}\n", pre.raw));
        }
        for post in &f.post {
            out.push_str(&format!("    post ({}) => {}\n", post.result_name, post.raw));
        }
        let touches_secret = has_secret_ty(&f.ret_ty) || f.params.iter().any(|p| has_secret_ty(&p.ty));
        let declass_count: usize = f.body.iter().map(count_declassify_stmt).sum();
        if touches_secret || declass_count > 0 {
            out.push_str(&format!("    secrets: boundary={}, declassify_sites={}\n", touches_secret, declass_count));
        }
        out.push('\n');
    }

    out
}

pub fn render_audit_json(module: &Module, diags: &[crate::diag::Diagnostic]) -> String {
    let mut all_caps = BTreeSet::new();
    let mut ffi_scopes = BTreeSet::new();
    for f in &module.functions {
        for c in &f.uses {
            all_caps.insert(c.as_str());
            let (base, scope) = crate::checker::split_cap(c);
            if base == "FFI" {
                if let Some(id) = scope {
                    ffi_scopes.insert(id);
                }
            }
        }
    }
    let caps_json: Vec<String> = all_caps
        .into_iter()
        .map(|c| format!("\"{}\"", json_escape(c)))
        .collect();
    let ffi_scopes_json: Vec<String> = ffi_scopes
        .into_iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let fns_json: Vec<String> = module
        .functions
        .iter()
        .map(|f| {
            let uses_json: Vec<String> = f
                .uses
                .iter()
                .map(|c| format!("\"{}\"", json_escape(c)))
                .collect();
            format!(
                "{{\"name\":\"{}\",\"pub\":{},\"extern\":{},\"uses\":[{}]}}",
                json_escape(&f.name),
                f.is_pub,
                f.is_extern,
                uses_json.join(",")
            )
        })
        .collect();
    let diags_json: Vec<String> = diags.iter().map(|d| d.to_json()).collect();
    format!(
        "{{\"module\":\"{}\",\"capabilities\":[{}],\"ffi_scopes\":[{}],\"functions\":[{}],\"diagnostics\":[{}]}}",
        json_escape(&module.name),
        caps_json.join(","),
        ffi_scopes_json.join(","),
        fns_json.join(","),
        diags_json.join(",")
    )
}

#[derive(Debug, Clone)]
pub struct AuditChange {
    pub severity: &'static str, // "RISK" | "INFO"
    pub kind: &'static str,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AuditDiff {
    pub old_mod: String,
    pub new_mod: String,
    pub caps_added: Vec<String>,
    pub caps_removed: Vec<String>,
    pub changes: Vec<AuditChange>,
}

fn fn_sig_string(f: &FnDecl) -> String {
    let vis = if f.is_pub { "pub fn" } else { "fn" };
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect();
    format!(
        "{} {}({}) -> {}",
        vis,
        f.name,
        params.join(", "),
        f.ret_ty.display()
    )
}

pub fn diff_modules(old: &Module, new: &Module) -> AuditDiff {
    let old_caps: BTreeSet<String> = old
        .functions
        .iter()
        .flat_map(|f| f.uses.iter().cloned())
        .collect();
    let new_caps: BTreeSet<String> = new
        .functions
        .iter()
        .flat_map(|f| f.uses.iter().cloned())
        .collect();

    let caps_added: Vec<String> = new_caps.difference(&old_caps).cloned().collect();
    let caps_removed: Vec<String> = old_caps.difference(&new_caps).cloned().collect();

    let mut changes = Vec::new();
    for c in &caps_added {
        changes.push(AuditChange {
            severity: "RISK",
            kind: "CAPABILITY_ADDED",
            target: new.name.clone(),
            detail: format!("module gained capability '{}'", c),
        });
    }
    for c in &caps_removed {
        changes.push(AuditChange {
            severity: "INFO",
            kind: "CAPABILITY_REMOVED",
            target: new.name.clone(),
            detail: format!("module dropped capability '{}'", c),
        });
    }

    let old_fns: BTreeMap<&str, &FnDecl> =
        old.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let new_fns: BTreeMap<&str, &FnDecl> =
        new.functions.iter().map(|f| (f.name.as_str(), f)).collect();

    for (name, nf) in &new_fns {
        match old_fns.get(name) {
            None => {
                let sev = if !nf.uses.is_empty() { "RISK" } else { "INFO" };
                let cap_note = if nf.uses.is_empty() {
                    "pure".to_string()
                } else {
                    format!("uses [{}]", nf.uses.join(", "))
                };
                changes.push(AuditChange {
                    severity: sev,
                    kind: "FN_ADDED",
                    target: (*name).to_string(),
                    detail: format!("added {} ({})", fn_sig_string(nf), cap_note),
                });
            }
            Some(of) => {
                if fn_sig_string(of) != fn_sig_string(nf) {
                    changes.push(AuditChange {
                        severity: "INFO",
                        kind: "SIGNATURE_CHANGED",
                        target: (*name).to_string(),
                        detail: format!("{} -> {}", fn_sig_string(of), fn_sig_string(nf)),
                    });
                }

                let oc: BTreeSet<&str> = of.uses.iter().map(|s| s.as_str()).collect();
                let nc: BTreeSet<&str> = nf.uses.iter().map(|s| s.as_str()).collect();
                for added in nc.difference(&oc) {
                    changes.push(AuditChange {
                        severity: "RISK",
                        kind: "FN_CAPABILITY_ADDED",
                        target: (*name).to_string(),
                        detail: format!("function gained capability '{}'", added),
                    });
                }

                let op: BTreeSet<&str> = of.pre.iter().map(|p| p.raw.as_str()).collect();
                let np: BTreeSet<&str> = nf.pre.iter().map(|p| p.raw.as_str()).collect();
                for removed in op.difference(&np) {
                    changes.push(AuditChange {
                        severity: "RISK",
                        kind: "PRE_CONTRACT_REMOVED",
                        target: (*name).to_string(),
                        detail: format!("removed pre-contract: {}", removed),
                    });
                }
                for added in np.difference(&op) {
                    changes.push(AuditChange {
                        severity: "INFO",
                        kind: "PRE_CONTRACT_ADDED",
                        target: (*name).to_string(),
                        detail: format!("added pre-contract: {}", added),
                    });
                }

                let opo: BTreeSet<String> = of
                    .post
                    .iter()
                    .map(|p| format!("({}) => {}", p.result_name, p.raw))
                    .collect();
                let npo: BTreeSet<String> = nf
                    .post
                    .iter()
                    .map(|p| format!("({}) => {}", p.result_name, p.raw))
                    .collect();
                for removed in opo.difference(&npo) {
                    changes.push(AuditChange {
                        severity: "RISK",
                        kind: "POST_CONTRACT_REMOVED",
                        target: (*name).to_string(),
                        detail: format!("removed post-contract: {}", removed),
                    });
                }
                for added in npo.difference(&opo) {
                    changes.push(AuditChange {
                        severity: "INFO",
                        kind: "POST_CONTRACT_ADDED",
                        target: (*name).to_string(),
                        detail: format!("added post-contract: {}", added),
                    });
                }
            }
        }
    }

    for (name, of) in &old_fns {
        if !new_fns.contains_key(name) {
            changes.push(AuditChange {
                severity: if of.is_pub { "RISK" } else { "INFO" },
                kind: "FN_REMOVED",
                target: (*name).to_string(),
                detail: format!("removed {}", fn_sig_string(of)),
            });
        }
    }

    AuditDiff {
        old_mod: old.name.clone(),
        new_mod: new.name.clone(),
        caps_added,
        caps_removed,
        changes,
    }
}

pub fn render_diff_human(diff: &AuditDiff) -> String {
    let mut out = String::new();
    let risk_count = diff.changes.iter().filter(|c| c.severity == "RISK").count();
    out.push_str(&format!(
        "AUDIT DIFF {} -> {} (risks: {}, total changes: {})\n",
        diff.old_mod,
        diff.new_mod,
        risk_count,
        diff.changes.len()
    ));
    if diff.changes.is_empty() {
        out.push_str("  no security or contract boundary changes.\n");
        return out;
    }
    for ch in &diff.changes {
        out.push_str(&format!(
            "  [{}] {} ({}): {}\n",
            ch.severity, ch.kind, ch.target, ch.detail
        ));
    }
    out
}

pub fn render_diff_json(diff: &AuditDiff) -> String {
    let risk_count = diff.changes.iter().filter(|c| c.severity == "RISK").count();
    let caps_add: Vec<String> = diff
        .caps_added
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let caps_rem: Vec<String> = diff
        .caps_removed
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let items: Vec<String> = diff
        .changes
        .iter()
        .map(|c| {
            format!(
                "{{\"severity\":\"{}\",\"kind\":\"{}\",\"target\":\"{}\",\"detail\":\"{}\"}}",
                c.severity,
                c.kind,
                json_escape(&c.target),
                json_escape(&c.detail)
            )
        })
        .collect();
    format!(
        "{{\"old_mod\":\"{}\",\"new_mod\":\"{}\",\"risk_count\":{},\"caps_added\":[{}],\"caps_removed\":[{}],\"changes\":[{}]}}",
        json_escape(&diff.old_mod),
        json_escape(&diff.new_mod),
        risk_count,
        caps_add.join(","),
        caps_rem.join(","),
        items.join(",")
    )
}


pub fn yanked_lock_warnings(manifest_path: &std::path::Path) -> Vec<crate::diag::Diagnostic> {
    let base_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let lock_path = base_dir.join("isurus.lock");
    let Ok(content) = std::fs::read_to_string(&lock_path) else {
        return Vec::new();
    };
    let Ok(deps) = crate::lockfile::parse_lockfile(&lock_path, &content) else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    for dep in &deps {
        let (Some(reg_url), Some(version)) = (dep.registry.as_deref(), dep.version.as_deref()) else {
            continue;
        };
        let Some(index) = crate::registry::RegistryIndex::open_cached(base_dir, base_dir, reg_url) else {
            continue;
        };
        let rec_path = index
            .root
            .join("packages")
            .join(&dep.name)
            .join(format!("{}.toml", version));
        let Ok(record) = crate::registry::load_record(&rec_path, &dep.name) else {
            continue;
        };
        if record.yanked {
            let reason_suffix = match record.yank_reason.as_deref() {
                Some(r) if !r.trim().is_empty() => format!(" (reason: {})", r.trim()),
                _ => String::new(),
            };
            warnings.push(
                crate::diag::Diagnostic::new(
                    "W252_PKG_YANKED",
                    "isurus.lock",
                    1,
                    1,
                    format!(
                        "locked dependency '{}' {} has been yanked{}",
                        dep.name, version, reason_suffix
                    ),
                )
                .with_patch("upgrade to a non-yanked version and re-run `isurus lock`"),
            );
        }
    }
    warnings
}

pub fn render_sarif(file: &str, module: &Module, diags: &[crate::diag::Diagnostic]) -> String {
    let mut results = Vec::new();
    for d in diags {
        let level = if d.code.starts_with('W') {
            "warning"
        } else {
            "error"
        };
        results.push(format!(
            "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
            json_escape(d.code),
            level,
            json_escape(&d.message),
            json_escape(&d.file),
            d.line.max(1),
            d.col.max(1),
        ));
    }
    for f in &module.functions {
        if !f.uses.is_empty() {
            let msg = format!("function '{}' uses capabilities [{}]", f.name, f.uses.join(", "));
            results.push(format!(
                "{{\"ruleId\":\"ISURUS_CAPABILITY_SURFACE\",\"level\":\"note\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
                json_escape(&msg),
                json_escape(file),
                f.span.line.max(1),
                f.span.col.max(1),
            ));
        }
    }
    let rules: Vec<String> = CT_SARIF_RULES
        .iter()
        .map(|(id, name, desc, level)| {
            format!(
                "{{\"id\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"fullDescription\":{{\"text\":\"{}\"}},\"defaultConfiguration\":{{\"level\":\"{}\"}}}}",
                json_escape(id),
                json_escape(name),
                json_escape(desc),
                json_escape(level),
            )
        })
        .collect();
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"isurus\",\"version\":\"{}\",\"rules\":[{}]}}}},\"results\":[{}]}}]}}",
        env!("CARGO_PKG_VERSION"),
        rules.join(","),
        results.join(",")
    )
}

fn count_declassify_expr(expr: &crate::ast::Expr) -> usize {
    use crate::ast::ExprKind;
    match &expr.kind {
        ExprKind::Call { callee, args } => {
            let self_hit = if callee == "declassify" { 1 } else { 0 };
            self_hit + args.iter().map(count_declassify_expr).sum::<usize>()
        }
        ExprKind::Binary { left, right, .. } => count_declassify_expr(left) + count_declassify_expr(right),
        ExprKind::Unary { expr: e, .. } | ExprKind::Try(e) | ExprKind::OptSome(e) | ExprKind::ResOk(e) | ExprKind::ResErr(e) | ExprKind::FieldAccess { object: e, .. } => count_declassify_expr(e),
        ExprKind::Index { object, index } => count_declassify_expr(object) + count_declassify_expr(index),
        ExprKind::VecLit { elems, .. } => elems.iter().map(count_declassify_expr).sum(),
        ExprKind::FStr(parts) => parts
            .iter()
            .filter_map(|p| match p {
                FStrPart::Expr(e) => Some(count_declassify_expr(e)),
                FStrPart::Literal(_) => None,
            })
            .sum(),
        ExprKind::StructLit { fields, .. } => fields.iter().map(|(_, e)| count_declassify_expr(e)).sum(),
        ExprKind::Closure { body, .. } => body.iter().map(count_declassify_stmt).sum(),
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            count_declassify_expr(cond)
                + count_declassify_expr(then_expr)
                + count_declassify_expr(else_expr)
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            count_declassify_expr(scrutinee) + arms.iter().map(|a| count_declassify_expr(&a.expr)).sum::<usize>()
        }
        _ => 0,
    }
}

pub(crate) fn count_declassify_stmt(stmt: &crate::ast::Stmt) -> usize {
    use crate::ast::Stmt;
    match stmt {
        Stmt::Let { value, .. } | Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => {
            count_declassify_expr(value)
        }
        Stmt::IndexAssign { target, value, .. } => {
            count_declassify_expr(target) + count_declassify_expr(value)
        }
        Stmt::Return { value: Some(e), .. } | Stmt::Expr { expr: e, .. } => count_declassify_expr(e),
        Stmt::If { cond, then_body, else_body, .. } => {
            count_declassify_expr(cond)
                + then_body.iter().map(count_declassify_stmt).sum::<usize>()
                + else_body.iter().map(count_declassify_stmt).sum::<usize>()
        }
        Stmt::While { cond, body, .. } => {
            count_declassify_expr(cond) + body.iter().map(count_declassify_stmt).sum::<usize>()
        }
        Stmt::For { iter, body, .. } => {
            count_declassify_expr(iter) + body.iter().map(count_declassify_stmt).sum::<usize>()
        }
        Stmt::Scope { body, .. } => body.iter().map(count_declassify_stmt).sum(),
        Stmt::Mock { handlers, body, .. } => {
            handlers.iter().map(|h| count_declassify_expr(&h.handler)).sum::<usize>()
                + body.iter().map(count_declassify_stmt).sum::<usize>()
        }
        Stmt::Spawn { args, .. } => args.iter().map(count_declassify_expr).sum(),
        Stmt::Match { scrutinee, arms, .. } => {
            count_declassify_expr(scrutinee)
                + arms.iter().flat_map(|a| a.body.iter()).map(count_declassify_stmt).sum::<usize>()
        }
        _ => 0,
    }
}

pub(crate) fn has_secret_ty(ty: &crate::ast::Type) -> bool {
    use crate::ast::Type;
    if crate::pqc::contains_secret(ty) {
        return true;
    }
    match ty {
        Type::Secret(_) => true,
        Type::Opt(i) | Type::Vec(i) | Type::Iter(i) | Type::Chan(i) => has_secret_ty(i),
        Type::Res(o, e) | Type::Map(o, e) => has_secret_ty(o) || has_secret_ty(e),
        _ => false,
    }
}

const CT_SARIF_RULES: &[(&str, &str, &str, &str)] = &[
    (
        "W260_CT_SECRET_BRANCH",
        "Secret-dependent control flow (CWE-208)",
        "Branching on a Secret or PQC private key value leaks timing information; use constant-time selection or explicit declassify().",
        "warning",
    ),
    (
        "W261_CT_SECRET_INDEX",
        "Secret-dependent memory indexing (CWE-208)",
        "Indexing an array or slice with a Secret value leaks cache-timing side channels; use constant-time table lookup.",
        "warning",
    ),
    (
        "W262_CT_SECRET_LOG",
        "Secret value flowing into logging or string formatting (CWE-532)",
        "Secret material flows into print/log output or string interpolation; redact or declassify() explicitly if intended.",
        "warning",
    ),
    (
        "W252_PKG_YANKED",
        "Yanked dependency in lockfile",
        "Dependency version recorded in isurus.lock has been yanked from the registry.",
        "warning",
    ),
    (
        "ISURUS_CAPABILITY_SURFACE",
        "Function capability surface declaration",
        "Documents declared effects/capabilities for security review.",
        "note",
    ),
];

fn is_public_crypto_field(field: &str) -> bool {
    matches!(
        field,
        "public_key" | "pubkey" | "pub_key" | "ciphertext" | "ct" | "pk"
    )
}

fn is_log_callee(name: &str) -> bool {
    matches!(
        name,
        "print" | "println" | "eprint" | "eprintln" | "log" | "log_info" | "log_warn" | "log_error" | "log_debug"
    ) || name.starts_with("log_")
}

fn expr_is_secret(
    expr: &crate::ast::Expr,
    tainted: &std::collections::HashSet<String>,
    secret_fns: &std::collections::HashSet<String>,
) -> bool {
    use crate::ast::ExprKind;
    match &expr.kind {
        ExprKind::Ident(name) => tainted.contains(name),
        ExprKind::Call { callee, args } => {
            if callee == "declassify" {
                return false;
            }
            secret_fns.contains(callee)
                || args.iter().any(|a| expr_is_secret(a, tainted, secret_fns))
        }
        ExprKind::MethodCall { receiver, method, args } => {
            if method == "declassify" {
                return false;
            }
            expr_is_secret(receiver, tainted, secret_fns)
                || args.iter().any(|a| expr_is_secret(a, tainted, secret_fns))
        }
        ExprKind::FieldAccess { object, field } => {
            if is_public_crypto_field(field) {
                false
            } else {
                expr_is_secret(object, tainted, secret_fns)
            }
        }
        ExprKind::Binary { left, right, .. } => {
            expr_is_secret(left, tainted, secret_fns) || expr_is_secret(right, tainted, secret_fns)
        }
        ExprKind::Unary { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::Try(e)
        | ExprKind::OptSome(e)
        | ExprKind::ResOk(e)
        | ExprKind::ResErr(e) => expr_is_secret(e, tainted, secret_fns),
        ExprKind::Index { object, index } => {
            expr_is_secret(object, tainted, secret_fns) || expr_is_secret(index, tainted, secret_fns)
        }
        ExprKind::VecLit { elems, .. } => {
            elems.iter().any(|e| expr_is_secret(e, tainted, secret_fns))
        }
        ExprKind::FStr(parts) => parts.iter().any(|p| match p {
            FStrPart::Expr(e) => expr_is_secret(e, tainted, secret_fns),
            FStrPart::Literal(_) => false,
        }),
        ExprKind::StructLit { fields, .. } => fields
            .iter()
            .any(|(_, e)| expr_is_secret(e, tainted, secret_fns)),
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_is_secret(cond, tainted, secret_fns)
                || expr_is_secret(then_expr, tainted, secret_fns)
                || expr_is_secret(else_expr, tainted, secret_fns)
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            expr_is_secret(scrutinee, tainted, secret_fns)
                || arms
                    .iter()
                    .any(|a| expr_is_secret(&a.expr, tainted, secret_fns))
        }
        _ => false,
    }
}

fn scan_ct_expr(
    file: &str,
    fn_name: &str,
    expr: &crate::ast::Expr,
    tainted: &std::collections::HashSet<String>,
    secret_fns: &std::collections::HashSet<String>,
    out: &mut Vec<crate::diag::Diagnostic>,
) {
    use crate::ast::ExprKind;
    match &expr.kind {
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            if expr_is_secret(cond, tainted, secret_fns) {
                out.push(crate::diag::Diagnostic::new(
                    "W260_CT_SECRET_BRANCH",
                    file,
                    cond.span.line.max(1),
                    cond.span.col.max(1),
format!(
                        "function '{}' branches on a secret value in if-expression (CWE-208); use constant-time selection or declassify()",
                        fn_name
                    ),
                ));
            }
            scan_ct_expr(file, fn_name, cond, tainted, secret_fns, out);
            scan_ct_expr(file, fn_name, then_expr, tainted, secret_fns, out);
            scan_ct_expr(file, fn_name, else_expr, tainted, secret_fns, out);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            if expr_is_secret(scrutinee, tainted, secret_fns) {
                out.push(crate::diag::Diagnostic::new(
                    "W260_CT_SECRET_BRANCH",
                    file,
                    scrutinee.span.line.max(1),
                    scrutinee.span.col.max(1),
format!(
                        "function '{}' matches on a secret value (CWE-208); avoid secret-dependent branching",
                        fn_name
                    ),
                ));
            }
            scan_ct_expr(file, fn_name, scrutinee, tainted, secret_fns, out);
            for a in arms {
                scan_ct_expr(file, fn_name, &a.expr, tainted, secret_fns, out);
            }
        }
        ExprKind::Index { object, index } => {
            if expr_is_secret(index, tainted, secret_fns) {
                out.push(crate::diag::Diagnostic::new(
                    "W261_CT_SECRET_INDEX",
                    file,
                    index.span.line.max(1),
                    index.span.col.max(1),
format!(
                        "function '{}' indexes a buffer/array using a secret value (CWE-208 cache-timing leak)",
                        fn_name
                    ),
                ));
            }
            scan_ct_expr(file, fn_name, object, tainted, secret_fns, out);
            scan_ct_expr(file, fn_name, index, tainted, secret_fns, out);
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    if expr_is_secret(e, tainted, secret_fns) {
                        out.push(crate::diag::Diagnostic::new(
                    "W262_CT_SECRET_LOG",
                    file,
                    e.span.line.max(1),
                    e.span.col.max(1),
format!(
                                "function '{}' interpolates a secret value into a format string (CWE-532)",
                                fn_name
                            ),
                        ));
                    }
                    scan_ct_expr(file, fn_name, e, tainted, secret_fns, out);
                }
            }
        }
        ExprKind::Call { callee, args } => {
            if is_log_callee(callee) {
                for a in args {
                    if expr_is_secret(a, tainted, secret_fns) {
                        out.push(crate::diag::Diagnostic::new(
                    "W262_CT_SECRET_LOG",
                    file,
                    a.span.line.max(1),
                    a.span.col.max(1),
format!(
                                "function '{}' passes a secret value to '{}()' (CWE-532)",
                                fn_name, callee
                            ),
                        ));
                    }
                }
            }
            for a in args {
                scan_ct_expr(file, fn_name, a, tainted, secret_fns, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            scan_ct_expr(file, fn_name, receiver, tainted, secret_fns, out);
            for a in args {
                scan_ct_expr(file, fn_name, a, tainted, secret_fns, out);
            }
        }
        ExprKind::Binary { left, right, .. } => {
            scan_ct_expr(file, fn_name, left, tainted, secret_fns, out);
            scan_ct_expr(file, fn_name, right, tainted, secret_fns, out);
        }
        ExprKind::Unary { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::Try(e)
        | ExprKind::OptSome(e)
        | ExprKind::ResOk(e)
        | ExprKind::ResErr(e)
        | ExprKind::FieldAccess { object: e, .. } => {
            scan_ct_expr(file, fn_name, e, tainted, secret_fns, out);
        }
        ExprKind::VecLit { elems, .. } => {
            for e in elems {
                scan_ct_expr(file, fn_name, e, tainted, secret_fns, out);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, e) in fields {
                scan_ct_expr(file, fn_name, e, tainted, secret_fns, out);
            }
        }
        _ => {}
    }
}

fn scan_ct_stmts(
    file: &str,
    fn_name: &str,
    stmts: &[crate::ast::Stmt],
    tainted: &mut std::collections::HashSet<String>,
    secret_fns: &std::collections::HashSet<String>,
    out: &mut Vec<crate::diag::Diagnostic>,
) {
    use crate::ast::Stmt;
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, ty, value, .. } => {
                scan_ct_expr(file, fn_name, value, tainted, secret_fns, out);
                let is_sec = ty.as_ref().map(has_secret_ty).unwrap_or(false)
                    || expr_is_secret(value, tainted, secret_fns);
                if is_sec {
                    tainted.insert(name.clone());
                } else {
                    tainted.remove(name);
                }
            }
            Stmt::Assign { name, value, .. } => {
                scan_ct_expr(file, fn_name, value, tainted, secret_fns, out);
                if expr_is_secret(value, tainted, secret_fns) {
                    tainted.insert(name.clone());
                } else {
                    tainted.remove(name);
                }
            }
            Stmt::FieldAssign { value, .. } => {
                scan_ct_expr(file, fn_name, value, tainted, secret_fns, out);
            }
            Stmt::IndexAssign { target, value, .. } => {
                scan_ct_expr(file, fn_name, target, tainted, secret_fns, out);
                scan_ct_expr(file, fn_name, value, tainted, secret_fns, out);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                if expr_is_secret(cond, tainted, secret_fns) {
                    out.push(crate::diag::Diagnostic::new(
                    "W260_CT_SECRET_BRANCH",
                    file,
                    cond.span.line.max(1),
                    cond.span.col.max(1),
format!(
                            "function '{}' branches on a secret condition (CWE-208); use constant-time selection or declassify()",
                            fn_name
                        ),
                    ));
                }
                scan_ct_expr(file, fn_name, cond, tainted, secret_fns, out);
                let mut then_t = tainted.clone();
                scan_ct_stmts(file, fn_name, then_body, &mut then_t, secret_fns, out);
                let mut else_t = tainted.clone();
                scan_ct_stmts(file, fn_name, else_body, &mut else_t, secret_fns, out);
                tainted.extend(then_t);
                tainted.extend(else_t);
            }
            Stmt::While { cond, body, .. } => {
                if expr_is_secret(cond, tainted, secret_fns) {
                    out.push(crate::diag::Diagnostic::new(
                    "W260_CT_SECRET_BRANCH",
                    file,
                    cond.span.line.max(1),
                    cond.span.col.max(1),
format!(
                            "function '{}' loops on a secret condition (CWE-208 timing side channel)",
                            fn_name
                        ),
                    ));
                }
                scan_ct_expr(file, fn_name, cond, tainted, secret_fns, out);
                scan_ct_stmts(file, fn_name, body, tainted, secret_fns, out);
            }
            Stmt::For { iter, body, .. } => {
                scan_ct_expr(file, fn_name, iter, tainted, secret_fns, out);
                scan_ct_stmts(file, fn_name, body, tainted, secret_fns, out);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                if expr_is_secret(scrutinee, tainted, secret_fns) {
                    out.push(crate::diag::Diagnostic::new(
                    "W260_CT_SECRET_BRANCH",
                    file,
                    scrutinee.span.line.max(1),
                    scrutinee.span.col.max(1),
format!(
                            "function '{}' matches on a secret value (CWE-208); avoid secret-dependent branching",
                            fn_name
                        ),
                    ));
                }
                scan_ct_expr(file, fn_name, scrutinee, tainted, secret_fns, out);
                for arm in arms {
                    let mut arm_t = tainted.clone();
                    scan_ct_stmts(file, fn_name, &arm.body, &mut arm_t, secret_fns, out);
                }
            }
            Stmt::Scope { body, .. } => {
                scan_ct_stmts(file, fn_name, body, tainted, secret_fns, out);
            }
            Stmt::Mock { body, .. } => {
                scan_ct_stmts(file, fn_name, body, tainted, secret_fns, out);
            }
            Stmt::Spawn { args, .. } => {
                for a in args {
                    scan_ct_expr(file, fn_name, a, tainted, secret_fns, out);
                }
            }
            Stmt::Return { value: Some(e), .. } | Stmt::Expr { expr: e, .. } => {
                scan_ct_expr(file, fn_name, e, tainted, secret_fns, out);
            }
            _ => {}
        }
    }
}

/// Zero-dependency constant-time & secret-flow lint pass (`W260`–`W262`).
pub fn ct_secret_flow_warnings(file: &str, module: &Module) -> Vec<crate::diag::Diagnostic> {
    let mut secret_fns = std::collections::HashSet::new();
    for f in &module.functions {
        if has_secret_ty(&f.ret_ty) {
            secret_fns.insert(f.name.clone());
        }
    }
    let mut out = Vec::new();
    for f in &module.functions {
        let mut tainted = std::collections::HashSet::new();
        for p in &f.params {
            if has_secret_ty(&p.ty) {
                tainted.insert(p.name.clone());
            }
        }
        scan_ct_stmts(file, &f.name, &f.body, &mut tainted, &secret_fns, &mut out);
    }
    out
}

pub fn is_autonomy_safe(diff: &AuditDiff) -> bool {
    diff.caps_added.is_empty() && !diff.changes.iter().any(|c| c.severity == "RISK")
}

pub fn render_autonomy_gate_json(diff: &AuditDiff) -> String {
    let safe = is_autonomy_safe(diff);
    let risk_count = diff.changes.iter().filter(|c| c.severity == "RISK").count();
    let caps: Vec<String> = diff
        .caps_added
        .iter()
        .map(|c| format!("\"{}\"", json_escape(c)))
        .collect();
    let reason = if safe {
        "no capability escalations or removed contracts; safe for autonomous merge"
    } else {
        "detected capability escalation or contract regression; escalate to human review"
    };
    format!(
        "{{\"auto_approve\":{},\"risk_count\":{},\"caps_added\":[{}],\"reason\":\"{}\"}}",
        safe,
        risk_count,
        caps.join(","),
        json_escape(reason)
    )
}

pub fn render_context_pack(module: &Module, target_fn: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str(&format!("CONTEXT mod {}\n", module.name));
    for s in &module.structs {
        let fields: Vec<String> = s
            .fields
            .iter()
            .map(|f| format!("{}: {}", f.name, f.ty.display()))
            .collect();
        let lin = if s.is_linear { "linear " } else { "" };
        out.push_str(&format!("{}struct {} {{ {} }}\n", lin, s.name, fields.join(", ")));
    }
    for e in &module.enums {
        let variants: Vec<String> = e
            .variants
            .iter()
            .map(|v| match &v.payload {
                Some(t) => format!("{}({})", v.name, t.display()),
                None => v.name.clone(),
            })
            .collect();
        out.push_str(&format!("enum {} {{ {} }}\n", e.name, variants.join(", ")));
    }
    for f in &module.functions {
        if let Some(target) = target_fn {
            if f.name != target && !f.is_pub {
                continue;
            }
        }
        out.push_str(&format!("{}\n", fn_sig_string(f)));
        if !f.uses.is_empty() {
            out.push_str(&format!("  uses [{}]\n", f.uses.join(", ")));
        }
        for pre in &f.pre {
            out.push_str(&format!("  pre {}\n", pre.raw));
        }
        for post in &f.post {
            out.push_str(&format!("  post ({}) => {}\n", post.result_name, post.raw));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::Diagnostic;

    #[test]
    fn test_sarif_formats_w252_as_warning() {
        let m = Module {
            consts: Vec::new(),
            const_exports: Default::default(),
            const_pins: Default::default(),
            name: "app".to_string(),
            imports: Vec::new(),
            opaque_types: vec![],
            links: vec![],
            structs: Vec::new(),
            enums: Vec::new(),
            traits: Vec::new(),
            impls: Vec::new(),
            functions: Vec::new(),
            module_order: Vec::new(),
            fn_origins: Default::default(),
            module_imports: Default::default(),
        };
        let warn = Diagnostic::new(
            "W252_PKG_YANKED",
            "isurus.lock",
            1,
            1,
            "locked dependency 'demo' 0.1.0 has been yanked (reason: security fix)",
        );
        let sarif = render_sarif("src/main.isr", &m, &[warn]);
        assert!(sarif.contains("\"ruleId\":\"W252_PKG_YANKED\""), "{}", sarif);
        assert!(sarif.contains("\"level\":\"warning\""), "{}", sarif);
        assert!(!sarif.contains("\"level\":\"error\""), "{}", sarif);
    }

    #[test]
    fn test_audit_reports_scoped_ffi_in_human_json_and_sarif() {
        let tokens = crate::lexer::tokenize(
            "ffi.isr",
            r#"
mod ffi_demo
extern fn sqlite3_open() -> i64 uses [FFI("sqlite3")]
pub fn open_db() -> i64 uses [FFI("sqlite3")] {
    return sqlite3_open()
}
"#,
        )
        .expect("lex");
        let m = crate::parser::parse_module("ffi.isr", &tokens).expect("parse");

        let human = render_audit(&m);
        assert!(human.contains("FFI(\"sqlite3\")"), "{}", human);
        assert!(human.contains("ffi_scopes: [sqlite3]"), "{}", human);

        let json = render_audit_json(&m, &[]);
        assert!(json.contains("\"ffi_scopes\":[\"sqlite3\"]"), "{}", json);
        assert!(json.contains("FFI(\\\"sqlite3\\\")"), "{}", json);

        let sarif = render_sarif("ffi.isr", &m, &[]);
        assert!(sarif.contains("ISURUS_CAPABILITY_SURFACE"), "{}", sarif);
        assert!(sarif.contains("sqlite3"), "{}", sarif);
        assert!(sarif.contains("\"rules\":["), "{}", sarif);
    }

    #[test]
    fn test_ct_secret_flow_lint_detects_w260_w261_w262_and_honors_declassify() {
        let src = r#"
mod ct_test
pub fn leaky(k: secret[i64], tbl: vec[i64]) -> i64 uses [IO] {
    if k == 0 {
        println(k)
    }
    let idx: i64 = k + 1
    let v: i64 = tbl[idx]
    let safe_k: i64 = declassify(k)
    if safe_k == 0 {
        println(safe_k)
    }
    return v
}
"#;
        let tokens = crate::lexer::tokenize("ct.isr", src).expect("lex");
        let m = crate::parser::parse_module("ct.isr", &tokens).expect("parse");
        let warns = ct_secret_flow_warnings("ct.isr", &m);
        let codes: Vec<&str> = warns.iter().map(|d| d.code).collect();
        assert!(codes.contains(&"W260_CT_SECRET_BRANCH"), "{:?}", codes);
        assert!(codes.contains(&"W261_CT_SECRET_INDEX"), "{:?}", codes);
        assert!(codes.contains(&"W262_CT_SECRET_LOG"), "{:?}", codes);
        assert_eq!(codes.iter().filter(|&&c| c == "W260_CT_SECRET_BRANCH").count(), 1, "{:?}", codes);
        assert_eq!(codes.iter().filter(|&&c| c == "W262_CT_SECRET_LOG").count(), 1, "{:?}", codes);

        let sarif = render_sarif("ct.isr", &m, &warns);
        assert!(sarif.contains("W260_CT_SECRET_BRANCH"), "{}", sarif);
        assert!(sarif.contains("W261_CT_SECRET_INDEX"), "{}", sarif);
        assert!(sarif.contains("W262_CT_SECRET_LOG"), "{}", sarif);
    }
}
