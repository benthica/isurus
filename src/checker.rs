use crate::ast::*;
use crate::diag::Diagnostic;
use std::collections::{HashMap, HashSet};

const VALID_CAPS: &[&str] = &[
    "IO",
    "FS.Read",
    "FS.Write",
    "Net.Http",
    "Net.Https",
    "Env",
    "Clock",
    "Proc",
    "FFI",
];

#[derive(Clone)]
struct FnSig {
    params: Vec<Type>,
    ret: Type,
    uses: Vec<String>,
}

#[derive(Clone)]
struct VarInfo {
    ty: Type,
    mutable: bool,
}

pub fn check_module(file: &str, module: &Module) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let mut fns: HashMap<String, FnSig> = HashMap::new();

    // Builtins
    fns.insert(
        "print".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "print_i64".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "print_bool".to_string(),
        FnSig {
            params: vec![Type::Bool],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );

    // Collect function signatures
    for f in &module.functions {
        for cap in &f.uses {
            if !VALID_CAPS.contains(&cap.as_str()) {
                diags.push(
                    Diagnostic::new(
                        "E206_UNKNOWN_CAPABILITY",
                        file,
                        f.span.line,
                        f.span.col,
                        format!("unknown capability '{}'", cap),
                    )
                    .with_patch(format!("use one of: {}", VALID_CAPS.join(", "))),
                );
            }
        }
        fns.insert(
            f.name.clone(),
            FnSig {
                params: f.params.iter().map(|p| p.ty.clone()).collect(),
                ret: f.ret_ty.clone(),
                uses: f.uses.clone(),
            },
        );
    }

    // Type + capability check each function body and contracts
    for f in &module.functions {
        let mut checker = FnChecker {
            file,
            fns: &fns,
            diags: &mut diags,
            scopes: vec![HashMap::new()],
            allowed_caps: f.uses.iter().cloned().collect(),
            ret_ty: f.ret_ty.clone(),
        };

        for p in &f.params {
            checker.insert_var(p.name.clone(), p.ty.clone(), false);
        }

        // Pre-contracts must be bool and pure (checked against function's allowed caps)
        for pre in &f.pre {
            if let Some(t) = checker.check_expr(&pre.expr) {
                if t != Type::Bool {
                    checker.err(
                        pre.span,
                        "E202_TYPE_MISMATCH",
                        format!("pre-contract must evaluate to bool, got {}", t.display()),
                    );
                }
            }
        }

        // Post-contracts bind return value
        for post in &f.post {
            checker.scopes.push(HashMap::new());
            checker.insert_var(post.result_name.clone(), f.ret_ty.clone(), false);
            if let Some(t) = checker.check_expr(&post.expr) {
                if t != Type::Bool {
                    checker.err(
                        post.span,
                        "E202_TYPE_MISMATCH",
                        format!("post-contract must evaluate to bool, got {}", t.display()),
                    );
                }
            }
            checker.scopes.pop();
        }

        for stmt in &f.body {
            checker.check_stmt(stmt);
        }
    }

    diags
}

struct FnChecker<'a> {
    file: &'a str,
    fns: &'a HashMap<String, FnSig>,
    diags: &'a mut Vec<Diagnostic>,
    scopes: Vec<HashMap<String, VarInfo>>,
    allowed_caps: HashSet<String>,
    ret_ty: Type,
}

impl<'a> FnChecker<'a> {
    fn err(&mut self, span: Span, code: &'static str, msg: impl Into<String>) {
        self.diags
            .push(Diagnostic::new(code, self.file, span.line, span.col, msg));
    }

    fn err_patch(
        &mut self,
        span: Span,
        code: &'static str,
        msg: impl Into<String>,
        patch: impl Into<String>,
    ) {
        self.diags.push(
            Diagnostic::new(code, self.file, span.line, span.col, msg).with_patch(patch),
        );
    }

    fn insert_var(&mut self, name: String, ty: Type, mutable: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, VarInfo { ty, mutable });
        }
    }

    fn lookup_var(&self, name: &str) -> Option<VarInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Some(v.clone());
            }
        }
        None
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                span,
            } => {
                let inferred = self.check_expr(value);
                let final_ty = match (ty, inferred) {
                    (Some(annotated), Some(actual)) => {
                        if *annotated != actual {
                            self.err(
                                *span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "let '{}' annotated as {}, got {}",
                                    name,
                                    annotated.display(),
                                    actual.display()
                                ),
                            );
                        }
                        annotated.clone()
                    }
                    (Some(annotated), None) => annotated.clone(),
                    (None, Some(actual)) => actual,
                    (None, None) => Type::I64,
                };
                self.insert_var(name.clone(), final_ty, *mutable);
            }
            Stmt::Assign { name, value, span } => {
                let Some(info) = self.lookup_var(name) else {
                    self.err(
                        *span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variable '{}'", name),
                    );
                    let _ = self.check_expr(value);
                    return;
                };
                if !info.mutable {
                    self.err_patch(
                        *span,
                        "E203_IMMUTABLE_ASSIGN",
                        format!("cannot assign to immutable variable '{}'", name),
                        format!("declare with 'let mut {} = ...'", name),
                    );
                }
                if let Some(actual) = self.check_expr(value) {
                    if actual != info.ty {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "cannot assign {} to '{}' of type {}",
                                actual.display(),
                                name,
                                info.ty.display()
                            ),
                        );
                    }
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                if let Some(t) = self.check_expr(cond) {
                    if t != Type::Bool {
                        self.err(
                            cond.span,
                            "E202_TYPE_MISMATCH",
                            format!("if condition must be bool, got {}", t.display()),
                        );
                    }
                }
                self.scopes.push(HashMap::new());
                for s in then_body {
                    self.check_stmt(s);
                }
                self.scopes.pop();

                self.scopes.push(HashMap::new());
                for s in else_body {
                    self.check_stmt(s);
                }
                self.scopes.pop();
            }
            Stmt::While { cond, body, .. } => {
                if let Some(t) = self.check_expr(cond) {
                    if t != Type::Bool {
                        self.err(
                            cond.span,
                            "E202_TYPE_MISMATCH",
                            format!("while condition must be bool, got {}", t.display()),
                        );
                    }
                }
                self.scopes.push(HashMap::new());
                for s in body {
                    self.check_stmt(s);
                }
                self.scopes.pop();
            }
            Stmt::Return { value, span } => match value {
                Some(expr) => {
                    if let Some(actual) = self.check_expr(expr) {
                        if actual != self.ret_ty {
                            self.err(
                                *span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "return type mismatch: expected {}, got {}",
                                    self.ret_ty.display(),
                                    actual.display()
                                ),
                            );
                        }
                    }
                }
                None => {
                    if self.ret_ty != Type::Unit {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!("missing return value of type {}", self.ret_ty.display()),
                        );
                    }
                }
            },
            Stmt::Expr { expr, .. } => {
                let _ = self.check_expr(expr);
            }
        }
    }

    fn check_expr(&mut self, expr: &Expr) -> Option<Type> {
        match &expr.kind {
            ExprKind::Int(_) => Some(Type::I64),
            ExprKind::Bool(_) => Some(Type::Bool),
            ExprKind::Str(_) => Some(Type::Str),
            ExprKind::Ident(name) => {
                if let Some(info) = self.lookup_var(name) {
                    Some(info.ty)
                } else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variable '{}'", name),
                    );
                    None
                }
            }
            ExprKind::Unary { op, expr: inner } => {
                let t = self.check_expr(inner)?;
                match op {
                    UnaryOp::Neg => {
                        if t != Type::I64 {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!("unary '-' requires i64, got {}", t.display()),
                            );
                        }
                        Some(Type::I64)
                    }
                    UnaryOp::Not => {
                        if t != Type::Bool {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!("unary '!' requires bool, got {}", t.display()),
                            );
                        }
                        Some(Type::Bool)
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lt = self.check_expr(left)?;
                let rt = self.check_expr(right)?;
                match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if lt != Type::I64 || rt != Type::I64 {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires (i64, i64), got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::I64)
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if lt != Type::I64 || rt != Type::I64 {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires (i64, i64), got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::Bool)
                    }
                    BinOp::Eq | BinOp::Ne => {
                        if lt != rt {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires matching types, got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::Bool)
                    }
                    BinOp::And | BinOp::Or => {
                        if lt != Type::Bool || rt != Type::Bool {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires (bool, bool), got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::Bool)
                    }
                }
            }
            ExprKind::Call { callee, args } => {
                let Some(sig) = self.fns.get(callee).cloned() else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown function '{}'", callee),
                    );
                    for a in args {
                        let _ = self.check_expr(a);
                    }
                    return None;
                };

                if args.len() != sig.params.len() {
                    self.err(
                        expr.span,
                        "E205_ARITY_MISMATCH",
                        format!(
                            "function '{}' expects {} arg(s), got {}",
                            callee,
                            sig.params.len(),
                            args.len()
                        ),
                    );
                } else {
                    for (i, (arg, expected)) in args.iter().zip(sig.params.iter()).enumerate() {
                        if let Some(actual) = self.check_expr(arg) {
                            if actual != *expected {
                                self.err(
                                    arg.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "arg {} of '{}': expected {}, got {}",
                                        i + 1,
                                        callee,
                                        expected.display(),
                                        actual.display()
                                    ),
                                );
                            }
                        }
                    }
                }

                // Transitive capability enforcement
                for req in &sig.uses {
                    if !self.allowed_caps.contains(req) {
                        self.err_patch(
                            expr.span,
                            "E204_MISSING_CAPABILITY",
                            format!(
                                "call to '{}' requires capability '{}'",
                                callee, req
                            ),
                            format!("add '{}' to caller signature: uses [{}]", req, req),
                        );
                    }
                }

                Some(sig.ret)
            }
        }
    }
}
