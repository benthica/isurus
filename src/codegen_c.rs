use crate::ast::*;

pub fn emit_c(module: &Module) -> String {
    let mut out = String::new();
    out.push_str("#include \"ur_rt.h\"\n\n");

    // Forward declarations
    for f in &module.functions {
        if f.name == "main" {
            continue;
        }
        out.push_str(&fn_sig_c(f));
        out.push_str(";\n");
    }
    out.push('\n');

    // Definitions
    for f in &module.functions {
        if f.name == "main" {
            out.push_str("int main(void) {\n");
        } else {
            out.push_str(&fn_sig_c(f));
            out.push_str(" {\n");
        }

        // Pre-contract assertions
        for pre in &f.pre {
            out.push_str(&format!(
                "    if (!({})) {{ ur_contract_fail(\"pre\", \"{}\", \"{}\", {}); }}\n",
                emit_expr(&pre.expr),
                c_escape(&f.name),
                c_escape(&pre.raw),
                pre.span.line
            ));
        }

        for stmt in &f.body {
            emit_stmt(stmt, f, 1, &mut out);
        }

        if f.name == "main" && f.ret_ty == Type::Unit {
            out.push_str("    return 0;\n");
        }
        out.push_str("}\n\n");
    }

    out
}

fn c_type(ty: &Type) -> &'static str {
    match ty {
        Type::I64 => "int64_t",
        Type::Bool => "bool",
        Type::Str => "ur_str",
        Type::Unit => "void",
    }
}

fn fn_sig_c(f: &FnDecl) -> String {
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{} {}", c_type(&p.ty), p.name))
        .collect();
    let pstr = if params.is_empty() {
        "void".to_string()
    } else {
        params.join(", ")
    };
    format!("{} ur_fn_{}({})", c_type(&f.ret_ty), f.name, pstr)
}

fn emit_stmt(stmt: &Stmt, f: &FnDecl, indent: usize, out: &mut String) {
    let pad = "    ".repeat(indent);
    match stmt {
        Stmt::Let {
            name, ty, value, ..
        } => {
            let ct = match ty {
                Some(t) => c_type(t),
                None => "int64_t",
            };
            // Simple type inference for emitted C when annotation omitted
            let inferred = infer_c_type(value, ct);
            out.push_str(&format!("{}{} {} = {};\n", pad, inferred, name, emit_expr(value)));
        }
        Stmt::Assign { name, value, .. } => {
            out.push_str(&format!("{}{} = {};\n", pad, name, emit_expr(value)));
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            out.push_str(&format!("{}if ({}) {{\n", pad, emit_expr(cond)));
            for s in then_body {
                emit_stmt(s, f, indent + 1, out);
            }
            out.push_str(&format!("{}}}", pad));
            if !else_body.is_empty() {
                out.push_str(" else {\n");
                for s in else_body {
                    emit_stmt(s, f, indent + 1, out);
                }
                out.push_str(&format!("{}}}", pad));
            }
            out.push('\n');
        }
        Stmt::While { cond, body, .. } => {
            out.push_str(&format!("{}while ({}) {{\n", pad, emit_expr(cond)));
            for s in body {
                emit_stmt(s, f, indent + 1, out);
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Return { value, .. } => match value {
            Some(expr) => {
                if f.post.is_empty() {
                    out.push_str(&format!("{}return {};\n", pad, emit_expr(expr)));
                } else {
                    let rt = if f.name == "main" {
                        "int"
                    } else {
                        c_type(&f.ret_ty)
                    };
                    out.push_str(&format!("{}{{\n", pad));
                    out.push_str(&format!("{}    {} __ur_ret = {};\n", pad, rt, emit_expr(expr)));
                    for post in &f.post {
                        out.push_str(&format!(
                            "{}    {} {} = __ur_ret;\n",
                            pad, rt, post.result_name
                        ));
                        out.push_str(&format!(
                            "{}    if (!({})) {{ ur_contract_fail(\"post\", \"{}\", \"{}\", {}); }}\n",
                            pad,
                            emit_expr(&post.expr),
                            c_escape(&f.name),
                            c_escape(&post.raw),
                            post.span.line
                        ));
                    }
                    out.push_str(&format!("{}    return __ur_ret;\n", pad));
                    out.push_str(&format!("{}}}\n", pad));
                }
            }
            None => {
                if f.name == "main" {
                    out.push_str(&format!("{}return 0;\n", pad));
                } else {
                    out.push_str(&format!("{}return;\n", pad));
                }
            }
        },
        Stmt::Expr { expr, .. } => {
            out.push_str(&format!("{}{};\n", pad, emit_expr(expr)));
        }
    }
}

fn infer_c_type(expr: &Expr, fallback: &'static str) -> &'static str {
    match &expr.kind {
        ExprKind::Int(_) => "int64_t",
        ExprKind::Bool(_) => "bool",
        ExprKind::Str(_) => "ur_str",
        ExprKind::Unary { op: UnaryOp::Not, .. } => "bool",
        ExprKind::Unary { op: UnaryOp::Neg, .. } => "int64_t",
        ExprKind::Binary { op, .. } => match op {
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => "int64_t",
            _ => "bool",
        },
        _ => fallback,
    }
}

fn emit_expr(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Int(n) => format!("((int64_t){}LL)", n),
        ExprKind::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        ExprKind::Str(s) => format!("\"{}\"", c_escape(s)),
        ExprKind::Ident(s) => s.clone(),
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
            };
            format!("({}{})", sym, emit_expr(expr))
        }
        ExprKind::Binary { op, left, right } => {
            format!("({} {} {})", emit_expr(left), op.symbol(), emit_expr(right))
        }
        ExprKind::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(emit_expr).collect();
            let c_name = match callee.as_str() {
                "print" => "ur_print".to_string(),
                "print_i64" => "ur_print_i64".to_string(),
                "print_bool" => "ur_print_bool".to_string(),
                other => format!("ur_fn_{}", other),
            };
            format!("{}({})", c_name, a.join(", "))
        }
    }
}

fn c_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
