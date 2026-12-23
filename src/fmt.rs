use crate::ast::*;
use crate::parser::{expr_to_string, pattern_to_string};

pub fn format_module(module: &Module) -> String {
    let mut out = String::new();
    out.push_str(&format!("mod {}\n", module.name));
    for imp in &module.imports {
        out.push_str(&format!("import {}\n", imp.name));
    }

    for s in &module.structs {
        out.push('\n');
        let vis = if s.is_pub { "pub struct" } else { "struct" };
        out.push_str(&format!("{} {} {{\n", vis, s.name));
        for f in &s.fields {
            out.push_str(&format!("    {}: {},\n", f.name, f.ty.display()));
        }
        out.push_str("}\n");
    }

    for e in &module.enums {
        out.push('\n');
        let vis = if e.is_pub { "pub enum" } else { "enum" };
        out.push_str(&format!("{} {} {{\n", vis, e.name));
        for v in &e.variants {
            match &v.payload {
                Some(ty) => out.push_str(&format!("    {}({}),\n", v.name, ty.display())),
                None => out.push_str(&format!("    {},\n", v.name)),
            }
        }
        out.push_str("}\n");
    }

    for f in &module.functions {
        out.push('\n');
        let vis = if f.is_pub { "pub fn" } else { "fn" };
        let params: Vec<String> = f
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty.display()))
            .collect();
        let ret = if f.ret_ty == Type::Unit {
            String::new()
        } else {
            format!(" -> {}", f.ret_ty.display())
        };
        let has_clauses = !f.uses.is_empty() || !f.pre.is_empty() || !f.post.is_empty();
        let tp = if f.type_params.is_empty() {
            String::new()
        } else {
            format!("[{}]", f.type_params.join(", "))
        };
        if has_clauses {
            out.push_str(&format!("{} {}{}({}){}\n", vis, f.name, tp, params.join(", "), ret));
            if !f.uses.is_empty() {
                out.push_str(&format!("    uses [{}]\n", f.uses.join(", ")));
            }
            for pre in &f.pre {
                out.push_str(&format!("    pre  {}\n", expr_to_string(&pre.expr)));
            }
            for post in &f.post {
                out.push_str(&format!(
                    "    post ({}) => {}\n",
                    post.result_name,
                    expr_to_string(&post.expr)
                ));
            }
            out.push_str("{\n");
        } else {
            out.push_str(&format!(
                "{} {}{}({}){} {{\n",
                vis,
                f.name,
                tp,
                params.join(", "),
                ret
            ));
        }
        for stmt in &f.body {
            fmt_stmt(stmt, 1, &mut out);
        }
        out.push_str("}\n");
    }

    out
}

fn fmt_stmt(stmt: &Stmt, indent: usize, out: &mut String) {
    let pad = "    ".repeat(indent);
    match stmt {
        Stmt::Let {
            mutable,
            name,
            ty,
            value,
            ..
        } => {
            let mut_kw = if *mutable { "mut " } else { "" };
            let ty_ann = match ty {
                Some(t) => format!(": {}", t.display()),
                None => String::new(),
            };
            out.push_str(&format!(
                "{}let {}{}{} = {}\n",
                pad,
                mut_kw,
                name,
                ty_ann,
                expr_to_string(value)
            ));
        }
        Stmt::Assign { name, value, .. } => {
            out.push_str(&format!("{}{} = {}\n", pad, name, expr_to_string(value)));
        }
        Stmt::FieldAssign {
            object,
            fields,
            value,
            ..
        } => {
            out.push_str(&format!(
                "{}{}.{} = {}\n",
                pad,
                object,
                fields.join("."),
                expr_to_string(value)
            ));
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            out.push_str(&format!("{}if {} {{\n", pad, expr_to_string(cond)));
            for s in then_body {
                fmt_stmt(s, indent + 1, out);
            }
            if else_body.is_empty() {
                out.push_str(&format!("{}}}\n", pad));
            } else if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
                out.push_str(&format!("{}}} else ", pad));
                let mut nested = String::new();
                fmt_stmt(&else_body[0], indent, &mut nested);
                out.push_str(nested.trim_start());
            } else {
                out.push_str(&format!("{}}} else {{\n", pad));
                for s in else_body {
                    fmt_stmt(s, indent + 1, out);
                }
                out.push_str(&format!("{}}}\n", pad));
            }
        }
        Stmt::While {
            cond,
            invariant,
            body,
            ..
        } => {
            if let Some(inv) = invariant {
                out.push_str(&format!(
                    "{}while {} invariant {} {{\n",
                    pad,
                    expr_to_string(cond),
                    expr_to_string(inv)
                ));
            } else {
                out.push_str(&format!("{}while {} {{\n", pad, expr_to_string(cond)));
            }
            for s in body {
                fmt_stmt(s, indent + 1, out);
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::For {
            var,
            iter,
            invariant,
            body,
            ..
        } => {
            if let Some(inv) = invariant {
                out.push_str(&format!(
                    "{}for {} in {} invariant {} {{\n",
                    pad,
                    var,
                    expr_to_string(iter),
                    expr_to_string(inv)
                ));
            } else {
                out.push_str(&format!(
                    "{}for {} in {} {{\n",
                    pad,
                    var,
                    expr_to_string(iter)
                ));
            }
            for s in body {
                fmt_stmt(s, indent + 1, out);
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            out.push_str(&format!("{}match {} {{\n", pad, expr_to_string(scrutinee)));
            let arm_pad = "    ".repeat(indent + 1);
            for arm in arms {
                if arm.body.len() == 1 && !matches!(arm.body[0], Stmt::If { .. } | Stmt::While { .. } | Stmt::For { .. } | Stmt::Match { .. }) {
                    let mut single = String::new();
                    fmt_stmt(&arm.body[0], 0, &mut single);
                    out.push_str(&format!(
                        "{}{} => {},\n",
                        arm_pad,
                        pattern_to_string(&arm.pattern),
                        single.trim()
                    ));
                } else {
                    out.push_str(&format!(
                        "{}{} => {{\n",
                        arm_pad,
                        pattern_to_string(&arm.pattern)
                    ));
                    for s in &arm.body {
                        fmt_stmt(s, indent + 2, out);
                    }
                    out.push_str(&format!("{}}}\n", arm_pad));
                }
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Scope { body, .. } => {
            out.push_str(&format!("{}scope {{\n", pad));
            for s in body {
                fmt_stmt(s, indent + 1, out);
            }
            out.push_str(&format!("{}}}\n", pad));
        }
        Stmt::Spawn { callee, args, .. } => {
            let a: Vec<String> = args.iter().map(expr_to_string).collect();
            out.push_str(&format!("{}spawn {}({})\n", pad, callee, a.join(", ")));
        }
        Stmt::Return { value, .. } => match value {
            Some(expr) => out.push_str(&format!("{}return {}\n", pad, expr_to_string(expr))),
            None => out.push_str(&format!("{}return\n", pad)),
        },
        Stmt::Continue { .. } => out.push_str(&format!("{}continue\n", pad)),
        Stmt::Break { .. } => out.push_str(&format!("{}break\n", pad)),
        Stmt::Expr { expr, .. } => {
            out.push_str(&format!("{}{}\n", pad, expr_to_string(expr)));
        }
    }
}
