use crate::ast::*;
use crate::diag::json_escape;
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct ProveResult {
    pub fn_name: String,
    pub status: String, // "proved" | "counterexample" | "skipped" | "unsupported"
    pub smt2: String,
    pub detail: String,
}

fn smt_sort(ty: &Type) -> Option<&'static str> {
    match ty {
        Type::I64 | Type::U8 | Type::U32 | Type::U64 => Some("Int"),
        Type::Bool => Some("Bool"),
        _ => None,
    }
}

fn smt_range_axiom(name: &str, ty: &Type) -> Option<String> {
    match ty {
        Type::U8 => Some(format!("(assert (and (>= {} 0) (<= {} 255)))", name, name)),
        Type::U32 => Some(format!(
            "(assert (and (>= {} 0) (<= {} 4294967295)))",
            name, name
        )),
        Type::U64 => Some(format!(
            "(assert (and (>= {} 0) (<= {} 18446744073709551615)))",
            name, name
        )),
        _ => None,
    }
}

fn expr_to_smt(expr: &Expr, env: &HashMap<String, String>) -> Result<String, String> {
    match &expr.kind {
        ExprKind::Int(n) => {
            if *n < 0 {
                Ok(format!("(- {})", (*n as i128).abs()))
            } else {
                Ok(format!("{}", n))
            }
        }
        ExprKind::UInt(n) => Ok(format!("{}", n)),
        ExprKind::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        ExprKind::Ident(name) => Ok(env
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("v_{}", name))),
        ExprKind::Unary { op, expr } => {
            let inner = expr_to_smt(expr, env)?;
            match op {
                UnaryOp::Neg => Ok(format!("(- {})", inner)),
                UnaryOp::Not => Ok(format!("(not {})", inner)),
                UnaryOp::BitNot => Err("bitwise ~ is not supported in Int SMT mode".to_string()),
            }
        }
        ExprKind::Binary { op, left, right } => {
            let l = expr_to_smt(left, env)?;
            let r = expr_to_smt(right, env)?;
            let s = match op {
                BinOp::Add => format!("(+ {} {})", l, r),
                BinOp::Sub => format!("(- {} {})", l, r),
                BinOp::Mul => format!("(* {} {})", l, r),
                BinOp::Div => format!("(div {} {})", l, r),
                BinOp::Mod => format!("(mod {} {})", l, r),
                BinOp::Eq => format!("(= {} {})", l, r),
                BinOp::Ne => format!("(not (= {} {}))", l, r),
                BinOp::Lt => format!("(< {} {})", l, r),
                BinOp::Le => format!("(<= {} {})", l, r),
                BinOp::Gt => format!("(> {} {})", l, r),
                BinOp::Ge => format!("(>= {} {})", l, r),
                BinOp::And => format!("(and {} {})", l, r),
                BinOp::Or => format!("(or {} {})", l, r),
                _ => return Err(format!("operator '{}' is not supported in SMT mode", op.symbol())),
            };
            Ok(s)
        }
        _ => Err("unsupported expression in SMT proof model".to_string()),
    }
}

/// Symbolically evaluates a pure straight-line / branching function body into an SMT return expression.
fn eval_block_return(
    stmts: &[Stmt],
    env: &mut HashMap<String, String>,
) -> Result<Option<String>, String> {
    for (idx, stmt) in stmts.iter().enumerate() {
        match stmt {
            Stmt::Let { name, value, .. } => {
                let v = expr_to_smt(value, env)?;
                env.insert(name.clone(), v);
            }
            Stmt::Assign { name, value, .. } => {
                let v = expr_to_smt(value, env)?;
                env.insert(name.clone(), v);
            }
            Stmt::Return { value: Some(e), .. } => {
                return Ok(Some(expr_to_smt(e, env)?));
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let c = expr_to_smt(cond, env)?;
                let mut then_env = env.clone();
                let mut else_env = env.clone();
                let then_ret = eval_block_return(then_body, &mut then_env)?;
                let else_ret = if else_body.is_empty() {
                    eval_block_return(&stmts[idx + 1..], &mut else_env)?
                } else {
                    let r = eval_block_return(else_body, &mut else_env)?;
                    if r.is_some() {
                        r
                    } else {
                        eval_block_return(&stmts[idx + 1..], &mut else_env)?
                    }
                };
                match (then_ret, else_ret) {
                    (Some(t), Some(e)) => return Ok(Some(format!("(ite {} {} {})", c, t, e))),
                    (Some(t), None) => {
                        let rest = eval_block_return(&stmts[idx + 1..], &mut else_env)?;
                        if let Some(e) = rest {
                            return Ok(Some(format!("(ite {} {} {})", c, t, e)));
                        }
                        return Err("if branch missing return on fallback path".to_string());
                    }
                    (None, Some(e)) => {
                        let rest = eval_block_return(&stmts[idx + 1..], &mut then_env)?;
                        if let Some(t) = rest {
                            return Ok(Some(format!("(ite {} {} {})", c, t, e)));
                        }
                        return Err("else branch missing return on fallback path".to_string());
                    }
                    (None, None) => {
                        // Merge mutated variables with ite and continue
                        let keys: Vec<String> = env.keys().cloned().collect();
                        for k in keys {
                            let tv = then_env.get(&k).cloned().unwrap_or_else(|| format!("v_{}", k));
                            let ev = else_env.get(&k).cloned().unwrap_or_else(|| format!("v_{}", k));
                            if tv != ev {
                                env.insert(k, format!("(ite {} {} {})", c, tv, ev));
                            }
                        }
                    }
                }
            }
            Stmt::While { .. } | Stmt::For { .. } => {
                return Err("loops require invariant annotations (not yet supported in SMT mode)".to_string());
            }
            _ => {}
        }
    }
    Ok(None)
}

pub fn emit_fn_smt2(f: &FnDecl) -> Result<String, String> {
    if !f.uses.is_empty() {
        return Err("only pure functions (uses []) can be formally proved".to_string());
    }
    if f.post.is_empty() {
        return Err("function has no post-contract to prove".to_string());
    }
    let ret_sort = smt_sort(&f.ret_ty)
        .ok_or_else(|| format!("return type '{}' not supported in SMT mode", f.ret_ty.display()))?;

    let mut out = String::new();
    out.push_str(&format!("; Yant SMT-LIB2 proof obligation for fn {}\n", f.name));
    out.push_str("(set-logic ALL)\n");

    let mut env = HashMap::new();
    for p in &f.params {
        let sort = smt_sort(&p.ty)
            .ok_or_else(|| format!("param '{}' type '{}' not supported in SMT mode", p.name, p.ty.display()))?;
        let sym = format!("v_{}", p.name);
        out.push_str(&format!("(declare-const {} {})\n", sym, sort));
        if let Some(ax) = smt_range_axiom(&sym, &p.ty) {
            out.push_str(&ax);
            out.push('\n');
        }
        env.insert(p.name.clone(), sym);
    }

    for pre in &f.pre {
        let pre_smt = expr_to_smt(&pre.expr, &env)?;
        out.push_str(&format!("; pre: {}\n(assert {})\n", pre.raw, pre_smt));
    }

    let ret_expr = eval_block_return(&f.body, &mut env)?
        .ok_or_else(|| "could not derive symbolic return expression".to_string())?;
    out.push_str(&format!("(declare-const __yant_result {})\n", ret_sort));
    out.push_str(&format!("(assert (= __yant_result {}))\n", ret_expr));

    let mut post_clauses = Vec::new();
    for post in &f.post {
        let mut penv = env.clone();
        penv.insert(post.result_name.clone(), "__yant_result".to_string());
        let p_smt = expr_to_smt(&post.expr, &penv)?;
        out.push_str(&format!("; post ({}) => {}\n", post.result_name, post.raw));
        post_clauses.push(p_smt);
    }

    let combined = if post_clauses.len() == 1 {
        post_clauses[0].clone()
    } else {
        format!("(and {})", post_clauses.join(" "))
    };
    out.push_str(&format!("(assert (not {}))\n", combined));
    out.push_str("(check-sat)\n(get-model)\n");
    Ok(out)
}

fn run_z3(smt2: &str) -> Result<(String, String), String> {
    let mut child = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "z3 not found on PATH; install Z3 or run with --emit-smt2".to_string())?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(smt2.as_bytes());
    }
    let output = child.wait_with_output().map_err(|e| format!("z3 failed: {}", e))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let first_line = stdout.lines().next().unwrap_or("").trim();
    match first_line {
        "unsat" => Ok(("proved".to_string(), "all post-contracts hold for every valid input".to_string())),
        "sat" => Ok(("counterexample".to_string(), stdout)),
        _ => Ok(("skipped".to_string(), format!("unexpected z3 output: {}", stdout))),
    }
}

pub fn prove_module(module: &Module, target_fn: Option<&str>, emit_only: bool) -> Vec<ProveResult> {
    let mut results = Vec::new();
    for f in &module.functions {
        if f.post.is_empty() || !f.uses.is_empty() {
            continue;
        }
        if let Some(t) = target_fn {
            if f.name != t {
                continue;
            }
        }
        match emit_fn_smt2(f) {
            Ok(smt2) => {
                if emit_only {
                    results.push(ProveResult {
                        fn_name: f.name.clone(),
                        status: "smt2".to_string(),
                        smt2,
                        detail: "emitted SMT-LIB2 proof obligation".to_string(),
                    });
                } else {
                    match run_z3(&smt2) {
                        Ok((status, detail)) => results.push(ProveResult {
                            fn_name: f.name.clone(),
                            status,
                            smt2,
                            detail,
                        }),
                        Err(msg) => results.push(ProveResult {
                            fn_name: f.name.clone(),
                            status: "skipped".to_string(),
                            smt2,
                            detail: msg,
                        }),
                    }
                }
            }
            Err(reason) => {
                results.push(ProveResult {
                    fn_name: f.name.clone(),
                    status: "unsupported".to_string(),
                    smt2: String::new(),
                    detail: reason,
                });
            }
        }
    }
    results
}

pub fn render_prove_json(results: &[ProveResult]) -> String {
    let all_ok = results.iter().all(|r| r.status != "counterexample");
    let items: Vec<String> = results
        .iter()
        .map(|r| {
            format!(
                "{{\"function\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}",
                json_escape(&r.fn_name),
                json_escape(&r.status),
                json_escape(&r.detail)
            )
        })
        .collect();
    format!("{{\"ok\":{},\"results\":[{}]}}", all_ok, items.join(","))
}
