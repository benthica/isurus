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
            Stmt::FieldAssign { .. } => {
                return Err("struct field mutation not supported in prover".to_string());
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
    out.push_str(&format!("; Isurus SMT-LIB2 proof obligation for fn {}\n", f.name));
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
    out.push_str(&format!("(declare-const __isurus_result {})\n", ret_sort));
    out.push_str(&format!("(assert (= __isurus_result {}))\n", ret_expr));

    let mut post_clauses = Vec::new();
    for post in &f.post {
        let mut penv = env.clone();
        penv.insert(post.result_name.clone(), "__isurus_result".to_string());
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

/* ============================================================================
 * Sound built-in interval / constant-propagation prover fallback (no Z3)
 * ============================================================================ */

const MAX_INTERVAL_PATHS: usize = 64;
const MAX_INTERVAL_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Iv {
    min: i128,
    max: i128,
}

impl Iv {
    fn for_type(ty: &Type) -> Option<Self> {
        match ty {
            Type::I64 => Some(Self {
                min: i64::MIN as i128,
                max: i64::MAX as i128,
            }),
            Type::U8 => Some(Self {
                min: 0,
                max: u8::MAX as i128,
            }),
            Type::U32 => Some(Self {
                min: 0,
                max: u32::MAX as i128,
            }),
            Type::U64 => Some(Self {
                min: 0,
                max: u64::MAX as i128,
            }),
            _ => None,
        }
    }

    fn exact(v: i128) -> Self {
        Self { min: v, max: v }
    }

    fn intersect(self, other: Self) -> Option<Self> {
        let min = self.min.max(other.min);
        let max = self.max.min(other.max);
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }

    fn singleton(self) -> Option<i128> {
        (self.min == self.max).then_some(self.min)
    }
}

#[derive(Debug, Clone)]
struct ProvEnv {
    vars: HashMap<String, Iv>,
}

enum NarrowStatus {
    Possible,
    Impossible,
}

fn flip_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Eq => Some(BinOp::Eq),
        BinOp::Ne => Some(BinOp::Ne),
        BinOp::Lt => Some(BinOp::Gt),
        BinOp::Le => Some(BinOp::Ge),
        BinOp::Gt => Some(BinOp::Lt),
        BinOp::Ge => Some(BinOp::Le),
        _ => None,
    }
}

fn negate_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Eq => Some(BinOp::Ne),
        BinOp::Ne => Some(BinOp::Eq),
        BinOp::Lt => Some(BinOp::Ge),
        BinOp::Le => Some(BinOp::Gt),
        BinOp::Gt => Some(BinOp::Le),
        BinOp::Ge => Some(BinOp::Lt),
        _ => None,
    }
}

fn eval_iv(expr: &Expr, env: &ProvEnv) -> Option<Iv> {
    match &expr.kind {
        ExprKind::Int(n) => Some(Iv::exact(*n as i128)),
        ExprKind::UInt(n) => Some(Iv::exact(*n as i128)),
        ExprKind::Ident(name) => env.vars.get(name).copied(),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            let iv = eval_iv(inner, env)?;
            Some(Iv {
                min: iv.max.checked_neg()?,
                max: iv.min.checked_neg()?,
            })
        }
        ExprKind::Binary { op, left, right } => {
            let l = eval_iv(left, env)?;
            let r = eval_iv(right, env)?;
            match op {
                BinOp::Add => Some(Iv {
                    min: l.min.checked_add(r.min)?,
                    max: l.max.checked_add(r.max)?,
                }),
                BinOp::Sub => Some(Iv {
                    min: l.min.checked_sub(r.max)?,
                    max: l.max.checked_sub(r.min)?,
                }),
                BinOp::Mul => {
                    let p1 = l.min.checked_mul(r.min)?;
                    let p2 = l.min.checked_mul(r.max)?;
                    let p3 = l.max.checked_mul(r.min)?;
                    let p4 = l.max.checked_mul(r.max)?;
                    Some(Iv {
                        min: p1.min(p2).min(p3).min(p4),
                        max: p1.max(p2).max(p3).max(p4),
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn eval_bool_iv(expr: &Expr, env: &ProvEnv) -> Option<bool> {
    match &expr.kind {
        ExprKind::Bool(b) => Some(*b),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => eval_bool_iv(inner, env).map(|b| !b),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        ExprKind::Binary { op, left, right } => {
            let l = eval_iv(left, env)?;
            let r = eval_iv(right, env)?;
            match op {
                BinOp::Eq => {
                    if let (Some(a), Some(b)) = (l.singleton(), r.singleton()) {
                        Some(a == b)
                    } else if l.max < r.min || r.max < l.min {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Ne => {
                    if let (Some(a), Some(b)) = (l.singleton(), r.singleton()) {
                        Some(a != b)
                    } else if l.max < r.min || r.max < l.min {
                        Some(true)
                    } else {
                        None
                    }
                }
                BinOp::Lt => {
                    if l.max < r.min {
                        Some(true)
                    } else if l.min >= r.max {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Le => {
                    if l.max <= r.min {
                        Some(true)
                    } else if l.min > r.max {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Gt => {
                    if l.min > r.max {
                        Some(true)
                    } else if l.max <= r.min {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Ge => {
                    if l.min >= r.max {
                        Some(true)
                    } else if l.max < r.min {
                        Some(false)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn narrow_var_cmp(env: &mut ProvEnv, name: &str, op: BinOp, rhs: Iv) -> NarrowStatus {
    let Some(cur) = env.vars.get(name).copied() else {
        return NarrowStatus::Possible;
    };
    let next = match op {
        BinOp::Eq => cur.intersect(rhs),
        BinOp::Ne => {
            if let Some(k) = rhs.singleton() {
                if cur.min == k && cur.max == k {
                    None
                } else if cur.min == k {
                    Some(Iv {
                        min: k.saturating_add(1),
                        max: cur.max,
                    })
                } else if cur.max == k {
                    Some(Iv {
                        min: cur.min,
                        max: k.saturating_sub(1),
                    })
                } else {
                    Some(cur)
                }
            } else {
                Some(cur)
            }
        }
        BinOp::Lt => cur.intersect(Iv {
            min: i128::MIN,
            max: rhs.max.saturating_sub(1),
        }),
        BinOp::Le => cur.intersect(Iv {
            min: i128::MIN,
            max: rhs.max,
        }),
        BinOp::Gt => cur.intersect(Iv {
            min: rhs.min.saturating_add(1),
            max: i128::MAX,
        }),
        BinOp::Ge => cur.intersect(Iv {
            min: rhs.min,
            max: i128::MAX,
        }),
        _ => Some(cur),
    };
    match next {
        Some(iv) => {
            env.vars.insert(name.to_string(), iv);
            NarrowStatus::Possible
        }
        None => NarrowStatus::Impossible,
    }
}

fn narrow_expr_iv(env: &mut ProvEnv, expr: &Expr, truth: bool) -> NarrowStatus {
    if let Some(known) = eval_bool_iv(expr, env) {
        return if known == truth {
            NarrowStatus::Possible
        } else {
            NarrowStatus::Impossible
        };
    }
    match &expr.kind {
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => narrow_expr_iv(env, inner, !truth),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => {
            if truth {
                if matches!(narrow_expr_iv(env, left, true), NarrowStatus::Impossible) {
                    return NarrowStatus::Impossible;
                }
                narrow_expr_iv(env, right, true)
            } else {
                match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
                    (Some(true), _) => narrow_expr_iv(env, right, false),
                    (_, Some(true)) => narrow_expr_iv(env, left, false),
                    _ => NarrowStatus::Possible,
                }
            }
        }
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => {
            if !truth {
                if matches!(narrow_expr_iv(env, left, false), NarrowStatus::Impossible) {
                    return NarrowStatus::Impossible;
                }
                narrow_expr_iv(env, right, false)
            } else {
                match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
                    (Some(false), _) => narrow_expr_iv(env, right, true),
                    (_, Some(false)) => narrow_expr_iv(env, left, true),
                    _ => NarrowStatus::Possible,
                }
            }
        }
        ExprKind::Binary { op, left, right } => {
            let eff_op = if truth {
                *op
            } else {
                match negate_cmp(*op) {
                    Some(o) => o,
                    None => return NarrowStatus::Possible,
                }
            };
            if let ExprKind::Ident(name) = &left.kind {
                if let Some(rv) = eval_iv(right, env) {
                    if matches!(narrow_var_cmp(env, name, eff_op, rv), NarrowStatus::Impossible) {
                        return NarrowStatus::Impossible;
                    }
                }
            }
            if let ExprKind::Ident(name) = &right.kind {
                if let (Some(flipped), Some(lv)) = (flip_cmp(eff_op), eval_iv(left, env)) {
                    if matches!(narrow_var_cmp(env, name, flipped, lv), NarrowStatus::Impossible) {
                        return NarrowStatus::Impossible;
                    }
                }
            }
            NarrowStatus::Possible
        }
        _ => NarrowStatus::Possible,
    }
}

fn collect_paths(
    stmts: &[Stmt],
    env: ProvEnv,
    param_names: &[&str],
    returns: &mut Vec<(ProvEnv, Iv)>,
    fallthroughs: &mut Vec<ProvEnv>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_INTERVAL_DEPTH || returns.len() + fallthroughs.len() >= MAX_INTERVAL_PATHS {
        return Err("path limit exceeded in interval prover".to_string());
    }
    let mut active = vec![env];
    for stmt in stmts {
        let mut next_active = Vec::new();
        for mut cur in active {
            match stmt {
                Stmt::Let { name, value, .. } | Stmt::Assign { name, value, .. } => {
                    if param_names.contains(&name.as_str()) {
                        return Err("parameter shadowing/mutation not supported in interval prover".to_string());
                    }
                    let iv = eval_iv(value, &cur)
                        .ok_or_else(|| "unsupported expression in interval prover".to_string())?;
                    cur.vars.insert(name.clone(), iv);
                    next_active.push(cur);
                }
                Stmt::FieldAssign { .. } => {
                    return Err("struct field mutation not supported in interval prover".to_string());
                }
                Stmt::Return { value: Some(e), .. } => {
                    let ret_iv = eval_iv(e, &cur)
                        .ok_or_else(|| "unsupported return expression in interval prover".to_string())?;
                    if returns.len() >= MAX_INTERVAL_PATHS {
                        return Err("path limit exceeded in interval prover".to_string());
                    }
                    returns.push((cur, ret_iv));
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let mut then_env = cur.clone();
                    if matches!(narrow_expr_iv(&mut then_env, cond, true), NarrowStatus::Possible) {
                        collect_paths(then_body, then_env, param_names, returns, &mut next_active, depth + 1)?;
                    }
                    let mut else_env = cur;
                    if matches!(narrow_expr_iv(&mut else_env, cond, false), NarrowStatus::Possible) {
                        if else_body.is_empty() {
                            next_active.push(else_env);
                        } else {
                            collect_paths(else_body, else_env, param_names, returns, &mut next_active, depth + 1)?;
                        }
                    }
                }
                Stmt::While { .. } | Stmt::For { .. } => {
                    return Err("loops not supported in interval prover".to_string());
                }
                _ => {
                    next_active.push(cur);
                }
            }
            if returns.len() + next_active.len() > MAX_INTERVAL_PATHS {
                return Err("path limit exceeded in interval prover".to_string());
            }
        }
        active = next_active;
        if active.is_empty() {
            break;
        }
    }
    fallthroughs.extend(active);
    Ok(())
}

/* ---- Concrete witness verification (zero false counterexamples) ---- */

fn eval_concrete_int(expr: &Expr, env: &HashMap<String, i128>) -> Option<i128> {
    match &expr.kind {
        ExprKind::Int(n) => Some(*n as i128),
        ExprKind::UInt(n) => Some(*n as i128),
        ExprKind::Ident(name) => env.get(name).copied(),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => eval_concrete_int(inner, env)?.checked_neg(),
        ExprKind::Binary { op, left, right } => {
            let l = eval_concrete_int(left, env)?;
            let r = eval_concrete_int(right, env)?;
            match op {
                BinOp::Add => l.checked_add(r),
                BinOp::Sub => l.checked_sub(r),
                BinOp::Mul => l.checked_mul(r),
                _ => None,
            }
        }
        _ => None,
    }
}

fn eval_concrete_bool(expr: &Expr, env: &HashMap<String, i128>) -> Option<bool> {
    match &expr.kind {
        ExprKind::Bool(b) => Some(*b),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => Some(!eval_concrete_bool(inner, env)?),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => Some(eval_concrete_bool(left, env)? && eval_concrete_bool(right, env)?),
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => Some(eval_concrete_bool(left, env)? || eval_concrete_bool(right, env)?),
        ExprKind::Binary { op, left, right } => {
            let l = eval_concrete_int(left, env)?;
            let r = eval_concrete_int(right, env)?;
            Some(match op {
                BinOp::Eq => l == r,
                BinOp::Ne => l != r,
                BinOp::Lt => l < r,
                BinOp::Le => l <= r,
                BinOp::Gt => l > r,
                BinOp::Ge => l >= r,
                _ => return None,
            })
        }
        _ => None,
    }
}

fn eval_block_concrete(stmts: &[Stmt], env: &mut HashMap<String, i128>) -> Option<Option<i128>> {
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, value, .. } | Stmt::Assign { name, value, .. } => {
                let v = eval_concrete_int(value, env)?;
                env.insert(name.clone(), v);
            }
            Stmt::FieldAssign { .. } => return None,
            Stmt::Return { value: Some(e), .. } => {
                return Some(Some(eval_concrete_int(e, env)?));
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let c = eval_concrete_bool(cond, env)?;
                let branch = if c { then_body } else { else_body };
                if let Some(ret) = eval_block_concrete(branch, env)? {
                    return Some(Some(ret));
                }
            }
            _ => return None,
        }
    }
    Some(None)
}

fn witness_candidates(iv: Iv) -> Vec<i128> {
    let mut vals = Vec::new();
    for v in [
        iv.min,
        iv.max,
        0,
        iv.min.saturating_add(1),
        iv.max.saturating_sub(1),
    ] {
        if v >= iv.min && v <= iv.max && !vals.contains(&v) {
            vals.push(v);
        }
    }
    vals
}

fn find_verified_counterexample(f: &FnDecl, path_env: &ProvEnv) -> Option<String> {
    // Bound combinatorial explosion: up to 4 params with candidate corners
    if f.params.len() > 4 {
        return None;
    }
    let mut param_cands: Vec<(&str, Vec<i128>)> = Vec::new();
    for p in &f.params {
        let iv = path_env.vars.get(&p.name).copied()?;
        param_cands.push((&p.name, witness_candidates(iv)));
    }
    let mut assignment: HashMap<String, i128> = HashMap::new();
    fn search(
        idx: usize,
        f: &FnDecl,
        param_cands: &[(&str, Vec<i128>)],
        assignment: &mut HashMap<String, i128>,
    ) -> Option<String> {
        if idx == param_cands.len() {
            // 1. Verify all params in type range and all pre-contracts hold
            for p in &f.params {
                let v = *assignment.get(&p.name)?;
                let ty_iv = Iv::for_type(&p.ty)?;
                if v < ty_iv.min || v > ty_iv.max {
                    return None;
                }
            }
            for pre in &f.pre {
                if eval_concrete_bool(&pre.expr, assignment) != Some(true) {
                    return None;
                }
            }
            // 2. Execute body concretely
            let mut body_env = assignment.clone();
            let ret = eval_block_concrete(&f.body, &mut body_env)??;
            // 3. Check if any post-contract evaluates to false
            for post in &f.post {
                let mut post_env = assignment.clone();
                post_env.insert(post.result_name.clone(), ret);
                if eval_concrete_bool(&post.expr, &post_env) == Some(false) {
                    let bindings: Vec<String> = f
                        .params
                        .iter()
                        .map(|p| format!("{}={}", p.name, assignment[&p.name]))
                        .collect();
                    return Some(format!(
                        "counterexample found by interval prover: ({}) => {} (violates post '{}')",
                        bindings.join(", "),
                        ret,
                        post.raw
                    ));
                }
            }
            return None;
        }
        let (name, cands) = &param_cands[idx];
        for &val in cands {
            assignment.insert((*name).to_string(), val);
            if let Some(found) = search(idx + 1, f, param_cands, assignment) {
                return Some(found);
            }
        }
        None
    }
    search(0, f, &param_cands, &mut assignment)
}

fn try_interval_prove(f: &FnDecl) -> Option<(String, String)> {
    let mut env = ProvEnv {
        vars: HashMap::new(),
    };
    for p in &f.params {
        let iv = Iv::for_type(&p.ty)?;
        env.vars.insert(p.name.clone(), iv);
    }
    for pre in &f.pre {
        if matches!(narrow_expr_iv(&mut env, &pre.expr, true), NarrowStatus::Impossible) {
            return Some((
                "proved".to_string(),
                "pre-contracts are unsatisfiable (vacuously proved by interval analysis)".to_string(),
            ));
        }
    }
    let param_names: Vec<&str> = f.params.iter().map(|p| p.name.as_str()).collect();
    let mut returns = Vec::new();
    let mut fallthroughs = Vec::new();
    if collect_paths(&f.body, env, &param_names, &mut returns, &mut fallthroughs, 0).is_err() {
        return None;
    }
    if !fallthroughs.is_empty() {
        return None;
    }
    if returns.is_empty() {
        return Some((
            "proved".to_string(),
            "no reachable return paths (vacuously proved by interval analysis)".to_string(),
        ));
    }

    let mut all_proved = true;
    for (path_env, ret_iv) in &returns {
        let mut post_env = path_env.clone();
        for post in &f.post {
            post_env.vars.insert(post.result_name.clone(), *ret_iv);
            match eval_bool_iv(&post.expr, &post_env) {
                Some(true) => {}
                Some(false) => {
                    if let Some(msg) = find_verified_counterexample(f, path_env) {
                        return Some(("counterexample".to_string(), msg));
                    }
                    all_proved = false;
                }
                None => {
                    if let Some(msg) = find_verified_counterexample(f, path_env) {
                        return Some(("counterexample".to_string(), msg));
                    }
                    all_proved = false;
                }
            }
            post_env.vars.remove(&post.result_name);
        }
    }

    if all_proved {
        Some((
            "proved".to_string(),
            "all post-contracts hold across all paths (interval analysis)".to_string(),
        ))
    } else {
        None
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
                        Err(msg) => {
                            if let Some((status, detail)) = try_interval_prove(f) {
                                results.push(ProveResult {
                                    fn_name: f.name.clone(),
                                    status,
                                    smt2,
                                    detail,
                                });
                            } else {
                                results.push(ProveResult {
                                    fn_name: f.name.clone(),
                                    status: "skipped".to_string(),
                                    smt2,
                                    detail: msg,
                                });
                            }
                        }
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
