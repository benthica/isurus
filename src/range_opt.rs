//! Conservative Interval/Range Analysis for i64 Overflow-Check Elision.
//!
//! Zero-dependency Pure Rust pass aligned with `src/codegen_c.rs` and
//! `src/perceus_opt.rs`.
//!
//! Core soundness invariant:
//! An arithmetic operation (`+`, `-`, `*`, `/`, `%`) at a source `Span` is
//! marked elidable ONLY when the analyzer can mathematically prove over closed
//! `i64` intervals (evaluated in `i128` to avoid analyzer overflow) that no
//! runtime overflow or divide-by-zero / `i64::MIN / -1` trap can occur on any
//! reachable execution path. Everything unproved stays checked.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ast::{BinOp, Expr, ExprKind, FnDecl, Module, Span, Stmt, UnaryOp};


// ---------------------------------------------------------------------------
// Closed Integer Interval Domain [lo, hi] with lo <= hi
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub lo: i64,
    pub hi: i64,
}

impl Interval {
    pub const TOP: Self = Self {
        lo: i64::MIN,
        hi: i64::MAX,
    };

    pub const fn new(lo: i64, hi: i64) -> Self {
        assert!(lo <= hi, "invalid interval: lo > hi");
        Self { lo, hi }
    }

    pub const fn constant(v: i64) -> Self {
        Self { lo: v, hi: v }
    }

    pub fn try_new(lo: i64, hi: i64) -> Option<Self> {
        if lo <= hi {
            Some(Self { lo, hi })
        } else {
            None
        }
    }

    pub fn is_top(self) -> bool {
        self.lo == i64::MIN && self.hi == i64::MAX
    }

    pub fn contains(self, v: i64) -> bool {
        self.lo <= v && v <= self.hi
    }

    /// Least upper bound (hull).
    pub fn join(self, other: Self) -> Self {
        Self {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
        }
    }

    /// Standard widening operator guaranteeing loop fixpoint termination in <= 2 steps per variable.
    pub fn widen(self, next: Self) -> Self {
        let lo = if next.lo < self.lo {
            i64::MIN
        } else {
            self.lo
        };
        let hi = if next.hi > self.hi {
            i64::MAX
        } else {
            self.hi
        };
        Self { lo, hi }
    }

    pub fn add_is_safe(self, rhs: Self) -> bool {
        let lo = (self.lo as i128) + (rhs.lo as i128);
        let hi = (self.hi as i128) + (rhs.hi as i128);
        lo >= (i64::MIN as i128) && hi <= (i64::MAX as i128)
    }

    pub fn sub_is_safe(self, rhs: Self) -> bool {
        let lo = (self.lo as i128) - (rhs.hi as i128);
        let hi = (self.hi as i128) - (rhs.lo as i128);
        lo >= (i64::MIN as i128) && hi <= (i64::MAX as i128)
    }

    pub fn mul_is_safe(self, rhs: Self) -> bool {
        let corners = [
            (self.lo as i128) * (rhs.lo as i128),
            (self.lo as i128) * (rhs.hi as i128),
            (self.hi as i128) * (rhs.lo as i128),
            (self.hi as i128) * (rhs.hi as i128),
        ];
        corners
            .iter()
            .all(|&v| v >= (i64::MIN as i128) && v <= (i64::MAX as i128))
    }

    pub fn div_is_safe(self, rhs: Self) -> bool {
        !rhs.contains(0) && !(self.contains(i64::MIN) && rhs.contains(-1))
    }

    pub fn mod_is_safe(self, rhs: Self) -> bool {
        !rhs.contains(0) && !(self.contains(i64::MIN) && rhs.contains(-1))
    }

    pub fn add_checked(self, rhs: Self) -> Option<Self> {
        if self.add_is_safe(rhs) {
            Some(Self::new(self.lo + rhs.lo, self.hi + rhs.hi))
        } else {
            None
        }
    }

    pub fn sub_checked(self, rhs: Self) -> Option<Self> {
        if self.sub_is_safe(rhs) {
            Some(Self::new(self.lo - rhs.hi, self.hi - rhs.lo))
        } else {
            None
        }
    }

    pub fn mul_checked(self, rhs: Self) -> Option<Self> {
        if self.mul_is_safe(rhs) {
            let p1 = self.lo * rhs.lo;
            let p2 = self.lo * rhs.hi;
            let p3 = self.hi * rhs.lo;
            let p4 = self.hi * rhs.hi;
            let lo = p1.min(p2).min(p3).min(p4);
            let hi = p1.max(p2).max(p3).max(p4);
            Some(Self::new(lo, hi))
        } else {
            None
        }
    }

    /// Sound abstract division interval (returns `None` if division may trap).
    pub fn div_checked(self, rhs: Self) -> Option<Self> {
        if !self.div_is_safe(rhs) {
            return None;
        }
        // Positive/negative divisor split handles intervals crossing 0? Impossible here since !rhs.contains(0).
        let q1 = self.lo / rhs.lo;
        let q2 = self.lo / rhs.hi;
        let q3 = self.hi / rhs.lo;
        let q4 = self.hi / rhs.hi;
        let lo = q1.min(q2).min(q3).min(q4);
        let hi = q1.max(q2).max(q3).max(q4);
        Some(Self::new(lo, hi))
    }

    /// Sound abstract remainder interval (returns `None` if mod may trap).
    pub fn mod_checked(self, rhs: Self) -> Option<Self> {
        if !self.mod_is_safe(rhs) {
            return None;
        }
        let max_abs_d = (rhs.lo as i128).abs().max((rhs.hi as i128).abs()) - 1;
        let lo = if self.lo < 0 {
            (-max_abs_d).max(self.lo as i128)
        } else {
            0
        };
        let hi = if self.hi > 0 {
            max_abs_d.min(self.hi as i128)
        } else {
            0
        };
        Some(Self::new(lo as i64, hi as i64))
    }

    pub fn neg_checked(self) -> Option<Self> {
        if self.lo == i64::MIN {
            None
        } else {
            Some(Self::new(-self.hi, -self.lo))
        }
    }
}

/// Abstract state mapping in-scope local variable names to their proven `Interval`.
pub type RangeEnv = BTreeMap<String, Interval>;

fn join_envs(a: &RangeEnv, b: &RangeEnv) -> RangeEnv {
    let mut out = RangeEnv::new();
    for (k, va) in a {
        if let Some(vb) = b.get(k) {
            out.insert(k.clone(), va.join(*vb));
        } else {
            out.insert(k.clone(), *va);
        }
    }
    for (k, vb) in b {
        out.entry(k.clone()).or_insert(*vb);
    }
    out
}

fn widen_envs(old: &RangeEnv, next: &RangeEnv) -> RangeEnv {
    let mut out = old.clone();
    for (k, vn) in next {
        let updated = match old.get(k) {
            Some(vo) => vo.widen(*vn),
            None => *vn,
        };
        out.insert(k.clone(), updated);
    }
    out
}

// ---------------------------------------------------------------------------
// Analysis Output Plan (mirrors `PerceusPlan` in `src/codegen_c.rs`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofReason {
    InBoundsAdd { lhs: Interval, rhs: Interval },
    InBoundsSub { lhs: Interval, rhs: Interval },
    InBoundsMul { lhs: Interval, rhs: Interval },
    SafeDiv { lhs: Interval, rhs: Interval },
    SafeMod { lhs: Interval, rhs: Interval },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeStats {
    pub elided_ops: usize,
    pub checked_ops: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RangePlan {
    elidable_spans: HashSet<Span>,
    reasons: HashMap<Span, ProofReason>,
    total_ops: HashSet<Span>,
}

impl RangePlan {
    pub fn can_elide_overflow(&self, span: Span) -> bool {
        self.elidable_spans.contains(&span)
    }

    pub fn reason(&self, span: Span) -> Option<&ProofReason> {
        self.reasons.get(&span)
    }

    pub fn stats(&self) -> RangeStats {
        let elided_ops = self.elidable_spans.len();
        let total = self.total_ops.len();
        RangeStats {
            elided_ops,
            checked_ops: total.saturating_sub(elided_ops),
        }
    }

    fn record_op(&mut self, span: Span) {
        self.total_ops.insert(span);
    }

    fn mark_elidable(&mut self, span: Span, reason: ProofReason) {
        self.total_ops.insert(span);
        self.elidable_spans.insert(span);
        self.reasons.insert(span, reason);
    }
}

pub fn analyze_module(module: &Module) -> RangePlan {
    let mut plan = RangePlan::default();
    for f in &module.functions {
        analyze_fn(f, &mut plan);
    }
    plan
}

pub fn analyze_fn(func: &FnDecl, plan: &mut RangePlan) {
    let mut env = RangeEnv::new();
    for p in &func.params {
        env.insert(p.name.clone(), Interval::TOP);
    }
    for pre in &func.pre {
        if let Some(refined) = refine_env(&env, &pre.expr, true) {
            for p in &func.params {
                if let Some(iv) = refined.get(&p.name) {
                    env.insert(p.name.clone(), *iv);
                }
            }
        }
    }
    let _ = analyze_block(&func.body, env, plan, true);
}

fn eval_expr(expr: &Expr, env: &RangeEnv, plan: &mut Option<&mut RangePlan>) -> Interval {
    match &expr.kind {
        ExprKind::Int(v) => Interval::constant(*v),
        ExprKind::Bool(b) => Interval::constant(if *b { 1 } else { 0 }),
        ExprKind::Ident(name) => env.get(name).copied().unwrap_or(Interval::TOP),
        ExprKind::Unary { op, expr: inner } => match op {
            UnaryOp::Neg => {
                let iv = eval_expr(inner, env, plan);
                iv.neg_checked().unwrap_or(Interval::TOP)
            }
            UnaryOp::Not => {
                let _ = eval_expr(inner, env, plan);
                Interval::new(0, 1)
            }
            UnaryOp::BitNot => {
                let _ = eval_expr(inner, env, plan);
                Interval::TOP
            }
        },
        ExprKind::Call { args, .. } => {
            for a in args {
                let _ = eval_expr(a, env, plan);
            }
            Interval::TOP
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            let _ = eval_expr(receiver, env, plan);
            for a in args {
                let _ = eval_expr(a, env, plan);
            }
            Interval::TOP
        }
        ExprKind::Binary { op, left, right } => {
            let l = eval_expr(left, env, plan);
            let r = eval_expr(right, env, plan);
            match op {
                BinOp::Add => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.add_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::InBoundsAdd { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Sub => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.sub_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::InBoundsSub { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Mul => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.mul_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::InBoundsMul { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Div => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.div_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::SafeDiv { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Mod => {
                    if let Some(p) = plan.as_deref_mut() {
                        p.record_op(expr.span);
                    }
                    if let Some(res) = l.mod_checked(r) {
                        if let Some(p) = plan.as_deref_mut() {
                            p.mark_elidable(
                                expr.span,
                                ProofReason::SafeMod { lhs: l, rhs: r },
                            );
                        }
                        res
                    } else {
                        Interval::TOP
                    }
                }
                BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::Eq
                | BinOp::Ne
                | BinOp::And
                | BinOp::Or => Interval::new(0, 1),
                BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor | BinOp::Shl | BinOp::Shr => {
                    Interval::TOP
                }
            }
        }
        ExprKind::FieldAccess { object, .. } => {
            let _ = eval_expr(object, env, plan);
            Interval::TOP
        }
        _ => Interval::TOP,
    }
}

fn invert_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Lt => Some(BinOp::Ge),
        BinOp::Le => Some(BinOp::Gt),
        BinOp::Gt => Some(BinOp::Le),
        BinOp::Ge => Some(BinOp::Lt),
        BinOp::Eq => Some(BinOp::Ne),
        BinOp::Ne => Some(BinOp::Eq),
        _ => None,
    }
}

fn flip_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Lt => Some(BinOp::Gt),
        BinOp::Le => Some(BinOp::Ge),
        BinOp::Gt => Some(BinOp::Lt),
        BinOp::Ge => Some(BinOp::Le),
        BinOp::Eq => Some(BinOp::Eq),
        BinOp::Ne => Some(BinOp::Ne),
        _ => None,
    }
}

fn refine_interval(lhs: Interval, op: BinOp, rhs: Interval) -> Option<Interval> {
    match op {
        BinOp::Lt => {
            if rhs.hi == i64::MIN {
                return None;
            }
            Interval::try_new(lhs.lo, lhs.hi.min(rhs.hi - 1))
        }
        BinOp::Le => Interval::try_new(lhs.lo, lhs.hi.min(rhs.hi)),
        BinOp::Gt => {
            if rhs.lo == i64::MAX {
                return None;
            }
            Interval::try_new(lhs.lo.max(rhs.lo + 1), lhs.hi)
        }
        BinOp::Ge => Interval::try_new(lhs.lo.max(rhs.lo), lhs.hi),
        BinOp::Eq => Interval::try_new(lhs.lo.max(rhs.lo), lhs.hi.min(rhs.hi)),
        BinOp::Ne => {
            if rhs.lo == rhs.hi {
                let c = rhs.lo;
                if lhs.lo == c && lhs.hi == c {
                    None
                } else if lhs.lo == c {
                    Interval::try_new(lhs.lo + 1, lhs.hi)
                } else if lhs.hi == c {
                    Interval::try_new(lhs.lo, lhs.hi - 1)
                } else {
                    Some(lhs)
                }
            } else {
                Some(lhs)
            }
        }
        _ => Some(lhs),
    }
}

fn refine_env(env: &RangeEnv, cond: &Expr, truth: bool) -> Option<RangeEnv> {
    match &cond.kind {
        ExprKind::Bool(b) => {
            if *b == truth {
                Some(env.clone())
            } else {
                None
            }
        }
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => refine_env(env, inner, !truth),
        ExprKind::Binary { op, left, right } => {
            if truth && *op == BinOp::And {
                let e1 = refine_env(env, left, true)?;
                return refine_env(&e1, right, true);
            }
            if !truth && *op == BinOp::Or {
                let e1 = refine_env(env, left, false)?;
                return refine_env(&e1, right, false);
            }

            let effective_op = if truth { *op } else { invert_cmp(*op)? };
            let mut no_plan = None;
            let l_iv = eval_expr(left, env, &mut no_plan);
            let r_iv = eval_expr(right, env, &mut no_plan);

            let mut out = env.clone();
            if let ExprKind::Ident(name) = &left.kind {
                let refined = refine_interval(l_iv, effective_op, r_iv)?;
                out.insert(name.clone(), refined);
            }
            if let ExprKind::Ident(name) = &right.kind {
                let flipped = flip_cmp(effective_op)?;
                let refined = refine_interval(r_iv, flipped, l_iv)?;
                out.insert(name.clone(), refined);
            }
            Some(out)
        }
        _ => Some(env.clone()),
    }
}

fn collect_assigned_vars(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, .. } | Stmt::Assign { name, .. } => {
                out.insert(name.clone());
            }
            Stmt::FieldAssign { object, .. } => {
                out.insert(object.clone());
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_assigned_vars(then_body, out);
                collect_assigned_vars(else_body, out);
            }
            Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Scope { body, .. } => {
                collect_assigned_vars(body, out);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    collect_assigned_vars(&arm.body, out);
                }
            }
            Stmt::Spawn { .. } | Stmt::Return { .. } | Stmt::Continue { .. } | Stmt::Break { .. } | Stmt::Expr { .. } => {}
        }
    }
}

fn analyze_block(
    stmts: &[Stmt],
    mut env: RangeEnv,
    plan: &mut RangePlan,
    record: bool,
) -> Option<RangeEnv> {
    for stmt in stmts {
        env = analyze_stmt(stmt, env, plan, record)?;
    }
    Some(env)
}

fn analyze_stmt(
    stmt: &Stmt,
    mut env: RangeEnv,
    plan: &mut RangePlan,
    record: bool,
) -> Option<RangeEnv> {
    match stmt {
        Stmt::Let { name, value, .. } => {
            let iv = if record {
                let mut p = Some(&mut *plan);
                eval_expr(value, &env, &mut p)
            } else {
                let mut p = None;
                eval_expr(value, &env, &mut p)
            };
            env.insert(name.clone(), iv);
            Some(env)
        }
        Stmt::Assign { name, value, .. } => {
            let iv = if record {
                let mut p = Some(&mut *plan);
                eval_expr(value, &env, &mut p)
            } else {
                let mut p = None;
                eval_expr(value, &env, &mut p)
            };
            env.insert(name.clone(), iv);
            Some(env)
        }
        Stmt::FieldAssign { object, value, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(value, &env, &mut p);
            }
            env.insert(object.clone(), Interval::TOP);
            Some(env)
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(cond, &env, &mut p);
            }
            let then_out = match refine_env(&env, cond, true) {
                Some(t_env) => analyze_block(then_body, t_env, plan, record),
                None => None,
            };
            let else_out = match refine_env(&env, cond, false) {
                Some(e_env) => analyze_block(else_body, e_env, plan, record),
                None => None,
            };
            match (then_out, else_out) {
                (Some(a), Some(b)) => Some(join_envs(&a, &b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        }
        Stmt::While { cond, body, .. } => {
            let mut header_env = env;
            const MAX_ITERS: usize = 8;
            let mut converged = false;
            for _ in 0..MAX_ITERS {
                let Some(body_entry) = refine_env(&header_env, cond, true) else {
                    converged = true;
                    break;
                };
                let Some(body_exit) = analyze_block(body, body_entry, plan, false) else {
                    converged = true;
                    break;
                };
                let next_header = widen_envs(&header_env, &join_envs(&header_env, &body_exit));
                if next_header == header_env {
                    converged = true;
                    break;
                }
                header_env = next_header;
            }
            if !converged {
                let mut mutated = HashSet::new();
                collect_assigned_vars(body, &mut mutated);
                for v in mutated {
                    header_env.insert(v, Interval::TOP);
                }
            }

            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(cond, &header_env, &mut p);
            }
            if let Some(body_entry) = refine_env(&header_env, cond, true) {
                let _ = analyze_block(body, body_entry, plan, record);
            }

            refine_env(&header_env, cond, false)
        }
        Stmt::For { var, val_var, iter, body, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(iter, &env, &mut p);
            }
            let mut mutated = HashSet::new();
            collect_assigned_vars(body, &mut mutated);
            mutated.insert(var.clone());
            if let Some(vv) = val_var {
                mutated.insert(vv.clone());
            }
            for v in mutated {
                env.insert(v, Interval::TOP);
            }
            let _ = analyze_block(body, env.clone(), plan, record);
            Some(env)
        }
        Stmt::Match { arms, scrutinee, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(scrutinee, &env, &mut p);
            }
            let mut joined: Option<RangeEnv> = None;
            for arm in arms {
                if let Some(out) = analyze_block(&arm.body, env.clone(), plan, record) {
                    joined = Some(match joined {
                        Some(acc) => join_envs(&acc, &out),
                        None => out,
                    });
                }
            }
            joined
        }
        Stmt::Scope { body, .. } => analyze_block(body, env, plan, record),
        Stmt::Spawn { args, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                for a in args {
                    let _ = eval_expr(a, &env, &mut p);
                }
            }
            Some(env)
        }
        Stmt::Return { value, .. } => {
            if let Some(v) = value {
                if record {
                    let mut p = Some(&mut *plan);
                    let _ = eval_expr(v, &env, &mut p);
                }
            }
            None
        }
        Stmt::Break { .. } | Stmt::Continue { .. } => {
            // Conservatively keep enclosing loop safe via widening/mutated fallback.
            Some(env)
        }
        Stmt::Expr { expr, .. } => {
            if record {
                let mut p = Some(&mut *plan);
                let _ = eval_expr(expr, &env, &mut p);
            }
            Some(env)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Param, Type};

    fn s(line: usize, col: usize) -> Span {
        Span {
            file_id: 0,
            line,
            col,
        }
    }

    #[test]
    fn interval_add_sub_mul_overflow_edges() {
        let near_max = Interval::new(0, i64::MAX - 1);
        let one = Interval::constant(1);
        assert!(near_max.add_is_safe(one));
        assert_eq!(near_max.add_checked(one), Some(Interval::new(1, i64::MAX)));

        assert!(!Interval::constant(i64::MAX).add_is_safe(one));
        assert!(!Interval::constant(i64::MIN).sub_is_safe(one));
        assert!(Interval::new(1, 100).sub_is_safe(one));
        assert!(!Interval::constant(i64::MIN).mul_is_safe(Interval::constant(-1)));
        assert!(Interval::new(-100, 100).mul_is_safe(Interval::new(-100, 100)));
    }

    #[test]
    fn interval_div_mod_safety() {
        let pos = Interval::new(2, i64::MAX);
        let two = Interval::constant(2);
        assert!(pos.div_is_safe(two));
        assert!(pos.mod_is_safe(two));
        assert!(!pos.div_is_safe(Interval::new(-1, 5)));
        assert!(!Interval::TOP.div_is_safe(Interval::constant(-1)));
    }

    #[test]
    fn bounded_while_elides_increment_and_unknown_bound_stays_checked() {
        let inc_span = s(3, 5);
        let bounded = FnDecl {
            is_pub: true,
            is_extern: false,
            is_no_heap: false,
            name: "bounded".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: Expr {
                        kind: ExprKind::Int(1),
                        span: s(1, 1),
                    },
                    span: s(1, 0),
                },
                Stmt::While {
                    cond: Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Le,
                            left: Box::new(Expr {
                                kind: ExprKind::Ident("i".to_string()),
                                span: s(2, 1),
                            }),
                            right: Box::new(Expr {
                                kind: ExprKind::Int(200_000),
                                span: s(2, 2),
                            }),
                        },
                        span: s(2, 0),
                    },
                    invariant: None,
                    body: vec![Stmt::Assign {
                        name: "i".to_string(),
                        value: Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Add,
                                left: Box::new(Expr {
                                    kind: ExprKind::Ident("i".to_string()),
                                    span: s(3, 1),
                                }),
                                right: Box::new(Expr {
                                    kind: ExprKind::Int(1),
                                    span: s(3, 2),
                                }),
                            },
                            span: inc_span,
                        },
                        span: s(3, 0),
                    }],
                    span: s(2, 0),
                },
            ],
            span: s(0, 0),
        };

        let inc_span2 = s(13, 5);
        let unbounded = FnDecl {
            is_pub: true,
            is_extern: false,
            is_no_heap: false,
            name: "unbounded".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "n".to_string(),
                ty: Type::I64,
                span: s(10, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: Expr {
                        kind: ExprKind::Int(0),
                        span: s(11, 1),
                    },
                    span: s(11, 0),
                },
                Stmt::While {
                    cond: Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Le,
                            left: Box::new(Expr {
                                kind: ExprKind::Ident("i".to_string()),
                                span: s(12, 1),
                            }),
                            right: Box::new(Expr {
                                kind: ExprKind::Ident("n".to_string()),
                                span: s(12, 2),
                            }),
                        },
                        span: s(12, 0),
                    },
                    invariant: None,
                    body: vec![Stmt::Assign {
                        name: "i".to_string(),
                        value: Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Add,
                                left: Box::new(Expr {
                                    kind: ExprKind::Ident("i".to_string()),
                                    span: s(13, 1),
                                }),
                                right: Box::new(Expr {
                                    kind: ExprKind::Int(1),
                                    span: s(13, 2),
                                }),
                            },
                            span: inc_span2,
                        },
                        span: s(13, 0),
                    }],
                    span: s(12, 0),
                },
            ],
            span: s(10, 0),
        };

        let mut plan = RangePlan::default();
        analyze_fn(&bounded, &mut plan);
        analyze_fn(&unbounded, &mut plan);
        assert!(plan.can_elide_overflow(inc_span));
        assert!(!plan.can_elide_overflow(inc_span2));
    }

    #[test]
    fn pre_seeded_contracts_elide_bounded_loop_and_math_soundly() {
        use crate::ast::PreContract;

        let bin = |op, l, r, sp| Expr {
            kind: ExprKind::Binary {
                op,
                left: Box::new(l),
                right: Box::new(r),
            },
            span: sp,
        };
        let id = |name: &str, sp| Expr {
            kind: ExprKind::Ident(name.to_string()),
            span: sp,
        };
        let lit = |v, sp| Expr {
            kind: ExprKind::Int(v),
            span: sp,
        };

        let inc_span = s(23, 5);
        let bounded_with_pre = FnDecl {
            is_pub: true,
            is_extern: false,
            is_no_heap: false,
            name: "bounded_pre".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "n".to_string(),
                ty: Type::I64,
                span: s(20, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![PreContract {
                expr: bin(
                    BinOp::And,
                    bin(BinOp::Ge, id("n", s(20, 1)), lit(0, s(20, 2)), s(20, 3)),
                    bin(BinOp::Le, id("n", s(20, 4)), lit(200_000, s(20, 5)), s(20, 6)),
                    s(20, 7),
                ),
                raw: "n >= 0 && n <= 200000".to_string(),
                span: s(20, 7),
            }],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: true,
                    name: "i".to_string(),
                    ty: Some(Type::I64),
                    value: lit(0, s(21, 1)),
                    span: s(21, 0),
                },
                Stmt::While {
                    cond: bin(BinOp::Le, id("i", s(22, 1)), id("n", s(22, 2)), s(22, 0)),
                    invariant: None,
                    body: vec![Stmt::Assign {
                        name: "i".to_string(),
                        value: bin(BinOp::Add, id("i", s(23, 1)), lit(1, s(23, 2)), inc_span),
                        span: s(23, 0),
                    }],
                    span: s(22, 0),
                },
            ],
            span: s(20, 0),
        };

        let mul_span = s(31, 5);
        let div_span = s(32, 5);
        let math_with_pre = FnDecl {
            is_pub: true,
            is_extern: false,
            is_no_heap: false,
            name: "math_pre".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "x".to_string(),
                ty: Type::I64,
                span: s(30, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![
                PreContract {
                    expr: bin(BinOp::Gt, id("x", s(30, 1)), lit(0, s(30, 2)), s(30, 3)),
                    raw: "x > 0".to_string(),
                    span: s(30, 3),
                },
                PreContract {
                    expr: bin(BinOp::Lt, id("x", s(30, 4)), lit(100, s(30, 5)), s(30, 6)),
                    raw: "x < 100".to_string(),
                    span: s(30, 6),
                },
            ],
            post: vec![],
            body: vec![
                Stmt::Let {
                    mutable: false,
                    name: "sq".to_string(),
                    ty: Some(Type::I64),
                    value: bin(BinOp::Mul, id("x", s(31, 1)), id("x", s(31, 2)), mul_span),
                    span: s(31, 0),
                },
                Stmt::Let {
                    mutable: false,
                    name: "q".to_string(),
                    ty: Some(Type::I64),
                    value: bin(BinOp::Div, lit(100, s(32, 1)), id("x", s(32, 2)), div_span),
                    span: s(32, 0),
                },
            ],
            span: s(30, 0),
        };

        let unsafe_mul_span = s(41, 5);
        let contradictory_pre = FnDecl {
            is_pub: true,
            is_extern: false,
            is_no_heap: false,
            name: "contra_pre".to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![Param {
                name: "x".to_string(),
                ty: Type::I64,
                span: s(40, 0),
            }],
            ret_ty: Type::I64,
            uses: vec![],
            pre: vec![PreContract {
                expr: bin(
                    BinOp::And,
                    bin(BinOp::Gt, id("x", s(40, 1)), lit(10, s(40, 2)), s(40, 3)),
                    bin(BinOp::Lt, id("x", s(40, 4)), lit(5, s(40, 5)), s(40, 6)),
                    s(40, 7),
                ),
                raw: "x > 10 && x < 5".to_string(),
                span: s(40, 7),
            }],
            post: vec![],
            body: vec![Stmt::Let {
                mutable: false,
                name: "sq".to_string(),
                ty: Some(Type::I64),
                value: bin(BinOp::Mul, id("x", s(41, 1)), id("x", s(41, 2)), unsafe_mul_span),
                span: s(41, 0),
            }],
            span: s(40, 0),
        };

        let mut plan = RangePlan::default();
        analyze_fn(&bounded_with_pre, &mut plan);
        analyze_fn(&math_with_pre, &mut plan);
        analyze_fn(&contradictory_pre, &mut plan);
        assert!(plan.can_elide_overflow(inc_span));
        assert!(plan.can_elide_overflow(mul_span));
        assert!(plan.can_elide_overflow(div_span));
        assert!(!plan.can_elide_overflow(unsafe_mul_span));
    }
}
