use crate::ast::*;
use std::collections::{HashMap, HashSet};

fn subst_type(ty: &Type, subst: &HashMap<String, Type>) -> Type {
    match ty {
        Type::Named(n) => subst.get(n).cloned().unwrap_or_else(|| Type::Named(n.clone())),
        Type::Secret(inner) => Type::Secret(Box::new(subst_type(inner, subst))),
        Type::Untrusted(inner) => Type::Untrusted(Box::new(subst_type(inner, subst))),
        Type::Canary(inner) => Type::Canary(Box::new(subst_type(inner, subst))),
        Type::Uncertain(inner) => Type::Uncertain(Box::new(subst_type(inner, subst))),
        Type::Fn(params, ret, uses) => Type::Fn(
            params.iter().map(|p| subst_type(p, subst)).collect(),
            Box::new(subst_type(ret, subst)),
            uses.clone(),
        ),
        Type::Opt(inner) => Type::Opt(Box::new(subst_type(inner, subst))),
        Type::Res(ok, err) => Type::Res(
            Box::new(subst_type(ok, subst)),
            Box::new(subst_type(err, subst)),
        ),
        Type::Vec(inner) => Type::Vec(Box::new(subst_type(inner, subst))),
        Type::Map(k, v) => Type::Map(
            Box::new(subst_type(k, subst)),
            Box::new(subst_type(v, subst)),
        ),
        other => other.clone(),
    }
}

fn unify_type(param_ty: &Type, arg_ty: &Type, tp_set: &HashSet<&str>, subst: &mut HashMap<String, Type>) {
    match (param_ty, arg_ty) {
        (Type::Named(n), concrete) if tp_set.contains(n.as_str()) => {
            subst.entry(n.clone()).or_insert_with(|| concrete.clone());
        }
        (Type::Secret(a), Type::Secret(b)) => unify_type(a, b, tp_set, subst),
        (Type::Untrusted(a), Type::Untrusted(b)) => unify_type(a, b, tp_set, subst),
        (Type::Canary(a), Type::Canary(b)) => unify_type(a, b, tp_set, subst),
        (Type::Uncertain(a), Type::Uncertain(b)) => unify_type(a, b, tp_set, subst),
        (Type::Fn(pa, ra, _), Type::Fn(pb, rb, _)) if pa.len() == pb.len() => {
            for (a, b) in pa.iter().zip(pb.iter()) {
                unify_type(a, b, tp_set, subst);
            }
            unify_type(ra, rb, tp_set, subst);
        }
        (Type::Opt(a), Type::Opt(b)) => unify_type(a, b, tp_set, subst),
        (Type::Res(a1, a2), Type::Res(b1, b2)) => {
            unify_type(a1, b1, tp_set, subst);
            unify_type(a2, b2, tp_set, subst);
        }
        (Type::Vec(a), Type::Vec(b)) => unify_type(a, b, tp_set, subst),
        (Type::Map(k1, v1), Type::Map(k2, v2)) => {
            unify_type(k1, k2, tp_set, subst);
            unify_type(v1, v2, tp_set, subst);
        }
        _ => {}
    }
}

fn subst_expr(expr: &mut Expr, subst: &HashMap<String, Type>) {
    match &mut expr.kind {
        ExprKind::Unary { expr: inner, .. } => subst_expr(inner, subst),
        ExprKind::Binary { left, right, .. } => {
            subst_expr(left, subst);
            subst_expr(right, subst);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                subst_expr(a, subst);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                subst_expr(v, subst);
            }
        }
        ExprKind::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                subst_expr(p, subst);
            }
        }
        ExprKind::FieldAccess { object, .. } => subst_expr(object, subst),
        ExprKind::MethodCall { receiver, args, .. } => {
            subst_expr(receiver, subst);
            for a in args {
                subst_expr(a, subst);
            }
        }
        ExprKind::Index { object, index } => {
            subst_expr(object, subst);
            subst_expr(index, subst);
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if let Some(t) = elem_ty {
                *t = subst_type(t, subst);
            }
            for it in elems {
                subst_expr(it, subst);
            }
        }
        ExprKind::MapLit { key_ty, val_ty } => {
            *key_ty = subst_type(key_ty, subst);
            *val_ty = subst_type(val_ty, subst);
        }
        ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) | ExprKind::Try(inner) => {
            subst_expr(inner, subst);
        }
        ExprKind::Closure { params, ret_ty, body, .. } => {
            for pr in params {
                pr.ty = subst_type(&pr.ty, subst);
            }
            *ret_ty = subst_type(ret_ty, subst);
            for st in body {
                subst_stmt(st, subst);
            }
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            subst_expr(scrutinee, subst);
            for arm in arms {
                subst_expr(&mut arm.expr, subst);
            }
        }
        ExprKind::Int(_) | ExprKind::UInt(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Str(_) | ExprKind::Ident(_) | ExprKind::OptNone => {}
    }
}

fn subst_stmt(stmt: &mut Stmt, subst: &HashMap<String, Type>) {
    match stmt {
        Stmt::Let { ty, value, .. } => {
            if let Some(t) = ty {
                *t = subst_type(t, subst);
            }
            subst_expr(value, subst);
        }
        Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => subst_expr(value, subst),
        Stmt::Expr { expr, .. } => subst_expr(expr, subst),
        Stmt::If { cond, then_body, else_body, .. } => {
            subst_expr(cond, subst);
            for s in then_body {
                subst_stmt(s, subst);
            }
            for s in else_body {
                subst_stmt(s, subst);
            }
        }
        Stmt::While { cond, body, .. } => {
            subst_expr(cond, subst);
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::For { iter, body, .. } => {
            subst_expr(iter, subst);
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::Match { scrutinee, arms, .. } => {
            subst_expr(scrutinee, subst);
            for arm in arms {
                for s in &mut arm.body {
                    subst_stmt(s, subst);
                }
            }
        }
        Stmt::Scope { body, .. } => {
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::Spawn { args, .. } => {
            for a in args {
                subst_expr(a, subst);
            }
        }
        Stmt::Return { value, .. } => {
            if let Some(v) = value {
                subst_expr(v, subst);
            }
        }
        Stmt::Continue { .. } | Stmt::Break { .. } => {}
    }
}

fn infer_quick_type(
    expr: &Expr,
    env: &HashMap<String, Type>,
    fn_rets: &HashMap<String, Type>,
) -> Option<Type> {
    match &expr.kind {
        ExprKind::Int(_) => Some(Type::I64),
        ExprKind::UInt(_) => Some(Type::U64),
        ExprKind::Float(_) => Some(Type::F64),
        ExprKind::Bool(_) => Some(Type::Bool),
        ExprKind::Str(_) => Some(Type::Str),
        ExprKind::Ident(n) => env.get(n).cloned(),
        ExprKind::StructLit { name, .. } => Some(Type::Named(name.clone())),
        ExprKind::EnumLit { enum_name, .. } => Some(Type::Named(enum_name.clone())),
        ExprKind::OptSome(inner) => infer_quick_type(inner, env, fn_rets).map(|t| Type::Opt(Box::new(t))),
        ExprKind::VecLit { elem_ty, elems } => elem_ty
            .clone()
            .or_else(|| elems.first().and_then(|e| infer_quick_type(e, env, fn_rets)))
            .map(|t| Type::Vec(Box::new(t))),
        ExprKind::Call { callee, .. } => fn_rets.get(callee).cloned(),
        ExprKind::Unary { expr: inner, .. } => infer_quick_type(inner, env, fn_rets),
        ExprKind::Binary { op, left, .. } => match op {
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::And | BinOp::Or => {
                Some(Type::Bool)
            }
            _ => infer_quick_type(left, env, fn_rets),
        },
        _ => None,
    }
}

struct MonoCtx {
    generics: HashMap<String, FnDecl>,
    fn_rets: HashMap<String, Type>,
    generated: HashSet<String>,
    queue: Vec<FnDecl>,
}

impl MonoCtx {
    fn rewrite_expr(&mut self, expr: &mut Expr, env: &HashMap<String, Type>) {
        match &mut expr.kind {
            ExprKind::Unary { expr: inner, .. } => self.rewrite_expr(inner, env),
            ExprKind::Binary { left, right, .. } => {
                self.rewrite_expr(left, env);
                self.rewrite_expr(right, env);
            }
            ExprKind::Call { callee, args } => {
                for a in args.iter_mut() {
                    self.rewrite_expr(a, env);
                }
                if let Some(gen_fn) = self.generics.get(callee).cloned() {
                    let tp_set: HashSet<&str> = gen_fn.type_params.iter().map(|s| s.as_str()).collect();
                    let mut subst: HashMap<String, Type> = HashMap::new();
                    for (param, arg) in gen_fn.params.iter().zip(args.iter()) {
                        if let Some(arg_ty) = infer_quick_type(arg, env, &self.fn_rets) {
                            unify_type(&param.ty, &arg_ty, &tp_set, &mut subst);
                        }
                    }
                    if gen_fn.type_params.iter().all(|tp| subst.contains_key(tp)) {
                        let suffix: Vec<String> = gen_fn
                            .type_params
                            .iter()
                            .map(|tp| subst[tp].c_mangled())
                            .collect();
                        let mangled = format!("{}__{}", gen_fn.name, suffix.join("__"));
                        *callee = mangled.clone();
                        if self.generated.insert(mangled.clone()) {
                            let mut spec = gen_fn.clone();
                            spec.name = mangled.clone();
                            let mut req_impls = Vec::new();
                            for (tp_name, bounds) in &spec.type_param_bounds {
                                if let Some(concrete_ty) = subst.get(tp_name) {
                                    for tr_name in bounds {
                                        req_impls.push((concrete_ty.clone(), tr_name.clone(), expr.span));
                                    }
                                }
                            }
                            spec.type_params.clear();
                            spec.type_param_bounds.clear();
                            spec.required_trait_impls.extend(req_impls);
                            for p in &mut spec.params {
                                p.ty = subst_type(&p.ty, &subst);
                            }
                            spec.ret_ty = subst_type(&spec.ret_ty, &subst);
                            for pre in &mut spec.pre {
                                subst_expr(&mut pre.expr, &subst);
                            }
                            for post in &mut spec.post {
                                subst_expr(&mut post.expr, &subst);
                            }
                            for s in &mut spec.body {
                                subst_stmt(s, &subst);
                            }
                            self.fn_rets.insert(mangled, spec.ret_ty.clone());
                            self.queue.push(spec);
                        }
                    }
                }
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, v) in fields {
                    self.rewrite_expr(v, env);
                }
            }
            ExprKind::EnumLit { payload, .. } => {
                if let Some(p) = payload {
                    self.rewrite_expr(p, env);
                }
            }
            ExprKind::FieldAccess { object, .. } => self.rewrite_expr(object, env),
            ExprKind::MethodCall { receiver, args, .. } => {
                self.rewrite_expr(receiver, env);
                for a in args {
                    self.rewrite_expr(a, env);
                }
            }
            ExprKind::Index { object, index } => {
                self.rewrite_expr(object, env);
                self.rewrite_expr(index, env);
            }
            ExprKind::VecLit { elems, .. } => {
                for it in elems {
                    self.rewrite_expr(it, env);
                }
            }
            ExprKind::MapLit { .. } => {}
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) | ExprKind::Try(inner) => {
                self.rewrite_expr(inner, env);
            }
            ExprKind::Closure { body, .. } => {
                let mut inner_env = env.clone();
                for st in body {
                    self.rewrite_stmt(st, &mut inner_env);
                }
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                self.rewrite_expr(scrutinee, env);
                for arm in arms {
                    self.rewrite_expr(&mut arm.expr, env);
                }
            }
            ExprKind::Int(_) | ExprKind::UInt(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Str(_) | ExprKind::Ident(_) | ExprKind::OptNone => {}
        }
    }

    fn rewrite_stmt(&mut self, stmt: &mut Stmt, env: &mut HashMap<String, Type>) {
        match stmt {
            Stmt::Let { name, ty, value, .. } => {
                self.rewrite_expr(value, env);
                if let Some(t) = ty.clone().or_else(|| infer_quick_type(value, env, &self.fn_rets)) {
                    env.insert(name.clone(), t);
                }
            }
            Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => {
                self.rewrite_expr(value, env)
            }
            Stmt::Expr { expr, .. } => self.rewrite_expr(expr, env),
            Stmt::If { cond, then_body, else_body, .. } => {
                self.rewrite_expr(cond, env);
                let mut e1 = env.clone();
                for s in then_body {
                    self.rewrite_stmt(s, &mut e1);
                }
                let mut e2 = env.clone();
                for s in else_body {
                    self.rewrite_stmt(s, &mut e2);
                }
            }
            Stmt::While { cond, body, .. } => {
                self.rewrite_expr(cond, env);
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb);
                }
            }
            Stmt::For { iter, body, .. } => {
                self.rewrite_expr(iter, env);
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb);
                }
            }
            Stmt::Match { scrutinee, arms, .. } => {
                self.rewrite_expr(scrutinee, env);
                for arm in arms {
                    let mut ea = env.clone();
                    for s in &mut arm.body {
                        self.rewrite_stmt(s, &mut ea);
                    }
                }
            }
            Stmt::Scope { body, .. } => {
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb);
                }
            }
            Stmt::Spawn { args, .. } => {
                for a in args {
                    self.rewrite_expr(a, env);
                }
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    self.rewrite_expr(v, env);
                }
            }
            Stmt::Continue { .. } | Stmt::Break { .. } => {}
        }
    }
}

pub fn monomorphize_module(module: &mut Module) {
    let has_generics = module.functions.iter().any(|f| !f.type_params.is_empty());
    if !has_generics {
        return;
    }

    let mut generics = HashMap::new();
    let mut concrete = Vec::new();
    let mut fn_rets = HashMap::new();

    for f in module.functions.drain(..) {
        if f.type_params.is_empty() {
            fn_rets.insert(f.name.clone(), f.ret_ty.clone());
            concrete.push(f);
        } else {
            generics.insert(f.name.clone(), f);
        }
    }

    let mut ctx = MonoCtx {
        generics,
        fn_rets,
        generated: HashSet::new(),
        queue: Vec::new(),
    };

    let mut out = Vec::new();
    let mut worklist = concrete;
    while !worklist.is_empty() {
        for mut f in worklist.drain(..) {
            let mut env = HashMap::new();
            for p in &f.params {
                env.insert(p.name.clone(), p.ty.clone());
            }
            for s in &mut f.body {
                ctx.rewrite_stmt(s, &mut env);
            }
            out.push(f);
        }
        worklist.append(&mut ctx.queue);
    }

    module.functions = out;
}
