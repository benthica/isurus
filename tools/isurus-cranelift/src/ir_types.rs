//! Exact schema types matching `src/codegen_ydir.rs` (Isurus Dev IR v1).
//!
//! Top-level key is `ydir_version` (NOT `version`). Any unrecognized statement
//! `op`, expression `kind`, type, or FFI/`secret[T]`/`canary[T]`
//! marker signals fallback to the C99 backend via exit code `75`.

use serde::{Deserialize, Serialize};

/// Expected YDIR schema version emitted by `isurus` (`src/codegen_ydir.rs`).
pub const YDIR_VERSION: u32 = 1;

/// Exit code signaling core `isurus` to fall back to the C99 backend.
pub const UNSUPPORTED_EXIT_CODE: i32 = 75;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirStructField {
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirStructDef {
    pub name: String,
    pub fields: Vec<YdirStructField>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirEnumVariant {
    pub name: String,
    pub tag: i64,
    #[serde(default)]
    pub payload_ty: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirEnumDef {
    pub name: String,
    pub variants: Vec<YdirEnumVariant>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirModule {
    pub ydir_version: u32,
    pub module: String,
    pub functions: Vec<YdirFunction>,
    #[serde(default)]
    pub structs: Vec<YdirStructDef>,
    #[serde(default)]
    pub enums: Vec<YdirEnumDef>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirFunction {
    pub name: String,
    pub is_pub: bool,
    pub params: Vec<YdirParam>,
    pub ret_ty: String,
    #[serde(default)]
    pub uses: Vec<String>,
    pub body: Vec<YdirStmt>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirParam {
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirFieldInit {
    pub name: String,
    pub value: YdirExpr,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "pat")]
pub enum YdirPattern {
    #[serde(rename = "enum_variant")]
    EnumVariant {
        enum_name: String,
        variant: String,
        binding: Option<String>,
    },
    #[serde(rename = "opt_some")]
    OptSome { binding: Option<String> },
    #[serde(rename = "opt_none")]
    OptNone,
    #[serde(rename = "res_ok")]
    ResOk { binding: Option<String> },
    #[serde(rename = "res_err")]
    ResErr { binding: Option<String> },
    #[serde(rename = "int")]
    Int { value: i64 },
    #[serde(rename = "wildcard")]
    Wildcard,
    #[serde(other)]
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirMatchArm {
    pub pattern: YdirPattern,
    pub body: Vec<YdirStmt>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirMatchExprArm {
    pub pattern: YdirPattern,
    pub expr: YdirExpr,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "op")]
pub enum YdirStmt {
    #[serde(rename = "let")]
    Let {
        name: String,
        mutable: bool,
        ty: Option<String>,
        value: YdirExpr,
    },
    #[serde(rename = "assign")]
    Assign { name: String, value: YdirExpr },
    #[serde(rename = "field_assign")]
    FieldAssign {
        object: String,
        fields: Vec<String>,
        value: YdirExpr,
    },
    #[serde(rename = "if")]
    If {
        cond: YdirExpr,
        #[serde(rename = "then")]
        then_body: Vec<YdirStmt>,
        #[serde(rename = "else")]
        else_body: Vec<YdirStmt>,
    },
    #[serde(rename = "while")]
    While { cond: YdirExpr, body: Vec<YdirStmt> },
    #[serde(rename = "for")]
    For {
        var: String,
        iter: YdirExpr,
        body: Vec<YdirStmt>,
    },
    #[serde(rename = "match")]
    Match {
        scrutinee: YdirExpr,
        arms: Vec<YdirMatchArm>,
    },
    #[serde(rename = "continue")]
    Continue,
    #[serde(rename = "break")]
    Break,
    #[serde(rename = "return")]
    Return { value: Option<YdirExpr> },
    #[serde(rename = "expr")]
    Expr { value: YdirExpr },
    #[serde(other)]
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind")]
pub enum YdirExpr {
    #[serde(rename = "int")]
    Int { value: i64 },
    #[serde(rename = "uint")]
    UInt { value: u64 },
    /// Emitted as a JSON string with underscores stripped (e.g. `"3.14"`).
    #[serde(rename = "float")]
    Float { value: String },
    #[serde(rename = "bool")]
    Bool { value: bool },
    #[serde(rename = "str")]
    Str { value: String },
    #[serde(rename = "ident")]
    Ident { name: String },
    #[serde(rename = "unary")]
    Unary {
        op: String,
        expr: Box<YdirExpr>,
        #[serde(default)]
        elide_overflow: bool,
    },
    #[serde(rename = "binary")]
    Binary {
        op: String,
        left: Box<YdirExpr>,
        right: Box<YdirExpr>,
        #[serde(default)]
        elide_overflow: bool,
    },
    #[serde(rename = "call")]
    Call { callee: String, args: Vec<YdirExpr> },
    #[serde(rename = "struct_lit")]
    StructLit {
        name: String,
        fields: Vec<YdirFieldInit>,
    },
    #[serde(rename = "enum_lit")]
    EnumLit {
        enum_name: String,
        variant: String,
        payload: Option<Box<YdirExpr>>,
    },
    #[serde(rename = "field")]
    Field {
        object: Box<YdirExpr>,
        field: String,
    },
    #[serde(rename = "method_call")]
    MethodCall {
        receiver: Box<YdirExpr>,
        method: String,
        args: Vec<YdirExpr>,
    },
    #[serde(rename = "index")]
    Index {
        object: Box<YdirExpr>,
        index: Box<YdirExpr>,
        #[serde(default)]
        elide_bounds: bool,
    },
    #[serde(rename = "vec_lit")]
    VecLit { elems: Vec<YdirExpr> },
    #[serde(rename = "map_lit")]
    MapLit,
    #[serde(rename = "opt_some")]
    OptSome { value: Box<YdirExpr> },
    #[serde(rename = "opt_none")]
    OptNone,
    #[serde(rename = "res_ok")]
    ResOk { value: Box<YdirExpr> },
    #[serde(rename = "res_err")]
    ResErr { value: Box<YdirExpr> },
    #[serde(rename = "try")]
    Try { expr: Box<YdirExpr> },
    #[serde(rename = "match_expr")]
    MatchExpr {
        scrutinee: Box<YdirExpr>,
        arms: Vec<YdirMatchExprArm>,
    },
    #[serde(other)]
    Unsupported,
}

/// Scalar types supported directly in YDIR v1.
pub fn is_supported_scalar_type(ty: &str) -> bool {
    matches!(
        ty,
        "i64" | "u8" | "u32" | "u64" | "f32" | "f64" | "bool" | "str" | "unit"
    )
}

/// Types supported by the v2.9 Cranelift/YDIR engine (scalars, vec, map, opt, res, and named structs/enums).
pub fn is_supported_type(ty: &str) -> bool {
    if is_supported_scalar_type(ty) {
        return true;
    }
    if ty.starts_with("secret[")
        || ty.starts_with("canary[")
        || ty.starts_with("bytes[")
        || ty.starts_with("tensor[")
        || ty.starts_with("untrusted[")
        || ty.starts_with("uncertain[")
        || ty.starts_with("fn(")
    {
        return false;
    }
    if let Some(inner) = ty.strip_prefix("vec[").and_then(|s| s.strip_suffix(']')) {
        return is_supported_type(inner);
    }
    if let Some(inner) = ty.strip_prefix("opt[").and_then(|s| s.strip_suffix(']')) {
        return is_supported_type(inner);
    }
    if let Some(inner) = ty.strip_prefix("map[").and_then(|s| s.strip_suffix(']')) {
        if let Some((k, v)) = split_top_level_comma(inner) {
            return is_supported_type(k.trim()) && is_supported_type(v.trim());
        }
        return false;
    }
    if let Some(inner) = ty.strip_prefix("res[").and_then(|s| s.strip_suffix(']')) {
        if let Some((ok, err)) = split_top_level_comma(inner) {
            return is_supported_type(ok.trim()) && is_supported_type(err.trim());
        }
        return false;
    }
    // Named struct or enum identifier (e.g., `Point`, `Shape`).
    !ty.is_empty() && ty.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn split_top_level_comma(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return Some((&s[..idx], &s[idx + 1..])),
            _ => {}
        }
    }
    None
}

/// Returns `Err(reason)` if the module requires C99 fallback (exit `75`).
pub fn validate_module(m: &YdirModule) -> Result<(), String> {
    if m.ydir_version != YDIR_VERSION {
        return Err(format!(
            "unsupported ydir_version {} (expected {})",
            m.ydir_version, YDIR_VERSION
        ));
    }
    for f in &m.functions {
        if f.uses
            .iter()
            .any(|cap| cap == "FFI" || cap.starts_with("FFI("))
        {
            return Err(format!("fn '{}' uses [FFI]", f.name));
        }
        for p in &f.params {
            if !is_supported_type(&p.ty) {
                return Err(format!(
                    "fn '{}' param '{}' has unsupported type '{}'",
                    f.name, p.name, p.ty
                ));
            }
        }
        if !is_supported_type(&f.ret_ty) {
            return Err(format!(
                "fn '{}' has unsupported return type '{}'",
                f.name, f.ret_ty
            ));
        }
        for stmt in &f.body {
            validate_stmt(stmt, &f.name)?;
        }
    }
    Ok(())
}

fn validate_pattern(pat: &YdirPattern, fn_name: &str) -> Result<(), String> {
    match pat {
        YdirPattern::EnumVariant { .. }
        | YdirPattern::OptSome { .. }
        | YdirPattern::OptNone
        | YdirPattern::ResOk { .. }
        | YdirPattern::ResErr { .. }
        | YdirPattern::Int { .. }
        | YdirPattern::Wildcard => Ok(()),
        YdirPattern::Unsupported => Err(format!("fn '{}' contains unsupported match pattern", fn_name)),
    }
}

fn validate_stmt(stmt: &YdirStmt, fn_name: &str) -> Result<(), String> {
    match stmt {
        YdirStmt::Let { ty, value, .. } => {
            if let Some(t) = ty {
                if !is_supported_type(t) {
                    return Err(format!("fn '{}' let binding has unsupported type '{}'", fn_name, t));
                }
            }
            validate_expr(value, fn_name)
        }
        YdirStmt::Assign { value, .. }
        | YdirStmt::FieldAssign { value, .. }
        | YdirStmt::Expr { value } => validate_expr(value, fn_name),
        YdirStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            validate_expr(cond, fn_name)?;
            for s in then_body {
                validate_stmt(s, fn_name)?;
            }
            for s in else_body {
                validate_stmt(s, fn_name)?;
            }
            Ok(())
        }
        YdirStmt::While { cond, body } => {
            validate_expr(cond, fn_name)?;
            for s in body {
                validate_stmt(s, fn_name)?;
            }
            Ok(())
        }
        YdirStmt::For { iter, body, .. } => {
            validate_expr(iter, fn_name)?;
            for s in body {
                validate_stmt(s, fn_name)?;
            }
            Ok(())
        }
        YdirStmt::Match { scrutinee, arms } => {
            validate_expr(scrutinee, fn_name)?;
            for arm in arms {
                validate_pattern(&arm.pattern, fn_name)?;
                for s in &arm.body {
                    validate_stmt(s, fn_name)?;
                }
            }
            Ok(())
        }
        YdirStmt::Continue | YdirStmt::Break => Ok(()),
        YdirStmt::Return { value } => match value {
            Some(expr) => validate_expr(expr, fn_name),
            None => Ok(()),
        },
        YdirStmt::Unsupported => Err(format!("fn '{}' contains unsupported statement op", fn_name)),
    }
}

fn validate_expr(expr: &YdirExpr, fn_name: &str) -> Result<(), String> {
    match expr {
        YdirExpr::Int { .. }
        | YdirExpr::UInt { .. }
        | YdirExpr::Float { .. }
        | YdirExpr::Bool { .. }
        | YdirExpr::Str { .. }
        | YdirExpr::Ident { .. }
        | YdirExpr::MapLit
        | YdirExpr::OptNone => Ok(()),
        YdirExpr::Unary { expr, .. }
        | YdirExpr::Field { object: expr, .. }
        | YdirExpr::OptSome { value: expr }
        | YdirExpr::ResOk { value: expr }
        | YdirExpr::ResErr { value: expr }
        | YdirExpr::Try { expr } => validate_expr(expr, fn_name),
        YdirExpr::Binary { left, right, .. } => {
            validate_expr(left, fn_name)?;
            validate_expr(right, fn_name)
        }
        YdirExpr::Index { object, index, .. } => {
            validate_expr(object, fn_name)?;
            validate_expr(index, fn_name)
        }
        YdirExpr::Call { args, .. } => {
            for a in args {
                validate_expr(a, fn_name)?;
            }
            Ok(())
        }
        YdirExpr::MethodCall { receiver, args, .. } => {
            validate_expr(receiver, fn_name)?;
            for a in args {
                validate_expr(a, fn_name)?;
            }
            Ok(())
        }
        YdirExpr::StructLit { fields, .. } => {
            for f in fields {
                validate_expr(&f.value, fn_name)?;
            }
            Ok(())
        }
        YdirExpr::EnumLit { payload, .. } => match payload {
            Some(p) => validate_expr(p, fn_name),
            None => Ok(()),
        },
        YdirExpr::VecLit { elems } => {
            for e in elems {
                validate_expr(e, fn_name)?;
            }
            Ok(())
        }
        YdirExpr::MatchExpr { scrutinee, arms } => {
            validate_expr(scrutinee, fn_name)?;
            for arm in arms {
                validate_pattern(&arm.pattern, fn_name)?;
                validate_expr(&arm.expr, fn_name)?;
            }
            Ok(())
        }
        YdirExpr::Unsupported => Err(format!("fn '{}' contains unsupported expression kind", fn_name)),
    }
}
