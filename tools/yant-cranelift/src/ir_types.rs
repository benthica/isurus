//! Exact schema types matching `src/codegen_ydir.rs` (Yant Dev IR v1).
//!
//! Top-level key is `ydir_version` (NOT `version`). Any unrecognized statement
//! `op`, expression `kind`, scalar type, or FFI/`secret[T]`/`canary[T]`
//! marker signals fallback to the C99 backend via exit code `75`.

use serde::{Deserialize, Serialize};

/// Expected YDIR schema version emitted by `yant` (`src/codegen_ydir.rs`).
pub const YDIR_VERSION: u32 = 1;

/// Exit code signaling core `yant` to fall back to the C99 backend.
pub const UNSUPPORTED_EXIT_CODE: i32 = 75;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct YdirModule {
    pub ydir_version: u32,
    pub module: String,
    pub functions: Vec<YdirFunction>,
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
    Unary { op: String, expr: Box<YdirExpr> },
    #[serde(rename = "binary")]
    Binary {
        op: String,
        left: Box<YdirExpr>,
        right: Box<YdirExpr>,
    },
    #[serde(rename = "call")]
    Call { callee: String, args: Vec<YdirExpr> },
    #[serde(other)]
    Unsupported,
}

/// Scalar types supported in YDIR v1 (`scalar_type_name` in `src/codegen_ydir.rs`).
pub fn is_supported_scalar_type(ty: &str) -> bool {
    matches!(
        ty,
        "i64" | "u8" | "u32" | "u64" | "f32" | "f64" | "bool" | "str" | "unit"
    )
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
            if !is_supported_scalar_type(&p.ty) {
                return Err(format!(
                    "fn '{}' param '{}' has unsupported type '{}'",
                    f.name, p.name, p.ty
                ));
            }
        }
        if !is_supported_scalar_type(&f.ret_ty) {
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

fn validate_stmt(stmt: &YdirStmt, fn_name: &str) -> Result<(), String> {
    match stmt {
        YdirStmt::Let { ty, value, .. } => {
            if let Some(t) = ty {
                if !is_supported_scalar_type(t) {
                    return Err(format!("fn '{}' let binding has unsupported type '{}'", fn_name, t));
                }
            }
            validate_expr(value, fn_name)
        }
        YdirStmt::Assign { value, .. } | YdirStmt::Expr { value } => validate_expr(value, fn_name),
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
        | YdirExpr::Ident { .. } => Ok(()),
        YdirExpr::Unary { expr, .. } => validate_expr(expr, fn_name),
        YdirExpr::Binary { left, right, .. } => {
            validate_expr(left, fn_name)?;
            validate_expr(right, fn_name)
        }
        YdirExpr::Call { args, .. } => {
            for a in args {
                validate_expr(a, fn_name)?;
            }
            Ok(())
        }
        YdirExpr::Unsupported => Err(format!("fn '{}' contains unsupported expression kind", fn_name)),
    }
}
