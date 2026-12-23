//! Bounded direct execution engine for YDIR v1 scalar modules.
//!
//! Used by `--run` so `tools/yant-cranelift` is genuinely executable offline
//! without pulling in `cranelift-*` crates. Any unknown op, expression kind,
//! or builtin returns `ExecError::Unsupported`, which maps to exit code `75`
//! (`UNSUPPORTED_EXIT_CODE`) so core `yant` can fall back to the C99 backend.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write};

use crate::ir_types::{YdirExpr, YdirFunction, YdirModule, YdirStmt, UNSUPPORTED_EXIT_CODE};
use crate::rt::{ARITH_TRAP_EXIT_CODE, CONTRACT_TRAP_EXIT_CODE};

/// Maximum recursive/nested call depth before aborting.
pub const MAX_CALL_DEPTH: usize = 256;

/// Maximum statement/expression evaluation steps before aborting.
pub const MAX_STEPS: u64 = 10_000_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    I64(i64),
    U8(u8),
    U32(u32),
    U64(u64),
    F32(f32),
    F64(f64),
    Bool(bool),
    Str(String),
    Unit,
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::I64(v) => write!(f, "{v}"),
            Value::U8(v) => write!(f, "{v}"),
            Value::U32(v) => write!(f, "{v}"),
            Value::U64(v) => write!(f, "{v}"),
            Value::F32(v) => write!(f, "{v}"),
            Value::F64(v) => write!(f, "{v}"),
            Value::Bool(v) => write!(f, "{v}"),
            Value::Str(s) => write!(f, "{s}"),
            Value::Unit => write!(f, "()"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    /// Construct or builtin outside evaluator support -> exit `75`.
    Unsupported(String),
    /// Failed `assert_eq` check -> exit `101`.
    AssertionFailed(String),
    /// Checked integer overflow or division/modulo by zero -> exit `106`.
    ArithTrap(String),
    /// Runtime error (unbound variable, step/depth limit, etc.) -> exit `1`.
    Runtime(String),
}

impl ExecError {
    pub fn exit_code(&self) -> u8 {
        match self {
            ExecError::Unsupported(_) => UNSUPPORTED_EXIT_CODE as u8,
            ExecError::AssertionFailed(_) => CONTRACT_TRAP_EXIT_CODE as u8,
            ExecError::ArithTrap(_) => ARITH_TRAP_EXIT_CODE as u8,
            ExecError::Runtime(_) => 1,
        }
    }
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::Unsupported(msg) => write!(f, "fallback to C99: {msg}"),
            ExecError::AssertionFailed(msg) => write!(f, "assertion failed: {msg}"),
            ExecError::ArithTrap(msg) => write!(f, "arithmetic trap: {msg}"),
            ExecError::Runtime(msg) => write!(f, "runtime error: {msg}"),
        }
    }
}

enum Flow {
    None,
    Continue,
    Break,
    Return(Value),
}

struct Env {
    scopes: Vec<HashMap<String, Value>>,
}

impl Env {
    fn new() -> Self {
        Self {
            scopes: vec![HashMap::new()],
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn define(&mut self, name: String, value: Value) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, value);
        }
    }

    fn get(&self, name: &str) -> Option<&Value> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Some(v);
            }
        }
        None
    }

    fn assign(&mut self, name: &str, value: Value) -> Result<(), ExecError> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(name) {
                *slot = value;
                return Ok(());
            }
        }
        Err(ExecError::Runtime(format!("undefined variable '{name}'")))
    }
}

struct Evaluator<'a, W: Write> {
    functions: HashMap<&'a str, &'a YdirFunction>,
    out: &'a mut W,
    steps: u64,
    depth: usize,
}

impl<'a, W: Write> Evaluator<'a, W> {
    fn new(module: &'a YdirModule, out: &'a mut W) -> Self {
        let mut functions = HashMap::with_capacity(module.functions.len());
        for f in &module.functions {
            functions.insert(f.name.as_str(), f);
        }
        Self {
            functions,
            out,
            steps: 0,
            depth: 0,
        }
    }

    fn tick(&mut self) -> Result<(), ExecError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(ExecError::Runtime(format!(
                "execution step limit ({MAX_STEPS}) exceeded"
            )));
        }
        Ok(())
    }

    fn call_function(&mut self, name: &str, args: Vec<Value>) -> Result<Value, ExecError> {
        // Builtins first.
        match name {
            "print" => {
                if args.len() != 1 {
                    return Err(ExecError::Runtime(format!(
                        "builtin 'print' expects 1 arg, got {}",
                        args.len()
                    )));
                }
                writeln!(self.out, "{}", args[0])
                    .map_err(|e| ExecError::Runtime(format!("write failed: {e}")))?;
                return Ok(Value::Unit);
            }
            "print_i64" => {
                if args.len() != 1 {
                    return Err(ExecError::Runtime(format!(
                        "builtin 'print_i64' expects 1 arg, got {}",
                        args.len()
                    )));
                }
                let val = as_i64(&args[0], "print_i64")?;
                writeln!(self.out, "{val}")
                    .map_err(|e| ExecError::Runtime(format!("write failed: {e}")))?;
                return Ok(Value::Unit);
            }
            "assert_eq" => {
                if args.len() != 2 {
                    return Err(ExecError::Runtime(format!(
                        "builtin 'assert_eq' expects 2 args, got {}",
                        args.len()
                    )));
                }
                if !values_equal(&args[0], &args[1]) {
                    return Err(ExecError::AssertionFailed(format!(
                        "{} != {}",
                        args[0], args[1]
                    )));
                }
                return Ok(Value::Unit);
            }
            _ => {}
        }

        let func = *self
            .functions
            .get(name)
            .ok_or_else(|| ExecError::Unsupported(format!("unsupported call/builtin '{name}'")))?;

        if args.len() != func.params.len() {
            return Err(ExecError::Runtime(format!(
                "fn '{name}' expects {} arg(s), got {}",
                func.params.len(),
                args.len()
            )));
        }

        self.depth += 1;
        if self.depth > MAX_CALL_DEPTH {
            self.depth -= 1;
            return Err(ExecError::Runtime(format!(
                "call depth limit ({MAX_CALL_DEPTH}) exceeded calling '{name}'"
            )));
        }

        let mut env = Env::new();
        for (param, arg) in func.params.iter().zip(args) {
            let coerced = coerce_value(arg, &param.ty)?;
            env.define(param.name.clone(), coerced);
        }

        let result = (|| -> Result<Value, ExecError> {
            match self.eval_block(&func.body, &mut env)? {
                Flow::Return(v) => coerce_value(v, &func.ret_ty),
                Flow::None => Ok(Value::Unit),
                Flow::Continue => Err(ExecError::Runtime(format!(
                    "'continue' outside loop in fn '{name}'"
                ))),
                Flow::Break => Err(ExecError::Runtime(format!(
                    "'break' outside loop in fn '{name}'"
                ))),
            }
        })();

        self.depth -= 1;
        result
    }

    fn eval_block(&mut self, stmts: &[YdirStmt], env: &mut Env) -> Result<Flow, ExecError> {
        env.push_scope();
        let res = (|| -> Result<Flow, ExecError> {
            for stmt in stmts {
                match self.eval_stmt(stmt, env)? {
                    Flow::None => {}
                    flow => return Ok(flow),
                }
            }
            Ok(Flow::None)
        })();
        env.pop_scope();
        res
    }

    fn eval_stmt(&mut self, stmt: &YdirStmt, env: &mut Env) -> Result<Flow, ExecError> {
        self.tick()?;
        match stmt {
            YdirStmt::Let {
                name, ty, value, ..
            } => {
                let mut val = self.eval_expr(value, env)?;
                if let Some(t) = ty {
                    val = coerce_value(val, t)?;
                }
                env.define(name.clone(), val);
                Ok(Flow::None)
            }
            YdirStmt::Assign { name, value } => {
                let val = self.eval_expr(value, env)?;
                env.assign(name, val)?;
                Ok(Flow::None)
            }
            YdirStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let cond_val = self.eval_expr(cond, env)?;
                let b = expect_bool(&cond_val, "if condition")?;
                if b {
                    self.eval_block(then_body, env)
                } else {
                    self.eval_block(else_body, env)
                }
            }
            YdirStmt::While { cond, body } => {
                loop {
                    self.tick()?;
                    let cond_val = self.eval_expr(cond, env)?;
                    if !expect_bool(&cond_val, "while condition")? {
                        break;
                    }
                    match self.eval_block(body, env)? {
                        Flow::None | Flow::Continue => continue,
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                }
                Ok(Flow::None)
            }
            YdirStmt::Continue => Ok(Flow::Continue),
            YdirStmt::Break => Ok(Flow::Break),
            YdirStmt::Return { value } => {
                let v = match value {
                    Some(expr) => self.eval_expr(expr, env)?,
                    None => Value::Unit,
                };
                Ok(Flow::Return(v))
            }
            YdirStmt::Expr { value } => {
                let _ = self.eval_expr(value, env)?;
                Ok(Flow::None)
            }
            YdirStmt::Unsupported => {
                Err(ExecError::Unsupported("unsupported statement op".to_string()))
            }
        }
    }

    fn eval_expr(&mut self, expr: &YdirExpr, env: &mut Env) -> Result<Value, ExecError> {
        self.tick()?;
        match expr {
            YdirExpr::Int { value } => Ok(Value::I64(*value)),
            YdirExpr::UInt { value } => Ok(Value::U64(*value)),
            YdirExpr::Float { value } => {
                let f = value
                    .parse::<f64>()
                    .map_err(|e| ExecError::Runtime(format!("invalid float literal '{value}': {e}")))?;
                Ok(Value::F64(f))
            }
            YdirExpr::Bool { value } => Ok(Value::Bool(*value)),
            YdirExpr::Str { value } => Ok(Value::Str(value.clone())),
            YdirExpr::Ident { name } => env
                .get(name)
                .cloned()
                .ok_or_else(|| ExecError::Runtime(format!("undefined variable '{name}'"))),
            YdirExpr::Unary { op, expr } => {
                let val = self.eval_expr(expr, env)?;
                eval_unary(op, val)
            }
            YdirExpr::Binary { op, left, right } => {
                // Short-circuit logical operators.
                if op == "&&" {
                    let l = self.eval_expr(left, env)?;
                    if !expect_bool(&l, "&& left")? {
                        return Ok(Value::Bool(false));
                    }
                    let r = self.eval_expr(right, env)?;
                    return Ok(Value::Bool(expect_bool(&r, "&& right")?));
                }
                if op == "||" {
                    let l = self.eval_expr(left, env)?;
                    if expect_bool(&l, "|| left")? {
                        return Ok(Value::Bool(true));
                    }
                    let r = self.eval_expr(right, env)?;
                    return Ok(Value::Bool(expect_bool(&r, "|| right")?));
                }
                let l = self.eval_expr(left, env)?;
                let r = self.eval_expr(right, env)?;
                eval_binary(op, l, r)
            }
            YdirExpr::Call { callee, args } => {
                let mut evaluated = Vec::with_capacity(args.len());
                for a in args {
                    evaluated.push(self.eval_expr(a, env)?);
                }
                self.call_function(callee, evaluated)
            }
            YdirExpr::Unsupported => {
                Err(ExecError::Unsupported("unsupported expression kind".to_string()))
            }
        }
    }
}

fn expect_bool(val: &Value, ctx: &str) -> Result<bool, ExecError> {
    match val {
        Value::Bool(b) => Ok(*b),
        other => Err(ExecError::Runtime(format!("expected bool for {ctx}, got {other}"))),
    }
}

fn as_i64(val: &Value, ctx: &str) -> Result<i64, ExecError> {
    match val {
        Value::I64(v) => Ok(*v),
        Value::U8(v) => Ok(*v as i64),
        Value::U32(v) => Ok(*v as i64),
        Value::U64(v) => i64::try_from(*v)
            .map_err(|_| ExecError::Runtime(format!("u64 value {v} overflows i64 in {ctx}"))),
        other => Err(ExecError::Runtime(format!("expected integer for {ctx}, got {other}"))),
    }
}

fn coerce_value(val: Value, ty: &str) -> Result<Value, ExecError> {
    match (val, ty) {
        (v @ Value::I64(_), "i64") => Ok(v),
        (v @ Value::U8(_), "u8") => Ok(v),
        (v @ Value::U32(_), "u32") => Ok(v),
        (v @ Value::U64(_), "u64") => Ok(v),
        (v @ Value::F32(_), "f32") => Ok(v),
        (v @ Value::F64(_), "f64") => Ok(v),
        (v @ Value::Bool(_), "bool") => Ok(v),
        (v @ Value::Str(_), "str") => Ok(v),
        (v @ Value::Unit, "unit") => Ok(v),
        (Value::I64(n), "u8") => u8::try_from(n)
            .map(Value::U8)
            .map_err(|_| ExecError::Runtime(format!("integer {n} out of range for u8"))),
        (Value::I64(n), "u32") => u32::try_from(n)
            .map(Value::U32)
            .map_err(|_| ExecError::Runtime(format!("integer {n} out of range for u32"))),
        (Value::I64(n), "u64") => u64::try_from(n)
            .map(Value::U64)
            .map_err(|_| ExecError::Runtime(format!("integer {n} out of range for u64"))),
        (Value::U64(n), "u8") => u8::try_from(n)
            .map(Value::U8)
            .map_err(|_| ExecError::Runtime(format!("integer {n} out of range for u8"))),
        (Value::U64(n), "u32") => u32::try_from(n)
            .map(Value::U32)
            .map_err(|_| ExecError::Runtime(format!("integer {n} out of range for u32"))),
        (Value::U64(n), "i64") => i64::try_from(n)
            .map(Value::I64)
            .map_err(|_| ExecError::Runtime(format!("integer {n} out of range for i64"))),
        (Value::F64(f), "f32") => Ok(Value::F32(f as f32)),
        (Value::F32(f), "f64") => Ok(Value::F64(f as f64)),
        (other, "unit") => Err(ExecError::Runtime(format!(
            "type mismatch: expected unit, got {other}"
        ))),
        (other, expected) => Err(ExecError::Runtime(format!(
            "type mismatch: expected {expected}, got {other}"
        ))),
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::I64(x), Value::I64(y)) => x == y,
        (Value::U8(x), Value::U8(y)) => x == y,
        (Value::U32(x), Value::U32(y)) => x == y,
        (Value::U64(x), Value::U64(y)) => x == y,
        (Value::F32(x), Value::F32(y)) => x == y,
        (Value::F64(x), Value::F64(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Unit, Value::Unit) => true,
        // Allow comparing integer literal with typed unsigned values.
        (Value::I64(x), Value::U8(y)) => *x >= 0 && (*x as u64) == (*y as u64),
        (Value::U8(x), Value::I64(y)) => *y >= 0 && (*x as u64) == (*y as u64),
        (Value::I64(x), Value::U32(y)) => *x >= 0 && (*x as u64) == (*y as u64),
        (Value::U32(x), Value::I64(y)) => *y >= 0 && (*x as u64) == (*y as u64),
        (Value::I64(x), Value::U64(y)) => *x >= 0 && (*x as u64) == *y,
        (Value::U64(x), Value::I64(y)) => *y >= 0 && *x == (*y as u64),
        _ => false,
    }
}

fn eval_unary(op: &str, val: Value) -> Result<Value, ExecError> {
    match op {
        "-" => match val {
            Value::I64(v) => v
                .checked_neg()
                .map(Value::I64)
                .ok_or_else(|| ExecError::ArithTrap("i64 negation overflow".to_string())),
            Value::F32(v) => Ok(Value::F32(-v)),
            Value::F64(v) => Ok(Value::F64(-v)),
            other => Err(ExecError::Runtime(format!("cannot negate {other}"))),
        },
        "!" => match val {
            Value::Bool(b) => Ok(Value::Bool(!b)),
            other => Err(ExecError::Runtime(format!("cannot apply '!' to {other}"))),
        },
        "~" => match val {
            Value::I64(v) => Ok(Value::I64(!v)),
            Value::U8(v) => Ok(Value::U8(!v)),
            Value::U32(v) => Ok(Value::U32(!v)),
            Value::U64(v) => Ok(Value::U64(!v)),
            other => Err(ExecError::Runtime(format!("cannot apply '~' to {other}"))),
        },
        other => Err(ExecError::Unsupported(format!("unsupported unary op '{other}'"))),
    }
}

fn eval_binary(op: &str, left: Value, right: Value) -> Result<Value, ExecError> {
    match op {
        "+" | "-" | "*" | "/" | "%" => eval_arith(op, left, right),
        "==" => Ok(Value::Bool(values_equal(&left, &right))),
        "!=" => Ok(Value::Bool(!values_equal(&left, &right))),
        "<" | "<=" | ">" | ">=" => eval_cmp(op, left, right),
        "&" | "|" | "^" | "<<" | ">>" => eval_bitwise(op, left, right),
        other => Err(ExecError::Unsupported(format!("unsupported binary op '{other}'"))),
    }
}

fn eval_arith(op: &str, left: Value, right: Value) -> Result<Value, ExecError> {
    match (left, right) {
        (Value::I64(a), Value::I64(b)) => match op {
            "+" => a
                .checked_add(b)
                .map(Value::I64)
                .ok_or_else(|| ExecError::ArithTrap("i64 add overflow".to_string())),
            "-" => a
                .checked_sub(b)
                .map(Value::I64)
                .ok_or_else(|| ExecError::ArithTrap("i64 sub overflow".to_string())),
            "*" => a
                .checked_mul(b)
                .map(Value::I64)
                .ok_or_else(|| ExecError::ArithTrap("i64 mul overflow".to_string())),
            "/" => {
                if b == 0 {
                    Err(ExecError::ArithTrap("division by zero".to_string()))
                } else {
                    a.checked_div(b)
                        .map(Value::I64)
                        .ok_or_else(|| ExecError::ArithTrap("i64 div overflow".to_string()))
                }
            }
            "%" => {
                if b == 0 {
                    Err(ExecError::ArithTrap("modulo by zero".to_string()))
                } else {
                    a.checked_rem(b)
                        .map(Value::I64)
                        .ok_or_else(|| ExecError::ArithTrap("i64 rem overflow".to_string()))
                }
            }
            _ => unreachable!(),
        },
        (Value::U8(a), Value::U8(b)) => eval_unsigned_arith!(op, a, b, U8),
        (Value::U32(a), Value::U32(b)) => eval_unsigned_arith!(op, a, b, U32),
        (Value::U64(a), Value::U64(b)) => eval_unsigned_arith!(op, a, b, U64),
        (Value::F32(a), Value::F32(b)) => Ok(Value::F32(match op {
            "+" => a + b,
            "-" => a - b,
            "*" => a * b,
            "/" => a / b,
            "%" => a % b,
            _ => unreachable!(),
        })),
        (Value::F64(a), Value::F64(b)) => Ok(Value::F64(match op {
            "+" => a + b,
            "-" => a - b,
            "*" => a * b,
            "/" => a / b,
            "%" => a % b,
            _ => unreachable!(),
        })),
        (Value::Str(a), Value::Str(b)) if op == "+" => Ok(Value::Str(a + &b)),
        (l, r) => Err(ExecError::Runtime(format!(
            "invalid operand types for '{op}': {l}, {r}"
        ))),
    }
}

macro_rules! eval_unsigned_arith {
    ($op:expr, $a:expr, $b:expr, $variant:ident) => {
        match $op {
            "+" => $a
                .checked_add($b)
                .map(Value::$variant)
                .ok_or_else(|| ExecError::ArithTrap(concat!(stringify!($variant), " add overflow").to_string())),
            "-" => $a
                .checked_sub($b)
                .map(Value::$variant)
                .ok_or_else(|| ExecError::ArithTrap(concat!(stringify!($variant), " sub overflow").to_string())),
            "*" => $a
                .checked_mul($b)
                .map(Value::$variant)
                .ok_or_else(|| ExecError::ArithTrap(concat!(stringify!($variant), " mul overflow").to_string())),
            "/" => {
                if $b == 0 {
                    Err(ExecError::ArithTrap("division by zero".to_string()))
                } else {
                    Ok(Value::$variant($a / $b))
                }
            }
            "%" => {
                if $b == 0 {
                    Err(ExecError::ArithTrap("modulo by zero".to_string()))
                } else {
                    Ok(Value::$variant($a % $b))
                }
            }
            _ => unreachable!(),
        }
    };
}
use eval_unsigned_arith;

fn eval_cmp(op: &str, left: Value, right: Value) -> Result<Value, ExecError> {
    let ord = match (left, right) {
        (Value::I64(a), Value::I64(b)) => a.partial_cmp(&b),
        (Value::U8(a), Value::U8(b)) => a.partial_cmp(&b),
        (Value::U32(a), Value::U32(b)) => a.partial_cmp(&b),
        (Value::U64(a), Value::U64(b)) => a.partial_cmp(&b),
        (Value::F32(a), Value::F32(b)) => a.partial_cmp(&b),
        (Value::F64(a), Value::F64(b)) => a.partial_cmp(&b),
        (Value::Str(a), Value::Str(b)) => a.partial_cmp(&b),
        (l, r) => {
            return Err(ExecError::Runtime(format!(
                "invalid operand types for '{op}': {l}, {r}"
            )));
        }
    };
    let result = match ord {
        Some(o) => match op {
            "<" => o.is_lt(),
            "<=" => o.is_le(),
            ">" => o.is_gt(),
            ">=" => o.is_ge(),
            _ => unreachable!(),
        },
        None => false, // NaN comparisons are always false.
    };
    Ok(Value::Bool(result))
}

fn eval_bitwise(op: &str, left: Value, right: Value) -> Result<Value, ExecError> {
    match (left, right) {
        (Value::I64(a), Value::I64(b)) => Ok(Value::I64(match op {
            "&" => a & b,
            "|" => a | b,
            "^" => a ^ b,
            "<<" => a.wrapping_shl(b as u32),
            ">>" => a.wrapping_shr(b as u32),
            _ => unreachable!(),
        })),
        (Value::U8(a), Value::U8(b)) => Ok(Value::U8(match op {
            "&" => a & b,
            "|" => a | b,
            "^" => a ^ b,
            "<<" => a.wrapping_shl(b as u32),
            ">>" => a.wrapping_shr(b as u32),
            _ => unreachable!(),
        })),
        (Value::U32(a), Value::U32(b)) => Ok(Value::U32(match op {
            "&" => a & b,
            "|" => a | b,
            "^" => a ^ b,
            "<<" => a.wrapping_shl(b),
            ">>" => a.wrapping_shr(b),
            _ => unreachable!(),
        })),
        (Value::U64(a), Value::U64(b)) => Ok(Value::U64(match op {
            "&" => a & b,
            "|" => a | b,
            "^" => a ^ b,
            "<<" => a.wrapping_shl(b as u32),
            ">>" => a.wrapping_shr(b as u32),
            _ => unreachable!(),
        })),
        (l, r) => Err(ExecError::Runtime(format!(
            "invalid operand types for '{op}': {l}, {r}"
        ))),
    }
}

/// Run `entry` (typically `"main"`) writing builtin print output to `out`.
pub fn run_module_with_writer<W: Write>(
    module: &YdirModule,
    entry: &str,
    out: &mut W,
) -> Result<Value, ExecError> {
    let mut evaluator = Evaluator::new(module, out);
    evaluator.call_function(entry, Vec::new())
}

/// Run `entry` writing builtin print output to stdout.
pub fn run_module(module: &YdirModule, entry: &str) -> Result<Value, ExecError> {
    let mut stdout = io::stdout();
    run_module_with_writer(module, entry, &mut stdout)
}
