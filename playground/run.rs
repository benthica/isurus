//! Bounded evaluator for the browser. Only checked modules reach this code.
use crate::ast::*;
use std::rc::Rc;
use Value::*;

#[derive(Clone, PartialEq)]
enum Value {
    Num(i64),
    Flag(bool),
    Text(Rc<str>),
    Unit,
}
type Result<T> = std::result::Result<T, String>;
type Locals<'a> = Vec<(&'a str, Value)>;
const UNSUPPORTED: &str = "Outside the browser subset. Save the file and use isurus run locally.";
const LIMIT: usize = 16384;

struct Runner {
    steps: usize,
    depth: usize,
    output: String,
}

pub fn execute(module: &Module) -> Result<(String, i64)> {
    let mut vm = Runner {
        steps: 50000,
        depth: 0,
        output: String::new(),
    };
    let main = module
        .functions
        .iter()
        .find(|f| f.name == "main" && f.params.is_empty())
        .ok_or("Add a main() function without parameters to run this file.")?;
    let exit = match vm.invoke(module, main, vec![])? {
        Unit => 0,
        Num(n) => n,
        _ => return Err(UNSUPPORTED.into()),
    };
    Ok((vm.output, exit))
}

impl Runner {
    fn invoke(&mut self, module: &Module, f: &FnDecl, args: Vec<Value>) -> Result<Value> {
        if self.depth >= 64 {
            return Err("Call depth limit reached.".into());
        }
        if f.is_extern || f.uses.iter().any(|c| c != "IO") || args.len() != f.params.len() {
            return Err(UNSUPPORTED.into());
        }
        self.depth += 1;
        let mut vars: Locals = f.params.iter().map(|p| p.name.as_str()).zip(args).collect();
        for pre in &f.pre {
            if self.eval(module, &vars, &pre.expr)? != Flag(true) {
                return Err(format!(
                    "Precondition failed in {} at line {}\n{}",
                    f.name, pre.span.line, pre.raw
                ));
            }
        }
        let result = self.block(module, &mut vars, &f.body)?.unwrap_or(Unit);
        for post in &f.post {
            vars.push((&post.result_name, result.clone()));
            if self.eval(module, &vars, &post.expr)? != Flag(true) {
                return Err(format!(
                    "Postcondition failed in {} at line {}\n{}",
                    f.name, post.span.line, post.raw
                ));
            }
            vars.pop();
        }
        self.depth -= 1;
        Ok(result)
    }

    fn block<'a>(
        &mut self,
        module: &Module,
        vars: &mut Locals<'a>,
        body: &'a [Stmt],
    ) -> Result<Option<Value>> {
        let base = vars.len();
        for stmt in body {
            match stmt {
                Stmt::Let { name, value, .. } => {
                    let val = self.eval(module, vars, value)?;
                    vars.push((name, val));
                }
                Stmt::Assign { name, value, .. } => {
                    let val = self.eval(module, vars, value)?;
                    vars.iter_mut()
                        .rev()
                        .find(|(n, _)| *n == name)
                        .ok_or(UNSUPPORTED)?
                        .1 = val;
                }
                Stmt::Expr { expr, .. } => {
                    self.eval(module, vars, expr)?;
                }
                Stmt::Return { value, .. } => {
                    return Ok(Some(match value {
                        Some(expr) => self.eval(module, vars, expr)?,
                        None => Unit,
                    }))
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let branch = if self.eval(module, vars, cond)? == Flag(true) {
                        then_body
                    } else {
                        else_body
                    };
                    if let Some(value) = self.block(module, vars, branch)? {
                        return Ok(Some(value));
                    }
                }
                Stmt::While { cond, body, .. } => {
                    while self.eval(module, vars, cond)? == Flag(true) {
                        if let Some(value) = self.block(module, vars, body)? {
                            return Ok(Some(value));
                        }
                    }
                }
                _ => return Err(UNSUPPORTED.into()),
            }
        }
        vars.truncate(base);
        Ok(None)
    }

    fn eval(&mut self, module: &Module, vars: &Locals, expr: &Expr) -> Result<Value> {
        self.steps = self
            .steps
            .checked_sub(1)
            .ok_or("Execution limit reached. Check your loops.")?;
        use BinOp::*;
        use ExprKind::*;
        let arithmetic = || {
            format!(
                "Integer overflow or division by zero at line {}",
                expr.span.line
            )
        };
        Ok(match &expr.kind {
            Int(n) => Num(*n),
            Bool(b) => Flag(*b),
            Str(s) => Text(s.as_str().into()),
            Ident(name) => vars
                .iter()
                .rev()
                .find(|(n, _)| *n == name)
                .ok_or(UNSUPPORTED)?
                .1
                .clone(),
            Unary { op, expr } => match (op, self.eval(module, vars, expr)?) {
                (UnaryOp::Neg, Num(n)) => Num(n.checked_neg().ok_or_else(arithmetic)?),
                (UnaryOp::Not, Flag(b)) => Flag(!b),
                _ => return Err(UNSUPPORTED.into()),
            },
            Binary { op, left, right } => {
                let a = self.eval(module, vars, left)?;
                if (*op == And && a == Flag(false)) || (*op == Or && a == Flag(true)) {
                    return Ok(a);
                }
                let b = self.eval(module, vars, right)?;
                match (op, a, b) {
                    (Eq, a, b) => Flag(a == b),
                    (Ne, a, b) => Flag(a != b),
                    (And | Or, Flag(_), Flag(b)) => Flag(b),
                    (Lt, Num(a), Num(b)) => Flag(a < b),
                    (Gt, Num(a), Num(b)) => Flag(a > b),
                    (Le, Num(a), Num(b)) => Flag(a <= b),
                    (Ge, Num(a), Num(b)) => Flag(a >= b),
                    (op, Num(a), Num(b)) => Num(match op {
                        Add => a.checked_add(b),
                        Sub => a.checked_sub(b),
                        Mul => a.checked_mul(b),
                        Div => a.checked_div(b),
                        Mod => a.checked_rem(b),
                        _ => return Err(UNSUPPORTED.into()),
                    }
                    .ok_or_else(arithmetic)?),
                    _ => return Err(UNSUPPORTED.into()),
                }
            }
            Call { callee, args } => {
                let values = args
                    .iter()
                    .map(|e| self.eval(module, vars, e))
                    .collect::<Result<Vec<_>>>()?;
                if let Some(f) = module.functions.iter().find(|f| f.name == *callee) {
                    return self.invoke(module, f, values);
                }
                match (callee.as_str(), values.as_slice()) {
                    ("print", [Text(s)]) => self.print(s)?,
                    ("print_i64", [Num(n)]) => self.print(&n.to_string())?,
                    ("print_bool", [Flag(b)]) => self.print(&b.to_string())?,
                    ("i64_to_str", [Num(n)]) => Text(n.to_string().into()),
                    ("str_len", [Text(s)]) => Num(s.len() as i64),
                    ("str_eq", [Text(a), Text(b)]) => Flag(a == b),
                    ("str_concat", [Text(a), Text(b)]) if a.len() + b.len() <= LIMIT => {
                        Text(format!("{a}{b}").into())
                    }
                    ("assert", [Flag(true)]) => Unit,
                    ("assert", [Flag(false)]) => {
                        return Err(format!("Assertion failed at line {}", expr.span.line))
                    }
                    _ => return Err(UNSUPPORTED.into()),
                }
            }
            _ => return Err(UNSUPPORTED.into()),
        })
    }

    fn print(&mut self, text: &str) -> Result<Value> {
        if self.output.len() + text.len() + 1 > LIMIT {
            return Err("Output limit reached (16 KiB).".into());
        }
        self.output.push_str(text);
        self.output.push('\n');
        Ok(Unit)
    }
}
