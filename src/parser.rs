use crate::ast::*;
use crate::diag::Diagnostic;
use crate::lexer::{Token, TokenKind};

pub fn parse_module(file: &str, tokens: &[Token]) -> Result<Module, Vec<Diagnostic>> {
    let mut p = Parser {
        file: file.to_string(),
        tokens,
        pos: 0,
        diags: Vec::new(),
    };
    let module = p.parse_mod();
    if p.diags.is_empty() {
        Ok(module)
    } else {
        Err(p.diags)
    }
}

struct Parser<'a> {
    file: String,
    tokens: &'a [Token],
    pos: usize,
    diags: Vec<Diagnostic>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_next(&self) -> &Token {
        self.tokens
            .get(self.pos + 1)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn advance(&mut self) -> &Token {
        let idx = self.pos.min(self.tokens.len().saturating_sub(1));
        if !matches!(self.tokens[idx].kind, TokenKind::Eof) {
            self.pos += 1;
        }
        &self.tokens[idx]
    }

    fn err(&mut self, span: Span, msg: impl Into<String>) {
        self.diags
            .push(Diagnostic::new("E102_PARSE_ERROR", &self.file, span.line, span.col, msg));
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> bool {
        if self.peek().kind == expected {
            self.advance();
            true
        } else {
            let sp = self.peek().span;
            self.err(sp, format!("expected {}", label));
            false
        }
    }

    fn expect_ident(&mut self, label: &str) -> Option<(String, Span)> {
        let tok = self.peek().clone();
        if let TokenKind::Ident(s) = tok.kind {
            self.advance();
            Some((s, tok.span))
        } else {
            self.err(tok.span, format!("expected {}", label));
            None
        }
    }

    fn parse_mod(&mut self) -> Module {
        let name = if self.peek().kind == TokenKind::Mod {
            self.advance();
            self.expect_ident("module name")
                .map(|(s, _)| s)
                .unwrap_or_else(|| "unknown".to_string())
        } else {
            let sp = self.peek().span;
            self.err(sp, "module must start with 'mod <name>'");
            "unknown".to_string()
        };

        let mut functions = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Eof) {
            if let Some(f) = self.parse_fn() {
                functions.push(f);
            } else {
                // Error recovery: skip until next fn/pub/eof
                self.advance();
                while !matches!(
                    self.peek().kind,
                    TokenKind::Pub | TokenKind::Fn | TokenKind::Eof
                ) {
                    self.advance();
                }
            }
        }

        Module { name, functions }
    }

    fn parse_type(&mut self) -> Option<Type> {
        let tok = self.peek().clone();
        if let TokenKind::Ident(s) = tok.kind {
            self.advance();
            if let Some(ty) = Type::from_name(&s) {
                Some(ty)
            } else {
                self.err(tok.span, format!("unknown type '{}'", s));
                None
            }
        } else {
            self.err(tok.span, "expected type name (i64, bool, str, unit)");
            None
        }
    }

    fn parse_capability(&mut self) -> Option<String> {
        let (first, _) = self.expect_ident("capability name")?;
        let mut cap = first;
        if self.peek().kind == TokenKind::Dot {
            self.advance();
            let (second, _) = self.expect_ident("sub-capability name")?;
            cap.push('.');
            cap.push_str(&second);
        }
        Some(cap)
    }

    fn parse_fn(&mut self) -> Option<FnDecl> {
        let span = self.peek().span;
        let is_pub = if self.peek().kind == TokenKind::Pub {
            self.advance();
            true
        } else {
            false
        };

        if !self.expect(TokenKind::Fn, "'fn'") {
            return None;
        }
        let (name, _) = self.expect_ident("function name")?;
        self.expect(TokenKind::LParen, "'('");

        let mut params = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            let (pname, pspan) = self.expect_ident("parameter name")?;
            self.expect(TokenKind::Colon, "':'");
            let ty = self.parse_type().unwrap_or(Type::I64);
            params.push(Param {
                name: pname,
                ty,
                span: pspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");

        let ret_ty = if self.peek().kind == TokenKind::Arrow {
            self.advance();
            self.parse_type().unwrap_or(Type::Unit)
        } else {
            Type::Unit
        };

        let mut uses = Vec::new();
        let mut pre = Vec::new();
        let mut post = Vec::new();

        loop {
            match self.peek().kind {
                TokenKind::Uses => {
                    self.advance();
                    self.expect(TokenKind::LBracket, "'['");
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        if let Some(c) = self.parse_capability() {
                            uses.push(c);
                        }
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                }
                TokenKind::Pre => {
                    let sp = self.peek().span;
                    self.advance();
                    if let Some(expr) = self.parse_expr() {
                        let raw = expr_to_string(&expr);
                        pre.push(PreContract {
                            expr,
                            raw,
                            span: sp,
                        });
                    }
                }
                TokenKind::Post => {
                    let sp = self.peek().span;
                    self.advance();
                    self.expect(TokenKind::LParen, "'('");
                    let (rname, _) = self
                        .expect_ident("post result binding")
                        .unwrap_or_else(|| ("out".to_string(), sp));
                    self.expect(TokenKind::RParen, "')'");
                    self.expect(TokenKind::FatArrow, "'=>'");
                    if let Some(expr) = self.parse_expr() {
                        let raw = expr_to_string(&expr);
                        post.push(PostContract {
                            result_name: rname,
                            expr,
                            raw,
                            span: sp,
                        });
                    }
                }
                _ => break,
            }
        }

        let body = self.parse_block()?;

        Some(FnDecl {
            is_pub,
            name,
            params,
            ret_ty,
            uses,
            pre,
            post,
            body,
            span,
        })
    }

    fn parse_block(&mut self) -> Option<Vec<Stmt>> {
        if !self.expect(TokenKind::LBrace, "'{'") {
            return None;
        }
        let mut stmts = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            if let Some(stmt) = self.parse_stmt() {
                stmts.push(stmt);
            } else {
                self.advance();
            }
            if self.peek().kind == TokenKind::Semi {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(stmts)
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        let sp = self.peek().span;
        match self.peek().kind.clone() {
            TokenKind::Let => {
                self.advance();
                let mutable = if self.peek().kind == TokenKind::Mut {
                    self.advance();
                    true
                } else {
                    false
                };
                let (name, _) = self.expect_ident("variable name")?;
                let ty = if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    self.parse_type()
                } else {
                    None
                };
                self.expect(TokenKind::Eq, "'='");
                let value = self.parse_expr()?;
                Some(Stmt::Let {
                    mutable,
                    name,
                    ty,
                    value,
                    span: sp,
                })
            }
            TokenKind::If => {
                self.advance();
                let cond = self.parse_expr()?;
                let then_body = self.parse_block().unwrap_or_default();
                let else_body = if self.peek().kind == TokenKind::Else {
                    self.advance();
                    if self.peek().kind == TokenKind::If {
                        vec![self.parse_stmt()?]
                    } else {
                        self.parse_block().unwrap_or_default()
                    }
                } else {
                    Vec::new()
                };
                Some(Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    span: sp,
                })
            }
            TokenKind::While => {
                self.advance();
                let cond = self.parse_expr()?;
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::While {
                    cond,
                    body,
                    span: sp,
                })
            }
            TokenKind::Return => {
                self.advance();
                let value = if matches!(
                    self.peek().kind,
                    TokenKind::RBrace | TokenKind::Semi | TokenKind::Eof
                ) {
                    None
                } else {
                    self.parse_expr()
                };
                Some(Stmt::Return { value, span: sp })
            }
            TokenKind::Ident(name) if self.peek_next().kind == TokenKind::Eq => {
                self.advance();
                self.advance();
                let value = self.parse_expr()?;
                Some(Stmt::Assign {
                    name,
                    value,
                    span: sp,
                })
            }
            _ => {
                let expr = self.parse_expr()?;
                Some(Stmt::Expr { expr, span: sp })
            }
        }
    }

    fn parse_expr(&mut self) -> Option<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut left = self.parse_and()?;
        while self.peek().kind == TokenKind::OrOr {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_and()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<Expr> {
        let mut left = self.parse_eq()?;
        while self.peek().kind == TokenKind::AndAnd {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_eq()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_eq(&mut self) -> Option<Expr> {
        let mut left = self.parse_cmp()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_cmp()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_cmp(&mut self) -> Option<Expr> {
        let mut left = self.parse_add()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_add()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_add(&mut self) -> Option<Expr> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_mul()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_mul(&mut self) -> Option<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_unary()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        let sp = self.peek().span;
        match self.peek().kind {
            TokenKind::Bang => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Int(n),
                    span: tok.span,
                })
            }
            TokenKind::True => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(true),
                    span: tok.span,
                })
            }
            TokenKind::False => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(false),
                    span: tok.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Str(s),
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                if self.peek().kind == TokenKind::LParen {
                    self.advance();
                    let mut args = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                        if let Some(a) = self.parse_expr() {
                            args.push(a);
                        }
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RParen, "')'");
                    Some(Expr {
                        kind: ExprKind::Call { callee: name, args },
                        span: tok.span,
                    })
                } else {
                    Some(Expr {
                        kind: ExprKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            TokenKind::LParen => {
                self.advance();
                let expr = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(expr)
            }
            _ => {
                self.err(tok.span, "expected expression");
                None
            }
        }
    }
}

pub fn expr_to_string(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Int(n) => n.to_string(),
        ExprKind::Bool(b) => b.to_string(),
        ExprKind::Str(s) => format!("\"{}\"", s),
        ExprKind::Ident(s) => s.clone(),
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
            };
            format!("{}{}", sym, expr_to_string(expr))
        }
        ExprKind::Binary { op, left, right } => {
            format!("{} {} {}", expr_to_string(left), op.symbol(), expr_to_string(right))
        }
        ExprKind::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(expr_to_string).collect();
            format!("{}({})", callee, a.join(", "))
        }
    }
}
