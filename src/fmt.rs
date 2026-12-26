use crate::ast::*;
use crate::lexer::{self, Comment, Token, TokenKind};
use crate::parser::{self, expr_to_string, pattern_to_string};

/// Formats `src`, which `module` must have been parsed from.
///
/// The output is checked before it is returned: it must parse to the same
/// program and keep every comment in its original order. Callers must not
/// replace the source when this fails.
pub fn format_source(src: &str, module: &Module) -> Result<String, String> {
    let (tokens, comments) = lexer::tokenize_with_comments("<source>", src)
        .map_err(|_| "the source has lexical errors".to_string())?;
    let formatted = Printer::new(&tokens, &comments).module(module);

    let unsupported = || "the formatter doesn't support some syntax in this file yet".to_string();
    let (formatted_tokens, formatted_comments) =
        lexer::tokenize_with_comments("<formatted>", &formatted).map_err(|_| unsupported())?;
    let again =
        parser::parse_module("<formatted>", &formatted_tokens).map_err(|_| unsupported())?;
    if without_spans(&again) != without_spans(module) {
        return Err(unsupported());
    }
    if comment_texts(&formatted_comments) != comment_texts(&comments) {
        return Err("the formatter would move or drop a comment".to_string());
    }
    Ok(formatted)
}

/// Prints a closure that sits inside a larger expression, with no comments.
/// Comments inside such a closure are written before the next statement of
/// the enclosing block, so they are kept.
pub fn closure_to_string(expr: &Expr) -> String {
    Printer::new(&[], &[]).closure(expr, 0)
}

/// Debug text of a module with source positions removed.
fn without_spans(module: &Module) -> String {
    let text = format!("{:?}", module);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("Span { file_id: ") {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        rest = tail.find('}').map_or("", |end| &tail[end + 1..]);
    }
    out.push_str(rest);
    out
}

fn comment_texts(comments: &[Comment]) -> Vec<&str> {
    comments.iter().map(|c| c.text.as_str()).collect()
}

/// Writes a module back to source text.
///
/// Comments are placed by line. A comment is written before the first node that
/// starts after it, and a comment on the line where a node's code starts follows
/// that code. A block's closing brace is found in the token stream, so comments
/// before it stay inside the block.
struct Printer<'a> {
    tokens: &'a [Token],
    comments: &'a [Comment],
    /// Precomputed index of the matching `}` for each `{` token, in O(T) time.
    matching_rbrace: Vec<Option<usize>>,
    next_comment: usize,
    /// Greater than zero while a statement is printed on the same line as its
    /// match arm. Its comments then wait until the arm's comma is written.
    inline_depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FnContext {
    TopLevel,
    /// Trait methods have no body; the parser reads them as extern-style declarations.
    Trait,
    Impl,
}

enum Item<'m> {
    Import(&'m ImportDecl),
    Struct(&'m StructDecl),
    Enum(&'m EnumDecl),
    Trait(&'m TraitDecl),
    Impl(&'m ImplDecl),
    Function(&'m FnDecl),
}

impl Item<'_> {
    fn position(&self) -> (usize, usize) {
        let span = match self {
            Item::Import(item) => item.span,
            Item::Struct(item) => item.span,
            Item::Enum(item) => item.span,
            Item::Trait(item) => item.span,
            Item::Impl(item) => item.span,
            Item::Function(item) => item.span,
        };
        (span.line, span.col)
    }
}

impl<'a> Printer<'a> {
    fn new(tokens: &'a [Token], comments: &'a [Comment]) -> Self {
        let mut matching_rbrace = vec![None; tokens.len()];
        let mut stack: Vec<usize> = Vec::new();
        for (i, token) in tokens.iter().enumerate() {
            match token.kind {
                TokenKind::LBrace => stack.push(i),
                TokenKind::RBrace => {
                    if let Some(open) = stack.pop() {
                        matching_rbrace[open] = Some(i);
                    }
                }
                _ => {}
            }
        }
        Printer {
            tokens,
            comments,
            matching_rbrace,
            next_comment: 0,
            inline_depth: 0,
        }
    }

    fn module(&mut self, module: &Module) -> String {
        let mut items: Vec<Item> = Vec::new();
        items.extend(module.imports.iter().map(Item::Import));
        items.extend(module.structs.iter().map(Item::Struct));
        items.extend(module.enums.iter().map(Item::Enum));
        items.extend(module.traits.iter().map(Item::Trait));
        items.extend(module.impls.iter().map(Item::Impl));
        items.extend(module.functions.iter().map(Item::Function));
        // Keep declarations in source order, whatever their kind.
        items.sort_by_key(|item| item.position());

        let mut out = String::new();
        let mod_line = self.tokens.first().map_or(0, |token| token.span.line);
        self.leading(mod_line, 0, &mut out);
        out.push_str(&format!("mod {}", module.name));
        out.push_str(&self.trailing(mod_line));
        out.push('\n');
        for item in &items {
            match item {
                Item::Import(import) => {
                    self.emit(
                        &mut out,
                        0,
                        import.span.line,
                        &format!("import {}", import.name),
                    );
                }
                Item::Struct(s) => {
                    out.push('\n');
                    self.struct_decl(s, &mut out);
                }
                Item::Enum(e) => {
                    out.push('\n');
                    self.enum_decl(e, &mut out);
                }
                Item::Trait(t) => {
                    out.push('\n');
                    self.trait_decl(t, &mut out);
                }
                Item::Impl(i) => {
                    out.push('\n');
                    self.impl_decl(i, &mut out);
                }
                Item::Function(f) => {
                    out.push('\n');
                    self.function(f, 0, FnContext::TopLevel, &mut out);
                }
            }
        }
        self.leading(usize::MAX, 0, &mut out);
        out
    }

    /// Writes the comments that start before `before_line`.
    fn leading(&mut self, before_line: usize, indent: usize, out: &mut String) {
        if self.inline_depth > 0 {
            return;
        }
        let comments = self.comments;
        while let Some(comment) = comments.get(self.next_comment) {
            if comment.line >= before_line {
                break;
            }
            out.push_str(&pad(indent));
            out.push_str(&comment.text);
            out.push('\n');
            self.next_comment += 1;
        }
    }

    /// Takes the comment that shares `line` with the code just written.
    fn trailing(&mut self, line: usize) -> String {
        if self.inline_depth > 0 {
            return String::new();
        }
        let comments = self.comments;
        match comments.get(self.next_comment) {
            Some(comment) if comment.line == line => {
                self.next_comment += 1;
                format!(" {}", comment.text)
            }
            _ => String::new(),
        }
    }

    /// Writes one line of code at `indent`, with the comments that come before
    /// it and the comment on its line.
    fn emit(&mut self, out: &mut String, indent: usize, line: usize, text: &str) {
        self.leading(line, indent, out);
        out.push_str(&pad(indent));
        out.push_str(text);
        out.push_str(&self.trailing(line));
        out.push('\n');
    }

    /// Writes the line that opens a block. `text` ends with the `{`, and
    /// `open_line` is the line of that `{` in the source.
    fn open(&mut self, out: &mut String, indent: usize, open_line: usize, text: &str) {
        self.leading(open_line, indent, out);
        out.push_str(&pad(indent));
        out.push_str(text);
        out.push_str(&self.trailing(open_line));
        out.push('\n');
    }

    /// Writes the statements of a block, then the comments that come before its
    /// closing brace at `close_line`. The caller writes the brace.
    fn write_block(&mut self, body: &[Stmt], indent: usize, close_line: usize, out: &mut String) {
        for stmt in body {
            self.stmt(stmt, indent, out);
        }
        self.leading(close_line, indent, out);
    }

    fn struct_decl(&mut self, s: &StructDecl, out: &mut String) {
        self.leading(s.span.line, 0, out);
        if !s.derives.is_empty() {
            self.emit(
                out,
                0,
                s.span.line,
                &format!("#[derive({})]", s.derives.join(", ")),
            );
        }
        let vis = if s.is_pub { "pub " } else { "" };
        let linear = if s.is_linear { "linear " } else { "" };
        let header = format!(
            "{vis}{linear}struct {}{} {{",
            s.name,
            type_params_text(&s.type_params, &s.type_param_bounds)
        );
        let (open, close) = self.brace_lines(self.braces_from_span(s.span), s.span.line);
        self.open(out, 0, open, &header);
        for field in &s.fields {
            self.emit(
                out,
                1,
                field.span.line,
                &format!("{}: {},", field.name, field.ty.display()),
            );
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn enum_decl(&mut self, e: &EnumDecl, out: &mut String) {
        self.leading(e.span.line, 0, out);
        if !e.derives.is_empty() {
            self.emit(
                out,
                0,
                e.span.line,
                &format!("#[derive({})]", e.derives.join(", ")),
            );
        }
        let vis = if e.is_pub { "pub " } else { "" };
        let header = format!(
            "{vis}enum {}{} {{",
            e.name,
            type_params_text(&e.type_params, &e.type_param_bounds)
        );
        let (open, close) = self.brace_lines(self.braces_from_span(e.span), e.span.line);
        self.open(out, 0, open, &header);
        for variant in &e.variants {
            let text = match &variant.payload {
                Some(ty) => format!("{}({}),", variant.name, ty.display()),
                None => format!("{},", variant.name),
            };
            self.emit(out, 1, variant.span.line, &text);
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn trait_decl(&mut self, t: &TraitDecl, out: &mut String) {
        self.leading(t.span.line, 0, out);
        let vis = if t.is_pub { "pub " } else { "" };
        let (open, close) = self.brace_lines(self.braces_from_span(t.span), t.span.line);
        self.open(out, 0, open, &format!("{vis}trait {} {{", t.name));
        for method in &t.methods {
            self.function(method, 1, FnContext::Trait, out);
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn impl_decl(&mut self, i: &ImplDecl, out: &mut String) {
        self.leading(i.span.line, 0, out);
        let (open, close) = self.brace_lines(self.braces_from_span(i.span), i.span.line);
        self.open(
            out,
            0,
            open,
            &format!("impl {} for {} {{", i.trait_name, i.target_ty.display()),
        );
        for method in &i.methods {
            self.function(method, 1, FnContext::Impl, out);
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn function(&mut self, f: &FnDecl, indent: usize, context: FnContext, out: &mut String) {
        self.leading(f.span.line, indent, out);
        if f.is_no_heap {
            self.emit(out, indent, f.span.line, "#[no_heap]");
        }
        let prefix = match context {
            FnContext::TopLevel => format!(
                "{}{}{}",
                if f.is_pub { "pub " } else { "" },
                if f.is_extern { "extern " } else { "" },
                if f.is_async { "async " } else { "" }
            ),
            FnContext::Trait | FnContext::Impl => {
                if f.is_async {
                    "async ".to_string()
                } else {
                    String::new()
                }
            }
        };
        let header = format!(
            "{prefix}fn {}{}({}){}",
            f.name,
            type_params_text(&f.type_params, &f.type_param_bounds),
            params_text(&f.params),
            ret_text(&f.ret_ty)
        );
        let has_body = match context {
            FnContext::TopLevel => !f.is_extern,
            FnContext::Trait => !f.body.is_empty(),
            FnContext::Impl => true,
        };
        let has_clauses = !f.uses.is_empty() || !f.pre.is_empty() || !f.post.is_empty();
        let (open, close) = if has_body {
            self.brace_lines(self.braces_from_span(f.span), f.span.line)
        } else {
            (f.span.line, 0)
        };

        if has_clauses {
            // Clauses sit between the signature and a `{` of its own, as the
            // parser expects.
            self.emit(out, indent, f.span.line, &header);
            if !f.uses.is_empty() {
                self.emit(
                    out,
                    indent + 1,
                    f.span.line,
                    &format!("uses [{}]", f.uses.join(", ")),
                );
            }
            for pre in &f.pre {
                let text = format!("pre  {}", fmt_expr(&pre.expr));
                self.emit(out, indent + 1, pre.span.line, &text);
            }
            for post in &f.post {
                let text = format!(
                    "post ({}) => {}",
                    post.result_name,
                    fmt_expr(&post.expr)
                );
                self.emit(out, indent + 1, post.span.line, &text);
            }
            if !has_body {
                return;
            }
            self.open(out, indent, open, "{");
        } else if has_body {
            self.open(out, indent, open, &format!("{header} {{"));
        } else {
            self.emit(out, indent, f.span.line, &header);
            return;
        }

        self.write_block(&f.body, indent + 1, close, out);
        self.emit(out, indent, close, "}");
    }

    fn stmt(&mut self, stmt: &Stmt, indent: usize, out: &mut String) {
        let span = stmt_span(stmt);
        // Before any expression text is built: a closure's body writes the
        // comments that come before it, so earlier comments must go first.
        self.leading(span.line, indent, out);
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
                let value = self.value(value, indent);
                self.emit(
                    out,
                    indent,
                    span.line,
                    &format!("let {mut_kw}{name}{ty_ann} = {value}"),
                );
            }
            Stmt::Assign { name, value, .. } => {
                let value = self.value(value, indent);
                self.emit(out, indent, span.line, &format!("{name} = {value}"));
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                ..
            } => {
                let value = self.value(value, indent);
                self.emit(
                    out,
                    indent,
                    span.line,
                    &format!("{object}.{} = {value}", fields.join(".")),
                );
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let then_braces = self.braces_from_span(span);
                let (then_open, then_close) = self.brace_lines(then_braces, span.line);
                self.open(
                    out,
                    indent,
                    then_open,
                    &format!("if {} {{", fmt_expr(cond)),
                );
                self.write_block(then_body, indent + 1, then_close, out);
                if else_body.is_empty() {
                    self.emit(out, indent, then_close, "}");
                } else if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
                    // `} else if` shares one line, so the nested `if` writes its own lines.
                    out.push_str(&pad(indent));
                    out.push_str("} else ");
                    let mut nested = String::new();
                    self.stmt(&else_body[0], indent, &mut nested);
                    out.push_str(nested.trim_start());
                } else {
                    let (else_open, else_close) =
                        self.brace_lines(self.else_braces(then_braces), span.line);
                    self.open(out, indent, else_open, "} else {");
                    self.write_block(else_body, indent + 1, else_close, out);
                    self.emit(out, indent, else_close, "}");
                }
            }
            Stmt::While {
                cond,
                invariants,
                body,
                ..
            } => {
                let inv_suffix: String = invariants
                    .iter()
                    .map(|inv| format!(" invariant {}", fmt_expr(inv)))
                    .collect();
                let header = format!("while {}{} {{", fmt_expr(cond), inv_suffix);
                self.block_stmt(out, indent, span, &header, body);
            }
            Stmt::For {
                var,
                val_var,
                iter,
                invariants,
                body,
                ..
            } => {
                let binding = match val_var {
                    Some(v) => format!("({var}, {v})"),
                    None => var.clone(),
                };
                let inv_suffix: String = invariants
                    .iter()
                    .map(|inv| format!(" invariant {}", fmt_expr(inv)))
                    .collect();
                let header = format!(
                    "for {} in {}{} {{",
                    binding,
                    fmt_expr(iter),
                    inv_suffix
                );
                self.block_stmt(out, indent, span, &header, body);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let (open, close) = self.brace_lines(self.braces_from_span(span), span.line);
                self.open(
                    out,
                    indent,
                    open,
                    &format!("match {} {{", fmt_expr(scrutinee)),
                );
                for arm in arms {
                    self.match_arm(arm, indent + 1, out);
                }
                self.leading(close, indent + 1, out);
                self.emit(out, indent, close, "}");
            }
            Stmt::Scope { body, .. } => {
                self.block_stmt(out, indent, span, "scope {", body);
            }
            Stmt::Mock {
                capability,
                handlers,
                body,
                ..
            } => {
                let mut hdr = String::from("mock ");
                if let Some(cap) = capability {
                    hdr.push_str(cap);
                    hdr.push(' ');
                }
                hdr.push('{');
                if !handlers.is_empty() {
                    let parts: Vec<String> = handlers
                        .iter()
                        .map(|h| format!("{}: {}", h.op_name, self.value(&h.handler, indent)))
                        .collect();
                    hdr.push(' ');
                    hdr.push_str(&parts.join(", "));
                    hdr.push(' ');
                }
                hdr.push_str("} {");
                self.block_stmt(out, indent, span, &hdr, body);
            }
            Stmt::Spawn { callee, args, .. } => {
                let mut parts = Vec::new();
                for arg in args {
                    parts.push(self.value(arg, indent));
                }
                self.emit(
                    out,
                    indent,
                    span.line,
                    &format!("spawn {}({})", callee, parts.join(", ")),
                );
            }
            Stmt::Return { value, .. } => match value {
                Some(expr) => {
                    let value = self.value(expr, indent);
                    self.emit(out, indent, span.line, &format!("return {value}"));
                }
                None => self.emit(out, indent, span.line, "return"),
            },
            Stmt::Continue { .. } => self.emit(out, indent, span.line, "continue"),
            Stmt::Break { .. } => self.emit(out, indent, span.line, "break"),
            Stmt::Expr { expr, .. } => {
                let text = self.value(expr, indent);
                self.emit(out, indent, span.line, &text);
            }
        }
    }

    /// Writes a statement that opens one block, such as `while` or `scope`.
    fn block_stmt(
        &mut self,
        out: &mut String,
        indent: usize,
        span: Span,
        header: &str,
        body: &[Stmt],
    ) {
        let (open, close) = self.brace_lines(self.braces_from_span(span), span.line);
        self.open(out, indent, open, header);
        self.write_block(body, indent + 1, close, out);
        self.emit(out, indent, close, "}");
    }

    fn match_arm(&mut self, arm: &MatchArm, indent: usize, out: &mut String) {
        self.leading(arm.span.line, indent, out);
        let mut pattern = pattern_to_string(&arm.pattern);
        if let Some(guard) = &arm.guard {
            pattern.push_str(&format!(" if {}", fmt_expr(guard)));
        }
        let (open, close) = self.brace_lines(self.arm_braces(arm.span), arm.span.line);
        let is_compound = matches!(
            arm.body.first(),
            Some(Stmt::If { .. } | Stmt::While { .. } | Stmt::For { .. } | Stmt::Match { .. })
        );
        // A braced arm with comments inside keeps its block, so they stay inside it.
        let inline = arm.body.len() == 1 && !is_compound && !self.comment_within(open, close);
        if inline {
            let body = self.inline_stmt(&arm.body[0]);
            self.emit(out, indent, arm.span.line, &format!("{pattern} => {body},"));
        } else {
            self.open(out, indent, open, &format!("{pattern} => {{"));
            self.write_block(&arm.body, indent + 1, close, out);
            self.emit(out, indent, close, "}");
        }
    }

    /// The braces of an arm written as `Pattern => { ... }`, if it has them.
    fn arm_braces(&self, span: Span) -> Option<(usize, usize)> {
        let start = self.token_index(span);
        let arrow = start
            + self
                .tokens
                .get(start..)?
                .iter()
                .position(|t| t.kind == TokenKind::FatArrow)?;
        if self.tokens.get(arrow + 1)?.kind != TokenKind::LBrace {
            return None;
        }
        self.braces_from(arrow + 1)
    }

    /// Whether a comment that has not been written yet lies on a line from
    /// `first` to `last`, both included. An unknown `last` (0) matches nothing.
    fn comment_within(&self, first: usize, last: usize) -> bool {
        if last == 0 {
            return false;
        }
        let rest = self.comments.get(self.next_comment..).unwrap_or_default();
        let idx = rest.partition_point(|comment| comment.line < first);
        rest.get(idx).is_some_and(|comment| comment.line <= last)
    }

    /// Prints one statement on the current line, without its comments. Those
    /// are written after the arm's comma by the caller.
    fn inline_stmt(&mut self, stmt: &Stmt) -> String {
        self.inline_depth += 1;
        let mut text = String::new();
        self.stmt(stmt, 0, &mut text);
        self.inline_depth -= 1;
        text.trim().to_string()
    }

    /// Prints an expression that is a whole statement or value. A closure is
    /// printed on several lines so its comments have a place.
    fn value(&mut self, expr: &Expr, indent: usize) -> String {
        match expr.kind {
            ExprKind::Closure { .. } => self.closure(expr, indent),
            _ => fmt_expr(expr),
        }
    }

    /// Prints a closure whose first line starts at the current position. The
    /// result has no leading indent and no trailing newline.
    fn closure(&mut self, expr: &Expr, indent: usize) -> String {
        let ExprKind::Closure {
            params,
            ret_ty,
            uses,
            body,
        } = &expr.kind
        else {
            return fmt_expr(expr);
        };
        let (open, close) = self.brace_lines(self.braces_from_span(expr.span), expr.span.line);
        let mut text = format!("fn({}){}", params_text(params), ret_text(ret_ty));
        if !uses.is_empty() {
            text.push_str(&format!(" uses [{}]", uses.join(", ")));
        }
        text.push_str(" {");
        text.push_str(&self.trailing(open));
        text.push('\n');
        self.write_block(body, indent + 1, close, &mut text);
        text.push_str(&pad(indent));
        text.push('}');
        text
    }

    /// Index of the first token that starts at or after `span`.
    fn token_index(&self, span: Span) -> usize {
        self.tokens
            .partition_point(|token| (token.span.line, token.span.col) < (span.line, span.col))
    }

    fn braces_from_span(&self, span: Span) -> Option<(usize, usize)> {
        self.braces_from(self.token_index(span))
    }

    /// Token indices of the first `{` at or after `start`, and of its matching `}`.
    fn braces_from(&self, start: usize) -> Option<(usize, usize)> {
        let open = start
            + self
                .tokens
                .get(start..)?
                .iter()
                .position(|t| t.kind == TokenKind::LBrace)?;
        let close = (*self.matching_rbrace.get(open)?)?;
        Some((open, close))
    }

    /// The `else` block after the `if` block whose braces are `then`.
    fn else_braces(&self, then: Option<(usize, usize)>) -> Option<(usize, usize)> {
        let (_, close) = then?;
        if self.tokens.get(close + 1)?.kind != TokenKind::Else {
            return None;
        }
        self.braces_from(close + 2)
    }

    /// Lines of a block's `{` and `}`. Without braces, the opening line falls
    /// back to `fallback_open` and the closing line is unknown (0), so no
    /// comment is written before it.
    fn brace_lines(&self, braces: Option<(usize, usize)>, fallback_open: usize) -> (usize, usize) {
        match braces {
            Some((open, close)) => (self.tokens[open].span.line, self.tokens[close].span.line),
            None => (fallback_open, 0),
        }
    }
}

fn stmt_span(stmt: &Stmt) -> Span {
    match stmt {
        Stmt::Let { span, .. }
        | Stmt::Assign { span, .. }
        | Stmt::FieldAssign { span, .. }
        | Stmt::If { span, .. }
        | Stmt::While { span, .. }
        | Stmt::For { span, .. }
        | Stmt::Match { span, .. }
        | Stmt::Scope { span, .. }
        | Stmt::Mock { span, .. }
        | Stmt::Spawn { span, .. }
        | Stmt::Return { span, .. }
        | Stmt::Continue { span }
        | Stmt::Break { span }
        | Stmt::Expr { span, .. } => *span,
    }
}

fn pad(indent: usize) -> String {
    "    ".repeat(indent)
}

fn params_text(params: &[Param]) -> String {
    params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ret_text(ret: &Type) -> String {
    if *ret == Type::Unit {
        String::new()
    } else {
        format!(" -> {}", ret.display())
    }
}

/// `[T, U: Bound + Other]`, or nothing when there are no type parameters.
fn type_params_text(params: &[String], bounds: &[(String, Vec<String>)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let items: Vec<String> = params
        .iter()
        .map(
            |name| match bounds.iter().find(|(bound_name, _)| bound_name == name) {
                Some((_, traits)) => format!("{}: {}", name, traits.join(" + ")),
                None => name.clone(),
            },
        )
        .collect();
    format!("[{}]", items.join(", "))
}

fn fmt_operand(expr: &Expr, prec: u8, is_right: bool) -> String {
    let needs_parens = match &expr.kind {
        ExprKind::Binary { op, .. } => {
            op.precedence() < prec || (is_right && op.precedence() == prec)
        }
        ExprKind::MatchExpr { .. } | ExprKind::Closure { .. } => true,
        _ => false,
    };
    if needs_parens {
        format!("({})", fmt_expr(expr))
    } else {
        fmt_expr(expr)
    }
}

fn fmt_postfix_base(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Binary { .. }
        | ExprKind::Unary { .. }
        | ExprKind::MatchExpr { .. }
        | ExprKind::Closure { .. } => format!("({})", fmt_expr(expr)),
        _ => fmt_expr(expr),
    }
}

/// Formats an expression while preserving Wave 14/15 constructs such as
/// match-expression guards without changing `parser::expr_to_string`.
fn fmt_expr(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Spawn(inner) => format!("spawn {}", fmt_expr(inner)),
        ExprKind::Await(inner) => format!("await {}", fmt_expr(inner)),
        ExprKind::FStr(parts) => {
            let mut out = String::from("f\"");
            for part in parts {
                match part {
                    FStrPart::Literal(s) => {
                        let esc = parser::escape_str(s).replace('{', "{{").replace('}', "}}");
                        out.push_str(&esc);
                    }
                    FStrPart::Expr(e) => {
                        out.push('{');
                        out.push_str(&fmt_expr(e));
                        out.push('}');
                    }
                }
            }
            out.push('"');
            out
        }
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
                UnaryOp::BitNot => "~",
            };
            format!("{}{}", sym, fmt_operand(expr, u8::MAX, false))
        }
        ExprKind::Binary { op, left, right } => format!(
            "{} {} {}",
            fmt_operand(left, op.precedence(), false),
            op.symbol(),
            fmt_operand(right, op.precedence(), true)
        ),
        ExprKind::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(fmt_expr).collect();
            format!("{}({})", callee, a.join(", "))
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            let fs: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{}: {}", k, fmt_expr(v)))
                .collect();
            format!("{}{} {{ {} }}", name, ta, fs.join(", "))
        }
        ExprKind::EnumLit {
            enum_name,
            type_args,
            variant,
            payload,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            match payload {
                Some(p) => format!("{}{}.{}({})", enum_name, ta, variant, fmt_expr(p)),
                None => format!("{}{}.{}", enum_name, ta, variant),
            }
        }
        ExprKind::FieldAccess { object, field } => {
            format!("{}.{}", fmt_postfix_base(object), field)
        }
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            let a: Vec<String> = args.iter().map(fmt_expr).collect();
            format!("{}.{}({})", fmt_postfix_base(receiver), method, a.join(", "))
        }
        ExprKind::Index { object, index } => {
            format!("{}[{}]", fmt_postfix_base(object), fmt_expr(index))
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if elems.is_empty() {
                if let Some(t) = elem_ty {
                    return format!("vec[{}]()", t.display());
                }
            }
            let es: Vec<String> = elems.iter().map(fmt_expr).collect();
            format!("[{}]", es.join(", "))
        }
        ExprKind::Range {
            start,
            end,
            inclusive,
        } => {
            let op = if *inclusive { "..=" } else { ".." };
            format!("{}{}{}", fmt_expr(start), op, fmt_expr(end))
        }
        ExprKind::OptSome(inner) => format!("Some({})", fmt_expr(inner)),
        ExprKind::ResOk(inner) => format!("Ok({})", fmt_expr(inner)),
        ExprKind::ResErr(inner) => format!("Err({})", fmt_expr(inner)),
        ExprKind::Try(inner) => format!("{}?", fmt_postfix_base(inner)),
        ExprKind::Closure { .. } => closure_to_string(expr),
        ExprKind::MatchExpr { scrutinee, arms } => {
            let a: Vec<String> = arms
                .iter()
                .map(|arm| {
                    let pat = pattern_to_string(&arm.pattern);
                    let guard = match &arm.guard {
                        Some(g) => format!(" if {}", fmt_expr(g)),
                        None => String::new(),
                    };
                    format!("{}{} => {}", pat, guard, fmt_expr(&arm.expr))
                })
                .collect();
            format!("match {} {{ {} }}", fmt_expr(scrutinee), a.join(", "))
        }
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::OptNone
        | ExprKind::MapLit { .. } => expr_to_string(expr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(src: &str) -> Result<String, String> {
        let (tokens, _) = lexer::tokenize_with_comments("t.isr", src).expect("lex");
        let module = parser::parse_module("t.isr", &tokens).expect("parse");
        format_source(src, &module)
    }

    fn format_expr(expr: &str) -> String {
        let src = format!("mod t\n\nfn f() -> bool {{\n    return {}\n}}\n", expr);
        let out = format(&src).expect("format");
        let line = out.lines().find(|l| l.contains("return")).expect("return");
        line.trim().trim_start_matches("return ").to_string()
    }

    #[test]
    fn keeps_parentheses_that_change_meaning() {
        for expr in [
            "a && (b || c)",
            "(a || b) && c",
            "!(a && b)",
            "x - (y - z)",
            "x - (y + z)",
            "(x + y) * z",
            "x / (y * z)",
            "-(x + y)",
            "(x + y).abs()",
            "(-x).abs()",
            "(x & y) == z",
            "x << (y << z)",
        ] {
            assert_eq!(format_expr(expr), expr);
        }
    }

    #[test]
    fn drops_redundant_parentheses() {
        assert_eq!(
            format_expr("(a && b) || (x == (y + z))"),
            "a && b || x == y + z"
        );
        assert_eq!(format_expr("((x - y) - z) > 0"), "x - y - z > 0");
    }

    #[test]
    fn keeps_comments_next_to_their_code() {
        let src = "mod t\n\n// Adds one.\nfn add(x: i64) -> i64 {\n    // the sum\n    let y = x + 1 // trailing\n    return y\n    // end of body\n}\n";
        assert_eq!(format(src).unwrap(), src);
    }

    #[test]
    fn keeps_comments_in_structs_enums_and_match_arms() {
        let src = "mod t\n\n// A point.\nstruct P {\n    x: i64, // horizontal\n    // vertical follows\n    y: i64,\n}\n\nenum E {\n    A, // first\n    B(i64),\n}\n\nfn f(e: E) -> i64 {\n    match e {\n        E.A => {\n            // none\n            return 0\n        }\n        E.B(v) => return v, // payload\n    }\n    return 1\n}\n";
        assert_eq!(format(src).unwrap(), src);
    }

    #[test]
    fn keeps_closures_in_full() {
        let src = "mod t\n\nfn f() -> i64 {\n    let g = fn(x: i64) -> i64 {\n        // add one\n        return x + 1\n    }\n    return g(1)\n}\n";
        assert_eq!(format(src).unwrap(), src);
    }

    #[test]
    fn keeps_traits_impls_and_attributes() {
        let src = "mod t\n\n#[derive(Eq)]\npub struct P {\n    x: i64,\n}\n\npub trait Shape {\n    fn area(s: P) -> i64\n}\n\nimpl Shape for P {\n    #[no_heap]\n    fn area(s: P) -> i64 {\n        return s.x\n    }\n}\n";
        assert_eq!(format(src).unwrap(), src);
    }

    #[test]
    fn formatting_twice_gives_the_same_text() {
        let src = "mod t\n\nfn f() -> i64 {\n// a\nlet g = fn(x: i64) -> i64 { // b\nreturn x }\nreturn 1 // c\n}\n";
        let once = format(src).unwrap();
        assert_eq!(format(&once).unwrap(), once);
    }
}
