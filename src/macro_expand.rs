use crate::ast::Span;
use crate::diag::Diagnostic;
use crate::lexer::{Token, TokenKind};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

const MAX_MACRO_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct MacroDef {
    pub name: String,
    pub is_pub: bool,
    pub fixed_params: Vec<String>,
    pub variadic_param: Option<String>,
    pub body: Vec<Token>,
    pub span: Span,
    /// Private or transitively imported helper macros referenced by this macro's
    /// body, carried along when exported so callers don't need them in scope.
    pub helpers: Vec<MacroDef>,
}

impl MacroDef {
    /// Structural equivalence for diamond-dependency deduplication.
    pub fn equiv(&self, other: &MacroDef) -> bool {
        self.name == other.name
            && self.is_pub == other.is_pub
            && self.fixed_params == other.fixed_params
            && self.variadic_param == other.variadic_param
            && self.body.len() == other.body.len()
            && self
                .body
                .iter()
                .zip(&other.body)
                .all(|(a, b)| a.kind == b.kind)
            && self.helpers.len() == other.helpers.len()
            && self
                .helpers
                .iter()
                .zip(&other.helpers)
                .all(|(a, b)| a.equiv(b))
    }
}

/// Expands user-defined declarative macros (`macro name!($a, $b) { ... }`,
/// `pub macro name!($a, $b) { ... }`, and variadic `$($x),*`) over the token
/// stream before parsing.
///
/// Fast-path: returns `Cow::Borrowed(tokens)` with zero allocations when no
/// macro definitions exist in the token stream.
#[allow(dead_code)]
pub fn expand_macros<'a>(
    file: &str,
    tokens: &'a [Token],
) -> Result<Cow<'a, [Token]>, Vec<Diagnostic>> {
    expand_macros_with_imports(file, tokens, &[]).map(|(expanded, _)| expanded)
}

/// Expands both local macros and `imported` `pub macro` definitions from
/// imported modules, returning the expanded token stream together with this
/// module's own exported `pub macro` definitions.
pub fn expand_macros_with_imports<'a>(
    file: &str,
    tokens: &'a [Token],
    imported: &[MacroDef],
) -> Result<(Cow<'a, [Token]>, Vec<MacroDef>), Vec<Diagnostic>> {
    let has_local = has_macro_def(tokens);
    if !has_local {
        if imported.is_empty() || !has_imported_macro_call(tokens, imported) {
            return Ok((Cow::Borrowed(tokens), Vec::new()));
        }
    }

    let mut local_defs: Vec<MacroDef> = Vec::new();
    let mut local_names: HashSet<String> = HashSet::new();
    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut stripped: Vec<Token> = Vec::with_capacity(tokens.len());

    // Pass 1: extract top-level `[pub] macro name!(params) { body }` definitions.
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    while i < tokens.len() {
        match &tokens[i].kind {
            TokenKind::LBrace => {
                brace_depth += 1;
                stripped.push(tokens[i].clone());
                i += 1;
            }
            TokenKind::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                stripped.push(tokens[i].clone());
                i += 1;
            }
            TokenKind::Pub if brace_depth == 0 && is_pub_macro_def_at(tokens, i) => {
                match parse_macro_def(file, tokens, i + 1, true, tokens[i].span) {
                    Ok((def, next_i)) => {
                        if !local_names.insert(def.name.clone()) {
                            diags.push(Diagnostic::new(
                                "E105_MACRO_ERROR",
                                file,
                                def.span.line,
                                def.span.col,
                                format!("duplicate macro definition '{}!'", def.name),
                            ));
                        } else {
                            local_defs.push(def);
                        }
                        i = next_i;
                    }
                    Err((diag, next_i)) => {
                        diags.push(diag);
                        i = next_i.max(i + 1);
                    }
                }
            }
            TokenKind::Ident(kw)
                if brace_depth == 0 && kw == "macro" && is_macro_def_at(tokens, i) =>
            {
                match parse_macro_def(file, tokens, i, false, tokens[i].span) {
                    Ok((def, next_i)) => {
                        if !local_names.insert(def.name.clone()) {
                            diags.push(Diagnostic::new(
                                "E105_MACRO_ERROR",
                                file,
                                def.span.line,
                                def.span.col,
                                format!("duplicate macro definition '{}!'", def.name),
                            ));
                        } else {
                            local_defs.push(def);
                        }
                        i = next_i;
                    }
                    Err((diag, next_i)) => {
                        diags.push(diag);
                        i = next_i.max(i + 1);
                    }
                }
            }
            _ => {
                stripped.push(tokens[i].clone());
                i += 1;
            }
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    // Build active macro table: imported pub macros, with local macros taking precedence.
    let mut defs: HashMap<String, MacroDef> = HashMap::new();
    for m in imported {
        defs.insert(m.name.clone(), m.clone());
    }
    for m in &local_defs {
        defs.insert(m.name.clone(), m.clone());
    }

    // Attach transitively referenced helper macros to each exported `pub macro`
    // so callers in other modules can invoke it without seeing private helpers.
    let mut exported: Vec<MacroDef> = Vec::new();
    for m in &local_defs {
        if m.is_pub {
            let mut pub_def = m.clone();
            pub_def.helpers = collect_referenced_helpers(m, &defs);
            exported.push(pub_def);
        }
    }

    // Pass 2: expand macro invocations recursively up to MAX_MACRO_DEPTH with hygiene.
    let mut next_col = 100_000usize;
    let mut next_hyg_id = 1usize;
    let expanded = expand_stream(
        file,
        &stripped,
        &defs,
        0,
        &mut next_col,
        &mut next_hyg_id,
        &mut diags,
    );
    if !diags.is_empty() {
        return Err(diags);
    }

    Ok((Cow::Owned(expanded), exported))
}

fn collect_referenced_helpers(root: &MacroDef, defs: &HashMap<String, MacroDef>) -> Vec<MacroDef> {
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(root.name.clone());
    let mut stack: Vec<&[Token]> = vec![&root.body];
    let mut helpers: Vec<MacroDef> = Vec::new();

    while let Some(toks) = stack.pop() {
        let mut i = 0usize;
        while i + 2 < toks.len() {
            if let TokenKind::Ident(name) = &toks[i].kind {
                if matches!(toks[i + 1].kind, TokenKind::Bang)
                    && matches!(toks[i + 2].kind, TokenKind::LParen)
                {
                    if visited.insert(name.clone()) {
                        if let Some(h) = defs.get(name) {
                            helpers.push(h.clone());
                            stack.push(&h.body);
                            // Also carry any transitive helpers already bundled on an imported macro.
                            for nested in &h.helpers {
                                if visited.insert(nested.name.clone()) {
                                    helpers.push(nested.clone());
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }

    helpers.sort_by(|a, b| a.name.cmp(&b.name));
    helpers
}

fn has_imported_macro_call(tokens: &[Token], imported: &[MacroDef]) -> bool {
    let names: HashSet<&str> = imported.iter().map(|m| m.name.as_str()).collect();
    let mut i = 0usize;
    while i + 2 < tokens.len() {
        if let TokenKind::Ident(name) = &tokens[i].kind {
            if matches!(tokens[i + 1].kind, TokenKind::Bang)
                && matches!(tokens[i + 2].kind, TokenKind::LParen)
                && names.contains(name.as_str())
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_macro_def(tokens: &[Token]) -> bool {
    let mut i = 0;
    while i + 3 < tokens.len() {
        if is_macro_def_at(tokens, i) || is_pub_macro_def_at(tokens, i) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_pub_macro_def_at(tokens: &[Token], i: usize) -> bool {
    i + 4 < tokens.len()
        && matches!(tokens[i].kind, TokenKind::Pub)
        && is_macro_def_at(tokens, i + 1)
}

fn is_macro_def_at(tokens: &[Token], i: usize) -> bool {
    if i + 3 >= tokens.len() {
        return false;
    }
    matches!(&tokens[i].kind, TokenKind::Ident(kw) if kw == "macro")
        && matches!(&tokens[i + 1].kind, TokenKind::Ident(_))
        && matches!(&tokens[i + 2].kind, TokenKind::Bang)
        && matches!(&tokens[i + 3].kind, TokenKind::LParen)
}

fn parse_macro_def(
    file: &str,
    tokens: &[Token],
    start: usize,
    is_pub: bool,
    span: Span,
) -> Result<(MacroDef, usize), (Diagnostic, usize)> {
    let name = match &tokens[start + 1].kind {
        TokenKind::Ident(n) => n.clone(),
        _ => unreachable!(),
    };
    // start + 2 is Bang, start + 3 is LParen
    let mut i = start + 4;
    let mut fixed_params: Vec<String> = Vec::new();
    let mut variadic_param: Option<String> = None;

    while i < tokens.len() && !matches!(tokens[i].kind, TokenKind::RParen | TokenKind::Eof) {
        if variadic_param.is_some() {
            return Err((
                Diagnostic::new(
                    "E105_MACRO_ERROR",
                    file,
                    tokens[i].span.line,
                    tokens[i].span.col,
                    format!("variadic parameter in macro '{}!' must be last", name),
                ),
                i + 1,
            ));
        }
        // Check variadic form: $($x),* or $($x)*
        if matches!(tokens[i].kind, TokenKind::Dollar)
            && i + 4 < tokens.len()
            && matches!(tokens[i + 1].kind, TokenKind::LParen)
            && matches!(tokens[i + 2].kind, TokenKind::Dollar)
            && matches!(&tokens[i + 3].kind, TokenKind::Ident(_))
            && matches!(tokens[i + 4].kind, TokenKind::RParen)
        {
            let pname = match &tokens[i + 3].kind {
                TokenKind::Ident(s) => s.clone(),
                _ => unreachable!(),
            };
            let mut j = i + 5;
            // Optional separator comma before `*`
            if j < tokens.len() && matches!(tokens[j].kind, TokenKind::Comma) {
                j += 1;
            }
            if j >= tokens.len() || !matches!(tokens[j].kind, TokenKind::Star) {
                return Err((
                    Diagnostic::new(
                        "E105_MACRO_ERROR",
                        file,
                        tokens[i].span.line,
                        tokens[i].span.col,
                        format!("expected '*' after variadic parameter in macro '{}!'", name),
                    ),
                    j,
                ));
            }
            if fixed_params.contains(&pname) {
                return Err((
                    Diagnostic::new(
                        "E105_MACRO_ERROR",
                        file,
                        tokens[i + 3].span.line,
                        tokens[i + 3].span.col,
                        format!("duplicate macro parameter '${}' in '{}!'", pname, name),
                    ),
                    j + 1,
                ));
            }
            variadic_param = Some(pname);
            i = j + 1;
        } else if matches!(tokens[i].kind, TokenKind::Dollar)
            && i + 1 < tokens.len()
            && matches!(&tokens[i + 1].kind, TokenKind::Ident(_))
        {
            let pname = match &tokens[i + 1].kind {
                TokenKind::Ident(s) => s.clone(),
                _ => unreachable!(),
            };
            if fixed_params.contains(&pname) {
                return Err((
                    Diagnostic::new(
                        "E105_MACRO_ERROR",
                        file,
                        tokens[i + 1].span.line,
                        tokens[i + 1].span.col,
                        format!("duplicate macro parameter '${}' in '{}!'", pname, name),
                    ),
                    i + 2,
                ));
            }
            fixed_params.push(pname);
            i += 2;
        } else {
            return Err((
                Diagnostic::new(
                    "E105_MACRO_ERROR",
                    file,
                    tokens[i].span.line,
                    tokens[i].span.col,
                    format!(
                        "expected macro parameter '$name' or '$($name),*' in macro '{}!'",
                        name
                    ),
                ),
                i + 1,
            ));
        }

        if i < tokens.len() && matches!(tokens[i].kind, TokenKind::Comma) {
            i += 1;
        } else if i < tokens.len() && !matches!(tokens[i].kind, TokenKind::RParen) {
            return Err((
                Diagnostic::new(
                    "E105_MACRO_ERROR",
                    file,
                    tokens[i].span.line,
                    tokens[i].span.col,
                    format!("expected ',' or ')' in macro '{}!' parameter list", name),
                ),
                i + 1,
            ));
        }
    }

    if i >= tokens.len() || !matches!(tokens[i].kind, TokenKind::RParen) {
        return Err((
            Diagnostic::new(
                "E105_MACRO_ERROR",
                file,
                span.line,
                span.col,
                format!("unclosed parameter list in macro '{}!'", name),
            ),
            i,
        ));
    }
    i += 1; // consume ')'

    if i >= tokens.len() || !matches!(tokens[i].kind, TokenKind::LBrace) {
        let s = tokens.get(i).map(|t| t.span).unwrap_or(span);
        return Err((
            Diagnostic::new(
                "E105_MACRO_ERROR",
                file,
                s.line,
                s.col,
                format!("expected '{{' to start body of macro '{}!'", name),
            ),
            i,
        ));
    }
    let body_start = i + 1;
    let mut depth = 1usize;
    i += 1;
    while i < tokens.len() && depth > 0 {
        match tokens[i].kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => depth -= 1,
            TokenKind::Eof => break,
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err((
            Diagnostic::new(
                "E105_MACRO_ERROR",
                file,
                span.line,
                span.col,
                format!("unclosed body '{{' in macro '{}!'", name),
            ),
            i,
        ));
    }
    let body_end = i - 1; // exclusive of matching '}'
    let body = tokens[body_start..body_end].to_vec();

    Ok((
        MacroDef {
            name,
            is_pub,
            fixed_params,
            variadic_param,
            body,
            span,
            helpers: Vec::new(),
        },
        i,
    ))
}

fn expand_stream(
    file: &str,
    tokens: &[Token],
    defs: &HashMap<String, MacroDef>,
    depth: usize,
    next_col: &mut usize,
    next_hyg_id: &mut usize,
    diags: &mut Vec<Diagnostic>,
) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        if let TokenKind::Ident(name) = &tokens[i].kind {
            if i + 2 < tokens.len()
                && matches!(tokens[i + 1].kind, TokenKind::Bang)
                && matches!(tokens[i + 2].kind, TokenKind::LParen)
            {
                if let Some(def) = defs.get(name) {
                    let call_span = tokens[i].span;
                    if depth >= MAX_MACRO_DEPTH {
                        diags.push(Diagnostic::new(
                            "E105_MACRO_DEPTH",
                            file,
                            call_span.line,
                            call_span.col,
                            format!(
                                "macro '{}!' exceeded maximum expansion depth ({})",
                                name, MAX_MACRO_DEPTH
                            ),
                        ));
                        i += 3;
                        continue;
                    }
                    match parse_macro_call_args(file, tokens, i + 2, name, call_span) {
                        Ok((raw_args, next_i)) => {
                            let expanded_args: Vec<Vec<Token>> = raw_args
                                .into_iter()
                                .map(|arg| {
                                    expand_stream(
                                        file,
                                        &arg,
                                        defs,
                                        depth + 1,
                                        next_col,
                                        next_hyg_id,
                                        diags,
                                    )
                                })
                                .collect();
                            match instantiate_macro(
                                file,
                                def,
                                &expanded_args,
                                call_span,
                                next_col,
                                next_hyg_id,
                            ) {
                                Ok(inst) => {
                                    let re_expanded = if def.helpers.is_empty() {
                                        expand_stream(
                                            file,
                                            &inst,
                                            defs,
                                            depth + 1,
                                            next_col,
                                            next_hyg_id,
                                            diags,
                                        )
                                    } else {
                                        let mut scoped_defs = defs.clone();
                                        for h in &def.helpers {
                                            scoped_defs.entry(h.name.clone()).or_insert_with(|| h.clone());
                                        }
                                        expand_stream(
                                            file,
                                            &inst,
                                            &scoped_defs,
                                            depth + 1,
                                            next_col,
                                            next_hyg_id,
                                            diags,
                                        )
                                    };
                                    out.extend(re_expanded);
                                }
                                Err(d) => diags.push(d),
                            }
                            i = next_i;
                            continue;
                        }
                        Err((d, next_i)) => {
                            diags.push(d);
                            i = next_i.max(i + 1);
                            continue;
                        }
                    }
                }
            }
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

fn parse_macro_call_args(
    file: &str,
    tokens: &[Token],
    lparen_idx: usize,
    name: &str,
    call_span: Span,
) -> Result<(Vec<Vec<Token>>, usize), (Diagnostic, usize)> {
    let mut args: Vec<Vec<Token>> = Vec::new();
    let mut cur: Vec<Token> = Vec::new();
    let mut paren = 1usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = lparen_idx + 1;

    while i < tokens.len() && paren > 0 {
        match tokens[i].kind {
            TokenKind::Eof => break,
            TokenKind::LParen => {
                paren += 1;
                cur.push(tokens[i].clone());
            }
            TokenKind::RParen => {
                paren -= 1;
                if paren > 0 {
                    cur.push(tokens[i].clone());
                }
            }
            TokenKind::LBracket => {
                bracket += 1;
                cur.push(tokens[i].clone());
            }
            TokenKind::RBracket => {
                bracket = bracket.saturating_sub(1);
                cur.push(tokens[i].clone());
            }
            TokenKind::LBrace => {
                brace += 1;
                cur.push(tokens[i].clone());
            }
            TokenKind::RBrace => {
                brace = brace.saturating_sub(1);
                cur.push(tokens[i].clone());
            }
            TokenKind::Comma if paren == 1 && bracket == 0 && brace == 0 => {
                args.push(std::mem::take(&mut cur));
            }
            _ => cur.push(tokens[i].clone()),
        }
        i += 1;
    }

    if paren != 0 {
        return Err((
            Diagnostic::new(
                "E105_MACRO_ERROR",
                file,
                call_span.line,
                call_span.col,
                format!("unclosed invocation of macro '{}!'", name),
            ),
            i,
        ));
    }

    if !cur.is_empty() || !args.is_empty() {
        // Ignore trailing comma if the final segment is empty and there was already an arg.
        if !cur.is_empty() {
            args.push(cur);
        }
    }

    Ok((args, i))
}

/// Collects literal local variable bindings introduced directly by a macro body
/// (excluding caller-supplied `$param` bindings and wildcards `_`):
/// - `let [mut] <ident>`
/// - `for <ident> in` / `for (<ident>, <ident>) in`
/// - `Some(<ident>) =>` / `Ok(<ident>) =>` / `Err(<ident>) =>`
///
/// When `skip_repetitions` is true, bindings declared inside `$( ... )*` groups
/// are skipped so each repetition iteration can receive its own hygiene ID.
fn collect_local_bindings(body: &[Token], skip_repetitions: bool) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |name: &str| {
        if name != "_" && seen.insert(name.to_string()) {
            found.push(name.to_string());
        }
    };

    let mut i = 0usize;
    while i < body.len() {
        // Optionally skip `$( ... )<opt sep>*` repetition groups.
        if skip_repetitions
            && matches!(body[i].kind, TokenKind::Dollar)
            && i + 1 < body.len()
            && matches!(body[i + 1].kind, TokenKind::LParen)
        {
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < body.len() && depth > 0 {
                match body[j].kind {
                    TokenKind::LParen => depth += 1,
                    TokenKind::RParen => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if j < body.len() && matches!(body[j].kind, TokenKind::Star) {
                j += 1;
            } else if j + 1 < body.len() && matches!(body[j + 1].kind, TokenKind::Star) {
                j += 2;
            }
            i = j;
            continue;
        }

        match &body[i].kind {
            // `let [mut] <ident>` (not `let $param`)
            TokenKind::Let => {
                let mut idx = i + 1;
                if idx < body.len() && matches!(body[idx].kind, TokenKind::Mut) {
                    idx += 1;
                }
                if idx < body.len() {
                    if let TokenKind::Ident(name) = &body[idx].kind {
                        push(name);
                    }
                }
            }
            // `for <ident> in` or `for (<ident>, <ident>) in`
            TokenKind::For => {
                if i + 2 < body.len() && matches!(body[i + 2].kind, TokenKind::In) {
                    if let TokenKind::Ident(v) = &body[i + 1].kind {
                        push(v);
                    }
                } else if i + 6 < body.len()
                    && matches!(body[i + 1].kind, TokenKind::LParen)
                    && matches!(body[i + 3].kind, TokenKind::Comma)
                    && matches!(body[i + 5].kind, TokenKind::RParen)
                    && matches!(body[i + 6].kind, TokenKind::In)
                {
                    if let TokenKind::Ident(k) = &body[i + 2].kind {
                        push(k);
                    }
                    if let TokenKind::Ident(v) = &body[i + 4].kind {
                        push(v);
                    }
                }
            }
            // `Some(<ident>) =>`, `Ok(<ident>) =>`, `Err(<ident>) =>`
            TokenKind::Some | TokenKind::Ok | TokenKind::Err => {
                if i + 4 < body.len()
                    && matches!(body[i + 1].kind, TokenKind::LParen)
                    && matches!(body[i + 3].kind, TokenKind::RParen)
                    && matches!(body[i + 4].kind, TokenKind::FatArrow)
                {
                    if let TokenKind::Ident(v) = &body[i + 2].kind {
                        push(v);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    found
}

/// Returns true if `body[i]` (an `Ident`) is in a syntactic position where it
/// names a field, method, item, parameter label, or macro rather than a local
/// variable reference, so hygienic renaming must leave it untouched.
fn is_non_variable_ident_position(body: &[Token], i: usize) -> bool {
    let prev = if i > 0 { Some(&body[i - 1].kind) } else { None };
    let next = body.get(i + 1).map(|t| &t.kind);

    if matches!(
        prev,
        Some(
            TokenKind::Dot
                | TokenKind::Fn
                | TokenKind::Struct
                | TokenKind::Enum
                | TokenKind::Mod
                | TokenKind::Import
        )
    ) {
        return true;
    }
    if matches!(next, Some(TokenKind::Bang)) {
        return true;
    }
    // Struct literal field key (`S { x: val }`), struct field decl, or fn param (`(x: T)`).
    if matches!(
        prev,
        Some(TokenKind::LBrace | TokenKind::Comma | TokenKind::LParen)
    ) && matches!(next, Some(TokenKind::Colon))
    {
        return true;
    }
    false
}

fn instantiate_macro(
    file: &str,
    def: &MacroDef,
    args: &[Vec<Token>],
    call_span: Span,
    next_col: &mut usize,
    next_hyg_id: &mut usize,
) -> Result<Vec<Token>, Diagnostic> {
    let min_args = def.fixed_params.len();
    if def.variadic_param.is_none() {
        if args.len() != min_args {
            return Err(Diagnostic::new(
                "E105_MACRO_ERROR",
                file,
                call_span.line,
                call_span.col,
                format!(
                    "macro '{}!' expects {} argument(s), got {}",
                    def.name,
                    min_args,
                    args.len()
                ),
            ));
        }
    } else if args.len() < min_args {
        return Err(Diagnostic::new(
            "E105_MACRO_ERROR",
            file,
            call_span.line,
            call_span.col,
            format!(
                "macro '{}!' expects at least {} argument(s), got {}",
                def.name,
                min_args,
                args.len()
            ),
        ));
    }

    let mut fixed_map: HashMap<&str, &[Token]> = HashMap::new();
    for (p, a) in def.fixed_params.iter().zip(args.iter()) {
        fixed_map.insert(p.as_str(), a.as_slice());
    }
    let var_args: &[Vec<Token>] = if def.variadic_param.is_some() {
        &args[min_args..]
    } else {
        &[]
    };

    let local_bindings = collect_local_bindings(&def.body, true);
    let mut hygiene_map: HashMap<String, String> = HashMap::new();
    if !local_bindings.is_empty() {
        let hyg_id = *next_hyg_id;
        *next_hyg_id += 1;
        for b in local_bindings {
            let renamed = format!("isr_hyg_{}_{}", hyg_id, b);
            hygiene_map.insert(b, renamed);
        }
    }

    let mut out = Vec::with_capacity(def.body.len() * 2);
    substitute_tokens(
        file,
        &def.body,
        &fixed_map,
        def.variadic_param.as_deref(),
        var_args,
        &hygiene_map,
        call_span,
        next_col,
        next_hyg_id,
        &mut out,
    )?;
    Ok(out)
}

fn fresh_span(call_span: Span, next_col: &mut usize) -> Span {
    *next_col += 1;
    Span {
        line: call_span.line,
        col: *next_col,
        file_id: call_span.file_id,
    }
}

#[allow(clippy::too_many_arguments)]
fn substitute_tokens(
    file: &str,
    body: &[Token],
    fixed_map: &HashMap<&str, &[Token]>,
    var_name: Option<&str>,
    var_args: &[Vec<Token>],
    hygiene_map: &HashMap<String, String>,
    call_span: Span,
    next_col: &mut usize,
    next_hyg_id: &mut usize,
    out: &mut Vec<Token>,
) -> Result<(), Diagnostic> {
    let mut i = 0usize;
    while i < body.len() {
        // Repetition group: $( ... )<opt sep>*
        if matches!(body[i].kind, TokenKind::Dollar)
            && i + 1 < body.len()
            && matches!(body[i + 1].kind, TokenKind::LParen)
        {
            let group_start = i + 2;
            let mut depth = 1usize;
            let mut j = group_start;
            while j < body.len() && depth > 0 {
                match body[j].kind {
                    TokenKind::LParen => depth += 1,
                    TokenKind::RParen => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth != 0 {
                return Err(Diagnostic::new(
                    "E105_MACRO_ERROR",
                    file,
                    call_span.line,
                    call_span.col,
                    "unclosed '$(' repetition group in macro body",
                ));
            }
            let group_end = j - 1;
            let group_body = &body[group_start..group_end];

            // Optional separator token before '*'
            let (sep_tok, after_star) =
                if j < body.len() && matches!(body[j].kind, TokenKind::Star) {
                    (None, j + 1)
                } else if j + 1 < body.len() && matches!(body[j + 1].kind, TokenKind::Star) {
                    (Some(body[j].clone()), j + 2)
                } else {
                    return Err(Diagnostic::new(
                        "E105_MACRO_ERROR",
                        file,
                        call_span.line,
                        call_span.col,
                        "expected '*' after macro repetition group '$(...)'",
                    ));
                };

            let Some(vname) = var_name else {
                return Err(Diagnostic::new(
                    "E105_MACRO_ERROR",
                    file,
                    call_span.line,
                    call_span.col,
                    "repetition group '$(...)*' used in macro without a variadic parameter",
                ));
            };

            let rep_bindings = collect_local_bindings(group_body, true);
            for (idx, item) in var_args.iter().enumerate() {
                if idx > 0 {
                    if let Some(ref sep) = sep_tok {
                        out.push(Token {
                            kind: sep.kind.clone(),
                            span: fresh_span(call_span, next_col),
                        });
                    }
                }
                let mut item_map = fixed_map.clone();
                item_map.insert(vname, item.as_slice());

                if rep_bindings.is_empty() {
                    substitute_tokens(
                        file,
                        group_body,
                        &item_map,
                        None,
                        &[],
                        hygiene_map,
                        call_span,
                        next_col,
                        next_hyg_id,
                        out,
                    )?;
                } else {
                    let rep_hyg_id = *next_hyg_id;
                    *next_hyg_id += 1;
                    let mut iter_hyg = hygiene_map.clone();
                    for b in &rep_bindings {
                        iter_hyg.insert(b.clone(), format!("isr_hyg_{}_{}", rep_hyg_id, b));
                    }
                    substitute_tokens(
                        file,
                        group_body,
                        &item_map,
                        None,
                        &[],
                        &iter_hyg,
                        call_span,
                        next_col,
                        next_hyg_id,
                        out,
                    )?;
                }
            }
            i = after_star;
            continue;
        }

        // Single parameter substitution: $name (caller tokens are emitted verbatim,
        // preserving caller hygiene context).
        if matches!(body[i].kind, TokenKind::Dollar) && i + 1 < body.len() {
            if let TokenKind::Ident(pname) = &body[i + 1].kind {
                if let Some(repl) = fixed_map.get(pname.as_str()) {
                    for tok in *repl {
                        out.push(Token {
                            kind: tok.kind.clone(),
                            span: fresh_span(call_span, next_col),
                        });
                    }
                    i += 2;
                    continue;
                }
            }
        }

        // Literal macro-body token: apply hygienic renaming to local bindings
        // (including `{...}` interpolations inside f-strings).
        let kind = match &body[i].kind {
            TokenKind::Ident(name) if !is_non_variable_ident_position(body, i) => {
                if let Some(renamed) = hygiene_map.get(name) {
                    TokenKind::Ident(renamed.clone())
                } else {
                    body[i].kind.clone()
                }
            }
            TokenKind::FStr(raw) if !hygiene_map.is_empty() && raw.contains('{') => {
                TokenKind::FStr(rewrite_fstr_hygiene(raw, hygiene_map))
            }
            _ => body[i].kind.clone(),
        };

        out.push(Token {
            kind,
            span: fresh_span(call_span, next_col),
        });
        i += 1;
    }
    Ok(())
}

fn rewrite_fstr_hygiene(raw: &str, hygiene_map: &HashMap<String, String>) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push_str("{{");
                i += 2;
                continue;
            }
            // Find matching '}'
            let expr_start = i + 1;
            let mut j = expr_start;
            let mut depth = 1usize;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let expr_str = &raw[expr_start..j - 1];
                out.push('{');
                out.push_str(&rewrite_expr_text_hygiene(expr_str, hygiene_map));
                out.push('}');
                i = j;
                continue;
            }
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push_str("}}");
            i += 2;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn rewrite_expr_text_hygiene(expr: &str, hygiene_map: &HashMap<String, String>) -> String {
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    let mut prev_non_ws: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            // Preserve string literals inside interpolation verbatim.
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&expr[start..i]);
            prev_non_ws = Some(b'"');
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &expr[start..i];
            if prev_non_ws != Some(b'.') {
                if let Some(renamed) = hygiene_map.get(ident) {
                    out.push_str(renamed);
                } else {
                    out.push_str(ident);
                }
            } else {
                out.push_str(ident);
            }
            prev_non_ws = Some(b'a');
            continue;
        }
        let ch = expr[i..].chars().next().unwrap();
        out.push(ch);
        if !ch.is_whitespace() {
            prev_non_ws = Some(b);
        }
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    #[test]
    fn expands_fixed_and_item_generating_macros() {
        let src = r#"mod m_test
macro make_adder!($fn_name, $delta) {
    fn $fn_name(x: i64) -> i64 {
        return x + $delta
    }
}
macro dbl!($e) {
    (($e) + ($e))
}
make_adder!(add5, 5)
fn main() {
    let y = dbl!(add5(3))
}
"#;
        let toks = tokenize("m_test.isr", src).expect("lex");
        let expanded = expand_macros("m_test.isr", &toks).expect("expand");
        let module = parse_module("m_test.isr", &expanded).expect("parse");
        assert!(module.functions.iter().any(|f| f.name == "add5"));
        assert!(module.functions.iter().any(|f| f.name == "main"));
    }

    #[test]
    fn expands_variadic_repetition_macros() {
        let src = r#"mod m_var
macro sum_all!($($x),*) {
    (0 $(+ $x)*)
}
macro make_vec!($($x),*) {
    [ $($x),* ]
}
fn main() {
    let s = sum_all!(1, 2, 3, 4)
    let v: vec[i64] = make_vec!(10, 20, 30)
}
"#;
        let toks = tokenize("m_var.isr", src).expect("lex");
        let expanded = expand_macros("m_var.isr", &toks).expect("expand");
        let module = parse_module("m_var.isr", &expanded).expect("parse");
        assert_eq!(module.functions.len(), 1);
    }

    #[test]
    fn rejects_recursive_macro_depth_and_arity_mismatch() {
        let rec_src = r#"mod m_rec
macro loop_m!($x) {
    loop_m!($x)
}
fn main() {
    let _a = loop_m!(1)
}
"#;
        let toks = tokenize("m_rec.isr", rec_src).expect("lex");
        let err = expand_macros("m_rec.isr", &toks).unwrap_err();
        assert!(err.iter().any(|d| d.code == "E105_MACRO_DEPTH"));

        let arity_src = r#"mod m_arity
macro pair!($a, $b) { ($a + $b) }
fn main() {
    let _x = pair!(1)
}
"#;
        let toks2 = tokenize("m_arity.isr", arity_src).expect("lex");
        let err2 = expand_macros("m_arity.isr", &toks2).unwrap_err();
        assert!(err2
            .iter()
            .any(|d| d.code == "E105_MACRO_ERROR" && d.message.contains("expects 2")));
    }

    #[test]
    fn exports_pub_macros_with_private_helpers_and_hides_private_macros() {
        let lib_src = r#"mod macro_lib
macro inc_one!($x) { (($x) + 1) }
pub macro inc_twice!($x) { inc_one!(inc_one!($x)) }
"#;
        let lib_toks = tokenize("macro_lib.isr", lib_src).expect("lex lib");
        let (_, exported) =
            expand_macros_with_imports("macro_lib.isr", &lib_toks, &[]).expect("expand lib");
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].name, "inc_twice");
        assert!(exported[0].is_pub);
        assert_eq!(exported[0].helpers.len(), 1);
        assert_eq!(exported[0].helpers[0].name, "inc_one");

        let user_src = r#"mod app
fn main() {
    let a = inc_twice!(40)
}
"#;
        let user_toks = tokenize("app.isr", user_src).expect("lex app");
        let (expanded, _) =
            expand_macros_with_imports("app.isr", &user_toks, &exported).expect("expand app");
        let module = parse_module("app.isr", &expanded).expect("parse app");
        assert_eq!(module.functions.len(), 1);
    }

    #[test]
    fn hygienic_renaming_prevents_variable_capture_and_preserves_fields() {
        let src = r#"mod hyg_unit
pub macro swap!($a, $b) {
    let tmp = $a
    $a = $b
    $b = tmp
}
fn main() {
    let mut tmp = 10
    let mut y = 20
    swap!(tmp, y)
}
"#;
        let toks = tokenize("hyg_unit.isr", src).expect("lex");
        let expanded = expand_macros("hyg_unit.isr", &toks).expect("expand");
        let idents: Vec<&str> = expanded
            .iter()
            .filter_map(|t| match &t.kind {
                TokenKind::Ident(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        // Macro's internal `tmp` was renamed to `isr_hyg_1_tmp`, while caller's `tmp` remains `tmp`.
        assert!(idents.contains(&"isr_hyg_1_tmp"));
        assert!(idents.iter().filter(|&&s| s == "tmp").count() >= 3);
        let module = parse_module("hyg_unit.isr", &expanded).expect("parse");
        assert_eq!(module.functions.len(), 1);
    }
}
