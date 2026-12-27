use crate::ast::Span;
use crate::diag::Diagnostic;
use crate::lexer::{Token, TokenKind};
use std::borrow::Cow;
use std::collections::HashMap;

const MAX_MACRO_DEPTH: usize = 64;

#[derive(Debug, Clone)]
struct MacroDef {
    name: String,
    fixed_params: Vec<String>,
    variadic_param: Option<String>,
    body: Vec<Token>,
    span: Span,
}

/// Expands user-defined declarative macros (`macro name!($a, $b) { ... }` and
/// variadic `macro name!($($x),*) { ... }`) over the token stream before parsing.
///
/// Fast-path: returns `Cow::Borrowed(tokens)` with zero allocations when no
/// `macro <ident>!(...)` definitions exist in the token stream.
pub fn expand_macros<'a>(
    file: &str,
    tokens: &'a [Token],
) -> Result<Cow<'a, [Token]>, Vec<Diagnostic>> {
    if !has_macro_def(tokens) {
        return Ok(Cow::Borrowed(tokens));
    }

    let mut defs: HashMap<String, MacroDef> = HashMap::new();
    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut stripped: Vec<Token> = Vec::with_capacity(tokens.len());

    // Pass 1: extract top-level `macro name!(params) { body }` definitions.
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
            TokenKind::Ident(kw) if brace_depth == 0 && kw == "macro" && is_macro_def_at(tokens, i) => {
                match parse_macro_def(file, tokens, i) {
                    Ok((def, next_i)) => {
                        if defs.contains_key(&def.name) {
                            diags.push(Diagnostic::new(
                                "E105_MACRO_ERROR",
                                file,
                                def.span.line,
                                def.span.col,
                                format!("duplicate macro definition '{}!'", def.name),
                            ));
                        } else {
                            defs.insert(def.name.clone(), def);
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

    // Pass 2: expand macro invocations recursively up to MAX_MACRO_DEPTH.
    let mut next_col = 100_000usize;
    let expanded = expand_stream(file, &stripped, &defs, 0, &mut next_col, &mut diags);
    if !diags.is_empty() {
        return Err(diags);
    }

    Ok(Cow::Owned(expanded))
}

fn has_macro_def(tokens: &[Token]) -> bool {
    let mut i = 0;
    while i + 3 < tokens.len() {
        if is_macro_def_at(tokens, i) {
            return true;
        }
        i += 1;
    }
    false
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
) -> Result<(MacroDef, usize), (Diagnostic, usize)> {
    let span = tokens[start].span;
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
            fixed_params,
            variadic_param,
            body,
            span,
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
                                .map(|arg| expand_stream(file, &arg, defs, depth + 1, next_col, diags))
                                .collect();
                            match instantiate_macro(file, def, &expanded_args, call_span, next_col) {
                                Ok(inst) => {
                                    let re_expanded =
                                        expand_stream(file, &inst, defs, depth + 1, next_col, diags);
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

fn instantiate_macro(
    file: &str,
    def: &MacroDef,
    args: &[Vec<Token>],
    call_span: Span,
    next_col: &mut usize,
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

    let mut out = Vec::with_capacity(def.body.len() * 2);
    substitute_tokens(
        file,
        &def.body,
        &fixed_map,
        def.variadic_param.as_deref(),
        var_args,
        call_span,
        next_col,
        &mut out,
    )?;
    Ok(out)
}

fn fresh_span(call_span: Span, next_col: &mut usize) -> Span {
    *next_col += 1;
    Span { line: call_span.line, col: *next_col, file_id: call_span.file_id }
}

fn substitute_tokens(
    file: &str,
    body: &[Token],
    fixed_map: &HashMap<&str, &[Token]>,
    var_name: Option<&str>,
    var_args: &[Vec<Token>],
    call_span: Span,
    next_col: &mut usize,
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
            let (sep_tok, after_star) = if j < body.len() && matches!(body[j].kind, TokenKind::Star) {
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
                substitute_tokens(file, group_body, &item_map, None, &[], call_span, next_col, out)?;
            }
            i = after_star;
            continue;
        }

        // Single parameter substitution: $name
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

        out.push(Token {
            kind: body[i].kind.clone(),
            span: fresh_span(call_span, next_col),
        });
        i += 1;
    }
    Ok(())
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
        assert!(err2.iter().any(|d| d.code == "E105_MACRO_ERROR" && d.message.contains("expects 2")));
    }
}
