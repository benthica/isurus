use crate::ast::Span;
use crate::diag::Diagnostic;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Int(i64),
    UInt(u64),
    Float(String),
    Str(String),

    // Keywords
    Mod,
    Import,
    Pub,
    Struct,
    Enum,
    Fn,
    Uses,
    Pre,
    Post,
    Let,
    Mut,
    If,
    Else,
    While,
    For,
    In,
    Match,
    Scope,
    Spawn,
    Return,
    True,
    False,
    Some,
    None,
    Ok,
    Err,

    // Symbols
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Dot,
    Question, // ?
    Arrow,    // ->
    FatArrow, // =>
    Eq,       // =
    EqEq,     // ==
    Bang,     // !
    BangEq,   // !=
    Lt,       // <
    LtEq,     // <=
    Gt,       // >
    GtEq,     // >=
    AndAnd,   // &&
    OrOr,     // ||
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    Semi,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

fn hash_file_id(file: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in file.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

pub fn tokenize(file: &str, src: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    let file_id = hash_file_id(file);
    let chars: Vec<char> = src.chars().collect();
    let mut tokens = Vec::new();
    let mut diags = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let mut col = 1;

    while i < chars.len() {
        let ch = chars[i];

        if ch == ' ' || ch == '\t' || ch == '\r' {
            i += 1;
            col += 1;
            continue;
        }
        if ch == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }

        // Line comments
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        let span = Span { file_id, line, col };

        // String literal
        if ch == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\\' && i + 1 < chars.len() {
                    let next = chars[i + 1];
                    match next {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        other => s.push(other),
                    }
                    i += 2;
                    col += 2;
                    continue;
                }
                if c == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                s.push(c);
                i += 1;
            }
            if !closed {
                diags.push(Diagnostic::new(
                    "E101_LEX_ERROR",
                    file,
                    span.line,
                    span.col,
                    "unterminated string literal",
                ));
            } else {
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    span,
                });
            }
            continue;
        }

        // Integer literal
        if ch.is_ascii_digit() {
            let mut num_str = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                num_str.push(chars[i]);
                i += 1;
                col += 1;
            }
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                num_str.push('.');
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num_str.push(chars[i]);
                    i += 1;
                    col += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Float(num_str),
                    span,
                });
                continue;
            }
            match num_str.parse::<u64>() {
                Ok(n) if n <= i64::MAX as u64 => tokens.push(Token {
                    kind: TokenKind::Int(n as i64),
                    span,
                }),
                Ok(n) => tokens.push(Token {
                    kind: TokenKind::UInt(n),
                    span,
                }),
                Err(_) => diags.push(Diagnostic::new(
                    "E101_LEX_ERROR",
                    file,
                    span.line,
                    span.col,
                    format!("integer literal out of range: {}", num_str),
                )),
            }
            continue;
        }

        // Identifier / keyword
        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut ident = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                ident.push(chars[i]);
                i += 1;
                col += 1;
            }
            let kind = match ident.as_str() {
                "mod" => TokenKind::Mod,
                "import" => TokenKind::Import,
                "pub" => TokenKind::Pub,
                "struct" => TokenKind::Struct,
                "enum" => TokenKind::Enum,
                "fn" => TokenKind::Fn,
                "uses" => TokenKind::Uses,
                "pre" => TokenKind::Pre,
                "post" => TokenKind::Post,
                "let" => TokenKind::Let,
                "mut" => TokenKind::Mut,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "while" => TokenKind::While,
                "for" => TokenKind::For,
                "in" => TokenKind::In,
                "match" => TokenKind::Match,
                "scope" => TokenKind::Scope,
                "spawn" => TokenKind::Spawn,
                "return" => TokenKind::Return,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "Some" => TokenKind::Some,
                "None" => TokenKind::None,
                "Ok" => TokenKind::Ok,
                "Err" => TokenKind::Err,
                _ => TokenKind::Ident(ident),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        // Two-char operators
        if i + 1 < chars.len() {
            let pair = (ch, chars[i + 1]);
            let two = match pair {
                ('-', '>') => Some(TokenKind::Arrow),
                ('=', '>') => Some(TokenKind::FatArrow),
                ('=', '=') => Some(TokenKind::EqEq),
                ('!', '=') => Some(TokenKind::BangEq),
                ('<', '=') => Some(TokenKind::LtEq),
                ('>', '=') => Some(TokenKind::GtEq),
                ('&', '&') => Some(TokenKind::AndAnd),
                ('|', '|') => Some(TokenKind::OrOr),
                ('<', '<') => Some(TokenKind::Shl),
                ('>', '>') => Some(TokenKind::Shr),
                _ => None,
            };
            if let Some(kind) = two {
                tokens.push(Token { kind, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-char symbols
        let single = match ch {
            '(' => Some(TokenKind::LParen),
            ')' => Some(TokenKind::RParen),
            '{' => Some(TokenKind::LBrace),
            '}' => Some(TokenKind::RBrace),
            '[' => Some(TokenKind::LBracket),
            ']' => Some(TokenKind::RBracket),
            ',' => Some(TokenKind::Comma),
            ':' => Some(TokenKind::Colon),
            '.' => Some(TokenKind::Dot),
            '?' => Some(TokenKind::Question),
            '=' => Some(TokenKind::Eq),
            '!' => Some(TokenKind::Bang),
            '<' => Some(TokenKind::Lt),
            '>' => Some(TokenKind::Gt),
            '+' => Some(TokenKind::Plus),
            '-' => Some(TokenKind::Minus),
            '*' => Some(TokenKind::Star),
            '/' => Some(TokenKind::Slash),
            '%' => Some(TokenKind::Percent),
            '&' => Some(TokenKind::Amp),
            '|' => Some(TokenKind::Pipe),
            '^' => Some(TokenKind::Caret),
            '~' => Some(TokenKind::Tilde),
            ';' => Some(TokenKind::Semi),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(Token { kind, span });
            i += 1;
            col += 1;
            continue;
        }

        diags.push(Diagnostic::new(
            "E101_LEX_ERROR",
            file,
            span.line,
            span.col,
            format!("unexpected character '{}'", ch),
        ));
        i += 1;
        col += 1;
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span { file_id, line, col },
    });

    if diags.is_empty() {
        Ok(tokens)
    } else {
        Err(diags)
    }
}
