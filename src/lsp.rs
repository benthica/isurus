use crate::checker;
use crate::diag::json_escape;
use crate::fmt;
use crate::lexer;
use crate::parser;
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

fn read_lsp_message<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_len = rest.trim().parse::<usize>().ok();
        }
    }
    let Some(len) = content_len else {
        return Ok(None);
    };
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(String::from_utf8_lossy(&buf).to_string()))
}

fn write_lsp_message<W: Write>(writer: &mut W, body: &str) -> io::Result<()> {
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    writer.flush()
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        } else if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
            }
        } else {
            out.push(c);
        }
    }
    None
}

fn extract_json_id(json: &str) -> Option<String> {
    let pat = "\"id\"";
    let idx = json.find(pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with('"') {
        let end = after[1..].find('"')?;
        Some(format!("\"{}\"", &after[1..1 + end]))
    } else {
        let num: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        if num.is_empty() {
            None
        } else {
            Some(num)
        }
    }
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

fn publish_diagnostics<W: Write>(writer: &mut W, uri: &str, text: &str) -> io::Result<()> {
    let mut lsp_diags = Vec::new();
    match lexer::tokenize(uri, text).and_then(|t| parser::parse_module(uri, &t)) {
        Ok(m) => {
            let res = checker::check_module(uri, &m);
            for d in res.diags {
                let line = d.line.saturating_sub(1);
                let col = d.col.saturating_sub(1);
                lsp_diags.push(format!(
                    "{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"severity\":1,\"code\":\"{}\",\"source\":\"yant\",\"message\":\"{}\"}}",
                    line,
                    col,
                    line,
                    col + 1,
                    json_escape(&d.code),
                    json_escape(&d.message)
                ));
            }
        }
        Err(diags) => {
            for d in diags {
                let line = d.line.saturating_sub(1);
                let col = d.col.saturating_sub(1);
                lsp_diags.push(format!(
                    "{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"severity\":1,\"code\":\"{}\",\"source\":\"yant\",\"message\":\"{}\"}}",
                    line,
                    col,
                    line,
                    col + 1,
                    json_escape(&d.code),
                    json_escape(&d.message)
                ));
            }
        }
    }

    let notif = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[{}]}}}}",
        json_escape(uri),
        lsp_diags.join(",")
    );
    write_lsp_message(writer, &notif)
}

fn hover_info(uri: &str, text: &str, line_zero: usize) -> Option<String> {
    let tokens = lexer::tokenize(uri, text).ok()?;
    let module = parser::parse_module(uri, &tokens).ok()?;
    let target_line = line_zero + 1;
    for f in &module.functions {
        if f.span.line == target_line || (target_line >= f.span.line && target_line <= f.span.line + 2) {
            let caps = if f.uses.is_empty() {
                "pure".to_string()
            } else {
                format!("uses [{}]", f.uses.join(", "))
            };
            return Some(format!(
                "fn {} ({}) — {} pre, {} post",
                f.name,
                caps,
                f.pre.len(),
                f.post.len()
            ));
        }
    }
    None
}

fn word_at(text: &str, line_zero: usize, char_zero: usize) -> Option<String> {
    let line = text.lines().nth(line_zero)?;
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let idx = char_zero.min(bytes.len().saturating_sub(1));
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !is_id(bytes[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_id(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_id(bytes[end]) {
        end += 1;
    }
    Some(line[start..end].to_string())
}

fn definition_line_col(uri: &str, text: &str, line_zero: usize, char_zero: usize) -> Option<(usize, usize)> {
    let ident = word_at(text, line_zero, char_zero)?;
    let tokens = lexer::tokenize(uri, text).ok()?;
    let module = parser::parse_module(uri, &tokens).ok()?;
    for f in &module.functions {
        if f.name == ident {
            return Some((f.span.line.saturating_sub(1), f.span.col.saturating_sub(1)));
        }
    }
    for s in &module.structs {
        if s.name == ident {
            return Some((s.span.line.saturating_sub(1), s.span.col.saturating_sub(1)));
        }
    }
    for e in &module.enums {
        if e.name == ident {
            return Some((e.span.line.saturating_sub(1), e.span.col.saturating_sub(1)));
        }
    }
    None
}

pub fn run_lsp_server() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut docs: HashMap<String, String> = HashMap::new();

    while let Ok(Some(msg)) = read_lsp_message(&mut reader) {
        let method = extract_json_str(&msg, "method").unwrap_or_default();
        let id = extract_json_id(&msg);

        match method.as_str() {
            "initialize" => {
                if let Some(id_str) = id {
                    let resp = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1,\"hoverProvider\":true,\"definitionProvider\":true,\"documentFormattingProvider\":true}},\"serverInfo\":{{\"name\":\"yant-lsp\",\"version\":\"{}\"}}}}}}",
                        id_str,
                        env!("CARGO_PKG_VERSION")
                    );
                    let _ = write_lsp_message(&mut writer, &resp);
                }
            }
            "textDocument/didOpen" | "textDocument/didChange" => {
                if let (Some(uri), Some(text)) =
                    (extract_json_str(&msg, "uri"), extract_json_str(&msg, "text"))
                {
                    docs.insert(uri.clone(), text.clone());
                    let _ = publish_diagnostics(&mut writer, &uri, &text);
                }
            }
            "textDocument/hover" => {
                if let Some(id_str) = id {
                    let uri = extract_json_str(&msg, "uri").unwrap_or_default();
                    let line = extract_json_u64(&msg, "line").unwrap_or(0) as usize;
                    let text = docs.get(&uri).cloned().unwrap_or_default();
                    let resp = if let Some(info) = hover_info(&uri, &text, line) {
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"contents\":{{\"kind\":\"markdown\",\"value\":\"{}\"}}}}}}",
                            id_str,
                            json_escape(&info)
                        )
                    } else {
                        format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", id_str)
                    };
                    let _ = write_lsp_message(&mut writer, &resp);
                }
            }
            "textDocument/definition" => {
                if let Some(id_str) = id {
                    let uri = extract_json_str(&msg, "uri").unwrap_or_default();
                    let line = extract_json_u64(&msg, "line").unwrap_or(0) as usize;
                    let character = extract_json_u64(&msg, "character").unwrap_or(0) as usize;
                    let text = docs.get(&uri).cloned().unwrap_or_default();
                    let resp = if let Some((dl, dc)) = definition_line_col(&uri, &text, line, character) {
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"uri\":\"{}\",\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}}}}}",
                            id_str,
                            json_escape(&uri),
                            dl,
                            dc,
                            dl,
                            dc + 1
                        )
                    } else {
                        format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", id_str)
                    };
                    let _ = write_lsp_message(&mut writer, &resp);
                }
            }
            "textDocument/formatting" => {
                if let Some(id_str) = id {
                    let uri = extract_json_str(&msg, "uri").unwrap_or_default();
                    let text = docs.get(&uri).cloned().unwrap_or_default();
                    let formatted = lexer::tokenize(&uri, &text)
                        .ok()
                        .and_then(|toks| parser::parse_module(&uri, &toks).ok())
                        .map(|m| fmt::format_module(&m));
                    let resp = if let Some(new_text) = formatted {
                        let end_line = text.lines().count();
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":[{{\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":{},\"character\":0}}}},\"newText\":\"{}\"}}]}}",
                            id_str,
                            end_line,
                            json_escape(&new_text)
                        )
                    } else {
                        format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":[]}}", id_str)
                    };
                    let _ = write_lsp_message(&mut writer, &resp);
                }
            }
            "shutdown" => {
                if let Some(id_str) = id {
                    let resp = format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", id_str);
                    let _ = write_lsp_message(&mut writer, &resp);
                }
            }
            "exit" => break,
            _ => {}
        }
    }
}
