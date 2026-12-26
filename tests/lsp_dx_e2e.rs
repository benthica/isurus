use std::io::Write;
use std::process::{Command, Stdio};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn frame(body: &str) -> String {
    format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
}

fn parse_lsp_frames(raw: &str) -> Vec<String> {
    let mut frames = Vec::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let Some(hdr_end) = rest.find("\r\n\r\n") else {
            break;
        };
        let header = &rest[..hdr_end];
        let mut content_len: Option<usize> = None;
        for line in header.lines() {
            let trimmed = line.trim();
            if trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case("content-length:") {
                content_len = trimmed[15..].trim().parse::<usize>().ok();
            }
        }
        let Some(len) = content_len else {
            break;
        };
        let body_start = hdr_end + 4;
        if rest.len() < body_start + len {
            break;
        }
        frames.push(rest[body_start..body_start + len].to_string());
        rest = &rest[body_start + len..];
    }
    frames
}

fn find_response<'a>(frames: &'a [String], id: u64) -> &'a str {
    let needle = format!("\"id\":{}", id);
    frames
        .iter()
        .find(|f| f.contains(&needle))
        .map(|s| s.as_str())
        .unwrap_or_else(|| panic!("missing response for id={}: {:?}", id, frames))
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

#[test]
fn lsp_dx_e2e_full_lifecycle() {
    let uri = "file:///dx_demo.isr";
    let src = [
        "mod dx",
        "pub struct Point {",
        "    x: i64,",
        "    y: i64,",
        "}",
        "pub enum Status {",
        "    Ready,",
        "    Failed(i64),",
        "}",
        "pub fn checked_add(a: i64, b: i64) -> i64",
        "    uses [IO]",
        "    pre a >= 0",
        "    post(r) => r >= a",
        "{",
        "    return a + b",
        "}",
        "pub fn main(p: Point, st: Status) -> i64 uses [IO] {",
        "    let res_val: i64 = checked_add(p.x, 1)",
        "    return res_val",
        "}",
        "",
    ]
    .join("\n");

    let mut child = Command::new(isurus_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isurus lsp");

    let payload = format!(
        "{}{}{}{}{}{}{}{}{}{}{}{}",
        // 1. initialize
        frame(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
        // didOpen
        frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"isurus","version":1,"text":"{}"}}}}}}"#,
            uri,
            json_escape_str(&src)
        )),
        // 2. hover at call site of `checked_add` (line 17, char 25)
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":17,"character":25}}}}}}"#,
            uri
        )),
        // 3. hover on `Status` enum (line 5, char 10)
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":5,"character":10}}}}}}"#,
            uri
        )),
        // 4. definition of `checked_add` from call site (line 17, char 25) -> line 9
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":17,"character":25}}}}}}"#,
            uri
        )),
        // 5. definition of `Point` from param annotation (line 16, char 16) -> line 1
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":16,"character":16}}}}}}"#,
            uri
        )),
        // 6. definition of `Status` from param annotation (line 16, char 27) -> line 5
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"textDocument/definition","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":16,"character":27}}}}}}"#,
            uri
        )),
        // 7. documentSymbol
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"textDocument/documentSymbol","params":{{"textDocument":{{"uri":"{}"}}}}}}"#,
            uri
        )),
        // 8. completion (general, empty prefix on line 19)
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"textDocument/completion","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":19,"character":0}}}}}}"#,
            uri
        )),
        // 9. completion (type context after `: ` on line 17, char 16)
        frame(&format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"textDocument/completion","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":17,"character":16}}}}}}"#,
            uri
        )),
        // 10. shutdown
        frame(r#"{"jsonrpc":"2.0","id":10,"method":"shutdown","params":null}"#),
        // exit
        frame(r#"{"jsonrpc":"2.0","method":"exit","params":null}"#),
    );

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .expect("write LSP payload");
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait isurus lsp");
    assert!(
        output.status.success(),
        "isurus lsp exited non-zero: {:?}",
        output.status
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let frames = parse_lsp_frames(&stdout);

    // 1. initialize capabilities
    let init = find_response(&frames, 1);
    for cap in [
        r#""hoverProvider":true"#,
        r#""definitionProvider":true"#,
        r#""documentSymbolProvider":true"#,
        r#""completionProvider":"#,
        r#""documentFormattingProvider":true"#,
        r#""inlayHintProvider":true"#,
    ] {
        assert!(init.contains(cap), "missing {} in init: {}", cap, init);
    }

    // didOpen publishDiagnostics notification
    let diag = frames
        .iter()
        .find(|f| f.contains("textDocument/publishDiagnostics"))
        .expect("missing publishDiagnostics");
    assert!(diag.contains(&format!("\"uri\":\"{}\"", uri)), "{}", diag);

    // 2. hover on `checked_add` call site verifies signature, capabilities, and pre/post contracts
    let hover_fn = find_response(&frames, 2);
    assert!(hover_fn.contains("fn checked_add (uses [IO])"), "{}", hover_fn);
    assert!(hover_fn.contains("1 pre, 1 post"), "{}", hover_fn);
    assert!(
        hover_fn.contains("fn checked_add(a: i64, b: i64) -> i64 uses [IO]"),
        "{}",
        hover_fn
    );
    assert!(hover_fn.contains("`pre`: `"), "{}", hover_fn);
    assert!(hover_fn.contains("a >= 0"), "{}", hover_fn);
    assert!(hover_fn.contains("`post(r)`: `"), "{}", hover_fn);
    assert!(hover_fn.contains("r >= a"), "{}", hover_fn);

    // 3. hover on `Status` enum shows payload variant
    let hover_enum = find_response(&frames, 3);
    assert!(
        hover_enum.contains("enum Status { Ready, Failed(i64) }"),
        "{}",
        hover_enum
    );

    // 4. definition of `checked_add` -> line 9
    let def_fn = find_response(&frames, 4);
    assert!(def_fn.contains("\"line\":9"), "def_fn: {}", def_fn);

    // 5. definition of `Point` -> line 1
    let def_struct = find_response(&frames, 5);
    assert!(def_struct.contains("\"line\":1"), "def_struct: {}", def_struct);

    // 6. definition of `Status` -> line 5
    let def_enum = find_response(&frames, 6);
    assert!(def_enum.contains("\"line\":5"), "def_enum: {}", def_enum);

    // 7. documentSymbol lists Point, Status, checked_add, main with accurate lines
    let syms = find_response(&frames, 7);
    assert!(
        syms.contains(r#""name":"Point","kind":23"#) && syms.contains("\"line\":1"),
        "syms: {}",
        syms
    );
    assert!(
        syms.contains(r#""name":"Status","kind":10"#) && syms.contains("\"line\":5"),
        "syms: {}",
        syms
    );
    assert!(
        syms.contains(r#""name":"checked_add","kind":12"#) && syms.contains("\"line\":9"),
        "syms: {}",
        syms
    );
    assert!(
        syms.contains(r#""name":"main","kind":12"#) && syms.contains("\"line\":16"),
        "syms: {}",
        syms
    );

    // 8. general completion: keywords, built-in types, and declared symbols with full signature
    let comp = find_response(&frames, 8);
    for kw in ["fn", "struct", "enum", "match", "trait", "impl"] {
        assert!(
            comp.contains(&format!(r#""label":"{}","kind":14"#, kw)),
            "missing keyword {} in comp: {}",
            kw,
            comp
        );
    }
    for ty in ["i64", "u64", "str", "bool", "vec", "map", "opt", "res"] {
        assert!(
            comp.contains(&format!(r#""label":"{}","kind":25"#, ty)),
            "missing type {} in comp: {}",
            ty,
            comp
        );
    }
    assert!(
        comp.contains(r#""label":"checked_add","kind":3,"detail":"pub fn checked_add(a: i64, b: i64) -> i64 uses [IO]""#),
        "missing rich fn completion: {}",
        comp
    );
    assert!(
        comp.contains(r#""label":"Point","kind":22"#),
        "missing struct completion: {}",
        comp
    );
    assert!(
        comp.contains(r#""label":"Status","kind":13"#),
        "missing enum completion: {}",
        comp
    );

    // 9. type-context completion after `: ` omits statement keywords, keeps types/decls
    let comp_ty = find_response(&frames, 9);
    assert!(
        comp_ty.contains(r#""label":"i64","kind":25"#),
        "comp_ty: {}",
        comp_ty
    );
    assert!(
        comp_ty.contains(r#""label":"Point","kind":22"#),
        "comp_ty: {}",
        comp_ty
    );
    assert!(
        !comp_ty.contains(r#""label":"return","kind":14"#),
        "type context should omit statement keyword `return`: {}",
        comp_ty
    );

    // 10. shutdown returns null result
    let shutdown = find_response(&frames, 10);
    assert!(shutdown.contains(r#""result":null"#), "{}", shutdown);
}
