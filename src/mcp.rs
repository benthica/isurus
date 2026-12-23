use crate::tester;
use crate::audit;
use crate::checker;
use crate::codegen_c;
use crate::diag::{format_json_report, json_escape, Diagnostic};
use crate::fmt;
use crate::fuzz;
use crate::lexer;
use crate::parser;
use crate::policy;
use crate::prove;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process::Command;

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonVal::Num(n) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }

    fn to_json_raw(&self) -> String {
        match self {
            JsonVal::Null => "null".to_string(),
            JsonVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            JsonVal::Num(n) => {
                if n.fract() == 0.0 {
                    format!("{}", *n as i64)
                } else {
                    format!("{}", n)
                }
            }
            JsonVal::Str(s) => format!("\"{}\"", json_escape(s)),
            JsonVal::Arr(items) => {
                let parts: Vec<String> = items.iter().map(|v| v.to_json_raw()).collect();
                format!("[{}]", parts.join(","))
            }
            JsonVal::Obj(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("\"{}\":{}", json_escape(k), v.to_json_raw()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }
}

struct JsonParser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        if self.pos >= self.chars.len() {
            return Err("unexpected EOF".to_string());
        }
        match self.chars[self.pos] {
            '{' => self.parse_obj(),
            '[' => self.parse_arr(),
            '"' => self.parse_str().map(JsonVal::Str),
            't' => self.expect_lit("true", JsonVal::Bool(true)),
            'f' => self.expect_lit("false", JsonVal::Bool(false)),
            'n' => self.expect_lit("null", JsonVal::Null),
            '-' | '0'..='9' => self.parse_num(),
            c => Err(format!("unexpected char '{}'", c)),
        }
    }

    fn expect_lit(&mut self, lit: &str, val: JsonVal) -> Result<JsonVal, String> {
        for ch in lit.chars() {
            if self.pos >= self.chars.len() || self.chars[self.pos] != ch {
                return Err(format!("expected '{}'", lit));
            }
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.chars[self.pos] == '-' {
            self.pos += 1;
        }
        while self.pos < self.chars.len()
            && (self.chars[self.pos].is_ascii_digit()
                || matches!(self.chars[self.pos], '.' | 'e' | 'E' | '+' | '-'))
        {
            self.pos += 1;
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<f64>()
            .map(JsonVal::Num)
            .map_err(|_| format!("invalid number '{}'", s))
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.chars[self.pos] != '"' {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.chars.len() {
            let c = self.chars[self.pos];
            self.pos += 1;
            if c == '"' {
                return Ok(out);
            }
            if c == '\\' {
                if self.pos >= self.chars.len() {
                    return Err("unterminated escape".to_string());
                }
                let esc = self.chars[self.pos];
                self.pos += 1;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'u' => {
                        if self.pos + 4 > self.chars.len() {
                            return Err("invalid \\u escape".to_string());
                        }
                        let hex: String = self.chars[self.pos..self.pos + 4].iter().collect();
                        self.pos += 4;
                        let code = u32::from_str_radix(&hex, 16)
                            .map_err(|_| "invalid hex in \\u".to_string())?;
                        if let Some(uc) = char::from_u32(code) {
                            out.push(uc);
                        }
                    }
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.pos < self.chars.len() && self.chars[self.pos] == ']' {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            if self.pos < self.chars.len() && self.chars[self.pos] == ',' {
                self.pos += 1;
            } else if self.pos < self.chars.len() && self.chars[self.pos] == ']' {
                self.pos += 1;
                return Ok(JsonVal::Arr(items));
            } else {
                return Err("expected ',' or ']'".to_string());
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.pos < self.chars.len() && self.chars[self.pos] == '}' {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            if self.pos >= self.chars.len() || self.chars[self.pos] != ':' {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let val = self.parse_val()?;
            map.insert(key, val);
            self.skip_ws();
            if self.pos < self.chars.len() && self.chars[self.pos] == ',' {
                self.pos += 1;
            } else if self.pos < self.chars.len() && self.chars[self.pos] == '}' {
                self.pos += 1;
                return Ok(JsonVal::Obj(map));
            } else {
                return Err("expected ',' or '}'".to_string());
            }
        }
    }
}

fn parse_json(s: &str) -> Result<JsonVal, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut p = JsonParser { chars: &chars, pos: 0 };
    p.parse_val()
}

fn resolve_source(args: &JsonVal) -> Result<(String, String), String> {
    if let Some(code) = args.get("code").and_then(|v| v.as_str()) {
        let name = args
            .get("filename")
            .and_then(|v| v.as_str())
            .unwrap_or("<inline.isr>")
            .to_string();
        return Ok((name, code.to_string()));
    }
    if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
        let src = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {}", path, e))?;
        return Ok((path.to_string(), src));
    }
    Err("missing required argument: provide either 'code' or 'path'".to_string())
}

fn check_src_with_policy(
    file: &str,
    src: &str,
    pol: &policy::CapabilityPolicy,
) -> Result<(crate::ast::Module, checker::TypeInfo), Vec<Diagnostic>> {
    let tokens = lexer::tokenize(file, src)?;
    let module = parser::parse_module(file, &tokens)?;
    let mut res = checker::check_module(file, &module);
    let mut pol_diags = policy::check_policy(file, &module, pol);
    res.diags.append(&mut pol_diags);
    if res.diags.is_empty() {
        Ok((module, res.type_info))
    } else {
        Err(res.diags)
    }
}

fn tool_result(text: &str, is_error: bool) -> String {
    format!(
        "{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"isError\":{}}}",
        json_escape(text),
        is_error
    )
}

fn handle_tool_call(name: &str, args: &JsonVal) -> String {
    if name == "isurus_audit_diff" {
        let old_code = args.get("old_code").and_then(|v| v.as_str());
        let new_code = args.get("new_code").and_then(|v| v.as_str());
        let (Some(oc), Some(nc)) = (old_code, new_code) else {
            return tool_result("missing 'old_code' or 'new_code'", true);
        };
        let old_toks = match lexer::tokenize("<old.isr>", oc) {
            Ok(t) => t,
            Err(d) => return tool_result(&format_json_report(&d), true),
        };
        let old_mod = match parser::parse_module("<old.isr>", &old_toks) {
            Ok(m) => m,
            Err(d) => return tool_result(&format_json_report(&d), true),
        };
        let new_toks = match lexer::tokenize("<new.isr>", nc) {
            Ok(t) => t,
            Err(d) => return tool_result(&format_json_report(&d), true),
        };
        let new_mod = match parser::parse_module("<new.isr>", &new_toks) {
            Ok(m) => m,
            Err(d) => return tool_result(&format_json_report(&d), true),
        };
        let diff = audit::diff_modules(&old_mod, &new_mod);
        return tool_result(&audit::render_diff_json(&diff), false);
    }

    if name == "isurus_replay" {
        let trace_path = args.get("trace_path").and_then(|v| v.as_str());
        let file_path = args.get("file_path").and_then(|v| v.as_str());
        let (Some(tp), Some(fp)) = (trace_path, file_path) else {
            return tool_result("missing 'trace_path' or 'file_path'", true);
        };
        let exe = match env::current_exe() {
            Ok(p) => p,
            Err(e) => return tool_result(&format!("failed to locate isurus binary: {}", e), true),
        };
        match Command::new(&exe).args(["replay", tp, fp]).output() {
            Ok(out) => {
                let code = out.status.code().unwrap_or(-1);
                let ok = out.status.success();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let payload = format!(
                    "{{\"ok\":{},\"exit_code\":{},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                    ok,
                    code,
                    json_escape(&stdout),
                    json_escape(&stderr)
                );
                return tool_result(&payload, !ok);
            }
            Err(e) => return tool_result(&format!("failed to run isurus replay: {}", e), true),
        }
    }

    if name == "isurus_trace_diff" {
        let old_trace = args.get("old_trace").and_then(|v| v.as_str());
        let new_trace = args.get("new_trace").and_then(|v| v.as_str());
        let (Some(ot), Some(nt)) = (old_trace, new_trace) else {
            return tool_result("missing 'old_trace' or 'new_trace'", true);
        };
        let old_raw = match fs::read_to_string(ot) {
            Ok(s) => s,
            Err(e) => return tool_result(&format!("failed to read '{}': {}", ot, e), true),
        };
        let new_raw = match fs::read_to_string(nt) {
            Ok(s) => s,
            Err(e) => return tool_result(&format!("failed to read '{}': {}", nt, e), true),
        };
        let old_norm = old_raw.replace("\r\n", "\n");
        let new_norm = new_raw.replace("\r\n", "\n");
        let old_lines: Vec<&str> = old_norm.lines().collect();
        let new_lines: Vec<&str> = new_norm.lines().collect();
        let max_len = old_lines.len().max(new_lines.len());
        let mut diffs = Vec::new();
        for i in 0..max_len {
            let o = old_lines.get(i).copied().unwrap_or("");
            let n = new_lines.get(i).copied().unwrap_or("");
            if o != n {
                diffs.push(format!(
                    "{{\"index\":{},\"old\":\"{}\",\"new\":\"{}\"}}",
                    i,
                    json_escape(o),
                    json_escape(n)
                ));
            }
        }
        let identical = diffs.is_empty();
        let payload = format!(
            "{{\"identical\":{},\"old_events\":{},\"new_events\":{},\"diffs\":[{}]}}",
            identical,
            old_lines.len(),
            new_lines.len(),
            diffs.join(",")
        );
        return tool_result(&payload, false);
    }

    let (file, src) = match resolve_source(args) {
        Ok(v) => v,
        Err(e) => return tool_result(&e, true),
    };
    let pol = policy::CapabilityPolicy::from_csv(
        args.get("allow").and_then(|v| v.as_str()),
        args.get("deny").and_then(|v| v.as_str()),
    );

    match name {
        "isurus_check" => match check_src_with_policy(&file, &src, &pol) {
            Ok(_) => tool_result(&format_json_report(&[]), false),
            Err(diags) => tool_result(&format_json_report(&diags), true),
        },
        "isurus_audit" => match check_src_with_policy(&file, &src, &pol) {
            Ok((m, _)) => tool_result(&audit::render_audit(&m), false),
            Err(diags) => tool_result(&format_json_report(&diags), true),
        },
        "isurus_fmt" => {
            let tokens = match lexer::tokenize(&file, &src) {
                Ok(t) => t,
                Err(diags) => return tool_result(&format_json_report(&diags), true),
            };
            let module = match parser::parse_module(&file, &tokens) {
                Ok(m) => m,
                Err(diags) => return tool_result(&format_json_report(&diags), true),
            };
            let formatted = fmt::format_module(&module);
            tool_result(&formatted, false)
        }
        "isurus_fuzz" => {
            let iters = args
                .get("iters")
                .and_then(|v| v.as_u64())
                .unwrap_or(500) as usize;
            match check_src_with_policy(&file, &src, &pol) {
                Ok((m, ti)) => match fuzz::run_fuzz(&m, &ti, iters) {
                    Ok(report) => tool_result(&report.to_json(), !report.ok),
                    Err(e) => tool_result(&e, true),
                },
                Err(diags) => tool_result(&format_json_report(&diags), true),
            }
        }
        "isurus_test" => match check_src_with_policy(&file, &src, &pol) {
            Ok((m, ti)) => match tester::run_tests(&m, &ti) {
                Ok(report) => tool_result(&report.to_json(), !report.ok),
                Err(e) => tool_result(&e, true),
            },
            Err(diags) => tool_result(&format_json_report(&diags), true),
        },
        "isurus_emit_c" => match check_src_with_policy(&file, &src, &pol) {
            Ok((m, ti)) => tool_result(&codegen_c::emit_c(&m, &ti), false),
            Err(diags) => tool_result(&format_json_report(&diags), true),
        },
        "isurus_run" => match check_src_with_policy(&file, &src, &pol) {
            Ok((m, ti)) => {
                let c_code = codegen_c::emit_c(&m, &ti);
                let pid = std::process::id();
                let tmp_c = env::temp_dir().join(format!("isurus_mcp_{}.c", pid));
                let tmp_bin = crate::cc::exe_path(&env::temp_dir().join(format!("isurus_mcp_{}", pid)));
                if let Err(e) = fs::write(&tmp_c, &c_code) {
                    return tool_result(&format!("failed to write temp C: {}", e), true);
                }
                let compile = crate::cc::compile_c(&tmp_c, &tmp_bin, crate::cc::OptLevel::O2);
                let _ = fs::remove_file(&tmp_c);
                if let Err(err) = compile {
                    let _ = fs::remove_file(&tmp_bin);
                    return tool_result(&format!("C compile error:\n{}", err), true);
                }
                let run = Command::new(&tmp_bin).output();
                let _ = fs::remove_file(&tmp_bin);
                match run {
                    Ok(out) => {
                        let code = out.status.code().unwrap_or(-1);
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let payload = format!(
                            "{{\"exit_code\":{},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                            code,
                            json_escape(&stdout),
                            json_escape(&stderr)
                        );
                        tool_result(&payload, code != 0)
                    }
                    Err(e) => tool_result(&format!("failed to run binary: {}", e), true),
                }
            }
            Err(diags) => tool_result(&format_json_report(&diags), true),
        },
        "isurus_context_pack" => {
            let (file, src) = match resolve_source(args) {
                Ok(v) => v,
                Err(e) => return tool_result(&e, true),
            };
            let target = args.get("fn_name").and_then(|v| v.as_str());
            let toks = match lexer::tokenize(&file, &src) {
                Ok(t) => t,
                Err(d) => return tool_result(&format_json_report(&d), true),
            };
            let m = match parser::parse_module(&file, &toks) {
                Ok(m) => m,
                Err(d) => return tool_result(&format_json_report(&d), true),
            };
            tool_result(&audit::render_context_pack(&m, target), false)
        }
        "isurus_prove" => {
            let (file, src) = match resolve_source(args) {
                Ok(v) => v,
                Err(e) => return tool_result(&e, true),
            };
            let target = args.get("fn_name").and_then(|v| v.as_str());
            let emit_only = args
                .get("emit_smt2")
                .and_then(|v| match v {
                    JsonVal::Bool(b) => Some(*b),
                    _ => None,
                })
                .unwrap_or(false);
            let pol = policy::CapabilityPolicy::default();
            match check_src_with_policy(&file, &src, &pol) {
                Ok((m, _)) => {
                    let results = prove::prove_module(&m, target, emit_only);
                    if emit_only {
                        let smt: String = results.iter().map(|r| r.smt2.as_str()).collect();
                        tool_result(&smt, false)
                    } else {
                        let has_ce = results.iter().any(|r| r.status == "counterexample");
                        tool_result(&prove::render_prove_json(&results), has_ce)
                    }
                }
                Err(diags) => tool_result(&format_json_report(&diags), true),
            }
        }
        other => tool_result(&format!("unknown tool '{}'", other), true),
    }
}

fn tools_list_json() -> &'static str {
    concat!(
        r#"{"tools":["#,
        r#"{"name":"isurus_check","description":"Type-check, capability-check, and policy-check (--allow/--deny) Isurus code, returning structured AI JSON diagnostics.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string","description":"Comma-separated capability allowlist"},"deny":{"type":"string","description":"Comma-separated denied capabilities"}}}},"#,
        r#"{"name":"isurus_audit","description":"Generate the 10% human audit summary (capabilities, structs, enums, signatures, pre/post contracts).","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"}}}},"#,
        r#"{"name":"isurus_audit_diff","description":"Semantically diff two Isurus modules for capability escalations, removed contracts, and signature changes.","inputSchema":{"type":"object","properties":{"old_code":{"type":"string"},"new_code":{"type":"string"}},"required":["old_code","new_code"]}},"#,
        r#"{"name":"isurus_fuzz","description":"Auto-fuzz all pure contracted functions using pre/post contracts and return counterexamples.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"iters":{"type":"integer"}}}},"#,
        r#"{"name":"isurus_test","description":"Run built-in test_* unit tests in a Isurus module and return pass/fail JSON report.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string"},"deny":{"type":"string"}}}},"#,
        r#"{"name":"isurus_fmt","description":"Format Isurus source code into canonical form.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"}}}},"#,
        r#"{"name":"isurus_emit_c","description":"Transpile Isurus source code to ISO C99.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"}}}},"#,
        r#"{"name":"isurus_run","description":"Compile Isurus source code to a native binary and execute it.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string"},"deny":{"type":"string"}}}},"#,
        r#"{"name":"isurus_context_pack","description":"Pack minimal exact signatures, types, capabilities, and contracts for a target function to reduce AI token usage.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"fn_name":{"type":"string"}}}},"#,
        r#"{"name":"isurus_prove","description":"Formally prove pure pre/post contracts via SMT-LIB2 / Z3 or emit SMT-LIB2 proof obligations.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"fn_name":{"type":"string"},"emit_smt2":{"type":"boolean"}}}},"#,
        r#"{"name":"isurus_replay","description":"Deterministically replay a recorded .ytrace capability trace against a Isurus program offline.","inputSchema":{"type":"object","properties":{"trace_path":{"type":"string","description":"Path to the .ytrace recording file"},"file_path":{"type":"string","description":"Path to the .isr source file"}},"required":["trace_path","file_path"]}},"#,
        r#"{"name":"isurus_trace_diff","description":"Compare two .ytrace capability-boundary recordings line-by-line and return structured event diffs.","inputSchema":{"type":"object","properties":{"old_trace":{"type":"string","description":"Path to the baseline .ytrace file"},"new_trace":{"type":"string","description":"Path to the new .ytrace file"}},"required":["old_trace","new_trace"]}}"#,
        r#"]}"#
    )
}

pub fn run_mcp_server() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req = match parse_json(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32700,\"message\":\"{}\"}}}}\n",
                    json_escape(&e)
                );
                let _ = out.write_all(err_resp.as_bytes());
                let _ = out.flush();
                continue;
            }
        };

        let id = req.get("id");
        let method = req
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let Some(id_val) = id else {
            continue;
        };
        let id_raw = id_val.to_json_raw();

        let response = match method {
            "initialize" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"isurus-mcp\",\"version\":\"{}\"}}}}}}\n",
                id_raw,
                env!("CARGO_PKG_VERSION")
            ),
            "ping" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{}}}}\n",
                id_raw
            ),
            "tools/list" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}\n",
                id_raw,
                tools_list_json()
            ),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(JsonVal::Null);
                let tool_name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let tool_args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or(JsonVal::Obj(BTreeMap::new()));
                let res_json = handle_tool_call(tool_name, &tool_args);
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}\n",
                    id_raw, res_json
                )
            }
            _ => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"method not found: {}\"}}}}\n",
                id_raw,
                json_escape(method)
            ),
        };

        let _ = out.write_all(response.as_bytes());
        let _ = out.flush();
    }
}
