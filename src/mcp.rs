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
use crate::tester;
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
    let mut p = JsonParser {
        chars: &chars,
        pos: 0,
    };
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
        let src =
            fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {}", path, e))?;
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
    if let Some(res) = mcp_v31_tools::handle_v31_tool_call(name, args) {
        return res;
    }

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
            match fmt::format_source(&src, &module) {
                Ok(formatted) => tool_result(&formatted, false),
                Err(reason) => tool_result(&format!("not formatted: {}", reason), true),
            }
        }
        "isurus_fuzz" => {
            let iters = args.get("iters").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
            let seed = match args.get("seed") {
                Some(JsonVal::Num(n)) => fuzz::effective_seed(*n as u64),
                Some(JsonVal::Str(s)) => match fuzz::parse_seed_arg(s) {
                    Ok(seed) => seed,
                    Err(e) => return tool_result(&e, true),
                },
                _ => fuzz::DEFAULT_FUZZ_SEED,
            };
            match check_src_with_policy(&file, &src, &pol) {
                Ok((m, ti)) => match fuzz::run_fuzz_with_seed(&m, &ti, iters, seed) {
                    Ok(report) => tool_result(&report.to_json(), !report.ok),
                    Err(e) => tool_result(&e, true),
                },
                Err(diags) => tool_result(&format_json_report(&diags), true),
            }
        }
        "isurus_test" => {
            let seeds = args
                .get("seeds")
                .and_then(|v| v.as_u64())
                .unwrap_or(tester::DEFAULT_PROPERTY_SEEDS as u64) as usize;
            let seed = match args.get("seed") {
                Some(JsonVal::Num(n)) => fuzz::effective_seed(*n as u64),
                Some(JsonVal::Str(s)) => match fuzz::parse_seed_arg(s) {
                    Ok(seed) => seed,
                    Err(e) => return tool_result(&e, true),
                },
                _ => fuzz::DEFAULT_FUZZ_SEED,
            };
            match check_src_with_policy(&file, &src, &pol) {
                Ok((m, ti)) => match tester::run_tests_with_options(&m, &ti, seeds.max(1), seed) {
                    Ok(report) => tool_result(&report.to_json(), !report.ok),
                    Err(e) => tool_result(&e, true),
                },
                Err(diags) => tool_result(&format_json_report(&diags), true),
            }
        }
        "isurus_attest" => match check_src_with_policy(&file, &src, &pol) {
            Ok((m, _ti)) => {
                let att = crate::attest::build_attestation(&m, src.as_bytes());
                tool_result(&att.to_json(), false)
            }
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
                let tmp_bin =
                    crate::cc::exe_path(&env::temp_dir().join(format!("isurus_mcp_{}", pid)));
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

fn tools_list_json() -> String {
    let base = concat!(
        r#"{"tools":["#,
        r#"{"name":"isurus_check","description":"Type-check, capability-check, and policy-check (--allow/--deny) Isurus code, returning structured AI JSON diagnostics.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string","description":"Comma-separated capability allowlist"},"deny":{"type":"string","description":"Comma-separated denied capabilities"}}}},"#,
        r#"{"name":"isurus_audit","description":"Generate the 10% human audit summary (capabilities, structs, enums, signatures, pre/post contracts).","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"}}}},"#,
        r#"{"name":"isurus_audit_diff","description":"Semantically diff two Isurus modules for capability escalations, removed contracts, and signature changes.","inputSchema":{"type":"object","properties":{"old_code":{"type":"string"},"new_code":{"type":"string"}},"required":["old_code","new_code"]}},"#,
        r#"{"name":"isurus_fuzz","description":"Auto-fuzz all pure contracted functions using pre/post contracts and return counterexamples with shrunk inputs and an isr1_ replay seed.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"iters":{"type":"integer"},"seed":{"type":["integer","string"],"description":"u64 seed, 0x hex, or isr1_ replay token"}}}},"#,
        r#"{"name":"isurus_test","description":"Run built-in test_* unit tests and prop_* seeded property tests in a Isurus module and return pass/fail JSON report.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string"},"deny":{"type":"string"},"seeds":{"type":"integer","description":"Inputs per prop_* function (default 64)"},"seed":{"type":["integer","string"],"description":"u64 seed, 0x hex, or isr1_ replay token"}}}},"#,
        r#"{"name":"isurus_attest","description":"Build a deterministic unsigned isurus.attest/v1 JSON attestation (source SHA-256, capabilities, contracts, properties, secret boundaries).","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string"},"deny":{"type":"string"}}}},"#,
        r#"{"name":"isurus_fmt","description":"Format Isurus source code into canonical form.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"}}}},"#,
        r#"{"name":"isurus_emit_c","description":"Transpile Isurus source code to ISO C99.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"}}}},"#,
        r#"{"name":"isurus_run","description":"Compile Isurus source code to a native binary and execute it.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string"},"deny":{"type":"string"}}}},"#,
        r#"{"name":"isurus_context_pack","description":"Pack minimal exact signatures, types, capabilities, and contracts for a target function to reduce AI token usage.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"fn_name":{"type":"string"}}}},"#,
        r#"{"name":"isurus_prove","description":"Formally prove pure pre/post contracts via SMT-LIB2 / Z3 or emit SMT-LIB2 proof obligations.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"fn_name":{"type":"string"},"emit_smt2":{"type":"boolean"}}}},"#,
        r#"{"name":"isurus_replay","description":"Deterministically replay a recorded .ytrace capability trace against a Isurus program offline.","inputSchema":{"type":"object","properties":{"trace_path":{"type":"string","description":"Path to the .ytrace recording file"},"file_path":{"type":"string","description":"Path to the .isr source file"}},"required":["trace_path","file_path"]}},"#,
        r#"{"name":"isurus_trace_diff","description":"Compare two .ytrace capability-boundary recordings line-by-line and return structured event diffs.","inputSchema":{"type":"object","properties":{"old_trace":{"type":"string","description":"Path to the baseline .ytrace file"},"new_trace":{"type":"string","description":"Path to the new .ytrace file"}},"required":["old_trace","new_trace"]}},"#
    );
    format!("{}{}]}}", base, mcp_v31_tools::v31_tools_list_fragment())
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
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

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

mod mcp_v31_tools {
    use super::{resolve_source, tool_result, JsonVal};
    use crate::diag::json_escape;
    use std::collections::BTreeSet;

    /// JSON tool definitions to splice into `src/mcp.rs::tools_list_json()`.
    pub fn v31_tools_list_fragment() -> &'static str {
        concat!(
            r#"{"name":"isurus_bindgen_preview","description":"Preview FFI bindings (C99 header, Rust extern/wrapper, or Python ctypes) for public Isurus functions, structs, and enums without writing files.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"target":{"type":"string","description":"Target binding language: 'c', 'rust', or 'python' (default: 'c')"}}}},"#,
            r#"{"name":"isurus_audit_capabilities","description":"Audit declared vs inferred uses [...] capabilities, #[no_heap] eligibility, and allow/deny policy violations for an Isurus module.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"allow":{"type":"string","description":"Comma-separated capability allowlist"},"deny":{"type":"string","description":"Comma-separated denied capabilities"}}}},"#,
            r#"{"name":"isurus_wgsl_preview","description":"Preview WGSL compute shader codegen for eligible pure Isurus functions, mapping scalar and tensor types and flagging unsupported constructs.","inputSchema":{"type":"object","properties":{"code":{"type":"string"},"path":{"type":"string"},"fn_name":{"type":"string","description":"Optional target function name"},"workgroup_size":{"type":"integer","description":"Compute workgroup X size (default: 64)"}}}}"#
        )
    }

    /// Dispatch hook for `src/mcp.rs::handle_tool_call()`.
    /// Returns `Some(tool_result_json)` if `name` is a v3.1 tool, or `None` to fall through.
    pub fn handle_v31_tool_call(name: &str, args: &JsonVal) -> Option<String> {
        match name {
            "isurus_bindgen_preview" => Some(handle_bindgen_preview(args)),
            "isurus_audit_capabilities" => Some(handle_audit_capabilities(args)),
            "isurus_wgsl_preview" => Some(handle_wgsl_preview(args)),
            _ => None,
        }
    }

    // ---------------------------------------------------------------------------
    // Lightweight Isurus surface parser (zero-dep, standalone-compatible)
    // ---------------------------------------------------------------------------

    #[derive(Debug, Clone)]
    struct ParamSig {
        name: String,
        ty: String,
    }

    #[derive(Debug, Clone)]
    struct FnSig {
        is_pub: bool,
        no_heap: bool,
        name: String,
        params: Vec<ParamSig>,
        ret_ty: String,
        declared_uses: Vec<String>,
        body: String,
        line: usize,
    }

    #[derive(Debug, Clone)]
    struct StructSig {
        is_pub: bool,
        is_linear: bool,
        name: String,
        fields: Vec<(String, String)>,
    }

    #[derive(Debug, Clone)]
    struct EnumSig {
        is_pub: bool,
        name: String,
        variants: Vec<(String, Option<String>)>,
    }

    #[derive(Debug, Default)]
    struct ParsedModule {
        functions: Vec<FnSig>,
        structs: Vec<StructSig>,
        enums: Vec<EnumSig>,
    }

    fn parse_csv_set(opt: Option<&str>) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        if let Some(raw) = opt {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_string());
                }
            }
        }
        set
    }

    fn extract_block(src: &str, open_brace_idx: usize) -> (String, usize) {
        let bytes = src.as_bytes();
        let mut depth = 0usize;
        let mut i = open_brace_idx;
        let mut in_str = false;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return (src[open_brace_idx + 1..i].to_string(), i + 1);
                }
            }
            i += 1;
        }
        (src[open_brace_idx + 1..].to_string(), src.len())
    }

    fn parse_params(raw: &str) -> Vec<ParamSig> {
        let mut out = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        for (i, ch) in raw.char_indices() {
            match ch {
                '[' | '(' | '<' => depth += 1,
                ']' | ')' | '>' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    if let Some(p) = parse_one_param(&raw[start..i]) {
                        out.push(p);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        if let Some(p) = parse_one_param(&raw[start..]) {
            out.push(p);
        }
        out
    }

    fn parse_one_param(seg: &str) -> Option<ParamSig> {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            return None;
        }
        let colon = trimmed.find(':')?;
        let name = trimmed[..colon].trim().to_string();
        let ty = trimmed[colon + 1..].trim().to_string();
        if name.is_empty() || ty.is_empty() {
            return None;
        }
        Some(ParamSig { name, ty })
    }

    fn parse_uses_clause(header_after_ret: &str) -> Vec<String> {
        let Some(u_idx) = header_after_ret.find("uses") else {
            return Vec::new();
        };
        let rest = &header_after_ret[u_idx + 4..];
        let Some(open) = rest.find('[') else {
            return Vec::new();
        };
        let Some(close) = rest[open + 1..].find(']') else {
            return Vec::new();
        };
        rest[open + 1..open + 1 + close]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn line_number_at(src: &str, byte_idx: usize) -> usize {
        src[..byte_idx].bytes().filter(|&b| b == b'\n').count() + 1
    }

    fn parse_module_surface(src: &str) -> ParsedModule {
        let mut module = ParsedModule::default();
        let mut pos = 0usize;
        let mut pending_no_heap = false;

        while pos < src.len() {
            let rest = &src[pos..];
            let line_end = rest.find('\n').map(|i| pos + i).unwrap_or(src.len());
            let line = src[pos..line_end].trim();

            if line.is_empty() || line.starts_with("//") {
                pos = (line_end + 1).min(src.len());
                continue;
            }
            if line.starts_with("#[no_heap]") {
                pending_no_heap = true;
                pos = (line_end + 1).min(src.len());
                continue;
            }
            if line.starts_with("#[") {
                pos = (line_end + 1).min(src.len());
                continue;
            }

            // Struct
            if let Some(after_pub) = line
                .strip_prefix("pub linear struct ")
                .or_else(|| line.strip_prefix("linear struct "))
                .or_else(|| line.strip_prefix("pub struct "))
                .or_else(|| line.strip_prefix("struct "))
            {
                let is_pub = line.starts_with("pub ");
                let is_linear = line.contains("linear struct ");
                let name: String = after_pub
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if let Some(rel_open) = src[pos..].find('{') {
                    let open_idx = pos + rel_open;
                    let (body, next_pos) = extract_block(src, open_idx);
                    let mut fields = Vec::new();
                    for fline in body.split([',', '\n']) {
                        let ft = fline.trim();
                        if ft.is_empty() || ft.starts_with("//") {
                            continue;
                        }
                        if let Some(c) = ft.find(':') {
                            let fn_name = ft[..c].trim().to_string();
                            let fn_ty = ft[c + 1..].trim().to_string();
                            if !fn_name.is_empty() && !fn_ty.is_empty() {
                                fields.push((fn_name, fn_ty));
                            }
                        }
                    }
                    module.structs.push(StructSig {
                        is_pub,
                        is_linear,
                        name,
                        fields,
                    });
                    pending_no_heap = false;
                    pos = next_pos;
                    continue;
                }
            }

            // Enum
            if let Some(after_pub) = line
                .strip_prefix("pub enum ")
                .or_else(|| line.strip_prefix("enum "))
            {
                let is_pub = line.starts_with("pub ");
                let name: String = after_pub
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if let Some(rel_open) = src[pos..].find('{') {
                    let open_idx = pos + rel_open;
                    let (body, next_pos) = extract_block(src, open_idx);
                    let mut variants = Vec::new();
                    for vline in body.split([',', '\n']) {
                        let vt = vline.trim();
                        if vt.is_empty() || vt.starts_with("//") {
                            continue;
                        }
                        if let Some(op) = vt.find('(') {
                            let vname = vt[..op].trim().to_string();
                            let payload = vt[op + 1..].trim_end_matches(')').trim().to_string();
                            variants.push((vname, Some(payload)));
                        } else {
                            variants.push((vt.to_string(), None));
                        }
                    }
                    module.enums.push(EnumSig {
                        is_pub,
                        name,
                        variants,
                    });
                    pending_no_heap = false;
                    pos = next_pos;
                    continue;
                }
            }

            // Function
            if let Some(after_fn) = line
                .strip_prefix("pub fn ")
                .or_else(|| line.strip_prefix("fn "))
            {
                let is_pub = line.starts_with("pub ");
                let line_no = line_number_at(src, pos);
                let name: String = after_fn
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if let Some(rel_lparen) = src[pos..].find('(') {
                    let lparen = pos + rel_lparen;
                    let Some(rel_rparen) = src[lparen..].find(')') else {
                        pos = (line_end + 1).min(src.len());
                        continue;
                    };
                    let rparen = lparen + rel_rparen;
                    let params = parse_params(&src[lparen + 1..rparen]);
                    let Some(rel_open) = src[rparen..].find('{') else {
                        pos = (line_end + 1).min(src.len());
                        continue;
                    };
                    let open_idx = rparen + rel_open;
                    let sig_tail = src[rparen + 1..open_idx].trim();
                    let (ret_ty, declared_uses) = if let Some(arrow) = sig_tail.find("->") {
                        let after_arrow = sig_tail[arrow + 2..].trim();
                        let ret_end = after_arrow
                            .find("uses")
                            .or_else(|| after_arrow.find("pre"))
                            .or_else(|| after_arrow.find("post"))
                            .unwrap_or(after_arrow.len());
                        let ret = after_arrow[..ret_end].trim().to_string();
                        let uses = parse_uses_clause(&after_arrow[ret_end..]);
                        (ret, uses)
                    } else {
                        ("unit".to_string(), parse_uses_clause(sig_tail))
                    };
                    let (body, next_pos) = extract_block(src, open_idx);
                    module.functions.push(FnSig {
                        is_pub,
                        no_heap: pending_no_heap,
                        name,
                        params,
                        ret_ty,
                        declared_uses,
                        body,
                        line: line_no,
                    });
                    pending_no_heap = false;
                    pos = next_pos;
                    continue;
                }
            }

            pending_no_heap = false;
            pos = (line_end + 1).min(src.len());
        }
        module
    }

    // ---------------------------------------------------------------------------
    // Tool 1: isurus_bindgen_preview
    // ---------------------------------------------------------------------------

    fn map_ty_c(ty: &str) -> String {
        match ty.trim() {
            "i64" => "int64_t".to_string(),
            "u8" => "uint8_t".to_string(),
            "u32" => "uint32_t".to_string(),
            "u64" => "uint64_t".to_string(),
            "f32" => "float".to_string(),
            "f64" => "double".to_string(),
            "bool" => "bool".to_string(),
            "str" => "const char*".to_string(),
            "unit" => "void".to_string(),
            other if other.starts_with("tensor[") => "const float*".to_string(),
            other if other.starts_with("bytes[") => "const uint8_t*".to_string(),
            other if other.starts_with("vec[") => "void*".to_string(),
            other => other.to_string(),
        }
    }

    fn map_ty_rust(ty: &str) -> String {
        match ty.trim() {
            "str" => "*const std::os::raw::c_char".to_string(),
            "unit" => "()".to_string(),
            other if other.starts_with("tensor[") => "*const f32".to_string(),
            other if other.starts_with("bytes[") => "*const u8".to_string(),
            other if other.starts_with("vec[") => "*mut std::ffi::c_void".to_string(),
            other => other.to_string(),
        }
    }

    fn map_ty_ctypes(ty: &str) -> String {
        match ty.trim() {
            "i64" => "ctypes.c_int64".to_string(),
            "u8" => "ctypes.c_uint8".to_string(),
            "u32" => "ctypes.c_uint32".to_string(),
            "u64" => "ctypes.c_uint64".to_string(),
            "f32" => "ctypes.c_float".to_string(),
            "f64" => "ctypes.c_double".to_string(),
            "bool" => "ctypes.c_bool".to_string(),
            "str" => "ctypes.c_char_p".to_string(),
            "unit" => "None".to_string(),
            other if other.starts_with("tensor[") => "ctypes.POINTER(ctypes.c_float)".to_string(),
            other if other.starts_with("bytes[") => "ctypes.POINTER(ctypes.c_uint8)".to_string(),
            _ => "ctypes.c_void_p".to_string(),
        }
    }

    fn render_bindgen(
        module: &ParsedModule,
        target: &str,
    ) -> Result<(String, Vec<String>, Vec<String>), String> {
        let mut symbols = Vec::new();
        let mut warnings = Vec::new();
        let mut out = String::new();

        match target {
            "c" => {
                out.push_str("#pragma once\n#include <stdint.h>\n#include <stdbool.h>\n\n");
                for s in &module.structs {
                    if !s.is_pub {
                        continue;
                    }
                    symbols.push(s.name.clone());
                    if s.is_linear {
                        out.push_str("/* linear resource struct */\n");
                    }
                    out.push_str(&format!("typedef struct {} {{\n", s.name));
                    for (fname, fty) in &s.fields {
                        out.push_str(&format!("    {} {};\n", map_ty_c(fty), fname));
                    }
                    out.push_str(&format!("}} {};\n\n", s.name));
                }
                for e in &module.enums {
                    if !e.is_pub {
                        continue;
                    }
                    symbols.push(e.name.clone());
                    out.push_str(&format!("typedef enum {} {{\n", e.name));
                    for (vname, payload) in &e.variants {
                        if payload.is_some() {
                            warnings.push(format!(
                                "enum {}::{} carries payload; represented as tag in C preview",
                                e.name, vname
                            ));
                        }
                        out.push_str(&format!(
                            "    {}_{},\n",
                            e.name.to_uppercase(),
                            vname.to_uppercase()
                        ));
                    }
                    out.push_str(&format!("}} {};\n\n", e.name));
                }
                for f in &module.functions {
                    if !f.is_pub {
                        continue;
                    }
                    symbols.push(f.name.clone());
                    let caps = if f.declared_uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", f.declared_uses.join(", "))
                    };
                    out.push_str(&format!("/* isurus: {} */\n", caps));
                    let ps: Vec<String> = if f.params.is_empty() {
                        vec!["void".to_string()]
                    } else {
                        f.params
                            .iter()
                            .map(|p| format!("{} {}", map_ty_c(&p.ty), p.name))
                            .collect()
                    };
                    out.push_str(&format!(
                        "{} isr_{}({});\n\n",
                        map_ty_c(&f.ret_ty),
                        f.name,
                        ps.join(", ")
                    ));
                }
            }
            "rust" => {
                out.push_str("// Generated Isurus v3.1 Rust FFI preview\n");
                for s in &module.structs {
                    if !s.is_pub {
                        continue;
                    }
                    symbols.push(s.name.clone());
                    out.push_str(&format!("#[repr(C)]\npub struct {} {{\n", s.name));
                    for (fname, fty) in &s.fields {
                        out.push_str(&format!("    pub {}: {},\n", fname, map_ty_rust(fty)));
                    }
                    out.push_str("}\n\n");
                }
                out.push_str("extern \"C\" {\n");
                for f in &module.functions {
                    if !f.is_pub {
                        continue;
                    }
                    symbols.push(f.name.clone());
                    let caps = if f.declared_uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", f.declared_uses.join(", "))
                    };
                    out.push_str(&format!("    /// isurus: {}\n", caps));
                    let ps: Vec<String> = f
                        .params
                        .iter()
                        .map(|p| format!("{}: {}", p.name, map_ty_rust(&p.ty)))
                        .collect();
                    let ret = if f.ret_ty == "unit" {
                        String::new()
                    } else {
                        format!(" -> {}", map_ty_rust(&f.ret_ty))
                    };
                    out.push_str(&format!(
                        "    pub fn isr_{}({}){};\n",
                        f.name,
                        ps.join(", "),
                        ret
                    ));
                }
                out.push_str("}\n");
            }
            "python" => {
                out.push_str("# Generated Isurus v3.1 Python ctypes preview\nimport ctypes\n\ndef bind(lib: ctypes.CDLL) -> None:\n");
                let mut any_fn = false;
                for f in &module.functions {
                    if !f.is_pub {
                        continue;
                    }
                    any_fn = true;
                    symbols.push(f.name.clone());
                    let caps = if f.declared_uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", f.declared_uses.join(", "))
                    };
                    let args: Vec<String> = f.params.iter().map(|p| map_ty_ctypes(&p.ty)).collect();
                    out.push_str(&format!(
                        "    # isurus: {}\n    lib.isr_{}.argtypes = [{}]\n    lib.isr_{}.restype = {}\n",
                        caps,
                        f.name,
                        args.join(", "),
                        f.name,
                        map_ty_ctypes(&f.ret_ty)
                    ));
                }
                if !any_fn {
                    out.push_str("    pass\n");
                }
            }
            other => {
                return Err(format!(
                    "unsupported bindgen target '{}': expected 'c', 'rust', or 'python'",
                    other
                ));
            }
        }

        Ok((out, symbols, warnings))
    }

    fn handle_bindgen_preview(args: &JsonVal) -> String {
        let (_file, src) = match resolve_source(args) {
            Ok(v) => v,
            Err(e) => return tool_result(&e, true),
        };
        let target = args
            .get("target")
            .and_then(|v| v.as_str())
            .unwrap_or("c")
            .to_ascii_lowercase();
        let module = parse_module_surface(&src);
        match render_bindgen(&module, &target) {
            Ok((bindings, symbols, warnings)) => {
                let sym_json: Vec<String> = symbols
                    .iter()
                    .map(|s| format!("\"{}\"", json_escape(s)))
                    .collect();
                let warn_json: Vec<String> = warnings
                    .iter()
                    .map(|w| format!("\"{}\"", json_escape(w)))
                    .collect();
                let payload = format!(
                    "{{\"target\":\"{}\",\"symbols\":[{}],\"bindings\":\"{}\",\"warnings\":[{}]}}",
                    json_escape(&target),
                    sym_json.join(","),
                    json_escape(&bindings),
                    warn_json.join(",")
                );
                tool_result(&payload, false)
            }
            Err(e) => tool_result(&e, true),
        }
    }

    // ---------------------------------------------------------------------------
    // Tool 2: isurus_audit_capabilities
    // ---------------------------------------------------------------------------

    const CAP_PREFIXES: &[(&str, &str)] = &[
        ("fs.", "fs"),
        ("net.", "net"),
        ("env.", "env"),
        ("proc.", "proc"),
        ("io.", "io"),
        ("clock.", "clock"),
        ("rand.", "rand"),
        ("gpu.", "gpu"),
        ("ffi.", "ffi"),
    ];

    fn infer_capabilities(body: &str) -> Vec<String> {
        let mut caps = BTreeSet::new();
        for (prefix, cap) in CAP_PREFIXES {
            if body.contains(prefix) {
                caps.insert((*cap).to_string());
            }
        }
        caps.into_iter().collect()
    }

    fn infer_no_heap(f: &FnSig) -> bool {
        if f.no_heap {
            return true;
        }
        if f.ret_ty.starts_with("vec[") || f.ret_ty.starts_with("map[") {
            return false;
        }
        let heap_markers = ["vec_new(", "map_new(", "spawn(", "str_concat(", "alloc("];
        !heap_markers.iter().any(|m| f.body.contains(m))
    }

    fn handle_audit_capabilities(args: &JsonVal) -> String {
        let (_file, src) = match resolve_source(args) {
            Ok(v) => v,
            Err(e) => return tool_result(&e, true),
        };
        let allow = parse_csv_set(args.get("allow").and_then(|v| v.as_str()));
        let deny = parse_csv_set(args.get("deny").and_then(|v| v.as_str()));
        let module = parse_module_surface(&src);

        let mut fn_entries = Vec::new();
        let mut violations = Vec::new();
        let mut pure_count = 0usize;
        let mut effectful_count = 0usize;

        for f in &module.functions {
            let inferred = infer_capabilities(&f.body);
            let declared_set: BTreeSet<&str> = f.declared_uses.iter().map(|s| s.as_str()).collect();
            let mut all_caps: BTreeSet<String> = f.declared_uses.iter().cloned().collect();
            for c in &inferred {
                all_caps.insert(c.clone());
            }
            if all_caps.is_empty() {
                pure_count += 1;
            } else {
                effectful_count += 1;
            }

            // Undeclared inferred capabilities
            let mut undeclared = Vec::new();
            for c in &inferred {
                if !declared_set.contains(c.as_str()) {
                    undeclared.push(c.clone());
                    violations.push(format!(
                        "{{\"fn\":\"{}\",\"line\":{},\"kind\":\"undeclared_capability\",\"capability\":\"{}\"}}",
                        json_escape(&f.name),
                        f.line,
                        json_escape(c)
                    ));
                }
            }

            // Policy allow/deny checks
            for c in &all_caps {
                if deny.contains(c) {
                    violations.push(format!(
                        "{{\"fn\":\"{}\",\"line\":{},\"kind\":\"denied_capability\",\"capability\":\"{}\"}}",
                        json_escape(&f.name),
                        f.line,
                        json_escape(c)
                    ));
                }
                if !allow.is_empty() && !allow.contains(c) {
                    violations.push(format!(
                        "{{\"fn\":\"{}\",\"line\":{},\"kind\":\"not_in_allowlist\",\"capability\":\"{}\"}}",
                        json_escape(&f.name),
                        f.line,
                        json_escape(c)
                    ));
                }
            }

            let no_heap = infer_no_heap(f);
            let decl_j: Vec<String> = f
                .declared_uses
                .iter()
                .map(|c| format!("\"{}\"", json_escape(c)))
                .collect();
            let inf_j: Vec<String> = inferred
                .iter()
                .map(|c| format!("\"{}\"", json_escape(c)))
                .collect();
            let und_j: Vec<String> = undeclared
                .iter()
                .map(|c| format!("\"{}\"", json_escape(c)))
                .collect();

            fn_entries.push(format!(
                "{{\"name\":\"{}\",\"line\":{},\"declared_uses\":[{}],\"inferred_uses\":[{}],\"undeclared_uses\":[{}],\"no_heap_eligible\":{}}}",
                json_escape(&f.name),
                f.line,
                decl_j.join(","),
                inf_j.join(","),
                und_j.join(","),
                no_heap
            ));
        }

        let ok = violations.is_empty();
        let payload = format!(
            "{{\"ok\":{},\"summary\":{{\"total_fns\":{},\"pure_fns\":{},\"effectful_fns\":{},\"violations\":{}}},\"functions\":[{}],\"violations\":[{}]}}",
            ok,
            module.functions.len(),
            pure_count,
            effectful_count,
            violations.len(),
            fn_entries.join(","),
            violations.join(",")
        );
        tool_result(&payload, !ok)
    }

    // ---------------------------------------------------------------------------
    // Tool 3: isurus_wgsl_preview
    // ---------------------------------------------------------------------------

    fn map_ty_wgsl(ty: &str) -> Result<String, String> {
        match ty.trim() {
            "f32" => Ok("f32".to_string()),
            "f64" => Ok("f32 /* narrowed from f64 */".to_string()),
            "i64" => Ok("i32 /* narrowed from i64 */".to_string()),
            "u32" => Ok("u32".to_string()),
            "u64" => Ok("u32 /* narrowed from u64 */".to_string()),
            "bool" => Ok("bool".to_string()),
            "unit" => Ok("void".to_string()),
            other if other.starts_with("tensor[") => Ok("array<f32>".to_string()),
            other => Err(format!("unsupported WGSL type '{}'", other)),
        }
    }

    fn handle_wgsl_preview(args: &JsonVal) -> String {
        let (_file, src) = match resolve_source(args) {
            Ok(v) => v,
            Err(e) => return tool_result(&e, true),
        };
        let target_fn = args.get("fn_name").and_then(|v| v.as_str());
        let workgroup_size = args
            .get("workgroup_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(64)
            .max(1);
        let module = parse_module_surface(&src);

        let mut kernels = Vec::new();
        let mut warnings = Vec::new();
        let mut wgsl = String::new();

        for f in &module.functions {
            if let Some(tf) = target_fn {
                if f.name != tf {
                    continue;
                }
            }
            let inf = infer_capabilities(&f.body);
            if !f.declared_uses.is_empty() || !inf.is_empty() {
                warnings.push(format!(
                    "function '{}' skipped: non-pure capabilities cannot run in WGSL compute shader",
                    f.name
                ));
                continue;
            }
            if !infer_no_heap(f) {
                warnings.push(format!(
                    "function '{}' skipped: heap allocation is unsupported in WGSL",
                    f.name
                ));
                continue;
            }

            let mut bindings = Vec::new();
            let mut unsupported_param = false;
            for (idx, p) in f.params.iter().enumerate() {
                match map_ty_wgsl(&p.ty) {
                    Ok(wty) => {
                        if p.ty.starts_with("tensor[") {
                            wgsl.push_str(&format!(
                                "@group(0) @binding({}) var<storage, read> {}: {};\n",
                                idx, p.name, wty
                            ));
                        } else {
                            wgsl.push_str(&format!(
                                "@group(0) @binding({}) var<uniform> {}: {};\n",
                                idx, p.name, wty
                            ));
                        }
                        bindings.push(format!("{}: {}", p.name, wty));
                    }
                    Err(e) => {
                        warnings.push(format!("function '{}' param '{}': {}", f.name, p.name, e));
                        unsupported_param = true;
                    }
                }
            }
            if unsupported_param {
                continue;
            }

            kernels.push(f.name.clone());
            let out_idx = f.params.len();
            wgsl.push_str(&format!(
                "@group(0) @binding({}) var<storage, read_write> _out_{}: array<f32>;\n",
                out_idx, f.name
            ));
            wgsl.push_str(&format!(
                "@compute @workgroup_size({})\nfn {}_main(@builtin(global_invocation_id) gid: vec3<u32>) {{\n",
                workgroup_size, f.name
            ));
            wgsl.push_str(&format!("    // params: {}\n", bindings.join(", ")));
            for bline in f.body.lines() {
                let trimmed = bline.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(expr) = trimmed.strip_prefix("return ") {
                    wgsl.push_str(&format!(
                        "    _out_{}[gid.x] = {};\n",
                        f.name,
                        expr.trim_end_matches(';')
                    ));
                } else {
                    wgsl.push_str(&format!("    {}\n", trimmed));
                }
            }
            wgsl.push_str("}\n\n");
        }

        let ok = !kernels.is_empty();
        let k_json: Vec<String> = kernels
            .iter()
            .map(|k| format!("\"{}\"", json_escape(k)))
            .collect();
        let w_json: Vec<String> = warnings
            .iter()
            .map(|w| format!("\"{}\"", json_escape(w)))
            .collect();
        let payload = format!(
            "{{\"ok\":{},\"workgroup_size\":{},\"kernels\":[{}],\"wgsl\":\"{}\",\"warnings\":[{}]}}",
            ok,
            workgroup_size,
            k_json.join(","),
            json_escape(&wgsl),
            w_json.join(",")
        );
        tool_result(&payload, !ok && target_fn.is_some())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::BTreeMap;

        fn obj(pairs: &[(&str, JsonVal)]) -> JsonVal {
            let mut m = BTreeMap::new();
            for (k, v) in pairs {
                m.insert((*k).to_string(), v.clone());
            }
            JsonVal::Obj(m)
        }

        fn s(val: &str) -> JsonVal {
            JsonVal::Str(val.to_string())
        }

        #[test]
        fn tools_list_fragment_contains_all_three_v31_tools() {
            let frag = v31_tools_list_fragment();
            assert!(frag.contains(r#""name":"isurus_bindgen_preview""#));
            assert!(frag.contains(r#""name":"isurus_audit_capabilities""#));
            assert!(frag.contains(r#""name":"isurus_wgsl_preview""#));
            assert!(frag.contains(r#""inputSchema""#));
        }

        #[test]
        fn bindgen_preview_emits_c_rust_and_python() {
            let code = r#"
    pub linear struct Handle {
        fd: i64,
    }
    pub enum Mode {
        Fast,
        Safe(i64),
    }
    pub fn add(a: i64, b: i64) -> i64 {
        return a + b
    }
    "#;
            let c_res = handle_v31_tool_call(
                "isurus_bindgen_preview",
                &obj(&[("code", s(code)), ("target", s("c"))]),
            )
            .unwrap();
            assert!(c_res.contains(r#""isError":false"#), "{}", c_res);
            assert!(
                c_res.contains("int64_t isr_add(int64_t a, int64_t b)"),
                "{}",
                c_res
            );
            assert!(c_res.contains("carries payload"), "{}", c_res);

            let rs_res = handle_v31_tool_call(
                "isurus_bindgen_preview",
                &obj(&[("code", s(code)), ("target", s("rust"))]),
            )
            .unwrap();
            assert!(
                rs_res.contains("pub fn isr_add(a: i64, b: i64) -> i64"),
                "{}",
                rs_res
            );

            let py_res = handle_v31_tool_call(
                "isurus_bindgen_preview",
                &obj(&[("code", s(code)), ("target", s("python"))]),
            )
            .unwrap();
            assert!(
                py_res.contains("lib.isr_add.argtypes = [ctypes.c_int64, ctypes.c_int64]"),
                "{}",
                py_res
            );

            let bad_res = handle_v31_tool_call(
                "isurus_bindgen_preview",
                &obj(&[("code", s(code)), ("target", s("cobol"))]),
            )
            .unwrap();
            assert!(bad_res.contains(r#""isError":true"#), "{}", bad_res);
        }

        #[test]
        fn audit_capabilities_detects_undeclared_and_policy_violations() {
            let code = r#"
    #[no_heap]
    pub fn pure_add(a: i64, b: i64) -> i64 {
        return a + b
    }
    pub fn leaky() -> unit uses [fs] {
        fs.read("a")
        net.get("https://example.com")
    }
    "#;
            let res = handle_v31_tool_call(
                "isurus_audit_capabilities",
                &obj(&[("code", s(code)), ("deny", s("net"))]),
            )
            .unwrap();
            assert!(res.contains(r#""isError":true"#), "{}", res);
            assert!(res.contains("undeclared_capability"), "{}", res);
            assert!(res.contains("denied_capability"), "{}", res);
            assert!(res.contains(r#"\"pure_fns\":1"#), "{}", res);
            assert!(res.contains(r#"\"effectful_fns\":1"#), "{}", res);
        }

        #[test]
        fn wgsl_preview_emits_compute_kernel_and_skips_effectful() {
            let code = r#"
    pub fn scale(x: tensor[f32, 64], k: f32) -> f32 {
        return x[gid.x] * k
    }
    pub fn write_out() -> unit uses [fs] {
        fs.write("x", "y")
    }
    "#;
            let res = handle_v31_tool_call(
                "isurus_wgsl_preview",
                &obj(&[("code", s(code)), ("workgroup_size", JsonVal::Num(32.0))]),
            )
            .unwrap();
            assert!(res.contains(r#""isError":false"#), "{}", res);
            assert!(res.contains("@workgroup_size(32)"), "{}", res);
            assert!(res.contains("scale_main"), "{}", res);
            assert!(res.contains("non-pure capabilities"), "{}", res);
        }

        #[test]
        fn unknown_tool_returns_none_and_missing_source_errors() {
            assert!(handle_v31_tool_call("isurus_unknown", &obj(&[])).is_none());
            let res = handle_v31_tool_call("isurus_wgsl_preview", &obj(&[])).unwrap();
            assert!(res.contains(r#""isError":true"#), "{}", res);
            assert!(res.contains("missing required argument"), "{}", res);
        }
    }
}
