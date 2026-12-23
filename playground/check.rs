//! Single-file browser entry point. Each web worker checks one input, then exits.
#![allow(dead_code)]
#[path = "../src/ast.rs"]
mod ast;
#[path = "../src/audit.rs"]
mod audit;
#[path = "../src/checker.rs"]
mod checker;
#[path = "../src/codegen_c.rs"]
mod codegen_c;
#[path = "../src/diag.rs"]
mod diag;
#[path = "../src/lexer.rs"]
mod lexer;
#[path = "../src/mono.rs"]
mod mono;
#[path = "../src/parser.rs"]
mod parser;
#[path = "../src/pqc.rs"]
mod pqc;
#[path = "../src/prove.rs"]
mod prove;
mod run;

const FILE: &str = "playground.isr";
const LIMIT: usize = 16384;

fn check_source(src: &str) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    let tokens = lexer::tokenize(FILE, src)?;
    let mut module = parser::parse_module(FILE, &tokens)?;
    if let Some(import) = module.imports.first() {
        return Err(vec![diag::Diagnostic::new(
            "PLAYGROUND_IMPORT",
            FILE,
            import.span.line,
            import.span.col,
            "Check multi-file projects locally with isurus check.",
        )]);
    }
    mono::monomorphize_module(&mut module);
    let result = checker::check_module(FILE, &module);
    if result.diags.is_empty() {
        Ok((module, result.type_info))
    } else {
        Err(result.diags)
    }
}

thread_local! {
    static INPUT: std::cell::RefCell<[u8; LIMIT]> = const { std::cell::RefCell::new([0; LIMIT]) };
}

#[no_mangle]
pub extern "C" fn input() -> *mut u8 {
    INPUT.with(|buf| buf.borrow_mut().as_mut_ptr())
}

#[no_mangle]
pub extern "C" fn check(len: usize) -> *const u8 {
    process(len, Action::Check)
}

#[no_mangle]
pub extern "C" fn run(len: usize) -> *const u8 {
    process(len, Action::Run)
}

#[no_mangle]
pub extern "C" fn audit_view(len: usize) -> *const u8 {
    process(len, Action::Audit)
}

#[no_mangle]
pub extern "C" fn prove_view(len: usize) -> *const u8 {
    process(len, Action::Prove)
}

#[no_mangle]
pub extern "C" fn emit_c_view(len: usize) -> *const u8 {
    process(len, Action::EmitC)
}

enum Action {
    Check,
    Run,
    Audit,
    Prove,
    EmitC,
}

fn render_smt2(module: &ast::Module) -> String {
    let mut out = String::new();
    let mut emitted = 0usize;
    let mut skipped = 0usize;
    for f in &module.functions {
        if f.pre.is_empty() && f.post.is_empty() {
            continue;
        }
        match prove::emit_fn_smt2(f) {
            Ok(smt) => {
                if emitted > 0 {
                    out.push('\n');
                }
                out.push_str(&format!("; --- fn {} ---\n{}\n", f.name, smt.trim_end()));
                emitted += 1;
            }
            Err(reason) => {
                out.push_str(&format!("; --- fn {} (skipped: {}) ---\n", f.name, reason));
                skipped += 1;
            }
        }
    }
    if emitted == 0 && skipped == 0 {
        return "; No pre/post contracts found in this module.\n; Try the \"Ticket pricing\" example to inspect SMT-LIB2 proof obligations.\n".to_string();
    }
    out
}

fn strip_runtime_header(c_src: &str) -> String {
    let rt = include_str!("../runtime/isurus_rt.h");
    let body = c_src.strip_prefix(rt).unwrap_or(c_src).trim_start();
    format!(
        "/* #include \"isurus_rt.h\" — embedded ISO C99 runtime omitted in browser preview */\n\n{}\n",
        body
    )
}

fn json_text(text: &str) -> String {
    format!(r#"{{"ok":true,"text":"{}"}}"#, diag::json_escape(text))
}

fn process(len: usize, action: Action) -> *const u8 {
    INPUT.with(|buf| {
        let data = buf.borrow();
        let source = std::str::from_utf8(&data[..len]).unwrap();
        let mut report = match check_source(source) {
            Err(diags) => diag::format_json_report(&diags),
            Ok((module, type_info)) => match action {
                Action::Check => diag::format_json_report(&[]),
                Action::Run => match run::execute(&module) {
                    Ok((output, exit)) => format!(
                        r#"{{"ok":true,"stdout":"{}","exit":"{}"}}"#,
                        diag::json_escape(&output),
                        exit
                    ),
                    Err(message) => format!(
                        r#"{{"ok":false,"runtime":"{}"}}"#,
                        diag::json_escape(&message)
                    ),
                },
                Action::Audit => json_text(&audit::render_audit(&module)),
                Action::Prove => json_text(&render_smt2(&module)),
                Action::EmitC => json_text(&strip_runtime_header(&codegen_c::emit_c(&module, &type_info))),
            },
        };
        report.push('\0');
        report.leak().as_ptr()
    })
}
