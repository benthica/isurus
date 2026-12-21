//! Single-file browser entry point. Each web worker checks one input, then exits.
#![allow(dead_code)]
#[path = "../src/ast.rs"] mod ast;
#[path = "../src/diag.rs"] mod diag;
#[path = "../src/lexer.rs"] mod lexer;
#[path = "../src/parser.rs"] mod parser;
#[path = "../src/mono.rs"] mod mono;
#[path = "../src/checker.rs"] mod checker;

const FILE: &str = "playground.yant";
const LIMIT: usize = 16384;

fn check_source(src: &str) -> Result<(), Vec<diag::Diagnostic>> {
    let tokens = lexer::tokenize(FILE, src)?;
    let mut module = parser::parse_module(FILE, &tokens)?;
    if let Some(import) = module.imports.first() {
        return Err(vec![diag::Diagnostic::new("PLAYGROUND_IMPORT", FILE, import.span.line,
            import.span.col, "Check multi-file projects locally with yant check.")]);
    }
    mono::monomorphize_module(&mut module);
    let errors = checker::check_module(FILE, &module).diags;
    if errors.is_empty() { Ok(()) } else { Err(errors) }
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
    INPUT.with(|buf| {
        let data = buf.borrow();
        let source = std::str::from_utf8(&data[..len]).unwrap();
        let errors = check_source(source).err().unwrap_or_default();
        let mut report = diag::format_json_report(&errors);
        report.push('\0');
        report.leak().as_ptr()
    })
}
