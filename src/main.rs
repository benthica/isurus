mod ast;
mod audit;
mod checker;
mod codegen_c;
mod diag;
mod lexer;
mod parser;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

fn print_usage() {
    eprintln!("Ur v0.1 — AI-native (90/10) systems language");
    eprintln!("Usage:");
    eprintln!("  ur check [--ai] <file.ur>");
    eprintln!("  ur audit <file.ur>");
    eprintln!("  ur emit-c <file.ur>");
    eprintln!("  ur build <file.ur> [-o <out>]");
    eprintln!("  ur run <file.ur>");
}

fn load_and_check(path: &str) -> Result<ast::Module, Vec<diag::Diagnostic>> {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            return Err(vec![diag::Diagnostic::new(
                "E001_IO_ERROR",
                path,
                0,
                0,
                format!("failed to read file: {}", e),
            )]);
        }
    };
    let tokens = lexer::tokenize(path, &src)?;
    let module = parser::parse_module(path, &tokens)?;
    let diags = checker::check_module(path, &module);
    if diags.is_empty() {
        Ok(module)
    } else {
        Err(diags)
    }
}

fn find_runtime_dir() -> PathBuf {
    let cwd_rt = PathBuf::from("runtime");
    if cwd_rt.join("ur_rt.h").exists() {
        return cwd_rt;
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            for ancestor in dir.ancestors().take(4) {
                let candidate = ancestor.join("runtime");
                if candidate.join("ur_rt.h").exists() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from("runtime")
}

fn compile_to_bin(src_path: &str, out_path: &Path) -> i32 {
    let module = match load_and_check(src_path) {
        Ok(m) => m,
        Err(diags) => {
            for d in &diags {
                eprintln!("{}", d.format_human());
            }
            return 1;
        }
    };

    let c_code = codegen_c::emit_c(&module);
    let tmp_c = env::temp_dir().join(format!("ur_build_{}.c", std::process::id()));
    if let Err(e) = fs::write(&tmp_c, &c_code) {
        eprintln!("failed to write temp C file: {}", e);
        return 1;
    }

    let rt_dir = find_runtime_dir();
    let status = Command::new("cc")
        .arg("-std=c99")
        .arg("-O2")
        .arg("-I")
        .arg(&rt_dir)
        .arg(&tmp_c)
        .arg("-o")
        .arg(out_path)
        .status();

    let _ = fs::remove_file(&tmp_c);

    match status {
        Ok(s) if s.success() => 0,
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("failed to invoke C compiler 'cc': {}", e);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        print_usage();
        exit(1);
    }

    match args[1].as_str() {
        "check" => {
            let mut ai_mode = false;
            let mut file = None;
            for arg in &args[2..] {
                if arg == "--ai" {
                    ai_mode = true;
                } else {
                    file = Some(arg.as_str());
                }
            }
            let Some(path) = file else {
                print_usage();
                exit(1);
            };
            match load_and_check(path) {
                Ok(_) => {
                    if ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else {
                        println!("ok: {}", path);
                    }
                }
                Err(diags) => {
                    if ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            }
        }
        "audit" => {
            let path = &args[2];
            match load_and_check(path) {
                Ok(m) => print!("{}", audit::render_audit(&m)),
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "emit-c" => {
            let path = &args[2];
            match load_and_check(path) {
                Ok(m) => print!("{}", codegen_c::emit_c(&m)),
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "build" => {
            let path = &args[2];
            let mut out = PathBuf::from(
                Path::new(path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("a.out"),
            );
            if args.len() >= 5 && args[3] == "-o" {
                out = PathBuf::from(&args[4]);
            }
            let code = compile_to_bin(path, &out);
            exit(code);
        }
        "run" => {
            let path = &args[2];
            let out = env::temp_dir().join(format!("ur_run_{}", std::process::id()));
            let code = compile_to_bin(path, &out);
            if code != 0 {
                let _ = fs::remove_file(&out);
                exit(code);
            }
            let run_status = Command::new(&out).status();
            let _ = fs::remove_file(&out);
            match run_status {
                Ok(s) => exit(s.code().unwrap_or(0)),
                Err(e) => {
                    eprintln!("failed to run binary: {}", e);
                    exit(1);
                }
            }
        }
        _ => {
            print_usage();
            exit(1);
        }
    }
}
