mod ast;
mod audit;
mod checker;
mod codegen_c;
mod diag;
mod fmt;
mod fuzz;
mod lexer;
mod loader;
mod mcp;
mod parser;
mod policy;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

fn print_usage() {
    eprintln!("Ur v0.6 — AI-native (90/10) systems language");
    eprintln!("Usage:");
    eprintln!("  ur mcp");
    eprintln!("  ur fmt [--check | --stdout] <file.ur>");
    eprintln!("  ur check [--ai] [--allow <caps>] [--deny <caps>] <file.ur>");
    eprintln!("  ur audit <file.ur>");
    eprintln!("  ur audit --diff [--ai] <old.ur> <new.ur>");
    eprintln!("  ur fuzz [--ai] [--iters N] <file.ur>");
    eprintln!("  ur emit-c <file.ur>");
    eprintln!("  ur build [--allow <caps>] [--deny <caps>] <file.ur> [-o <out>]");
    eprintln!("  ur run [--allow <caps>] [--deny <caps>] <file.ur>");
}

fn load_and_parse(path: &str) -> Result<(String, ast::Module), Vec<diag::Diagnostic>> {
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
    Ok((src, module))
}

fn load_and_check_with_policy(
    path: &str,
    pol: &policy::CapabilityPolicy,
) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    let module = loader::load_module_dag(path)?;
    let mut res = checker::check_module(path, &module);
    let mut pol_diags = policy::check_policy(path, &module, pol);
    res.diags.append(&mut pol_diags);
    if res.diags.is_empty() {
        Ok((module, res.type_info))
    } else {
        Err(res.diags)
    }
}

fn load_and_check(
    path: &str,
) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    load_and_check_with_policy(path, &policy::CapabilityPolicy::default())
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

fn compile_to_bin(src_path: &str, out_path: &Path, pol: &policy::CapabilityPolicy) -> i32 {
    let (module, type_info) = match load_and_check_with_policy(src_path, pol) {
        Ok(m) => m,
        Err(diags) => {
            for d in &diags {
                eprintln!("{}", d.format_human());
            }
            return 1;
        }
    };

    let c_code = codegen_c::emit_c(&module, &type_info);
    let tmp_c = env::temp_dir().join(format!("ur_build_{}.c", std::process::id()));
    if let Err(e) = fs::write(&tmp_c, &c_code) {
        eprintln!("failed to write temp C file: {}", e);
        return 1;
    }

    let rt_dir = find_runtime_dir();
    let status = Command::new("cc")
        .arg("-std=c99")
        .arg("-O2")
        .arg("-pthread")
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

fn parse_policy_and_files(args: &[String]) -> (policy::CapabilityPolicy, bool, Vec<String>, Option<String>) {
    let mut allow: Option<String> = None;
    let mut deny: Option<String> = None;
    let mut ai_mode = false;
    let mut out_opt: Option<String> = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ai" => ai_mode = true,
            "--allow" if i + 1 < args.len() => {
                allow = Some(args[i + 1].clone());
                i += 1;
            }
            "--deny" if i + 1 < args.len() => {
                deny = Some(args[i + 1].clone());
                i += 1;
            }
            "-o" if i + 1 < args.len() => {
                out_opt = Some(args[i + 1].clone());
                i += 1;
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    let pol = policy::CapabilityPolicy::from_csv(allow.as_deref(), deny.as_deref());
    (pol, ai_mode, positional, out_opt)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        exit(1);
    }

    if args[1] == "mcp" {
        mcp::run_mcp_server(find_runtime_dir());
        return;
    }

    if args.len() < 3 {
        print_usage();
        exit(1);
    }

    match args[1].as_str() {
        "fmt" => {
            let mut check_only = false;
            let mut to_stdout = false;
            let mut file = None;
            for arg in &args[2..] {
                match arg.as_str() {
                    "--check" => check_only = true,
                    "--stdout" => to_stdout = true,
                    other => file = Some(other),
                }
            }
            let Some(path) = file else {
                print_usage();
                exit(1);
            };
            match load_and_parse(path) {
                Ok((src, module)) => {
                    let formatted = fmt::format_module(&module);
                    if check_only {
                        if src != formatted {
                            eprintln!("unformatted: {}", path);
                            exit(1);
                        }
                        println!("formatted: {}", path);
                    } else if to_stdout {
                        print!("{}", formatted);
                    } else if let Err(e) = fs::write(path, &formatted) {
                        eprintln!("failed to write {}: {}", path, e);
                        exit(1);
                    } else {
                        println!("formatted: {}", path);
                    }
                }
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "check" => {
            let (pol, ai_mode, files, _) = parse_policy_and_files(&args[2..]);
            let Some(path) = files.first() else {
                print_usage();
                exit(1);
            };
            match load_and_check_with_policy(path, &pol) {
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
            let mut diff_mode = false;
            let mut ai_mode = false;
            let mut files = Vec::new();
            for arg in &args[2..] {
                match arg.as_str() {
                    "--diff" => diff_mode = true,
                    "--ai" => ai_mode = true,
                    other => files.push(other),
                }
            }
            if diff_mode {
                if files.len() < 2 {
                    print_usage();
                    exit(1);
                }
                let (_, old_m) = match load_and_parse(files[0]) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                        exit(1);
                    }
                };
                let (_, new_m) = match load_and_parse(files[1]) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                        exit(1);
                    }
                };
                let diff = audit::diff_modules(&old_m, &new_m);
                if ai_mode {
                    println!("{}", audit::render_diff_json(&diff));
                } else {
                    print!("{}", audit::render_diff_human(&diff));
                }
            } else {
                let Some(path) = files.first() else {
                    print_usage();
                    exit(1);
                };
                match load_and_check(path) {
                    Ok((m, _)) => print!("{}", audit::render_audit(&m)),
                    Err(diags) => {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                        exit(1);
                    }
                }
            }
        }
        "fuzz" => {
            let mut ai_mode = false;
            let mut iters: usize = 500;
            let mut file = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--ai" => ai_mode = true,
                    "--iters" if i + 1 < args.len() => {
                        iters = args[i + 1].parse().unwrap_or(500);
                        i += 1;
                    }
                    other => file = Some(other),
                }
                i += 1;
            }
            let Some(path) = file else {
                print_usage();
                exit(1);
            };
            match load_and_check(path) {
                Ok((m, ti)) => match fuzz::run_fuzz(&m, &ti, iters, &find_runtime_dir()) {
                    Ok(report) => {
                        if ai_mode {
                            println!("{}", report.to_json());
                        } else {
                            print!("{}", report.format_human());
                        }
                        if !report.ok {
                            exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("{}", e);
                        exit(1);
                    }
                },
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
        "emit-c" => {
            let path = &args[2];
            match load_and_check(path) {
                Ok((m, ti)) => print!("{}", codegen_c::emit_c(&m, &ti)),
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "build" => {
            let (pol, _, files, out_opt) = parse_policy_and_files(&args[2..]);
            let Some(path) = files.first() else {
                print_usage();
                exit(1);
            };
            let out = out_opt.map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(
                    Path::new(path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("a.out"),
                )
            });
            let code = compile_to_bin(path, &out, &pol);
            exit(code);
        }
        "run" => {
            let (pol, _, files, _) = parse_policy_and_files(&args[2..]);
            let Some(path) = files.first() else {
                print_usage();
                exit(1);
            };
            let out = env::temp_dir().join(format!("ur_run_{}", std::process::id()));
            let code = compile_to_bin(path, &out, &pol);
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
