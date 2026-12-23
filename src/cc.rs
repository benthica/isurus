use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptLevel {
    O1,
    O2,
    Release,
    Hardened,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerKind {
    GccLike,
    Msvc,
    Tcc,
}

/// Ensure executable path has `.exe` extension on Windows.
pub fn exe_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        append_ext_if_missing(path, "exe")
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn append_ext_if_missing(path: &Path, ext: &str) -> PathBuf {
    let has_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(ext))
        .unwrap_or(false);
    if has_ext {
        path.to_path_buf()
    } else {
        let mut s = path.as_os_str().to_os_string();
        s.push(".");
        s.push(ext);
        PathBuf::from(s)
    }
}

/// Resolve output path extension for an optional cross-compile target triple.
pub fn target_exe_path(path: &Path, target: Option<&str>) -> PathBuf {
    if let Some(t) = target {
        let lower = t.to_ascii_lowercase();
        if lower.contains("windows") {
            return append_ext_if_missing(path, "exe");
        }
        if lower.starts_with("wasm32") || lower.starts_with("wasm64") {
            return append_ext_if_missing(path, "wasm");
        }
        return path.to_path_buf();
    }
    exe_path(path)
}

/// Validate a target triple string before passing it to a C compiler.
pub fn validate_target_triple(triple: &str) -> Result<(), String> {
    if triple.is_empty() {
        return Err("invalid --target value: target triple cannot be empty".to_string());
    }
    if triple.starts_with('-') {
        return Err(format!(
            "invalid --target value '{}': target triple cannot start with '-'",
            triple
        ));
    }
    if !triple
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!(
            "invalid --target value '{}': allowed characters are ASCII letters, digits, '-', '_', and '.'",
            triple
        ));
    }
    Ok(())
}

/// Map common Rust/LLVM target triples to Zig `cc -target` triples.
pub fn map_zig_target(triple: &str) -> &str {
    match triple {
        "x86_64-unknown-linux-gnu" => "x86_64-linux-gnu",
        "aarch64-unknown-linux-gnu" => "aarch64-linux-gnu",
        "x86_64-unknown-linux-musl" => "x86_64-linux-musl",
        "aarch64-unknown-linux-musl" => "aarch64-linux-musl",
        "x86_64-apple-darwin" => "x86_64-macos",
        "aarch64-apple-darwin" => "aarch64-macos",
        "x86_64-pc-windows-gnu" => "x86_64-windows-gnu",
        "x86_64-pc-windows-msvc" => "x86_64-windows-msvc",
        "aarch64-pc-windows-msvc" => "aarch64-windows-msvc",
        "wasm32-unknown-unknown" => "wasm32-freestanding",
        other => other,
    }
}

fn is_msvc_name(prog: &str) -> bool {
    let lower = Path::new(prog)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    lower == "cl" || lower == "cl.exe"
}

fn is_tcc_name(prog: &str) -> bool {
    let lower = Path::new(prog)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    lower == "tcc" || lower == "tcc.exe"
}

/// Classify a compiler binary name or path into its `CompilerKind`.
pub fn classify_compiler(prog: &str) -> CompilerKind {
    if is_msvc_name(prog) {
        CompilerKind::Msvc
    } else if is_tcc_name(prog) {
        CompilerKind::Tcc
    } else {
        CompilerKind::GccLike
    }
}

const ERR_NATIVE_CC_UNSUPPORTED: &str = "E255_NATIVE_CC_UNSUPPORTED";

/// Verify that the active C compiler satisfies a wrapper's `native_min_cc` requirement.
/// Valid values are `"tcc"`, `"zig"`, and `"any"` (case-insensitive).
/// Returns an `E255_NATIVE_CC_UNSUPPORTED` error when incompatible.
#[allow(dead_code)]
pub fn check_native_min_cc(
    native_min_cc: &str,
    compiler: &str,
    kind: CompilerKind,
) -> Result<(), String> {
    match native_min_cc.trim().to_ascii_lowercase().as_str() {
        "any" | "tcc" => Ok(()),
        "zig" => {
            if kind == CompilerKind::Tcc {
                Err(format!(
                    "{ERR_NATIVE_CC_UNSUPPORTED}: active C compiler '{compiler}' (tcc) cannot satisfy native_min_cc = \"zig\"; use zig, clang, gcc, or msvc"
                ))
            } else {
                Ok(())
            }
        }
        other => Err(format!(
            "{ERR_NATIVE_CC_UNSUPPORTED}: invalid native_min_cc '{other}'; expected \"tcc\", \"zig\", or \"any\""
        )),
    }
}

fn probe_compiler(prog: &str) -> bool {
    if is_msvc_name(prog) {
        Command::new(prog).output().is_ok()
    } else {
        Command::new(prog).arg("--version").output().is_ok()
    }
}

/// Auto-detect an available C99 compiler for the host OS.
/// Respects `CC` environment variable when set.
pub fn detect_compiler() -> (String, CompilerKind) {
    if let Ok(cc_env) = env::var("CC") {
        let trimmed = cc_env.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), classify_compiler(trimmed));
        }
    }

    #[cfg(windows)]
    let candidates = ["clang", "gcc", "cc", "cl", "zig", "tcc"];
    #[cfg(not(windows))]
    let candidates = ["cc", "clang", "gcc", "zig", "tcc"];

    for cand in candidates {
        if probe_compiler(cand) {
            return (cand.to_string(), classify_compiler(cand));
        }
    }

    #[cfg(windows)]
    return ("cl".to_string(), CompilerKind::Msvc);
    #[cfg(not(windows))]
    return ("cc".to_string(), CompilerKind::GccLike);
}

/// Compile a generated C99 file into a native executable for the current OS.
/// Returns the actual executable path (with `.exe` appended on Windows).
pub fn compile_c(src_c: &Path, out_path: &Path, opt: OptLevel) -> Result<PathBuf, String> {
    compile_c_target(src_c, out_path, opt, None)
}

/// Build safe command-line arguments for Tiny C Compiler (`tcc`).
/// Omits unsupported GCC/Clang flags such as `-fstack-protector-strong`, `-O3`,
/// `-std=c99`, and `--target=<triple>`.
pub fn build_tcc_args(
    compiler: &str,
    src_c: &Path,
    final_out: &Path,
    opt: OptLevel,
    target: Option<&str>,
    target_is_windows: bool,
    target_is_wasm: bool,
) -> Result<Vec<String>, String> {
    if let Some(t) = target {
        return Err(format!(
            "TCC '{}' cannot cross-compile to target '{}'; set CC=zig or CC=clang",
            compiler, t
        ));
    }
    let mut args = Vec::new();
    match opt {
        OptLevel::O1 => {
            args.push("-O1".to_string());
        }
        OptLevel::O2 => {
            args.push("-O2".to_string());
        }
        OptLevel::Release => {
            args.push("-O2".to_string());
            args.push("-DNDEBUG".to_string());
        }
        OptLevel::Hardened => {
            args.push("-O2".to_string());
            args.push("-DYANT_HARDENED=1".to_string());
            // Omit `-fstack-protector-strong` (unsupported by tcc).
        }
        OptLevel::Debug => {
            args.push("-O0".to_string());
            args.push("-g".to_string());
        }
    }
    if !target_is_windows && !target_is_wasm {
        args.push("-pthread".to_string());
    }
    if let Ok(extra) = std::env::var("YANT_CC_FLAGS") {
        for flag in extra.split_whitespace() {
            args.push(flag.to_string());
        }
    }
    args.push(src_c.display().to_string());
    args.push("-o".to_string());
    args.push(final_out.display().to_string());
    if target_is_windows {
        args.push("-lws2_32".to_string());
        args.push("-lbcrypt".to_string());
        args.push("-lcrypt32".to_string());
    }
    Ok(args)
}

/// Compile a generated C99 file into a native or cross-compiled executable.
/// When `target` is `Some(triple)`, passes target flags to Clang/Zig and selects
/// linker libraries and output extension based on the target OS.
pub fn compile_c_target(
    src_c: &Path,
    out_path: &Path,
    opt: OptLevel,
    target: Option<&str>,
) -> Result<PathBuf, String> {
    if let Some(t) = target {
        validate_target_triple(t)?;
    }
    let (compiler, kind) = detect_compiler();
    let final_out = target_exe_path(out_path, target);
    let target_lower = target.map(|t| t.to_ascii_lowercase());
    let target_is_windows = target_lower
        .as_deref()
        .map(|t| t.contains("windows"))
        .unwrap_or(cfg!(windows));
    let target_is_wasm = target_lower
        .as_deref()
        .map(|t| t.starts_with("wasm32") || t.starts_with("wasm64"))
        .unwrap_or(false);

    let mut cmd = Command::new(&compiler);
    let mut tmp_obj: Option<PathBuf> = None;

    match kind {
        CompilerKind::GccLike => {
            let is_zig = Path::new(&compiler)
                .file_stem()
                .is_some_and(|s| s.eq_ignore_ascii_case("zig"));
            if is_zig {
                cmd.arg("cc");
                if let Some(t) = target {
                    cmd.arg("-target").arg(map_zig_target(t));
                }
            } else if let Some(t) = target {
                cmd.arg(format!("--target={}", t));
            }
            cmd.arg("-std=c99");
            match opt {
                OptLevel::O1 => {
                    cmd.arg("-O1");
                }
                OptLevel::O2 => {
                    cmd.arg("-O2");
                }
                OptLevel::Release => {
                    cmd.arg("-O3").arg("-DNDEBUG");
                }
                OptLevel::Hardened => {
                    cmd.arg("-O2")
                        .arg("-DYANT_HARDENED=1")
                        .arg("-fstack-protector-strong");
                }
                OptLevel::Debug => {
                    cmd.arg("-O0").arg("-g");
                }
            }
            if !target_is_windows && !target_is_wasm {
                cmd.arg("-pthread");
            }

            if let Ok(extra) = std::env::var("YANT_CC_FLAGS") {
                for flag in extra.split_whitespace() {
                    cmd.arg(flag);
                }
            }

            cmd.arg(src_c).arg("-o").arg(&final_out);

            if target_is_windows {
                cmd.arg("-lws2_32").arg("-lbcrypt").arg("-lcrypt32");
            }
        }
        CompilerKind::Msvc => {
            if let Some(t) = target {
                if !target_is_windows {
                    return Err(format!(
                        "MSVC '{}' cannot cross-compile to target '{}'; set CC=zig or CC=clang",
                        compiler, t
                    ));
                }
            }
            let obj = src_c.with_extension("obj");
            cmd.arg("/nologo").arg("/TC");
            match opt {
                OptLevel::O1 => {
                    cmd.arg("/O1");
                }
                OptLevel::O2 => {
                    cmd.arg("/O2");
                }
                OptLevel::Release => {
                    cmd.arg("/O2").arg("/DNDEBUG");
                }
                OptLevel::Hardened => {
                    cmd.arg("/O2").arg("/DYANT_HARDENED=1").arg("/GS");
                }
                OptLevel::Debug => {
                    cmd.arg("/Od").arg("/Zi");
                }
            }
            cmd.arg(format!("/Fe:{}", final_out.display()))
                .arg(format!("/Fo:{}", obj.display()))
                .arg(src_c)
                .arg("/link")
                .arg("ws2_32.lib")
                .arg("bcrypt.lib")
                .arg("crypt32.lib");
            tmp_obj = Some(obj);
        }
        CompilerKind::Tcc => {
            let args = build_tcc_args(
                &compiler,
                src_c,
                &final_out,
                opt,
                target,
                target_is_windows,
                target_is_wasm,
            )?;
            cmd.args(args);
        }
    }

    let output = cmd
        .output()
        .map_err(|e| format!("failed to invoke C compiler '{}': {}", compiler, e))?;

    if let Some(obj) = tmp_obj {
        let _ = fs::remove_file(obj);
    }

    if !output.status.success() {
        let _ = fs::remove_file(&final_out);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.into_owned()
        } else {
            stdout.into_owned()
        };
        return Err(detail);
    }

    Ok(final_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_target_triple() {
        assert!(validate_target_triple("x86_64-unknown-linux-gnu").is_ok());
        assert!(validate_target_triple("aarch64-apple-darwin").is_ok());
        assert!(validate_target_triple("wasm32-wasi").is_ok());
        assert!(validate_target_triple("").is_err());
        assert!(validate_target_triple("-O3").is_err());
        assert!(validate_target_triple("bad target;rm").is_err());
    }

    #[test]
    fn test_map_zig_target() {
        assert_eq!(map_zig_target("x86_64-unknown-linux-gnu"), "x86_64-linux-gnu");
        assert_eq!(map_zig_target("aarch64-apple-darwin"), "aarch64-macos");
        assert_eq!(map_zig_target("wasm32-unknown-unknown"), "wasm32-freestanding");
        assert_eq!(map_zig_target("x86_64-pc-windows-gnu"), "x86_64-windows-gnu");
    }

    #[test]
    fn test_target_exe_path() {
        assert_eq!(
            target_exe_path(Path::new("app"), Some("x86_64-pc-windows-gnu")),
            PathBuf::from("app.exe")
        );
        assert_eq!(
            target_exe_path(Path::new("app"), Some("wasm32-wasi")),
            PathBuf::from("app.wasm")
        );
        assert_eq!(
            target_exe_path(Path::new("app"), Some("x86_64-unknown-linux-gnu")),
            PathBuf::from("app")
        );
    }

    #[test]
    fn test_classify_compiler() {
        assert_eq!(classify_compiler("tcc"), CompilerKind::Tcc);
        assert_eq!(classify_compiler("tcc.exe"), CompilerKind::Tcc);
        assert_eq!(classify_compiler("/usr/local/bin/tcc"), CompilerKind::Tcc);
        assert_eq!(classify_compiler("cl"), CompilerKind::Msvc);
        assert_eq!(classify_compiler("cl.exe"), CompilerKind::Msvc);
        assert_eq!(classify_compiler("gcc"), CompilerKind::GccLike);
        assert_eq!(classify_compiler("clang"), CompilerKind::GccLike);
        assert_eq!(classify_compiler("zig"), CompilerKind::GccLike);
    }

    #[test]
    fn test_build_tcc_args_omits_unsupported_flags() {
        let src = Path::new("main.c");
        let out = Path::new("app");

        let hardened = build_tcc_args("tcc", src, out, OptLevel::Hardened, None, false, false)
            .expect("tcc hardened args");
        assert!(hardened.contains(&"-O2".to_string()));
        assert!(hardened.contains(&"-DYANT_HARDENED=1".to_string()));
        assert!(hardened.contains(&"-pthread".to_string()));
        assert!(!hardened.contains(&"-fstack-protector-strong".to_string()));
        assert!(!hardened.contains(&"-std=c99".to_string()));
        assert!(!hardened.contains(&"-O3".to_string()));

        let release = build_tcc_args("tcc", src, out, OptLevel::Release, None, false, false)
            .expect("tcc release args");
        assert!(release.contains(&"-O2".to_string()));
        assert!(release.contains(&"-DNDEBUG".to_string()));
        assert!(!release.contains(&"-O3".to_string()));
        assert!(!release.contains(&"-fstack-protector-strong".to_string()));

        let debug = build_tcc_args("tcc", src, out, OptLevel::Debug, None, false, false)
            .expect("tcc debug args");
        assert!(debug.contains(&"-O0".to_string()));
        assert!(debug.contains(&"-g".to_string()));

        let win = build_tcc_args("tcc.exe", src, out, OptLevel::O1, None, true, false)
            .expect("tcc windows args");
        assert!(win.contains(&"-O1".to_string()));
        assert!(!win.contains(&"-pthread".to_string()));
        assert!(win.contains(&"-lws2_32".to_string()));
        assert!(win.contains(&"-lbcrypt".to_string()));
        assert!(win.contains(&"-lcrypt32".to_string()));

        let cross = build_tcc_args(
            "tcc",
            src,
            out,
            OptLevel::O2,
            Some("aarch64-unknown-linux-gnu"),
            false,
            false,
        );
        assert!(cross.is_err());
        assert!(cross.unwrap_err().contains("CC=zig"));
    }

    #[test]
    fn test_check_native_min_cc() {
        assert!(check_native_min_cc("any", "tcc", CompilerKind::Tcc).is_ok());
        assert!(check_native_min_cc("any", "zig", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("any", "cl", CompilerKind::Msvc).is_ok());

        assert!(check_native_min_cc("tcc", "tcc", CompilerKind::Tcc).is_ok());
        assert!(check_native_min_cc("tcc", "gcc", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("tcc", "cl", CompilerKind::Msvc).is_ok());

        let err = check_native_min_cc("zig", "tcc", CompilerKind::Tcc).unwrap_err();
        assert!(err.contains("E255_NATIVE_CC_UNSUPPORTED"));
        assert!(check_native_min_cc("zig", "zig", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("zig", "clang", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("zig", "cl", CompilerKind::Msvc).is_ok());

        let bad = check_native_min_cc("bogus", "gcc", CompilerKind::GccLike).unwrap_err();
        assert!(bad.contains("E255_NATIVE_CC_UNSUPPORTED"));
    }
}
