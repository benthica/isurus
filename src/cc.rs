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
            let kind = if is_msvc_name(trimmed) {
                CompilerKind::Msvc
            } else {
                CompilerKind::GccLike
            };
            return (trimmed.to_string(), kind);
        }
    }

    #[cfg(windows)]
    let candidates = ["clang", "gcc", "cc", "cl", "zig"];
    #[cfg(not(windows))]
    let candidates = ["cc", "clang", "gcc", "zig"];

    for cand in candidates {
        if probe_compiler(cand) {
            let kind = if is_msvc_name(cand) {
                CompilerKind::Msvc
            } else {
                CompilerKind::GccLike
            };
            return (cand.to_string(), kind);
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
}
