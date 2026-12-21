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
        let has_exe = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if has_exe {
            path.to_path_buf()
        } else {
            let mut s = path.as_os_str().to_os_string();
            s.push(".exe");
            PathBuf::from(s)
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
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
pub fn compile_c(
    src_c: &Path,
    out_path: &Path,
    opt: OptLevel,
) -> Result<PathBuf, String> {
    let (compiler, kind) = detect_compiler();
    let final_out = exe_path(out_path);

    let mut cmd = Command::new(&compiler);
    let mut tmp_obj: Option<PathBuf> = None;

    match kind {
        CompilerKind::GccLike => {
            if Path::new(&compiler).file_stem().is_some_and(|s| s.eq_ignore_ascii_case("zig")) {
                cmd.arg("cc");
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
                    cmd.arg("-O2").arg("-DYANT_HARDENED=1").arg("-fstack-protector-strong");
                }
                OptLevel::Debug => {
                    cmd.arg("-O0").arg("-g");
                }
            }
            #[cfg(not(windows))]
            cmd.arg("-pthread");

            if let Ok(extra) = std::env::var("YANT_CC_FLAGS") {
                for flag in extra.split_whitespace() {
                    cmd.arg(flag);
                }
            }

            cmd.arg(src_c)
                .arg("-o")
                .arg(&final_out);

            #[cfg(windows)]
            cmd.arg("-lws2_32").arg("-lbcrypt");
        }
        CompilerKind::Msvc => {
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
                .arg("ws2_32.lib").arg("bcrypt.lib");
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
