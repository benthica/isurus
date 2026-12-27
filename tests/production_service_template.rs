use std::path::PathBuf;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

#[test]
fn production_service_check_test_fuzz_and_strict_sandbox_codegen() {
    let server_isr = repo_root().join("examples/production_service/server.isr");
    assert!(server_isr.exists(), "missing {}", server_isr.display());

    // 1. Static check (types, capabilities, taint, macros, derives)
    let chk = Command::new(isurus_bin())
        .args(["check", server_isr.to_str().unwrap()])
        .output()
        .expect("run isurus check");
    assert!(
        chk.status.success(),
        "isurus check failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&chk),
        stderr_norm(&chk)
    );

    // 2. Unit tests (derive Default/Ord/Eq/Hash/Json + macro envelopes + contract helpers)
    let tst = Command::new(isurus_bin())
        .args(["test", server_isr.to_str().unwrap()])
        .output()
        .expect("run isurus test");
    assert!(
        tst.status.success(),
        "isurus test failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&tst),
        stderr_norm(&tst)
    );
    assert!(
        stdout_norm(&tst).contains("TEST: total=3, passed=3, failed=0"),
        "unexpected test summary:\n{}",
        stdout_norm(&tst)
    );

    // 3. Emit C99 with --os-sandbox-strict and verify least-privilege bitmask (Net only, no Proc/FS)
    let emit = Command::new(isurus_bin())
        .args(["emit-c", "--os-sandbox-strict", server_isr.to_str().unwrap()])
        .output()
        .expect("run isurus emit-c");
    assert!(
        emit.status.success(),
        "isurus emit-c failed:\nstderr:\n{}",
        stderr_norm(&emit)
    );
    let c_src = stdout_norm(&emit);
    let sb_line = c_src
        .lines()
        .find(|l| l.contains("isurus_sb_rc = isurus_sandbox_apply"))
        .expect("missing isurus_sb_rc = isurus_sandbox_apply(...) call in generated C");
    assert!(
        sb_line.contains("ISURUS_SANDBOX_ALLOW_NET") && sb_line.trim_end().ends_with(", 1);"),
        "expected strict Net-only OS sandbox call, got: {sb_line}"
    );
    assert!(
        !sb_line.contains("ISURUS_SANDBOX_ALLOW_PROC") && !sb_line.contains("ISURUS_SANDBOX_ALLOW_FS"),
        "production service must not grant ALLOW_PROC or ALLOW_FS, got: {sb_line}"
    );
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn production_service_live_strict_sandbox_soak_smoke() {
    let server_isr = repo_root().join("examples/production_service/server.isr");
    let soak_py = repo_root().join("examples/production_service/soak.py");
    let bin_path = std::env::temp_dir().join(format!(
        "isurus_prod_service_smoke_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&bin_path);

    let build = Command::new(isurus_bin())
        .args([
            "build",
            "--os-sandbox-strict",
            server_isr.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("build production_service");
    assert!(
        build.status.success(),
        "build failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&build),
        stderr_norm(&build)
    );

    let soak = Command::new("python3")
        .args([
            soak_py.to_str().unwrap(),
            "--binary",
            bin_path.to_str().unwrap(),
            "--duration",
            "3",
            "--warmup",
            "1",
            "--sample-interval",
            "1",
            "--concurrency",
            "4",
            "--max-error-rate",
            "0.0",
            "--max-fd-growth",
            "8",
        ])
        .output()
        .expect("run soak.py");

    let _ = std::fs::remove_file(&bin_path);

    assert!(
        soak.status.success(),
        "live soak smoke failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&soak),
        stderr_norm(&soak)
    );
    let out = stdout_norm(&soak);
    assert!(out.contains("seccomp=2"), "expected seccomp=2 in output:\n{out}");
    assert!(out.contains("Verdict:     PASS"), "expected PASS verdict:\n{out}");
}
