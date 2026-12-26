use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{}_{}", prefix, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn workspace_check_passes_valid_members_and_skips_excluded() {
    let root = unique_temp_dir("isurus_workspace_cli");
    let root_manifest = root.join("isurus.toml");
    fs::write(
        &root_manifest,
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates/ignored"]
"#,
    )
    .expect("write root manifest");

    // Member 1: alpha
    let alpha = root.join("crates/alpha");
    fs::create_dir_all(&alpha).expect("create alpha dir");
    fs::write(
        alpha.join("isurus.toml"),
        r#"[package]
name = "alpha"
version = "0.1.0"
entry = "main.isr"
"#,
    )
    .expect("write alpha manifest");
    fs::write(
        alpha.join("main.isr"),
        r#"mod alpha

fn main() -> i64 {
    return 42
}
"#,
    )
    .expect("write alpha main.isr");

    // Member 2: beta
    let beta = root.join("crates/beta");
    fs::create_dir_all(&beta).expect("create beta dir");
    fs::write(
        beta.join("isurus.toml"),
        r#"[package]
name = "beta"
version = "0.1.0"
entry = "main.isr"
"#,
    )
    .expect("write beta manifest");
    fs::write(
        beta.join("main.isr"),
        r#"mod beta

fn helper(x: i64) -> i64 {
    return x + 1
}

fn main() -> i64 {
    return helper(1)
}
"#,
    )
    .expect("write beta main.isr");

    // Excluded member: ignored (intentionally broken code to prove it is skipped)
    let ignored = root.join("crates/ignored");
    fs::create_dir_all(&ignored).expect("create ignored dir");
    fs::write(
        ignored.join("isurus.toml"),
        r#"[package]
name = "ignored"
version = "0.1.0"
entry = "main.isr"
"#,
    )
    .expect("write ignored manifest");
    fs::write(ignored.join("main.isr"), "fn broken( -> i64 { !!! }\n")
        .expect("write ignored main.isr");

    let bin = env!("CARGO_BIN_EXE_isurus");
    let output = Command::new(bin)
        .args(["check", "--workspace", "--manifest"])
        .arg(&root_manifest)
        .output()
        .expect("run isurus check --workspace");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let _ = fs::remove_dir_all(&root);

    assert!(
        output.status.success(),
        "expected success, got status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
    assert!(
        stdout.contains("crates/alpha") && stdout.contains("crates/beta"),
        "expected alpha and beta in output, got:\n{}",
        stdout
    );
    assert!(
        !stdout.contains("crates/ignored") && !stderr.contains("crates/ignored"),
        "expected ignored member to be skipped\nstdout:\n{}\nstderr:\n{}",
        stdout,
        stderr
    );
    assert!(
        stdout.contains("workspace check: 2 passed, 0 failed (2 total)"),
        "expected summary line in output, got:\n{}",
        stdout
    );
}
