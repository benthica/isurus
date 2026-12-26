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
fn workspace_test_passes_valid_members_and_skips_excluded() {
    let root = unique_temp_dir("isurus_workspace_test_pass");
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

pub fn double_val(x: i64) -> i64 {
    return x * 2
}

fn main() -> i64 {
    return double_val(21)
}
"#,
    )
    .expect("write alpha main.isr");
    fs::write(
        alpha.join("test_alpha.isr"),
        r#"mod test_alpha
import main

pub fn test_double_val() -> bool {
    return double_val(21) == 42
}
"#,
    )
    .expect("write alpha test_alpha.isr");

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

pub fn inc(x: i64) -> i64 {
    return x + 1
}

fn main() -> i64 {
    return inc(1)
}
"#,
    )
    .expect("write beta main.isr");
    fs::write(
        beta.join("test_beta.isr"),
        r#"mod test_beta
import main

pub fn test_inc() -> bool {
    return inc(41) == 42
}
"#,
    )
    .expect("write beta test_beta.isr");

    // Excluded member: ignored (intentionally failing test to prove it is skipped)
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
    fs::write(
        ignored.join("main.isr"),
        r#"mod ignored

fn main() -> i64 {
    return 0
}
"#,
    )
    .expect("write ignored main.isr");
    fs::write(
        ignored.join("test_ignored.isr"),
        r#"mod test_ignored

pub fn test_always_fails() -> bool {
    return false
}
"#,
    )
    .expect("write ignored test_ignored.isr");

    let bin = env!("CARGO_BIN_EXE_isurus");
    let output = Command::new(bin)
        .args(["test", "--workspace", "--manifest"])
        .arg(&root_manifest)
        .output()
        .expect("run isurus test --workspace");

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
        stdout.contains("workspace test: 2 passed, 0 failed (2 total)"),
        "expected summary line in output, got:\n{}",
        stdout
    );
}

#[test]
fn workspace_test_fails_when_member_test_fails() {
    let root = unique_temp_dir("isurus_workspace_test_fail");
    let root_manifest = root.join("isurus.toml");
    fs::write(
        &root_manifest,
        r#"[workspace]
members = ["crates/good", "crates/bad"]
"#,
    )
    .expect("write root manifest");

    // Member 1: good
    let good = root.join("crates/good");
    fs::create_dir_all(&good).expect("create good dir");
    fs::write(
        good.join("isurus.toml"),
        r#"[package]
name = "good"
version = "0.1.0"
entry = "main.isr"
"#,
    )
    .expect("write good manifest");
    fs::write(
        good.join("main.isr"),
        r#"mod good

fn main() -> i64 {
    return 1
}
"#,
    )
    .expect("write good main.isr");
    fs::write(
        good.join("test_good.isr"),
        r#"mod test_good

pub fn test_ok() -> bool {
    return 1 + 1 == 2
}
"#,
    )
    .expect("write good test_good.isr");

    // Member 2: bad
    let bad = root.join("crates/bad");
    fs::create_dir_all(&bad).expect("create bad dir");
    fs::write(
        bad.join("isurus.toml"),
        r#"[package]
name = "bad"
version = "0.1.0"
entry = "main.isr"
"#,
    )
    .expect("write bad manifest");
    fs::write(
        bad.join("main.isr"),
        r#"mod bad

fn main() -> i64 {
    return 1
}
"#,
    )
    .expect("write bad main.isr");
    fs::write(
        bad.join("test_bad.isr"),
        r#"mod test_bad

pub fn test_boom() -> bool {
    return 1 + 1 == 3
}
"#,
    )
    .expect("write bad test_bad.isr");

    let bin = env!("CARGO_BIN_EXE_isurus");
    let output = Command::new(bin)
        .args(["test", "--workspace", "--manifest"])
        .arg(&root_manifest)
        .output()
        .expect("run isurus test --workspace");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let _ = fs::remove_dir_all(&root);

    assert!(
        !output.status.success(),
        "expected non-zero exit when a member test fails\nstdout:\n{}\nstderr:\n{}",
        stdout,
        stderr
    );
    assert!(
        stdout.contains("crates/good"),
        "expected good member in stdout, got:\n{}",
        stdout
    );
    assert!(
        stderr.contains("crates/bad"),
        "expected bad member in stderr, got:\n{}",
        stderr
    );
    assert!(
        stdout.contains("workspace test: 1 passed, 1 failed (2 total)"),
        "expected summary line in stdout, got:\n{}",
        stdout
    );
}
