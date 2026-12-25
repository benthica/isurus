use std::fs;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn write_tmp_isr(name: &str, src: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_fuzz_shrink_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    fs::write(&path, src).expect("write temp .isr");
    path
}

#[test]
fn fuzz_shrinks_i64_counterexample_to_minimal() {
    let src = r#"
mod shrink_i64

fn f(x: i64) -> i64
    pre x >= 0 && x <= 100000
    post (r) => r <= 10
{
    return x
}

fn main() -> i64 {
    return f(0)
}
"#;
    let path = write_tmp_isr("shrink_i64.isr", src);

    let human = Command::new(isurus_bin())
        .args(["fuzz", path.to_str().unwrap()])
        .output()
        .expect("isurus fuzz human");
    assert!(!human.status.success(), "expected fuzz failure");
    let human_out = stdout_norm(&human);
    assert!(
        human_out.contains("f(x=11)"),
        "expected shrunk counterexample f(x=11), got:\n{}",
        human_out
    );
    assert!(
        human_out.contains("shrunk in "),
        "expected shrink step count in human output, got:\n{}",
        human_out
    );

    let ai = Command::new(isurus_bin())
        .args(["fuzz", "--ai", path.to_str().unwrap()])
        .output()
        .expect("isurus fuzz --ai");
    assert!(!ai.status.success(), "expected fuzz --ai failure");
    let ai_out = stdout_norm(&ai);
    let trimmed = ai_out.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "expected valid JSON object, got:\n{}",
        trimmed
    );
    assert!(trimmed.contains("\"ok\":false"), "got:\n{}", trimmed);
    assert!(trimmed.contains("\"function\":\"f\""), "got:\n{}", trimmed);
    assert!(trimmed.contains("\"args\":\"x=11\""), "got:\n{}", trimmed);
    assert!(trimmed.contains("\"violated_post\":"), "got:\n{}", trimmed);
    assert!(trimmed.contains("\"line\":"), "got:\n{}", trimmed);
    assert!(trimmed.contains("\"shrunk_steps\":"), "got:\n{}", trimmed);
    assert!(!trimmed.contains("\"shrunk_steps\":0"), "expected >0 shrink steps, got:\n{}", trimmed);

    let _ = fs::remove_file(&path);
}

#[test]
fn fuzz_shrinks_str_and_f64_counterexamples() {
    let src = r#"
mod shrink_str_f64

fn check_str(msg: str) -> i64
    post (r) => r <= 3
{
    return msg.len()
}

fn check_f64(x: f64) -> f64
    pre x >= 0.0 && x <= 1000.0
    post (r) => r <= 10.0
{
    return x
}

fn main() -> i64 {
    return check_str("ok")
}
"#;
    let path = write_tmp_isr("shrink_str_f64.isr", src);

    let ai = Command::new(isurus_bin())
        .args(["fuzz", "--ai", path.to_str().unwrap()])
        .output()
        .expect("isurus fuzz --ai str+f64");
    assert!(!ai.status.success(), "expected fuzz failure");
    let ai_out = stdout_norm(&ai);
    assert!(
        ai_out.contains("\"args\":\"msg=\\\"aaaa\\\"\""),
        "expected string shrunk to \"aaaa\", got:\n{}",
        ai_out
    );
    assert!(
        ai_out.contains("\"function\":\"check_f64\""),
        "expected check_f64 counterexample, got:\n{}",
        ai_out
    );
    assert!(
        ai_out.contains("\"args\":\"x=12.5\""),
        "expected f64 shrunk to x=12.5, got:\n{}",
        ai_out
    );

    let _ = fs::remove_file(&path);
}
