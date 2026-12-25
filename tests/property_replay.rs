use std::fs;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn write_tmp(name: &str, src: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_property_replay_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    fs::write(&path, src).expect("write temp .isr");
    path
}

fn find_token(text: &str) -> Option<String> {
    let start = text.find("isr1_")?;
    let rest = &text[start..];
    let token: String = rest.chars().take(21).collect();
    if token.len() == 21 && token[5..].chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token)
    } else {
        None
    }
}

#[test]
fn test_runs_prop_seeded_properties_shrinks_and_replays_with_token() {
    let src = r#"
mod prop_suite

pub fn test_unit_ok() -> bool {
    return 1 + 1 == 2
}

pub fn prop_identity(x: i64) -> i64
    pre x >= -1000 && x <= 1000
    post (r) => r == x
{
    return x
}

pub fn prop_small(x: i64) -> i64
    pre x >= 0 && x <= 100000
    post (r) => r <= 10
{
    return x
}

fn main() -> i64 {
    return 0
}
"#;
    let path = write_tmp("prop_suite.isr", src);

    let human = Command::new(isurus_bin())
        .args(["test", "--no-manifest"])
        .arg(&path)
        .output()
        .expect("isurus test");
    assert!(!human.status.success(), "expected property failure");
    let out = stdout_norm(&human);
    assert!(out.contains("[PASS] test_unit_ok"), "got:\n{}", out);
    assert!(out.contains("[PASS] prop_identity (64 seeds)"), "got:\n{}", out);
    assert!(out.contains("[FAIL] prop_small"), "got:\n{}", out);
    assert!(
        out.contains("shrunk in ") && out.contains("on (x=11)"),
        "expected shrunk counterexample x=11, got:\n{}",
        out
    );
    let token = find_token(&out).expect("expected isr1_ replay token in output");
    assert_eq!(token.len(), 21);

    // The same default run is deterministic on replay.
    let ai = Command::new(isurus_bin())
        .args(["test", "--no-manifest", "--ai"])
        .arg(&path)
        .output()
        .expect("isurus test --ai");
    assert!(!ai.status.success());
    let ai_out = stdout_norm(&ai);
    let trimmed = ai_out.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "expected JSON, got:\n{}",
        trimmed
    );
    assert!(trimmed.contains("\"name\":\"prop_identity (64 seeds)\""));
    assert!(trimmed.contains("\"name\":\"prop_small\""));
    assert!(trimmed.contains(&token), "JSON should carry replay token:\n{}", trimmed);

    // Explicit replay with the emitted token reproduces the same failure.
    let replay = Command::new(isurus_bin())
        .args(["test", "--no-manifest", "--seed", &token])
        .arg(&path)
        .output()
        .expect("isurus test --seed token");
    assert!(!replay.status.success());
    let replay_out = stdout_norm(&replay);
    assert!(replay_out.contains("on (x=11)"), "got:\n{}", replay_out);
    assert!(replay_out.contains(&token), "got:\n{}", replay_out);

    let _ = fs::remove_file(&path);
}

#[test]
fn test_passing_properties_do_not_need_unit_tests() {
    let src = r#"
mod prop_pass

pub fn prop_add_zero(x: i64) -> i64
    pre x >= -5000 && x <= 5000
    post (r) => r == x
{
    return x + 0
}

fn main() -> i64 {
    return 0
}
"#;
    let path = write_tmp("prop_pass.isr", src);
    let out = Command::new(isurus_bin())
        .args(["test", "--no-manifest", "--seeds", "128", "--ai"])
        .arg(&path)
        .output()
        .expect("isurus test --seeds");
    assert!(out.status.success(), "stdout:\n{}", stdout_norm(&out));
    let text = stdout_norm(&out);
    assert!(text.contains("\"ok\":true"), "got:\n{}", text);
    assert!(text.contains("\"name\":\"prop_add_zero (128 seeds)\""), "got:\n{}", text);
    let _ = fs::remove_file(&path);
}

#[test]
fn fuzz_seed_token_is_reported_and_accepted() {
    let src = r#"
mod fuzz_seed

pub fn f(x: i64) -> i64
    pre x >= 0 && x <= 100000
    post (r) => r <= 10
{
    return x
}

fn main() -> i64 {
    return f(0)
}
"#;
    let path = write_tmp("fuzz_seed.isr", src);
    let first = Command::new(isurus_bin())
        .args(["fuzz", "--no-manifest", "--ai", "--iters", "100", "--seed", "42"])
        .arg(&path)
        .output()
        .expect("isurus fuzz --seed 42");
    assert!(!first.status.success());
    let first_out = stdout_norm(&first);
    assert!(first_out.contains("\"replay_token\":\"isr1_000000000000002a\""), "got:\n{}", first_out);
    assert!(first_out.contains("\"args\":\"x=11\""), "got:\n{}", first_out);

    let replay = Command::new(isurus_bin())
        .args(["fuzz", "--no-manifest", "--ai", "--iters", "100", "--seed", "isr1_000000000000002a"])
        .arg(&path)
        .output()
        .expect("isurus fuzz --seed token");
    assert!(!replay.status.success());
    let replay_out = stdout_norm(&replay);
    assert_eq!(
        replay_out.replace("isr1_000000000000002a", "TOKEN"),
        first_out.replace("isr1_000000000000002a", "TOKEN"),
        "replay with token should match original seeded run"
    );
    let _ = fs::remove_file(&path);
}
