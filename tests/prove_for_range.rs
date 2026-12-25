use std::fs;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn write_tmp(name: &str, src: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_prove_for_range_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    fs::write(&path, src).expect("write temp .isr");
    path
}

const FOR_RANGE_SRC: &str = r#"mod for_range_cli

pub fn count_up(n: i64) -> i64
    uses []
    pre n >= 0
    post (r) => r >= 0
{
    let mut acc: i64 = 0
    for x in 0..n
        invariant acc >= 0
        invariant x >= 0, x <= n
    {
        acc = acc + 1
    }
    return acc
}

fn main() -> i64 { return 0 }
"#;

#[test]
fn prove_emit_smt2_for_range_with_multiple_invariants() {
    let f = write_tmp("for_range_ok.isr", FOR_RANGE_SRC);
    let out = Command::new(isurus_bin())
        .args(["prove", "--emit-smt2", "--fn", "count_up", f.to_str().unwrap()])
        .output()
        .expect("run isurus prove");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("; === base_case ==="), "{}", text);
    assert!(text.contains("; === inductive_step ==="), "{}", text);
    assert!(text.contains("; === exit_condition ==="), "{}", text);
    assert!(
        text.contains("(assert (not (and (>= 0 0) (>= 0 0) (<= 0 v_n))))"),
        "{}",
        text
    );
    assert!(text.contains("(assert (< st_x v_n))"), "{}", text);
    assert!(text.contains("(+ st_x 1)"), "{}", text);
    assert!(text.contains("(assert (not (< ex_x v_n)))"), "{}", text);
    assert!(
        !text.contains("; loop over-approximated"),
        "range loop should not fall back to havoc:\n{}",
        text
    );
    let opens = text.matches('(').count();
    let closes = text.matches(')').count();
    assert_eq!(opens, closes, "unbalanced SMT parens:\n{}", text);
}

#[test]
fn check_cli_rejects_secret_invariant_and_unbound_identifier() {
    let secret = write_tmp(
        "secret_invariant.isr",
        r#"mod bad_secret_inv
fn f(s: secret[i64]) -> i64 {
    let mut i = 0
    for x in 0..3 invariant s > 0 {
        i = i + x
    }
    return i
}
fn main() -> i64 { return 0 }
"#,
    );
    let out = Command::new(isurus_bin())
        .args(["check", "--ai", secret.to_str().unwrap()])
        .output()
        .expect("run isurus check --ai");
    assert!(!out.status.success(), "secret invariant must be rejected");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("E217_SECRET_IN_CONTROL_FLOW"), "{}", text);

    let unbound = write_tmp(
        "unbound_invariant.isr",
        r#"mod bad_unbound_inv
fn f() -> i64 {
    let mut i = 0
    while i < 3 invariant ghost > 0 {
        i = i + 1
    }
    return i
}
fn main() -> i64 { return 0 }
"#,
    );
    let out = Command::new(isurus_bin())
        .args(["check", unbound.to_str().unwrap()])
        .output()
        .expect("run isurus check");
    assert!(!out.status.success(), "unbound invariant var must be rejected");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("E201_UNKNOWN_SYMBOL"), "{}", text);
    assert!(text.contains("ghost"), "{}", text);
}

#[test]
fn fmt_formats_multiple_invariant_clauses_and_checks_clean() {
    let f = write_tmp(
        "fmt_invariants.isr",
        r#"mod fmt_inv
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    for x in xs invariant x >= 0 invariant x < 10 {
        i = i + x
    }
    i
}
fn main() -> i64 { return 0 }
"#,
    );
    let out = Command::new(isurus_bin())
        .args(["fmt", f.to_str().unwrap()])
        .output()
        .expect("run isurus fmt");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let formatted = fs::read_to_string(&f).expect("read formatted");
    assert!(
        formatted.contains("invariant x >= 0") && formatted.contains("invariant x < 10"),
        "{}",
        formatted
    );
    let out = Command::new(isurus_bin())
        .args(["fmt", "--check", f.to_str().unwrap()])
        .output()
        .expect("run isurus fmt --check");
    assert!(
        out.status.success(),
        "stderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
}
