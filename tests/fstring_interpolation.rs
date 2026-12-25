use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn write_temp_isr(name: &str, src: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("isurus_fstr_test_{}_{}", std::process::id(), id));
    fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join(name);
    fs::write(&path, src).expect("write temp .isr");
    path
}

fn run_isr(name: &str, src: &str) -> String {
    let path = write_temp_isr(name, src);
    let out = Command::new(isurus_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("run isurus");
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        out.status.success(),
        "isurus run failed for {}:\nstdout: {}\nstderr: {}",
        name,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    stdout_norm(&out)
}

fn check_ai_err(name: &str, src: &str, expected_code: &str) {
    let path = write_temp_isr(name, src);
    let out = Command::new(isurus_bin())
        .args(["check", "--ai", path.to_str().unwrap()])
        .output()
        .expect("check --ai");
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        !out.status.success(),
        "expected {} to fail with {}, but it succeeded",
        name,
        expected_code
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(expected_code) || stderr.contains(expected_code),
        "expected {} in output:\nstdout: {}\nstderr: {}",
        expected_code,
        stdout,
        stderr
    );
}

#[test]
fn fstring_scalars_and_expressions() {
    let src = r#"mod main

fn main() -> i64 uses [IO] {
    let s: str = "world"
    let i: i64 = -42
    let u8v: u8 = 250
    let u32v: u32 = 123456
    let u64v: u64 = 9876543210
    let f32v: f32 = 1.5
    let f64v: f64 = 2.25
    let b1: bool = true
    let b2: bool = false
    let a: i64 = 10
    let b: i64 = 20

    print(f"hello {s}!")
    print(f"i={i} u8={u8v} u32={u32v} u64={u64v}")
    print(f"f32={f32v} f64={f64v} b1={b1} b2={b2}")
    print(f"sum={a + b}")
    print(f"")
    print(f"literal only")
    return 0
}
"#;
    let out = run_isr("scalars.isr", src);
    assert_eq!(
        out.trim(),
        "hello world!\ni=-42 u8=250 u32=123456 u64=9876543210\nf32=1.5 f64=2.25 b1=true b2=false\nsum=30\n\nliteral only"
    );
}

#[test]
fn fstring_nested_quotes_and_brace_escapes() {
    let src = r#"mod main

fn wrap(x: str) -> str {
    return x
}

fn main() -> i64 uses [IO] {
    let name: str = "alice"
    let port: i64 = 8080
    print(f"nested: {wrap("bob")}")
    print(f"{{\"name\": \"{name}\", \"port\": {port}}}")
    let plain_json: str = "{\"ok\": true, \"n\": 1}"
    print(plain_json)
    return 0
}
"#;
    let out = run_isr("nested_and_json.isr", src);
    assert_eq!(
        out.trim(),
        "nested: bob\n{\"name\": \"alice\", \"port\": 8080}\n{\"ok\": true, \"n\": 1}"
    );
}

#[test]
fn fstring_nested_fstring_and_loop_rc() {
    let src = r#"mod main

fn main() -> i64 uses [IO] {
    let mut i: i64 = 0
    let mut last: str = ""
    while i < 5 {
        let inner: str = f"n={i}"
        last = f"outer({inner}, {f"sub={i * 2}"})"
        i = i + 1
    }
    print(last)
    return 0
}
"#;
    let out = run_isr("loop_rc.isr", src);
    assert_eq!(out.trim(), "outer(n=4, sub=8)");
}

#[test]
fn fstring_rejects_secret_leak() {
    let src = r#"mod main

fn main() -> i64 uses [IO] {
    let tok: secret[str] = secret("top-secret")
    print(f"token={tok}")
    return 0
}
"#;
    check_ai_err("secret_leak.isr", src, "E216_SECRET_LEAK");
}

#[test]
fn fstring_rejects_untrusted_type_mismatch() {
    let src = r#"mod main

fn main() -> i64 uses [IO] {
    let raw: untrusted[str] = taint("user-input")
    print(f"raw={raw}")
    return 0
}
"#;
    check_ai_err("untrusted_mismatch.isr", src, "E202_TYPE_MISMATCH");
}

#[test]
fn fstring_rejects_non_literal_in_no_heap() {
    let src = r#"mod main

#[no_heap]
fn bad(x: i64) -> str {
    return f"x={x}"
}

fn main() -> i64 {
    return 0
}
"#;
    check_ai_err("no_heap_fstr.isr", src, "E262_NO_HEAP_VIOLATION");
}
