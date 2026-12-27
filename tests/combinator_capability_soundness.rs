use std::fs;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn check_source(name: &str, src: &str) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!(
        "isurus_cap_comb_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    let file = dir.join(format!("{name}.isr"));
    fs::write(&file, src).expect("write test .isr");
    let out = Command::new(isurus_bin())
        .args(["check", file.to_str().unwrap()])
        .output()
        .expect("run isurus check");
    let _ = fs::remove_dir_all(&dir);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

#[test]
fn pure_caller_cannot_escape_caps_via_vec_map_or_fold() {
    let src = r#"
mod cap_escape_vec

fn log_and_inc(x: i64) -> i64 uses [IO] {
    print(i64_to_str(x))
    return x + 1
}

fn log_acc(acc: i64, x: i64) -> i64 uses [IO] {
    print(i64_to_str(x))
    return acc + x
}

fn pure_map(xs: vec[i64]) -> vec[i64] {
    return xs.map(log_and_inc)
}

fn pure_fold(xs: vec[i64]) -> i64 {
    return xs.fold(0, log_acc)
}

fn main() uses [IO] {
    let ys = pure_map([1, 2, 3])
    let s = pure_fold(ys)
    print(i64_to_str(s))
}
"#;
    let (ok, output) = check_source("vec_escape", src);
    assert!(
        !ok && output.matches("E204_MISSING_CAPABILITY").count() >= 2,
        "expected >=2 E204_MISSING_CAPABILITY for vec.map + vec.fold, got ok={ok}\n{output}"
    );
}

#[test]
fn pure_caller_cannot_escape_caps_via_opt_and_res_combinators() {
    let src = r#"
mod cap_escape_opt_res

fn read_env_opt(k: str) -> opt[str] uses [Env] {
    return env_get(k)
}

fn pure_opt(x: opt[str]) -> opt[str] {
    return x.and_then(read_env_opt)
}

fn log_err(e: str) -> str uses [IO] {
    print(e)
    return e
}

fn pure_res(r: res[i64, str]) -> res[i64, str] {
    return r.map_err(log_err)
}

fn main() {
    let _ = pure_opt(Some("HOME"))
    let _ = pure_res(Err("boom"))
}
"#;
    let (ok, output) = check_source("opt_res_escape", src);
    assert!(
        !ok && output.matches("E204_MISSING_CAPABILITY").count() >= 2,
        "expected >=2 E204_MISSING_CAPABILITY for opt.and_then + res.map_err, got ok={ok}\n{output}"
    );
}

#[test]
fn caller_with_matching_cap_can_use_combinator_callback() {
    let src = r#"
mod cap_allowed_combinator

fn log_and_inc(x: i64) -> i64 uses [IO] {
    print(i64_to_str(x))
    return x + 1
}

fn io_caller(xs: vec[i64]) -> vec[i64] uses [IO] {
    return xs.map(log_and_inc)
}

fn main() uses [IO] {
    let ys = io_caller([1, 2, 3])
    print(i64_to_str(ys.len()))
}
"#;
    let (ok, output) = check_source("vec_map_allowed", src);
    assert!(
        ok,
        "expected check to succeed when caller declares uses [IO], got:\n{output}"
    );
}
