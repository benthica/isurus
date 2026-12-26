use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus_lang_ergonomics_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write .isr fixture");
        path
    }

    fn run_isurus(&self, args: &[&str], file: &Path) -> std::process::Output {
        Command::new(isurus_bin())
            .args(args)
            .arg(file.to_str().expect("utf-8 fixture path"))
            .output()
            .expect("invoke isurus binary")
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn try_operator_res_ok_and_err_paths() {
    let case = TempCase::new("try_res");
    let src = r#"mod try_res_test

fn checked_div(a: i64, b: i64) -> res[i64, str] {
    if b == 0 {
        return Err("div_by_zero")
    }
    return Ok(a / b)
}

fn compute(a: i64, b: i64, c: i64) -> res[i64, str] {
    let first = checked_div(a, b)?
    let second = checked_div(first, c)?
    return Ok(second + 1)
}

pub fn main() uses [IO] {
    match compute(100, 5, 4) {
        Ok(v) => print(f"ok1={v}"),
        Err(e) => print(f"err1={e}"),
    }
    match compute(100, 0, 4) {
        Ok(v) => print(f"ok2={v}"),
        Err(e) => print(f"err2={e}"),
    }
    match compute(100, 5, 0) {
        Ok(v) => print(f"ok3={v}"),
        Err(e) => print(f"err3={e}"),
    }
}
"#;
    let file = case.write_file("try_res.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "ok1=6\nerr2=div_by_zero\nerr3=div_by_zero\n"
    );
}

#[test]
fn try_operator_opt_some_and_none_paths() {
    let case = TempCase::new("try_opt");
    let src = r#"mod try_opt_test

fn find_pos(x: i64) -> opt[i64] {
    if x > 0 {
        return Some(x * 2)
    }
    return None
}

fn double_pos_sum(a: i64, b: i64) -> opt[i64] {
    let va = find_pos(a)?
    let vb = find_pos(b)?
    return Some(va + vb)
}

fn greet_opt(name: opt[str]) -> opt[str] {
    let n = name?
    return Some(str_concat("hi ", n))
}

pub fn main() uses [IO] {
    match double_pos_sum(3, 4) {
        Some(v) => print(f"s1={v}"),
        None => print("s1=none"),
    }
    match double_pos_sum(3, -1) {
        Some(v) => print(f"s2={v}"),
        None => print("s2=none"),
    }
    match greet_opt(Some("isurus")) {
        Some(s) => print(f"g1={s}"),
        None => print("g1=none"),
    }
    match greet_opt(None) {
        Some(s) => print(f"g2={s}"),
        None => print("g2=none"),
    }
}
"#;
    let file = case.write_file("try_opt.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "s1=14\ns2=none\ng1=hi isurus\ng2=none\n"
    );
}

#[test]
fn try_operator_chained_pipeline() {
    let case = TempCase::new("try_chain");
    let src = r#"mod try_chain_test

fn step1(x: i64) -> res[i64, str] {
    if x < 0 {
        return Err("neg_input")
    }
    return Ok(x + 10)
}

fn step2(x: i64) -> res[i64, str] {
    if x > 100 {
        return Err("too_large")
    }
    return Ok(x * 3)
}

fn step3(x: i64) -> res[i64, str] {
    if x == 30 {
        return Err("forbidden_30")
    }
    return Ok(x - 5)
}

fn pipeline(x: i64) -> res[i64, str] {
    return Ok(step3(step2(step1(x)?)?)?)
}

pub fn main() uses [IO] {
    match pipeline(5) {
        Ok(v) => print(f"p1={v}"),
        Err(e) => print(f"p1_err={e}"),
    }
    match pipeline(-2) {
        Ok(v) => print(f"p2={v}"),
        Err(e) => print(f"p2_err={e}"),
    }
    match pipeline(95) {
        Ok(v) => print(f"p3={v}"),
        Err(e) => print(f"p3_err={e}"),
    }
    match pipeline(0) {
        Ok(v) => print(f"p4={v}"),
        Err(e) => print(f"p4_err={e}"),
    }
}
"#;
    let file = case.write_file("try_chain.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "p1=40\np2_err=neg_input\np3_err=too_large\np4_err=forbidden_30\n"
    );
}

#[test]
fn try_operator_rejects_incompatible_return_types() {
    let case = TempCase::new("try_bad_ret");

    let src_res_in_i64 = r#"mod bad1

fn fail_res() -> res[i64, str] {
    return Err("nope")
}

fn bad() -> i64 {
    let x = fail_res()?
    return x
}

pub fn main() uses [IO] {
    print(f"{bad()}")
}
"#;
    let f1 = case.write_file("bad1.isr", src_res_in_i64);
    let out1 = case.run_isurus(&["check"], &f1);
    assert!(
        !out1.status.success(),
        "expected check failure for '?' on res in fn returning i64"
    );
    let err1 = format!("{}{}", stdout_norm(&out1), stderr_norm(&out1));
    assert!(
        err1.contains("E208_INVALID_TRY_OP"),
        "expected E208_INVALID_TRY_OP, got:\n{err1}"
    );

    let src_opt_in_i64 = r#"mod bad2

fn fail_opt() -> opt[i64] {
    return None
}

fn bad() -> i64 {
    let x = fail_opt()?
    return x
}

pub fn main() uses [IO] {
    print(f"{bad()}")
}
"#;
    let f2 = case.write_file("bad2.isr", src_opt_in_i64);
    let out2 = case.run_isurus(&["check"], &f2);
    assert!(
        !out2.status.success(),
        "expected check failure for '?' on opt in fn returning i64"
    );
    let err2 = format!("{}{}", stdout_norm(&out2), stderr_norm(&out2));
    assert!(
        err2.contains("E208_INVALID_TRY_OP"),
        "expected E208_INVALID_TRY_OP, got:\n{err2}"
    );

    let src_err_mismatch = r#"mod bad3

fn inner() -> res[i64, i64] {
    return Err(42)
}

fn outer() -> res[i64, str] {
    let x = inner()?
    return Ok(x)
}

pub fn main() uses [IO] {
    match outer() {
        Ok(v) => print(f"{v}"),
        Err(e) => print(e),
    }
}
"#;
    let f3 = case.write_file("bad3.isr", src_err_mismatch);
    let out3 = case.run_isurus(&["check"], &f3);
    assert!(
        !out3.status.success(),
        "expected check failure for '?' error type mismatch"
    );
    let err3 = format!("{}{}", stdout_norm(&out3), stderr_norm(&out3));
    assert!(
        err3.contains("E202_TYPE_MISMATCH"),
        "expected E202_TYPE_MISMATCH, got:\n{err3}"
    );
}

#[test]
fn res_and_opt_helper_methods() {
    let case = TempCase::new("helper_methods");
    let src = r#"mod helper_methods_test

fn make_res(ok: bool) -> res[i64, str] {
    if ok {
        return Ok(42)
    }
    return Err("boom")
}

fn make_opt(some: bool) -> opt[i64] {
    if some {
        return Some(7)
    }
    return None
}

fn make_str_res(ok: bool) -> res[str, str] {
    if ok {
        return Ok("hello")
    }
    return Err("missing")
}

fn make_str_opt(some: bool) -> opt[str] {
    if some {
        return Some("world")
    }
    return None
}

fn lazy_default() -> i64 uses [IO] {
    print("default_eval")
    return 99
}

pub fn main() uses [IO] {
    let r_ok = make_res(true)
    let r_err = make_res(false)
    print(f"r_ok={r_ok.is_ok()}/{r_ok.is_err()}/{r_ok.unwrap_or(0)}")
    print(f"r_err={r_err.is_ok()}/{r_err.is_err()}/{r_err.unwrap_or(-1)}")

    print(f"direct_res={make_res(true).is_ok()}/{make_res(false).is_err()}/{make_res(false).unwrap_or(11)}")

    let o_some = make_opt(true)
    let o_none = make_opt(false)
    print(f"o_some={o_some.is_some()}/{o_some.is_none()}/{o_some.unwrap_or(0)}")
    print(f"o_none={o_none.is_some()}/{o_none.is_none()}/{o_none.unwrap_or(-2)}")

    print(f"direct_opt={make_opt(true).is_some()}/{make_opt(false).is_none()}/{make_opt(false).unwrap_or(22)}")

    print(f"sr_ok={make_str_res(true).is_ok()}/{make_str_res(true).unwrap_or("fb")}")
    print(f"sr_err={make_str_res(false).is_err()}/{make_str_res(false).unwrap_or("fb")}")
    print(f"so_some={make_str_opt(true).is_some()}/{make_str_opt(true).unwrap_or("fb")}")
    print(f"so_none={make_str_opt(false).is_none()}/{make_str_opt(false).unwrap_or("fb")}")

    let lazy_ok = make_res(true).unwrap_or(lazy_default())
    print(f"lazy_ok={lazy_ok}")
    let lazy_err = make_res(false).unwrap_or(lazy_default())
    print(f"lazy_err={lazy_err}")
}
"#;
    let file = case.write_file("helpers.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "r_ok=true/false/42\n\
         r_err=false/true/-1\n\
         direct_res=true/true/11\n\
         o_some=true/false/7\n\
         o_none=false/true/-2\n\
         direct_opt=true/true/22\n\
         sr_ok=true/hello\n\
         sr_err=true/fb\n\
         so_some=true/world\n\
         so_none=true/fb\n\
         lazy_ok=42\n\
         default_eval\n\
         lazy_err=99\n"
    );
}
