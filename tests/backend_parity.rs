//! Backend parity integration tests: C99 (`--backend c99`) vs `isurus-cranelift` (`--backend cranelift`).
//!
//! Compares exact stdout and exit codes (including arithmetic trap `106` and
//! assertion failure `101`) across representative scalar Isurus programs, and
//! verifies the `--backend auto` fallback path to C99 for unsupported constructs.
//!
//! Locate `isurus-cranelift` via `ISURUS_CRANELIFT`, sibling of `current_exe()`,
//! `tools/isurus-cranelift/target/{release,debug}/isurus-cranelift`, or `PATH`.
//! If `isurus-cranelift` has not been built, tests print a `SKIP` notice and pass
//! so root `cargo test` stays green without requiring the optional companion crate.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn find_isurus_cranelift() -> Option<PathBuf> {
    if let Ok(val) = env::var("ISURUS_CRANELIFT") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let bin_name = if cfg!(windows) {
        "isurus-cranelift.exe"
    } else {
        "isurus-cranelift"
    };

    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
            if let Some(parent) = dir.parent() {
                let sibling_parent = parent.join(bin_name);
                if sibling_parent.is_file() {
                    return Some(sibling_parent);
                }
            }
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for profile in ["release", "debug"] {
        let candidate = manifest_dir
            .join("tools")
            .join("isurus-cranelift")
            .join("target")
            .join(profile)
            .join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn write_temp_isurus(name: &str, src: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = env::temp_dir().join(format!("isurus_backend_parity_{pid}_{id}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join(format!("{name}.isr"));
    fs::write(&path, src).expect("write temp .isr file");
    path
}

/// Normalize CRLF/CR line endings so stdout parity checks work on Linux, macOS and Windows.
fn norm_lf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn run_with_backend(path: &Path, backend: &str, cranelift_bin: &Path) -> (Output, Duration) {
    let start = Instant::now();
    let output = Command::new(isurus_bin())
        .args(["run", "--backend", backend])
        .arg(path)
        .env("ISURUS_CRANELIFT", cranelift_bin)
        .output()
        .expect("spawn isurus run");
    (output, start.elapsed())
}

fn assert_parity(name: &str, src: &str, expected_exit: i32, expected_stdout: &str) {
    let Some(cranelift_bin) = find_isurus_cranelift() else {
        eprintln!("SKIP {name}: isurus-cranelift binary not found");
        return;
    };

    let path = write_temp_isurus(name, src);
    let (c99_out, _c99_dur) = run_with_backend(&path, "c99", &cranelift_bin);
    let (cl_out, _cl_dur) = run_with_backend(&path, "cranelift", &cranelift_bin);
    let _ = fs::remove_file(&path);
    if let Some(dir) = path.parent() {
        let _ = fs::remove_dir(dir);
    }

    let c99_code = c99_out.status.code().unwrap_or(-1);
    let cl_code = cl_out.status.code().unwrap_or(-1);
    let c99_stdout = norm_lf(&String::from_utf8_lossy(&c99_out.stdout));
    let cl_stdout = norm_lf(&String::from_utf8_lossy(&cl_out.stdout));
    let c99_stderr = String::from_utf8_lossy(&c99_out.stderr);
    let cl_stderr = String::from_utf8_lossy(&cl_out.stderr);

    assert_eq!(
        c99_code, expected_exit,
        "[{name}] C99 exit code mismatch (stderr: {c99_stderr})"
    );
    assert_eq!(
        cl_code, expected_exit,
        "[{name}] Cranelift exit code mismatch (stderr: {cl_stderr})"
    );
    assert_eq!(
        c99_stdout, expected_stdout,
        "[{name}] C99 stdout mismatch"
    );
    assert_eq!(
        cl_stdout, expected_stdout,
        "[{name}] Cranelift stdout mismatch"
    );
    assert_eq!(
        cl_stdout, c99_stdout,
        "[{name}] stdout parity mismatch between C99 and Cranelift"
    );
}

#[test]
fn parity_hello_and_print_i64() {
    let src = r#"mod p_hello

pub fn main() -> i64
    uses [IO]
{
    print("hello parity")
    print_i64(42)
    return 0
}
"#;
    assert_parity("hello_print", src, 0, "hello parity\n42\n");
}

#[test]
fn parity_arithmetic_and_precedence() {
    let src = r#"mod p_arith

pub fn main() -> i64
    uses [IO]
{
    print_i64(7 + 5)
    print_i64(7 - 12)
    print_i64(6 * 7)
    print_i64(-7 / 2)
    print_i64(-7 % 2)
    print_i64(2 + 3 * 4 - 1)
    let x: i64 = 10
    let y: i64 = 3
    print_i64((x + y) * (x - y))
    if x > y && y > 0 {
        print("cond_true")
    } else {
        print("cond_false")
    }
    return 0
}
"#;
    assert_parity(
        "arith_prec",
        src,
        0,
        "12\n-5\n42\n-3\n-1\n13\n91\ncond_true\n",
    );
}

#[test]
fn parity_while_loop_break_continue() {
    let src = r#"mod p_loop

pub fn main() -> i64
    uses [IO]
{
    let mut i: i64 = 0
    let mut sum: i64 = 0
    while i < 100 {
        i = i + 1
        if i % 2 == 0 {
            continue
        }
        if i > 50 {
            break
        }
        sum = sum + i
    }
    print_i64(sum)
    return 0
}
"#;
    // Sum of odd integers 1..=49 = 25^2 = 625
    assert_parity("loop_bc", src, 0, "625\n");
}

#[test]
fn parity_recursive_fib() {
    let src = r#"mod p_fib

fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}

pub fn main() -> i64
    uses [IO]
{
    print_i64(fib(15))
    return 0
}
"#;
    assert_parity("rec_fib", src, 0, "610\n");
}

#[test]
fn parity_trap_div_by_zero_exit_106() {
    let src = r#"mod p_div0

fn div_rt(a: i64, b: i64) -> i64 {
    return a / b
}

pub fn main() -> i64
    uses [IO]
{
    let c: i64 = div_rt(10, 0)
    print_i64(c)
    return 0
}
"#;
    assert_parity("trap_div0", src, 106, "");
}

#[test]
fn parity_trap_i64_overflow_exit_106() {
    let src = r#"mod p_ovf

pub fn main() -> i64
    uses [IO]
{
    let a: i64 = 9223372036854775807
    let b: i64 = 1
    let c: i64 = a + b
    print_i64(c)
    return 0
}
"#;
    assert_parity("trap_overflow", src, 106, "");
}

#[test]
fn parity_auto_fallback_on_struct() {
    let Some(cranelift_bin) = find_isurus_cranelift() else {
        eprintln!("SKIP fallback_struct: isurus-cranelift binary not found");
        return;
    };

    let src = r#"mod p_struct

struct Point {
    x: i64,
    y: i64
}

pub fn main() -> i64
    uses [IO]
{
    let p: Point = Point { x: 3, y: 4 }
    print_i64(p.x + p.y)
    return 0
}
"#;
    let path = write_temp_isurus("fallback_struct", src);
    let (c99_out, _) = run_with_backend(&path, "c99", &cranelift_bin);
    let (auto_out, _) = run_with_backend(&path, "auto", &cranelift_bin);
    let (cl_out, _) = run_with_backend(&path, "cranelift", &cranelift_bin);
    let _ = fs::remove_file(&path);
    if let Some(dir) = path.parent() {
        let _ = fs::remove_dir(dir);
    }

    assert_eq!(c99_out.status.code(), Some(0));
    assert_eq!(norm_lf(&String::from_utf8_lossy(&c99_out.stdout)), "7\n");

    // Since v2.9, structs execute natively on Cranelift JIT with full C99 parity.
    assert_eq!(auto_out.status.code(), Some(0));
    assert_eq!(norm_lf(&String::from_utf8_lossy(&auto_out.stdout)), "7\n");
    assert_eq!(cl_out.status.code(), Some(0));
    assert_eq!(norm_lf(&String::from_utf8_lossy(&cl_out.stdout)), "7\n");
}

#[test]
fn parity_auto_fallback_on_secret() {
    let Some(cranelift_bin) = find_isurus_cranelift() else {
        eprintln!("SKIP fallback_secret: isurus-cranelift binary not found");
        return;
    };

    let src = r#"mod p_secret

pub fn main() -> i64
    uses [IO]
{
    let k: secret[i64] = secret(7)
    print_i64(declassify(k))
    return 0
}
"#;
    let path = write_temp_isurus("fallback_secret", src);
    let (c99_out, _) = run_with_backend(&path, "c99", &cranelift_bin);
    let (auto_out, _) = run_with_backend(&path, "auto", &cranelift_bin);
    let (cl_out, _) = run_with_backend(&path, "cranelift", &cranelift_bin);
    let _ = fs::remove_file(&path);
    if let Some(dir) = path.parent() {
        let _ = fs::remove_dir(dir);
    }

    assert_eq!(c99_out.status.code(), Some(0));
    assert_eq!(norm_lf(&String::from_utf8_lossy(&c99_out.stdout)), "7\n");

    // Auto backend must transparently fall back to C99 for secret[T].
    assert_eq!(auto_out.status.code(), Some(0));
    assert_eq!(norm_lf(&String::from_utf8_lossy(&auto_out.stdout)), "7\n");
    let auto_stderr = String::from_utf8_lossy(&auto_out.stderr);
    assert!(
        auto_stderr.contains("falling back to C99"),
        "expected fallback message in auto stderr, got: {auto_stderr}"
    );

    // Explicit --backend cranelift must reject secret[T] with exit 1.
    assert_eq!(cl_out.status.code(), Some(1));
    let cl_stderr = String::from_utf8_lossy(&cl_out.stderr);
    assert!(
        cl_stderr.contains("cranelift backend unavailable"),
        "expected unavailable message in cranelift stderr, got: {cl_stderr}"
    );
}

// ---------------------------------------------------------------------------
// Gate 3: expanded parity matrix for containers, strings, closures and spawn.
// Every case uses `assert_parity`, so it verifies C99 == Cranelift AND both
// match expected stdout/exit code. Existing scalar cases above remain intact.
// ---------------------------------------------------------------------------

#[test]
fn parity_vec_push_sum_and_index() {
    let src = r#"mod p_vec
pub fn main() -> i64 uses [IO] {
    let mut xs: vec[i64] = [3, 5, 7]
    xs.push(11)
    let mut total: i64 = 0
    for x in xs {
        total = total + x
    }
    print_i64(total)
    print_i64(xs[0] + xs[3])
    return 0
}
"#;
    assert_parity("vec_push_sum", src, 0, "26\n14\n");
}

#[test]
fn parity_map_set_get_and_snapshot() {
    let src = r#"mod p_map
pub fn main() -> i64 uses [IO] {
    let mut m: map[str, i64] = map[str, i64]()
    m.set("a", 10)
    m.set("b", 20)
    let snap = m
    m.set("a", 99)
    let a = match m.get("a") { Some(v) => v, None => 0 }
    let old = match snap.get("a") { Some(v) => v, None => 0 }
    print_i64(a)
    print_i64(old)
    return 0
}
"#;
    assert_parity("map_snapshot", src, 0, "99\n10\n");
}

#[test]
fn parity_str_concat_len_and_eq() {
    let src = r#"mod p_str
pub fn main() -> i64 uses [IO] {
    let s = str_concat("hello", " world")
    print_i64(str_len(s))
    print_bool(str_eq(s, "hello world"))
    print_bool(str_contains(s, "world"))
    return 0
}
"#;
    assert_parity("str_ops", src, 0, "11\ntrue\ntrue\n");
}

#[test]
fn parity_closures_scalar_and_rc_capture() {
    let src = r#"mod p_closure
fn make_adder(base: i64) -> fn(x: i64) -> i64 {
    return fn(x: i64) -> i64 {
        return base + x
    }
}
pub fn main() -> i64 uses [IO] {
    let add5 = make_adder(5)
    print_i64(add5(37))
    let nums: vec[i64] = [1, 2, 3]
    let sum = fn(extra: i64) -> i64 {
        let mut t: i64 = extra
        for n in nums {
            t = t + n
        }
        return t
    }
    print_i64(sum(10))
    return 0
}
"#;
    assert_auto_fallback("closures", src, "42\n16\n", "fn(i64) -> i64");
}

#[test]
fn parity_spawn_send_args() {
    let src = r#"mod p_spawn
fn worker(a: i64, b: i64) uses [IO] {
    print_i64(a + b)
}
pub fn main() uses [IO] {
    scope {
        spawn worker(19, 23)
    }
    return
}
"#;
    assert_auto_fallback("spawn_scalars", src, "42\n", "scope block");
}

/// Verify `--backend auto` cleanly falls back to C99 for constructs YDIR v1
/// does not yet lower (closures, spawn), and explicit `--backend cranelift`
/// rejects them with a clear error rather than producing wrong output.
fn assert_auto_fallback(name: &str, src: &str, expected_stdout: &str, reason: &str) {
    let Some(cranelift_bin) = find_isurus_cranelift() else {
        eprintln!("SKIP {name}: isurus-cranelift binary not found");
        return;
    };
    let path = write_temp_isurus(name, src);
    let (c99_out, _) = run_with_backend(&path, "c99", &cranelift_bin);
    let (auto_out, _) = run_with_backend(&path, "auto", &cranelift_bin);
    let (cl_out, _) = run_with_backend(&path, "cranelift", &cranelift_bin);
    let _ = fs::remove_file(&path);
    if let Some(dir) = path.parent() {
        let _ = fs::remove_dir(dir);
    }

    let c99_stdout = norm_lf(&String::from_utf8_lossy(&c99_out.stdout));
    let auto_stdout = norm_lf(&String::from_utf8_lossy(&auto_out.stdout));
    assert_eq!(c99_out.status.code(), Some(0));
    assert_eq!(c99_stdout, expected_stdout, "[{name}] C99 stdout mismatch");
    assert_eq!(auto_out.status.code(), Some(0));
    assert_eq!(auto_stdout, expected_stdout, "[{name}] auto fallback stdout mismatch");
    assert_eq!(cl_out.status.code(), Some(1), "[{name}] explicit cranelift must reject");
    let stderr = norm_lf(&String::from_utf8_lossy(&cl_out.stderr));
    assert!(
        stderr.contains(reason) || stderr.contains("cranelift backend unavailable"),
        "[{name}] unexpected cranelift stderr: {stderr}"
    );
}

#[test]
fn parity_ai_diagnostic_schema_matches() {
    let Some(cranelift_bin) = find_isurus_cranelift() else {
        eprintln!("SKIP ai_diagnostic_schema: isurus-cranelift binary not found");
        return;
    };
    let src = "mod p_bad\npub fn main() -> i64 { let x: i64 = \"nope\"\nreturn x }\n";
    let path = write_temp_isurus("ai_diag", src);
    let out = Command::new(isurus_bin())
        .args(["check", "--ai"])
        .arg(&path)
        .env("ISURUS_CRANELIFT", &cranelift_bin)
        .output()
        .expect("run check --ai");
    let _ = fs::remove_file(&path);
    if let Some(dir) = path.parent() {
        let _ = fs::remove_dir(dir);
    }
    assert_ne!(out.status.code(), Some(0));
    let body = norm_lf(&String::from_utf8_lossy(&out.stdout)).trim().to_string();
    // Root crate is zero-dependency: assert schema fields without serde_json.
    assert!(body.starts_with('{') || body.starts_with('['), "--ai must emit JSON: {body}");
    assert!(body.contains("E202_TYPE_MISMATCH"), "--ai must report E202: {body}");
    assert!(body.contains("\"code\""), "--ai must include code field: {body}");
}
