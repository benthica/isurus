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

#[test]
fn native_container_snapshots_survive_assignment_and_calls() {
    assert_parity("container_snapshots", r#"mod container_snapshots

fn changed(input: map[str, i64]) -> map[str, i64] {
    let mut result = input
    result.set("key", 30)
    return result
}

pub fn main() -> i64 uses [IO] {
    let mut original = map[str, i64]()
    original.set("key", 10)
    let snapshot = original
    let mut assigned = map[str, i64]()
    assigned = snapshot
    original.set("key", 20)
    let returned = changed(assigned)
    assigned.set("key", 40)
    print_i64(match snapshot.get("key") { Some(v) => v, None => 0 })
    print_i64(match original.get("key") { Some(v) => v, None => 0 })
    print_i64(match returned.get("key") { Some(v) => v, None => 0 })
    print_i64(match assigned.get("key") { Some(v) => v, None => 0 })
    let mut xs: vec[i64] = [1]
    let saved = xs
    xs.push(2)
    print_i64(saved.len())
    print_i64(xs.len())
    let text = str_concat("left", " right")
    print_i64(str_len(text))
    return 0
}
"#, 0, "10\n20\n30\n40\n1\n2\n10\n");
}

#[test]
fn full_runtime_constructs_fall_back_to_c99() {
    let Some(companion) = find_isurus_cranelift() else { return };
    let cases = [
        ("closure", r#"mod fallback_closure
pub fn main() uses [IO] {
    let base = 41
    let f = fn(x: i64) -> i64 { return base + x }
    print_i64(f(1))
}
"#, Some(0), "42\n"),
        ("spawn", r#"mod fallback_spawn
fn worker(n: i64) uses [IO] { print_i64(n) }
pub fn main() uses [IO] { scope { spawn worker(42) } }
"#, Some(0), "42\n"),
        ("contract", r#"mod fallback_contract
fn positive(n: i64) -> i64
    pre n > 0
{ return n }
pub fn main() uses [IO] { print_i64(positive(str_len(""))) }
"#, Some(101), ""),
    ];
    for (name, source, code, stdout) in cases {
        let path = write_temp_isurus(name, source);
        let (reference, _) = run_with_backend(&path, "c99", &companion);
        let (automatic, _) = run_with_backend(&path, "auto", &companion);
        let (explicit, _) = run_with_backend(&path, "cranelift", &companion);
        let _ = fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(reference.status.code(), code, "{name}: {:?}", reference);
        assert_eq!(automatic.status.code(), code, "{name}: {:?}", automatic);
        assert_eq!(automatic.stdout, reference.stdout, "{name}");
        assert_eq!(String::from_utf8_lossy(&automatic.stdout).replace("\r\n", "\n"), stdout, "{name}");
        assert!(String::from_utf8_lossy(&automatic.stderr).contains("falling back to C99"), "{name}");
        assert_eq!(explicit.status.code(), Some(1), "{name}: {:?}", explicit);
        assert!(explicit.stdout.is_empty(), "{name}");
    }
}

#[test]
fn untrusted_sink_is_rejected_before_backend_selection() {
    let Some(companion) = find_isurus_cranelift() else { return };
    let path = write_temp_isurus("taint_rejection", r#"mod taint_rejection
pub fn main() uses [FS.Read] {
    let path: untrusted[str] = untrusted("document.txt")
    let _ = fs_read(path)
}
"#);
    let outputs: Vec<_> = ["c99", "cranelift", "auto"]
        .into_iter()
        .map(|backend| {
            Command::new(isurus_bin())
                .args(["run", "--ai", "--backend", backend, "--no-manifest"])
                .arg(&path)
                .env("ISURUS_CRANELIFT", &companion)
                .env("ISURUS_JIT_VERIFY", "strict")
                .output()
                .expect("run backend diagnostic")
        })
        .collect();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    for output in &outputs {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stdout);
        assert!(diagnostic.contains("E223_UNTRUSTED_SINK") && diagnostic.contains("\"code\""), "{output:?}");
        assert_eq!(output.stdout, outputs[0].stdout);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("executing native JIT"));
    }
}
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
    assert!(
        env::var_os("ISURUS_REQUIRE_CRANELIFT").is_none(),
        "ISURUS_CRANELIFT must point to the built companion in CI"
    );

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

fn run_with_backend(path: &Path, backend: &str, cranelift_bin: &Path) -> (Output, Duration) {
    let start = Instant::now();
    let output = Command::new(isurus_bin())
        .args(["run", "--backend", backend])
        .arg(path)
        .env("ISURUS_CRANELIFT", cranelift_bin)
        .env("ISURUS_JIT_VERIFY", "strict")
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
    let c99_stdout = String::from_utf8_lossy(&c99_out.stdout).replace("\r\n", "\n");
    let cl_stdout = String::from_utf8_lossy(&cl_out.stdout).replace("\r\n", "\n");
    let c99_stderr = String::from_utf8_lossy(&c99_out.stderr);
    let cl_stderr = String::from_utf8_lossy(&cl_out.stderr);
    assert!(cl_stderr.contains("isurus-cranelift: executing native JIT"), "[{name}] {cl_stderr}");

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
    assert_eq!(String::from_utf8_lossy(&c99_out.stdout).replace("\r\n", "\n"), "7\n");

    // Since v2.9, structs execute natively on Cranelift JIT with full C99 parity.
    assert_eq!(auto_out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&auto_out.stdout).replace("\r\n", "\n"), "7\n");
    assert_eq!(cl_out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&cl_out.stdout).replace("\r\n", "\n"), "7\n");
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
    assert_eq!(String::from_utf8_lossy(&c99_out.stdout).replace("\r\n", "\n"), "7\n");

    // Auto backend must transparently fall back to C99 for secret[T].
    assert_eq!(auto_out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&auto_out.stdout).replace("\r\n", "\n"), "7\n");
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
