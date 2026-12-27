use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_xmod_mac_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, content).expect("write fixture");
        path
    }

    fn run_args(&self, args: &[&str]) -> std::process::Output {
        Command::new(isurus_bin())
            .current_dir(&self.dir)
            .args(args)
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
fn cross_module_pub_macros_and_private_helper_encapsulation() {
    let tc = TempCase::new("pub_and_priv");
    tc.write_file(
        "macro_lib.isr",
        r#"mod macro_lib

macro secret_add!($x) {
    (($x) + 1)
}

pub macro inc_twice!($x) {
    secret_add!(secret_add!($x))
}

pub macro define_box!($name, $ty) {
    struct $name {
        val: $ty,
    }
}

pub macro sum_all!($($x),*) {
    (0 $(+ $x)*)
}
"#,
    );

    let main = tc.write_file(
        "main.isr",
        r#"mod app
import macro_lib

define_box!(IntBox, i64)

pub fn main() uses [IO] {
    let b = IntBox { val: inc_twice!(40) }
    print(f"{b.val}")
    let s = sum_all!(10, 20, 30)
    print(f"{s}")
}
"#,
    );

    let out = tc.run_args(&["run", main.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(stdout_norm(&out), "42\n60\n");

    // Private macro `secret_add!` must NOT be callable directly from another module.
    let bad = tc.write_file(
        "bad_priv.isr",
        r#"mod bad_priv
import macro_lib

pub fn main() {
    let _x = secret_add!(5)
}
"#,
    );
    let bad_out = tc.run_args(&["check", bad.to_str().unwrap()]);
    assert!(
        !bad_out.status.success(),
        "expected private macro call to fail check"
    );
}

#[test]
fn cross_module_macro_conflict_and_diamond_dedup() {
    let tc = TempCase::new("conflict_diamond");

    // Diamond: two modules export identical `pub macro twice!`.
    tc.write_file(
        "left.isr",
        "mod left\npub macro twice!($x) { (($x) + ($x)) }\n",
    );
    tc.write_file(
        "right.isr",
        "mod right\npub macro twice!($x) { (($x) + ($x)) }\n",
    );
    let ok_main = tc.write_file(
        "diamond.isr",
        r#"mod diamond
import left
import right

pub fn main() uses [IO] {
    let v = twice!(21)
    print(f"{v}")
}
"#,
    );
    let ok_out = tc.run_args(&["run", ok_main.to_str().unwrap()]);
    assert!(
        ok_out.status.success(),
        "diamond failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&ok_out),
        stderr_norm(&ok_out)
    );
    assert_eq!(stdout_norm(&ok_out), "42\n");

    // Conflict: two modules export different `pub macro clash!`.
    tc.write_file(
        "mod_a.isr",
        "mod mod_a\npub macro clash!($x) { (($x) + 1) }\n",
    );
    tc.write_file(
        "mod_b.isr",
        "mod mod_b\npub macro clash!($x) { (($x) + 2) }\n",
    );
    let bad_main = tc.write_file(
        "conflict.isr",
        r#"mod conflict
import mod_a
import mod_b

pub fn main() {
    let _v = clash!(10)
}
"#,
    );
    let bad_out = tc.run_args(&["check", bad_main.to_str().unwrap()]);
    assert!(!bad_out.status.success());
    assert!(
        stderr_norm(&bad_out).contains("E263_SYMBOL_CONFLICT"),
        "expected E263_SYMBOL_CONFLICT, got:\n{}",
        stderr_norm(&bad_out)
    );
}

#[test]
fn cross_module_macros_via_package_manifest_and_lockfile() {
    let tc = TempCase::new("pkg_macros");

    tc.write_file(
        "pkg_macros/helpers.isr",
        r#"mod helpers
pub macro mul3!($x) {
    (($x) * 3)
}
"#,
    );
    tc.write_file(
        "pkg_macros/lib.isr",
        r#"mod lib
import helpers

pub macro triple_plus_one!($x) {
    (mul3!($x) + 1)
}

pub fn pkg_const() -> i64 {
    return mul3!(10)
}
"#,
    );
    tc.write_file(
        "isurus.toml",
        r#"[package]
name = "macro_consumer"
version = "0.1.0"
entry = "main.isr"

[dependencies]
my_macros = "pkg_macros/lib.isr"
"#,
    );
    let main = tc.write_file(
        "main.isr",
        r#"mod main
import my_macros

pub fn main() uses [IO] {
    let a = triple_plus_one!(7)
    let b = pkg_const()
    print(f"{a}")
    print(f"{b}")
}
"#,
    );

    let lock_out = tc.run_args(&["lock"]);
    assert!(
        lock_out.status.success(),
        "isurus lock failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&lock_out),
        stderr_norm(&lock_out)
    );

    let run_out = tc.run_args(&["run", main.to_str().unwrap()]);
    assert!(
        run_out.status.success(),
        "isurus run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&run_out),
        stderr_norm(&run_out)
    );
    assert_eq!(stdout_norm(&run_out), "22\n30\n");
}

#[test]
fn macro_hygiene_prevents_variable_capture_e2e() {
    let tc = TempCase::new("hygiene_e2e");

    tc.write_file(
        "hyg_lib.isr",
        r#"mod hyg_lib

pub struct Point {
    first: i64,
    second: i64,
}

pub macro swap!($a, $b) {
    let tmp = $a
    $a = $b
    $b = tmp
}

pub macro sum_range!($n, $acc) {
    for i in 0..($n) {
        $acc = $acc + i
    }
}

pub macro unwrap_or_inc!($opt) {
    match $opt {
        Some(v) => v + 1,
        None => 0,
    }
}

pub macro log_double!($x) {
    let res = ($x) * 2
    print(f"{res}")
}

pub macro sum_with_locals!($acc, $($x),*) {
    $(
        let item = ($x) * 10
        $acc = $acc + item
    )*
}

pub macro make_shifted_point!($out, $p, $dx) {
    let first = $p.first + ($dx)
    let $out = Point { first: first, second: $p.second }
}

pub macro bind_triple!($var, $val) {
    let $var = ($val) * 3
}
"#,
    );

    let main = tc.write_file(
        "main.isr",
        r#"mod hyg_app
import hyg_lib

pub fn main() uses [IO] {
    // 1. swap! introduces `let tmp`; caller's variable is also `tmp`.
    let mut tmp = 10
    let mut y = 20
    swap!(tmp, y)
    print(f"{tmp}")
    print(f"{y}")

    // 2. sum_range! introduces `for i in 0..n`; caller's accumulator is also `i`.
    let mut i = 0
    sum_range!(5, i)
    print(f"{i}")

    // 3. unwrap_or_inc! introduces `Some(v) =>`; caller's variable is also `v`.
    let v = 41
    let r = unwrap_or_inc!(Some(v))
    print(f"{r}")
    print(f"{v}")

    // 4. Repeated invocations declaring `let res` do not collide with caller's `res` or each other.
    let res = 999
    log_double!(5)
    log_double!(7)
    print(f"{res}")

    // 5. Variadic repetition declaring `let item` per iteration does not collide with caller's `item`.
    let item = 7
    let mut total = 0
    sum_with_locals!(total, 1, 2, 3)
    print(f"{total}")
    print(f"{item}")

    // 6. Struct field access (p.first) and field key (Point { first: ... }) stay intact while `let first` is hygienic.
    let first = 100
    let p0 = Point { first: 3, second: 8 }
    make_shifted_point!(p1, p0, 4)
    print(f"{p1.first}")
    print(f"{p1.second}")
    print(f"{first}")

    // 7. Intentional caller-supplied binding `let $var = ...` binds `tripled` in caller scope.
    bind_triple!(tripled, 9)
    print(f"{tripled}")
}
"#,
    );

    let out = tc.run_args(&["run", main.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "hygiene e2e run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "20\n10\n10\n42\n41\n10\n14\n999\n60\n7\n7\n8\n100\n27\n"
    );
}
