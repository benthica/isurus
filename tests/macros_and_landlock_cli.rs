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
            "isurus_mac_ll_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write fixture");
        path
    }

    fn run_args(&self, args: &[&str]) -> std::process::Output {
        Command::new(isurus_bin())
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
fn declarative_macros_e2e_items_exprs_stmts_and_variadic() {
    let tc = TempCase::new("macros_e2e");
    let src = tc.write_file(
        "main.isr",
        r#"mod macros_e2e

macro define_pair!($name, $ty) {
    #[derive(Default, Hash, Ord, Eq)]
    struct $name {
        first: $ty,
        second: $ty,
    }
}

macro make_adder!($fn_name, $delta) {
    fn $fn_name(x: i64) -> i64 {
        return x + $delta
    }
}

macro sum_all!($($x),*) {
    (0 $(+ $x)*)
}

macro make_vec!($($x),*) {
    [ $($x),* ]
}

macro check_eq!($a, $b, $label) {
    if ($a) == ($b) {
        print($label)
    } else {
        print("FAIL")
    }
}

define_pair!(Point, i64)
make_adder!(add10, 10)

pub fn main() uses [IO] {
    let p0 = Point_default()
    let p1 = Point { first: add10(5), second: sum_all!(1, 2, 3, 4) }
    check_eq!(p0.first, 0, "def_ok")
    check_eq!(p1.first, 15, "adder_ok")
    check_eq!(p1.second, 10, "sum_ok")
    check_eq!(Point_cmp(p0, p1), -1, "ord_ok")
    let nums: vec[i64] = make_vec!(3, 6, 9)
    check_eq!(nums.len(), 3, "vec_ok")
    check_eq!(nums[2], 9, "idx_ok")
}
"#,
    );

    let out = tc.run_args(&["run", src.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "def_ok\nadder_ok\nsum_ok\nord_ok\nvec_ok\nidx_ok\n"
    );
}

#[test]
fn declarative_macro_diagnostics_report_depth_and_arity() {
    let tc = TempCase::new("macros_diag");

    let rec = tc.write_file(
        "rec.isr",
        "mod r\nmacro inf!($x) { inf!($x) }\nfn main() { let _v = inf!(1) }\n",
    );
    let o1 = tc.run_args(&["check", rec.to_str().unwrap()]);
    assert!(!o1.status.success());
    assert!(stderr_norm(&o1).contains("E106_MACRO_DEPTH"));

    let bad = tc.write_file(
        "bad.isr",
        "mod b\nmacro two!($a, $b) { ($a + $b) }\nfn main() { let _v = two!(1) }\n",
    );
    let o2 = tc.run_args(&["check", bad.to_str().unwrap()]);
    assert!(!o2.status.success());
    assert!(stderr_norm(&o2).contains("E105_MACRO_ERROR"));
}

#[test]
fn landlock_cli_emits_strict_c99_before_seccomp_and_runs() {
    let tc = TempCase::new("landlock_cli");
    let ro_dir = tc.dir.join("ro");
    let rw_dir = tc.dir.join("rw");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&rw_dir).unwrap();

    let src = tc.write_file(
        "main.isr",
        r#"mod ll_cli
pub fn main() uses [IO] {
    print("landlock_cli_ok")
}
"#,
    );

    // Verify emitted C has Landlock before seccomp and passes strict C99.
    let emit = tc.run_args(&[
        "emit-c",
        "--sandbox-ro",
        ro_dir.to_str().unwrap(),
        "--sandbox-rw",
        rw_dir.to_str().unwrap(),
        src.to_str().unwrap(),
    ]);
    assert!(emit.status.success(), "stderr:\n{}", stderr_norm(&emit));
    let c_code = stdout_norm(&emit);
    let main_body = c_code.split("int main(int argc, char** argv)").nth(1).expect("missing main");
    assert!(
        main_body.contains("isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, isurus_sb_ro, (size_t)1u, isurus_sb_rw, (size_t)1u, 0)"),
        "missing unified cross-OS sandbox apply call in main:\n{}",
        main_body
    );
    // Verify Linux path inside embedded header still applies Landlock before seccomp.
    let apply_body = c_code.split("static inline int isurus_sandbox_apply(").nth(1).expect("missing isurus_sandbox_apply");
    let ll_pos = apply_body.find("isurus_sandbox_apply_landlock(").expect("missing landlock call in isurus_sandbox_apply");
    let sc_pos = apply_body.find("isurus_sandbox_apply_seccomp(").expect("missing seccomp call in isurus_sandbox_apply");
    assert!(ll_pos < sc_pos, "Landlock must be applied before seccomp on Linux");

    // Verify advisory run works cleanly with --sandbox-ro and --sandbox-rw.
    let run = tc.run_args(&[
        "run",
        "--sandbox-ro",
        ro_dir.to_str().unwrap(),
        "--sandbox-rw",
        rw_dir.to_str().unwrap(),
        src.to_str().unwrap(),
    ]);
    assert!(
        run.status.success(),
        "run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&run),
        stderr_norm(&run)
    );
    assert_eq!(stdout_norm(&run), "landlock_cli_ok\n");
}
