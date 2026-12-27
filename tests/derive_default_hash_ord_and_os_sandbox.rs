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
            "isurus_dho_sb_{}_{}",
            label,
            std::process::id()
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
fn struct_default_hash_ord_and_sort_by() {
    let tc = TempCase::new("struct_dho");
    let src = tc.write_file(
        "main.isr",
        r#"mod struct_dho

#[derive(Default, Hash, Ord, Eq)]
struct Tag {
    code: i64,
    label: str,
}

#[derive(Default, Hash, Ord, Eq)]
struct Job {
    priority: i64,
    title: str,
    tag: Tag,
    note: opt[str],
    scores: vec[i64],
}

fn job_lt(x: Job, y: Job) -> bool {
    return Job_cmp(x, y) < 0
}

pub fn main() uses [IO] {
    let d = Job_default()
    print(f"{d.priority},{str_len(d.title)},{d.tag.code},{d.scores.len()}")

    let a = Job { priority: 2, title: "beta", tag: Tag { code: 1, label: "x" }, note: None, scores: [10, 20] }
    let a2 = Job { priority: 2, title: "beta", tag: Tag { code: 1, label: "x" }, note: None, scores: [10, 20] }
    let b = Job { priority: 1, title: "alpha", tag: Tag { code: 1, label: "x" }, note: Some("hi"), scores: [10] }
    let c = Job { priority: 2, title: "gamma", tag: Tag { code: 2, label: "y" }, note: None, scores: [10, 30] }

    if Job_hash(a) == Job_hash(a2) { print("hash_eq_ok") } else { print("hash_eq_bad") }
    if Job_hash(a) != Job_hash(b) { print("hash_ne_ok") } else { print("hash_ne_bad") }
    print(f"{Job_cmp(b, a)},{Job_cmp(a, a2)},{Job_cmp(c, a)}")

    let mut items: vec[Job] = [c, a, b]
    items.sort_by(job_lt)
    print(items[0].title)
    print(items[1].title)
    print(items[2].title)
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
        "0,0,0,0\nhash_eq_ok\nhash_ne_ok\n-1,0,1\nalpha\nbeta\ngamma\n"
    );
}

#[test]
fn enum_default_hash_ord_roundtrip() {
    let tc = TempCase::new("enum_dho");
    let src = tc.write_file(
        "main.isr",
        r#"mod enum_dho

#[derive(Default, Hash, Ord, Eq)]
enum Status {
    Idle,
    Active(i64),
    Named(str),
}

pub fn main() uses [IO] {
    let d = Status_default()
    if Status_eq(d, Status.Idle) { print("def_ok") } else { print("def_bad") }
    if Status_hash(d) == Status_hash(Status.Idle) { print("heq0_ok") } else { print("heq0_bad") }
    if Status_hash(Status.Active(7)) == Status_hash(Status.Active(7)) { print("heq1_ok") } else { print("heq1_bad") }
    if Status_hash(Status.Active(7)) != Status_hash(Status.Active(8)) { print("hne_ok") } else { print("hne_bad") }
    print(f"{Status_cmp(Status.Idle, Status.Active(1))},{Status_cmp(Status.Active(2), Status.Active(5))},{Status_cmp(Status.Named("z"), Status.Named("a"))},{Status_cmp(Status.Named("k"), Status.Named("k"))}")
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
        "def_ok\nheq0_ok\nheq1_ok\nhne_ok\n-1,-1,1,0\n"
    );
}

#[test]
fn checker_rejects_secret_linear_and_map_in_new_derives() {
    let tc = TempCase::new("reject_dho");

    let s1 = tc.write_file(
        "secret.isr",
        "mod s\n#[derive(Default, Hash, Ord)]\nstruct Sec { k: secret[i64] }\nfn main() {}\n",
    );
    let o1 = tc.run_args(&["check", s1.to_str().unwrap()]);
    assert!(!o1.status.success());
    let e1 = stderr_norm(&o1);
    assert!(e1.contains("secret[T] cannot be zero-defaulted"), "e1:\n{e1}");
    assert!(e1.contains("secret[T] cannot be auto-hashed"), "e1:\n{e1}");
    assert!(e1.contains("secret[T] cannot be auto-ordered"), "e1:\n{e1}");

    let s2 = tc.write_file(
        "linear.isr",
        "mod l\n#[derive(Default, Hash, Ord)]\nlinear struct Lin { x: i64 }\nfn main() {}\n",
    );
    let o2 = tc.run_args(&["check", s2.to_str().unwrap()]);
    assert!(!o2.status.success());
    let e2 = stderr_norm(&o2);
    assert!(e2.contains("#[derive(Default)] is not supported on linear struct"), "e2:\n{e2}");
    assert!(e2.contains("#[derive(Hash)] is not supported on linear struct"), "e2:\n{e2}");
    assert!(e2.contains("#[derive(Ord)] is not supported on linear struct"), "e2:\n{e2}");

    let s3 = tc.write_file(
        "map_ord.isr",
        "mod m\n#[derive(Ord)]\nstruct Bag { items: map[str, i64] }\nfn main() {}\n",
    );
    let o3 = tc.run_args(&["check", s3.to_str().unwrap()]);
    assert!(!o3.status.success());
    let e3 = stderr_norm(&o3);
    assert!(e3.contains("#[derive(Ord)] field 'Bag.items' has unsupported type"), "e3:\n{e3}");
}

#[test]
fn emit_c_os_sandbox_reflects_main_uses_and_does_not_grant_net_for_ffi() {
    let tc = TempCase::new("emit_sb");

    let ffi_only = tc.write_file(
        "ffi_only.isr",
        r#"mod sb_ffi
extern "C" fn getpid() -> i64 uses [FFI]
fn main() uses [FFI] {
    let _p = getpid()
}
"#,
    );
    let out_ffi = tc.run_args(&["emit-c", "--os-sandbox-strict", ffi_only.to_str().unwrap()]);
    assert!(out_ffi.status.success(), "stderr:\n{}", stderr_norm(&out_ffi));
    let c_ffi = stdout_norm(&out_ffi);
    assert!(c_ffi.contains("ISURUS_OS_SANDBOX_H"), "missing sandbox header");
    assert!(c_ffi.contains("sandbox_init_with_parameters"), "missing macOS Seatbelt backend");
    assert!(c_ffi.contains("CreateJobObjectA"), "missing Windows Job Object backend");
    assert!(c_ffi.contains("SetProcessMitigationPolicy"), "missing Windows mitigation backend");
    assert!(
        c_ffi.contains("isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NONE, (const char* const*)NULL, (size_t)0u, (const char* const*)NULL, (size_t)0u, 1)"),
        "expected ALLOW_NONE for FFI-only main, got:\n{}",
        c_ffi.lines().filter(|l| l.contains("isurus_sandbox")).collect::<Vec<_>>().join("\n")
    );

    let net_proc = tc.write_file(
        "net_proc.isr",
        r#"mod sb_net
fn main() uses [Net, Proc] {
}
"#,
    );
    let out_np = tc.run_args(&["emit-c", "--os-sandbox", net_proc.to_str().unwrap()]);
    assert!(out_np.status.success(), "stderr:\n{}", stderr_norm(&out_np));
    let c_np = stdout_norm(&out_np);
    assert!(
        c_np.contains("isurus_sandbox_apply(ISURUS_SANDBOX_ALLOW_NET | ISURUS_SANDBOX_ALLOW_PROC, (const char* const*)NULL, (size_t)0u, (const char* const*)NULL, (size_t)0u, 0)"),
        "expected ALLOW_NET | ALLOW_PROC, got:\n{}",
        c_np.lines().filter(|l| l.contains("isurus_sandbox")).collect::<Vec<_>>().join("\n")
    );
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn os_sandbox_strict_blocks_undeclared_ffi_socket_in_kernel() {
    let tc = TempCase::new("live_sb");

    let c_helper = tc.write_file(
        "try_socket.c",
        r#"#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

int64_t isurus_test_try_socket(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        close(fd);
        return 1;
    }
    return (errno == EPERM) ? -1 : -2;
}
"#,
    );

    // Program declares only [IO, FFI] (no Net) and calls C library attempting socket().
    let blocked = tc.write_file(
        "blocked.isr",
        r#"mod sb_live_block
extern "C" fn isurus_test_try_socket() -> i64 uses [FFI]
pub fn main() uses [IO, FFI] {
    let rc = isurus_test_try_socket()
    if rc == -1 { print("eperm_blocked_ok") } else { print(f"unexpected:{rc}") }
}
"#,
    );
    let out_blocked = tc.run_args(&[
        "run",
        "--os-sandbox-strict",
        "--c-source",
        c_helper.to_str().unwrap(),
        blocked.to_str().unwrap(),
    ]);
    assert!(
        out_blocked.status.success(),
        "blocked run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out_blocked),
        stderr_norm(&out_blocked)
    );
    assert_eq!(stdout_norm(&out_blocked), "eperm_blocked_ok\n");

    // Program declares [IO, FFI, Net] -> socket() is permitted by seccomp.
    let allowed = tc.write_file(
        "allowed.isr",
        r#"mod sb_live_allow
extern "C" fn isurus_test_try_socket() -> i64 uses [FFI]
pub fn main() uses [IO, FFI, Net] {
    let rc = isurus_test_try_socket()
    if rc == 1 { print("allowed_ok") } else { print(f"unexpected:{rc}") }
}
"#,
    );
    let out_allowed = tc.run_args(&[
        "run",
        "--os-sandbox-strict",
        "--c-source",
        c_helper.to_str().unwrap(),
        allowed.to_str().unwrap(),
    ]);
    assert!(
        out_allowed.status.success(),
        "allowed run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out_allowed),
        stderr_norm(&out_allowed)
    );
    assert_eq!(stdout_norm(&out_allowed), "allowed_ok\n");
}
