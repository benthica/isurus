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
            "isurus_mock_handlers_{}_{}_{}",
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
fn mock_fs_read_in_pure_test_without_uses() {
    let tc = TempCase::new("fs_read");
    let src = r#"
mod mock_fs

fn fake_read(path: str) -> res[str, str] {
    if path == "config.toml" {
        return Ok("port = 8080")
    }
    return Err("not found")
}

fn test_mocked_fs_read() -> bool {
    let mut ok1 = false
    let mut ok2 = false
    mock FS.Read { fs_read: fake_read } {
        match fs_read("config.toml") {
            Ok(data) => {
                ok1 = data == "port = 8080"
            }
            Err(_) => {}
        }
        match fs_read("missing.txt") {
            Ok(_) => {}
            Err(e) => {
                ok2 = e == "not found"
            }
        }
    }
    return ok1 && ok2
}

fn main() -> i64 {
    return 0
}
"#;
    let file = tc.write_file("mock_fs.isr", src);
    let out = tc.run_isurus(&["test"], &file);
    assert!(
        out.status.success(),
        "isurus test failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("test_mocked_fs_read") && stdout.contains("PASS"),
        "expected test_mocked_fs_read PASS in:\n{}",
        stdout
    );
}

#[test]
fn mock_clock_and_env_with_nested_restoration() {
    let tc = TempCase::new("clock_env_nested");
    let src = r#"
mod mock_clock_env

fn fake_clock_outer() -> i64 {
    return 1000
}

fn fake_clock_inner() -> i64 {
    return 2000
}

fn fake_env(key: str) -> opt[str] {
    if key == "APP_MODE" {
        return Some("test")
    }
    return None
}

fn test_clock_and_env_nested() -> bool {
    let mut t1: i64 = 0
    let mut t2: i64 = 0
    let mut t3: i64 = 0
    let mut env_ok = false
    mock Clock { clock_now_ms: fake_clock_outer } {
        t1 = clock_now_ms()
        mock Clock { clock_now_ms: fake_clock_inner } {
            t2 = clock_now_ms()
        }
        t3 = clock_now_ms()
    }
    mock Env { env_get: fake_env } {
        let a = match env_get("APP_MODE") {
            Some(v) => v == "test",
            None => false,
        }
        let b = match env_get("OTHER_VAR") {
            Some(_) => false,
            None => true,
        }
        env_ok = a && b
    }
    return t1 == 1000 && t2 == 2000 && t3 == 1000 && env_ok
}

fn main() -> i64 {
    return 0
}
"#;
    let file = tc.write_file("mock_clock_env.isr", src);
    let out = tc.run_isurus(&["test"], &file);
    assert!(
        out.status.success(),
        "isurus test failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
}

#[test]
fn mock_early_return_restores_outer_handler() {
    let tc = TempCase::new("early_return");
    let src = r#"
mod mock_early_ret

fn outer_clock() -> i64 {
    return 111
}

fn inner_clock() -> i64 {
    return 222
}

fn inner_returns_early() -> i64 {
    mock Clock { clock_now_ms: inner_clock } {
        return clock_now_ms()
    }
}

fn test_early_return_restores_outer() -> bool {
    let mut before: i64 = 0
    let mut inside: i64 = 0
    let mut after: i64 = 0
    mock Clock { clock_now_ms: outer_clock } {
        before = clock_now_ms()
        inside = inner_returns_early()
        after = clock_now_ms()
    }
    return before == 111 && inside == 222 && after == 111
}

fn main() -> i64 {
    return 0
}
"#;
    let file = tc.write_file("mock_early_ret.isr", src);
    let out = tc.run_isurus(&["test"], &file);
    assert!(
        out.status.success(),
        "isurus test failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
}

#[test]
fn mock_rejects_secret_leak_and_no_heap_alloc() {
    let tc = TempCase::new("security_and_no_heap");
    let secret_src = r#"
mod mock_secret

fn fake_read(p: str) -> res[str, str] {
    return Ok("ok")
}

fn main() -> i64 {
    let s: secret[str] = "top_secret"
    mock FS.Read { fs_read: fake_read } {
        let _r = fs_read(s)
    }
    return 0
}
"#;
    let secret_file = tc.write_file("mock_secret.isr", secret_src);
    let out = tc.run_isurus(&["check", "--ai"], &secret_file);
    assert!(!out.status.success(), "expected secret leak check to fail");
    let combined = format!("{}\n{}", stdout_norm(&out), stderr_norm(&out));
    assert!(
        combined.contains("E216_SECRET_LEAK"),
        "expected E216_SECRET_LEAK in:\n{}",
        combined
    );

    let no_heap_src = r#"
mod mock_no_heap

#[no_heap]
fn bad_no_heap() -> i64 {
    let bias: i64 = 5
    mock Clock { clock_now_ms: fn() -> i64 { return 10 + bias } } {
        return clock_now_ms()
    }
}

fn main() -> i64 {
    return 0
}
"#;
    let no_heap_file = tc.write_file("mock_no_heap.isr", no_heap_src);
    let out2 = tc.run_isurus(&["check", "--ai"], &no_heap_file);
    assert!(!out2.status.success(), "expected #[no_heap] check to fail");
    let combined2 = format!("{}\n{}", stdout_norm(&out2), stderr_norm(&out2));
    assert!(
        combined2.contains("E262_NO_HEAP_VIOLATION"),
        "expected E262_NO_HEAP_VIOLATION in:\n{}",
        combined2
    );
}
