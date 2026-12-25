use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus_web_safe_repl_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn html_safe_builtin_tests_pass() {
    let out = Command::new(isurus_bin())
        .current_dir(repo_root())
        .args(["test", "packages/html_safe/lib.isr"])
        .output()
        .expect("run isurus test on packages/html_safe/lib.isr");
    assert!(
        out.status.success(),
        "html_safe tests failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("passed=3, failed=0"),
        "unexpected test summary:\n{}",
        stdout
    );
}

#[test]
fn html_safe_rejects_raw_untrusted_sink_and_accepts_escaped() {
    let tmp = TempDirGuard::new("untrusted_sink");
    fs::copy(
        repo_root().join("packages/html_safe/lib.isr"),
        tmp.dir.join("html_safe.isr"),
    )
    .expect("copy html_safe.isr");

    let manifest = "[package]\nname = \"xss_check\"\nversion = \"0.1.0\"\nentry = \"main.isr\"\n\n[policy]\nallow = [\"IO\"]\n";
    fs::write(tmp.dir.join("isurus.toml"), manifest).expect("write isurus.toml");

    // 1. Passing untrusted[str] directly to html_tag must be rejected (E223_UNTRUSTED_SINK / E202_TYPE_MISMATCH)
    let bad_src = "\
mod main

import html_safe

pub fn main() uses [IO] {
    let raw: untrusted[str] = untrusted(\"<script>alert(1)</script>\")
    let out = html_tag(\"div\", \"\", raw)
    print(out)
}
";
    fs::write(tmp.dir.join("main.isr"), bad_src).expect("write bad main.isr");
    let bad_out = Command::new(isurus_bin())
        .current_dir(&tmp.dir)
        .args(["check", "--manifest", "isurus.toml"])
        .output()
        .expect("run isurus check on bad main.isr");
    assert!(
        !bad_out.status.success(),
        "expected untrusted[str] passed to html_tag to fail check"
    );
    let bad_err = stderr_norm(&bad_out);
    assert!(
        bad_err.contains("E223_UNTRUSTED_SINK") || bad_err.contains("E202_TYPE_MISMATCH"),
        "expected E223_UNTRUSTED_SINK or E202_TYPE_MISMATCH, got:\n{}",
        bad_err
    );

    // 2. Sanitizing via html_escape_untrusted must succeed and render safely
    let good_src = "\
mod main

import html_safe

pub fn main() uses [IO] {
    let raw: untrusted[str] = untrusted(\"<script>alert(1)</script>\")
    let safe = html_escape_untrusted(raw)
    let tag = html_tag(\"div\", \"\", safe)
    let page = html_render_safe(\"Demo\", tag)
    print(page)
}
";
    fs::write(tmp.dir.join("main.isr"), good_src).expect("write good main.isr");
    let good_out = Command::new(isurus_bin())
        .current_dir(&tmp.dir)
        .args(["run", "--manifest", "isurus.toml"])
        .output()
        .expect("run isurus run on good main.isr");
    assert!(
        good_out.status.success(),
        "expected sanitized main.isr to run cleanly, stderr:\n{}",
        stderr_norm(&good_out)
    );
    let stdout = stdout_norm(&good_out);
    assert!(
        stdout.contains("<div>&lt;script&gt;alert(1)&lt;/script&gt;</div>"),
        "unexpected rendered HTML:\n{}",
        stdout
    );
}

#[test]
fn web_sql_and_html_end_to_end_integration() {
    // End-to-end app combining sql_builder + sql_guard + html_safe
    let tmp = TempDirGuard::new("web_sql_e2e");
    fs::copy(
        repo_root().join("packages/html_safe/lib.isr"),
        tmp.dir.join("html_safe.isr"),
    )
    .expect("copy html_safe.isr");
    fs::copy(
        repo_root().join("packages/sql_guard/lib.isr"),
        tmp.dir.join("sql_guard.isr"),
    )
    .expect("copy sql_guard.isr");
    fs::copy(
        repo_root().join("packages/sql_builder/sql_builder.isr"),
        tmp.dir.join("sql_builder.isr"),
    )
    .expect("copy sql_builder.isr");

    let manifest = "[package]\nname = \"web_sql_e2e\"\nversion = \"0.1.0\"\nentry = \"main.isr\"\n\n[policy]\nallow = [\"IO\"]\n";
    fs::write(tmp.dir.join("isurus.toml"), manifest).expect("write isurus.toml");

    let e2e_src = "\
mod main

import html_safe
import sql_guard
import sql_builder

pub fn main() uses [IO] {
    let q = pg_select(\"users\", [\"id\", \"name\"], [\"active\"], 10, 0)
    assert(q.ok)
    let pol = default_policy()
    let g = validate_query(q.sql, pol)
    assert(g.ok)

    let bad_sql = validate_query(\"SELECT * FROM users; DROP TABLE users;--\", pol)
    assert(!bad_sql.ok)

    let untrusted_bio: untrusted[str] = untrusted(\"<img src=x onerror=alert(1)>\")
    let safe_bio = html_escape_untrusted(untrusted_bio)
    let row = html_tag(\"p\", \"\", str_concat(q.sql, str_concat(\" | \", safe_bio)))
    let page = html_render_safe(\"Users\", row)
    print(page)
}
";
    fs::write(tmp.dir.join("main.isr"), e2e_src).expect("write e2e main.isr");
    let out = Command::new(isurus_bin())
        .current_dir(&tmp.dir)
        .args(["run", "--manifest", "isurus.toml"])
        .output()
        .expect("run e2e web+sql app");
    assert!(
        out.status.success(),
        "e2e app failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert!(
        stdout.contains("SELECT id, name FROM users WHERE active = $1 LIMIT 10 OFFSET 0"),
        "missing SQL query in output:\n{}",
        stdout
    );
    assert!(
        stdout.contains("&lt;img src=x onerror=alert(1)&gt;"),
        "missing escaped bio in output:\n{}",
        stdout
    );
}

#[test]
fn repl_piped_stdin_evaluates_expressions_and_type() {
    let mut child = Command::new(isurus_bin())
        .arg("repl")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isurus repl");

    {
        let stdin = child.stdin.as_mut().expect("open repl stdin");
        stdin
            .write_all(b"let x = 21\nx * 2\n:type x\n:quit\n")
            .expect("write to repl stdin");
    }

    let out = child.wait_with_output().expect("wait for isurus repl");
    assert!(
        out.status.success(),
        "repl failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert_eq!(stdout.trim(), "42\ni64");
}

#[test]
fn repl_script_mode_and_clear_command() {
    let tmp = TempDirGuard::new("repl_script");
    let script_path = tmp.dir.join("session.isr_repl");
    fs::write(
        &script_path,
        "let a = 10\na + 5\n:type a + 5\n:clear\nlet b = true\nb\n:quit\n",
    )
    .expect("write repl script");

    let out = Command::new(isurus_bin())
        .args(["repl", "--script", &script_path.to_string_lossy()])
        .output()
        .expect("run isurus repl --script");
    assert!(
        out.status.success(),
        "repl --script failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    assert_eq!(stdout.trim(), "15\ni64\nSession cleared.\ntrue");
}
