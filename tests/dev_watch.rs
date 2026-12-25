use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_dev_watch_test_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn spawn_pipe_collector<R: std::io::Read + Send + 'static>(
    reader: R,
) -> (Arc<Mutex<String>>, std::thread::JoinHandle<()>) {
    let buf = Arc::new(Mutex::new(String::new()));
    let buf_clone = Arc::clone(&buf);
    let handle = std::thread::spawn(move || {
        let mut br = BufReader::new(reader);
        let mut line = String::new();
        while let Ok(n) = br.read_line(&mut line) {
            if n == 0 {
                break;
            }
            let normalized = line.replace("\r\n", "\n");
            if let Ok(mut guard) = buf_clone.lock() {
                guard.push_str(&normalized);
            }
            line.clear();
        }
    });
    (buf, handle)
}

fn wait_for_substring(buf: &Arc<Mutex<String>>, needle: &str, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(guard) = buf.lock() {
            if guard.contains(needle) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn dev_once_builds_and_runs_cleanly() {
    let tmp = TempDir::new("once");
    let main_isr = tmp.dir.join("app.isr");
    fs::write(
        &main_isr,
        "mod app\npub fn main() uses [IO] {\n  print(\"dev-once-ok\")\n}\n",
    )
    .expect("write app.isr");

    let out = Command::new(isurus_bin())
        .args(["dev", "--once"])
        .arg(&main_isr)
        .output()
        .expect("run isurus dev --once");

    assert!(
        out.status.success(),
        "isurus dev --once failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert!(
        stdout.contains("dev-once-ok"),
        "expected 'dev-once-ok' in stdout, got:\n{}",
        stdout
    );
}

#[test]
fn dev_watch_reloads_on_edit_and_exits() {
    let tmp = TempDir::new("reload");
    let main_isr = tmp.dir.join("app.isr");
    fs::write(
        &main_isr,
        "mod app\npub fn main() uses [IO] {\n  print(\"dev-v1\")\n}\n",
    )
    .expect("write initial app.isr");

    let mut child = Command::new(isurus_bin())
        .args(["dev", "--watch", "--debounce-ms", "50", "--max-reloads", "1"])
        .arg(&main_isr)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isurus dev --watch");

    let (stdout_buf, stdout_thread) = spawn_pipe_collector(child.stdout.take().unwrap());
    let (stderr_buf, stderr_thread) = spawn_pipe_collector(child.stderr.take().unwrap());

    assert!(
        wait_for_substring(&stdout_buf, "dev-v1", Duration::from_secs(20)),
        "timed out waiting for dev-v1; stdout:\n{}\nstderr:\n{}",
        stdout_buf.lock().unwrap(),
        stderr_buf.lock().unwrap()
    );

    // Ensure filesystem timestamp/size advances cleanly before editing.
    std::thread::sleep(Duration::from_millis(80));
    fs::write(
        &main_isr,
        "mod app\npub fn main() uses [IO] {\n  print(\"dev-v2-reloaded\")\n}\n",
    )
    .expect("update app.isr");

    let status = child.wait().expect("wait on isurus dev");
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();

    let stdout = stdout_buf.lock().unwrap().clone();
    let stderr = stderr_buf.lock().unwrap().clone();
    assert!(
        status.success(),
        "isurus dev --watch exited with {:?}\nstdout:\n{}\nstderr:\n{}",
        status.code(),
        stdout,
        stderr
    );
    assert!(
        stdout.contains("dev-v2-reloaded"),
        "expected 'dev-v2-reloaded' in stdout, got:\n{}\nstderr:\n{}",
        stdout,
        stderr
    );
    assert!(
        stderr.contains("[isurus dev] change detected in"),
        "expected rebuild banner in stderr, got:\n{}",
        stderr
    );
}

#[test]
fn dev_watch_broken_edit_recovers_on_valid_edit() {
    let tmp = TempDir::new("recover");
    let main_isr = tmp.dir.join("app.isr");
    fs::write(
        &main_isr,
        "mod app\npub fn main() uses [IO] {\n  print(\"recover-v1\")\n}\n",
    )
    .expect("write initial app.isr");

    let mut child = Command::new(isurus_bin())
        .args(["dev", "--watch", "--debounce-ms", "50", "--max-reloads", "1"])
        .arg(&main_isr)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isurus dev --watch");

    let (stdout_buf, stdout_thread) = spawn_pipe_collector(child.stdout.take().unwrap());
    let (stderr_buf, stderr_thread) = spawn_pipe_collector(child.stderr.take().unwrap());

    assert!(
        wait_for_substring(&stdout_buf, "recover-v1", Duration::from_secs(20)),
        "timed out waiting for recover-v1; stdout:\n{}\nstderr:\n{}",
        stdout_buf.lock().unwrap(),
        stderr_buf.lock().unwrap()
    );

    // Introduce a compile error; watcher should print diagnostics and keep running.
    std::thread::sleep(Duration::from_millis(80));
    fs::write(
        &main_isr,
        "mod app\npub fn main() uses [IO] {\n  nonexistent_fn()\n}\n",
    )
    .expect("write broken app.isr");

    assert!(
        wait_for_substring(&stderr_buf, "build failed", Duration::from_secs(20)),
        "timed out waiting for 'build failed' diagnostic; stderr:\n{}",
        stderr_buf.lock().unwrap()
    );
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "watcher should still be running after broken edit"
    );

    // Fix the error; watcher should rebuild, restart, and exit after 1 successful reload.
    std::thread::sleep(Duration::from_millis(80));
    fs::write(
        &main_isr,
        "mod app\npub fn main() uses [IO] {\n  print(\"recover-v2\")\n}\n",
    )
    .expect("write fixed app.isr");

    let status = child.wait().expect("wait on isurus dev");
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();

    let stdout = stdout_buf.lock().unwrap().clone();
    let stderr = stderr_buf.lock().unwrap().clone();
    assert!(
        status.success(),
        "isurus dev --watch exited with {:?}\nstdout:\n{}\nstderr:\n{}",
        status.code(),
        stdout,
        stderr
    );
    assert!(
        stdout.contains("recover-v2"),
        "expected 'recover-v2' in stdout, got:\n{}\nstderr:\n{}",
        stdout,
        stderr
    );
}
