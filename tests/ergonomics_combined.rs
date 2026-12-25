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
            "isurus_ergonomics_combined_{}_{}_{}",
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
fn map_enum_for_in_and_fstring() {
    let case = TempCase::new("map_enum_fstring");
    let src = r#"mod ergonomics_map_enum

#[derive(Json)]
enum Status {
    Idle,
    Active(str),
    Code(u32),
}

pub fn main() uses [IO] {
    let mut m: map[str, Status] = map[str, Status]()
    m.set("alpha", Status.Idle)
    m.set("beta", Status.Active("running"))
    m.set("gamma", Status.Code(200))

    for (k, v) in m {
        print(f"{k}={Status_to_json(v)}")
    }
}
"#;
    let file = case.write_file("map_enum.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    let mut lines: Vec<&str> = stdout.lines().collect();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            r#"alpha="Idle""#,
            r#"beta={"Active":"running"}"#,
            r#"gamma={"Code":200}"#,
        ]
    );
}

#[test]
fn vec_enum_range_and_struct_json_roundtrip() {
    let case = TempCase::new("vec_enum_roundtrip");
    let src = r#"mod ergonomics_roundtrip

#[derive(Json)]
enum Step {
    Start,
    Tick(u32),
    Done,
}

#[derive(Json)]
struct Report {
    steps: vec[Step],
    counts: map[str, u32],
    level: u8,
    ratio: f32,
}

pub fn main() uses [IO] {
    let mut steps: vec[Step] = []
    for i in 0..=4 {
        if i == 0 {
            steps.push(Step.Start)
        } else if i == 1 {
            steps.push(Step.Tick(10))
        } else if i == 2 {
            steps.push(Step.Tick(20))
        } else if i == 3 {
            steps.push(Step.Tick(30))
        } else {
            steps.push(Step.Done)
        }
    }

    let mut counts: map[str, u32] = map[str, u32]()
    counts.set("ok", 5)
    counts.set("warn", 1)

    let orig = Report {
        steps: steps,
        counts: counts,
        level: 250,
        ratio: 1.5,
    }
    let encoded: str = Report_to_json(orig)
    print(encoded)

    match Report_from_json(encoded) {
        Ok(dec) => {
            let reencoded: str = Report_to_json(dec)
            if str_eq(reencoded, encoded) {
                print(f"roundtrip_ok level={dec.level} ratio={dec.ratio} steps={dec.steps.len()}")
            } else {
                print(f"roundtrip_mismatch: {reencoded}")
            }
        }
        Err(e) => {
            print(f"err: {e}")
        }
    }
}
"#;
    let file = case.write_file("roundtrip.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let stdout = stdout_norm(&out);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "unexpected output: {stdout}");
    assert_eq!(
        lines[0],
        r#"{"steps":["Start",{"Tick":10},{"Tick":20},{"Tick":30},"Done"],"counts":{"ok":5,"warn":1},"level":250,"ratio":1.5}"#
    );
    assert_eq!(lines[1], "roundtrip_ok level=250 ratio=1.5 steps=5");
}

#[test]
fn fmt_check_combined_ergonomics() {
    let case = TempCase::new("fmt_check");
    let src = r#"mod ergonomics_fmt

#[derive(Json)]
enum Mode {
    Fast,
    Custom(u32),
}

pub fn main()
    uses [IO]
{
    let mut sum = 0
    for i in 0..=5 {
        sum = sum + i
    }
    let mut m: map[str, Mode] = map[str, Mode]()
    m.set("a", Mode.Fast)
    m.set("b", Mode.Custom(42))
    for (k, v) in m {
        print(f"{k}={Mode_to_json(v)} sum={sum}")
    }
}
"#;
    let file = case.write_file("fmt_combined.isr", src);

    let fmt_out = case.run_isurus(&["fmt", "--check"], &file);
    assert!(
        fmt_out.status.success(),
        "isurus fmt --check failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&fmt_out),
        stderr_norm(&fmt_out)
    );

    let run_out = case.run_isurus(&["run"], &file);
    assert!(
        run_out.status.success(),
        "isurus run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&run_out),
        stderr_norm(&run_out)
    );
    let stdout = stdout_norm(&run_out);
    let mut lines: Vec<&str> = stdout.lines().collect();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            r#"a="Fast" sum=15"#,
            r#"b={"Custom":42} sum=15"#,
        ]
    );
}
