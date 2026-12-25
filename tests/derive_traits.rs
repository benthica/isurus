use std::fs;
use std::path::{Path, PathBuf};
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
            "isurus_derive_traits_{}_{}",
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

    fn run_isurus(&self, subcmd: &str, file: &Path) -> std::process::Output {
        Command::new(isurus_bin())
            .args([subcmd, file.to_str().expect("utf-8 fixture path")])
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
fn struct_eq_clone_debug_roundtrip() {
    let case = TempCase::new("struct_traits");
    let src = r#"mod derive_struct_traits
#[derive(Eq, Clone, Debug)]
struct Inner {
    tag: str,
    count: i64,
}

#[derive(Eq, Clone, Debug)]
struct Record {
    id: i64,
    active: bool,
    name: str,
    inner: Inner,
    tags: vec[str],
    extra: opt[i64],
}

pub fn main() uses [IO] {
    let tags1: vec[str] = ["a", "b"]
    let r1 = Record {
        id: 1,
        active: true,
        name: "hello",
        inner: Inner { tag: "core", count: 7 },
        tags: tags1,
        extra: Some(99),
    }
    let r2 = Record_clone(r1)
    let tags3: vec[str] = ["a", "c"]
    let r3 = Record {
        id: 1,
        active: true,
        name: "hello",
        inner: Inner { tag: "core", count: 7 },
        tags: tags3,
        extra: Some(99),
    }

    if Record_eq(r1, r2) {
        print("eq_same_ok")
    } else {
        print("eq_same_bad")
    }
    if !Record_eq(r1, r3) {
        print("eq_diff_ok")
    } else {
        print("eq_diff_bad")
    }
    print(Record_debug(r2))
}
"#;
    let file = case.write_file("struct_traits.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "eq_same_ok\n",
        "eq_diff_ok\n",
        "Record { id: 1, active: true, name: \"hello\", inner: Inner { tag: \"core\", count: 7 }, tags: [\"a\", \"b\"], extra: Some(99) }\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn enum_unit_and_payload_eq_clone_debug() {
    let case = TempCase::new("enum_traits");
    let src = r#"mod derive_enum_traits
#[derive(Eq, Clone, Debug)]
struct Point {
    x: i64,
    y: i64,
}

#[derive(Eq, Clone, Debug)]
enum Event {
    Ping,
    Text(str),
    Move(Point),
}

pub fn main() uses [IO] {
    let e1 = Event.Ping
    let e1c = Event_clone(e1)
    let e2 = Event.Text("hi")
    let e2c = Event_clone(e2)
    let e3 = Event.Move(Point { x: 3, y: -4 })
    let e4 = Event.Move(Point { x: 3, y: 5 })

    if Event_eq(e1, e1c) && Event_eq(e2, e2c) && !Event_eq(e1, e2) && !Event_eq(e3, e4) {
        print("enum_eq_ok")
    } else {
        print("enum_eq_bad")
    }
    print(Event_debug(e1c))
    print(Event_debug(e2c))
    print(Event_debug(e3))
}
"#;
    let file = case.write_file("enum_traits.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "enum_eq_ok\n",
        "Ping\n",
        "Text(\"hi\")\n",
        "Move(Point { x: 3, y: -4 })\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn checker_rejects_secret_in_eq_and_debug_and_linear_in_eq_clone() {
    let case = TempCase::new("reject_secret_linear");

    let eq_sec = case.write_file(
        "eq_secret.isr",
        "mod eq_sec\n#[derive(Eq)]\nstruct S { key: secret[i64] }\n",
    );
    let out = case.run_isurus("check", &eq_sec);
    assert!(!out.status.success());
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(stderr.contains("secret[i64]"), "stderr:\n{stderr}");

    let dbg_sec = case.write_file(
        "dbg_secret.isr",
        "mod dbg_sec\n#[derive(Debug)]\nenum E { None, Key(secret[str]) }\n",
    );
    let out = case.run_isurus("check", &dbg_sec);
    assert!(!out.status.success());
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(stderr.contains("secret[str]"), "stderr:\n{stderr}");

    let lin_eq = case.write_file(
        "lin_eq.isr",
        "mod lin_eq\n#[derive(Eq, Clone)]\nlinear struct L { x: i64 }\n",
    );
    let out = case.run_isurus("check", &lin_eq);
    assert!(!out.status.success());
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("#[derive(Eq)] is not supported on linear struct 'L'"), "stderr:\n{stderr}");
    assert!(stderr.contains("#[derive(Clone)] is not supported on linear struct 'L'"), "stderr:\n{stderr}");

    let unk = case.write_file(
        "unk.isr",
        "mod unk\n#[derive(Bogus)]\nstruct A { x: i64 }\n",
    );
    let out = case.run_isurus("check", &unk);
    assert!(!out.status.success());
    let stderr = stderr_norm(&out);
    assert!(
        stderr.contains("supported derives: Json, Eq, Clone, Debug"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn generic_struct_and_enum_derive_json_eq_clone_debug() {
    let case = TempCase::new("generic_derive");
    let src = r#"mod derive_generic_ok
#[derive(Json, Eq, Clone, Debug)]
struct Box[T] {
    val: T,
}

#[derive(Json, Eq, Clone, Debug)]
enum Maybe[T] {
    Nothing,
    Just(T),
}

pub fn main() uses [IO] {
    let bi: Box[i64] = Box { val: 42 }
    let bi_clone = Box_clone(bi)
    if Box_eq(bi, bi_clone) {
        print("box_i64_eq_ok")
    }
    print(Box_debug(bi_clone))
    let ji = Box_to_json(bi)
    print(ji)
    let dec_i: res[Box[i64], str] = Box_from_json(ji)
    match dec_i {
        Ok(v) => {
            if Box_eq(v, bi) {
                print("box_i64_json_ok")
            }
        }
        Err(e) => { print(e) }
    }

    let bs: Box[str] = Box { val: "hello" }
    print(Box_to_json(bs))
    match Box__str_from_json("{\"val\":\"world\"}") {
        Ok(v) => print(Box_debug(v)),
        Err(e) => print(e),
    }

    let m1: Maybe[i64] = Maybe.Just(10)
    let m2: Maybe[i64] = Maybe_clone(m1)
    if Maybe_eq(m1, m2) {
        print(Maybe_to_json(m2))
        print(Maybe_debug(m2))
    }
}
"#;
    let file = case.write_file("generic_derive.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected = concat!(
        "box_i64_eq_ok\n",
        "Box__i64 { val: 42 }\n",
        "{\"val\":42}\n",
        "box_i64_json_ok\n",
        "{\"val\":\"hello\"}\n",
        "Box__str { val: \"world\" }\n",
        "{\"Just\":10}\n",
        "Just(10)\n",
    );
    assert_eq!(stdout_norm(&out), expected);
}
