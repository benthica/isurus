use std::fs;
use std::process::Command;

fn run_isurus_test(name: &str, src: &str) {
    let dir = std::env::temp_dir().join(format!("isurus_vec_str_e2e_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("main.isr");
    fs::write(&file, src).unwrap();

    let bin = env!("CARGO_BIN_EXE_isurus");
    let out = Command::new(bin)
        .arg("test")
        .arg(&file)
        .output()
        .expect("run isurus test");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "isurus test failed for {name}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn vec_first_last_is_empty_and_map_is_empty() {
    let src = r#"
mod main

pub fn test_vec_and_map_ergonomics() {
    let mut xs: vec[i64] = vec[i64]()
    assert(xs.is_empty())
    assert(xs.first().is_none())
    assert(xs.last().is_none())
    assert_eq(xs.first().unwrap_or(-1), -1)

    xs.push(10)
    xs.push(20)
    xs.push(30)
    assert(!xs.is_empty())
    assert(xs.first().is_some())
    assert_eq(xs.first().unwrap_or(0), 10)
    assert_eq(xs.last().unwrap_or(0), 30)

    let mut m: map[str, i64] = map[str, i64]()
    assert(m.is_empty())
    m.set("k", 7)
    assert(!m.is_empty())
}
"#;
    run_isurus_test("vec_map", src);
}

#[test]
fn str_ergonomic_methods() {
    let src = r#"
mod main

pub fn test_str_methods() {
    let empty: str = ""
    let path: str = "/v1/orders/ord-101.json"
    assert(empty.is_empty())
    assert(!path.is_empty())
    assert(path.starts_with("/v1/"))
    assert(!path.starts_with("/v2/"))
    assert(path.ends_with(".json"))
    assert(!path.ends_with(".xml"))
    assert(path.contains("ord-101"))
    assert(!path.contains("ord-999"))
}
"#;
    run_isurus_test("str_methods", src);
}
