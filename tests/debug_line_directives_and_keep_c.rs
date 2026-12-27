use std::fs;
use std::process::Command;

#[test]
fn non_debug_emits_zero_line_directives_and_debug_emits_them_with_keep_c() {
    let dir = std::env::temp_dir().join(format!(
        "isurus_keep_c_line_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let src = dir.join("sample.isr");
    fs::write(
        &src,
        "mod sample\n\nfn add(a: i64, b: i64) -> i64 {\n  return a + b\n}\n\nfn main() -> i64 {\n  let x = add(20, 22)\n  return x - 42\n}\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_isurus");

    // 1. Non-debug build with --keep-c: must emit ZERO `#line ` directives
    let out_nodebug = dir.join("out_nodebug");
    let st1 = Command::new(bin)
        .args([
            "build",
            src.to_str().unwrap(),
            "-o",
            out_nodebug.to_str().unwrap(),
            "--keep-c",
        ])
        .output()
        .expect("run isurus build --keep-c");
    assert!(
        st1.status.success(),
        "non-debug build failed: {}",
        String::from_utf8_lossy(&st1.stderr)
    );
    let c_nodebug_path = out_nodebug.with_extension("c");
    assert!(c_nodebug_path.exists(), "expected --keep-c to preserve {}", c_nodebug_path.display());
    let c_nodebug = fs::read_to_string(&c_nodebug_path).unwrap();
    assert!(
        !c_nodebug.contains("\n#line ") && !c_nodebug.starts_with("#line "),
        "non-debug C output must not contain #line directives"
    );

    // 2. Debug build with --debug --keep-c: must emit `#line ` directives
    let out_debug = dir.join("out_debug");
    let st2 = Command::new(bin)
        .args([
            "build",
            src.to_str().unwrap(),
            "-o",
            out_debug.to_str().unwrap(),
            "--debug",
            "--keep-c",
        ])
        .output()
        .expect("run isurus build --debug --keep-c");
    assert!(
        st2.status.success(),
        "debug build failed: {}",
        String::from_utf8_lossy(&st2.stderr)
    );
    let c_debug_path = out_debug.with_extension("c");
    assert!(c_debug_path.exists(), "expected --keep-c to preserve {}", c_debug_path.display());
    let c_debug = fs::read_to_string(&c_debug_path).unwrap();
    assert!(
        c_debug.contains("#line ") && c_debug.contains("sample.isr"),
        "debug C output must contain #line directives pointing to sample.isr"
    );

    let _ = fs::remove_dir_all(&dir);
}
