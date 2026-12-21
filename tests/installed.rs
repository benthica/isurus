use std::{env, fs, process::Command};

#[test]
fn standalone_compiler_runs_without_runtime_files() {
    let dir = env::temp_dir().join(format!("ur standalone {}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let exe = dir.join(format!("ur{}", env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_ur"), &exe).unwrap();
    let invoke = |args: &[&str]| {
        let output = Command::new(&exe)
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(
        invoke(&["--version"]).trim(),
        concat!("ur ", env!("CARGO_PKG_VERSION"))
    );
    fs::write(dir.join("hello.ur"), include_str!("../examples/hello.ur")).unwrap();
    assert!(!invoke(&["emit-c", "hello.ur"]).contains("#include \"ur_rt.h\""));
    assert_eq!(invoke(&["run", "hello.ur"]).trim(), "hello from Ur v0.1");
    fs::remove_dir_all(dir).unwrap();
}
