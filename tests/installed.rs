use std::{env, fs, process::Command};

#[test]
fn standalone_compiler_runs_without_runtime_files() {
    let dir = env::temp_dir().join(format!("yant standalone {}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let exe = dir.join(format!("yant{}", env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_yant"), &exe).unwrap();
    let invoke = |args: &[&str]| {
        let output = Command::new(&exe)
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let version = invoke(&["--version"]);
    let version = version.trim();
    assert!(
        version.starts_with(concat!("yant ", env!("CARGO_PKG_VERSION"), " ("))
            && version.ends_with(')'),
        "unexpected --version output: {version:?}"
    );
    fs::write(dir.join("hello.yant"), include_str!("../examples/hello.yant")).unwrap();
    assert!(!invoke(&["emit-c", "hello.yant"]).contains("#include \"yant_rt.h\""));
    assert_eq!(invoke(&["run", "hello.yant"]).trim(), "hello from Yant v0.1");
    fs::remove_dir_all(dir).unwrap();
}
