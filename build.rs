use std::path::Path;
use std::process::Command;

fn git_output(args: &[&str]) -> String {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    let sha = git_output(&["rev-parse", "--short", "HEAD"]);
    let date = git_output(&["log", "-1", "--format=%cs"]);

    println!("cargo:rustc-env=ISURUS_GIT_SHA={}", sha);
    println!("cargo:rustc-env=ISURUS_BUILD_DATE={}", date);

    if Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }
}
