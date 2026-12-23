use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "isurus_track3_{}_{}_{}",
        name,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn scoped_ffi_allow_missing_and_wrong_scope() {
    let dir = temp_dir("scope");

    // 1. Allowed exact scope: FFI("sqlite")
    let ok = dir.join("ok.isr");
    fs::write(
        &ok,
        r#"
mod ok
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit uses [FFI("sqlite")] {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(isurus_bin())
        .args(["check", "--no-manifest", ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected ok, got stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Missing capability: E204_MISSING_CAPABILITY
    let missing = dir.join("missing.isr");
    fs::write(
        &missing,
        r#"
mod missing
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(isurus_bin())
        .args(["check", "--no-manifest", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E204_MISSING_CAPABILITY"),
        "expected E204_MISSING_CAPABILITY, got:\n{}",
        combined
    );

    // 3. Wrong scope: FFI("tls") cannot call FFI("sqlite") extern
    let wrong = dir.join("wrong.isr");
    fs::write(
        &wrong,
        r#"
mod wrong
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit uses [FFI("tls")] {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(isurus_bin())
        .args(["check", "--no-manifest", wrong.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E221_CAPABILITY_SCOPE_EXCEEDED"),
        "expected E221_CAPABILITY_SCOPE_EXCEEDED, got:\n{}",
        combined
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_reports_scoped_ffi_in_all_formats() {
    let dir = temp_dir("audit");
    let src = dir.join("app.isr");
    fs::write(
        &src,
        r#"
mod audit_demo
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
pub fn open_db() -> i64 uses [FFI("sqlite")] {
    return sqlite_open()
}
"#,
    )
    .unwrap();

    // Human
    let human = Command::new(isurus_bin())
        .args(["audit", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human_s = String::from_utf8_lossy(&human.stdout);
    assert!(human_s.contains("FFI(\"sqlite\")"), "{}", human_s);
    assert!(human_s.contains("ffi_scopes: [sqlite]"), "{}", human_s);

    // JSON (--ai)
    let json = Command::new(isurus_bin())
        .args(["audit", "--ai", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(json.status.success());
    let json_s = String::from_utf8_lossy(&json.stdout);
    assert!(json_s.contains("\"ffi_scopes\":[\"sqlite\"]"), "{}", json_s);
    assert!(json_s.contains("FFI(\\\"sqlite\\\")"), "{}", json_s);

    // SARIF
    let sarif = Command::new(isurus_bin())
        .args(["audit", "--sarif", "--no-manifest", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sarif.status.success());
    let sarif_s = String::from_utf8_lossy(&sarif.stdout);
    assert!(sarif_s.contains("ISURUS_CAPABILITY_SURFACE"), "{}", sarif_s);
    assert!(sarif_s.contains("sqlite"), "{}", sarif_s);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn manifest_policy_allow_ffi_and_deny_enforced() {
    let dir = temp_dir("policy");
    let manifest = dir.join("isurus.toml");
    let main_isurus = dir.join("main.isr");

    fs::write(
        &manifest,
        r#"
[package]
name = "ffi_pol_test"
version = "0.1.0"
entry = "main.isr"

[policy]
allow_ffi = ["sqlite"]
deny = ["FFI(\"tls\")"]
"#,
    )
    .unwrap();

    // Allowed FFI("sqlite")
    fs::write(
        &main_isurus,
        r#"
mod pol_ok
extern fn sqlite_open() -> i64 uses [FFI("sqlite")]
fn main() -> unit uses [FFI("sqlite")] {
    let _ = sqlite_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected allow_ffi sqlite to pass, stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Disallowed FFI("zstd") via allow_ffi
    fs::write(
        &main_isurus,
        r#"
mod pol_bad_zstd
extern fn zstd_ver() -> i64 uses [FFI("zstd")]
fn main() -> unit uses [FFI("zstd")] {
    let _ = zstd_ver()
}
"#,
    )
    .unwrap();
    let out = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E210_POLICY_DENIED_CAPABILITY"),
        "expected E210 for zstd, got:\n{}",
        combined
    );

    // Denied FFI("tls") via deny
    fs::write(
        &main_isurus,
        r#"
mod pol_bad_tls
extern fn tls_open() -> i64 uses [FFI("tls")]
fn main() -> unit uses [FFI("tls")] {
    let _ = tls_open()
}
"#,
    )
    .unwrap();
    let out = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E210_POLICY_DENIED_CAPABILITY"),
        "expected E210 for tls, got:\n{}",
        combined
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn curated_ffi_wrapper_packages_check_and_audit_cleanly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let wrappers = [
        ("ffi_sqlite", "sqlite3"),
        ("ffi_tls", "tls"),
        ("ffi_zstd", "zstd"),
    ];
    for (pkg, expected_scope) in wrappers {
        let manifest = root.join("packages").join(pkg).join("isurus.toml");
        let check = Command::new(isurus_bin())
            .args(["check", "--manifest", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "isurus check failed for {}:\nstdout: {}\nstderr: {}",
            pkg,
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );

        let audit = Command::new(isurus_bin())
            .args(["audit", "--manifest", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            audit.status.success(),
            "isurus audit failed for {}:\nstderr: {}",
            pkg,
            String::from_utf8_lossy(&audit.stderr)
        );
        let audit_out = String::from_utf8_lossy(&audit.stdout);
        assert!(
            audit_out.contains(&format!("ffi_scopes: [{}]", expected_scope)),
            "expected ffi_scopes: [{}] for {}, got:\n{}",
            expected_scope,
            pkg,
            audit_out
        );

        let audit_json = Command::new(isurus_bin())
            .args(["audit", "--ai", "--manifest", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(audit_json.status.success());
        let json_out = String::from_utf8_lossy(&audit_json.stdout);
        assert!(
            json_out.contains(&format!("\"ffi_scopes\":[\"{}\"]", expected_scope)),
            "expected JSON ffi_scopes for {}, got:\n{}",
            pkg,
            json_out
        );
    }
}
