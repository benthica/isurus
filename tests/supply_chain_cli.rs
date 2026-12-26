use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn temp_project_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_sc_cli_{}_{}", label, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp project dir");
    dir
}

fn write_sample_project(dir: &PathBuf) {
    fs::write(
        dir.join("isurus.toml"),
        r#"[package]
name = "demo_app"
version = "0.2.0"
entry = "main.isr"
allow = ["IO", "FS.Read"]
"#,
    )
    .expect("write isurus.toml");
    fs::write(
        dir.join("main.isr"),
        "fn main() -> i64 uses [IO] {\n  return 0\n}\n",
    )
    .expect("write main.isr");
    fs::write(
        dir.join("isurus.lock"),
        format!(
            r#"[[dependency]]
name = "json_codec"
path = ".isr/packages/json_codec/0.3.1/lib.isr"
version = "0.3.1"
hash = "fnv1a64:0123456789abcdef"
checksum = "sha256:{}"
registry = "https://github.com/benthica/registry.git"
capabilities = ["IO"]
"#,
            "a".repeat(64)
        ),
    )
    .expect("write isurus.lock");
}

#[test]
fn sbom_spdx_outputs_valid_23_json_with_checksums_and_relationships() {
    let dir = temp_project_dir("spdx");
    write_sample_project(&dir);
    let manifest = dir.join("isurus.toml");

    let out = Command::new(isurus_bin())
        .args([
            "sbom",
            "--format",
            "spdx",
            "--manifest",
            manifest.to_str().unwrap(),
        ])
        .env("SOURCE_DATE_EPOCH", "1766707200")
        .output()
        .expect("run isurus sbom --format spdx");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert!(json.contains("\"spdxVersion\": \"SPDX-2.3\""), "{}", json);
    assert!(json.contains("\"dataLicense\": \"CC0-1.0\""), "{}", json);
    assert!(json.contains("\"SPDXID\": \"SPDXRef-DOCUMENT\""), "{}", json);
    assert!(
        json.contains("\"documentNamespace\": \"https://spdx.org/spdxdocs/isurus-demo-app-0.2.0-"),
        "{}",
        json
    );
    assert!(json.contains("\"created\": \"2025-12-26T00:00:00Z\""), "{}", json);
    assert!(json.contains("\"algorithm\": \"SHA256\""), "{}", json);
    assert!(json.contains(&format!("\"checksumValue\": \"{}\"", "a".repeat(64))), "{}", json);
    assert!(json.contains("\"relationshipType\": \"DESCRIBES\""), "{}", json);
    assert!(json.contains("\"relationshipType\": \"DEPENDS_ON\""), "{}", json);
    assert!(json.contains("\"SPDXRef-Package-demo-app-0.2.0\""), "{}", json);
    assert!(json.contains("\"SPDXRef-Package-json-codec-0.3.1\""), "{}", json);

    // Deterministic output for identical input and SOURCE_DATE_EPOCH.
    let out2 = Command::new(isurus_bin())
        .args([
            "sbom",
            "--format=spdx",
            "--manifest",
            manifest.to_str().unwrap(),
        ])
        .env("SOURCE_DATE_EPOCH", "1766707200")
        .output()
        .expect("run second isurus sbom --format=spdx");
    assert!(out2.status.success());
    assert_eq!(out.stdout, out2.stdout);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sbom_default_cyclonedx_and_out_file() {
    let dir = temp_project_dir("cdx");
    write_sample_project(&dir);
    let manifest = dir.join("isurus.toml");
    let out_file = dir.join("bom.cdx.json");

    let out = Command::new(isurus_bin())
        .args([
            "sbom",
            "--manifest",
            manifest.to_str().unwrap(),
            "--out",
            out_file.to_str().unwrap(),
        ])
        .output()
        .expect("run isurus sbom");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = fs::read_to_string(&out_file).expect("read cyclonedx file");
    assert!(json.contains("\"bomFormat\": \"CycloneDX\""), "{}", json);
    assert!(json.contains("\"specVersion\": \"1.5\""), "{}", json);
    assert!(json.contains("\"isurus-root:demo_app@0.2.0\""), "{}", json);
    assert!(json.contains("\"isurus:json_codec@0.3.1\""), "{}", json);
    assert!(json.contains("\"alg\": \"SHA-256\""), "{}", json);

    let bad = Command::new(isurus_bin())
        .args([
            "sbom",
            "--format",
            "unknown",
            "--manifest",
            manifest.to_str().unwrap(),
        ])
        .output()
        .expect("run isurus sbom --format unknown");
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unsupported SBOM format"));

    let _ = fs::remove_dir_all(&dir);
}
