//! Zero-dependency SPDX 2.3 JSON SBOM emitter for Isurus projects.
//!
//! Complements the CycloneDX 1.5 generator (`tools/gen_sbom.py`) with a
//! native pure-Rust SPDX 2.3 emitter covering package metadata, SHA-256
//! checksums, capability summaries, and `DESCRIBES` / `DEPENDS_ON`
//! relationships.

use crate::diag::json_escape;
use crate::lockfile::LockedDep;
use crate::manifest::Manifest;
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const SPDX_VERSION: &str = "SPDX-2.3";
pub const SPDX_DATA_LICENSE: &str = "CC0-1.0";
pub const SPDX_DOC_ID: &str = "SPDXRef-DOCUMENT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdxChecksum {
    pub algorithm: String,
    pub checksum_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdxPackage {
    pub spdx_id: String,
    pub name: String,
    pub version: String,
    pub download_location: String,
    pub files_analyzed: bool,
    pub checksums: Vec<SpdxChecksum>,
    pub license_concluded: String,
    pub license_declared: String,
    pub supplier: String,
    pub capabilities: Vec<String>,
    pub entry: Option<String>,
    pub manifest_rel: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdxRelationship {
    pub spdx_element_id: String,
    pub relationship_type: String,
    pub related_spdx_element: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdxDocument {
    pub spdx_version: String,
    pub data_license: String,
    pub spdx_id: String,
    pub name: String,
    pub document_namespace: String,
    pub created: String,
    pub creators: Vec<String>,
    pub packages: Vec<SpdxPackage>,
    pub relationships: Vec<SpdxRelationship>,
}

/// Sanitizes an arbitrary identifier into a valid SPDXRef id fragment
/// (`[A-Za-z0-9.-]` only, non-empty).
pub fn spdx_id_sanitize(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "pkg".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Extracts a lowercase 64-hex SHA-256 digest from `"sha256:<hex>"` or raw `<hex>`.
pub fn extract_sha256_hex(checksum: &str) -> Option<String> {
    let raw = checksum.trim();
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Formats a 32-hex prefix as an RFC-4122-shaped version-5 UUID string.
fn deterministic_uuid_from_hex(hex_digest: &str) -> String {
    let mut raw = [0u8; 16];
    for (i, slot) in raw.iter_mut().enumerate() {
        let start = i * 2;
        *slot = u8::from_str_radix(&hex_digest[start..start + 2], 16).unwrap_or(0);
    }
    raw[6] = (raw[6] & 0x0F) | 0x50; // version 5
    raw[8] = (raw[8] & 0x3F) | 0x80; // variant RFC 4122
    let mut h = String::with_capacity(32);
    for b in raw {
        h.push_str(&format!("{:02x}", b));
    }
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Builds a deterministic SPDX `documentNamespace` URI.
pub fn deterministic_namespace(name: &str, version: &str, seed_hex: &str) -> String {
    let uuid = deterministic_uuid_from_hex(seed_hex);
    format!(
        "https://spdx.org/spdxdocs/isurus-{}-{}-{}",
        spdx_id_sanitize(name),
        spdx_id_sanitize(version),
        uuid
    )
}

fn package_spdx_id(name: &str, version: &str) -> String {
    format!(
        "SPDXRef-Package-{}-{}",
        spdx_id_sanitize(name),
        spdx_id_sanitize(version)
    )
}

fn format_capabilities_comment(caps: &[String], extra: Option<&str>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(e) = extra {
        if !e.is_empty() {
            parts.push(e.to_string());
        }
    }
    if caps.is_empty() {
        parts.push("isurus:capabilities=none".to_string());
    } else {
        let mut sorted = caps.to_vec();
        sorted.sort();
        sorted.dedup();
        parts.push(format!("isurus:capabilities={}", sorted.join(",")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// Builds an SPDX 2.3 document from a root package descriptor and locked dependencies.
pub fn build_spdx_from_lock(
    root_name: &str,
    root_version: &str,
    root_sha256: Option<&str>,
    root_caps: &[String],
    created_iso: &str,
    locked: &[LockedDep],
) -> SpdxDocument {
    let root_id = package_spdx_id(root_name, root_version);

    let mut root_checksums = Vec::new();
    if let Some(cs) = root_sha256.and_then(extract_sha256_hex) {
        root_checksums.push(SpdxChecksum {
            algorithm: "SHA256".to_string(),
            checksum_value: cs,
        });
    }

    let mut sorted_root_caps = root_caps.to_vec();
    sorted_root_caps.sort();
    sorted_root_caps.dedup();

    let mut packages = Vec::with_capacity(locked.len() + 1);
    packages.push(SpdxPackage {
        spdx_id: root_id.clone(),
        name: root_name.to_string(),
        version: root_version.to_string(),
        download_location: "NOASSERTION".to_string(),
        files_analyzed: false,
        checksums: root_checksums,
        license_concluded: "NOASSERTION".to_string(),
        license_declared: "NOASSERTION".to_string(),
        supplier: "NOASSERTION".to_string(),
        capabilities: sorted_root_caps.clone(),
        entry: None,
        manifest_rel: Some("isurus.toml".to_string()),
        comment: format_capabilities_comment(&sorted_root_caps, Some("isurus:role=root")),
    });

    let mut name_to_id: BTreeMap<String, String> = BTreeMap::new();
    name_to_id.insert(root_name.to_string(), root_id.clone());

    let mut deps_sorted: Vec<&LockedDep> = locked.iter().collect();
    deps_sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    for dep in &deps_sorted {
        let ver = dep.version.as_deref().unwrap_or("0.0.0");
        let spdx_id = package_spdx_id(&dep.name, ver);
        name_to_id.entry(dep.name.clone()).or_insert_with(|| spdx_id.clone());

        let download_location = match (&dep.git, &dep.rev) {
            (Some(git_url), Some(rev)) => format!("git+{}@{}", git_url, rev),
            (Some(git_url), None) => format!("git+{}", git_url),
            (None, _) => {
                if let Some(reg) = &dep.registry {
                    format!("{}#{}@{}", reg, dep.name, ver)
                } else {
                    "NOASSERTION".to_string()
                }
            }
        };

        let mut checksums = Vec::new();
        if let Some(cs) = dep.checksum.as_deref().and_then(extract_sha256_hex) {
            checksums.push(SpdxChecksum {
                algorithm: "SHA256".to_string(),
                checksum_value: cs,
            });
        }

        let mut caps = dep.capabilities.clone();
        caps.sort();
        caps.dedup();

        packages.push(SpdxPackage {
            spdx_id,
            name: dep.name.clone(),
            version: ver.to_string(),
            download_location,
            files_analyzed: false,
            checksums,
            license_concluded: "NOASSERTION".to_string(),
            license_declared: "NOASSERTION".to_string(),
            supplier: "NOASSERTION".to_string(),
            capabilities: caps.clone(),
            entry: Some(dep.path.clone()),
            manifest_rel: None,
            comment: format_capabilities_comment(&caps, Some("isurus:role=dependency")),
        });
    }

    let mut rel_set: BTreeSet<(String, String, String)> = BTreeSet::new();
    rel_set.insert((
        SPDX_DOC_ID.to_string(),
        "DESCRIBES".to_string(),
        root_id.clone(),
    ));

    // Root depends on every locked dependency so nothing is orphaned.
    for dep in &deps_sorted {
        let ver = dep.version.as_deref().unwrap_or("0.0.0");
        let dep_id = package_spdx_id(&dep.name, ver);
        rel_set.insert((root_id.clone(), "DEPENDS_ON".to_string(), dep_id.clone()));

        for target_name in dep.dependencies.keys() {
            if let Some(target_id) = name_to_id.get(target_name) {
                rel_set.insert((
                    dep_id.clone(),
                    "DEPENDS_ON".to_string(),
                    target_id.clone(),
                ));
            }
        }
    }

    let relationships: Vec<SpdxRelationship> = rel_set
        .into_iter()
        .map(|(from, rel, to)| SpdxRelationship {
            spdx_element_id: from,
            relationship_type: rel,
            related_spdx_element: to,
        })
        .collect();

    // Deterministic namespace seed derived from packages + relationships.
    let mut seed_input = format!("{}@{}\n", root_name, root_version);
    for pkg in &packages {
        seed_input.push_str(&pkg.spdx_id);
        seed_input.push('\n');
        for cs in &pkg.checksums {
            seed_input.push_str(&cs.algorithm);
            seed_input.push(':');
            seed_input.push_str(&cs.checksum_value);
            seed_input.push('\n');
        }
    }
    for rel in &relationships {
        seed_input.push_str(&format!(
            "{} {} {}\n",
            rel.spdx_element_id, rel.relationship_type, rel.related_spdx_element
        ));
    }
    let seed_hex = sha256_hex(seed_input.as_bytes());

    SpdxDocument {
        spdx_version: SPDX_VERSION.to_string(),
        data_license: SPDX_DATA_LICENSE.to_string(),
        spdx_id: SPDX_DOC_ID.to_string(),
        name: format!("{}-{}", root_name, root_version),
        document_namespace: deterministic_namespace(root_name, root_version, &seed_hex),
        created: created_iso.to_string(),
        creators: vec![format!("Tool: isurus-{}", env!("CARGO_PKG_VERSION"))],
        packages,
        relationships,
    }
}

/// Builds an SPDX 2.3 document from an `isurus.toml` path and its locked dependencies.
pub fn build_spdx_for_project(
    manifest_path: &Path,
    created_iso: &str,
    locked: &[LockedDep],
) -> Result<SpdxDocument, String> {
    let manifest = Manifest::load(manifest_path).map_err(|d| d.message)?;
    let manifest_bytes = fs::read(manifest_path)
        .map_err(|e| format!("failed to read '{}': {}", manifest_path.display(), e))?;
    let entry_path = manifest.entry_path(manifest_path);
    let entry_sha = fs::read(&entry_path).ok().map(|b| sha256_hex(&b)).unwrap_or_default();
    let manifest_sha = sha256_hex(&manifest_bytes);
    let combined = sha256_hex(
        format!(
            "entry:{}:{}\nmanifest:isurus.toml:{}\n",
            manifest.entry, entry_sha, manifest_sha
        )
        .as_bytes(),
    );
    let root_caps = manifest.allow.clone().unwrap_or_default();

    let mut doc = build_spdx_from_lock(
        &manifest.name,
        &manifest.version,
        Some(&combined),
        &root_caps,
        created_iso,
        locked,
    );
    if let Some(root_pkg) = doc.packages.first_mut() {
        root_pkg.entry = Some(manifest.entry);
    }
    Ok(doc)
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    out.push_str(&json_escape(s));
    out.push('"');
}

impl SpdxDocument {
    /// Emits deterministic, pretty-printed SPDX 2.3 JSON with zero external crates.
    pub fn render_json(&self) -> String {
        let mut out = String::with_capacity(1024 + self.packages.len() * 384);
        out.push_str("{\n");
        out.push_str("  \"SPDXID\": ");
        push_json_str(&mut out, &self.spdx_id);
        out.push_str(",\n  \"creationInfo\": {\n    \"created\": ");
        push_json_str(&mut out, &self.created);
        out.push_str(",\n    \"creators\": [");
        for (i, c) in self.creators.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, c);
        }
        out.push_str("]\n  },\n  \"dataLicense\": ");
        push_json_str(&mut out, &self.data_license);
        out.push_str(",\n  \"documentNamespace\": ");
        push_json_str(&mut out, &self.document_namespace);
        out.push_str(",\n  \"name\": ");
        push_json_str(&mut out, &self.name);
        out.push_str(",\n  \"packages\": [\n");

        for (pi, pkg) in self.packages.iter().enumerate() {
            if pi > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n");
            out.push_str("      \"SPDXID\": ");
            push_json_str(&mut out, &pkg.spdx_id);
            out.push_str(",\n      \"checksums\": [");
            for (ci, cs) in pkg.checksums.iter().enumerate() {
                if ci > 0 {
                    out.push_str(", ");
                }
                out.push_str("\n        {\n          \"algorithm\": ");
                push_json_str(&mut out, &cs.algorithm);
                out.push_str(",\n          \"checksumValue\": ");
                push_json_str(&mut out, &cs.checksum_value);
                out.push_str("\n        }");
            }
            if !pkg.checksums.is_empty() {
                out.push_str("\n      ");
            }
            out.push_str("],\n");
            if let Some(comment) = &pkg.comment {
                out.push_str("      \"comment\": ");
                push_json_str(&mut out, comment);
                out.push_str(",\n");
            }
            out.push_str("      \"downloadLocation\": ");
            push_json_str(&mut out, &pkg.download_location);
            out.push_str(&format!(",\n      \"filesAnalyzed\": {},\n", pkg.files_analyzed));
            out.push_str("      \"licenseConcluded\": ");
            push_json_str(&mut out, &pkg.license_concluded);
            out.push_str(",\n      \"licenseDeclared\": ");
            push_json_str(&mut out, &pkg.license_declared);
            out.push_str(",\n      \"name\": ");
            push_json_str(&mut out, &pkg.name);
            out.push_str(",\n      \"supplier\": ");
            push_json_str(&mut out, &pkg.supplier);
            out.push_str(",\n      \"versionInfo\": ");
            push_json_str(&mut out, &pkg.version);
            out.push_str("\n    }");
        }

        out.push_str("\n  ],\n  \"relationships\": [\n");
        for (ri, rel) in self.relationships.iter().enumerate() {
            if ri > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"relatedSpdxElement\": ");
            push_json_str(&mut out, &rel.related_spdx_element);
            out.push_str(",\n      \"relationshipType\": ");
            push_json_str(&mut out, &rel.relationship_type);
            out.push_str(",\n      \"spdxElementId\": ");
            push_json_str(&mut out, &rel.spdx_element_id);
            out.push_str("\n    }");
        }
        out.push_str("\n  ],\n  \"spdxVersion\": ");
        push_json_str(&mut out, &self.spdx_version);
        out.push_str("\n}\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_locked_deps() -> Vec<LockedDep> {
        let mut web_deps = BTreeMap::new();
        web_deps.insert("json_codec".to_string(), "^0.2.0".to_string());
        vec![
            LockedDep {
                name: "web_health".to_string(),
                path: ".isr/deps/web_health/lib.isr".to_string(),
                version: Some("0.1.0".to_string()),
                hash: "fnv1a64:0123456789abcdef".to_string(),
                checksum: Some(format!("sha256:{}", "a".repeat(64))),
                git: Some("https://github.com/benthica/web_health.git".to_string()),
                rev: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                reference: Some("tag:v0.1.0".to_string()),
                registry: None,
                dependencies: web_deps,
                capabilities: vec!["Net.Listen".to_string(), "IO".to_string()],
            },
            LockedDep {
                name: "json_codec".to_string(),
                path: ".isr/deps/json_codec/lib.isr".to_string(),
                version: Some("0.2.0".to_string()),
                hash: "fnv1a64:fedcba9876543210".to_string(),
                checksum: Some(format!("sha256:{}", "B".repeat(64))),
                git: None,
                rev: None,
                reference: Some("registry".to_string()),
                registry: Some("https://github.com/benthica/registry.git".to_string()),
                dependencies: BTreeMap::new(),
                capabilities: vec![],
            },
        ]
    }

    #[test]
    fn emits_valid_spdx_23_schema_fields() {
        let root_cs = sha256_hex(b"root-manifest");
        let doc = build_spdx_from_lock(
            "my_app",
            "1.0.0",
            Some(&root_cs),
            &["IO".to_string()],
            "2026-12-26T00:00:00Z",
            &sample_locked_deps(),
        );
        let json = doc.render_json();

        assert!(json.contains("\"spdxVersion\": \"SPDX-2.3\""));
        assert!(json.contains("\"dataLicense\": \"CC0-1.0\""));
        assert!(json.contains("\"SPDXID\": \"SPDXRef-DOCUMENT\""));
        assert!(json.contains("\"name\": \"my_app-1.0.0\""));
        assert!(json.contains("\"documentNamespace\": \"https://spdx.org/spdxdocs/isurus-my-app-1.0.0-"));
        assert!(json.contains("\"created\": \"2026-12-26T00:00:00Z\""));
        assert!(json.contains(&format!("\"Tool: isurus-{}\"", env!("CARGO_PKG_VERSION"))));
        assert!(json.contains("\"filesAnalyzed\": false"));
        assert!(json.contains("\"licenseConcluded\": \"NOASSERTION\""));
        assert!(json.contains("\"licenseDeclared\": \"NOASSERTION\""));
        assert!(json.contains("\"supplier\": \"NOASSERTION\""));
    }

    #[test]
    fn emits_sha256_package_checksums() {
        let root_cs = "c".repeat(64);
        let doc = build_spdx_from_lock(
            "my_app",
            "1.0.0",
            Some(&format!("sha256:{}", root_cs)),
            &[],
            "2026-12-26T00:00:00Z",
            &sample_locked_deps(),
        );
        let json = doc.render_json();

        assert!(json.contains("\"algorithm\": \"SHA256\""));
        assert!(json.contains(&format!("\"checksumValue\": \"{}\"", root_cs)));
        assert!(json.contains(&format!("\"checksumValue\": \"{}\"", "a".repeat(64))));
        // Uppercase input hex is normalized to lowercase.
        assert!(json.contains(&format!("\"checksumValue\": \"{}\"", "b".repeat(64))));
    }

    #[test]
    fn emits_describes_and_depends_on_relationships() {
        let doc = build_spdx_from_lock(
            "my_app",
            "1.0.0",
            None,
            &[],
            "2026-12-26T00:00:00Z",
            &sample_locked_deps(),
        );

        assert!(doc.relationships.contains(&SpdxRelationship {
            spdx_element_id: "SPDXRef-DOCUMENT".to_string(),
            relationship_type: "DESCRIBES".to_string(),
            related_spdx_element: "SPDXRef-Package-my-app-1.0.0".to_string(),
        }));
        assert!(doc.relationships.contains(&SpdxRelationship {
            spdx_element_id: "SPDXRef-Package-my-app-1.0.0".to_string(),
            relationship_type: "DEPENDS_ON".to_string(),
            related_spdx_element: "SPDXRef-Package-web-health-0.1.0".to_string(),
        }));
        assert!(doc.relationships.contains(&SpdxRelationship {
            spdx_element_id: "SPDXRef-Package-my-app-1.0.0".to_string(),
            relationship_type: "DEPENDS_ON".to_string(),
            related_spdx_element: "SPDXRef-Package-json-codec-0.2.0".to_string(),
        }));
        assert!(doc.relationships.contains(&SpdxRelationship {
            spdx_element_id: "SPDXRef-Package-web-health-0.1.0".to_string(),
            relationship_type: "DEPENDS_ON".to_string(),
            related_spdx_element: "SPDXRef-Package-json-codec-0.2.0".to_string(),
        }));
    }

    #[test]
    fn output_is_deterministic_regardless_of_dep_order() {
        let deps_a = sample_locked_deps();
        let mut deps_b = sample_locked_deps();
        deps_b.reverse();

        let json_a = build_spdx_from_lock(
            "my_app",
            "1.0.0",
            None,
            &["IO".to_string(), "FS.Read".to_string()],
            "2026-12-26T00:00:00Z",
            &deps_a,
        )
        .render_json();
        let json_b = build_spdx_from_lock(
            "my_app",
            "1.0.0",
            None,
            &["FS.Read".to_string(), "IO".to_string()],
            "2026-12-26T00:00:00Z",
            &deps_b,
        )
        .render_json();

        assert_eq!(json_a, json_b);
    }

    #[test]
    fn extract_sha256_validates_length_and_hex() {
        assert_eq!(
            extract_sha256_hex(&format!("sha256:{}", "0f".repeat(32))),
            Some("0f".repeat(32))
        );
        assert_eq!(extract_sha256_hex("sha256:deadbeef"), None);
        assert_eq!(extract_sha256_hex(&"z".repeat(64)), None);
        assert_eq!(extract_sha256_hex(""), None);
    }

    #[test]
    fn project_sbom_reads_manifest_and_computes_hash() {
        let tmp = std::env::temp_dir().join(format!(
            "isurus_spdx_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let mpath = tmp.join("isurus.toml");
        fs::write(
            &mpath,
            "[package]\nname = \"demo\"\nversion = \"0.3.0\"\nentry = \"main.isr\"\n\n[policy]\nallow = [\"IO\"]\n",
        )
        .unwrap();
        fs::write(tmp.join("main.isr"), "fn main() -> i64 uses [IO] { return 0 }\n").unwrap();

        let doc = build_spdx_for_project(&mpath, "2026-12-26T00:00:00Z", &sample_locked_deps())
            .expect("build_spdx_for_project");
        assert_eq!(doc.packages.len(), 3);
        assert_eq!(doc.packages[0].checksums.len(), 1);
        assert_eq!(doc.packages[0].checksums[0].algorithm, "SHA256");
        assert_eq!(doc.packages[0].checksums[0].checksum_value.len(), 64);

        let _ = fs::remove_dir_all(&tmp);
    }
}
