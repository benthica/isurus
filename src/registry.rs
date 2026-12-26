//! Git-backed package registry index client and verified source cache.
//!
//! The central registry is a Git repository containing immutable records at
//! `packages/<name>/<version>.toml`. For local development and CI fixtures a
//! plain directory using the same layout can be supplied as the registry URL.

use crate::diag::Diagnostic;
use crate::manifest::{DependencySpec, Manifest};
use crate::pkg;
use crate::semver::{Version, VersionReq};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_REGISTRY_URL: &str = "https://github.com/benthica/registry.git";

pub fn is_valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}

fn parse_quoted(val: &str) -> Option<String> {
    let t = val.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        Some(t[1..t.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\"))
    } else {
        None
    }
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn valid_relative_entry(entry: &str) -> bool {
    if entry.is_empty() || entry.starts_with('/') || entry.contains('\\') || entry.contains(':') {
        return false;
    }
    !entry
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

#[derive(Debug, Clone)]
pub struct RecordSignature {
    #[allow(dead_code)]
    pub algorithm: String,
    pub public_key: String,
    pub sig: String,
}

#[derive(Debug, Clone)]
pub struct RegistryRecord {
    #[allow(dead_code)]
    pub schema: u64,
    pub name: String,
    pub version: Version,
    pub version_str: String,
    pub git: String,
    pub rev: String,
    pub entry: String,
    pub checksum: String,
    /// Alias (== canonical package name in v1) -> raw SemVer requirement.
    pub dependencies: BTreeMap<String, String>,
    #[allow(dead_code)]
    pub capabilities: Option<Vec<String>>,
    #[allow(dead_code)]
    pub provenance: BTreeMap<String, String>,
    /// Optional ML-DSA-65 signature over the record body (schema 2).
    pub signature: Option<RecordSignature>,
    /// True when a valid, verified sibling `<version>.yank` revocation record exists.
    pub yanked: bool,
    /// Optional revocation reason from the verified sibling `.yank` record.
    pub yank_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct YankRecord {
    #[allow(dead_code)]
    pub schema: u64,
    #[allow(dead_code)]
    pub kind: String,
    #[allow(dead_code)]
    pub name: String,
    #[allow(dead_code)]
    pub version: Version,
    #[allow(dead_code)]
    pub version_str: String,
    pub record_sha256: String,
    pub reason: Option<String>,
    #[allow(dead_code)]
    pub yanked_at: Option<String>,
    pub signature: RecordSignature,
}

/// Computes `sha256:<hex>` over the LF-normalized contents of a record file.
pub fn record_file_sha256(text: &str) -> String {
    if text.contains("\r\n") {
        let normalized = text.replace("\r\n", "\n");
        format!("sha256:{}", sha256_hex(normalized.as_bytes()))
    } else {
        format!("sha256:{}", sha256_hex(text.as_bytes()))
    }
}

/// The exact bytes signed by a registry record: everything before the line
/// containing only `[signature]`.
pub fn signing_payload(record_text: &str) -> Option<&str> {
    let mut offset = 0usize;
    for line in record_text.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']).trim() == "[signature]" {
            return Some(&record_text[..offset]);
        }
        offset += line.len();
    }
    None
}

impl RegistryRecord {
    pub fn cache_dir(&self, project_dir: &Path) -> PathBuf {
        project_dir
            .join(".isr")
            .join("packages")
            .join(pkg::sanitize_dep_name(&self.name))
            .join(pkg::sanitize_dep_name(&self.version_str))
    }

    #[allow(dead_code)]
    pub fn entry_path(&self, project_dir: &Path) -> PathBuf {
        self.cache_dir(project_dir).join(&self.entry)
    }

    pub fn lock_rel_entry(&self) -> String {
        format!(
            ".isr/packages/{}/{}/{}",
            pkg::sanitize_dep_name(&self.name),
            pkg::sanitize_dep_name(&self.version_str),
            self.entry
        )
    }
}

fn parse_record_core(path: &Path, expected_name: &str) -> Result<RegistryRecord, String> {
    let path_str = path.to_string_lossy().to_string();
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read registry record '{}': {}", path_str, e))?;
    let mut schema: Option<u64> = None;
    let mut name: Option<String> = None;
    let mut version_str: Option<String> = None;
    let mut git: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut entry: Option<String> = None;
    let mut checksum: Option<String> = None;
    let mut dependencies: BTreeMap<String, String> = BTreeMap::new();
    let mut capabilities: Option<Vec<String>> = None;
    let mut provenance: BTreeMap<String, String> = BTreeMap::new();
    let mut sig_algorithm: Option<String> = None;
    let mut sig_public_key: Option<String> = None;
    let mut sig_value: Option<String> = None;
    let mut section = String::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            if sec != "dependencies" && sec != "provenance" && sec != "signature" {
                return Err(format!(
                    "{}:{}: unknown section '[{}]' in registry record",
                    path_str, line_no, sec
                ));
            }
            section = sec.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "{}:{}: expected key = value in registry record",
                path_str, line_no
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if section == "provenance" {
            let value = parse_quoted(val).ok_or_else(|| {
                format!(
                    "{}:{}: provenance field '{}' must be a quoted string",
                    path_str, line_no, key
                )
            })?;
            if provenance.insert(key.to_string(), value).is_some() {
                return Err(format!(
                    "{}:{}: duplicate provenance field '{}'",
                    path_str, line_no, key
                ));
            }
            continue;
        }
        if section == "dependencies" {
            if !is_valid_package_name(key) {
                return Err(format!(
                    "{}:{}: invalid dependency package name '{}'",
                    path_str, line_no, key
                ));
            }
            let req = parse_quoted(val).ok_or_else(|| {
                format!(
                    "{}:{}: dependency requirement for '{}' must be a quoted string",
                    path_str, line_no, key
                )
            })?;
            req.parse::<VersionReq>().map_err(|e| {
                format!(
                    "{}:{}: invalid requirement '{}' for dependency '{}': {}",
                    path_str, line_no, req, key, e
                )
            })?;
            if dependencies.insert(key.to_string(), req).is_some() {
                return Err(format!(
                    "{}:{}: duplicate dependency '{}' in registry record",
                    path_str, line_no, key
                ));
            }
            continue;
        }
        if section == "signature" {
            let value = parse_quoted(val).ok_or_else(|| {
                format!(
                    "{}:{}: signature field '{}' must be a quoted string",
                    path_str, line_no, key
                )
            })?;
            let slot = match key {
                "algorithm" => &mut sig_algorithm,
                "public_key" => &mut sig_public_key,
                "sig" => &mut sig_value,
                other => {
                    return Err(format!(
                        "{}:{}: unknown field '{}' in [signature]",
                        path_str, line_no, other
                    ));
                }
            };
            if slot.replace(value).is_some() {
                return Err(format!(
                    "{}:{}: duplicate signature field '{}'",
                    path_str, line_no, key
                ));
            }
            continue;
        }
        match key {
            "schema" => {
                schema = Some(val.parse::<u64>().map_err(|_| {
                    format!("{}:{}: invalid schema number '{}'", path_str, line_no, val)
                })?);
            }
            "name" => {
                name = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: name must be a quoted string", path_str, line_no)
                })?);
            }
            "version" => {
                version_str = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: version must be a quoted string", path_str, line_no)
                })?);
            }
            "git" => {
                git = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: git must be a quoted string", path_str, line_no)
                })?);
            }
            "rev" => {
                rev = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: rev must be a quoted string", path_str, line_no)
                })?);
            }
            "entry" => {
                entry = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: entry must be a quoted string", path_str, line_no)
                })?);
            }
            "checksum" => {
                checksum = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: checksum must be a quoted string", path_str, line_no)
                })?);
            }
            "capabilities" => {
                let inner = val.trim();
                if !inner.starts_with('[') || !inner.ends_with(']') {
                    return Err(format!(
                        "{}:{}: capabilities must be an array of quoted strings",
                        path_str, line_no
                    ));
                }
                let list = inner[1..inner.len() - 1].trim();
                let mut caps = Vec::new();
                if !list.is_empty() {
                    for part in list.split(',') {
                        let s = parse_quoted(part.trim()).ok_or_else(|| {
                            format!(
                                "{}:{}: capability entry must be a quoted string",
                                path_str, line_no
                            )
                        })?;
                        caps.push(s);
                    }
                }
                capabilities = Some(caps);
            }
            "yanked" => {
                let yanked = parse_bool(val).ok_or_else(|| {
                    format!("{}:{}: yanked must be true or false", path_str, line_no)
                })?;
                if yanked {
                    return Err(format!(
                        "{}:{}: package '{}' is yanked and cannot be selected for new resolution",
                        path_str, line_no, expected_name
                    ));
                }
            }
            other => {
                return Err(format!(
                    "{}:{}: unknown field '{}' in registry record",
                    path_str, line_no, other
                ));
            }
        }
    }

    let schema = match schema {
        Some(s @ (1 | 2)) => s,
        Some(other) => {
            return Err(format!(
                "{}: unsupported registry record schema {} (expected 1 or 2)",
                path_str, other
            ));
        }
        None => {
            return Err(format!(
                "{}: registry record must declare schema = 1 or schema = 2",
                path_str
            ));
        }
    };
    let name = name.ok_or_else(|| format!("{}: missing name", path_str))?;
    if name != expected_name {
        return Err(format!(
            "{}: record name '{}' does not match package directory '{}'",
            path_str, name, expected_name
        ));
    }
    let version_str = version_str.ok_or_else(|| format!("{}: missing version", path_str))?;
    let version = version_str
        .parse::<Version>()
        .map_err(|e| format!("{}: invalid version '{}': {}", path_str, version_str, e))?;
    let expected_stem = version_str.as_str();
    let actual_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if actual_stem != expected_stem {
        return Err(format!(
            "{}: record version '{}' does not match filename '{}'",
            path_str, version_str, actual_stem
        ));
    }
    let git = git.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        format!("{}: missing or empty git source URL", path_str)
    })?;
    let rev = rev.ok_or_else(|| format!("{}: missing rev", path_str))?;
    if !pkg::is_full_hex_sha(&rev) {
        return Err(format!(
            "{}: rev must be a full 40-hex commit SHA",
            path_str
        ));
    }
    let rev = rev.to_ascii_lowercase();
    let entry = entry.ok_or_else(|| format!("{}: missing entry", path_str))?;
    if !valid_relative_entry(&entry) {
        return Err(format!(
            "{}: entry '{}' must be a safe package-relative path",
            path_str, entry
        ));
    }
    let checksum = checksum.ok_or_else(|| format!("{}: missing checksum", path_str))?;
    if !pkg::is_valid_sha256_checksum(&checksum) {
        return Err(format!(
            "{}: checksum '{}' must be sha256:<64 hex>",
            path_str, checksum
        ));
    }
    if !is_valid_package_name(&name) {
        return Err(format!("{}: invalid package name '{}'", path_str, name));
    }

    const MLDSA65_PK_HEX_LEN: usize = 1952 * 2;
    const MLDSA65_SIG_HEX_LEN: usize = 3309 * 2;
    let has_sig_fields =
        sig_algorithm.is_some() || sig_public_key.is_some() || sig_value.is_some();
    let signature = if schema == 2 {
        let algorithm =
            sig_algorithm.ok_or_else(|| format!("{}: schema 2 record is missing [signature].algorithm", path_str))?;
        if algorithm != "ML-DSA-65" {
            return Err(format!(
                "{}: unsupported signature algorithm '{}' (expected ML-DSA-65)",
                path_str, algorithm
            ));
        }
        let public_key = sig_public_key
            .ok_or_else(|| format!("{}: schema 2 record is missing [signature].public_key", path_str))?;
        if public_key.len() != MLDSA65_PK_HEX_LEN
            || !public_key.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(format!(
                "{}: [signature].public_key must be {} lowercase hex characters",
                path_str, MLDSA65_PK_HEX_LEN
            ));
        }
        let sig = sig_value
            .ok_or_else(|| format!("{}: schema 2 record is missing [signature].sig", path_str))?;
        if sig.len() != MLDSA65_SIG_HEX_LEN || !sig.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "{}: [signature].sig must be {} lowercase hex characters",
                path_str, MLDSA65_SIG_HEX_LEN
            ));
        }
        Some(RecordSignature {
            algorithm,
            public_key: public_key.to_ascii_lowercase(),
            sig: sig.to_ascii_lowercase(),
        })
    } else {
        if has_sig_fields {
            return Err(format!(
                "{}: a [signature] section requires schema = 2",
                path_str
            ));
        }
        None
    };

    Ok(RegistryRecord {
        schema,
        name,
        version,
        version_str,
        git,
        rev,
        entry,
        checksum,
        dependencies,
        capabilities,
        provenance,
        signature,
        yanked: false,
        yank_reason: None,
    })
}

fn parse_record(path: &Path, expected_name: &str) -> Result<RegistryRecord, String> {
    let mut record = parse_record_core(path, expected_name)?;
    let yank_path = path.with_extension("yank");
    if yank_path.is_file() {
        if let Ok(yank) = verify_yank_against_record(&yank_path, path, expected_name) {
            record.yanked = true;
            record.yank_reason = yank.reason;
        }
    }
    Ok(record)
}

/// Parses and structurally validates a `packages/<name>/<version>.yank` file.
pub fn parse_yank_record(
    path: &Path,
    expected_name: &str,
    expected_version: &str,
) -> Result<YankRecord, String> {
    let path_str = path.to_string_lossy().to_string();
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read yank record '{}': {}", path_str, e))?;
    let mut schema: Option<u64> = None;
    let mut kind: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version_str: Option<String> = None;
    let mut record_sha256: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut yanked_at: Option<String> = None;
    let mut sig_algorithm: Option<String> = None;
    let mut sig_public_key: Option<String> = None;
    let mut sig_value: Option<String> = None;
    let mut section = String::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            if sec != "signature" {
                return Err(format!(
                    "{}:{}: unknown section '[{}]' in yank record",
                    path_str, line_no, sec
                ));
            }
            section = sec.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "{}:{}: expected key = value in yank record",
                path_str, line_no
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if section == "signature" {
            let value = parse_quoted(val).ok_or_else(|| {
                format!(
                    "{}:{}: signature field '{}' must be a quoted string",
                    path_str, line_no, key
                )
            })?;
            let slot = match key {
                "algorithm" => &mut sig_algorithm,
                "public_key" => &mut sig_public_key,
                "sig" => &mut sig_value,
                other => {
                    return Err(format!(
                        "{}:{}: unknown field '{}' in [signature]",
                        path_str, line_no, other
                    ));
                }
            };
            if slot.replace(value).is_some() {
                return Err(format!(
                    "{}:{}: duplicate signature field '{}'",
                    path_str, line_no, key
                ));
            }
            continue;
        }
        match key {
            "schema" => {
                schema = Some(val.parse::<u64>().map_err(|_| {
                    format!("{}:{}: invalid schema number '{}'", path_str, line_no, val)
                })?);
            }
            "kind" => {
                kind = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: kind must be a quoted string", path_str, line_no)
                })?);
            }
            "name" => {
                name = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: name must be a quoted string", path_str, line_no)
                })?);
            }
            "version" => {
                version_str = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: version must be a quoted string", path_str, line_no)
                })?);
            }
            "record_sha256" => {
                record_sha256 = Some(parse_quoted(val).ok_or_else(|| {
                    format!(
                        "{}:{}: record_sha256 must be a quoted string",
                        path_str, line_no
                    )
                })?);
            }
            "reason" => {
                reason = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: reason must be a quoted string", path_str, line_no)
                })?);
            }
            "yanked_at" => {
                yanked_at = Some(parse_quoted(val).ok_or_else(|| {
                    format!("{}:{}: yanked_at must be a quoted string", path_str, line_no)
                })?);
            }
            other => {
                return Err(format!(
                    "{}:{}: unknown field '{}' in yank record",
                    path_str, line_no, other
                ));
            }
        }
    }

    let schema = match schema {
        Some(1) => 1,
        Some(other) => {
            return Err(format!(
                "{}: unsupported yank record schema {} (expected 1)",
                path_str, other
            ));
        }
        None => {
            return Err(format!(
                "{}: yank record must declare schema = 1",
                path_str
            ));
        }
    };
    let kind = kind.ok_or_else(|| format!("{}: missing kind", path_str))?;
    if kind != "yank" {
        return Err(format!(
            "{}: yank record kind '{}' must be \"yank\"",
            path_str, kind
        ));
    }
    let name = name.ok_or_else(|| format!("{}: missing name", path_str))?;
    if name != expected_name {
        return Err(format!(
            "{}: yank record name '{}' does not match package directory '{}'",
            path_str, name, expected_name
        ));
    }
    if !is_valid_package_name(&name) {
        return Err(format!("{}: invalid package name '{}'", path_str, name));
    }
    let version_str = version_str.ok_or_else(|| format!("{}: missing version", path_str))?;
    let version = version_str
        .parse::<Version>()
        .map_err(|e| format!("{}: invalid version '{}': {}", path_str, version_str, e))?;
    if version_str != expected_version {
        return Err(format!(
            "{}: yank record version '{}' does not match expected version '{}'",
            path_str, version_str, expected_version
        ));
    }
    let actual_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if actual_stem != version_str {
        return Err(format!(
            "{}: yank record version '{}' does not match filename '{}'",
            path_str, version_str, actual_stem
        ));
    }
    let record_sha256 =
        record_sha256.ok_or_else(|| format!("{}: missing record_sha256", path_str))?;
    if !pkg::is_valid_sha256_checksum(&record_sha256) {
        return Err(format!(
            "{}: record_sha256 '{}' must be sha256:<64 hex>",
            path_str, record_sha256
        ));
    }

    const MLDSA65_PK_HEX_LEN: usize = 1952 * 2;
    const MLDSA65_SIG_HEX_LEN: usize = 3309 * 2;
    let algorithm = sig_algorithm
        .ok_or_else(|| format!("{}: yank record is missing [signature].algorithm", path_str))?;
    if algorithm != "ML-DSA-65" {
        return Err(format!(
            "{}: unsupported signature algorithm '{}' (expected ML-DSA-65)",
            path_str, algorithm
        ));
    }
    let public_key = sig_public_key
        .ok_or_else(|| format!("{}: yank record is missing [signature].public_key", path_str))?;
    if public_key.len() != MLDSA65_PK_HEX_LEN
        || !public_key.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(format!(
            "{}: [signature].public_key must be {} lowercase hex characters",
            path_str, MLDSA65_PK_HEX_LEN
        ));
    }
    let sig = sig_value
        .ok_or_else(|| format!("{}: yank record is missing [signature].sig", path_str))?;
    if sig.len() != MLDSA65_SIG_HEX_LEN || !sig.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "{}: [signature].sig must be {} lowercase hex characters",
            path_str, MLDSA65_SIG_HEX_LEN
        ));
    }

    Ok(YankRecord {
        schema,
        kind,
        name,
        version,
        version_str,
        record_sha256: record_sha256.to_ascii_lowercase(),
        reason,
        yanked_at,
        signature: RecordSignature {
            algorithm,
            public_key: public_key.to_ascii_lowercase(),
            sig: sig.to_ascii_lowercase(),
        },
    })
}

/// Verifies a `.yank` revocation record against its sibling `<version>.toml`:
/// matching schema/name/version, matching LF-normalized `record_sha256`,
/// matching publisher ML-DSA-65 public key (original record must be schema >= 2),
/// and a valid ML-DSA-65 signature over the yank body.
pub fn verify_yank_against_record(
    yank_path: &Path,
    record_path: &Path,
    expected_name: &str,
) -> Result<YankRecord, String> {
    let expected_version = record_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let record_text = fs::read_to_string(record_path).map_err(|e| {
        format!(
            "{}: missing or unreadable target record '{}': {}",
            yank_path.display(),
            record_path.display(),
            e
        )
    })?;
    let orig = parse_record_core(record_path, expected_name)?;
    let orig_sig = orig.signature.as_ref().ok_or_else(|| {
        format!(
            "{}: target record '{}' is unsigned (schema 1); signed yank requires schema >= 2",
            yank_path.display(),
            record_path.display()
        )
    })?;
    let yank = parse_yank_record(yank_path, expected_name, expected_version)?;
    let actual_sha = record_file_sha256(&record_text);
    if yank.record_sha256 != actual_sha {
        return Err(format!(
            "{}: record_sha256 mismatch: yank pins {} but '{}' hashes to {}",
            yank_path.display(),
            yank.record_sha256,
            record_path.display(),
            actual_sha
        ));
    }
    if yank.signature.public_key != orig_sig.public_key {
        return Err(format!(
            "{}: yank signer public_key does not match original publisher public_key in '{}'",
            yank_path.display(),
            record_path.display()
        ));
    }
    let yank_text = fs::read_to_string(yank_path)
        .map_err(|e| format!("failed to read yank record '{}': {}", yank_path.display(), e))?;
    let Some(payload) = signing_payload(&yank_text) else {
        return Err(format!(
            "{}: missing [signature] section boundary",
            yank_path.display()
        ));
    };
    let normalized;
    let payload = if payload.contains("\r\n") {
        normalized = payload.replace("\r\n", "\n");
        normalized.as_str()
    } else {
        payload
    };
    let pk = crate::publish::hex_decode(&yank.signature.public_key)
        .map_err(|e| format!("{}: invalid public_key: {}", yank_path.display(), e))?;
    let sig_bytes = crate::publish::hex_decode(&yank.signature.sig)
        .map_err(|e| format!("{}: invalid sig: {}", yank_path.display(), e))?;
    match crate::mldsa_host::verify(&pk, payload.as_bytes(), &sig_bytes) {
        Ok(true) => Ok(yank),
        Ok(false) => Err(format!(
            "{}: ML-DSA-65 signature does not match the yank record body",
            yank_path.display()
        )),
        Err(e) => Err(format!("{}: {}", yank_path.display(), e)),
    }
}

/// Loads and validates one registry record file. `expected_name` is the
/// package directory name.
pub fn load_record(path: &Path, expected_name: &str) -> Result<RegistryRecord, String> {
    parse_record(path, expected_name)
}

/// Loads one registry record without verifying a sibling `.yank` file.
pub fn load_record_unsigned_yank(
    path: &Path,
    expected_name: &str,
) -> Result<RegistryRecord, String> {
    parse_record_core(path, expected_name)
}

#[derive(Debug, Clone)]
pub struct RegistryIndex {
    pub url: String,
    pub root: PathBuf,
}

fn registry_cache_dir(project_dir: &Path, url: &str) -> PathBuf {
    let mut tag = String::new();
    for ch in url.chars() {
        if ch.is_ascii_alphanumeric() {
            tag.push(ch.to_ascii_lowercase());
        } else {
            tag.push('_');
        }
        if tag.len() >= 28 {
            break;
        }
    }
    let digest = sha256_hex(url.as_bytes());
    project_dir
        .join(".isr")
        .join("registries")
        .join(format!("{}-{}", tag.trim_matches('_'), &digest[..12]))
}

/// Resolves the effective registry URL from an explicit dependency override,
/// `ISURUS_REGISTRY`, `ISURUS_REGISTRY_MIRROR`, or the built-in central registry default.
pub fn effective_registry_url(explicit: Option<&str>) -> String {
    let env_registry = std::env::var("ISURUS_REGISTRY").ok();
    let env_mirror = std::env::var("ISURUS_REGISTRY_MIRROR").ok();
    let mirrors = BTreeMap::new();
    crate::workspace::effective_registry_url_with_mirrors(
        explicit,
        env_registry.as_deref(),
        env_mirror.as_deref(),
        &mirrors,
    )
}

fn local_registry_path(base_dir: &Path, url: &str) -> Option<PathBuf> {
    if url.contains("://") {
        return None;
    }
    let p = Path::new(url);
    if p.is_absolute() {
        return p.is_dir().then(|| p.to_path_buf());
    }
    let candidate = base_dir.join(p);
    if candidate.is_dir() {
        return Some(candidate);
    }
    if p.is_dir() {
        return Some(p.to_path_buf());
    }
    None
}

impl RegistryIndex {
    /// Opens (and for Git-backed registries, clones or refreshes) the index.
    /// Refreshing a cached Git index is best-effort so offline commands can use
    /// the already fetched index snapshot.
    pub fn open(
        project_dir: &Path,
        base_dir: &Path,
        url: &str,
    ) -> Result<Self, String> {
        if let Some(local) = local_registry_path(base_dir, url) {
            return Ok(Self {
                url: url.to_string(),
                root: local,
            });
        }
        let root = registry_cache_dir(project_dir, url);
        if root.join(".git").exists() {
            if let Ok(_) = pkg::run_git_in(&root, &["fetch", "--quiet", "origin"]) {
                let _ = pkg::run_git_in(&root, &["reset", "--quiet", "--hard", "FETCH_HEAD"]);
            }
            return Ok(Self {
                url: url.to_string(),
                root,
            });
        }
        if root.exists() {
            let _ = fs::remove_dir_all(&root);
        }
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create registry cache '{}': {}", parent.display(), e))?;
        }
        let root_str = root.to_string_lossy().to_string();
        pkg::run_git(&["clone", "--quiet", "--", url, &root_str]).map_err(|e| {
            let _ = fs::remove_dir_all(&root);
            format!("failed to clone registry index '{}': {}", url, e)
        })?;
        Ok(Self {
            url: url.to_string(),
            root,
        })
    }

    /// Opens a local or already-cached registry index without network I/O.
    pub fn open_cached(project_dir: &Path, base_dir: &Path, url: &str) -> Option<Self> {
        if let Some(local) = local_registry_path(base_dir, url) {
            return Some(Self {
                url: url.to_string(),
                root: local,
            });
        }
        let root = registry_cache_dir(project_dir, url);
        if root.is_dir() {
            return Some(Self {
                url: url.to_string(),
                root,
            });
        }
        None
    }

    pub fn list_versions(&self, name: &str) -> Result<Vec<RegistryRecord>, String> {
        if !is_valid_package_name(name) {
            return Err(format!("invalid package name '{}'", name));
        }
        let dir = self.root.join("packages").join(name);
        if !dir.is_dir() {
            return Err(format!(
                "package '{}' not found in registry '{}'",
                name, self.url
            ));
        }
        let rd = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read registry package '{}': {}", dir.display(), e))?;
        let mut records = Vec::new();
        let mut paths: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension().and_then(|s| s.to_str()) == Some("toml")
            })
            .collect();
        paths.sort();
        for path in paths {
            records.push(parse_record(&path, name)?);
        }
        if records.is_empty() {
            return Err(format!(
                "package '{}' has no published versions in registry '{}'",
                name, self.url
            ));
        }
        records.sort_by(|a, b| b.version.cmp(&a.version).then_with(|| a.version_str.cmp(&b.version_str)));
        Ok(records)
    }
}

fn validate_package_manifest(
    record: &RegistryRecord,
    entry_path: &Path,
) -> Result<(), String> {
    let cache_dir = entry_path
        .ancestors()
        .nth(record.entry.matches('/').count() + 1)
        .unwrap_or(entry_path)
        .to_path_buf();
    let manifest_path = cache_dir.join("isurus.toml");
    let manifest = Manifest::load(&manifest_path).map_err(|d| {
        format!(
            "registry package '{}' {} has an invalid isurus.toml: {}",
            record.name, record.version_str, d.message
        )
    })?;
    if manifest.name != record.name {
        return Err(format!(
            "registry package manifest name '{}' does not match record name '{}'",
            manifest.name, record.name
        ));
    }
    if manifest.version != record.version_str {
        return Err(format!(
            "registry package '{}' manifest version '{}' does not match record version '{}'",
            record.name, manifest.version, record.version_str
        ));
    }
    // A registry package may expose a library entry (`lib.isr`) that differs
    // from the manifest's executable entry; both live in the same verified
    // checkout and the record entry is already constrained to a safe relative
    // path, so only the identity fields below must match exactly.
    if manifest.dependencies.len() != record.dependencies.len() {
        return Err(format!(
            "registry package '{}' manifest dependencies do not match registry record",
            record.name
        ));
    }
    for (alias, spec) in &manifest.dependencies {
        let Some(req) = record.dependencies.get(alias) else {
            return Err(format!(
                "registry package '{}' manifest dependency '{}' is missing from registry record",
                record.name, alias
            ));
        };
        match spec {
            DependencySpec::Registry { requirement, .. } if requirement == req => {}
            DependencySpec::Registry { requirement, .. } => {
                return Err(format!(
                    "registry package '{}' dependency '{}' requirement '{}' does not match registry record '{}'",
                    record.name, alias, requirement, req
                ));
            }
            _ => {
                return Err(format!(
                    "registry package '{}' dependency '{}' must be a registry dependency in v1",
                    record.name, alias
                ));
            }
        }
    }
    Ok(())
}

/// Fetches/verifies the package source into the project-local cache and returns
/// the verified entry `.isr` path.
pub fn ensure_package_source(
    project_dir: &Path,
    record: &RegistryRecord,
) -> Result<PathBuf, Diagnostic> {
    let cache_dir = record.cache_dir(project_dir);
    let cache_str = cache_dir.to_string_lossy().to_string();
    let mut last_err: Option<String> = None;
    for attempt in 0..2 {
        if let Err(e) = pkg::ensure_git_checkout(&cache_dir, &record.git, &record.rev) {
            return Err(Diagnostic::new(
                "E240_PKG_FETCH_FAILED",
                "isurus.toml",
                1,
                1,
                format!(
                    "failed to fetch registry package '{}' {} from '{}' at {}: {}",
                    record.name, record.version_str, record.git, record.rev, e
                ),
            )
            .with_patch("check network access and the registry record source URL, then re-run `isurus lock`"));
        }
        let symlink_check = pkg::tree_has_symlink(&cache_dir);
        let actual = pkg::checksum_git_checkout(&cache_dir);
        match (symlink_check, actual) {
            (Ok(true), _) => {
                last_err = Some(format!(
                    "registry package '{}' {} contains a symlink, which is not allowed",
                    record.name, record.version_str
                ));
            }
            (Ok(false), Ok(actual)) if actual == record.checksum => {
                let entry = cache_dir.join(&record.entry);
                if !entry.is_file() {
                    return Err(Diagnostic::new(
                        "E240_PKG_FETCH_FAILED",
                        &cache_str,
                        0,
                        0,
                        format!(
                            "registry package '{}' {} entry '{}' not found in verified checkout",
                            record.name, record.version_str, record.entry
                        ),
                    ));
                }
                if let Err(e) = validate_package_manifest(record, &entry) {
                    return Err(Diagnostic::new(
                        "E240_PKG_FETCH_FAILED",
                        &cache_str,
                        0,
                        0,
                        e,
                    ));
                }
                return Ok(entry);
            }
            (Ok(false), Ok(actual)) => {
                last_err = Some(format!(
                    "content checksum mismatch for registry package '{}' {}: expected {}, got {}",
                    record.name, record.version_str, record.checksum, actual
                ));
            }
            (Err(d), _) => {
                last_err = Some(d.message);
            }
            (_, Err(d)) => {
                last_err = Some(d.message);
            }
        }
        // The cached checkout may be stale/tampered. On the first attempt remove
        // it and retry a clean fetch; on the second attempt fail hard.
        if attempt == 0 {
            let _ = fs::remove_dir_all(&cache_dir);
        }
    }
    let detail = last_err.unwrap_or_else(|| "verification failed".to_string());
    let is_checksum = detail.contains("checksum mismatch");
    Err(Diagnostic::new(
        if is_checksum {
            "E249_PKG_CHECKSUM_MISMATCH"
        } else {
            "E240_PKG_FETCH_FAILED"
        },
        &cache_str,
        0,
        0,
        detail,
    )
    .with_patch("verify the registry record source/rev/checksum; do not accept an unverified package tree"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_record_text() -> String {
        let checksum = format!("sha256:{}", "a".repeat(64));
        let pk = "b".repeat(1952 * 2);
        let sig = "c".repeat(3309 * 2);
        format!(
            "schema = 2\nname = \"demo\"\nversion = \"0.1.0\"\ngit = \"https://example.com/demo.git\"\nrev = \"{}\"\nentry = \"src/main.isr\"\nchecksum = \"{}\"\n\n[dependencies]\n\n[signature]\nalgorithm = \"ML-DSA-65\"\npublic_key = \"{}\"\nsig = \"{}\"\n",
            "0".repeat(40),
            checksum,
            pk,
            sig
        )
    }

    #[test]
    fn test_signed_record_parses_and_payload_splits() {
        let dir = std::env::temp_dir().join(format!("isurus_registry_parse_{}", std::process::id()));
        let pkg_dir = dir.join("packages").join("demo");
        fs::create_dir_all(&pkg_dir).unwrap();
        let path = pkg_dir.join("0.1.0.toml");
        let text = signed_record_text();
        fs::write(&path, &text).unwrap();
        let record = load_record(&path, "demo").expect("signed record parses");
        assert_eq!(record.schema, 2);
        assert!(record.signature.is_some());
        let payload = signing_payload(&text).expect("payload");
        assert!(payload.ends_with("[dependencies]\n\n"));
        assert!(!payload.contains("[signature]"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_signature_requires_schema_two() {
        let dir = std::env::temp_dir().join(format!("isurus_registry_parse2_{}", std::process::id()));
        let pkg_dir = dir.join("packages").join("demo");
        fs::create_dir_all(&pkg_dir).unwrap();
        let path = pkg_dir.join("0.1.0.toml");
        let text = signed_record_text().replace("schema = 2", "schema = 1");
        fs::write(&path, &text).unwrap();
        let err = load_record(&path, "demo").unwrap_err();
        assert!(err.contains("requires schema = 2"), "{}", err);
        let _ = fs::remove_dir_all(&dir);
    }
}
