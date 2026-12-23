//! `isurus publish`: build an immutable registry record and sign it with
//! ML-DSA-65, plus the signing-key file format shared with `isurus keygen`.

use crate::manifest::{DependencySpec, Manifest};
use crate::mldsa_host;
use crate::pkg;
use crate::registry;
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const SIGNATURE_ALGORITHM: &str = "ML-DSA-65";

#[derive(Debug, Clone)]
pub struct SigningKey {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PublishInput {
    pub name: String,
    pub version: String,
    pub git: String,
    pub rev: String,
    pub entry: String,
    pub checksum: String,
    pub dependencies: BTreeMap<String, String>,
    pub capabilities: Option<Vec<String>>,
    pub provenance: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone)]
pub struct YankInput {
    pub name: String,
    pub version: String,
    pub record_sha256: String,
    pub reason: Option<String>,
    pub yanked_at: Option<String>,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("hex string has an odd number of digits".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit '{}'", bytes[i] as char))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit '{}'", bytes[i + 1] as char))?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

/// Default signing key: `~/.isr/keys/mldsa65.key`.
pub fn default_key_path() -> Result<PathBuf, String> {
    Ok(mldsa_host::isurus_root()?.join("keys").join("mldsa65.key"))
}

pub fn write_key(path: &Path, key: &SigningKey) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {}", parent.display(), e))?;
    }
    // Refuse to silently replace an existing identity.
    if path.exists() {
        return Err(format!(
            "signing key '{}' already exists; pass --force to replace it",
            path.display()
        ));
    }
    let text = format!(
        "# Isurus package signing key (ML-DSA-65). Keep the private key secret.\nalgorithm = \"{}\"\npublic_key = \"{}\"\nprivate_key = \"{}\"\n",
        SIGNATURE_ALGORITHM,
        hex_encode(&key.public_key),
        hex_encode(&key.secret_key)
    );
    fs::write(path, text).map_err(|e| format!("failed to write '{}': {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_key(path: &Path) -> Result<SigningKey, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read signing key '{}': {}", path.display(), e))?;
    let mut algorithm: Option<String> = None;
    let mut public_key: Option<String> = None;
    let mut private_key: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .unwrap_or(v)
            .to_string();
        match k.trim() {
            "algorithm" => algorithm = Some(v),
            "public_key" => public_key = Some(v),
            "private_key" => private_key = Some(v),
            _ => {}
        }
    }
    if let Some(a) = algorithm {
        if a != SIGNATURE_ALGORITHM {
            return Err(format!(
                "signing key '{}' uses '{}', expected '{}'",
                path.display(),
                a,
                SIGNATURE_ALGORITHM
            ));
        }
    }
    let secret_key = hex_decode(
        &private_key.ok_or_else(|| format!("signing key '{}' is missing private_key", path.display()))?,
    )
    .map_err(|e| format!("invalid private_key in '{}': {}", path.display(), e))?;
    let public_key = match public_key {
        Some(pk) => hex_decode(&pk)
            .map_err(|e| format!("invalid public_key in '{}': {}", path.display(), e))?,
        None => mldsa_host::pk_from_sk(&secret_key)?,
    };
    if public_key.len() != mldsa_host::MLDSA65_PUBLIC_KEY_BYTES
        || secret_key.len() != mldsa_host::MLDSA65_SECRET_KEY_BYTES
    {
        return Err(format!(
            "signing key '{}' has the wrong length for ML-DSA-65",
            path.display()
        ));
    }
    Ok(SigningKey {
        public_key,
        secret_key,
    })
}

fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Renders the unsigned record body. The returned text always ends with the
/// dependency table followed by one blank line, so `[signature]` can be
/// appended after signing.
pub fn render_body(input: &PublishInput) -> String {
    let mut out = String::new();
    out.push_str("schema = 2\n");
    out.push_str(&format!("name = \"{}\"\n", toml_escape(&input.name)));
    out.push_str(&format!("version = \"{}\"\n", toml_escape(&input.version)));
    out.push_str(&format!("git = \"{}\"\n", toml_escape(&input.git)));
    out.push_str(&format!("rev = \"{}\"\n", toml_escape(&input.rev)));
    out.push_str(&format!("entry = \"{}\"\n", toml_escape(&input.entry)));
    out.push_str(&format!("checksum = \"{}\"\n", toml_escape(&input.checksum)));
    if let Some(caps) = &input.capabilities {
        let mut sorted = caps.clone();
        sorted.sort();
        sorted.dedup();
        let formatted: Vec<String> = sorted
            .iter()
            .map(|c| format!("\"{}\"", toml_escape(c)))
            .collect();
        out.push_str(&format!("capabilities = [{}]\n", formatted.join(", ")));
    }
    out.push_str("\n[dependencies]\n");
    for (name, req) in &input.dependencies {
        out.push_str(&format!("{} = \"{}\"\n", name, toml_escape(req)));
    }
    if let Some(prov) = &input.provenance {
        if !prov.is_empty() {
            out.push_str("\n[provenance]\n");
            for (k, v) in prov {
                out.push_str(&format!("{} = \"{}\"\n", k, toml_escape(v)));
            }
        }
    }
    out.push('\n');
    out
}

pub fn render_signature(public_key: &[u8], signature: &[u8]) -> String {
    format!(
        "[signature]\nalgorithm = \"{}\"\npublic_key = \"{}\"\nsig = \"{}\"\n",
        SIGNATURE_ALGORITHM,
        hex_encode(public_key),
        hex_encode(signature)
    )
}

/// Builds a signed record. Returns `(record_text, signature)`.
pub fn build_signed_record(
    input: &PublishInput,
    key: &SigningKey,
) -> Result<(String, Vec<u8>), String> {
    let body = render_body(input);
    let signature = mldsa_host::sign(&key.secret_key, body.as_bytes())?;
    if !mldsa_host::verify(&key.public_key, body.as_bytes(), &signature)? {
        return Err("internal error: freshly created ML-DSA-65 signature did not verify".to_string());
    }
    let record = format!("{}{}", body, render_signature(&key.public_key, &signature));
    Ok((record, signature))
}

/// Renders the canonical LF-terminated unsigned yank record body ending with a
/// blank line so `[signature]` can be appended after signing.
pub fn render_yank_body(input: &YankInput) -> String {
    let mut out = String::new();
    out.push_str("schema = 1\n");
    out.push_str("kind = \"yank\"\n");
    out.push_str(&format!("name = \"{}\"\n", toml_escape(&input.name)));
    out.push_str(&format!("version = \"{}\"\n", toml_escape(&input.version)));
    out.push_str(&format!(
        "record_sha256 = \"{}\"\n",
        toml_escape(&input.record_sha256)
    ));
    if let Some(reason) = &input.reason {
        out.push_str(&format!("reason = \"{}\"\n", toml_escape(reason)));
    }
    if let Some(yanked_at) = &input.yanked_at {
        out.push_str(&format!("yanked_at = \"{}\"\n", toml_escape(yanked_at)));
    }
    out.push('\n');
    out
}

/// Builds a signed `.yank` revocation record. Returns `(record_text, signature)`.
pub fn build_signed_yank_record(
    input: &YankInput,
    key: &SigningKey,
) -> Result<(String, Vec<u8>), String> {
    let body = render_yank_body(input);
    let signature = mldsa_host::sign(&key.secret_key, body.as_bytes())?;
    if !mldsa_host::verify(&key.public_key, body.as_bytes(), &signature)? {
        return Err(
            "internal error: freshly created ML-DSA-65 yank signature did not verify".to_string(),
        );
    }
    let record = format!("{}{}", body, render_signature(&key.public_key, &signature));
    Ok((record, signature))
}

/// Validates that `packages/<name>/<version>.toml` exists, is schema >= 2, and
/// was signed by `signer_public_key`. Returns the LF-normalized `record_sha256`.
pub fn verify_yank_target_and_hash(
    registry_root: &Path,
    name: &str,
    version: &str,
    signer_public_key: &[u8],
) -> Result<String, String> {
    let rec_path = registry_root
        .join("packages")
        .join(name)
        .join(format!("{}.toml", version));
    let rec_text = fs::read_to_string(&rec_path).map_err(|e| {
        format!(
            "registry record '{}' not found or unreadable: {}",
            rec_path.display(),
            e
        )
    })?;
    let record = registry::load_record_unsigned_yank(&rec_path, name)?;
    let sig = record.signature.as_ref().ok_or_else(|| {
        format!(
            "registry record '{}' is unsigned (schema 1); signed yank requires schema >= 2",
            rec_path.display()
        )
    })?;
    let signer_pk_hex = hex_encode(signer_public_key);
    if sig.public_key != signer_pk_hex {
        return Err(format!(
            "signing key ({}) does not match publisher key ({}) of '{}'",
            key_fingerprint(signer_public_key),
            hex_decode(&sig.public_key)
                .map(|pk| key_fingerprint(&pk))
                .unwrap_or_else(|_| sig.public_key[..16.min(sig.public_key.len())].to_string()),
            rec_path.display()
        ));
    }
    Ok(registry::record_file_sha256(&rec_text))
}

/// Short human-readable fingerprint of an ML-DSA-65 public key.
pub fn key_fingerprint(public_key: &[u8]) -> String {
    let digest = sha256_hex(public_key);
    format!("{}…{}", &digest[..16], &digest[digest.len() - 8..])
}

/// Normalizes common Git remote forms to an anonymous-friendly HTTPS URL.
pub fn normalize_git_url(url: &str) -> String {
    let url = url.trim();
    if let Some(rest) = url.strip_prefix("git@") {
        if let Some((host, path)) = rest.split_once(':') {
            return format!("https://{}/{}", host, path.trim_start_matches('/'));
        }
    }
    if let Some(rest) = url.strip_prefix("ssh://git@") {
        return format!("https://{}", rest);
    }
    url.to_string()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self, String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus-{}-{}-{}",
            prefix,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create '{}': {}", dir.display(), e))?;
        Ok(TempDir(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Checksum of exactly what a consumer will check out: `git_url` at `rev`,
/// cloned with `core.autocrlf=false` (so committed bytes are hashed, not the
/// publisher's working-tree line endings).
pub fn committed_checksum(git_url: &str, rev: &str) -> Result<String, String> {
    let tmp = TempDir::new("publish")?;
    let checkout = tmp.path().join("tree");
    pkg::ensure_git_checkout(&checkout, git_url, rev)?;
    pkg::checksum_git_checkout(&checkout).map_err(|d| d.message)
}

/// Reads the package's Git source URL and pinned revision, requiring a clean
/// worktree at the repository root so the checksum matches the pinned commit.
pub fn git_source(dir: &Path, allow_dirty: bool) -> Result<(String, String), String> {
    let dir_str = dir.to_string_lossy().to_string();
    let toplevel = pkg::run_git_in(dir, &["rev-parse", "--show-toplevel"])
        .map_err(|e| format!("'{}' is not a Git repository: {}", dir_str, e))?;
    let canon_top = fs::canonicalize(&toplevel).unwrap_or_else(|_| PathBuf::from(&toplevel));
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if canon_top != canon_dir {
        return Err(format!(
            "package directory '{}' must be the root of its Git repository (repository root is '{}')",
            canon_dir.display(),
            canon_top.display()
        ));
    }
    if !allow_dirty {
        let status = pkg::run_git_in(dir, &["status", "--porcelain", "--untracked-files=all"])?;
        if !status.trim().is_empty() {
            return Err(format!(
                "working tree '{}' is not clean; commit or stash changes first (or pass --allow-dirty)",
                canon_dir.display()
            ));
        }
    }
    let url = pkg::run_git_in(dir, &["remote", "get-url", "origin"]).map_err(|_| {
        format!(
            "Git repository '{}' has no 'origin' remote; pass --git <url>",
            canon_dir.display()
        )
    })?;
    let rev = pkg::run_git_in(dir, &["rev-parse", "HEAD"])?;
    if !pkg::is_full_hex_sha(&rev) {
        return Err(format!("could not resolve HEAD to a commit SHA in '{}'", canon_dir.display()));
    }
    Ok((normalize_git_url(&url), rev.to_ascii_lowercase()))
}

/// Collects registry dependency requirements from a manifest.
pub fn manifest_dependencies(manifest: &Manifest) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (alias, spec) in &manifest.dependencies {
        match spec {
            DependencySpec::Registry { requirement, .. } => {
                out.insert(alias.clone(), requirement.clone());
            }
            DependencySpec::Path { .. } | DependencySpec::Git { .. } => {
                return Err(format!(
                    "dependency '{}' is not a registry dependency; published packages may only depend on registry packages in v1",
                    alias
                ));
            }
        }
    }
    Ok(out)
}

/// Writes a record into `packages/<name>/<version>.toml`, refusing to rewrite
/// an existing immutable record.
pub fn write_record(registry_root: &Path, input: &PublishInput, record: &str) -> Result<PathBuf, String> {
    let path = registry_root
        .join("packages")
        .join(&input.name)
        .join(format!("{}.toml", input.version));
    if path.exists() {
        return Err(format!(
            "registry record '{}' already exists; published records are immutable — bump the package version",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {}", parent.display(), e))?;
    }
    fs::write(&path, record)
        .map_err(|e| format!("failed to write '{}': {}", path.display(), e))?;
    Ok(path)
}

/// Writes an immutable sibling revocation record at `packages/<name>/<version>.yank`,
/// refusing to overwrite an existing `.yank` file and requiring the target `.toml` to exist.
pub fn write_yank_record(
    registry_root: &Path,
    input: &YankInput,
    record: &str,
) -> Result<PathBuf, String> {
    let dir = registry_root.join("packages").join(&input.name);
    let target = dir.join(format!("{}.toml", input.version));
    if !target.is_file() {
        return Err(format!(
            "cannot write yank record: target registry record '{}' does not exist",
            target.display()
        ));
    }
    let path = dir.join(format!("{}.yank", input.version));
    if path.exists() {
        return Err(format!(
            "yank record '{}' already exists; revocation records are immutable",
            path.display()
        ));
    }
    fs::write(&path, record)
        .map_err(|e| format!("failed to write '{}': {}", path.display(), e))?;
    Ok(path)
}

/// Verifies every signed record under `registry_root`.
/// Returns `(checked, signed, failures)`.
pub fn verify_registry(
    registry_root: &Path,
    require_signature: bool,
    check_sources: bool,
) -> Result<(usize, usize, Vec<String>), String> {
    let packages = registry_root.join("packages");
    if !packages.is_dir() {
        return Err(format!(
            "registry '{}' has no packages directory",
            registry_root.display()
        ));
    }
    let mut checked = 0usize;
    let mut signed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut package_dirs: Vec<PathBuf> = fs::read_dir(&packages)
        .map_err(|e| format!("failed to read '{}': {}", packages.display(), e))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    package_dirs.sort();
    for dir in package_dirs {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read '{}': {}", dir.display(), e))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        files.sort();
        for file in files {
            checked += 1;
            let text = match fs::read_to_string(&file) {
                Ok(t) => t,
                Err(e) => {
                    failures.push(format!("{}: {}", file.display(), e));
                    continue;
                }
            };
            let record = match registry::load_record(&file, &name) {
                Ok(r) => r,
                Err(e) => {
                    failures.push(e);
                    continue;
                }
            };
            let Some(sig) = &record.signature else {
                if require_signature {
                    failures.push(format!(
                        "{}: unsigned registry record (schema 1) is not allowed",
                        file.display()
                    ));
                }
                if check_sources {
                    check_record_source(&file, &record, &mut failures);
                }
                continue;
            };
            signed += 1;
            let Some(payload) = registry::signing_payload(&text) else {
                failures.push(format!("{}: missing [signature] section boundary", file.display()));
                continue;
            };
            // Records are signed over LF bytes; a Windows checkout may have
            // converted them to CRLF, so normalize before verifying.
            let normalized;
            let payload = if payload.contains("\r\n") {
                normalized = payload.replace("\r\n", "\n");
                normalized.as_str()
            } else {
                payload
            };
            let pk = match hex_decode(&sig.public_key) {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("{}: invalid public_key: {}", file.display(), e));
                    continue;
                }
            };
            let signature = match hex_decode(&sig.sig) {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("{}: invalid sig: {}", file.display(), e));
                    continue;
                }
            };
            match mldsa_host::verify(&pk, payload.as_bytes(), &signature) {
                Ok(true) => {}
                Ok(false) => failures.push(format!(
                    "{}: ML-DSA-65 signature does not match the record body",
                    file.display()
                )),
                Err(e) => failures.push(format!("{}: {}", file.display(), e)),
            }
            if check_sources {
                check_record_source(&file, &record, &mut failures);
            }
        }
        let mut yank_files: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read '{}': {}", dir.display(), e))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yank"))
            .collect();
        yank_files.sort();
        for yank_file in yank_files {
            checked += 1;
            let stem = yank_file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let rec_path = dir.join(format!("{}.toml", stem));
            match registry::verify_yank_against_record(&yank_file, &rec_path, &name) {
                Ok(_) => signed += 1,
                Err(e) => failures.push(e),
            }
        }
    }
    Ok((checked, signed, failures))
}

fn check_record_source(
    file: &Path,
    record: &registry::RegistryRecord,
    failures: &mut Vec<String>,
) {
    match committed_checksum(&record.git, &record.rev) {
        Ok(actual) if actual == record.checksum => {}
        Ok(actual) => failures.push(format!(
            "{}: source checksum mismatch: record pins {} but {} at {}",
            file.display(),
            record.checksum,
            actual,
            record.rev
        )),
        Err(e) => failures.push(format!(
            "{}: could not verify source '{}' at {}: {}",
            file.display(),
            record.git,
            record.rev,
            e
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_roundtrip() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let hex = hex_encode(&bytes);
        assert_eq!(hex_decode(&hex).unwrap(), bytes);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn test_render_body_is_canonical() {
        let input = PublishInput {
            name: "demo".into(),
            version: "0.1.0".into(),
            git: "https://example.com/demo.git".into(),
            rev: "0".repeat(40),
            entry: "src/main.isr".into(),
            checksum: format!("sha256:{}", "a".repeat(64)),
            dependencies: BTreeMap::from([("dep".to_string(), "^0.1.0".to_string())]),
            capabilities: None,
            provenance: None,
        };
        let body = render_body(&input);
        assert!(body.starts_with("schema = 2\n"));
        assert!(body.contains("\n[dependencies]\ndep = \"^0.1.0\"\n\n"));
        assert!(body.ends_with("\n\n"));
        let full = format!("{}{}", body, render_signature(&[1, 2], &[3, 4]));
        assert_eq!(registry::signing_payload(&full), Some(body.as_str()));
    }

    #[test]
    fn test_normalize_git_url() {
        assert_eq!(
            normalize_git_url("git@github.com:benthica/kala.git"),
            "https://github.com/benthica/kala.git"
        );
        assert_eq!(
            normalize_git_url("https://github.com/benthica/kala.git"),
            "https://github.com/benthica/kala.git"
        );
    }

    fn make_test_key() -> SigningKey {
        let (pk, sk) = mldsa_host::keygen().expect("keygen");
        SigningKey {
            public_key: pk,
            secret_key: sk,
        }
    }

    fn sample_publish_input(name: &str, version: &str) -> PublishInput {
        PublishInput {
            name: name.into(),
            version: version.into(),
            git: "https://example.com/demo.git".into(),
            rev: "0".repeat(40),
            entry: "src/main.isr".into(),
            checksum: format!("sha256:{}", "a".repeat(64)),
            dependencies: BTreeMap::new(),
            capabilities: None,
            provenance: None,
        }
    }

    #[test]
    fn test_yank_sign_verify_and_refuse_overwrite() {
        let tmp = TempDir::new("yank-ok").unwrap();
        let key = make_test_key();
        let pub_in = sample_publish_input("demo", "0.1.0");
        let (rec_text, _) = build_signed_record(&pub_in, &key).unwrap();
        let rec_path = write_record(tmp.path(), &pub_in, &rec_text).unwrap();

        let record_sha256 =
            verify_yank_target_and_hash(tmp.path(), "demo", "0.1.0", &key.public_key).unwrap();
        let yank_in = YankInput {
            name: "demo".into(),
            version: "0.1.0".into(),
            record_sha256,
            reason: Some("critical bug".into()),
            yanked_at: Some("2026-12-23T00:00:00Z".into()),
        };
        let (yank_text, _) = build_signed_yank_record(&yank_in, &key).unwrap();
        let yank_path = write_yank_record(tmp.path(), &yank_in, &yank_text).unwrap();
        assert!(yank_path.is_file());
        assert!(write_yank_record(tmp.path(), &yank_in, &yank_text).is_err());

        let (checked, signed, failures) = verify_registry(tmp.path(), true, false).unwrap();
        assert_eq!(checked, 2);
        assert_eq!(signed, 2);
        assert!(failures.is_empty(), "{:?}", failures);

        let loaded = registry::load_record(&rec_path, "demo").unwrap();
        assert!(loaded.yanked);
        assert_eq!(loaded.yank_reason.as_deref(), Some("critical bug"));
    }

    #[test]
    fn test_yank_rejects_tampered_record_sha256() {
        let tmp = TempDir::new("yank-sha").unwrap();
        let key = make_test_key();
        let pub_in = sample_publish_input("demo", "0.1.0");
        let (rec_text, _) = build_signed_record(&pub_in, &key).unwrap();
        let rec_path = write_record(tmp.path(), &pub_in, &rec_text).unwrap();

        let yank_in = YankInput {
            name: "demo".into(),
            version: "0.1.0".into(),
            record_sha256: format!("sha256:{}", "f".repeat(64)),
            reason: None,
            yanked_at: None,
        };
        let (yank_text, _) = build_signed_yank_record(&yank_in, &key).unwrap();
        write_yank_record(tmp.path(), &yank_in, &yank_text).unwrap();

        let (_, _, failures) = verify_registry(tmp.path(), true, false).unwrap();
        assert_eq!(failures.len(), 1, "{:?}", failures);
        assert!(failures[0].contains("record_sha256 mismatch"), "{}", failures[0]);

        let loaded = registry::load_record(&rec_path, "demo").unwrap();
        assert!(!loaded.yanked);
    }

    #[test]
    fn test_yank_rejects_wrong_publisher_key() {
        let tmp = TempDir::new("yank-key").unwrap();
        let pub_key = make_test_key();
        let attacker_key = make_test_key();
        let pub_in = sample_publish_input("demo", "0.1.0");
        let (rec_text, _) = build_signed_record(&pub_in, &pub_key).unwrap();
        let rec_path = write_record(tmp.path(), &pub_in, &rec_text).unwrap();

        let err =
            verify_yank_target_and_hash(tmp.path(), "demo", "0.1.0", &attacker_key.public_key)
                .unwrap_err();
        assert!(err.contains("does not match publisher key"), "{}", err);

        // Even if written directly with attacker's valid signature over the right hash,
        // verify_registry and load_record must both reject it.
        let yank_in = YankInput {
            name: "demo".into(),
            version: "0.1.0".into(),
            record_sha256: registry::record_file_sha256(&rec_text),
            reason: Some("spoofed".into()),
            yanked_at: None,
        };
        let (yank_text, _) = build_signed_yank_record(&yank_in, &attacker_key).unwrap();
        write_yank_record(tmp.path(), &yank_in, &yank_text).unwrap();

        let (_, _, failures) = verify_registry(tmp.path(), true, false).unwrap();
        assert_eq!(failures.len(), 1, "{:?}", failures);
        assert!(
            failures[0].contains("does not match original publisher public_key"),
            "{}",
            failures[0]
        );

        let loaded = registry::load_record(&rec_path, "demo").unwrap();
        assert!(!loaded.yanked);
    }
    #[test]
    fn test_render_body_emits_capabilities_and_provenance() {
        let mut prov = BTreeMap::new();
        prov.insert("repo".to_string(), "https://github.com/benthica/shoal".to_string());
        prov.insert("commit".to_string(), "b09278c8".to_string());
        let input = PublishInput {
            name: "shoal".to_string(),
            version: "0.3.0".to_string(),
            git: "https://github.com/benthica/shoal".to_string(),
            rev: "b09278c8".to_string(),
            entry: "lib.isr".to_string(),
            checksum: "abc".to_string(),
            dependencies: BTreeMap::new(),
            capabilities: Some(vec!["IO".to_string(), "Clock".to_string(), "IO".to_string()]),
            provenance: Some(prov),
        };
        let body = render_body(&input);
        assert!(body.contains("capabilities = [\"Clock\", \"IO\"]\n"), "{}", body);
        assert!(body.contains("\n[provenance]\ncommit = \"b09278c8\"\nrepo = \"https://github.com/benthica/shoal\"\n\n"), "{}", body);
    }

}
