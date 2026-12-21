use crate::diag::Diagnostic;
use crate::lexer;
use crate::manifest::{DependencySpec, Manifest};
use crate::parser;
use crate::pkg;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[derive(Debug, Clone)]
pub struct LockedDep {
    pub name: String,
    /// Project-relative path to the dependency's entry `.yant` file.
    /// For git dependencies this points into `.yant/deps/<name>/...`.
    pub path: String,
    pub version: Option<String>,
    /// Legacy FNV-1a 64-bit hash of the entry file source (kept for compatibility).
    pub hash: String,
    /// Deterministic SHA-256 content checksum over the dependency source tree.
    pub checksum: Option<String>,
    /// Git source URL (git dependencies only).
    pub git: Option<String>,
    /// Pinned exact 40-hex commit SHA (git dependencies only).
    pub rev: Option<String>,
    /// Requested manifest reference, e.g. `tag:v1.2.3` or `branch:main`.
    pub reference: Option<String>,
    pub capabilities: Vec<String>,
}

fn read_dep_version(dep_file: &Path) -> Option<String> {
    let dir = dep_file.parent()?;
    let mpath = dir.join("yant.toml");
    if !mpath.exists() {
        return None;
    }
    let m = Manifest::load(&mpath).ok()?;
    Some(m.version)
}

/// Locates the entry `.yant` file inside a fetched git dependency checkout.
fn locate_git_entry(cache_dir: &Path) -> Result<PathBuf, String> {
    let mpath = cache_dir.join("yant.toml");
    if mpath.exists() {
        let m = Manifest::load(&mpath).map_err(|d| d.message)?;
        let entry = m.entry_path(&mpath);
        if entry.exists() {
            return Ok(entry);
        }
        return Err(format!(
            "dependency entry '{}' not found in fetched checkout",
            m.entry
        ));
    }
    for candidate in ["lib.yant", "src/main.yant", "main.yant"] {
        let p = cache_dir.join(candidate);
        if p.exists() {
            return Ok(p);
        }
    }
    Err("fetched git dependency has no yant.toml and no lib.yant/src/main.yant".to_string())
}

/// Computes the project-relative lock path for a git dependency entry file.
fn git_lock_rel_path(cache_dir: &Path, entry: &Path, dep_name: &str) -> String {
    let rel = entry.strip_prefix(cache_dir).unwrap_or(entry);
    format!(
        ".yant/deps/{}/{}",
        pkg::sanitize_dep_name(dep_name),
        pkg::normalize_rel(rel)
    )
}

struct DepScan {
    hash: String,
    capabilities: Vec<String>,
}

fn scan_dep_entry(
    dep_name: &str,
    entry_file: &Path,
    manifest: &Manifest,
    diags: &mut Vec<Diagnostic>,
) -> Option<DepScan> {
    let full_str = entry_file.to_string_lossy().to_string();
    let src = match fs::read_to_string(entry_file) {
        Ok(s) => s,
        Err(e) => {
            diags.push(
                Diagnostic::new(
                    "E212_IMPORT_NOT_FOUND",
                    &full_str,
                    0,
                    0,
                    format!("dependency '{}' not found at '{}': {}", dep_name, full_str, e),
                )
                .with_patch(format!("check [dependencies].{} in yant.toml", dep_name)),
            );
            return None;
        }
    };
    let tokens = match lexer::tokenize(&full_str, &src) {
        Ok(t) => t,
        Err(mut d) => {
            diags.append(&mut d);
            return None;
        }
    };
    let module = match parser::parse_module(&full_str, &tokens) {
        Ok(m) => m,
        Err(mut d) => {
            diags.append(&mut d);
            return None;
        }
    };

    let mut caps = BTreeSet::new();
    for f in &module.functions {
        for c in &f.uses {
            caps.insert(c.clone());
        }
    }

    if let Some(allowed) = manifest.dep_caps.get(dep_name) {
        for c in &caps {
            if !allowed.contains(c) {
                diags.push(
                    Diagnostic::new(
                        "E214_DEPENDENCY_CAP_EXCEEDED",
                        &full_str,
                        1,
                        1,
                        format!(
                            "dependency '{}' uses capability '{}' which exceeds [dep_caps] budget {:?}",
                            dep_name, c, allowed
                        ),
                    )
                    .with_patch(format!(
                        "remove '{}' from dependency '{}' or explicitly allow it in [dep_caps].{}",
                        c, dep_name, dep_name
                    )),
                );
            }
        }
    }

    Some(DepScan {
        hash: format!("fnv1a64:{:016x}", fnv1a_64(src.as_bytes())),
        capabilities: caps.into_iter().collect(),
    })
}

pub fn generate_lockfile(
    manifest_path: &Path,
    manifest: &Manifest,
) -> Result<Vec<LockedDep>, Vec<Diagnostic>> {
    let mut locked = Vec::new();
    let mut diags = Vec::new();
    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let lock_path = base_dir.join("yant.lock");
    let existing: Vec<LockedDep> = fs::read_to_string(&lock_path)
        .ok()
        .and_then(|c| parse_lockfile(&lock_path, &c).ok())
        .unwrap_or_default();

    for (dep_name, spec) in &manifest.dependencies {
        match spec {
            DependencySpec::Path { path: rel_path } => {
                let full_path = if Path::new(rel_path).is_absolute() {
                    Path::new(rel_path).to_path_buf()
                } else {
                    base_dir.join(rel_path)
                };
                let Some(scan) = scan_dep_entry(dep_name, &full_path, manifest, &mut diags) else {
                    continue;
                };
                let checksum = match pkg::checksum_path_dep(&full_path) {
                    Ok(c) => c,
                    Err(d) => {
                        diags.push(d);
                        continue;
                    }
                };
                let version = read_dep_version(&full_path);
                locked.push(LockedDep {
                    name: dep_name.clone(),
                    path: rel_path.clone(),
                    version,
                    hash: scan.hash,
                    checksum: Some(checksum),
                    git: None,
                    rev: None,
                    reference: None,
                    capabilities: scan.capabilities,
                });
            }
            DependencySpec::Git { url, reference } => {
                let cache_dir = pkg::git_cache_dir(base_dir, dep_name);
                let requested = reference.as_manifest_str();

                // Offline-friendly pin reuse: if the existing lockfile pins the same
                // git URL + requested reference and the cache already holds that exact
                // commit, reuse the pin without touching the network.
                let mut pinned: Option<String> = None;
                if let Some(prev) = existing.iter().find(|d| &d.name == dep_name) {
                    if prev.git.as_deref() == Some(url.as_str())
                        && prev.reference.as_deref() == Some(requested.as_str())
                    {
                        if let Some(rev) = &prev.rev {
                            if pkg::checkout_head_rev(&cache_dir).as_deref() == Some(rev.as_str()) {
                                pinned = Some(rev.clone());
                            }
                        }
                    }
                }

                let rev = match pinned {
                    Some(r) => r,
                    None => match pkg::resolve_git_rev(url, reference) {
                        Ok(r) => r,
                        Err(e) => {
                            diags.push(
                                Diagnostic::new(
                                    "E240_PKG_FETCH_FAILED",
                                    "yant.toml",
                                    1,
                                    1,
                                    format!(
                                        "failed to resolve git dependency '{}' ({}) from '{}': {}",
                                        dep_name,
                                        requested,
                                        url,
                                        e
                                    ),
                                )
                                .with_patch(
                                    "check the git URL/ref and network access, or run offline with a populated .yant/deps cache",
                                ),
                            );
                            continue;
                        }
                    },
                };

                if let Err(e) = pkg::ensure_git_checkout(&cache_dir, url, &rev) {
                    diags.push(
                        Diagnostic::new(
                            "E240_PKG_FETCH_FAILED",
                            "yant.toml",
                            1,
                            1,
                            format!(
                                "failed to fetch git dependency '{}' from '{}' at {}: {}",
                                dep_name, url, rev, e
                            ),
                        )
                        .with_patch("check network access and the git URL, then re-run `yant lock`"),
                    );
                    continue;
                }

                let entry_file = match locate_git_entry(&cache_dir) {
                    Ok(p) => p,
                    Err(e) => {
                        diags.push(Diagnostic::new(
                            "E240_PKG_FETCH_FAILED",
                            cache_dir.to_string_lossy().as_ref(),
                            0,
                            0,
                            format!("git dependency '{}': {}", dep_name, e),
                        ));
                        continue;
                    }
                };
                let Some(scan) = scan_dep_entry(dep_name, &entry_file, manifest, &mut diags) else {
                    continue;
                };
                let checksum = match pkg::checksum_git_checkout(&cache_dir) {
                    Ok(c) => c,
                    Err(d) => {
                        diags.push(d);
                        continue;
                    }
                };
                let version = read_dep_version(&entry_file);
                locked.push(LockedDep {
                    name: dep_name.clone(),
                    path: git_lock_rel_path(&cache_dir, &entry_file, dep_name),
                    version,
                    hash: scan.hash,
                    checksum: Some(checksum),
                    git: Some(url.clone()),
                    rev: Some(rev),
                    reference: Some(requested),
                    capabilities: scan.capabilities,
                });
            }
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    let mut out = String::from("# Auto-generated by `yant lock` — do not edit manually\n");
    for d in &locked {
        let caps_toml: Vec<String> = d.capabilities.iter().map(|c| format!("\"{}\"", c)).collect();
        let ver_line = match &d.version {
            Some(v) => format!("version = \"{}\"\n", v),
            None => String::new(),
        };
        let checksum_line = match &d.checksum {
            Some(c) => format!("checksum = \"{}\"\n", c),
            None => String::new(),
        };
        let git_lines = match (&d.git, &d.rev, &d.reference) {
            (Some(g), Some(r), Some(rf)) => format!(
                "git = \"{}\"\nrev = \"{}\"\nreference = \"{}\"\n",
                g, r, rf
            ),
            _ => String::new(),
        };
        out.push_str(&format!(
            "\n[[dependency]]\nname = \"{}\"\npath = \"{}\"\n{}{}{}hash = \"{}\"\ncapabilities = [{}]\n",
            d.name,
            d.path,
            ver_line,
            checksum_line,
            git_lines,
            d.hash,
            caps_toml.join(", ")
        ));
    }
    if let Err(e) = fs::write(&lock_path, out) {
        return Err(vec![Diagnostic::new(
            "E001_IO_ERROR",
            lock_path.to_string_lossy().as_ref(),
            0,
            0,
            format!("failed to write yant.lock: {}", e),
        )]);
    }

    Ok(locked)
}

fn is_valid_fnv1a64_hash(h: &str) -> bool {
    let Some(hex) = h.strip_prefix("fnv1a64:") else {
        return false;
    };
    hex.len() == 16 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_full_hex_sha(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn parse_toml_string(val: &str) -> Option<String> {
    let t = val.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

fn parse_toml_string_array(val: &str) -> Option<Vec<String>> {
    let t = val.trim();
    if !(t.starts_with('[') && t.ends_with(']')) {
        return None;
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        out.push(parse_toml_string(part)?);
    }
    Some(out)
}

/// Parses a `yant.lock` file into `LockedDep` entries, rejecting malformed entries
/// with `E243_PKG_INVALID_LOCKFILE`. Legacy lockfiles without `checksum` / git
/// fields remain readable.
pub fn parse_lockfile(lock_path: &Path, content: &str) -> Result<Vec<LockedDep>, Vec<Diagnostic>> {
    let lock_str = lock_path.to_string_lossy().to_string();
    let mut entries = Vec::new();
    let mut in_dep = false;
    let mut diags = Vec::new();

    struct CurFields {
        name: Option<String>,
        path: Option<String>,
        version: Option<String>,
        hash: Option<String>,
        checksum: Option<String>,
        git: Option<String>,
        rev: Option<String>,
        reference: Option<String>,
        caps: Vec<String>,
    }

    let flush = |entries: &mut Vec<LockedDep>,
                 diags: &mut Vec<Diagnostic>,
                 in_dep: bool,
                 f: &mut CurFields,
                 line: usize| {
        if !in_dep {
            return;
        }
        let ver = f.version.take();
        let checksum = f.checksum.take();
        let git = f.git.take();
        let rev = f.rev.take();
        let reference = f.reference.take();
        let caps = std::mem::take(&mut f.caps);
        let (Some(n), Some(h)) = (f.name.take(), f.hash.take()) else {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line,
                1,
                "incomplete [[dependency]] entry in yant.lock (requires name and hash)",
            ));
            f.path = None;
            return;
        };
        let path_opt = f.path.take();
        if !is_valid_fnv1a64_hash(&h) {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line,
                1,
                format!("invalid checksum format '{}' for dependency '{}' in yant.lock", h, n),
            ));
            return;
        }
        if let Some(c) = &checksum {
            if !pkg::is_valid_sha256_checksum(c) {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!(
                        "invalid content checksum format '{}' for dependency '{}' in yant.lock (expected sha256:<64 hex>)",
                        c, n
                    ),
                ));
                return;
            }
        }
        let is_git = git.is_some() || rev.is_some() || reference.is_some();
        if is_git {
            if git.is_none() || rev.is_none() {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!(
                        "git dependency '{}' in yant.lock requires both 'git' and 'rev' fields",
                        n
                    ),
                ));
                return;
            }
            if !is_full_hex_sha(rev.as_deref().unwrap_or("")) {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!(
                        "git dependency '{}' in yant.lock must pin a full 40-hex commit in 'rev'",
                        n
                    ),
                ));
                return;
            }
        }
        let path = match path_opt {
            Some(p) => p,
            None if is_git => {
                // Git entries always carry `path` in lockfiles we generate; fall back
                // to the conventional cache path for hand-written entries.
                format!(".yant/deps/{}/lib.yant", pkg::sanitize_dep_name(&n))
            }
            None => {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!("incomplete [[dependency]] entry for '{}' in yant.lock (missing path)", n),
                ));
                return;
            }
        };
        if let Some(prev) = entries.iter().find(|e: &&LockedDep| e.name == n) {
            if prev.hash != h
                || prev.version != ver
                || prev.path != path
                || prev.checksum != checksum
                || prev.git != git
                || prev.rev != rev
            {
                diags.push(
                    Diagnostic::new(
                        "E242_PKG_VERSION_CONFLICT",
                        &lock_str,
                        line,
                        1,
                        format!(
                            "conflicting lockfile entries for dependency '{}' (version/path/hash mismatch)",
                            n
                        ),
                    )
                    .with_patch("keep a single resolved version per dependency in yant.lock"),
                );
                return;
            }
        }
        entries.push(LockedDep {
            name: n,
            path,
            version: ver,
            hash: h,
            checksum,
            git,
            rev,
            reference,
            capabilities: caps,
        });
    };

    let mut fields = CurFields {
        name: None,
        path: None,
        version: None,
        hash: None,
        checksum: None,
        git: None,
        rev: None,
        reference: None,
        caps: Vec::new(),
    };

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[dependency]]" {
            flush(&mut entries, &mut diags, in_dep, &mut fields, line_no);
            in_dep = true;
            continue;
        }
        if !in_dep {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line_no,
                1,
                format!("unexpected content outside [[dependency]] in yant.lock: '{}'", line),
            ));
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line_no,
                1,
                format!("malformed key-value line in yant.lock: '{}'", line),
            ));
            continue;
        };
        match k.trim() {
            "name" => match parse_toml_string(v) {
                Some(s) => fields.name = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency name in yant.lock must be a quoted string",
                )),
            },
            "path" => match parse_toml_string(v) {
                Some(s) => fields.path = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency path in yant.lock must be a quoted string",
                )),
            },
            "version" => match parse_toml_string(v) {
                Some(s) => fields.version = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency version in yant.lock must be a quoted string",
                )),
            },
            "hash" => match parse_toml_string(v) {
                Some(s) => fields.hash = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency hash in yant.lock must be a quoted string",
                )),
            },
            "checksum" => match parse_toml_string(v) {
                Some(s) => fields.checksum = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency checksum in yant.lock must be a quoted string",
                )),
            },
            "git" => match parse_toml_string(v) {
                Some(s) => fields.git = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency git URL in yant.lock must be a quoted string",
                )),
            },
            "rev" => match parse_toml_string(v) {
                Some(s) => fields.rev = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency rev in yant.lock must be a quoted string",
                )),
            },
            "reference" => match parse_toml_string(v) {
                Some(s) => fields.reference = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency reference in yant.lock must be a quoted string",
                )),
            },
            "capabilities" => match parse_toml_string_array(v) {
                Some(arr) => fields.caps = arr,
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency capabilities in yant.lock must be a string array",
                )),
            },
            other => diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line_no,
                1,
                format!("unknown field '{}' in yant.lock", other),
            )),
        }
    }
    flush(
        &mut entries,
        &mut diags,
        in_dep,
        &mut fields,
        content.lines().count(),
    );

    if diags.is_empty() {
        Ok(entries)
    } else {
        Err(diags)
    }
}

/// Verifies that `yant.lock` matches the current manifest and on-disk dependency
/// checksums without modifying the lockfile or accessing the network.
pub fn verify_lockfile(
    manifest_path: &Path,
    manifest: &Manifest,
) -> Result<Vec<LockedDep>, Vec<Diagnostic>> {
    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let lock_path = base_dir.join("yant.lock");
    let lock_str = lock_path.to_string_lossy().to_string();
    let content = fs::read_to_string(&lock_path).map_err(|e| {
        vec![Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            &lock_str,
            0,
            0,
            format!("failed to read yant.lock: {}", e),
        )
        .with_patch("run `yant lock` to generate yant.lock")]
    })?;
    let locked = parse_lockfile(&lock_path, &content)?;
    let mut diags = Vec::new();

    for (dep_name, spec) in &manifest.dependencies {
        let Some(entry) = locked.iter().find(|d| &d.name == dep_name) else {
            diags.push(
                Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    1,
                    1,
                    format!("dependency '{}' in yant.toml is missing from yant.lock", dep_name),
                )
                .with_patch("run `yant lock` to update yant.lock"),
            );
            continue;
        };
        match spec {
            DependencySpec::Path { path: rel_path } => {
                let full_path = if Path::new(rel_path).is_absolute() {
                    Path::new(rel_path).to_path_buf()
                } else {
                    base_dir.join(rel_path)
                };
                let full_str = full_path.to_string_lossy().to_string();
                let src = match fs::read_to_string(&full_path) {
                    Ok(s) => s,
                    Err(e) => {
                        diags.push(Diagnostic::new(
                            "E240_PKG_FETCH_FAILED",
                            &full_str,
                            0,
                            0,
                            format!(
                                "locked dependency '{}' not found at '{}': {}",
                                dep_name, full_str, e
                            ),
                        ));
                        continue;
                    }
                };
                if entry.git.is_some() {
                    diags.push(
                        Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            &lock_str,
                            1,
                            1,
                            format!(
                                "dependency '{}' source conflict: yant.toml declares a path dependency, yant.lock pins a git dependency",
                                dep_name
                            ),
                        )
                        .with_patch("run `yant lock` after verifying the intended dependency source"),
                    );
                    continue;
                }
                if &entry.path != rel_path {
                    diags.push(
                        Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            &lock_str,
                            1,
                            1,
                            format!(
                                "dependency '{}' path conflict: yant.toml specifies '{}', yant.lock pins '{}'",
                                dep_name, rel_path, entry.path
                            ),
                        )
                        .with_patch("run `yant lock` after verifying the intended dependency path"),
                    );
                }
                if let (Some(locked_ver), Some(actual_ver)) =
                    (&entry.version, read_dep_version(&full_path))
                {
                    if locked_ver != &actual_ver {
                        diags.push(
                            Diagnostic::new(
                                "E242_PKG_VERSION_CONFLICT",
                                &full_str,
                                1,
                                1,
                                format!(
                                    "dependency '{}' version conflict: yant.lock pins '{}', dependency declares '{}'",
                                    dep_name, locked_ver, actual_ver
                                ),
                            )
                            .with_patch("align dependency version or run `yant lock` to update"),
                        );
                    }
                }
                let actual_hash = format!("fnv1a64:{:016x}", fnv1a_64(src.as_bytes()));
                if actual_hash != entry.hash {
                    diags.push(
                        Diagnostic::new(
                            "E241_PKG_CHECKSUM_MISMATCH",
                            &full_str,
                            1,
                            1,
                            format!(
                                "checksum mismatch for dependency '{}': expected {}, got {}",
                                dep_name, entry.hash, actual_hash
                            ),
                        )
                        .with_patch("revert the unexpected change or run `yant lock` if the update is intentional"),
                    );
                }
                // Content checksum verification (skipped for legacy lockfiles
                // that predate SHA-256 checksums).
                if let Some(expected) = &entry.checksum {
                    match pkg::checksum_path_dep(&full_path) {
                        Ok(actual) => {
                            if &actual != expected {
                                diags.push(
                                    Diagnostic::new(
                                        "E249_PKG_CHECKSUM_MISMATCH",
                                        &full_str,
                                        1,
                                        1,
                                        format!(
                                            "content checksum mismatch for dependency '{}': expected {}, got {}",
                                            dep_name, expected, actual
                                        ),
                                    )
                                    .with_patch(
                                        "revert the unexpected change or run `yant lock` if the update is intentional",
                                    ),
                                );
                            }
                        }
                        Err(d) => diags.push(d),
                    }
                }
            }
            DependencySpec::Git { url, reference } => {
                let requested = reference.as_manifest_str();
                if entry.git.as_deref() != Some(url.as_str()) {
                    diags.push(
                        Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            &lock_str,
                            1,
                            1,
                            format!(
                                "dependency '{}' source conflict: yant.toml specifies git '{}', yant.lock pins {:?}",
                                dep_name, url, entry.git
                            ),
                        )
                        .with_patch("run `yant lock` after verifying the intended git URL"),
                    );
                    continue;
                }
                if entry.reference.as_deref() != Some(requested.as_str()) {
                    diags.push(
                        Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            &lock_str,
                            1,
                            1,
                            format!(
                                "dependency '{}' reference conflict: yant.toml requests '{}', yant.lock pins {:?}",
                                dep_name, requested, entry.reference
                            ),
                        )
                        .with_patch("run `yant lock` to re-resolve the git dependency"),
                    );
                }
                let Some(rev) = entry.rev.as_deref() else {
                    diags.push(Diagnostic::new(
                        "E243_PKG_INVALID_LOCKFILE",
                        &lock_str,
                        1,
                        1,
                        format!("git dependency '{}' in yant.lock is missing pinned 'rev'", dep_name),
                    ));
                    continue;
                };
                let cache_dir = pkg::git_cache_dir(base_dir, dep_name);
                let cache_str = cache_dir.to_string_lossy().to_string();
                match pkg::checkout_head_rev(&cache_dir) {
                    None => {
                        diags.push(
                            Diagnostic::new(
                                "E240_PKG_FETCH_FAILED",
                                &cache_str,
                                0,
                                0,
                                format!(
                                    "locked git dependency '{}' is not present in the local cache '{}'",
                                    dep_name, cache_str
                                ),
                            )
                            .with_patch("run `yant lock` to fetch the pinned commit"),
                        );
                        continue;
                    }
                    Some(head) if head != rev => {
                        diags.push(
                            Diagnostic::new(
                                "E242_PKG_VERSION_CONFLICT",
                                &cache_str,
                                1,
                                1,
                                format!(
                                    "git dependency '{}' cache is at {}, but yant.lock pins {}",
                                    dep_name, head, rev
                                ),
                            )
                            .with_patch("run `yant lock` to restore the pinned commit"),
                        );
                        continue;
                    }
                    Some(_) => {}
                }
                let entry_file = match locate_git_entry(&cache_dir) {
                    Ok(p) => p,
                    Err(e) => {
                        diags.push(Diagnostic::new(
                            "E240_PKG_FETCH_FAILED",
                            &cache_str,
                            0,
                            0,
                            format!("git dependency '{}': {}", dep_name, e),
                        ));
                        continue;
                    }
                };
                let full_str = entry_file.to_string_lossy().to_string();
                let src = match fs::read_to_string(&entry_file) {
                    Ok(s) => s,
                    Err(e) => {
                        diags.push(Diagnostic::new(
                            "E240_PKG_FETCH_FAILED",
                            &full_str,
                            0,
                            0,
                            format!("failed to read git dependency '{}': {}", dep_name, e),
                        ));
                        continue;
                    }
                };
                let actual_hash = format!("fnv1a64:{:016x}", fnv1a_64(src.as_bytes()));
                if actual_hash != entry.hash {
                    diags.push(
                        Diagnostic::new(
                            "E241_PKG_CHECKSUM_MISMATCH",
                            &full_str,
                            1,
                            1,
                            format!(
                                "checksum mismatch for dependency '{}': expected {}, got {}",
                                dep_name, entry.hash, actual_hash
                            ),
                        )
                        .with_patch("revert the unexpected change or run `yant lock` if the update is intentional"),
                    );
                }
                match &entry.checksum {
                    None => {
                        diags.push(
                            Diagnostic::new(
                                "E243_PKG_INVALID_LOCKFILE",
                                &lock_str,
                                1,
                                1,
                                format!(
                                    "git dependency '{}' in yant.lock is missing a content checksum",
                                    dep_name
                                ),
                            )
                            .with_patch("run `yant lock` to regenerate yant.lock with SHA-256 checksums"),
                        );
                    }
                    Some(expected) => match pkg::checksum_git_checkout(&cache_dir) {
                        Ok(actual) => {
                            if &actual != expected {
                                diags.push(
                                    Diagnostic::new(
                                        "E249_PKG_CHECKSUM_MISMATCH",
                                        &cache_str,
                                        1,
                                        1,
                                        format!(
                                            "content checksum mismatch for dependency '{}': expected {}, got {}",
                                            dep_name, expected, actual
                                        ),
                                    )
                                    .with_patch(
                                        "the cached checkout was modified; remove it and run `yant lock` to re-fetch",
                                    ),
                                );
                            }
                        }
                        Err(d) => diags.push(d),
                    },
                }
                if let (Some(locked_ver), Some(actual_ver)) =
                    (&entry.version, read_dep_version(&entry_file))
                {
                    if locked_ver != &actual_ver {
                        diags.push(
                            Diagnostic::new(
                                "E242_PKG_VERSION_CONFLICT",
                                &full_str,
                                1,
                                1,
                                format!(
                                    "dependency '{}' version conflict: yant.lock pins '{}', dependency declares '{}'",
                                    dep_name, locked_ver, actual_ver
                                ),
                            )
                            .with_patch("align dependency version or run `yant lock` to update"),
                        );
                    }
                }
            }
        }

        if let Some(allowed) = manifest.dep_caps.get(dep_name) {
            for c in &entry.capabilities {
                if !allowed.contains(c) {
                    diags.push(Diagnostic::new(
                        "E214_DEPENDENCY_CAP_EXCEEDED",
                        &lock_str,
                        1,
                        1,
                        format!(
                            "locked dependency '{}' declares capability '{}' exceeding [dep_caps] budget {:?}",
                            dep_name, c, allowed
                        ),
                    ));
                }
            }
        }
    }

    if diags.is_empty() {
        Ok(locked)
    } else {
        Err(diags)
    }
}
