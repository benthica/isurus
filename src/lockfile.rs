use crate::diag::Diagnostic;
use crate::lexer;
use crate::manifest::{DependencySpec, Manifest};
use crate::parser;
use crate::pkg;
use crate::registry::{self, RegistryIndex, RegistryRecord};
use crate::resolver::{self, Candidate, PackageProvider, SolveError};
use crate::semver::{Version, VersionReq};
use std::collections::{BTreeMap, BTreeSet};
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
    /// Project-relative path to the dependency's entry `.isr` file.
    /// For git dependencies this points into `.isr/deps/<name>/...`.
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
    /// Requested manifest reference, e.g. `tag:v1.2.3`, `branch:main`, or `registry`.
    pub reference: Option<String>,
    /// Registry index URL for registry-sourced packages (None for path/git deps).
    pub registry: Option<String>,
    /// Locked dependency edges: alias/package name -> SemVer requirement.
    pub dependencies: BTreeMap<String, String>,
    pub capabilities: Vec<String>,
}

fn read_dep_version(dep_file: &Path) -> Option<String> {
    let dir = dep_file.parent()?;
    let mpath = dir.join("isurus.toml");
    if !mpath.exists() {
        return None;
    }
    let m = Manifest::load(&mpath).ok()?;
    Some(m.version)
}

/// Locates the entry `.isr` file inside a fetched git dependency checkout.
fn locate_git_entry(cache_dir: &Path) -> Result<PathBuf, String> {
    let mpath = cache_dir.join("isurus.toml");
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
    for candidate in ["lib.isr", "src/main.isr", "main.isr"] {
        let p = cache_dir.join(candidate);
        if p.exists() {
            return Ok(p);
        }
    }
    Err("fetched git dependency has no isurus.toml and no lib.isr/src/main.isr".to_string())
}

/// Computes the project-relative lock path for a git dependency entry file.
fn git_lock_rel_path(cache_dir: &Path, entry: &Path, dep_name: &str) -> String {
    let rel = entry.strip_prefix(cache_dir).unwrap_or(entry);
    format!(
        ".isr/deps/{}/{}",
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
    let scan = scan_dep_source(dep_name, entry_file, diags)?;
    enforce_dep_caps(dep_name, &scan.capabilities, manifest, entry_file, diags);
    Some(scan)
}

fn enforce_dep_caps(
    dep_name: &str,
    caps: &[String],
    manifest: &Manifest,
    entry_file: &Path,
    diags: &mut Vec<Diagnostic>,
) {
    let full_str = entry_file.to_string_lossy().to_string();
    if let Some(allowed) = manifest.dep_caps.get(dep_name) {
        for c in caps {
            if !allowed.iter().any(|a| crate::checker::cap_satisfies(a, c)) {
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
}

/// Scans a dependency entry and all sibling-imported modules (package-local
/// modules resolved relative to the importing file) for capabilities.
fn scan_dep_source(
    dep_name: &str,
    entry_file: &Path,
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
                .with_patch(format!("check [dependencies].{} in isurus.toml", dep_name)),
            );
            return None;
        }
    };

    let mut caps = BTreeSet::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut exported_macros = std::collections::HashMap::new();
    scan_module_recursive(entry_file, &mut caps, &mut seen, &mut exported_macros, diags)?;

    Some(DepScan {
        hash: format!("fnv1a64:{:016x}", fnv1a_64(src.as_bytes())),
        capabilities: caps.into_iter().collect(),
    })
}

fn scan_module_recursive(
    file: &Path,
    caps: &mut BTreeSet<String>,
    seen: &mut BTreeSet<PathBuf>,
    exported_macros: &mut std::collections::HashMap<PathBuf, Vec<crate::macro_expand::MacroDef>>,
    diags: &mut Vec<Diagnostic>,
) -> Option<()> {
    let key = fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    if !seen.insert(key.clone()) {
        return Some(());
    }
    let full_str = file.to_string_lossy().to_string();
    let src = fs::read_to_string(file).map_err(|e| {
        diags.push(Diagnostic::new(
            "E001_IO_ERROR",
            &full_str,
            0,
            0,
            format!("failed to read dependency module '{}': {}", full_str, e),
        ));
    }).ok()?;
    let tokens = match lexer::tokenize(&full_str, &src) {
        Ok(t) => t,
        Err(mut d) => {
            diags.append(&mut d);
            return None;
        }
    };
    let raw_imports = crate::loader::scan_imports(&tokens);
    let parent = file.parent().unwrap_or_else(|| Path::new("."));
    let mut imported_macros = Vec::new();
    for imp in &raw_imports {
        let sibling = parent.join(format!("{}.isr", imp.name));
        if sibling.is_file() {
            let sib_key = fs::canonicalize(&sibling).unwrap_or_else(|_| sibling.clone());
            scan_module_recursive(&sibling, caps, seen, exported_macros, diags)?;
            if let Some(ms) = exported_macros.get(&sib_key) {
                imported_macros.extend(ms.iter().cloned());
            }
        }
    }
    let (module, pub_macros) = match parser::parse_module_with_macros(&full_str, &tokens, &imported_macros) {
        Ok(res) => res,
        Err(mut d) => {
            diags.append(&mut d);
            return None;
        }
    };
    exported_macros.insert(key, pub_macros);
    for f in &module.functions {
        for c in &f.uses {
            caps.insert(c.clone());
        }
    }
    Some(())
}

struct RegistryProvider<'a> {
    index: &'a RegistryIndex,
}

impl<'a> PackageProvider for RegistryProvider<'a> {
    fn versions(&self, name: &str) -> Result<Vec<Candidate>, String> {
        let records = self.index.list_versions(name)?;
        Ok(records
            .into_iter()
            .map(|r| Candidate {
                name: r.name,
                version: r.version,
                dependencies: r.dependencies,
                yanked: r.yanked,
            })
            .collect())
    }
}

fn solve_diagnostic(code: &'static str, message: String, patch: &str) -> Diagnostic {
    Diagnostic::new(code, "isurus.toml", 1, 1, message).with_patch(patch)
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    /// If true, ignore existing lockfile pins for all dependencies.
    pub update_all: bool,
    /// Specific dependency names whose pins should be ignored (used when `!update_all`).
    pub targets: BTreeSet<String>,
    /// If true, resolve and compute diff in memory without writing `isurus.lock`.
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct DepCapChange {
    pub name: String,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub old_rev: Option<String>,
    pub new_rev: Option<String>,
    pub diff: crate::cap_diff::CapDiff,
}

#[derive(Debug, Clone)]
pub struct LockUpdateResult {
    pub old_locked: Vec<LockedDep>,
    pub new_locked: Vec<LockedDep>,
    pub cap_changes: Vec<DepCapChange>,
    /// Serialized `isurus.lock` contents, populated when `opts.dry_run` is true
    /// so callers can inspect escalation before committing to disk.
    pub serialized: Option<String>,
}

/// Computes capability diffs between `old_locked` and `new_locked` using `cap_diff::diff_caps`.
/// Includes:
/// - Dependencies present in both whose `version`, `rev`, or `capabilities` changed.
/// - Newly added dependencies (old caps = `[]`).
pub fn compute_cap_changes(
    old_locked: &[LockedDep],
    new_locked: &[LockedDep],
) -> Vec<DepCapChange> {
    let old_by_name: BTreeMap<&str, &LockedDep> =
        old_locked.iter().map(|d| (d.name.as_str(), d)).collect();
    let mut changes = Vec::new();
    for new_dep in new_locked {
        match old_by_name.get(new_dep.name.as_str()) {
            Some(old_dep) => {
                let diff = crate::cap_diff::diff_caps(&old_dep.capabilities, &new_dep.capabilities);
                let version_changed = old_dep.version != new_dep.version;
                let rev_changed = old_dep.rev != new_dep.rev;
                let caps_changed = !diff.added.is_empty() || !diff.removed.is_empty();
                if version_changed || rev_changed || caps_changed {
                    changes.push(DepCapChange {
                        name: new_dep.name.clone(),
                        old_version: old_dep.version.clone(),
                        new_version: new_dep.version.clone(),
                        old_rev: old_dep.rev.clone(),
                        new_rev: new_dep.rev.clone(),
                        diff,
                    });
                }
            }
            None => {
                let diff = crate::cap_diff::diff_caps(&[], &new_dep.capabilities);
                changes.push(DepCapChange {
                    name: new_dep.name.clone(),
                    old_version: None,
                    new_version: new_dep.version.clone(),
                    old_rev: None,
                    new_rev: new_dep.rev.clone(),
                    diff,
                });
            }
        }
    }
    changes
}

/// Writes serialized `isurus.lock` contents to `lock_path`.
pub fn write_lockfile(lock_path: &Path, content: &str) -> Result<(), Diagnostic> {
    fs::write(lock_path, content).map_err(|e| {
        Diagnostic::new(
            "E001_IO_ERROR",
            lock_path.to_string_lossy().as_ref(),
            0,
            0,
            format!("failed to write isurus.lock: {}", e),
        )
    })
}

pub fn generate_lockfile(
    manifest_path: &Path,
    manifest: &Manifest,
) -> Result<Vec<LockedDep>, Vec<Diagnostic>> {
    generate_lockfile_with_options(manifest_path, manifest, &UpdateOptions::default())
        .map(|r| r.new_locked)
}

/// Generates `isurus.lock` using `opts` to control pin reuse and dry-run behavior.
pub fn generate_lockfile_with_options(
    manifest_path: &Path,
    manifest: &Manifest,
    opts: &UpdateOptions,
) -> Result<LockUpdateResult, Vec<Diagnostic>> {
    let mut locked: Vec<LockedDep> = Vec::new();
    let mut diags: Vec<Diagnostic> = Vec::new();
    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let lock_path = base_dir.join("isurus.lock");
    let existing: Vec<LockedDep> = fs::read_to_string(&lock_path)
        .ok()
        .and_then(|c| parse_lockfile(&lock_path, &c).ok())
        .unwrap_or_default();

    // 1. Resolve all registry dependencies (including transitive packages) as one graph.
    let mut registry_reqs: BTreeMap<String, String> = BTreeMap::new();
    let mut registry_urls: BTreeSet<String> = BTreeSet::new();
    for (dep_name, spec) in &manifest.dependencies {
        if let DependencySpec::Registry {
            requirement,
            registry,
        } = spec
        {
            if !registry::is_valid_package_name(dep_name) {
                diags.push(solve_diagnostic(
                    "E251_PKG_SOLVE_FAILED",
                    format!(
                        "registry dependency alias '{}' is not a valid package name (use [A-Za-z0-9_-])",
                        dep_name
                    ),
                    "rename the dependency key to the canonical registry package name",
                ));
                continue;
            }
            registry_reqs.insert(dep_name.clone(), requirement.clone());
            registry_urls.insert(registry::effective_registry_url(registry.as_deref()));
        }
    }

    let mut registry_locked: BTreeMap<String, LockedDep> = BTreeMap::new();
    if registry_urls.len() > 1 {
        diags.push(solve_diagnostic(
            "E251_PKG_SOLVE_FAILED",
            format!(
                "multiple registry URLs in one project are not supported in v1: {:?}",
                registry_urls
            ),
            "use a single registry URL per project (or ISURUS_REGISTRY)",
        ));
    } else if let Some(url) = registry_urls.iter().next() {
        if !registry_reqs.is_empty() {
            match RegistryIndex::open(base_dir, base_dir, url) {
                Err(e) => {
                    diags.push(solve_diagnostic(
                        "E240_PKG_FETCH_FAILED",
                        format!("failed to open registry '{}': {}", url, e),
                        "check the registry URL/path and network access, or set ISURUS_REGISTRY",
                    ));
                }
                Ok(index) => {
                    let provider = RegistryProvider { index: &index };
                    let pins: BTreeMap<String, Version> = existing
                        .iter()
                        .filter(|d| d.registry.as_deref() == Some(url.as_str()))
                        .filter(|d| !opts.update_all && !opts.targets.contains(&d.name))
                        .filter_map(|d| {
                            let v = d.version.as_ref()?;
                            Some((d.name.clone(), v.parse::<Version>().ok()?))
                        })
                        .collect();
                    match resolver::resolve(&registry_reqs, &pins, &provider) {
                        Err(e) => {
                            let (code, msg, patch) = match e {
                                SolveError::Provider(m) => (
                                    "E240_PKG_FETCH_FAILED",
                                    format!("registry provider error: {}", m),
                                    "check the registry index and package records",
                                ),
                                SolveError::Conflict(m) => (
                                    "E251_PKG_SOLVE_FAILED",
                                    format!("SemVer resolution failed: {}", m),
                                    "adjust dependency version requirements or publish a compatible version",
                                ),
                                SolveError::Cycle(m) => (
                                    "E251_PKG_SOLVE_FAILED",
                                    format!("dependency cycle detected: {}", m),
                                    "break the cycle between packages",
                                ),
                            };
                            diags.push(solve_diagnostic(code, msg, patch));
                        }
                        Ok(resolution) => {
                            let mut records: BTreeMap<String, RegistryRecord> = BTreeMap::new();
                            for (name, cand) in &resolution.selected {
                                match index.list_versions(name) {
                                    Ok(list) => {
                                        if let Some(rec) =
                                            list.into_iter().find(|r| r.version == cand.version)
                                        {
                                            records.insert(name.clone(), rec);
                                        }
                                    }
                                    Err(e) => diags.push(solve_diagnostic(
                                        "E240_PKG_FETCH_FAILED",
                                        format!("failed to read resolved package '{}': {}", name, e),
                                        "check the registry index",
                                    )),
                                }
                            }
                            for (name, record) in records {
                                let entry_file = match registry::ensure_package_source(base_dir, &record) {
                                    Ok(p) => p,
                                    Err(d) => {
                                        diags.push(d);
                                        continue;
                                    }
                                };
                                let Some(scan) =
                                    scan_dep_source(&name, &entry_file, &mut diags)
                                else {
                                    continue;
                                };
                                enforce_dep_caps(
                                    &name,
                                    &scan.capabilities,
                                    manifest,
                                    &entry_file,
                                    &mut diags,
                                );
                                registry_locked.insert(
                                    name.clone(),
                                    LockedDep {
                                        name,
                                        path: record.lock_rel_entry(),
                                        version: Some(record.version_str.clone()),
                                        hash: scan.hash,
                                        checksum: Some(record.checksum.clone()),
                                        git: Some(record.git.clone()),
                                        rev: Some(record.rev.clone()),
                                        reference: Some("registry".to_string()),
                                        registry: Some(url.clone()),
                                        dependencies: record.dependencies.clone(),
                                        capabilities: scan.capabilities,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Resolve direct path/git dependencies in manifest order, interleaving
    //    registry entries in their manifest position for deterministic output.
    for (dep_name, spec) in &manifest.dependencies {
        match spec {
            DependencySpec::Registry { .. } => {
                if let Some(d) = registry_locked.remove(dep_name) {
                    locked.push(d);
                }
            }
            DependencySpec::Path { path: rel_path } => {
                let full_path = if Path::new(rel_path).is_absolute() {
                    Path::new(rel_path).to_path_buf()
                } else {
                    base_dir.join(rel_path)
                };
                let Some(scan) = scan_dep_entry(dep_name, &full_path, manifest, &mut diags) else {
                    continue;
                };
                let checksum = match pkg::checksum_path_dep_in_project(&full_path, base_dir) {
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
                    registry: None,
                    dependencies: BTreeMap::new(),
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
                if !opts.update_all && !opts.targets.contains(dep_name) {
                    if let Some(prev) = existing.iter().find(|d| &d.name == dep_name) {
                        if prev.git.as_deref() == Some(url.as_str())
                            && prev.reference.as_deref() == Some(requested.as_str())
                        {
                            if let Some(rev) = &prev.rev {
                                if pkg::checkout_head_rev(&cache_dir).as_deref()
                                    == Some(rev.as_str())
                                {
                                    pinned = Some(rev.clone());
                                }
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
                                    "isurus.toml",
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
                                    "check the git URL/ref and network access, or run offline with a populated .isr/deps cache",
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
                            "isurus.toml",
                            1,
                            1,
                            format!(
                                "failed to fetch git dependency '{}' from '{}' at {}: {}",
                                dep_name, url, rev, e
                            ),
                        )
                        .with_patch("check network access and the git URL, then re-run `isurus lock`"),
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
                    registry: None,
                    dependencies: BTreeMap::new(),
                    capabilities: scan.capabilities,
                });
            }
        }
    }

    // 3. Append transitive registry packages (not declared directly by the root).
    for (_, d) in registry_locked {
        locked.push(d);
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    // Reject duplicate canonical names from mixed source kinds before writing.
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    for d in &locked {
        if !seen_names.insert(d.name.clone()) {
            return Err(vec![Diagnostic::new(
                "E242_PKG_VERSION_CONFLICT",
                "isurus.toml",
                1,
                1,
                format!("dependency '{}' is declared from multiple sources", d.name),
            )
            .with_patch("keep a single source per dependency name")]);
        }
    }

    let mut out = String::from("# Auto-generated by `isurus lock` — do not edit manually\n");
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
        let registry_line = match &d.registry {
            Some(r) => format!("registry = \"{}\"\n", r),
            None => String::new(),
        };
        let deps_line = if d.dependencies.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = d
                .dependencies
                .iter()
                .map(|(n, r)| format!("\"{}@{}\"", n, r))
                .collect();
            format!("dependencies = [{}]\n", items.join(", "))
        };
        out.push_str(&format!(
            "\n[[dependency]]\nname = \"{}\"\npath = \"{}\"\n{}{}{}{}{}hash = \"{}\"\ncapabilities = [{}]\n",
            d.name,
            d.path,
            ver_line,
            checksum_line,
            git_lines,
            registry_line,
            deps_line,
            d.hash,
            caps_toml.join(", ")
        ));
    }
    let serialized = if !opts.dry_run {
        if let Err(d) = write_lockfile(&lock_path, &out) {
            return Err(vec![d]);
        }
        None
    } else {
        Some(out)
    };

    let cap_changes = compute_cap_changes(&existing, &locked);
    Ok(LockUpdateResult {
        old_locked: existing,
        new_locked: locked,
        cap_changes,
        serialized,
    })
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

/// Parses a `isurus.lock` file into `LockedDep` entries, rejecting malformed entries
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
        registry: Option<String>,
        dependencies: BTreeMap<String, String>,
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
        let registry = f.registry.take();
        let dependencies = std::mem::take(&mut f.dependencies);
        let caps = std::mem::take(&mut f.caps);
        let (Some(n), Some(h)) = (f.name.take(), f.hash.take()) else {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line,
                1,
                "incomplete [[dependency]] entry in isurus.lock (requires name and hash)",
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
                format!("invalid checksum format '{}' for dependency '{}' in isurus.lock", h, n),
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
                        "invalid content checksum format '{}' for dependency '{}' in isurus.lock (expected sha256:<64 hex>)",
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
                        "git dependency '{}' in isurus.lock requires both 'git' and 'rev' fields",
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
                        "git dependency '{}' in isurus.lock must pin a full 40-hex commit in 'rev'",
                        n
                    ),
                ));
                return;
            }
        }
        if let Some(reg) = &registry {
            if reg.trim().is_empty() {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!("registry dependency '{}' has an empty registry URL", n),
                ));
                return;
            }
            if ver.is_none() || checksum.is_none() {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!(
                        "registry dependency '{}' in isurus.lock requires exact 'version' and 'checksum'",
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
                format!(".isr/deps/{}/lib.isr", pkg::sanitize_dep_name(&n))
            }
            None => {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line,
                    1,
                    format!("incomplete [[dependency]] entry for '{}' in isurus.lock (missing path)", n),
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
                || prev.registry != registry
                || prev.dependencies != dependencies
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
                    .with_patch("keep a single resolved version per dependency in isurus.lock"),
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
            registry,
            dependencies,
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
        registry: None,
        dependencies: BTreeMap::new(),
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
                format!("unexpected content outside [[dependency]] in isurus.lock: '{}'", line),
            ));
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line_no,
                1,
                format!("malformed key-value line in isurus.lock: '{}'", line),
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
                    "dependency name in isurus.lock must be a quoted string",
                )),
            },
            "path" => match parse_toml_string(v) {
                Some(s) => fields.path = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency path in isurus.lock must be a quoted string",
                )),
            },
            "version" => match parse_toml_string(v) {
                Some(s) => fields.version = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency version in isurus.lock must be a quoted string",
                )),
            },
            "hash" => match parse_toml_string(v) {
                Some(s) => fields.hash = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency hash in isurus.lock must be a quoted string",
                )),
            },
            "checksum" => match parse_toml_string(v) {
                Some(s) => fields.checksum = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency checksum in isurus.lock must be a quoted string",
                )),
            },
            "git" => match parse_toml_string(v) {
                Some(s) => fields.git = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency git URL in isurus.lock must be a quoted string",
                )),
            },
            "rev" => match parse_toml_string(v) {
                Some(s) => fields.rev = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency rev in isurus.lock must be a quoted string",
                )),
            },
            "reference" => match parse_toml_string(v) {
                Some(s) => fields.reference = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency reference in isurus.lock must be a quoted string",
                )),
            },
            "registry" => match parse_toml_string(v) {
                Some(s) => fields.registry = Some(s),
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency registry URL in isurus.lock must be a quoted string",
                )),
            },
            "dependencies" => match parse_toml_string_array(v) {
                Some(arr) => {
                    for item in arr {
                        let Some((dep_name, req)) = item.split_once('@') else {
                            diags.push(Diagnostic::new(
                                "E243_PKG_INVALID_LOCKFILE",
                                &lock_str,
                                line_no,
                                1,
                                format!(
                                    "invalid locked dependency edge '{}' (expected name@requirement)",
                                    item
                                ),
                            ));
                            continue;
                        };
                        if !registry::is_valid_package_name(dep_name) {
                            diags.push(Diagnostic::new(
                                "E243_PKG_INVALID_LOCKFILE",
                                &lock_str,
                                line_no,
                                1,
                                format!("invalid dependency package name '{}' in isurus.lock", dep_name),
                            ));
                            continue;
                        }
                        if let Err(e) = req.parse::<VersionReq>() {
                            diags.push(Diagnostic::new(
                                "E243_PKG_INVALID_LOCKFILE",
                                &lock_str,
                                line_no,
                                1,
                                format!(
                                    "invalid requirement '{}' for dependency '{}' in isurus.lock: {}",
                                    req, dep_name, e
                                ),
                            ));
                            continue;
                        }
                        if fields
                            .dependencies
                            .insert(dep_name.to_string(), req.to_string())
                            .is_some()
                        {
                            diags.push(Diagnostic::new(
                                "E243_PKG_INVALID_LOCKFILE",
                                &lock_str,
                                line_no,
                                1,
                                format!("duplicate dependency edge '{}' in isurus.lock", dep_name),
                            ));
                        }
                    }
                }
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency edges in isurus.lock must be a string array",
                )),
            },
            "capabilities" => match parse_toml_string_array(v) {
                Some(arr) => fields.caps = arr,
                None => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    line_no,
                    1,
                    "dependency capabilities in isurus.lock must be a string array",
                )),
            },
            other => diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                &lock_str,
                line_no,
                1,
                format!("unknown field '{}' in isurus.lock", other),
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

fn verify_registry_node(
    base_dir: &Path,
    lock_str: &str,
    entry: &LockedDep,
    locked: &[LockedDep],
    diags: &mut Vec<Diagnostic>,
) -> Option<Vec<String>> {
    let url = entry.registry.as_deref()?;
    if url.trim().is_empty() {
        diags.push(Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            lock_str,
            1,
            1,
            format!("registry dependency '{}' has an empty registry URL", entry.name),
        ));
        return None;
    }
    let version_str = match &entry.version {
        Some(v) => v.clone(),
        None => {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                lock_str,
                1,
                1,
                format!("registry dependency '{}' is missing exact version", entry.name),
            ));
            return None;
        }
    };
    let version = match version_str.parse::<Version>() {
        Ok(v) => v,
        Err(e) => {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                lock_str,
                1,
                1,
                format!("registry dependency '{}' has invalid version '{}': {}", entry.name, version_str, e),
            ));
            return None;
        }
    };
    let (Some(git), Some(rev), Some(checksum)) = (
        entry.git.as_deref(),
        entry.rev.as_deref(),
        entry.checksum.as_deref(),
    ) else {
        diags.push(Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            lock_str,
            1,
            1,
            format!(
                "registry dependency '{}' in isurus.lock requires git, rev, and checksum",
                entry.name
            ),
        ));
        return None;
    };
    if !pkg::is_full_hex_sha(rev) {
        diags.push(Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            lock_str,
            1,
            1,
            format!("registry dependency '{}' rev must be a full 40-hex commit", entry.name),
        ));
        return None;
    }
    let prefix = format!(
        ".isr/packages/{}/{}/",
        pkg::sanitize_dep_name(&entry.name),
        pkg::sanitize_dep_name(&version_str)
    );
    if !entry.path.starts_with(&prefix)
        || entry.path.contains('\\')
        || entry.path.split('/').any(|s| s.is_empty() || s == "." || s == "..")
    {
        diags.push(Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            lock_str,
            1,
            1,
            format!(
                "registry dependency '{}' has unsafe locked path '{}'",
                entry.name, entry.path
            ),
        ));
        return None;
    }
    let cache_dir = base_dir
        .join(".isr")
        .join("packages")
        .join(pkg::sanitize_dep_name(&entry.name))
        .join(pkg::sanitize_dep_name(&version_str));
    let cache_str = cache_dir.to_string_lossy().to_string();
    match pkg::checkout_head_rev(&cache_dir) {
        None => {
            diags.push(Diagnostic::new(
                "E240_PKG_FETCH_FAILED",
                &cache_str,
                0,
                0,
                format!(
                    "locked registry package '{}' {} is not present in the local cache '{}'",
                    entry.name, version_str, cache_str
                ),
            ).with_patch("run `isurus fetch` to restore locked packages from their pinned sources"));
            return None;
        }
        Some(head) if head != rev => {
            diags.push(Diagnostic::new(
                "E242_PKG_VERSION_CONFLICT",
                &cache_str,
                1,
                1,
                format!(
                    "registry package '{}' cache is at {}, but isurus.lock pins {}",
                    entry.name, head, rev
                ),
            ).with_patch("run `isurus fetch` to restore the pinned commit"));
            return None;
        }
        Some(_) => {}
    }
    match pkg::tree_has_symlink(&cache_dir) {
        Ok(true) => {
            diags.push(Diagnostic::new(
                "E249_PKG_CHECKSUM_MISMATCH",
                &cache_str,
                1,
                1,
                format!("registry package '{}' cache contains a symlink", entry.name),
            ));
            return None;
        }
        Err(d) => {
            diags.push(d);
            return None;
        }
        Ok(false) => {}
    }
    match pkg::checksum_git_checkout(&cache_dir) {
        Ok(actual) => {
            if actual != checksum {
                diags.push(Diagnostic::new(
                    "E249_PKG_CHECKSUM_MISMATCH",
                    &cache_str,
                    1,
                    1,
                    format!(
                        "content checksum mismatch for registry package '{}': expected {}, got {}",
                        entry.name, checksum, actual
                    ),
                ).with_patch("the cached package was modified; run `isurus fetch` or re-lock"));
                return None;
            }
        }
        Err(d) => {
            diags.push(d);
            return None;
        }
    }
    let entry_file = base_dir.join(&entry.path);
    let full_str = entry_file.to_string_lossy().to_string();
    let src = match fs::read_to_string(&entry_file) {
        Ok(s) => s,
        Err(e) => {
            diags.push(Diagnostic::new(
                "E240_PKG_FETCH_FAILED",
                &full_str,
                0,
                0,
                format!("failed to read locked registry package '{}': {}", entry.name, e),
            ));
            return None;
        }
    };
    let actual_hash = format!("fnv1a64:{:016x}", fnv1a_64(src.as_bytes()));
    if actual_hash != entry.hash {
        diags.push(Diagnostic::new(
            "E241_PKG_CHECKSUM_MISMATCH",
            &full_str,
            1,
            1,
            format!(
                "checksum mismatch for dependency '{}': expected {}, got {}",
                entry.name, entry.hash, actual_hash
            ),
        ).with_patch("revert the unexpected change or run `isurus lock` if the update is intentional"));
    }
    if let Some(actual_ver) = read_dep_version(&entry_file) {
        if actual_ver != version_str {
            diags.push(Diagnostic::new(
                "E242_PKG_VERSION_CONFLICT",
                &full_str,
                1,
                1,
                format!(
                    "dependency '{}' version conflict: isurus.lock pins '{}', dependency declares '{}'",
                    entry.name, version_str, actual_ver
                ),
            ).with_patch("align dependency version or run `isurus lock` to update"));
        }
    }
    // Verify transitive edges point at locked packages satisfying their ranges.
    for (dep_name, req_str) in &entry.dependencies {
        let Some(dep) = locked.iter().find(|d| &d.name == dep_name) else {
            diags.push(Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                lock_str,
                1,
                1,
                format!(
                    "registry package '{}' depends on '{}' which is missing from isurus.lock",
                    entry.name, dep_name
                ),
            ).with_patch("run `isurus lock` to regenerate the dependency graph"));
            continue;
        };
        if dep.registry.is_none() {
            diags.push(Diagnostic::new(
                "E242_PKG_VERSION_CONFLICT",
                lock_str,
                1,
                1,
                format!(
                    "registry package '{}' dependency '{}' must also be registry-sourced",
                    entry.name, dep_name
                ),
            ));
            continue;
        }
        if let Some(dep_ver_str) = &dep.version {
            match (dep_ver_str.parse::<Version>(), req_str.parse::<VersionReq>()) {
                (Ok(dv), Ok(req)) => {
                    if !req.matches(&dv) {
                        diags.push(Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            lock_str,
                            1,
                            1,
                            format!(
                                "registry package '{}' requires '{}' {}, but isurus.lock pins {}",
                                entry.name, dep_name, req_str, dep_ver_str
                            ),
                        ).with_patch("run `isurus lock` to resolve a compatible version"));
                    }
                }
                _ => diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    lock_str,
                    1,
                    1,
                    format!(
                        "invalid version/requirement for locked edge '{}@{}'",
                        dep_name, req_str
                    ),
                )),
            }
        }
    }
    let mut caps_diags = Vec::new();
    let actual_caps = scan_dep_source(&entry.name, &entry_file, &mut caps_diags)
        .map(|s| s.capabilities);
    if let Some(caps) = &actual_caps {
        if caps != &entry.capabilities {
            diags.push(Diagnostic::new(
                "E249_PKG_CHECKSUM_MISMATCH",
                &full_str,
                1,
                1,
                format!(
                    "capability summary mismatch for registry package '{}': lock records {:?}, source uses {:?}",
                    entry.name, entry.capabilities, caps
                ),
            ).with_patch("run `isurus lock` to regenerate the verified capability summary"));
        }
    } else {
        diags.append(&mut caps_diags);
    }
    // Ensure the source manifest matches the locked version and dependency edges.
    let manifest_path = cache_dir.join("isurus.toml");
    match Manifest::load(&manifest_path) {
        Ok(m) => {
            if m.name != entry.name || m.version != version_str {
                diags.push(Diagnostic::new(
                    "E242_PKG_VERSION_CONFLICT",
                    &full_str,
                    1,
                    1,
                    format!(
                        "locked registry package '{}' {} does not match manifest '{}' {}",
                        entry.name, version_str, m.name, m.version
                    ),
                ));
            }
            if m.dependencies.len() != entry.dependencies.len() {
                diags.push(Diagnostic::new(
                    "E242_PKG_VERSION_CONFLICT",
                    lock_str,
                    1,
                    1,
                    format!(
                        "registry package '{}' manifest dependencies do not match isurus.lock graph",
                        entry.name
                    ),
                ));
            } else {
                for (alias, spec) in &m.dependencies {
                    let Some(locked_req) = entry.dependencies.get(alias) else {
                        diags.push(Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            lock_str,
                            1,
                            1,
                            format!(
                                "registry package '{}' manifest dependency '{}' is missing from isurus.lock",
                                entry.name, alias
                            ),
                        ));
                        continue;
                    };
                    match spec {
                        DependencySpec::Registry { requirement, .. }
                            if requirement == locked_req => {}
                        _ => diags.push(Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            lock_str,
                            1,
                            1,
                            format!(
                                "registry package '{}' dependency '{}' differs from isurus.lock",
                                entry.name, alias
                            ),
                        )),
                    }
                }
            }
        }
        Err(d) => diags.push(Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            manifest_path.to_string_lossy().as_ref(),
            0,
            0,
            format!("registry package '{}' has an invalid manifest: {}", entry.name, d.message),
        )),
    }
    // Unused warning-free suppression for values used only in error formatting.
    let _ = (git, version);
    actual_caps
}

fn registry_graph_has_cycle(locked: &[LockedDep]) -> Option<Vec<String>> {
    let nodes: BTreeMap<&str, &LockedDep> = locked
        .iter()
        .filter(|d| d.registry.is_some())
        .map(|d| (d.name.as_str(), d))
        .collect();
    fn dfs<'a>(
        node: &'a str,
        nodes: &BTreeMap<&'a str, &'a LockedDep>,
        visiting: &mut Vec<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Option<Vec<String>> {
        if let Some(pos) = visiting.iter().position(|n| *n == node) {
            let mut cycle: Vec<String> = visiting[pos..].iter().map(|s| s.to_string()).collect();
            cycle.push(node.to_string());
            return Some(cycle);
        }
        if done.contains(node) {
            return None;
        }
        visiting.push(node);
        if let Some(dep) = nodes.get(node) {
            for next in dep.dependencies.keys() {
                if let Some(next_node) = nodes.get(next.as_str()) {
                    if let Some(c) = dfs(next_node.name.as_str(), nodes, visiting, done) {
                        return Some(c);
                    }
                }
            }
        }
        visiting.pop();
        done.insert(node);
        None
    }
    let mut done = BTreeSet::new();
    for name in nodes.keys() {
        let mut visiting = Vec::new();
        if let Some(cycle) = dfs(name, &nodes, &mut visiting, &mut done) {
            return Some(cycle);
        }
    }
    None
}

/// Verifies that `isurus.lock` matches the current manifest and on-disk dependency
/// checksums without modifying the lockfile or accessing the network.
pub fn verify_lockfile(
    manifest_path: &Path,
    manifest: &Manifest,
) -> Result<Vec<LockedDep>, Vec<Diagnostic>> {
    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let lock_path = base_dir.join("isurus.lock");
    let lock_str = lock_path.to_string_lossy().to_string();
    let content = fs::read_to_string(&lock_path).map_err(|e| {
        vec![Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            &lock_str,
            0,
            0,
            format!("failed to read isurus.lock: {}", e),
        )
        .with_patch("run `isurus lock` to generate isurus.lock")]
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
                    format!("dependency '{}' in isurus.toml is missing from isurus.lock", dep_name),
                )
                .with_patch("run `isurus lock` to update isurus.lock"),
            );
            continue;
        };
        let mut caps_for_budget: Vec<String> = entry.capabilities.clone();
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
                                "dependency '{}' source conflict: isurus.toml declares a path dependency, isurus.lock pins a git dependency",
                                dep_name
                            ),
                        )
                        .with_patch("run `isurus lock` after verifying the intended dependency source"),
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
                                "dependency '{}' path conflict: isurus.toml specifies '{}', isurus.lock pins '{}'",
                                dep_name, rel_path, entry.path
                            ),
                        )
                        .with_patch("run `isurus lock` after verifying the intended dependency path"),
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
                                    "dependency '{}' version conflict: isurus.lock pins '{}', dependency declares '{}'",
                                    dep_name, locked_ver, actual_ver
                                ),
                            )
                            .with_patch("align dependency version or run `isurus lock` to update"),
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
                        .with_patch("revert the unexpected change or run `isurus lock` if the update is intentional"),
                    );
                }
                // Content checksum verification (skipped for legacy lockfiles
                // that predate SHA-256 checksums).
                if let Some(expected) = &entry.checksum {
                    match pkg::checksum_path_dep_in_project(&full_path, base_dir) {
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
                                        "revert the unexpected change or run `isurus lock` if the update is intentional",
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
                                "dependency '{}' source conflict: isurus.toml specifies git '{}', isurus.lock pins {:?}",
                                dep_name, url, entry.git
                            ),
                        )
                        .with_patch("run `isurus lock` after verifying the intended git URL"),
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
                                "dependency '{}' reference conflict: isurus.toml requests '{}', isurus.lock pins {:?}",
                                dep_name, requested, entry.reference
                            ),
                        )
                        .with_patch("run `isurus lock` to re-resolve the git dependency"),
                    );
                }
                let Some(rev) = entry.rev.as_deref() else {
                    diags.push(Diagnostic::new(
                        "E243_PKG_INVALID_LOCKFILE",
                        &lock_str,
                        1,
                        1,
                        format!("git dependency '{}' in isurus.lock is missing pinned 'rev'", dep_name),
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
                            .with_patch("run `isurus lock` to fetch the pinned commit"),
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
                                    "git dependency '{}' cache is at {}, but isurus.lock pins {}",
                                    dep_name, head, rev
                                ),
                            )
                            .with_patch("run `isurus lock` to restore the pinned commit"),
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
                        .with_patch("revert the unexpected change or run `isurus lock` if the update is intentional"),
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
                                    "git dependency '{}' in isurus.lock is missing a content checksum",
                                    dep_name
                                ),
                            )
                            .with_patch("run `isurus lock` to regenerate isurus.lock with SHA-256 checksums"),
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
                                        "the cached checkout was modified; remove it and run `isurus lock` to re-fetch",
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
                                    "dependency '{}' version conflict: isurus.lock pins '{}', dependency declares '{}'",
                                    dep_name, locked_ver, actual_ver
                                ),
                            )
                            .with_patch("align dependency version or run `isurus lock` to update"),
                        );
                    }
                }
            }
            DependencySpec::Registry {
                requirement,
                registry,
            } => {
                let url = registry::effective_registry_url(registry.as_deref());
                if entry.registry.as_deref() != Some(url.as_str()) {
                    diags.push(
                        Diagnostic::new(
                            "E242_PKG_VERSION_CONFLICT",
                            &lock_str,
                            1,
                            1,
                            format!(
                                "dependency '{}' registry conflict: isurus.toml resolves via '{}', isurus.lock pins {:?}",
                                dep_name, url, entry.registry
                            ),
                        )
                        .with_patch("run `isurus lock` after verifying the intended registry URL"),
                    );
                }
                if entry.reference.as_deref() != Some("registry") {
                    diags.push(Diagnostic::new(
                        "E243_PKG_INVALID_LOCKFILE",
                        &lock_str,
                        1,
                        1,
                        format!(
                            "registry dependency '{}' in isurus.lock must use reference = \"registry\"",
                            dep_name
                        ),
                    ));
                }
                match (requirement.parse::<VersionReq>(), entry.version.as_deref()) {
                    (Ok(req), Some(ver_str)) => match ver_str.parse::<Version>() {
                        Ok(v) => {
                            if !req.matches(&v) {
                                diags.push(Diagnostic::new(
                                    "E242_PKG_VERSION_CONFLICT",
                                    &lock_str,
                                    1,
                                    1,
                                    format!(
                                        "dependency '{}' version conflict: isurus.toml requires '{}', isurus.lock pins '{}'",
                                        dep_name, requirement, ver_str
                                    ),
                                ).with_patch("run `isurus lock` to resolve a compatible version"));
                            }
                        }
                        Err(e) => diags.push(Diagnostic::new(
                            "E243_PKG_INVALID_LOCKFILE",
                            &lock_str,
                            1,
                            1,
                            format!("invalid locked version '{}': {}", ver_str, e),
                        )),
                    },
                    _ => diags.push(Diagnostic::new(
                        "E243_PKG_INVALID_LOCKFILE",
                        &lock_str,
                        1,
                        1,
                        format!("registry dependency '{}' is missing exact version", dep_name),
                    )),
                }
                if let Some(actual_caps) =
                    verify_registry_node(base_dir, &lock_str, entry, &locked, &mut diags)
                {
                    caps_for_budget = actual_caps;
                }
            }
        }

        if let Some(allowed) = manifest.dep_caps.get(dep_name) {
            for c in &caps_for_budget {
                if !allowed.iter().any(|a| crate::checker::cap_satisfies(a, c)) {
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

    // Verify transitive registry nodes (not declared directly by the root).
    for entry in locked.iter().filter(|d| d.registry.is_some()) {
        if manifest.dependencies.contains_key(&entry.name) {
            continue;
        }
        if let Some(actual_caps) =
            verify_registry_node(base_dir, &lock_str, entry, &locked, &mut diags)
        {
            if let Some(allowed) = manifest.dep_caps.get(&entry.name) {
                for c in &actual_caps {
                    if !allowed.iter().any(|a| crate::checker::cap_satisfies(a, c)) {
                        diags.push(Diagnostic::new(
                            "E214_DEPENDENCY_CAP_EXCEEDED",
                            &lock_str,
                            1,
                            1,
                            format!(
                                "transitive dependency '{}' uses capability '{}' exceeding [dep_caps] budget {:?}",
                                entry.name, c, allowed
                            ),
                        ));
                    }
                }
            }
        }
    }
    if let Some(cycle) = registry_graph_has_cycle(&locked) {
        diags.push(Diagnostic::new(
            "E251_PKG_SOLVE_FAILED",
            &lock_str,
            1,
            1,
            format!("dependency cycle in isurus.lock: {}", cycle.join(" -> ")),
        ).with_patch("break the package dependency cycle and re-lock"));
    }

    if diags.is_empty() {
        Ok(locked)
    } else {
        Err(diags)
    }
}

/// Restores missing cached packages from pinned sources recorded in `isurus.lock`
/// without consulting the registry index or rewriting the lockfile.
pub fn fetch_locked(
    manifest_path: &Path,
    manifest: &Manifest,
) -> Result<Vec<LockedDep>, Vec<Diagnostic>> {
    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let lock_path = base_dir.join("isurus.lock");
    let lock_str = lock_path.to_string_lossy().to_string();
    let content = fs::read_to_string(&lock_path).map_err(|e| {
        vec![Diagnostic::new(
            "E243_PKG_INVALID_LOCKFILE",
            &lock_str,
            0,
            0,
            format!("failed to read isurus.lock: {}", e),
        )
        .with_patch("run `isurus lock` to generate isurus.lock")]
    })?;
    let locked = parse_lockfile(&lock_path, &content)?;
    let mut diags = Vec::new();
    for entry in &locked {
        if let Some(_url) = &entry.registry {
            let Some(ver_str) = &entry.version else {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    1,
                    1,
                    format!("registry dependency '{}' is missing version", entry.name),
                ));
                continue;
            };
            let Ok(version) = ver_str.parse::<Version>() else {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    1,
                    1,
                    format!("registry dependency '{}' has invalid version '{}'", entry.name, ver_str),
                ));
                continue;
            };
            let prefix = format!(
                ".isr/packages/{}/{}/",
                pkg::sanitize_dep_name(&entry.name),
                pkg::sanitize_dep_name(ver_str)
            );
            let Some(entry_rel) = entry.path.strip_prefix(&prefix) else {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    1,
                    1,
                    format!("registry dependency '{}' has invalid locked path '{}'", entry.name, entry.path),
                ));
                continue;
            };
            if entry_rel.is_empty()
                || entry_rel.contains('\\')
                || entry_rel
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == "..")
            {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    1,
                    1,
                    format!("registry dependency '{}' has unsafe locked path '{}'", entry.name, entry.path),
                ));
                continue;
            }
            let (Some(git), Some(rev), Some(checksum)) = (
                entry.git.clone(),
                entry.rev.clone(),
                entry.checksum.clone(),
            ) else {
                diags.push(Diagnostic::new(
                    "E243_PKG_INVALID_LOCKFILE",
                    &lock_str,
                    1,
                    1,
                    format!("registry dependency '{}' is missing git/rev/checksum", entry.name),
                ));
                continue;
            };
            let record = RegistryRecord {
                schema: 1,
                name: entry.name.clone(),
                version,
                version_str: ver_str.clone(),
                git,
                rev,
                entry: entry_rel.to_string(),
                checksum,
                dependencies: entry.dependencies.clone(),
                capabilities: None,
                provenance: BTreeMap::new(),
                signature: None,
                yanked: false,
                yank_reason: None,
            };
            if let Err(d) = registry::ensure_package_source(base_dir, &record) {
                diags.push(d);
            }
        } else if let (Some(git), Some(rev)) = (&entry.git, &entry.rev) {
            if entry.reference.as_deref() != Some("registry") {
                let cache_dir = pkg::git_cache_dir(base_dir, &entry.name);
                if let Err(e) = pkg::ensure_git_checkout(&cache_dir, git, rev) {
                    diags.push(Diagnostic::new(
                        "E240_PKG_FETCH_FAILED",
                        "isurus.lock",
                        1,
                        1,
                        format!(
                            "failed to fetch locked git dependency '{}' from '{}' at {}: {}",
                            entry.name, git, rev, e
                        ),
                    ));
                }
            }
        }
    }
    if !diags.is_empty() {
        return Err(diags);
    }
    verify_lockfile(manifest_path, manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_with_dep_caps(dep: &str, caps_toml: &str) -> Manifest {
        let dir = std::env::temp_dir().join(format!(
            "isurus_lockfile_ffi_test_{}_{}",
            std::process::id(),
            caps_toml.len()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("isurus.toml");
        fs::write(
            &path,
            format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nentry = \"main.isr\"\n[dep_caps]\n{} = {}\n",
                dep, caps_toml
            ),
        )
        .expect("write manifest");
        let manifest = Manifest::load(&path).expect("load manifest");
        let _ = fs::remove_dir_all(&dir);
        manifest
    }

    #[test]
    fn dep_caps_scoped_ffi_permits_match_and_rejects_mismatch() {
        let manifest = manifest_with_dep_caps("db", r#"["FFI(\"sqlite3\")"]"#);
        let entry = Path::new("deps/db/lib.isr");

        let mut ok_diags = Vec::new();
        enforce_dep_caps("db", &["FFI(\"sqlite3\")".to_string()], &manifest, entry, &mut ok_diags);
        assert!(ok_diags.is_empty(), "unexpected diags: {:?}", ok_diags);

        let mut bad_scope_diags = Vec::new();
        enforce_dep_caps("db", &["FFI(\"tls\")".to_string()], &manifest, entry, &mut bad_scope_diags);
        assert_eq!(bad_scope_diags.len(), 1);
        assert_eq!(bad_scope_diags[0].code, "E214_DEPENDENCY_CAP_EXCEEDED");

        let mut unscoped_diags = Vec::new();
        enforce_dep_caps("db", &["FFI".to_string()], &manifest, entry, &mut unscoped_diags);
        assert_eq!(unscoped_diags.len(), 1);
        assert_eq!(unscoped_diags[0].code, "E214_DEPENDENCY_CAP_EXCEEDED");
    }

    #[test]
    fn dep_caps_unscoped_ffi_remains_backward_compatible() {
        let manifest = manifest_with_dep_caps("legacy", r#"["FFI"]"#);
        let entry = Path::new("deps/legacy/lib.isr");

        let mut diags = Vec::new();
        enforce_dep_caps(
            "legacy",
            &["FFI".to_string(), "FFI(\"sqlite3\")".to_string()],
            &manifest,
            entry,
            &mut diags,
        );
        assert!(diags.is_empty(), "unexpected diags: {:?}", diags);
    }
    fn make_locked_dep(
        name: &str,
        version: Option<&str>,
        rev: Option<&str>,
        caps: &[&str],
    ) -> LockedDep {
        LockedDep {
            name: name.to_string(),
            path: format!("deps/{}.isr", name),
            version: version.map(|v| v.to_string()),
            hash: "fnv1a64:0123456789abcdef".to_string(),
            checksum: None,
            git: None,
            rev: rev.map(|r| r.to_string()),
            reference: None,
            registry: None,
            dependencies: BTreeMap::new(),
            capabilities: caps.iter().map(|c| c.to_string()).collect(),
        }
    }

    fn temp_project_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "isurus_lockfile_o02_{}_{}",
            std::process::id(),
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("deps")).expect("create temp project dirs");
        dir
    }

    #[test]
    fn compute_cap_changes_added_dep_with_and_without_caps() {
        let old_locked = Vec::new();
        let new_locked = vec![
            make_locked_dep("net_helper", Some("1.0.0"), None, &["FS.Read", "Net.Connect"]),
            make_locked_dep("pure_lib", Some("0.2.0"), None, &[]),
        ];

        let changes = compute_cap_changes(&old_locked, &new_locked);
        assert_eq!(changes.len(), 2);

        let net = &changes[0];
        assert_eq!(net.name, "net_helper");
        assert_eq!(net.old_version, None);
        assert_eq!(net.new_version.as_deref(), Some("1.0.0"));
        assert_eq!(net.diff.added, vec!["FS.Read", "Net.Connect"]);
        assert!(net.diff.removed.is_empty());
        assert!(net.diff.unchanged.is_empty());
        assert_eq!(net.diff.escalated, vec!["Net.Connect"]);
        assert!(net.diff.has_escalation());

        let pure = &changes[1];
        assert_eq!(pure.name, "pure_lib");
        assert_eq!(pure.old_version, None);
        assert_eq!(pure.new_version.as_deref(), Some("0.2.0"));
        assert!(pure.diff.added.is_empty());
        assert!(pure.diff.removed.is_empty());
        assert!(pure.diff.unchanged.is_empty());
        assert!(pure.diff.escalated.is_empty());
        assert!(!pure.diff.has_escalation());
    }

    #[test]
    fn compute_cap_changes_removed_dep_is_omitted() {
        let old_locked = vec![
            make_locked_dep("legacy", Some("1.0.0"), None, &["FS.Read"]),
            make_locked_dep("core", Some("1.0.0"), None, &["IO"]),
        ];
        let new_locked = vec![make_locked_dep("core", Some("1.0.0"), None, &["IO"])];

        let changes = compute_cap_changes(&old_locked, &new_locked);
        assert!(changes.is_empty(), "expected removed dep to be omitted: {:?}", changes);
    }

    #[test]
    fn compute_cap_changes_unchanged_dep_produces_no_diff() {
        let rev = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let old_locked = vec![make_locked_dep("core", Some("1.0.0"), Some(rev), &["IO", "FS.Read"])];
        let new_locked = vec![make_locked_dep("core", Some("1.0.0"), Some(rev), &["FS.Read", "IO"])];

        let changes = compute_cap_changes(&old_locked, &new_locked);
        assert!(changes.is_empty(), "expected no spurious diff: {:?}", changes);
    }

    #[test]
    fn compute_cap_changes_escalation_and_reduction() {
        let old_locked = vec![
            make_locked_dep("esc", Some("1.0.0"), None, &["FS.Read"]),
            make_locked_dep(
                "red",
                Some("1.0.0"),
                None,
                &["FS.Read", "Net.Connect", "FS.Write"],
            ),
        ];
        let new_locked = vec![
            make_locked_dep("esc", Some("1.1.0"), None, &["FS.Read", "Net.Connect"]),
            make_locked_dep("red", Some("1.1.0"), None, &["FS.Read"]),
        ];

        let changes = compute_cap_changes(&old_locked, &new_locked);
        assert_eq!(changes.len(), 2);

        let esc = &changes[0];
        assert_eq!(esc.name, "esc");
        assert_eq!(esc.old_version.as_deref(), Some("1.0.0"));
        assert_eq!(esc.new_version.as_deref(), Some("1.1.0"));
        assert_eq!(esc.diff.added, vec!["Net.Connect"]);
        assert!(esc.diff.removed.is_empty());
        assert_eq!(esc.diff.unchanged, vec!["FS.Read"]);
        assert_eq!(esc.diff.escalated, vec!["Net.Connect"]);
        assert!(esc.diff.has_escalation());

        let red = &changes[1];
        assert_eq!(red.name, "red");
        assert_eq!(red.old_version.as_deref(), Some("1.0.0"));
        assert_eq!(red.new_version.as_deref(), Some("1.1.0"));
        assert!(red.diff.added.is_empty());
        assert_eq!(red.diff.removed, vec!["FS.Write", "Net.Connect"]);
        assert_eq!(red.diff.unchanged, vec!["FS.Read"]);
        assert!(red.diff.escalated.is_empty());
        assert!(!red.diff.has_escalation());
    }

    #[test]
    fn generate_lockfile_with_options_dry_run_does_not_create_lockfile() {
        let dir = temp_project_dir("dry_run_create");
        let manifest_path = dir.join("isurus.toml");
        let dep_path = dir.join("deps/helper.isr");
        let lock_path = dir.join("isurus.lock");

        fs::write(&dep_path, "mod helper
pub fn read_it() -> i64 uses [FS.Read] { return 1 }
")
            .expect("write dep");
        fs::write(
            &manifest_path,
            r#"[package]
name = "app"
version = "0.1.0"
entry = "main.isr"
[dependencies]
helper = "deps/helper.isr"
"#,
        )
        .expect("write manifest");
        let manifest = Manifest::load(&manifest_path).expect("load manifest");

        let opts = UpdateOptions {
            dry_run: true,
            ..Default::default()
        };
        let res = generate_lockfile_with_options(&manifest_path, &manifest, &opts)
            .expect("dry_run lockfile generation");

        assert!(!lock_path.exists(), "dry_run must not create isurus.lock");
        assert!(res.old_locked.is_empty());
        assert_eq!(res.new_locked.len(), 1);
        assert_eq!(res.new_locked[0].name, "helper");
        assert_eq!(res.new_locked[0].capabilities, vec!["FS.Read"]);
        assert_eq!(res.cap_changes.len(), 1);
        assert_eq!(res.cap_changes[0].diff.added, vec!["FS.Read"]);
        assert!(!res.cap_changes[0].diff.has_escalation());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_lockfile_with_options_dry_run_preserves_existing_lockfile() {
        let dir = temp_project_dir("dry_run_preserve");
        let manifest_path = dir.join("isurus.toml");
        let dep_path = dir.join("deps/helper.isr");
        let lock_path = dir.join("isurus.lock");

        fs::write(&dep_path, "mod helper
pub fn read_it() -> i64 uses [FS.Read] { return 1 }
")
            .expect("write initial dep");
        fs::write(
            &manifest_path,
            r#"[package]
name = "app"
version = "0.1.0"
entry = "main.isr"
[dependencies]
helper = "deps/helper.isr"
"#,
        )
        .expect("write manifest");
        let manifest = Manifest::load(&manifest_path).expect("load manifest");

        generate_lockfile_with_options(&manifest_path, &manifest, &UpdateOptions::default())
            .expect("write initial lockfile");
        let original_lock = fs::read_to_string(&lock_path).expect("read initial lockfile");

        fs::write(
            &dep_path,
            "mod helper
pub fn read_it() -> i64 uses [FS.Read, Net.Connect] { return 1 }
",
        )
        .expect("write updated dep");

        let opts = UpdateOptions {
            dry_run: true,
            ..Default::default()
        };
        let res = generate_lockfile_with_options(&manifest_path, &manifest, &opts)
            .expect("dry_run update");

        let after_lock = fs::read_to_string(&lock_path).expect("read lockfile after dry_run");
        assert_eq!(
            after_lock, original_lock,
            "dry_run must not modify existing isurus.lock"
        );
        assert_eq!(res.old_locked.len(), 1);
        assert_eq!(res.old_locked[0].capabilities, vec!["FS.Read"]);
        assert_eq!(res.new_locked.len(), 1);
        assert_eq!(
            res.new_locked[0].capabilities,
            vec!["FS.Read", "Net.Connect"]
        );
        assert_eq!(res.cap_changes.len(), 1);
        assert_eq!(res.cap_changes[0].name, "helper");
        assert_eq!(res.cap_changes[0].diff.added, vec!["Net.Connect"]);
        assert_eq!(res.cap_changes[0].diff.escalated, vec!["Net.Connect"]);
        assert!(res.cap_changes[0].diff.has_escalation());

        let _ = fs::remove_dir_all(&dir);
    }
}
