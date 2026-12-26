//! Dependency content checksums (pure-Rust SHA-256) and git dependency fetching.
//!
//! Git commands are always invoked with argument vectors via `std::process::Command`
//! (never through a shell), so dependency URLs/refs cannot inject commands.

use crate::diag::Diagnostic;
use crate::lexer;
use crate::manifest::GitReference;
use crate::parser;
use crate::sha256::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Converts a path to a stable forward-slash relative key.
pub fn normalize_rel(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    s.trim_start_matches("./").to_string()
}

/// Computes the content checksum (`sha256:<hex>`) over a sorted map of
/// relative POSIX path -> file bytes. Deterministic across platforms.
pub fn hash_tree(entries: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Sha256::new();
    h.update(b"isurus-dep-tree-v1\n");
    for (key, bytes) in entries {
        h.update(key.as_bytes());
        h.update(&[0u8]);
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    }
    format!("sha256:{}", h.finalize_hex())
}

/// Collects a module file plus all transitively imported `.isr` modules,
/// keyed by path relative to the entry file's directory.
pub fn collect_module_tree(root_file: &Path) -> Result<BTreeMap<String, Vec<u8>>, Diagnostic> {
    let base_dir = root_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    collect_module_file(root_file, &base_dir, &mut out, &mut seen)?;
    Ok(out)
}

fn collect_module_file(
    file: &Path,
    base_dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    seen: &mut Vec<PathBuf>,
) -> Result<(), Diagnostic> {
    let key_path = fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    if seen.contains(&key_path) {
        return Ok(());
    }
    seen.push(key_path);
    let bytes = fs::read(file).map_err(|e| {
        Diagnostic::new(
            "E001_IO_ERROR",
            file.to_string_lossy().as_ref(),
            0,
            0,
            format!("failed to read dependency source '{}': {}", file.display(), e),
        )
    })?;
    let rel = file.strip_prefix(base_dir).unwrap_or(file);
    let key = normalize_rel(rel);
    out.insert(key, bytes.clone());

    // Best-effort import discovery: if the file cannot be parsed, still checksum
    // its bytes (the compiler will report the syntax error separately).
    let text = String::from_utf8_lossy(&bytes);
    let file_str = file.to_string_lossy().to_string();
    if let Ok(tokens) = lexer::tokenize(&file_str, &text) {
        if let Ok(module) = parser::parse_module(&file_str, &tokens) {
            let parent = file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            for imp in &module.imports {
                let dep_path = parent.join(format!("{}.isr", imp.name));
                if dep_path.exists() {
                    collect_module_file(&dep_path, base_dir, out, seen)?;
                }
            }
        }
    }
    Ok(())
}

/// Collects every file in a directory tree (excluding `.git`), keyed by
/// relative POSIX path. Used for fetched git dependency checkouts.
pub fn collect_dir_tree(root_dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, Diagnostic> {
    let mut out = BTreeMap::new();
    walk_dir(root_dir, root_dir, &mut out)?;
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), Diagnostic> {
    let rd = fs::read_dir(dir).map_err(|e| {
        Diagnostic::new(
            "E001_IO_ERROR",
            dir.to_string_lossy().as_ref(),
            0,
            0,
            format!("failed to read dependency directory '{}': {}", dir.display(), e),
        )
    })?;
    for entry in rd.flatten() {
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            // Hash symlink targets as text instead of following them (avoids cycles
            // and host-path leakage into checksums).
            if let Ok(target) = fs::read_link(&path) {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                out.insert(normalize_rel(rel), target.to_string_lossy().as_bytes().to_vec());
            }
            continue;
        }
        if meta.is_dir() {
            walk_dir(root, &path, out)?;
        } else if meta.is_file() {
            let bytes = fs::read(&path).map_err(|e| {
                Diagnostic::new(
                    "E001_IO_ERROR",
                    path.to_string_lossy().as_ref(),
                    0,
                    0,
                    format!("failed to read dependency file '{}': {}", path.display(), e),
                )
            })?;
            let rel = path.strip_prefix(root).unwrap_or(&path);
            out.insert(normalize_rel(rel), bytes);
        }
    }
    Ok(())
}

/// Returns true if a directory tree contains any symlink (registry packages
/// reject symlinks so checksum verification covers exactly the loaded files).
pub fn tree_has_symlink(root: &Path) -> Result<bool, Diagnostic> {
    let rd = fs::read_dir(root).map_err(|e| {
        Diagnostic::new(
            "E001_IO_ERROR",
            root.to_string_lossy().as_ref(),
            0,
            0,
            format!("failed to read dependency directory '{}': {}", root.display(), e),
        )
    })?;
    for entry in rd.flatten() {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            Diagnostic::new(
                "E001_IO_ERROR",
                path.to_string_lossy().as_ref(),
                0,
                0,
                format!("failed to inspect dependency path '{}': {}", path.display(), e),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Ok(true);
        }
        if meta.is_dir() && tree_has_symlink(&path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Content checksum for a path dependency (entry file + imported modules).
#[allow(dead_code)]
pub fn checksum_path_dep(entry_file: &Path) -> Result<String, Diagnostic> {
    let tree = collect_module_tree(entry_file)?;
    Ok(hash_tree(&tree))
}

/// Content checksum for a path dependency relative to a consuming project
/// directory. Includes the dependency's own `isurus.toml` when present and
/// distinct from `consumer_base_dir` (so single-file deps placed inside the
/// consumer project directory are not invalidated by edits to the consumer's
/// manifest).
pub fn checksum_path_dep_in_project(
    entry_file: &Path,
    consumer_base_dir: &Path,
) -> Result<String, Diagnostic> {
    let mut tree = collect_module_tree(entry_file)?;
    let entry_dir = entry_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_entry = fs::canonicalize(entry_dir).unwrap_or_else(|_| entry_dir.to_path_buf());
    let canon_consumer =
        fs::canonicalize(consumer_base_dir).unwrap_or_else(|_| consumer_base_dir.to_path_buf());
    if canon_entry != canon_consumer {
        let dep_manifest = entry_dir.join("isurus.toml");
        if dep_manifest.is_file() {
            if let Ok(bytes) = fs::read(&dep_manifest) {
                tree.insert("isurus.toml".to_string(), bytes);
            }
        }
    }
    Ok(hash_tree(&tree))
}

/// Content checksum for a git dependency checkout directory (excluding `.git`).
pub fn checksum_git_checkout(checkout_dir: &Path) -> Result<String, Diagnostic> {
    let tree = collect_dir_tree(checkout_dir)?;
    Ok(hash_tree(&tree))
}

pub fn is_valid_sha256_checksum(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// Returns the project-local cache directory for a fetched git dependency.
pub fn git_cache_dir(project_dir: &Path, dep_name: &str) -> PathBuf {
    project_dir.join(".isr").join("deps").join(sanitize_dep_name(dep_name))
}

pub fn sanitize_dep_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        out = "dep".to_string();
    }
    out
}

pub(crate) fn run_git(args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute 'git': {}", e))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("git {} exited with status {:?}", args.join(" "), output.status.code())
        } else {
            stderr
        })
    }
}

pub(crate) fn run_git_in(dir: &Path, args: &[&str]) -> Result<String, String> {
    let dir_str = dir.to_string_lossy().to_string();
    let mut full: Vec<&str> = vec!["-C", &dir_str];
    full.extend_from_slice(args);
    run_git(&full)
}

/// Returns the commit currently checked out in `cache_dir`, if it is a git checkout.
pub fn checkout_head_rev(cache_dir: &Path) -> Option<String> {
    if !cache_dir.join(".git").exists() {
        return None;
    }
    run_git_in(cache_dir, &["rev-parse", "HEAD"]).ok().map(|s| s.trim().to_string())
}

pub(crate) fn is_full_hex_sha(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Resolves a tag/branch/rev/HEAD against a remote repository to a full commit SHA.
pub fn resolve_git_rev(url: &str, reference: &GitReference) -> Result<String, String> {
    if let GitReference::Rev(r) = reference {
        if is_full_hex_sha(r) {
            return Ok(r.to_ascii_lowercase());
        }
    }
    let patterns: Vec<String> = match reference {
        GitReference::Tag(t) => vec![
            format!("refs/tags/{}", t),
            format!("refs/tags/{}^{{}}", t),
            t.clone(),
        ],
        GitReference::Branch(b) => vec![format!("refs/heads/{}", b), b.clone()],
        GitReference::Rev(r) => vec![r.clone(), format!("{}^{{}}", r)],
        GitReference::Default => vec!["HEAD".to_string()],
    };
    let mut args: Vec<&str> = vec!["ls-remote", "--", url];
    for p in &patterns {
        args.push(p.as_str());
    }
    let out = run_git(&args)?;
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(sha), Some(refname)) = (parts.next(), parts.next()) {
            if is_full_hex_sha(sha) {
                map.insert(refname.to_string(), sha.to_ascii_lowercase());
            }
        }
    }
    match reference {
        GitReference::Tag(t) => {
            if let Some(sha) = map.get(&format!("refs/tags/{}^{{}}", t)) {
                return Ok(sha.clone());
            }
            if let Some(sha) = map.get(&format!("refs/tags/{}", t)) {
                return Ok(sha.clone());
            }
            if let Some(sha) = map.get(t) {
                return Ok(sha.clone());
            }
        }
        GitReference::Branch(b) => {
            if let Some(sha) = map.get(&format!("refs/heads/{}", b)) {
                return Ok(sha.clone());
            }
            if let Some(sha) = map.get(b) {
                return Ok(sha.clone());
            }
        }
        GitReference::Rev(r) => {
            if let Some(sha) = map.get(&format!("{}^{{}}", r)) {
                return Ok(sha.clone());
            }
            if let Some(sha) = map.get(r) {
                return Ok(sha.clone());
            }
            if is_full_hex_sha(r) {
                return Ok(r.to_ascii_lowercase());
            }
        }
        GitReference::Default => {
            if let Some(sha) = map.get("HEAD") {
                return Ok(sha.clone());
            }
        }
    }
    let desc = match reference {
        GitReference::Tag(t) => format!("tag '{}'", t),
        GitReference::Branch(b) => format!("branch '{}'", b),
        GitReference::Rev(r) => format!("rev '{}'", r),
        GitReference::Default => "HEAD".to_string(),
    };
    Err(format!("could not resolve {} in '{}'", desc, url))
}

/// Ensures `cache_dir` contains a checkout at exactly `rev`, fetching from `url`
/// only when the pinned commit is not already present locally (offline-friendly).
pub fn ensure_git_checkout(cache_dir: &Path, url: &str, rev: &str) -> Result<(), String> {
    if checkout_head_rev(cache_dir).as_deref() == Some(rev) {
        return Ok(());
    }
    if cache_dir.join(".git").exists() {
        // Try to obtain the commit from the existing clone first (works offline
        // if the object is already present, otherwise fetches from origin).
        let _ = run_git_in(cache_dir, &["fetch", "--quiet", "--tags", "origin"]);
        if run_git_in(
            cache_dir,
            &["-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", rev],
        )
        .is_ok()
            && checkout_head_rev(cache_dir).as_deref() == Some(rev)
        {
            return Ok(());
        }
        let _ = fs::remove_dir_all(cache_dir);
    } else if cache_dir.exists() {
        let _ = fs::remove_dir_all(cache_dir);
    }

    if let Some(parent) = cache_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {}", parent.display(), e))?;
    }
    let name = cache_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("dep");
    let tmp = cache_dir.with_file_name(format!("{}.tmp-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let tmp_str = tmp.to_string_lossy().to_string();
    run_git(&["clone", "--quiet", "--no-checkout", "--", url, &tmp_str]).map_err(|e| {
        let _ = fs::remove_dir_all(&tmp);
        format!("git clone of '{}' failed: {}", url, e)
    })?;
    // Preserve repository bytes on checkout so content checksums are stable
    // across platforms regardless of a user's global core.autocrlf setting.
    let _ = run_git_in(&tmp, &["config", "core.autocrlf", "false"]);
    if let Err(e) = run_git_in(
        &tmp,
        &["-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", rev],
    ) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("git checkout of '{}' at {} failed: {}", url, rev, e));
    }
    if fs::rename(&tmp, cache_dir).is_err() {
        // Another process may have populated the cache concurrently.
        let _ = fs::remove_dir_all(cache_dir);
        if fs::rename(&tmp, cache_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!("failed to move fetched dependency into '{}'", cache_dir.display()));
        }
    }
    Ok(())
}

