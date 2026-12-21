//! Project-local incremental build cache (`.yant/cache/`).
//!
//! The cache key is a SHA-256 fingerprint over: compiler version, all involved
//! source files (root + imported modules + path dependencies), `yant.toml`
//! content, `yant.lock` content, effective policy, build flags, target triple,
//! and output path. Any change invalidates the entry.

use crate::manifest::{DependencySpec, Manifest};
use crate::pkg;
use crate::sha256::{sha256_hex, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub fn cache_dir(project_root: &Path) -> PathBuf {
    project_root.join(".yant").join("cache")
}

pub fn artifact_path(project_root: &Path, fingerprint: &str) -> PathBuf {
    cache_dir(project_root).join(format!("{}.bin", fingerprint))
}

fn feed(h: &mut Sha256, tag: &str, data: &[u8]) {
    h.update(tag.as_bytes());
    h.update(&[0]);
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
    h.update(&[0xff]);
}

fn feed_file_tree(h: &mut Sha256, tag: &str, root_file: &Path) {
    match pkg::collect_module_tree(root_file) {
        Ok(tree) => {
            h.update(tag.as_bytes());
            h.update(&[0]);
            for (k, bytes) in tree {
                h.update(k.as_bytes());
                h.update(&[0]);
                h.update(&(bytes.len() as u64).to_le_bytes());
                h.update(&bytes);
            }
            h.update(&[0xff]);
        }
        Err(_) => {
            // Missing/unreadable files: fall back to path-only marker so the cache
            // still invalidates if the path changes (build itself will error).
            feed(h, tag, root_file.to_string_lossy().as_bytes());
        }
    }
}

fn feed_dir_tree(h: &mut Sha256, tag: &str, root: &Path) {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &p, out);
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, p));
            }
        }
    }
    if !root.is_dir() {
        return;
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    h.update(tag.as_bytes());
    h.update(&[0]);
    for (rel, path) in files {
        let bytes = fs::read(&path).unwrap_or_default();
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    h.update(&[0xff]);
}

/// Computes the build fingerprint. Returns `None` if the root source cannot be
/// read (cache is bypassed and the compiler reports the error).
#[allow(clippy::too_many_arguments)]
pub fn compute_fingerprint(
    compiler_version: &str,
    source_path: &str,
    out_path: &Path,
    manifest_path: Option<&Path>,
    manifest: Option<&Manifest>,
    flags: &[String],
    policy_hdr: &str,
    target: Option<&str>,
) -> Option<String> {
    let root = Path::new(source_path);
    if !root.exists() {
        return None;
    }
    let mut h = Sha256::new();
    feed(&mut h, "compiler", compiler_version.as_bytes());
    let out_norm = pkg::normalize_rel(out_path);
    feed(&mut h, "out", out_norm.as_bytes());
    feed(
        &mut h,
        "target",
        target.unwrap_or("<host>").as_bytes(),
    );
    feed(&mut h, "policy", policy_hdr.as_bytes());
    for f in flags {
        feed(&mut h, "flag", f.as_bytes());
    }

    feed_file_tree(&mut h, "root", root);

    if let Some(mp) = manifest_path {
        let mcontent = fs::read_to_string(mp).unwrap_or_default();
        feed(&mut h, "manifest", mcontent.as_bytes());
        let base_dir = mp.parent().unwrap_or_else(|| Path::new("."));
        let lock_path = base_dir.join("yant.lock");
        let lcontent = fs::read_to_string(&lock_path).unwrap_or_default();
        feed(&mut h, "lock", lcontent.as_bytes());
        if let Some(m) = manifest {
            for (name, spec) in &m.dependencies {
                if let DependencySpec::Path { path } = spec {
                    let full = if Path::new(path).is_absolute() {
                        PathBuf::from(path)
                    } else {
                        base_dir.join(path)
                    };
                    feed(&mut h, "dep-name", name.as_bytes());
                    feed_file_tree(&mut h, "dep", &full);
                }
            }
            feed_dir_tree(&mut h, "registry-packages", &base_dir.join(".yant").join("packages"));
        }
    }

    Some(sha256_hex(&h.finalize()))
}

/// Attempts to reuse a cached artifact for `fingerprint`, copying it to
/// `final_out`. Returns true on a cache hit.
pub fn try_hit(project_root: &Path, fingerprint: &str, final_out: &Path) -> bool {
    let artifact = artifact_path(project_root, fingerprint);
    if !artifact.is_file() {
        return false;
    }
    let tmp = sibling_tmp(final_out);
    if fs::copy(&artifact, &tmp).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    if fs::rename(&tmp, final_out).is_err() {
        let _ = fs::remove_file(final_out);
        if fs::rename(&tmp, final_out).is_err() {
            let _ = fs::remove_file(&tmp);
            return false;
        }
    }
    true
}

/// Stores a freshly built artifact under `.yant/cache/<fingerprint>.bin`
/// using a temp-file-then-rename sequence for crash/concurrency safety.
pub fn store_artifact(project_root: &Path, fingerprint: &str, final_out: &Path) {
    let dir = cache_dir(project_root);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let artifact = artifact_path(project_root, fingerprint);
    let tmp = dir.join(format!(
        "{}.tmp-{}",
        fingerprint,
        std::process::id()
    ));
    if fs::copy(final_out, &tmp).is_err() {
        let _ = fs::remove_file(&tmp);
        return;
    }
    if fs::rename(&tmp, &artifact).is_err() {
        // Windows cannot rename over an existing file; replace atomically-ish.
        let _ = fs::remove_file(&artifact);
        if fs::rename(&tmp, &artifact).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn sibling_tmp(final_out: &Path) -> PathBuf {
    let name = final_out
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("out");
    final_out.with_file_name(format!(".{}.tmp-{}", name, std::process::id()))
}
