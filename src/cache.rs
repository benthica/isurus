//! Project-local incremental build cache (`.isr/cache/`).
//!
//! The cache key is a SHA-256 fingerprint over: compiler version, all involved
//! source files (root + imported modules + path dependencies), `isurus.toml`
//! content, `isurus.lock` content, effective policy, build flags, target triple,
//! and output path. Any change invalidates the entry.

use crate::manifest::{DependencySpec, Manifest};
use crate::pkg;
use crate::sha256::{sha256_hex, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const GC_LOCK_STALE_SECS: u64 = 3600;
const STALE_MARKER_SECS: u64 = 3600;

static TOMBSTONE_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn cache_dir(project_root: &Path) -> PathBuf {
    project_root.join(".isr").join("cache")
}

pub fn modules_dir(project_root: &Path) -> PathBuf {
    cache_dir(project_root).join("modules")
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModuleCacheStats {
    pub ast_hits: usize,
    pub ast_misses: usize,
    pub check_hits: usize,
}

static MOD_AST_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static MOD_AST_MISSES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static MOD_CHECK_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

static AST_MEM_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, (crate::ast::Module, String)>>,
> = std::sync::OnceLock::new();

pub fn module_stats() -> ModuleCacheStats {
    ModuleCacheStats {
        ast_hits: MOD_AST_HITS.load(Ordering::Relaxed),
        ast_misses: MOD_AST_MISSES.load(Ordering::Relaxed),
        check_hits: MOD_CHECK_HITS.load(Ordering::Relaxed),
    }
}

#[allow(dead_code)]
pub fn reset_module_stats() {
    MOD_AST_HITS.store(0, Ordering::Relaxed);
    MOD_AST_MISSES.store(0, Ordering::Relaxed);
    MOD_CHECK_HITS.store(0, Ordering::Relaxed);
}

pub fn compute_module_source_hash(path_str: &str, src: &str) -> String {
    let mut h = Sha256::new();
    feed(&mut h, "compiler", env!("CARGO_PKG_VERSION").as_bytes());
    feed(&mut h, "path", path_str.as_bytes());
    feed(&mut h, "src", src.as_bytes());
    sha256_hex(&h.finalize())
}

/// Computes a deterministic SHA-256 hash of a module's public interface
/// (imports, pub structs, pub enums, pub traits, pub fn signatures, capabilities, and contracts),
/// intentionally excluding function bodies so body-only edits trigger early cutoff.
pub fn compute_module_iface_hash(module: &crate::ast::Module) -> String {
    let mut h = Sha256::new();
    for imp in &module.imports {
        feed(&mut h, "imp", imp.name.as_bytes());
    }
    for s in &module.structs {
        if !s.is_pub {
            continue;
        }
        feed(&mut h, "pub_struct", s.name.as_bytes());
        feed(&mut h, "linear", if s.is_linear { b"1" } else { b"0" });
        for tp in &s.type_params {
            feed(&mut h, "tp", tp.as_bytes());
        }
        for f in &s.fields {
            feed(&mut h, "field", f.name.as_bytes());
            feed(&mut h, "fty", f.ty.display().as_bytes());
        }
    }
    for e in &module.enums {
        if !e.is_pub {
            continue;
        }
        feed(&mut h, "pub_enum", e.name.as_bytes());
        for tp in &e.type_params {
            feed(&mut h, "tp", tp.as_bytes());
        }
        for v in &e.variants {
            feed(&mut h, "var", v.name.as_bytes());
            if let Some(p) = &v.payload {
                feed(&mut h, "vty", p.display().as_bytes());
            }
        }
    }
    for tr in &module.traits {
        if !tr.is_pub {
            continue;
        }
        feed(&mut h, "pub_trait", tr.name.as_bytes());
        for m in &tr.methods {
            feed(&mut h, "tm", m.name.as_bytes());
            feed(&mut h, "tret", m.ret_ty.display().as_bytes());
        }
    }
    for f in &module.functions {
        if !f.is_pub {
            continue;
        }
        feed(&mut h, "pub_fn", f.name.as_bytes());
        for tp in &f.type_params {
            feed(&mut h, "tp", tp.as_bytes());
        }
        for p in &f.params {
            feed(&mut h, "p", p.name.as_bytes());
            feed(&mut h, "pty", p.ty.display().as_bytes());
        }
        feed(&mut h, "ret", f.ret_ty.display().as_bytes());
        for u in &f.uses {
            feed(&mut h, "uses", u.as_bytes());
        }
        for pre in &f.pre {
            feed(&mut h, "pre", pre.raw.as_bytes());
        }
        for post in &f.post {
            feed(&mut h, "post", post.raw.as_bytes());
        }
    }
    sha256_hex(&h.finalize())
}

pub fn get_cached_ast(source_hash: &str) -> Option<(crate::ast::Module, String)> {
    let cache = AST_MEM_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let guard = cache.lock().ok()?;
    if let Some(hit) = guard.get(source_hash) {
        MOD_AST_HITS.fetch_add(1, Ordering::Relaxed);
        return Some(hit.clone());
    }
    MOD_AST_MISSES.fetch_add(1, Ordering::Relaxed);
    None
}

pub fn put_cached_ast(
    project_root: Option<&Path>,
    source_hash: &str,
    module: &crate::ast::Module,
) -> String {
    let iface_hash = compute_module_iface_hash(module);
    if let Some(root) = project_root {
        let dir = modules_dir(root);
        if fs::create_dir_all(&dir).is_ok() {
            let iface_path = dir.join(format!("{}.iface", source_hash));
            let _ = fs::write(&iface_path, format!("iface={}\n", iface_hash));
        }
    }
    let cache = AST_MEM_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 2048 {
            guard.clear();
        }
        guard.insert(source_hash.to_string(), (module.clone(), iface_hash.clone()));
    }
    iface_hash
}

pub fn compute_module_check_key(
    root_source_hash: &str,
    dep_iface_hashes: &[String],
    policy_hdr: &str,
) -> String {
    let mut h = Sha256::new();
    feed(&mut h, "compiler", env!("CARGO_PKG_VERSION").as_bytes());
    feed(&mut h, "root", root_source_hash.as_bytes());
    for ih in dep_iface_hashes {
        feed(&mut h, "dep_iface", ih.as_bytes());
    }
    feed(&mut h, "policy", policy_hdr.as_bytes());
    sha256_hex(&h.finalize())
}

pub fn try_hit_module_check(project_root: &Path, check_key: &str) -> bool {
    let p = modules_dir(project_root).join(format!("{}.check", check_key));
    if fs::read_to_string(&p).map(|s| s.trim() == "ok").unwrap_or(false) {
        MOD_CHECK_HITS.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    false
}

pub fn store_module_check(project_root: &Path, check_key: &str, ok: bool) {
    if !ok {
        return;
    }
    let dir = modules_dir(project_root);
    if fs::create_dir_all(&dir).is_ok() {
        let p = dir.join(format!("{}.check", check_key));
        let _ = fs::write(&p, "ok\n");
    }
}

pub fn atime_dir(project_root: &Path) -> PathBuf {
    cache_dir(project_root).join(".atime")
}

pub fn atime_path(project_root: &Path, fingerprint: &str) -> PathBuf {
    atime_dir(project_root).join(fingerprint)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn file_mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn touch_atime(project_root: &Path, fingerprint: &str) {
    let dir = atime_dir(project_root);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join(fingerprint);
    let _ = fs::write(&path, format!("{}\n", now_unix_secs()));
}

fn read_atime_secs(project_root: &Path, fingerprint: &str, artifact: &Path) -> u64 {
    let ap = atime_path(project_root, fingerprint);
    if let Ok(text) = fs::read_to_string(&ap) {
        if let Ok(ts) = text.trim().parse::<u64>() {
            return ts;
        }
    }
    file_mtime_secs(artifact).unwrap_or(0)
}

struct GcLock {
    path: PathBuf,
}

impl Drop for GcLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn is_stale_lock(lock_path: &Path, now: u64, stale_secs: u64) -> bool {
    if let Ok(text) = fs::read_to_string(lock_path) {
        let parts: Vec<&str> = text.split_whitespace().collect();
        if let Some(ts_str) = parts.get(1) {
            if let Ok(ts) = ts_str.parse::<u64>() {
                return now.saturating_sub(ts) > stale_secs;
            }
        }
    }
    file_mtime_secs(lock_path)
        .map(|ts| now.saturating_sub(ts) > stale_secs)
        .unwrap_or(false)
}

fn acquire_gc_lock(dir: &Path, now: u64) -> Result<GcLock, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create cache dir {}: {}", dir.display(), e))?;
    let lock_path = dir.join(".gc.lock");
    for attempt in 0..2 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{} {}", std::process::id(), now);
                return Ok(GcLock { path: lock_path });
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if attempt == 0 && is_stale_lock(&lock_path, now, GC_LOCK_STALE_SECS) {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                return Err(format!(
                    "cache gc already in progress (lock held: {})",
                    lock_path.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "failed to acquire cache gc lock {}: {}",
                    lock_path.display(),
                    e
                ));
            }
        }
    }
    Err(format!(
        "failed to acquire cache gc lock {}",
        lock_path.display()
    ))
}

struct UseLease {
    path: PathBuf,
}

impl Drop for UseLease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_use_lease(project_root: &Path, fingerprint: &str) -> Option<UseLease> {
    let dir = cache_dir(project_root);
    let path = dir.join(format!("{}.use-{}", fingerprint, std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .ok()?;
    let _ = writeln!(f, "{}", now_unix_secs());
    Some(UseLease { path })
}

fn atomic_unlink(dir: &Path, path: &Path, tag: &str) -> Result<(), String> {
    let seq = TOMBSTONE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tombstone = dir.join(format!(".tombstone-{}-{}-{}", tag, std::process::id(), seq));
    if let Err(e) = fs::rename(path, &tombstone) {
        if e.kind() == ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!(
            "failed to rename {} to tombstone: {}",
            path.display(),
            e
        ));
    }
    let _ = fs::remove_file(&tombstone);
    Ok(())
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
        let lock_path = base_dir.join("isurus.lock");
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
            feed_dir_tree(&mut h, "registry-packages", &base_dir.join(".isr").join("packages"));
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
    let _lease = acquire_use_lease(project_root, fingerprint);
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
    touch_atime(project_root, fingerprint);
    true
}

/// Stores a freshly built artifact under `.isr/cache/<fingerprint>.bin`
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
            return;
        }
    }
    touch_atime(project_root, fingerprint);
}

fn sibling_tmp(final_out: &Path) -> PathBuf {
    let name = final_out
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("out");
    final_out.with_file_name(format!(".{}.tmp-{}", name, std::process::id()))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub dry_run: bool,
    pub kept: usize,
    pub evicted_age: usize,
    pub evicted_size: usize,
    pub freed_bytes: u64,
    pub reaped_stale: usize,
    pub cleaned_atime: usize,
    pub skipped_protected: usize,
    pub skipped_leased: usize,
    pub remaining_bytes: u64,
}

fn is_hex16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn collect_protected_from_file(path: &Path, out: &mut HashSet<String>) {
    if path.extension().and_then(|e| e.to_str()) != Some("isr_hash") {
        return;
    }
    if let Ok(content) = fs::read_to_string(path) {
        let trimmed = content.trim();
        if is_hex16(trimmed) {
            out.insert(trimmed.to_ascii_lowercase());
        }
    }
}

fn walk_target_for_hashes(dir: &Path, out: &mut HashSet<String>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_target_for_hashes(&path, out);
        } else if meta.is_file() {
            collect_protected_from_file(&path, out);
        }
    }
}

fn collect_protected_prefixes(project_root: &Path) -> HashSet<String> {
    let mut protected = HashSet::new();
    if let Ok(rd) = fs::read_dir(project_root) {
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                collect_protected_from_file(&path, &mut protected);
            }
        }
    }
    let target_dir = project_root.join("target");
    if target_dir.is_dir() {
        walk_target_for_hashes(&target_dir, &mut protected);
    }
    protected
}

fn is_stale_marker(path: &Path, now: u64) -> bool {
    // For .use-* markers we also accept a unix timestamp written in the file.
    if let Ok(text) = fs::read_to_string(path) {
        let trimmed = text.trim();
        if let Ok(ts) = trimmed.parse::<u64>() {
            return now.saturating_sub(ts) > STALE_MARKER_SECS;
        }
    }
    file_mtime_secs(path)
        .map(|ts| now.saturating_sub(ts) > STALE_MARKER_SECS)
        .unwrap_or(false)
}

#[derive(Debug)]
struct CacheEntry {
    fingerprint: String,
    path: PathBuf,
    size: u64,
    last_used_secs: u64,
}

/// Garbage-collects `.isr/cache/` under `project_root`.
///
/// - Acquires `.gc.lock` atomically (reaping locks older than 3600s).
/// - Protects entries whose 16-hex prefix appears in any `*.isr_hash` sidecar
///   under `project_root` (top-level or `target/`).
/// - Skips entries with an active (non-stale) `<fp>.use-<pid>` lease marker.
/// - Reaps stale `*.tmp-*` and `*.use-*` files older than 3600s.
/// - Evicts deterministically by `(last_used_secs, fingerprint)`, applying
///   `max_age_days` first and then `max_mb`.
/// - Atomically unlinks evicted files via rename-to-tombstone then remove, and
///   cleans orphan `.atime/<fp>` markers.
pub fn gc(
    project_root: &Path,
    max_mb: Option<u64>,
    max_age_days: Option<u64>,
    dry_run: bool,
) -> Result<GcReport, String> {
    let dir = cache_dir(project_root);
    if !dir.is_dir() {
        return Ok(GcReport {
            dry_run,
            ..Default::default()
        });
    }
    let now = now_unix_secs();
    let _lock = if dry_run {
        None
    } else {
        Some(acquire_gc_lock(&dir, now)?)
    };

    let protected = collect_protected_prefixes(project_root);
    let mut leased: HashSet<String> = HashSet::new();
    let mut bin_entries: Vec<CacheEntry> = Vec::new();
    let mut stale_files: Vec<(PathBuf, u64)> = Vec::new();

    let rd = fs::read_dir(&dir)
        .map_err(|e| format!("failed to read cache dir {}: {}", dir.display(), e))?;
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name == ".gc.lock" {
            continue;
        }
        if name.contains(".tmp-") {
            if is_stale_marker(&path, now) {
                stale_files.push((path, meta.len()));
            }
            continue;
        }
        if let Some((fp, _pid)) = name.split_once(".use-") {
            if is_stale_marker(&path, now) {
                stale_files.push((path, meta.len()));
            } else {
                leased.insert(fp.to_string());
            }
            continue;
        }
        if let Some(fp) = name.strip_suffix(".bin") {
            let last_used_secs = read_atime_secs(project_root, fp, &path);
            bin_entries.push(CacheEntry {
                fingerprint: fp.to_string(),
                path,
                size: meta.len(),
                last_used_secs,
            });
        }
    }

    let mut report = GcReport {
        dry_run,
        ..Default::default()
    };

    for (stale_path, _size) in &stale_files {
        if !dry_run {
            let tag = stale_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("stale");
            let _ = atomic_unlink(&dir, stale_path, tag);
        }
        report.reaped_stale += 1;
    }

    let mut evictable: Vec<CacheEntry> = Vec::new();
    let mut surviving_fps: HashSet<String> = HashSet::new();

    for entry in bin_entries {
        let is_protected = entry.fingerprint.len() >= 16
            && protected.contains(&entry.fingerprint[..16].to_ascii_lowercase());
        if is_protected {
            report.skipped_protected += 1;
            report.kept += 1;
            report.remaining_bytes += entry.size;
            surviving_fps.insert(entry.fingerprint);
        } else if leased.contains(&entry.fingerprint) {
            report.skipped_leased += 1;
            report.kept += 1;
            report.remaining_bytes += entry.size;
            surviving_fps.insert(entry.fingerprint);
        } else {
            evictable.push(entry);
        }
    }

    evictable.sort_by(|a, b| (a.last_used_secs, &a.fingerprint).cmp(&(b.last_used_secs, &b.fingerprint)));

    let cutoff = max_age_days.map(|days| now.saturating_sub(days.saturating_mul(86_400)));
    let mut after_age: Vec<CacheEntry> = Vec::new();
    let mut evicted: Vec<CacheEntry> = Vec::new();

    for entry in evictable {
        if let Some(c) = cutoff {
            if entry.last_used_secs < c {
                report.evicted_age += 1;
                report.freed_bytes += entry.size;
                evicted.push(entry);
                continue;
            }
        }
        after_age.push(entry);
    }

    let mut total_bytes: u64 =
        report.remaining_bytes + after_age.iter().map(|e| e.size).sum::<u64>();
    let max_bytes = max_mb.map(|mb| mb.saturating_mul(1024 * 1024));

    for entry in after_age {
        if let Some(limit) = max_bytes {
            if total_bytes > limit {
                report.evicted_size += 1;
                report.freed_bytes += entry.size;
                total_bytes = total_bytes.saturating_sub(entry.size);
                evicted.push(entry);
                continue;
            }
        }
        report.kept += 1;
        report.remaining_bytes += entry.size;
        surviving_fps.insert(entry.fingerprint);
    }

    if !dry_run {
        for entry in &evicted {
            atomic_unlink(&dir, &entry.path, &entry.fingerprint)?;
            let ap = atime_path(project_root, &entry.fingerprint);
            if ap.exists() {
                let _ = fs::remove_file(&ap);
            }
        }
    }

    // Clean orphan .atime/<fp> markers (or count them on dry-run).
    let adir = atime_dir(project_root);
    if adir.is_dir() {
        if let Ok(ard) = fs::read_dir(&adir) {
            for aentry in ard.flatten() {
                let ap = aentry.path();
                if !ap.is_file() {
                    continue;
                }
                let Some(fp) = ap.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !surviving_fps.contains(fp) {
                    if !dry_run {
                        let _ = fs::remove_file(&ap);
                    }
                    report.cleaned_atime += 1;
                }
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_project(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus_cache_gc_test_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(cache_dir(&dir)).unwrap();
        fs::create_dir_all(atime_dir(&dir)).unwrap();
        dir
    }

    fn write_entry(root: &Path, fp: &str, bytes: &[u8], atime_secs: u64) {
        fs::write(artifact_path(root, fp), bytes).unwrap();
        fs::write(atime_path(root, fp), format!("{}\n", atime_secs)).unwrap();
    }

    fn fp(ch: char) -> String {
        std::iter::repeat(ch).take(64).collect()
    }

    #[test]
    fn age_eviction_removes_old_and_keeps_recent() {
        let root = temp_project("age");
        let now = now_unix_secs();
        let old_fp = fp('a');
        let new_fp = fp('b');
        write_entry(&root, &old_fp, b"old-data", now.saturating_sub(10 * 86_400));
        write_entry(&root, &new_fp, b"new-data", now.saturating_sub(60));

        let report = gc(&root, None, Some(7), false).unwrap();
        assert_eq!(report.evicted_age, 1);
        assert_eq!(report.evicted_size, 0);
        assert_eq!(report.kept, 1);
        assert_eq!(report.freed_bytes, 8);
        assert!(!artifact_path(&root, &old_fp).exists());
        assert!(!atime_path(&root, &old_fp).exists());
        assert!(artifact_path(&root, &new_fp).exists());
        assert!(atime_path(&root, &new_fp).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn size_eviction_removes_oldest_until_under_limit() {
        let root = temp_project("size");
        let now = now_unix_secs();
        let fp1 = fp('1');
        let fp2 = fp('2');
        let fp3 = fp('3');
        let one_mb = vec![0u8; 1024 * 1024];
        write_entry(&root, &fp1, &one_mb, now.saturating_sub(300));
        write_entry(&root, &fp2, &one_mb, now.saturating_sub(200));
        write_entry(&root, &fp3, &one_mb, now.saturating_sub(100));

        let report = gc(&root, Some(2), None, false).unwrap();
        assert_eq!(report.evicted_age, 0);
        assert_eq!(report.evicted_size, 1);
        assert_eq!(report.kept, 2);
        assert_eq!(report.remaining_bytes, 2 * 1024 * 1024);
        assert!(!artifact_path(&root, &fp1).exists());
        assert!(artifact_path(&root, &fp2).exists());
        assert!(artifact_path(&root, &fp3).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn protected_sidecar_prefix_is_preserved() {
        let root = temp_project("protected");
        let now = now_unix_secs();
        let prot_top = fp('a');
        let prot_target = fp('b');
        let unprot = fp('c');
        write_entry(&root, &prot_top, b"top", now.saturating_sub(30 * 86_400));
        write_entry(&root, &prot_target, b"tgt", now.saturating_sub(30 * 86_400));
        write_entry(&root, &unprot, b"bye", now.saturating_sub(30 * 86_400));

        fs::write(root.join("app.isr_hash"), &prot_top[..16]).unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(root.join("target").join("bin.isr_hash"), &prot_target[..16]).unwrap();

        let report = gc(&root, None, Some(1), false).unwrap();
        assert_eq!(report.skipped_protected, 2);
        assert_eq!(report.evicted_age, 1);
        assert!(artifact_path(&root, &prot_top).exists());
        assert!(artifact_path(&root, &prot_target).exists());
        assert!(!artifact_path(&root, &unprot).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dry_run_deletes_nothing() {
        let root = temp_project("dry");
        let now = now_unix_secs();
        let old_fp = fp('d');
        write_entry(&root, &old_fp, b"keep-me", now.saturating_sub(20 * 86_400));
        let orphan_atime = atime_path(&root, &fp('e'));
        fs::write(&orphan_atime, format!("{}\n", now)).unwrap();

        let report = gc(&root, None, Some(1), true).unwrap();
        assert!(report.dry_run);
        assert_eq!(report.evicted_age, 1);
        assert_eq!(report.cleaned_atime, 2);
        assert!(artifact_path(&root, &old_fp).exists());
        assert!(atime_path(&root, &old_fp).exists());
        assert!(orphan_atime.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deterministic_tie_breaking_by_fingerprint() {
        let root = temp_project("tie");
        let now = now_unix_secs();
        let same_ts = now.saturating_sub(100);
        let fp_b = fp('b');
        let fp_a = fp('a');
        let one_mb = vec![0u8; 1024 * 1024];
        write_entry(&root, &fp_b, &one_mb, same_ts);
        write_entry(&root, &fp_a, &one_mb, same_ts);

        let report = gc(&root, Some(1), None, false).unwrap();
        assert_eq!(report.evicted_size, 1);
        // Same timestamp -> lexicographically smaller fingerprint ('a'...) evicted first.
        assert!(!artifact_path(&root, &fp_a).exists());
        assert!(artifact_path(&root, &fp_b).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_tmp_and_use_markers_cleaned_and_active_lease_skipped() {
        let root = temp_project("stale");
        let now = now_unix_secs();
        let leased_fp = fp('f');
        write_entry(&root, &leased_fp, b"leased", now.saturating_sub(30 * 86_400));
        let active_use = cache_dir(&root).join(format!("{}.use-123", leased_fp));
        fs::write(&active_use, format!("{}\n", now)).unwrap();

        let stale_use = cache_dir(&root).join(format!("{}.use-999", fp('0')));
        fs::write(&stale_use, format!("{}\n", now.saturating_sub(7200))).unwrap();

        let stale_tmp = cache_dir(&root).join(format!("{}.tmp-888", fp('9')));
        fs::write(&stale_tmp, format!("{}\n", now.saturating_sub(7200))).unwrap();

        let report = gc(&root, None, Some(1), false).unwrap();
        assert_eq!(report.skipped_leased, 1);
        assert_eq!(report.evicted_age, 0);
        assert_eq!(report.reaped_stale, 2);
        assert!(artifact_path(&root, &leased_fp).exists());
        assert!(active_use.exists());
        assert!(!stale_use.exists());
        assert!(!stale_tmp.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn store_and_try_hit_write_atime_marker() {
        let root = temp_project("atime");
        let key = fp('7');
        let src_out = root.join("built.bin");
        let hit_out = root.join("reused.bin");
        fs::write(&src_out, b"artifact").unwrap();

        store_artifact(&root, &key, &src_out);
        assert!(atime_path(&root, &key).is_file());
        let _ = fs::remove_file(atime_path(&root, &key));
        assert!(try_hit(&root, &key, &hit_out));
        assert!(atime_path(&root, &key).is_file());
        assert_eq!(fs::read(&hit_out).unwrap(), b"artifact");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn per_module_cache_early_cutoff_on_body_edit() {
        let root = temp_project("mod_cache");
        reset_module_stats();
        let src_v1 = "mod math\npub fn add(a: i64, b: i64) -> i64 { return a + b }\n";
        let src_v2_body_only = "mod math\npub fn add(a: i64, b: i64) -> i64 {\n    let s = a + b\n    return s\n}\n";
        let src_v3_sig_change = "mod math\npub fn add(a: i64, b: i64, c: i64) -> i64 { return a + b + c }\n";

        let t1 = crate::lexer::tokenize("math.isr", src_v1).unwrap();
        let m1 = crate::parser::parse_module("math.isr", &t1).unwrap();
        let t2 = crate::lexer::tokenize("math.isr", src_v2_body_only).unwrap();
        let m2 = crate::parser::parse_module("math.isr", &t2).unwrap();
        let t3 = crate::lexer::tokenize("math.isr", src_v3_sig_change).unwrap();
        let m3 = crate::parser::parse_module("math.isr", &t3).unwrap();

        let ih1 = compute_module_iface_hash(&m1);
        let ih2 = compute_module_iface_hash(&m2);
        let ih3 = compute_module_iface_hash(&m3);
        assert_eq!(ih1, ih2);
        assert_ne!(ih1, ih3);

        let dep_key = compute_module_check_key("root_src_hash", &[ih1.clone()], "");
        let dep_key_after_body_edit = compute_module_check_key("root_src_hash", &[ih2], "");
        assert_eq!(dep_key, dep_key_after_body_edit);

        store_module_check(&root, &dep_key, true);
        assert!(try_hit_module_check(&root, &dep_key_after_body_edit));
        let st = module_stats();
        assert!(st.check_hits >= 1);

        let _ = fs::remove_dir_all(&root);
    }
}
