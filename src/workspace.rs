//! Workspace manifest support (`[workspace]`) and private registry mirror URL
//! resolution helpers for Isurus.
//!
//! Zero external crate dependencies: uses a small line-oriented TOML parser
//! matching `src/manifest.rs` conventions.

use crate::diag::Diagnostic;
use crate::registry::DEFAULT_REGISTRY_URL;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed `[workspace]` and `[workspace.registry_mirrors]` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceConfig {
    /// Glob or literal member directories relative to the workspace root.
    pub members: Vec<String>,
    /// Glob or literal directories excluded from `members`.
    pub exclude: Vec<String>,
    /// Optional default registry URL override for workspace members.
    pub default_registry: Option<String>,
    /// Mapping of upstream registry URL -> private mirror URL.
    pub registry_mirrors: BTreeMap<String, String>,
}

fn strip_comment(line: &str) -> &str {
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

fn parse_toml_string(path_str: &str, line_no: usize, val: &str) -> Result<String, Diagnostic> {
    let s = val.trim();
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            format!("expected quoted string in [workspace], found '{}'", s),
        ));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(Diagnostic::new(
                        "E213_INVALID_MANIFEST",
                        path_str,
                        line_no,
                        1,
                        "dangling escape in [workspace] string",
                    ));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_toml_string_array(
    path_str: &str,
    line_no: usize,
    val: &str,
) -> Result<Vec<String>, Diagnostic> {
    let s = val.trim();
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            format!("expected string array in [workspace], found '{}'", s),
        ));
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            cur.push(ch);
        } else if ch == ',' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                items.push(parse_toml_string(path_str, line_no, trimmed)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_str {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            "unterminated string in [workspace] array",
        ));
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        items.push(parse_toml_string(path_str, line_no, trimmed)?);
    }
    Ok(items)
}

fn unquote_key(k: &str) -> String {
    let t = k.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Parses optional `[workspace]` and `[workspace.registry_mirrors]` sections
/// from an `isurus.toml` string. Returns `Ok(None)` if neither section is present.
pub fn parse_workspace_section(
    path_str: &str,
    src: &str,
) -> Result<Option<WorkspaceConfig>, Diagnostic> {
    let mut cfg = WorkspaceConfig::default();
    let mut saw_workspace = false;
    let mut section = String::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if section == "workspace" || section == "workspace.registry_mirrors" {
                saw_workspace = true;
            }
            continue;
        }
        if section != "workspace" && section != "workspace.registry_mirrors" {
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            return Err(Diagnostic::new(
                "E213_INVALID_MANIFEST",
                path_str,
                line_no,
                1,
                format!("expected 'key = value' in [{}], found '{}'", section, line),
            ));
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        match (section.as_str(), key) {
            ("workspace", "members") => {
                cfg.members = parse_toml_string_array(path_str, line_no, val)?;
            }
            ("workspace", "exclude") => {
                cfg.exclude = parse_toml_string_array(path_str, line_no, val)?;
            }
            ("workspace", "registry") => {
                cfg.default_registry = Some(parse_toml_string(path_str, line_no, val)?);
            }
            ("workspace.registry_mirrors", k) => {
                let upstream = unquote_key(k);
                let mirror = parse_toml_string(path_str, line_no, val)?;
                cfg.registry_mirrors.insert(upstream, mirror);
            }
            _ => {
                // Forward-compatible: ignore unknown keys inside [workspace].
            }
        }
    }

    if saw_workspace {
        Ok(Some(cfg))
    } else {
        Ok(None)
    }
}

fn normalize_rel_posix(s: &str) -> String {
    let replaced = s.replace('\\', "/");
    let trimmed = replaced.trim_start_matches("./").trim_end_matches('/');
    trimmed.to_string()
}

/// Matches a relative POSIX path against a literal path or simple `*` wildcard pattern.
pub fn matches_workspace_pattern(rel_path: &str, pattern: &str) -> bool {
    let p = normalize_rel_posix(rel_path);
    let pat = normalize_rel_posix(pattern);
    if pat == p {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix("/*") {
        if let Some(rest) = p.strip_prefix(prefix) {
            return rest.starts_with('/') && !rest[1..].contains('/');
        }
        return false;
    }
    if !pat.contains('*') {
        return false;
    }
    let pat_segs: Vec<&str> = pat.split('/').collect();
    let path_segs: Vec<&str> = p.split('/').collect();
    if pat_segs.len() != path_segs.len() {
        return false;
    }
    pat_segs
        .iter()
        .zip(path_segs.iter())
        .all(|(ps, s)| *ps == "*" || *ps == *s)
}

fn expand_member_pattern(workspace_root: &Path, pattern: &str) -> Vec<PathBuf> {
    let norm = normalize_rel_posix(pattern);
    if !norm.contains('*') {
        return vec![workspace_root.join(&norm)];
    }
    if let Some(prefix) = norm.strip_suffix("/*") {
        let parent = workspace_root.join(prefix);
        let Ok(rd) = fs::read_dir(&parent) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("isurus.toml").is_file() {
                out.push(p);
            }
        }
        out.sort();
        return out;
    }
    Vec::new()
}

/// Resolves concrete workspace member directories (sorted, deduplicated,
/// with `exclude` patterns removed) and verifies each contains `isurus.toml`.
pub fn resolve_workspace_members(
    workspace_root: &Path,
    config: &WorkspaceConfig,
) -> Result<Vec<PathBuf>, Diagnostic> {
    let root_str = workspace_root.to_string_lossy().to_string();
    let mut selected: BTreeSet<String> = BTreeSet::new();

    for pattern in &config.members {
        let norm_pat = normalize_rel_posix(pattern);
        let expanded = expand_member_pattern(workspace_root, &norm_pat);
        if !norm_pat.contains('*') && expanded.len() == 1 {
            let candidate = &expanded[0];
            if !candidate.join("isurus.toml").is_file() {
                return Err(Diagnostic::new(
                    "E213_INVALID_MANIFEST",
                    &root_str,
                    1,
                    1,
                    format!(
                        "workspace member '{}' does not contain isurus.toml",
                        pattern
                    ),
                ));
            }
        }
        for path in expanded {
            let rel = path
                .strip_prefix(workspace_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if config
                .exclude
                .iter()
                .any(|ex| matches_workspace_pattern(&rel, ex))
            {
                continue;
            }
            if path.join("isurus.toml").is_file() {
                selected.insert(rel);
            }
        }
    }

    Ok(selected
        .into_iter()
        .map(|rel| workspace_root.join(rel))
        .collect())
}

fn canonical_registry_key(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    trimmed
        .strip_suffix(".git")
        .unwrap_or(trimmed)
        .to_string()
}

/// Resolves a private registry mirror URL for `upstream_url`.
///
/// Precedence:
/// 1. `env_mirror` (e.g., `ISURUS_REGISTRY_MIRROR`), if non-empty.
/// 2. Exact match in `mirrors` (normalizing trailing `/` and `.git`).
/// 3. Longest prefix match in `mirrors`, rewriting only the matched prefix.
/// 4. Original `upstream_url`.
pub fn resolve_registry_mirror_url(
    upstream_url: &str,
    mirrors: &BTreeMap<String, String>,
    env_mirror: Option<&str>,
) -> String {
    if let Some(m) = env_mirror {
        let t = m.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }

    let upstream_canon = canonical_registry_key(upstream_url);
    for (from, to) in mirrors {
        if canonical_registry_key(from) == upstream_canon {
            return to.trim().to_string();
        }
    }

    let mut best_prefix: Option<(&str, &str)> = None;
    for (from, to) in mirrors {
        let from_trimmed = from.trim().trim_end_matches('/');
        if !from_trimmed.is_empty() && upstream_url.trim().starts_with(from_trimmed) {
            match best_prefix {
                Some((prev, _)) if from_trimmed.len() <= prev.len() => {}
                _ => best_prefix = Some((from_trimmed, to.trim().trim_end_matches('/'))),
            }
        }
    }
    if let Some((prefix, mirror_prefix)) = best_prefix {
        let rest = &upstream_url.trim()[prefix.len()..];
        return format!("{}{}", mirror_prefix, rest);
    }

    upstream_url.trim().to_string()
}

/// Pure, testable helper combining registry URL precedence with mirror rewriting.
pub fn effective_registry_url_with_mirrors(
    explicit: Option<&str>,
    env_registry: Option<&str>,
    env_mirror: Option<&str>,
    mirrors: &BTreeMap<String, String>,
) -> String {
    let base = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_registry.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(DEFAULT_REGISTRY_URL);
    resolve_registry_mirror_url(base, mirrors, env_mirror)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workspace_and_mirrors_section() {
        let src = r#"
[package]
name = "root"
version = "0.1.0"
entry = "src/main.isr"

[workspace]
members = ["packages/*", "tools/cli"] # inline comment
exclude = ["packages/experimental"]
registry = "https://registry.internal.example/isurus.git"

[workspace.registry_mirrors]
"https://github.com/benthica/registry.git" = "https://mirror.corp.local/isurus/registry.git"
"https://github.com/benthica" = "https://mirror.corp.local/gh"
"#;
        let cfg = parse_workspace_section("isurus.toml", src)
            .expect("parse")
            .expect("workspace present");
        assert_eq!(cfg.members, vec!["packages/*", "tools/cli"]);
        assert_eq!(cfg.exclude, vec!["packages/experimental"]);
        assert_eq!(
            cfg.default_registry.as_deref(),
            Some("https://registry.internal.example/isurus.git")
        );
        assert_eq!(
            cfg.registry_mirrors
                .get("https://github.com/benthica/registry.git")
                .map(String::as_str),
            Some("https://mirror.corp.local/isurus/registry.git")
        );
    }

    #[test]
    fn returns_none_when_no_workspace_section() {
        let src = "[package]\nname = \"solo\"\nentry = \"main.isr\"\n";
        assert_eq!(parse_workspace_section("isurus.toml", src).unwrap(), None);
    }

    #[test]
    fn resolves_members_with_globs_and_excludes() {
        let tmp = std::env::temp_dir().join(format!("isurus_ws_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for rel in ["packages/alpha", "packages/beta", "packages/skip_me", "tools/cli"] {
            let dir = tmp.join(rel);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("isurus.toml"),
                format!("[package]\nname = \"{}\"\nentry = \"lib.isr\"\n", rel.replace('/', "_")),
            )
            .unwrap();
        }
        // Directory without isurus.toml should be ignored by glob expansion.
        fs::create_dir_all(tmp.join("packages/docs_only")).unwrap();

        let cfg = WorkspaceConfig {
            members: vec!["packages/*".to_string(), "tools/cli".to_string()],
            exclude: vec!["packages/skip_me".to_string()],
            default_registry: None,
            registry_mirrors: BTreeMap::new(),
        };
        let resolved = resolve_workspace_members(&tmp, &cfg).expect("resolve");
        let rels: Vec<String> = resolved
            .iter()
            .map(|p| p.strip_prefix(&tmp).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(rels, vec!["packages/alpha", "packages/beta", "tools/cli"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn missing_literal_member_manifest_errors() {
        let tmp = std::env::temp_dir().join(format!("isurus_ws_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let cfg = WorkspaceConfig {
            members: vec!["packages/nonexistent".to_string()],
            ..Default::default()
        };
        let err = resolve_workspace_members(&tmp, &cfg).unwrap_err();
        assert_eq!(err.code, "E213_INVALID_MANIFEST");
        assert!(err.message.contains("packages/nonexistent"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolves_private_registry_mirrors_with_precedence() {
        let mut mirrors = BTreeMap::new();
        mirrors.insert(
            "https://github.com/benthica/registry.git".to_string(),
            "https://mirror.corp.local/isurus/registry.git".to_string(),
        );
        mirrors.insert(
            "https://github.com/benthica".to_string(),
            "https://mirror.corp.local/gh".to_string(),
        );

        // Exact match normalizes `.git` and trailing `/`.
        assert_eq!(
            resolve_registry_mirror_url("https://github.com/benthica/registry/", &mirrors, None),
            "https://mirror.corp.local/isurus/registry.git"
        );
        // Longest prefix match rewrites prefix cleanly.
        assert_eq!(
            resolve_registry_mirror_url("https://github.com/benthica/other-reg.git", &mirrors, None),
            "https://mirror.corp.local/gh/other-reg.git"
        );
        // Env mirror overrides table mapping.
        assert_eq!(
            resolve_registry_mirror_url(
                DEFAULT_REGISTRY_URL,
                &mirrors,
                Some("https://airgap.local/registry.git")
            ),
            "https://airgap.local/registry.git"
        );
        // Full effective helper respects explicit > env_registry > default, then mirrors.
        assert_eq!(
            effective_registry_url_with_mirrors(None, None, None, &mirrors),
            "https://mirror.corp.local/isurus/registry.git"
        );
        assert_eq!(
            effective_registry_url_with_mirrors(
                Some("https://custom.example/reg.git"),
                None,
                None,
                &mirrors
            ),
            "https://custom.example/reg.git"
        );
    }

    #[test]
    fn matches_workspace_patterns_correctly() {
        assert!(matches_workspace_pattern("packages/foo", "packages/*"));
        assert!(!matches_workspace_pattern("packages/foo/bar", "packages/*"));
        assert!(matches_workspace_pattern("packages/foo/bar", "packages/*/bar"));
        assert!(matches_workspace_pattern("tools/cli/", "tools/cli"));
    }
}
