use crate::diag::Diagnostic;
use crate::policy::CapabilityPolicy;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum GitReference {
    Tag(String),
    Branch(String),
    Rev(String),
    Default,
}

impl GitReference {
    /// The reference as written in `isurus.toml` (used to detect lockfile drift).
    pub fn as_manifest_str(&self) -> String {
        match self {
            GitReference::Tag(t) => format!("tag:{}", t),
            GitReference::Branch(b) => format!("branch:{}", b),
            GitReference::Rev(r) => format!("rev:{}", r),
            GitReference::Default => "HEAD".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DependencySpec {
    Path { path: String },
    Git { url: String, reference: GitReference },
    Registry { requirement: String, registry: Option<String> },
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub name: String,
    #[allow(dead_code)]
    pub version: String,
    pub entry: String,
    pub allow: Option<Vec<String>>,
    pub deny: Vec<String>,
    pub allow_ffi: Vec<String>,
    pub allow_hosts: Vec<String>,
    pub allow_paths: Vec<String>,
    pub allow_cmds: Vec<String>,
    pub allow_env: Vec<String>,
    pub ai_allow_models: Vec<String>,
    pub ai_local_only: bool,
    #[allow(dead_code)]
    pub ai_max_tokens: Option<usize>,
    #[allow(dead_code)]
    pub ai_max_steps: Option<usize>,
    pub fuzz_iters: Option<usize>,
    pub dependencies: BTreeMap<String, DependencySpec>,
    pub dep_caps: BTreeMap<String, Vec<String>>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self, Diagnostic> {
        let path_str = path.to_string_lossy().to_string();
        let content = fs::read_to_string(path).map_err(|e| {
            Diagnostic::new(
                "E213_INVALID_MANIFEST",
                &path_str,
                0,
                0,
                format!("failed to read manifest '{}': {}", path_str, e),
            )
            .with_patch("create a isurus.toml file or run 'isurus init <name>'")
        })?;
        Self::parse(&path_str, &content)
    }

    pub fn parse(path_str: &str, src: &str) -> Result<Self, Diagnostic> {
        let mut name = String::from("isurus_app");
        let mut version = String::from("0.1.0");
        let mut entry: Option<String> = None;
        let mut allow: Option<Vec<String>> = None;
        let mut deny: Vec<String> = Vec::new();
        let mut allow_ffi: Vec<String> = Vec::new();
        let mut allow_hosts: Vec<String> = Vec::new();
        let mut allow_paths: Vec<String> = Vec::new();
        let mut allow_cmds: Vec<String> = Vec::new();
        let mut allow_env: Vec<String> = Vec::new();
        let mut ai_allow_models: Vec<String> = Vec::new();
        let mut ai_local_only = false;
        let mut ai_max_tokens: Option<usize> = None;
        let mut ai_max_steps: Option<usize> = None;
        let mut fuzz_iters: Option<usize> = None;
        let mut dependencies: BTreeMap<String, DependencySpec> = BTreeMap::new();
        let mut dep_caps: BTreeMap<String, Vec<String>> = BTreeMap::new();

        let mut section = String::new();

        let mut lines = src.lines().enumerate();
        while let Some((idx, raw_line)) = lines.next() {
            let line_no = idx + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(Diagnostic::new(
                    "E213_INVALID_MANIFEST",
                    path_str,
                    line_no,
                    1,
                    format!("expected 'key = value' in isurus.toml, found '{}'", line),
                )
                .with_patch("use TOML key = value syntax"));
            };
            let key = k.trim();
            let mut val_buf = v.trim().to_string();
            if val_buf.starts_with('[') && !is_array_closed(&val_buf) {
                while let Some((_, next_raw)) = lines.next() {
                    let next_line = strip_comment(next_raw).trim();
                    if next_line.is_empty() {
                        continue;
                    }
                    val_buf.push('\n');
                    val_buf.push_str(next_line);
                    if is_array_closed(&val_buf) {
                        break;
                    }
                }
            }
            let val = val_buf.as_str();

            match (section.as_str(), key) {
                ("package", "name") => {
                    name = parse_toml_string(path_str, line_no, val)?;
                }
                ("package", "version") => {
                    version = parse_toml_string(path_str, line_no, val)?;
                }
                ("package", "entry") => {
                    entry = Some(parse_toml_string(path_str, line_no, val)?);
                }
                ("policy", "allow") => {
                    allow = Some(parse_toml_string_array(path_str, line_no, val)?);
                }
                ("policy", "deny") => {
                    deny = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("policy", "allow_ffi") => {
                    allow_ffi = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("policy", "allow_hosts") => {
                    allow_hosts = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("policy", "allow_paths") => {
                    allow_paths = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("policy", "allow_cmds") => {
                    allow_cmds = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("policy", "allow_env") => {
                    allow_env = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("ai", "allow_models") => {
                    ai_allow_models = parse_toml_string_array(path_str, line_no, val)?;
                }
                ("ai", "local_only") => {
                    ai_local_only = match val {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(Diagnostic::new(
                                "E213_INVALID_MANIFEST",
                                path_str,
                                line_no,
                                1,
                                format!("expected boolean for [ai].local_only, found '{}'", val),
                            ));
                        }
                    };
                }
                ("ai", "max_tokens") => {
                    ai_max_tokens = Some(val.parse::<usize>().map_err(|_| {
                        Diagnostic::new(
                            "E213_INVALID_MANIFEST",
                            path_str,
                            line_no,
                            1,
                            format!("expected integer for [ai].max_tokens, found '{}'", val),
                        )
                    })?);
                }
                ("ai", "max_steps") => {
                    ai_max_steps = Some(val.parse::<usize>().map_err(|_| {
                        Diagnostic::new(
                            "E213_INVALID_MANIFEST",
                            path_str,
                            line_no,
                            1,
                            format!("expected integer for [ai].max_steps, found '{}'", val),
                        )
                    })?);
                }
                ("dependencies", k) => {
                    let spec = if val.trim_start().starts_with('{') {
                        parse_dependency_inline_table(path_str, line_no, val)?
                    } else {
                        DependencySpec::Path {
                            path: parse_toml_string(path_str, line_no, val)?,
                        }
                    };
                    dependencies.insert(k.to_string(), spec);
                }
                ("dep_caps", k) => {
                    dep_caps.insert(k.to_string(), parse_toml_string_array(path_str, line_no, val)?);
                }
                ("fuzz", "iters") => {
                    let parsed = val.parse::<usize>().map_err(|_| {
                        Diagnostic::new(
                            "E213_INVALID_MANIFEST",
                            path_str,
                            line_no,
                            1,
                            format!("expected integer for [fuzz].iters, found '{}'", val),
                        )
                        .with_patch("set iters = 500")
                    })?;
                    fuzz_iters = Some(parsed);
                }
                _ => {
                    // Ignore unknown forward-compatible keys
                }
            }
        }

        let entry = entry.ok_or_else(|| {
            Diagnostic::new(
                "E213_INVALID_MANIFEST",
                path_str,
                1,
                1,
                "missing required field 'entry' under [package] in isurus.toml",
            )
            .with_patch("add `entry = \"src/main.isr\"` under [package]")
        })?;

        Ok(Self {
            name,
            version,
            entry,
            allow,
            deny,
            allow_ffi,
            allow_hosts,
            allow_paths,
            allow_cmds,
            allow_env,
            ai_allow_models,
            ai_local_only,
            ai_max_tokens,
            ai_max_steps,
            fuzz_iters,
            dependencies,
            dep_caps,
        })
    }

    pub fn entry_path(&self, manifest_path: &Path) -> PathBuf {
        let ep = Path::new(&self.entry);
        if ep.is_absolute() {
            return ep.to_path_buf();
        }
        match manifest_path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(ep),
            _ => ep.to_path_buf(),
        }
    }

    pub fn merge_policy(&self, cli_allow: Option<&str>, cli_deny: Option<&str>) -> CapabilityPolicy {
        let allow: Option<HashSet<String>> = if let Some(csv) = cli_allow {
            Some(
                csv.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect(),
            )
        } else {
            self.allow
                .as_ref()
                .map(|list| list.iter().cloned().collect())
        };

        let mut deny: HashSet<String> = self.deny.iter().cloned().collect();
        if let Some(csv) = cli_deny {
            for item in csv.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                deny.insert(item.to_string());
            }
        }

        CapabilityPolicy {
            allow,
            deny,
            allow_ffi: self.allow_ffi.clone(),
            allow_hosts: self.allow_hosts.clone(),
            allow_paths: self.allow_paths.clone(),
            allow_cmds: self.allow_cmds.clone(),
            allow_env: self.allow_env.clone(),
            ai_allow_models: self.ai_allow_models.clone(),
            ai_local_only: self.ai_local_only,
        }
    }

    pub fn default_template(name: &str) -> String {
        format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n\n[policy]\nallow = [\"IO\"]\ndeny = [\"Proc\", \"Net.Http\", \"FFI\"]\n\n[fuzz]\niters = 500\n",
            name
        )
    }

    pub fn backend_template(name: &str) -> String {
        format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n\n[policy]\nallow = [\"IO\", \"Net.Listen\"]\ndeny = [\"Proc\", \"FS.Read\", \"FS.Write\", \"Net.Http\", \"Net.Https\", \"FFI\", \"Env\"]\n\n[fuzz]\niters = 500\n",
            name
        )
    }
}

/// Parses an inline-table dependency specification:
/// `dep = { git = "https://host/repo.git", tag = "v1.2.3" }`
/// Supported keys: `git` (required), `tag`, `branch`, `rev` (optional, mutually exclusive).
fn parse_dependency_inline_table(
    path_str: &str,
    line_no: usize,
    val: &str,
) -> Result<DependencySpec, Diagnostic> {
    let trimmed = val.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            format!("malformed dependency table in isurus.toml: '{}'", val),
        )
        .with_patch("use { git = \"<url>\", tag = \"v1.2.3\" } or a quoted path string"));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    let mut items: Vec<String> = Vec::new();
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
            items.push(std::mem::take(&mut cur));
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
            format!("unterminated string in dependency table: '{}'", val),
        ));
    }
    if !cur.trim().is_empty() {
        items.push(cur);
    }

    let mut git: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut version: Option<String> = None;
    let mut registry: Option<String> = None;
    for item in items {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((k, v)) = item.split_once('=') else {
            return Err(Diagnostic::new(
                "E213_INVALID_MANIFEST",
                path_str,
                line_no,
                1,
                format!("expected key = \"value\" in dependency table, found '{}'", item),
            ));
        };
        let value = parse_toml_string(path_str, line_no, v.trim())?;
        match k.trim() {
            "git" => git = Some(value),
            "tag" => tag = Some(value),
            "branch" => branch = Some(value),
            "rev" => rev = Some(value),
            "version" => version = Some(value),
            "registry" => registry = Some(value),
            other => {
                return Err(Diagnostic::new(
                    "E213_INVALID_MANIFEST",
                    path_str,
                    line_no,
                    1,
                    format!("unknown dependency key '{}' in isurus.toml", other),
                )
                .with_patch(
                    "supported dependency keys: git/tag/branch/rev or version/registry",
                ));
            }
        }
    }
    let has_git_fields = git.is_some()
        || tag.is_some()
        || branch.is_some()
        || rev.is_some();
    if has_git_fields && (version.is_some() || registry.is_some()) {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            "dependency table cannot mix git source keys with registry 'version'/'registry' keys",
        )
        .with_patch(
            "use { git = \"<url>\", tag = \"v1.2.3\" } or { version = \"^1.2.3\" }",
        ));
    }
    if let Some(req) = version {
        if req.trim().is_empty() {
            return Err(Diagnostic::new(
                "E213_INVALID_MANIFEST",
                path_str,
                line_no,
                1,
                "registry dependency 'version' requirement must not be empty",
            ));
        }
        if let Err(e) = req.parse::<crate::semver::VersionReq>() {
            return Err(Diagnostic::new(
                "E213_INVALID_MANIFEST",
                path_str,
                line_no,
                1,
                format!("invalid SemVer requirement '{}' for registry dependency: {}", req, e),
            )
            .with_patch("use a SemVer requirement such as \"1.2.3\", \"^1.2\", \"~1.2.3\", or \">=1.0, <2.0\""));
        }
        return Ok(DependencySpec::Registry {
            requirement: req,
            registry,
        });
    }
    if registry.is_some() {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            "dependency table has 'registry' without required 'version' key",
        )
        .with_patch("use { version = \"^1.2.3\", registry = \"<url-or-dir>\" }"));
    }
    let Some(url) = git else {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            "git dependency table is missing required 'git' key",
        )
        .with_patch("use { git = \"<url>\", tag = \"v1.2.3\" } or { version = \"^1.2.3\" }"));
    };
    let ref_count = [&tag, &branch, &rev].iter().filter(|x| x.is_some()).count();
    if ref_count > 1 {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            "dependency table may specify only one of 'tag', 'branch', or 'rev'",
        ));
    }
    let reference = if let Some(t) = tag {
        GitReference::Tag(t)
    } else if let Some(b) = branch {
        GitReference::Branch(b)
    } else if let Some(r) = rev {
        GitReference::Rev(r)
    } else {
        GitReference::Default
    };
    Ok(DependencySpec::Git { url, reference })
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

fn is_array_closed(s: &str) -> bool {
    let mut in_str = false;
    let mut escaped = false;
    let mut depth: usize = 0;
    let mut seen_open = false;
    for ch in s.chars() {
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
        } else if ch == '[' {
            seen_open = true;
            depth += 1;
        } else if ch == ']' {
            depth = depth.saturating_sub(1);
            if seen_open && depth == 0 {
                return true;
            }
        }
    }
    false
}

fn parse_toml_string(path_str: &str, line_no: usize, val: &str) -> Result<String, Diagnostic> {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        Ok(val[1..val.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\"))
    } else {
        Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            format!("expected quoted string in isurus.toml, found '{}'", val),
        )
        .with_patch("wrap string value in double quotes"))
    }
}

fn parse_toml_string_array(
    path_str: &str,
    line_no: usize,
    val: &str,
) -> Result<Vec<String>, Diagnostic> {
    let trimmed = val.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(Diagnostic::new(
            "E213_INVALID_MANIFEST",
            path_str,
            line_no,
            1,
            format!("expected array [...] in isurus.toml, found '{}'", val),
        )
        .with_patch("use TOML array syntax, e.g. [\"IO\", \"FS.Read\"]"));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        out.push(parse_toml_string(path_str, line_no, item)?);
    }
    Ok(out)
}

impl DependencySpec {
    /// Formats a dependency spec as a TOML value suitable for `[dependencies]`.
    /// - Path:     `"../foo/lib.isr"`
    /// - Git:      `{ git = "https://...", tag = "v1.0.0" }` (omits ref key for `Default`)
    /// - Registry: `{ version = "^1.2.3" }` or `{ version = "^1.2.3", registry = "..." }`
    pub fn to_toml_value(&self) -> String {
        match self {
            DependencySpec::Path { path } => format_toml_string(path),
            DependencySpec::Git { url, reference } => match reference {
                GitReference::Tag(t) => format!(
                    "{{ git = {}, tag = {} }}",
                    format_toml_string(url),
                    format_toml_string(t)
                ),
                GitReference::Branch(b) => format!(
                    "{{ git = {}, branch = {} }}",
                    format_toml_string(url),
                    format_toml_string(b)
                ),
                GitReference::Rev(r) => format!(
                    "{{ git = {}, rev = {} }}",
                    format_toml_string(url),
                    format_toml_string(r)
                ),
                GitReference::Default => format!("{{ git = {} }}", format_toml_string(url)),
            },
            DependencySpec::Registry {
                requirement,
                registry,
            } => match registry {
                Some(reg) => format!(
                    "{{ version = {}, registry = {} }}",
                    format_toml_string(requirement),
                    format_toml_string(reg)
                ),
                None => format!("{{ version = {} }}", format_toml_string(requirement)),
            },
        }
    }
}

/// Inserts or updates `<dep_name> = <spec.to_toml_value()>` in `[dependencies]`
/// of `src` (creating `[dependencies]` at EOF if absent).
/// If `caps` is `Some(list)`, also sets `<dep_name> = [...]` in `[dep_caps]`.
pub fn upsert_dependency_in_toml(
    src: &str,
    dep_name: &str,
    spec: &DependencySpec,
    caps: Option<&[String]>,
) -> String {
    let mut out = upsert_key_in_section(src, "dependencies", dep_name, &spec.to_toml_value());
    if let Some(cap_list) = caps {
        out = upsert_key_in_section(
            &out,
            "dep_caps",
            dep_name,
            &format_toml_string_array(cap_list),
        );
    }
    out
}

/// Removes `<dep_name>` from `[dependencies]` and (if present) `[dep_caps]`.
/// Returns `(updated_toml, was_removed)`.
pub fn remove_dependency_from_toml(src: &str, dep_name: &str) -> (String, bool) {
    let had_trailing_newline = src.ends_with('\n');
    let mut section = String::new();
    let mut out_lines: Vec<&str> = Vec::new();
    let mut was_removed = false;

    for raw_line in src.lines() {
        let line = strip_comment(raw_line).trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            out_lines.push(raw_line);
            continue;
        }
        if (section == "dependencies" || section == "dep_caps") && !line.is_empty() {
            if let Some((k, _)) = line.split_once('=') {
                if k.trim() == dep_name {
                    if section == "dependencies" {
                        was_removed = true;
                    }
                    continue;
                }
            }
        }
        out_lines.push(raw_line);
    }

    let mut out = out_lines.join("\n");
    if had_trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    (out, was_removed)
}

/// Atomic-ish write helper (re-validates with `Manifest::parse`, writes to
/// `<path>.tmp-<pid>`, then `fs::rename`).
pub fn write_manifest_atomic(path: &Path, content: &str) -> Result<(), Diagnostic> {
    let path_str = path.to_string_lossy().to_string();
    Manifest::parse(&path_str, content)?;

    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("isurus.toml");
    let tmp_name = format!("{}.tmp-{}", file_name, pid);
    let tmp_path = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(&tmp_name),
        _ => PathBuf::from(&tmp_name),
    };

    fs::write(&tmp_path, content).map_err(|e| {
        Diagnostic::new(
            "E001_IO_ERROR",
            &path_str,
            0,
            0,
            format!(
                "failed to write temporary manifest '{}': {}",
                tmp_path.display(),
                e
            ),
        )
    })?;

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Diagnostic::new(
            "E001_IO_ERROR",
            &path_str,
            0,
            0,
            format!(
                "failed to replace manifest '{}' from '{}': {}",
                path_str,
                tmp_path.display(),
                e
            ),
        ));
    }

    Ok(())
}

fn upsert_key_in_section(src: &str, section_name: &str, key: &str, formatted_value: &str) -> String {
    let mut lines: Vec<String> = src.lines().map(|l| l.to_string()).collect();
    let mut section = String::new();
    let mut section_found = false;
    let mut insert_after: Option<usize> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        let stripped = strip_comment(raw_line);
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if section == section_name {
                section_found = true;
                insert_after = Some(idx);
            }
            continue;
        }
        if section == section_name {
            insert_after = Some(idx);
            if let Some((k, _)) = line.split_once('=') {
                if k.trim() == key {
                    let comment = &raw_line[stripped.len()..];
                    let new_line = if comment.is_empty() {
                        format!("{} = {}", key, formatted_value)
                    } else {
                        let ws_trimmed = stripped.trim_end();
                        let trailing_ws = &stripped[ws_trimmed.len()..];
                        format!("{} = {}{}{}", key, formatted_value, trailing_ws, comment)
                    };
                    lines[idx] = new_line;
                    let mut out = lines.join("\n");
                    out.push('\n');
                    return out;
                }
            }
        }
    }

    let entry = format!("{} = {}", key, formatted_value);
    if section_found {
        let pos = insert_after.unwrap_or(lines.len().saturating_sub(1)) + 1;
        lines.insert(pos, entry);
    } else {
        if !lines.is_empty() && !lines.last().unwrap().trim().is_empty() {
            lines.push(String::new());
        }
        lines.push(format!("[{}]", section_name));
        lines.push(entry);
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn format_toml_string(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{}\"", escaped)
}

fn format_toml_string_array(items: &[String]) -> String {
    let formatted: Vec<String> = items.iter().map(|s| format_toml_string(s)).collect();
    format!("[{}]", formatted.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_MANIFEST: &str = r#"# Top comment
[package]
name = "demo"
version = "0.1.0"
entry = "src/main.isr"

# Policy comment
[policy]
allow = ["IO"]
"#;

    #[test]
    fn to_toml_value_formats_all_variants() {
        assert_eq!(
            DependencySpec::Path {
                path: "../foo/lib.isr".to_string()
            }
            .to_toml_value(),
            "\"../foo/lib.isr\""
        );
        assert_eq!(
            DependencySpec::Git {
                url: "https://example.com/a.git".to_string(),
                reference: GitReference::Tag("v1.0.0".to_string()),
            }
            .to_toml_value(),
            "{ git = \"https://example.com/a.git\", tag = \"v1.0.0\" }"
        );
        assert_eq!(
            DependencySpec::Git {
                url: "https://example.com/a.git".to_string(),
                reference: GitReference::Branch("main".to_string()),
            }
            .to_toml_value(),
            "{ git = \"https://example.com/a.git\", branch = \"main\" }"
        );
        assert_eq!(
            DependencySpec::Git {
                url: "https://example.com/a.git".to_string(),
                reference: GitReference::Rev("abc123".to_string()),
            }
            .to_toml_value(),
            "{ git = \"https://example.com/a.git\", rev = \"abc123\" }"
        );
        assert_eq!(
            DependencySpec::Git {
                url: "https://example.com/a.git".to_string(),
                reference: GitReference::Default,
            }
            .to_toml_value(),
            "{ git = \"https://example.com/a.git\" }"
        );
        assert_eq!(
            DependencySpec::Registry {
                requirement: "^1.2.3".to_string(),
                registry: None,
            }
            .to_toml_value(),
            "{ version = \"^1.2.3\" }"
        );
        assert_eq!(
            DependencySpec::Registry {
                requirement: "^1.2.3".to_string(),
                registry: Some("https://reg.example.com".to_string()),
            }
            .to_toml_value(),
            "{ version = \"^1.2.3\", registry = \"https://reg.example.com\" }"
        );
    }

    #[test]
    fn upsert_creates_dependencies_section_and_preserves_comments() {
        let spec = DependencySpec::Path {
            path: "../foo/lib.isr".to_string(),
        };
        let updated = upsert_dependency_in_toml(BASE_MANIFEST, "foo", &spec, None);
        assert!(updated.contains("# Top comment"));
        assert!(updated.contains("# Policy comment"));
        assert!(updated.contains("[dependencies]\nfoo = \"../foo/lib.isr\"\n"));
        let parsed = Manifest::parse("isurus.toml", &updated).expect("valid manifest");
        assert_eq!(parsed.dependencies.get("foo"), Some(&spec));
    }

    #[test]
    fn upsert_updates_in_place_and_writes_dep_caps() {
        let initial = r#"[package]
name = "demo"
entry = "src/main.isr"

[dependencies]
# keep me
foo = "../old.isr" # inline comment
bar = { version = "^1.0" }

[dep_caps]
bar = ["IO"]
"#;
        let new_spec = DependencySpec::Git {
            url: "https://example.com/foo.git".to_string(),
            reference: GitReference::Tag("v2.0.0".to_string()),
        };
        let caps = vec!["IO".to_string(), "FS.Read".to_string()];
        let updated = upsert_dependency_in_toml(initial, "foo", &new_spec, Some(&caps));
        assert!(updated.contains("# keep me"));
        assert!(updated.contains(
            "foo = { git = \"https://example.com/foo.git\", tag = \"v2.0.0\" } # inline comment"
        ));
        assert!(updated.contains("foo = [\"IO\", \"FS.Read\"]"));
        let parsed = Manifest::parse("isurus.toml", &updated).expect("valid manifest");
        assert_eq!(parsed.dependencies.get("foo"), Some(&new_spec));
        assert_eq!(parsed.dep_caps.get("foo"), Some(&caps));
    }

    #[test]
    fn upsert_all_git_and_registry_variants_round_trip() {
        let mut src = BASE_MANIFEST.to_string();
        let specs = [
            (
                "g_tag",
                DependencySpec::Git {
                    url: "https://example.com/t.git".to_string(),
                    reference: GitReference::Tag("v1.0.0".to_string()),
                },
            ),
            (
                "g_branch",
                DependencySpec::Git {
                    url: "https://example.com/b.git".to_string(),
                    reference: GitReference::Branch("dev".to_string()),
                },
            ),
            (
                "g_rev",
                DependencySpec::Git {
                    url: "https://example.com/r.git".to_string(),
                    reference: GitReference::Rev("deadbeef".to_string()),
                },
            ),
            (
                "g_default",
                DependencySpec::Git {
                    url: "https://example.com/d.git".to_string(),
                    reference: GitReference::Default,
                },
            ),
            (
                "r_plain",
                DependencySpec::Registry {
                    requirement: "^1.2.3".to_string(),
                    registry: None,
                },
            ),
            (
                "r_custom",
                DependencySpec::Registry {
                    requirement: "~2.0.0".to_string(),
                    registry: Some("file:///tmp/reg".to_string()),
                },
            ),
        ];
        for (name, spec) in &specs {
            src = upsert_dependency_in_toml(&src, name, spec, None);
        }
        let parsed = Manifest::parse("isurus.toml", &src).expect("valid manifest");
        for (name, spec) in &specs {
            assert_eq!(parsed.dependencies.get(*name), Some(spec));
        }
    }

    #[test]
    fn remove_deletes_from_dependencies_and_dep_caps() {
        let src = r#"# keep header
[package]
name = "demo"
entry = "src/main.isr"

[dependencies]
foo = "../foo.isr"
bar = { version = "^1.0" }

[dep_caps]
foo = ["IO"]
bar = ["Log"]
"#;
        let (updated, removed) = remove_dependency_from_toml(src, "foo");
        assert!(removed);
        assert!(updated.contains("# keep header"));
        assert!(!updated.contains("foo = "));
        let parsed = Manifest::parse("isurus.toml", &updated).expect("valid manifest");
        assert!(!parsed.dependencies.contains_key("foo"));
        assert!(!parsed.dep_caps.contains_key("foo"));
        assert!(parsed.dependencies.contains_key("bar"));
        assert!(parsed.dep_caps.contains_key("bar"));

        let (unchanged, removed_again) = remove_dependency_from_toml(&updated, "missing");
        assert!(!removed_again);
        assert_eq!(unchanged, updated);
    }

    #[test]
    fn write_manifest_atomic_validates_and_writes() {
        let dir = std::env::temp_dir().join(format!("isurus_manifest_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("isurus.toml");

        assert!(write_manifest_atomic(&path, "[package]\nname = \"bad\"\n").is_err());
        assert!(!path.exists());

        write_manifest_atomic(&path, BASE_MANIFEST).expect("write valid manifest");
        assert_eq!(fs::read_to_string(&path).unwrap(), BASE_MANIFEST);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_multiline_array_with_comments_and_trailing_comma() {
        let src = r#"[package]
name = "demo"
entry = "src/main.isr"

[policy]
allow = [ # header comment
  "IO", # stdout
  # comment-only line
  "FS.Read", # read files
] # closing comment
allow_paths = [
  "/var/log",
  "./data", # trailing comma + comment
]
deny = ["Proc"]
"#;
        let parsed = Manifest::parse("isurus.toml", src).expect("valid multiline arrays");
        assert_eq!(
            parsed.allow,
            Some(vec!["IO".to_string(), "FS.Read".to_string()])
        );
        assert_eq!(
            parsed.allow_paths,
            vec!["/var/log".to_string(), "./data".to_string()]
        );
        assert_eq!(parsed.deny, vec!["Proc".to_string()]);
    }

    #[test]
    fn parse_multiline_empty_array_and_bracket_in_string() {
        let src = r#"[package]
name = "demo"
entry = "src/main.isr"

[policy]
allow = [
  # empty for now
]
allow_paths = [
  "/tmp/dir[1]",
  "/tmp/dir#2",
]
"#;
        let parsed = Manifest::parse("isurus.toml", src).expect("valid multiline edge cases");
        assert_eq!(parsed.allow, Some(Vec::new()));
        assert_eq!(
            parsed.allow_paths,
            vec!["/tmp/dir[1]".to_string(), "/tmp/dir#2".to_string()]
        );
    }

    #[test]
    fn parse_unclosed_multiline_array_errors() {
        let src = r#"[package]
name = "demo"
entry = "src/main.isr"

[policy]
allow_paths = [
  "/var/log",
"#;
        let err = Manifest::parse("isurus.toml", src).expect_err("expected E213_INVALID_MANIFEST");
        assert_eq!(err.code, "E213_INVALID_MANIFEST");
    }
}
