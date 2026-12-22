use crate::ast::Module;
use crate::diag::Diagnostic;
use crate::lexer;
use crate::lockfile::LockedDep;
use crate::manifest::{DependencySpec, Manifest};
use crate::parser;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Alias bindings available to modules inside one package directory.
#[derive(Debug, Clone)]
pub struct PackageBinding {
    #[allow(dead_code)]
    pub root: PathBuf,
    pub canonical_root: PathBuf,
    pub aliases: BTreeMap<String, PathBuf>,
}

/// Verified package/import context derived from `yant.lock`.
#[derive(Debug, Clone, Default)]
pub struct LoadContext {
    pub bindings: Vec<PackageBinding>,
}

impl LoadContext {
    pub fn from_locked(base_dir: &Path, manifest: &Manifest, locked: &[LockedDep]) -> Self {
        let mut bindings: Vec<PackageBinding> = Vec::new();
        let mut root_aliases: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (alias, spec) in &manifest.dependencies {
            let entry_path = match spec {
                DependencySpec::Path { path } => {
                    if Path::new(path).is_absolute() {
                        PathBuf::from(path)
                    } else {
                        base_dir.join(path)
                    }
                }
                DependencySpec::Git { .. } | DependencySpec::Registry { .. } => {
                    match locked.iter().find(|d| &d.name == alias) {
                        Some(d) => base_dir.join(&d.path),
                        None => continue,
                    }
                }
            };
            root_aliases.insert(alias.clone(), entry_path);
        }
        bindings.push(make_binding(base_dir.to_path_buf(), root_aliases));

        for d in locked.iter().filter(|d| d.registry.is_some()) {
            let Some(ver) = &d.version else { continue };
            let pkg_root = base_dir
                .join(".yant")
                .join("packages")
                .join(crate::pkg::sanitize_dep_name(&d.name))
                .join(crate::pkg::sanitize_dep_name(ver));
            let mut aliases: BTreeMap<String, PathBuf> = BTreeMap::new();
            for dep_name in d.dependencies.keys() {
                if let Some(dep) = locked.iter().find(|x| &x.name == dep_name) {
                    aliases.insert(dep_name.clone(), base_dir.join(&dep.path));
                }
            }
            bindings.push(make_binding(pkg_root, aliases));
        }
        // Longest root first so nested package directories take precedence.
        bindings.sort_by(|a, b| b.canonical_root.as_os_str().len().cmp(&a.canonical_root.as_os_str().len()));
        Self { bindings }
    }

    fn resolve_alias(&self, importer: &Path, alias: &str) -> Option<PathBuf> {
        let canon = fs::canonicalize(importer).unwrap_or_else(|_| importer.to_path_buf());
        for binding in &self.bindings {
            if canon.starts_with(&binding.canonical_root) {
                // The innermost package binding owns this file. Do not fall
                // through to an outer package's aliases (a nested dependency
                // checkout lives under the root project directory).
                return binding.aliases.get(alias).cloned();
            }
        }
        None
    }
}

fn make_binding(root: PathBuf, aliases: BTreeMap<String, PathBuf>) -> PackageBinding {
    let canonical_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    PackageBinding {
        root,
        canonical_root,
        aliases,
    }
}

/// Loads a root `.yant` file and all transitively imported modules in topological DAG order.
/// Enforces no circular imports (E211_CIRCULAR_IMPORT) and resolves `<name>.yant` relative
/// to the importing file's directory, then declared package aliases from `LoadContext`.
#[allow(dead_code)]
pub fn load_module_dag(root_path: &str) -> Result<Module, Vec<Diagnostic>> {
    load_module_dag_with_context(root_path, None)
}

pub fn load_module_dag_with_context(
    root_path: &str,
    ctx: Option<&LoadContext>,
) -> Result<Module, Vec<Diagnostic>> {
    let root = PathBuf::from(root_path);
    let mut visiting: Vec<PathBuf> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut loaded: Vec<(PathBuf, Module)> = Vec::new();
    let mut diags: Vec<Diagnostic> = Vec::new();

    dfs_load(&root, ctx, &mut visiting, &mut visited, &mut loaded, &mut diags);

    if !diags.is_empty() {
        return Err(diags);
    }

    // The last loaded module is the root module; earlier ones are its DAG dependencies.
    let Some((_, mut merged)) = loaded.pop() else {
        return Err(vec![Diagnostic::new(
            "E001_IO_ERROR",
            root_path,
            0,
            0,
            "failed to load root module",
        )]);
    };

    // Merge only public declarations from dependencies before root declarations
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    let mut functions = Vec::new();
    let mut seen_structs: HashMap<String, ()> = HashMap::new();
    let mut seen_enums: HashMap<String, ()> = HashMap::new();
    let mut seen_fns: HashMap<String, ()> = HashMap::new();

    for (_, dep) in loaded {
        for s in dep.structs {
            if s.is_pub && seen_structs.insert(s.name.clone(), ()).is_none() {
                structs.push(s);
            }
        }
        for e in dep.enums {
            if e.is_pub && seen_enums.insert(e.name.clone(), ()).is_none() {
                enums.push(e);
            }
        }
        for f in dep.functions {
            if f.is_pub && f.name != "main" && seen_fns.insert(f.name.clone(), ()).is_none() {
                functions.push(f);
            }
        }
    }

    structs.extend(merged.structs);
    enums.extend(merged.enums);
    functions.extend(merged.functions);

    merged.structs = structs;
    merged.enums = enums;
    merged.functions = functions;

    Ok(merged)
}

fn canonical_or_raw(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn dfs_load(
    path: &Path,
    ctx: Option<&LoadContext>,
    visiting: &mut Vec<PathBuf>,
    visited: &mut HashSet<PathBuf>,
    loaded: &mut Vec<(PathBuf, Module)>,
    diags: &mut Vec<Diagnostic>,
) {
    let key = canonical_or_raw(path);
    if visited.contains(&key) {
        return;
    }

    let path_str = path.to_string_lossy().to_string();
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            diags.push(Diagnostic::new(
                "E001_IO_ERROR",
                &path_str,
                0,
                0,
                format!("failed to read file: {}", e),
            ));
            return;
        }
    };

    let tokens = match lexer::tokenize(&path_str, &src) {
        Ok(t) => t,
        Err(mut d) => {
            diags.append(&mut d);
            return;
        }
    };
    let module = match parser::parse_module(&path_str, &tokens) {
        Ok(m) => m,
        Err(mut d) => {
            diags.append(&mut d);
            return;
        }
    };

    visiting.push(key.clone());
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));

    for imp in &module.imports {
        let sibling = base_dir.join(format!("{}.yant", imp.name));
        let alias_target = ctx.and_then(|c| c.resolve_alias(path, &imp.name));
        let dep_path = match (sibling.exists(), alias_target) {
            (true, Some(target)) => {
                let s_canon = canonical_or_raw(&sibling);
                let t_canon = canonical_or_raw(&target);
                if s_canon != t_canon {
                    diags.push(
                        Diagnostic::new(
                            "E250_PKG_IMPORT_AMBIGUOUS",
                            &path_str,
                            imp.span.line,
                            imp.span.col,
                            format!(
                                "import '{}' is ambiguous: local '{}' collides with package alias '{}'",
                                imp.name,
                                sibling.display(),
                                target.display()
                            ),
                        )
                        .with_patch("rename the local module or the dependency alias"),
                    );
                    continue;
                }
                sibling
            }
            (true, None) => sibling,
            (false, Some(target)) => target,
            (false, None) => {
                diags.push(
                    Diagnostic::new(
                        "E212_IMPORT_NOT_FOUND",
                        &path_str,
                        imp.span.line,
                        imp.span.col,
                        format!(
                            "imported module '{}' not found (expected '{}' or a declared dependency alias)",
                            imp.name,
                            sibling.display()
                        ),
                    )
                    .with_patch(format!(
                        "create '{}.yant', add a dependency named '{}', or fix import name",
                        imp.name, imp.name
                    )),
                );
                continue;
            }
        };
        let dep_key = canonical_or_raw(&dep_path);
        if let Some(pos) = visiting.iter().position(|p| p == &dep_key) {
            let mut cycle: Vec<String> = visiting[pos..]
                .iter()
                .map(|p| {
                    p.file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("?")
                        .to_string()
                })
                .collect();
            cycle.push(imp.name.clone());
            diags.push(
                Diagnostic::new(
                    "E211_CIRCULAR_IMPORT",
                    &path_str,
                    imp.span.line,
                    imp.span.col,
                    format!("circular import detected: {}", cycle.join(" -> ")),
                )
                .with_patch(format!(
                    "Yant requires a DAG module graph; break cycle: {}",
                    cycle.join(" -> ")
                )),
            );
            continue;
        }
        dfs_load(&dep_path, ctx, visiting, visited, loaded, diags);
    }

    visiting.pop();
    visited.insert(key.clone());
    loaded.push((key, module));
}
