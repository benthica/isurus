use crate::ast::Module;
use crate::diag::Diagnostic;
use crate::lexer;
use crate::parser;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Loads a root `.yant` file and all transitively imported modules in topological DAG order.
/// Enforces no circular imports (E211_CIRCULAR_IMPORT) and resolves `<name>.yant` relative
/// to the importing file's directory.
pub fn load_module_dag(root_path: &str) -> Result<Module, Vec<Diagnostic>> {
    let root = PathBuf::from(root_path);
    let mut visiting: Vec<PathBuf> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut loaded: Vec<(PathBuf, Module)> = Vec::new();
    let mut diags: Vec<Diagnostic> = Vec::new();

    dfs_load(&root, &mut visiting, &mut visited, &mut loaded, &mut diags);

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
        let dep_path = base_dir.join(format!("{}.yant", imp.name));
        if !dep_path.exists() {
            diags.push(
                Diagnostic::new(
                    "E212_IMPORT_NOT_FOUND",
                    &path_str,
                    imp.span.line,
                    imp.span.col,
                    format!(
                        "imported module '{}' not found (expected '{}')",
                        imp.name,
                        dep_path.display()
                    ),
                )
                .with_patch(format!("create '{}.yant' or fix import name", imp.name)),
            );
            continue;
        }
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
        dfs_load(&dep_path, visiting, visited, loaded, diags);
    }

    visiting.pop();
    visited.insert(key.clone());
    loaded.push((key, module));
}
