mod ast;
mod audit;
mod cache;
mod cc;
mod pqc;
mod checker;
mod codegen_c;
mod codegen_ydir;
mod diag;
mod fmt;
mod fuzz;
mod lexer;
mod loader;
mod lockfile;
mod lsp;
mod manifest;
mod mcp;
mod mldsa_host;
mod mono;
mod native_spec;
mod parser;
mod pkg;
mod policy;
mod prove;
mod publish;
mod registry;
mod resolver;
mod semver;
mod sha256;
mod tester;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

fn print_usage() {
    eprintln!("Yant v{} — AI-native (90/10) systems language", env!("CARGO_PKG_VERSION"));
    eprintln!("Usage:");
    eprintln!("  yant init [dir]");
    eprintln!("  yant keygen [--out <file>] [--force]");
    eprintln!("  yant publish [--manifest <yant.toml>] [--registry <url-or-dir>] [--key <file>] [--dry-run] [--allow-dirty]");
    eprintln!("  yant registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]");
    eprintln!("  yant mcp");
    eprintln!("  yant lsp");
    eprintln!("  yant lock [--ai] [--manifest <yant.toml>] [--check]");
    eprintln!("  yant fetch [--ai] [--manifest <yant.toml>]");
    eprintln!("  yant fmt [--check | --stdout] <file.yant>");
    eprintln!("  yant check [--ai] [--manifest <yant.toml>] [--allow <caps>] [--deny <caps>] [<file.yant>]");
    eprintln!("  yant audit [--manifest <yant.toml>] [--sarif] [<file.yant>]");
    eprintln!("  yant audit --diff [--ai | --autonomy-gate] <old.yant> <new.yant>");
    eprintln!("  yant context <file.yant> [<fn_name>]");
    eprintln!("  yant test [--ai] [--manifest <yant.toml>] [--allow <caps>] [--deny <caps>] [<file.yant>]");
    eprintln!("  yant fuzz [--ai] [--manifest <yant.toml>] [--iters N] [<file.yant>]");
    eprintln!("  yant prove [--emit-smt2] [--ai] [--fn <name>] [--manifest <yant.toml>] <file.yant>");
    eprintln!("  yant emit-c [--debug] [--hardened] <file.yant>");
    eprintln!("  yant build [--manifest <yant.toml>] [--allow <caps>] [--deny <caps>] [--target <triple>] [--no-cache] [<file.yant>] [-o <out>]");
    eprintln!("  yant run [--record <trace.ytrace>] [--manifest <yant.toml>] [--allow <caps>] [--deny <caps>] [<file.yant>]");
    eprintln!("  yant replay <trace.ytrace> [--manifest <yant.toml>] [<file.yant>]");
}

fn load_and_parse(path: &str) -> Result<(String, ast::Module), Vec<diag::Diagnostic>> {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            return Err(vec![diag::Diagnostic::new(
                "E001_IO_ERROR",
                path,
                0,
                0,
                format!("failed to read file: {}", e),
            )]);
        }
    };
    let tokens = lexer::tokenize(path, &src)?;
    let module = parser::parse_module(path, &tokens)?;
    Ok((src, module))
}

fn load_and_check_with_policy_ctx(
    path: &str,
    pol: &policy::CapabilityPolicy,
    ctx: Option<&loader::LoadContext>,
) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    let mut module = loader::load_module_dag_with_context(path, ctx)?;
    mono::monomorphize_module(&mut module);
    let mut res = checker::check_module(path, &module);
    let mut pol_diags = policy::check_policy(path, &module, pol);
    res.diags.append(&mut pol_diags);
    if res.diags.is_empty() {
        Ok((module, res.type_info))
    } else {
        Err(res.diags)
    }
}

fn load_and_check_ctx(
    path: &str,
    ctx: Option<&loader::LoadContext>,
) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    load_and_check_with_policy_ctx(path, &policy::CapabilityPolicy::default(), ctx)
}

fn build_policy_header(pol: &policy::CapabilityPolicy) -> String {
    let mut pol_hdr = String::new();
    if !pol.allow_hosts.is_empty() {
        pol_hdr.push_str(&format!("#define YANT_POLICY_ALLOW_HOSTS \"{}\"\n", pol.allow_hosts.join(",")));
    }
    if !pol.allow_paths.is_empty() {
        pol_hdr.push_str(&format!("#define YANT_POLICY_ALLOW_PATHS \"{}\"\n", pol.allow_paths.join(",")));
    }
    if !pol.allow_cmds.is_empty() {
        pol_hdr.push_str(&format!("#define YANT_POLICY_ALLOW_CMDS \"{}\"\n", pol.allow_cmds.join(",")));
    }
    if !pol.allow_env.is_empty() {
        pol_hdr.push_str(&format!("#define YANT_POLICY_ALLOW_ENV \"{}\"\n", pol.allow_env.join(",")));
    }
    if !pol.ai_allow_models.is_empty() {
        pol_hdr.push_str(&format!("#define YANT_POLICY_AI_ALLOW_MODELS \"{}\"\n", pol.ai_allow_models.join(",")));
    }
    if pol.ai_local_only {
        pol_hdr.push_str("#define YANT_POLICY_AI_LOCAL_ONLY 1\n");
    }
    pol_hdr
}

#[allow(clippy::too_many_arguments)]
fn compile_to_bin(
    src_path: &str,
    out_path: &Path,
    pol: &policy::CapabilityPolicy,
    release: bool,
    hardened: bool,
    debug: bool,
    target: Option<&str>,
    use_cache: bool,
    manifest_ctx: Option<(&Path, &manifest::Manifest)>,
    load_ctx: Option<&loader::LoadContext>,
) -> i32 {
    let (module, type_info) = match load_and_check_with_policy_ctx(src_path, pol, load_ctx) {
        Ok(m) => m,
        Err(diags) => {
            for d in &diags {
                eprintln!("{}", d.format_human());
            }
            return 1;
        }
    };

    let pol_hdr = build_policy_header(pol);

    // Incremental build cache: fingerprint all inputs before generating C.
    let cache_enabled = use_cache
        && !matches!(std::env::var("YANT_NO_CACHE"), Ok(v) if !v.is_empty() && v != "0");
    let mut flags: Vec<String> = Vec::new();
    if release {
        flags.push("--release".to_string());
    }
    if hardened {
        flags.push("--hardened".to_string());
    }
    if debug {
        flags.push("--debug".to_string());
    }
    let fingerprint = if cache_enabled {
        cache::compute_fingerprint(
            env!("CARGO_PKG_VERSION"),
            src_path,
            out_path,
            manifest_ctx.map(|(p, _)| p),
            manifest_ctx.map(|(_, m)| m),
            &flags,
            &pol_hdr,
            target,
        )
    } else {
        None
    };
    let project_root = manifest_ctx
        .and_then(|(p, _)| p.parent().map(|d| d.to_path_buf()))
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| {
            Path::new(src_path)
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| d.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."))
        });
    let cache_path = out_path.with_extension("yant_hash");
    let final_out = cc::target_exe_path(out_path, target);
    if let Some(fp) = &fingerprint {
        if cache::try_hit(&project_root, fp, &final_out) {
            let _ = fs::write(&cache_path, &fp[..16]);
            eprintln!("yant: cached build -> {}", out_path.display());
            return 0;
        }
    }

    let mut c_code = codegen_c::emit_c_with_options(&module, &type_info, hardened, debug);
    if !pol_hdr.is_empty() {
        c_code = format!("{}{}", pol_hdr, c_code);
    }
    let tmp_c = env::temp_dir().join(format!("yant_build_{}.c", std::process::id()));
    if let Err(e) = fs::write(&tmp_c, &c_code) {
        eprintln!("failed to write temp C file: {}", e);
        return 1;
    }

    let opt = if debug { cc::OptLevel::Debug } else if hardened { cc::OptLevel::Hardened } else if release { cc::OptLevel::Release } else { cc::OptLevel::O2 };
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in c_code.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let opt_tag: u8 = if debug { 1 } else if hardened { 2 } else if release { 3 } else { 4 };
    hash ^= opt_tag as u64;
    hash = hash.wrapping_mul(0x100000001b3);
    if let Some(t) = target {
        for b in t.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    let hash_hex = format!("{:016x}", hash);
    let sidecar_hex = match &fingerprint {
        Some(fp) => fp[..16].to_string(),
        None => hash_hex,
    };
    if !cache_enabled && out_path.exists() {
        if let Ok(prev) = fs::read_to_string(&cache_path) {
            if prev.trim() == sidecar_hex {
                let _ = fs::remove_file(&tmp_c);
                return 0;
            }
        }
    }

    let res = cc::compile_c_target(&tmp_c, out_path, opt, target);
    let _ = fs::remove_file(&tmp_c);

    match res {
        Ok(actual_out) => {
            let _ = fs::write(&cache_path, &sidecar_hex);
            if let Some(fp) = &fingerprint {
                cache::store_artifact(&project_root, fp, &actual_out);
            }
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

struct ParsedArgs {
    allow: Option<String>,
    deny: Option<String>,
    manifest_opt: Option<String>,
    ai_mode: bool,
    release: bool,
    hardened: bool,
    debug: bool,
    out_opt: Option<String>,
    target_opt: Option<String>,
    iters_opt: Option<usize>,
    no_cache: bool,
    positional: Vec<String>,
    pass_args: Vec<String>,
}

fn is_unknown_flag(arg: &str) -> bool {
    arg.starts_with("--")
        || (arg.starts_with('-')
            && arg.len() >= 2
            && arg.chars().nth(1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false))
}

fn parse_common_args(args: &[String]) -> ParsedArgs {
    let mut allow: Option<String> = None;
    let mut deny: Option<String> = None;
    let mut manifest_opt: Option<String> = None;
    let mut ai_mode = false;
    let mut release = false;
    let mut hardened = false;
    let mut debug = false;
    let mut out_opt: Option<String> = None;
    let mut target_opt: Option<String> = None;
    let mut iters_opt: Option<usize> = None;
    let mut no_cache = false;
    let mut positional = Vec::new();
    let mut pass_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            pass_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        match args[i].as_str() {
            "--ai" => ai_mode = true,
            "--release" => release = true,
            "--hardened" => hardened = true,
            "--debug" => debug = true,
            "--no-cache" => no_cache = true,
            "--allow" if i + 1 < args.len() => {
                allow = Some(args[i + 1].clone());
                i += 1;
            }
            "--deny" if i + 1 < args.len() => {
                deny = Some(args[i + 1].clone());
                i += 1;
            }
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--target" if i + 1 < args.len() => {
                target_opt = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--target=") => {
                target_opt = Some(s["--target=".len()..].to_string());
            }
            "--iters" if i + 1 < args.len() => {
                iters_opt = args[i + 1].parse().ok();
                i += 1;
            }
            "-o" if i + 1 < args.len() => {
                out_opt = Some(args[i + 1].clone());
                i += 1;
            }
            other if is_unknown_flag(other) => {
                eprintln!(
                    "{}",
                    diag::Diagnostic::new(
                        "E001_IO_ERROR",
                        "cli",
                        0,
                        0,
                        format!("unknown flag '{}' (use '--' before passing flags to the program)", other),
                    )
                    .format_human()
                );
                exit(1);
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    ParsedArgs {
        allow,
        deny,
        manifest_opt,
        ai_mode,
        release,
        hardened,
        debug,
        out_opt,
        target_opt,
        iters_opt,
        no_cache,
        positional,
        pass_args,
    }
}

fn resolve_target_and_policy(
    parsed: &ParsedArgs,
) -> Result<(String, policy::CapabilityPolicy, Option<manifest::Manifest>), Vec<diag::Diagnostic>> {
    let manifest_path: Option<PathBuf> = if let Some(mp) = &parsed.manifest_opt {
        Some(PathBuf::from(mp))
    } else if parsed.positional.is_empty() {
        let local = PathBuf::from("yant.toml");
        if local.exists() {
            Some(local)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(mp) = manifest_path {
        let m = manifest::Manifest::load(&mp).map_err(|d| vec![d])?;
        let target = if let Some(f) = parsed.positional.first() {
            f.clone()
        } else {
            m.entry_path(&mp).to_string_lossy().to_string()
        };
        let pol = m.merge_policy(parsed.allow.as_deref(), parsed.deny.as_deref());
        Ok((target, pol, Some(m)))
    } else if let Some(f) = parsed.positional.first() {
        let pol = policy::CapabilityPolicy::from_csv(parsed.allow.as_deref(), parsed.deny.as_deref());
        Ok((f.clone(), pol, None))
    } else {
        Err(vec![diag::Diagnostic::new(
            "E213_INVALID_MANIFEST",
            "yant.toml",
            0,
            0,
            "no input file specified and no yant.toml found in current directory",
        )
        .with_patch("pass a <file.yant> argument or create a yant.toml with 'yant init'")])
    }
}

/// Mirrors `resolve_target_and_policy` manifest discovery so build-cache keys
/// and lockfile preflight checks can locate `yant.toml`.
fn resolve_manifest_path(parsed: &ParsedArgs) -> Option<PathBuf> {
    if let Some(mp) = &parsed.manifest_opt {
        Some(PathBuf::from(mp))
    } else if parsed.positional.is_empty() && Path::new("yant.toml").exists() {
        Some(PathBuf::from("yant.toml"))
    } else {
        None
    }
}

/// Verifies `yant.lock` (when present) before `yant build` / `yant check` and
/// returns the verified package import bindings for the module loader.
fn verify_lock_preflight(
    manifest_path: &Path,
    manifest: &manifest::Manifest,
) -> Result<loader::LoadContext, Vec<diag::Diagnostic>> {
    let base = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !base.join("yant.lock").exists() {
        return Ok(loader::LoadContext::default());
    }
    let locked = lockfile::verify_lockfile(manifest_path, manifest)?;
    Ok(loader::LoadContext::from_locked(base, manifest, &locked))
}

fn print_diags(diags: &[diag::Diagnostic], ai_mode: bool) {
    if ai_mode {
        println!("{}", diag::format_json_report(diags));
    } else {
        for d in diags {
            eprintln!("{}", d.format_human());
        }
    }
}

fn cmd_init(args: &[String]) -> i32 {
    let dir = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("yant_app");

    let src_dir = dir.join("src");
    if let Err(e) = fs::create_dir_all(&src_dir) {
        eprintln!("failed to create directory {}: {}", src_dir.display(), e);
        return 1;
    }
    let manifest_path = dir.join("yant.toml");
    let entry_path = src_dir.join("main.yant");
    if !manifest_path.exists() {
        if let Err(e) = fs::write(&manifest_path, manifest::Manifest::default_template(name)) {
            eprintln!("failed to write {}: {}", manifest_path.display(), e);
            return 1;
        }
    }
    if !entry_path.exists() {
        let starter = format!(
            "mod {}\n\npub fn main() uses [IO] {{\n  print(\"hello from {}\")\n}}\n",
            name.replace('-', "_"),
            name
        );
        if let Err(e) = fs::write(&entry_path, starter) {
            eprintln!("failed to write {}: {}", entry_path.display(), e);
            return 1;
        }
    }
    println!("initialized Yant project at {}", manifest_path.display());
    0
}

fn cmd_keygen(args: &[String]) -> i32 {
    let mut out: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" if i + 1 < args.len() => {
                out = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--force" => force = true,
            other => {
                eprintln!("unknown argument '{}' for yant keygen", other);
                return 2;
            }
        }
        i += 1;
    }
    let path = match out {
        Some(p) => p,
        None => match publish::default_key_path() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        },
    };
    if path.exists() && !force {
        eprintln!(
            "signing key '{}' already exists; pass --force to replace it",
            path.display()
        );
        return 1;
    }
    let (public_key, secret_key) = match mldsa_host::keygen() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("failed to generate ML-DSA-65 keypair: {}", e);
            return 1;
        }
    };
    if force {
        let _ = fs::remove_file(&path);
    }
    let key = publish::SigningKey {
        public_key,
        secret_key,
    };
    if let Err(e) = publish::write_key(&path, &key) {
        eprintln!("{}", e);
        return 1;
    }
    println!("generated ML-DSA-65 signing key: {}", path.display());
    println!("public key fingerprint: {}", publish::key_fingerprint(&key.public_key));
    0
}

fn cmd_publish(args: &[String]) -> i32 {
    let mut manifest_opt: Option<String> = None;
    let mut registry_opt: Option<String> = None;
    let mut key_opt: Option<String> = None;
    let mut git_opt: Option<String> = None;
    let mut entry_opt: Option<String> = None;
    let mut dry_run = false;
    let mut allow_dirty = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--registry" if i + 1 < args.len() => {
                registry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--key" if i + 1 < args.len() => {
                key_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--git" if i + 1 < args.len() => {
                git_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--entry" if i + 1 < args.len() => {
                entry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--dry-run" => dry_run = true,
            "--allow-dirty" => allow_dirty = true,
            other => {
                eprintln!("unknown argument '{}' for yant publish", other);
                return 2;
            }
        }
        i += 1;
    }

    let manifest_path = PathBuf::from(manifest_opt.unwrap_or_else(|| "yant.toml".to_string()));
    let manifest = match manifest::Manifest::load(&manifest_path) {
        Ok(m) => m,
        Err(d) => {
            eprintln!("{}", d.format_human());
            return 1;
        }
    };
    let package_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let (mut git, rev) = match publish::git_source(&package_dir, allow_dirty) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    if let Some(g) = git_opt {
        git = publish::normalize_git_url(&g);
    }
    let checksum = match publish::committed_checksum(&git, &rev) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to checksum '{}' at {}: {}", git, rev, e);
            return 1;
        }
    };
    let dependencies = match publish::manifest_dependencies(&manifest) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let entry = entry_opt.unwrap_or_else(|| manifest.entry.clone());
    let entry_path = package_dir.join(&entry);
    if entry.starts_with('/')
        || entry.contains('\\')
        || entry.contains(':')
        || entry
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !entry_path.is_file()
    {
        eprintln!(
            "entry '{}' must be an existing safe package-relative path",
            entry
        );
        return 1;
    }
    let input = publish::PublishInput {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        git,
        rev,
        entry,
        checksum,
        dependencies,
    };

    let key_path = key_opt
        .map(PathBuf::from)
        .or_else(|| env::var_os("YANT_SIGNING_KEY").map(PathBuf::from))
        .or_else(|| publish::default_key_path().ok());
    let Some(key_path) = key_path else {
        eprintln!("could not determine a signing key path; pass --key <file>");
        return 1;
    };
    let key = match publish::load_key(&key_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{}", e);
            eprintln!("run `yant keygen` to create a signing key");
            return 1;
        }
    };
    let (record, _signature) = match publish::build_signed_record(&input, &key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("failed to sign registry record: {}", e);
            return 1;
        }
    };

    if dry_run {
        print!("{}", record);
        return 0;
    }

    let registry_url = registry_opt.unwrap_or_else(|| registry::effective_registry_url(None));
    let registry_root = if Path::new(&registry_url).is_dir() {
        PathBuf::from(&registry_url)
    } else {
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match registry::RegistryIndex::open(&cwd, &cwd, &registry_url) {
            Ok(index) => index.root,
            Err(e) => {
                eprintln!("failed to open registry '{}': {}", registry_url, e);
                return 1;
            }
        }
    };
    match publish::write_record(&registry_root, &input, &record) {
        Ok(path) => {
            println!(
                "published {} {} -> {}",
                input.name,
                input.version,
                path.display()
            );
            println!("checksum: {}", input.checksum);
            println!(
                "signature: ML-DSA-65 ({})",
                publish::key_fingerprint(&key.public_key)
            );
            println!("next: commit the record in the registry checkout and open a pull request");
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn cmd_registry(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) != Some("verify") {
        eprintln!("usage: yant registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]");
        return 2;
    }
    let mut registry_opt: Option<String> = None;
    let mut require_signature = false;
    let mut check_sources = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" if i + 1 < args.len() => {
                registry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--require-signature" => require_signature = true,
            "--check-sources" => check_sources = true,
            other => {
                eprintln!("unknown argument '{}' for yant registry verify", other);
                return 2;
            }
        }
        i += 1;
    }
    let registry_url = registry_opt.unwrap_or_else(|| registry::effective_registry_url(None));
    let registry_root = if Path::new(&registry_url).is_dir() {
        PathBuf::from(&registry_url)
    } else {
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match registry::RegistryIndex::open(&cwd, &cwd, &registry_url) {
            Ok(index) => index.root,
            Err(e) => {
                eprintln!("failed to open registry '{}': {}", registry_url, e);
                return 1;
            }
        }
    };
    match publish::verify_registry(&registry_root, require_signature, check_sources) {
        Ok((checked, signed, failures)) => {
            for failure in &failures {
                eprintln!("FAIL {}", failure);
            }
            if !failures.is_empty() {
                eprintln!(
                    "registry verification failed: {} record(s) checked, {} signed, {} failure(s)",
                    checked,
                    signed,
                    failures.len()
                );
                return 1;
            }
            println!(
                "verified registry '{}': {} record(s) checked, {} signed",
                registry_root.display(),
                checked,
                signed
            );
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        exit(1);
    }

    match args[1].as_str() {
        "--version" | "-V" => {
            println!("yant {}", env!("CARGO_PKG_VERSION"));
        }
        "--help" | "-h" => {
            print_usage();
        }
        "mcp" => {
            mcp::run_mcp_server();
            return;
        }
        "context" => {
            if args.len() < 3 {
                print_usage();
                exit(1);
            }
            let path = &args[2];
            let target = args.get(3).map(|s| s.as_str());
            match load_and_parse(path) {
                Ok((_, m)) => print!("{}", audit::render_context_pack(&m, target)),
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "prove" => {
            let mut emit_smt2 = false;
            let mut ai_mode = false;
            let mut fn_opt: Option<String> = None;
            let mut file_opt: Option<String> = None;
            let mut manifest_opt: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--emit-smt2" => emit_smt2 = true,
                    "--ai" => ai_mode = true,
                    "--fn" => {
                        if i + 1 < args.len() {
                            fn_opt = Some(args[i + 1].clone());
                            i += 1;
                        }
                    }
                    "--manifest" => {
                        if i + 1 < args.len() {
                            manifest_opt = Some(args[i + 1].clone());
                            i += 1;
                        }
                    }
                    other => file_opt = Some(other.to_string()),
                }
                i += 1;
            }
            let Some(path) = file_opt else {
                print_usage();
                exit(1);
            };
            let load_ctx = match manifest_opt {
                Some(mp) => {
                    let mp = PathBuf::from(mp);
                    let m = match manifest::Manifest::load(&mp) {
                        Ok(m) => m,
                        Err(d) => {
                            eprintln!("{}", d.format_human());
                            exit(1);
                        }
                    };
                    match verify_lock_preflight(&mp, &m) {
                        Ok(ctx) => Some(ctx),
                        Err(diags) => {
                            for d in &diags {
                                eprintln!("{}", d.format_human());
                            }
                            exit(1);
                        }
                    }
                }
                None => None,
            };
            let (m, _) = match load_and_check_ctx(&path, load_ctx.as_ref()) {
                Ok(v) => v,
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            };
            let results = prove::prove_module(&m, fn_opt.as_deref(), emit_smt2);
            if emit_smt2 {
                for r in &results {
                    if !r.smt2.is_empty() {
                        print!("{}", r.smt2);
                    }
                }
            } else if ai_mode {
                println!("{}", prove::render_prove_json(&results));
            } else {
                for r in &results {
                    println!("[{}] {}: {}", r.status.to_uppercase(), r.fn_name, r.detail);
                }
            }
            if results.iter().any(|r| r.status == "counterexample") {
                exit(1);
            }
        }
        "lsp" => {
            lsp::run_lsp_server();
            return;
        }
        "lock" => {
            let check_only = args[2..].iter().any(|a| a == "--check" || a == "--verify");
            let filtered: Vec<String> = args[2..]
                .iter()
                .filter(|a| *a != "--check" && *a != "--verify")
                .cloned()
                .collect();
            let parsed = parse_common_args(&filtered);
            let mp = parsed
                .manifest_opt
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("yant.toml"));
            let m = match manifest::Manifest::load(&mp) {
                Ok(m) => m,
                Err(d) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[d]));
                    } else {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            };
            let result = if check_only {
                lockfile::verify_lockfile(&mp, &m)
            } else {
                lockfile::generate_lockfile(&mp, &m)
            };
            match result {
                Ok(deps) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else if check_only {
                        println!("verified {} locked dependencies in yant.lock", deps.len());
                    } else {
                        println!("locked {} dependencies in yant.lock", deps.len());
                    }
                }
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            }
        }
        "fetch" => {
            let parsed = parse_common_args(&args[2..]);
            let mp = parsed
                .manifest_opt
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("yant.toml"));
            let m = match manifest::Manifest::load(&mp) {
                Ok(m) => m,
                Err(d) => {
                    print_diags(&[d], parsed.ai_mode);
                    exit(1);
                }
            };
            match lockfile::fetch_locked(&mp, &m) {
                Ok(deps) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else {
                        println!("fetched and verified {} locked dependencies", deps.len());
                    }
                }
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            }
        }
        "init" => {
            exit(cmd_init(&args[2..]));
        }
        "keygen" => {
            exit(cmd_keygen(&args[2..]));
        }
        "publish" => {
            exit(cmd_publish(&args[2..]));
        }
        "registry" => {
            exit(cmd_registry(&args[2..]));
        }
        "fmt" => {
            let mut check_only = false;
            let mut to_stdout = false;
            let mut file = None;
            for arg in &args[2..] {
                match arg.as_str() {
                    "--check" => check_only = true,
                    "--stdout" => to_stdout = true,
                    other => file = Some(other),
                }
            }
            let Some(path) = file else {
                print_usage();
                exit(1);
            };
            match load_and_parse(path) {
                Ok((src, module)) => {
                    let formatted = fmt::format_module(&module);
                    if check_only {
                        if src.replace("\r\n", "\n") != formatted {
                            eprintln!("unformatted: {}", path);
                            exit(1);
                        }
                        println!("formatted: {}", path);
                    } else if to_stdout {
                        print!("{}", formatted);
                    } else if let Err(e) = fs::write(path, &formatted) {
                        eprintln!("failed to write {}: {}", path, e);
                        exit(1);
                    } else {
                        println!("formatted: {}", path);
                    }
                }
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "check" => {
            let parsed = parse_common_args(&args[2..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                Ok(_) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else {
                        println!("ok: {}", path);
                    }
                }
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            }
        }
        "audit" => {
            let mut diff_mode = false;
            let mut sarif_mode = false;
            let mut autonomy_gate = false;
            let mut rest = Vec::new();
            for arg in &args[2..] {
                if arg == "--diff" {
                    diff_mode = true;
                } else if arg == "--sarif" {
                    sarif_mode = true;
                } else if arg == "--autonomy-gate" {
                    autonomy_gate = true;
                } else {
                    rest.push(arg.clone());
                }
            }
            let parsed = parse_common_args(&rest);
            if diff_mode {
                if parsed.positional.len() < 2 {
                    print_usage();
                    exit(1);
                }
                let (_, old_m) = match load_and_parse(&parsed.positional[0]) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                        exit(1);
                    }
                };
                let (_, new_m) = match load_and_parse(&parsed.positional[1]) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                        exit(1);
                    }
                };
                let diff = audit::diff_modules(&old_m, &new_m);
                if autonomy_gate {
                    println!("{}", audit::render_autonomy_gate_json(&diff));
                    if !audit::is_autonomy_safe(&diff) {
                        exit(2);
                    }
                } else if parsed.ai_mode {
                    println!("{}", audit::render_diff_json(&diff));
                } else {
                    print!("{}", audit::render_diff_human(&diff));
                }
            } else {
                let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                        exit(1);
                    }
                };
                let mut load_ctx = loader::LoadContext::default();
                if let (Some(mp), Some(m)) =
                    (resolve_manifest_path(&parsed), manifest_opt.as_ref())
                {
                    match verify_lock_preflight(&mp, m) {
                        Ok(ctx) => load_ctx = ctx,
                        Err(diags) => {
                            print_diags(&diags, parsed.ai_mode);
                            exit(1);
                        }
                    }
                }
                if sarif_mode {
                    match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                        Ok((m, _)) => {
                            println!("{}", audit::render_sarif(&path, &m, &[]));
                        }
                        Err(all_diags) => {
                            let m = load_and_parse(&path)
                                .map(|(_, m)| m)
                                .unwrap_or_else(|_| ast::Module {
                                    name: String::new(),
                                    imports: Vec::new(),
                                    structs: Vec::new(),
                                    enums: Vec::new(),
                                    traits: Vec::new(),
                                    impls: Vec::new(),
                                    functions: Vec::new(),
                                });
                            println!("{}", audit::render_sarif(&path, &m, &all_diags));
                            exit(1);
                        }
                    }
                } else {
                    match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                        Ok((m, _)) => print!("{}", audit::render_audit(&m)),
                        Err(diags) => {
                            for d in &diags {
                                eprintln!("{}", d.format_human());
                            }
                            exit(1);
                        }
                    }
                }
            }
        }
        "test" => {
            let parsed = parse_common_args(&args[2..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                Ok((m, ti)) => match tester::run_tests(&m, &ti) {
                    Ok(report) => {
                        if parsed.ai_mode {
                            println!("{}", report.to_json());
                        } else {
                            print!("{}", report.format_human());
                        }
                        if !report.ok {
                            exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("{}", e);
                        exit(1);
                    }
                },
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            }
        }
        "fuzz" => {
            let parsed = parse_common_args(&args[2..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            };
            let iters = parsed
                .iters_opt
                .or_else(|| manifest_opt.as_ref().and_then(|m| m.fuzz_iters))
                .unwrap_or(500);
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                Ok((m, ti)) => match fuzz::run_fuzz(&m, &ti, iters) {
                    Ok(report) => {
                        if parsed.ai_mode {
                            println!("{}", report.to_json());
                        } else {
                            print!("{}", report.format_human());
                        }
                        if !report.ok {
                            exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("{}", e);
                        exit(1);
                    }
                },
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            eprintln!("{}", d.format_human());
                        }
                    }
                    exit(1);
                }
            }
        }
        "emit-c" => {
            if args.len() < 3 {
                print_usage();
                exit(1);
            }
            let mut hardened = false;
            let mut debug = false;
            let mut path_opt: Option<&str> = None;
            let mut after_double_dash = false;
            for a in &args[2..] {
                if !after_double_dash && a == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash {
                    if a == "--hardened" {
                        hardened = true;
                        continue;
                    } else if a == "--debug" {
                        debug = true;
                        continue;
                    } else if is_unknown_flag(a) {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new(
                                "E001_IO_ERROR",
                                "cli",
                                0,
                                0,
                                format!("unknown flag '{}'", a),
                            )
                            .format_human()
                        );
                        exit(1);
                    }
                }
                if path_opt.is_none() {
                    path_opt = Some(a.as_str());
                }
            }
            let path = match path_opt {
                Some(p) => p,
                None => {
                    print_usage();
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if Path::new("yant.lock").exists() && Path::new("yant.toml").exists() {
                let mp = PathBuf::from("yant.toml");
                if let Ok(m) = manifest::Manifest::load(&mp) {
                    match verify_lock_preflight(&mp, &m) {
                        Ok(ctx) => load_ctx = ctx,
                        Err(diags) => {
                            print_diags(&diags, false);
                            exit(1);
                        }
                    }
                }
            }
            match load_and_check_ctx(path, Some(&load_ctx)) {
                Ok((m, ti)) => print!("{}", codegen_c::emit_c_with_options(&m, &ti, hardened, debug)),
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            }
        }
        "build" => {
            let parsed = parse_common_args(&args[2..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    for d in &diags {
                        eprintln!("{}", d.format_human());
                    }
                    exit(1);
                }
            };
            let manifest_path = resolve_manifest_path(&parsed);
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (manifest_path.as_deref(), manifest_opt.as_ref()) {
                match verify_lock_preflight(mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, false);
                        exit(1);
                    }
                }
            }
            let out = parsed.out_opt.map(PathBuf::from).unwrap_or_else(|| {
                if let Some(ref m) = manifest_opt {
                    PathBuf::from(&m.name)
                } else {
                    PathBuf::from(
                        Path::new(&path)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("a.out"),
                    )
                }
            });
            let manifest_ctx = manifest_path
                .as_deref()
                .zip(manifest_opt.as_ref());
            let code = compile_to_bin(
                &path,
                &out,
                &pol,
                parsed.release,
                parsed.hardened,
                parsed.debug,
                parsed.target_opt.as_deref(),
                !parsed.no_cache,
                manifest_ctx,
                Some(&load_ctx),
            );
            exit(code);
        }
        "run" => {
            let mut record_trace: Option<String> = None;
            let mut filtered_args = Vec::new();
            let mut ai = 2;
            while ai < args.len() {
                if args[ai] == "--record" && ai + 1 < args.len() {
                    record_trace = Some(args[ai + 1].clone());
                    ai += 2;
                } else {
                    filtered_args.push(args[ai].clone());
                    ai += 1;
                }
            }
            let parsed = parse_common_args(&filtered_args);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            let out = cc::exe_path(&env::temp_dir().join(format!("yant_run_{}", std::process::id())));
            let code = compile_to_bin(&path, &out, &pol, parsed.release, parsed.hardened, parsed.debug, None, false, None, Some(&load_ctx));
            if code != 0 {
                let _ = fs::remove_file(&out);
                exit(code);
            }
            let mut cmd = Command::new(&out);
            cmd.args(&parsed.pass_args);
            if let Some(ref tr) = record_trace {
                let _ = fs::write(tr, "");
                cmd.env("YANT_TRACE_RECORD", tr);
            }
            let run_status = cmd.status();
            let _ = fs::remove_file(&out);
            match run_status {
                Ok(s) => exit(s.code().unwrap_or(0)),
                Err(e) => {
                    eprintln!("failed to run binary: {}", e);
                    exit(1);
                }
            }
        }
        "replay" => {
            if args.len() < 3 {
                print_usage();
                exit(1);
            }
            let trace_path = args[2].clone();
            let parsed = parse_common_args(&args[3..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            let out = cc::exe_path(&env::temp_dir().join(format!("yant_replay_{}", std::process::id())));
            let code = compile_to_bin(&path, &out, &pol, parsed.release, parsed.hardened, parsed.debug, None, false, None, Some(&load_ctx));
            if code != 0 {
                let _ = fs::remove_file(&out);
                exit(code);
            }
            let run_status = Command::new(&out)
                .args(&parsed.pass_args)
                .env("YANT_TRACE_REPLAY", &trace_path)
                .status();
            let _ = fs::remove_file(&out);
            match run_status {
                Ok(s) => exit(s.code().unwrap_or(0)),
                Err(e) => {
                    eprintln!("failed to run replay binary: {}", e);
                    exit(1);
                }
            }
        }
        other if is_unknown_flag(other) => {
            eprintln!(
                "{}",
                diag::Diagnostic::new(
                    "E001_IO_ERROR",
                    "cli",
                    0,
                    0,
                    format!("unknown flag '{}'", other),
                )
                .format_human()
            );
            exit(1);
        }
        _ => {
            print_usage();
            exit(1);
        }
    }
}
