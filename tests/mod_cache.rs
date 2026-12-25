use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn temp_project(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "isurus_mod_cache_test_{}_{}_{}",
        label,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    dir
}

fn write_sample_project(dir: &Path) -> PathBuf {
    let manifest = dir.join("isurus.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"mod_cache_demo\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("src").join("math.isr"),
        "mod math\npub struct Vec2 { x: i64, y: i64 }\npub enum Sign { Pos, Neg }\npub fn add(a: i64, b: i64) -> i64 { return a + b }\n",
    )
    .unwrap();
    fs::write(
        dir.join("src").join("main.isr"),
        "mod main\nimport math\npub fn main() uses [IO] { print_i64(add(20, 22)) }\n",
    )
    .unwrap();
    manifest
}

fn read_meta_files(mod_cache_dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(rd) = fs::read_dir(mod_cache_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("meta") {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            let body = fs::read_to_string(&p).unwrap_or_default();
            out.insert(name, body);
        }
    }
    out
}

fn extract_json_u64(json: &str, key: &str) -> u64 {
    let needle = format!("\"{}\":", key);
    let idx = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key '{}' in json: {}", key, json));
    let rest = &json[idx + needle.len()..];
    let digits: String = rest
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("failed to parse '{}' in '{}': {}", key, json, e))
}

fn extract_nested_json_u64(json: &str, section: &str, key: &str) -> u64 {
    let needle = format!("\"{}\":{{", section);
    let idx = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing section '{}' in json: {}", section, json));
    extract_json_u64(&json[idx..], key)
}

#[test]
fn check_populates_mod_cache_and_stats_json_reports_accurately() {
    let dir = temp_project("check_stats");
    let manifest = write_sample_project(&dir);

    let out = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "check failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mod_cache_dir = dir.join(".isr").join("mod_cache");
    let metas = read_meta_files(&mod_cache_dir);
    assert_eq!(metas.len(), 2, "expected 2 .meta files, got {:?}", metas.keys().collect::<Vec<_>>());

    let mut saw_math = false;
    let mut saw_main = false;
    let mut total_meta_bytes = 0u64;
    for (fname, content) in &metas {
        total_meta_bytes += fs::metadata(mod_cache_dir.join(fname)).unwrap().len();
        if content.contains("module=math\n") {
            saw_math = true;
            assert!(content.contains("pub_fns=1\n"), "{}", content);
            assert!(content.contains("pub_structs=1\n"), "{}", content);
            assert!(content.contains("pub_enums=1\n"), "{}", content);
            assert!(content.contains("timestamp="), "{}", content);
        } else if content.contains("module=main\n") {
            saw_main = true;
            assert!(content.contains("pub_fns=1\n"), "{}", content);
            assert!(content.contains("capabilities=IO\n"), "{}", content);
        }
    }
    assert!(saw_math && saw_main, "expected both math and main .meta entries");

    let stats_out = Command::new(isurus_bin())
        .args(["cache", "stats", "--manifest", manifest.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        stats_out.status.success(),
        "cache stats failed:\n{}",
        String::from_utf8_lossy(&stats_out.stderr)
    );
    let json = String::from_utf8_lossy(&stats_out.stdout);
    assert_eq!(extract_nested_json_u64(&json, "mod_cache", "entries"), 2, "{}", json);
    assert_eq!(
        extract_nested_json_u64(&json, "mod_cache", "bytes"),
        total_meta_bytes,
        "{}",
        json
    );
    assert!(extract_json_u64(&json, "total_entries") >= 2, "{}", json);
    assert!(
        extract_json_u64(&json, "total_bytes") >= total_meta_bytes,
        "{}",
        json
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn editing_one_module_preserves_unchanged_module_entry() {
    let dir = temp_project("partial_invalidation");
    let manifest = write_sample_project(&dir);

    let c1 = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(c1.status.success());

    let mod_cache_dir = dir.join(".isr").join("mod_cache");
    let before = read_meta_files(&mod_cache_dir);
    assert_eq!(before.len(), 2);
    let main_entry = before
        .iter()
        .find(|(_, v)| v.contains("module=main\n"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .unwrap();
    let old_math_key = before
        .iter()
        .find(|(_, v)| v.contains("module=math\n"))
        .map(|(k, _)| k.clone())
        .unwrap();

    // Edit only math.isr
    fs::write(
        dir.join("src").join("math.isr"),
        "mod math\npub struct Vec2 { x: i64, y: i64 }\npub enum Sign { Pos, Neg }\npub fn add(a: i64, b: i64) -> i64 { return a + b + 0 }\n",
    )
    .unwrap();

    let c2 = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(c2.status.success());

    let after = read_meta_files(&mod_cache_dir);
    assert_eq!(after.len(), 3, "expected old math + new math + unchanged main");
    assert_eq!(
        after.get(&main_entry.0),
        Some(&main_entry.1),
        "unchanged main.isr entry must be preserved"
    );
    assert!(after.contains_key(&old_math_key));
    let new_math_count = after.values().filter(|v| v.contains("module=math\n")).count();
    assert_eq!(new_math_count, 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn no_cache_and_gc_dry_run_and_max_age_zero() {
    let dir = temp_project("gc_and_nocache");
    let manifest = write_sample_project(&dir);

    // 1. --no-cache must not create .isr/mod_cache
    let nc = Command::new(isurus_bin())
        .args(["check", "--no-cache", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(nc.status.success());
    assert!(!dir.join(".isr").join("mod_cache").exists());

    // 2. ISURUS_NO_CACHE=1 must not create .isr/mod_cache
    let env_nc = Command::new(isurus_bin())
        .env("ISURUS_NO_CACHE", "1")
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(env_nc.status.success());
    assert!(!dir.join(".isr").join("mod_cache").exists());

    // 3. Normal check populates .isr/mod_cache
    let c = Command::new(isurus_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(c.status.success());
    let mod_cache_dir = dir.join(".isr").join("mod_cache");
    assert_eq!(read_meta_files(&mod_cache_dir).len(), 2);

    // 4. gc --dry-run --max-age-days 0 keeps files
    let dry = Command::new(isurus_bin())
        .args([
            "cache",
            "gc",
            "--manifest",
            manifest.to_str().unwrap(),
            "--max-age-days",
            "0",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("evicted_age=2"), "{}", dry_out);
    assert_eq!(read_meta_files(&mod_cache_dir).len(), 2);

    // 5. gc --max-age-days 0 evicts .meta files
    let real = Command::new(isurus_bin())
        .args([
            "cache",
            "gc",
            "--manifest",
            manifest.to_str().unwrap(),
            "--max-age-days",
            "0",
        ])
        .output()
        .unwrap();
    assert!(real.status.success(), "{}", String::from_utf8_lossy(&real.stderr));
    let real_out = String::from_utf8_lossy(&real.stdout);
    assert!(real_out.contains("evicted_age=2"), "{}", real_out);
    assert_eq!(read_meta_files(&mod_cache_dir).len(), 0);

    let stats_after = Command::new(isurus_bin())
        .args(["cache", "stats", "--manifest", manifest.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(stats_after.status.success());
    let json_after = String::from_utf8_lossy(&stats_after.stdout);
    assert_eq!(extract_nested_json_u64(&json_after, "mod_cache", "entries"), 0, "{}", json_after);
    assert_eq!(extract_nested_json_u64(&json_after, "mod_cache", "bytes"), 0, "{}", json_after);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn build_populates_mod_cache() {
    let dir = temp_project("build_mod_cache");
    let manifest = write_sample_project(&dir);
    let out_bin = dir.join(if cfg!(windows) { "demo.exe" } else { "demo" });

    let b = Command::new(isurus_bin())
        .args([
            "build",
            "--manifest",
            manifest.to_str().unwrap(),
            "-o",
            out_bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        b.status.success(),
        "build failed:\n{}",
        String::from_utf8_lossy(&b.stderr)
    );

    let mod_cache_dir = dir.join(".isr").join("mod_cache");
    let metas = read_meta_files(&mod_cache_dir);
    assert_eq!(metas.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}
