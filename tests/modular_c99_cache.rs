use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn isurus_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_isurus"))
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_test_{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_project(root: &Path, helper_body_extra: &str, math_extra_param: bool) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("isurus.toml"),
        "[package]\nname = \"mod_cache_demo\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n\n[policy]\nallow = [\"IO\"]\n",
    )
    .unwrap();

    fs::write(
        root.join("src/util.isr"),
        "mod util\n\npub fn double_val(x: i64) -> i64 {\n    return x * 2\n}\n",
    )
    .unwrap();

    if math_extra_param {
        fs::write(
            root.join("src/math.isr"),
            "mod math\n\npub fn compute(a: i64, b: i64, c: i64) -> i64 {\n    return a * 3 + b + c\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/helper.isr"),
            format!(
                "mod helper\n\nimport math\n\npub fn run_step(x: i64) -> i64 {{\n    {}\n    return compute(x, 7, 1)\n}}\n",
                helper_body_extra
            ),
        )
        .unwrap();
    } else {
        fs::write(
            root.join("src/math.isr"),
            "mod math\n\npub fn compute(a: i64, b: i64) -> i64 {\n    return a * 3 + b\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/helper.isr"),
            format!(
                "mod helper\n\nimport math\n\npub fn run_step(x: i64) -> i64 {{\n    {}\n    return compute(x, 7)\n}}\n",
                helper_body_extra
            ),
        )
        .unwrap();
    }

    fs::write(
        root.join("src/main.isr"),
        "mod main\n\nimport util\nimport helper\n\npub fn main() -> i64 uses [IO] {\n    let a = double_val(10)\n    let b = run_step(a)\n    print_i64(b)\n    return 0\n}\n",
    )
    .unwrap();
}

fn list_objs(obj_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(obj_dir) {
        for e in entries.flatten() {
            if let Some(name) = e.file_name().to_str() {
                if name.ends_with(".o") {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}

#[test]
fn test_modular_vs_unity_parity_and_incremental_cache() {
    let tmp = TempDir::new("mod_cache");
    let root = tmp.path();
    write_project(root, "let _tag = 1", false);

    let main_isr = root.join("src/main.isr");
    let unity_bin = root.join("app_unity");
    let mod_bin = root.join("app_mod");

    // 1. Unity build
    let st = Command::new(isurus_bin())
        .current_dir(root)
        .env("ISURUS_UNITY_BUILD", "1")
        .args(["build", "--no-cache", main_isr.to_str().unwrap(), "-o", unity_bin.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "unity build failed");

    // 2. Modular cached build
    let st = Command::new(isurus_bin())
        .current_dir(root)
        .args(["build", main_isr.to_str().unwrap(), "-o", mod_bin.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "modular build failed");

    // Byte-identical stdout parity
    let out_unity = Command::new(&unity_bin).output().unwrap();
    let out_mod = Command::new(&mod_bin).output().unwrap();
    assert_eq!(out_unity.status.code(), out_mod.status.code());
    assert_eq!(out_unity.stdout, out_mod.stdout);
    assert_eq!(String::from_utf8_lossy(&out_mod.stdout).trim(), "67");

    let obj_dir = root.join(".isurus-cache").join("obj").join("dev");
    let objs_v1 = list_objs(&obj_dir);
    assert_eq!(objs_v1.len(), 4, "expected 4 cached module objects: {:?}", objs_v1);

    // 3. Body-only edit in helper.isr -> ONLY helper-*.o changes; util, math, main are cache hits!
    write_project(root, "let _tag = 2", false);
    let st = Command::new(isurus_bin())
        .current_dir(root)
        .args(["build", main_isr.to_str().unwrap(), "-o", mod_bin.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "incremental body-edit build failed");

    let objs_v2 = list_objs(&obj_dir);
    let added_v2: Vec<String> = objs_v2.difference(&objs_v1).cloned().collect();
    assert_eq!(
        added_v2.len(),
        1,
        "body-only edit in helper must rebuild ONLY helper.o, got added: {:?}",
        added_v2
    );
    assert!(
        added_v2[0].starts_with("helper-"),
        "expected rebuilt object to be helper-*.o, got {}",
        added_v2[0]
    );

    // 4. Signature edit in math.isr -> math.o AND dependent helper.o rebuild; util.o and main.o stay cache hits!
    write_project(root, "let _tag = 2", true);
    let st = Command::new(isurus_bin())
        .current_dir(root)
        .args(["build", main_isr.to_str().unwrap(), "-o", mod_bin.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "signature-edit build failed");

    let out_mod_v3 = Command::new(&mod_bin).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out_mod_v3.stdout).trim(), "68");

    let objs_v3 = list_objs(&obj_dir);
    let added_v3: Vec<String> = objs_v3.difference(&objs_v2).cloned().collect();
    assert!(
        added_v3.iter().any(|n| n.starts_with("math-")),
        "expected math-*.o to rebuild on signature change: {:?}",
        added_v3
    );
    assert!(
        added_v3.iter().any(|n| n.starts_with("helper-")),
        "expected dependent helper-*.o to rebuild on math signature change: {:?}",
        added_v3
    );
    assert!(
        !added_v3.iter().any(|n| n.starts_with("util-")),
        "independent util.o must remain a cache hit: {:?}",
        added_v3
    );
    assert!(
        !added_v3.iter().any(|n| n.starts_with("main-")),
        "main.o (does not import math directly) must remain a cache hit: {:?}",
        added_v3
    );

    // 5. Single-file emit-c CLI compatibility
    let emit_out = Command::new(isurus_bin())
        .current_dir(root)
        .args(["emit-c", main_isr.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(emit_out.status.success(), "emit-c failed");
    let emitted = String::from_utf8_lossy(&emit_out.stdout);
    assert!(emitted.contains("int main("), "emit-c should still emit single-file C with main()");
}


#[test]
fn test_release_codegen_hints_strict_c99_and_sanitizers() {
    let td = TempDir::new("release_hints");
    let dir = td.path().to_path_buf();
    let src_dir = dir.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    fs::write(
        dir.join("isurus.toml"),
        "[package]\nname = \"hints_test\"\nversion = \"0.1.0\"\nentry = \"src/main.isr\"\n",
    )
    .unwrap();

    fs::write(
        src_dir.join("leaf.isr"),
        "mod leaf\npub fn mix(a: i64, b: i64) -> i64 {\n    return (a * 31 + b) & 2147483647\n}\n",
    )
    .unwrap();

    fs::write(
        src_dir.join("work.isr"),
        "mod work\nimport leaf\npub fn sum_vec(v: vec[i64], n: i64) -> i64 {\n    let mut acc = 0\n    let mut i = 0\n    while i < n {\n        acc = mix(acc, v[i])\n        i = i + 1\n    }\n    return acc\n}\n",
    )
    .unwrap();

    fs::write(
        src_dir.join("main.isr"),
        "mod main\nimport work\npub fn main() -> i64 uses [IO] {\n    let mut v: vec[i64] = []\n    let mut i = 0\n    while i < 16 {\n        v.push(i * 3 + 1)\n        i = i + 1\n    }\n    print(i64_to_str(sum_vec(v, 16)))\n}\n",
    )
    .unwrap();

    let main_isr = src_dir.join("main.isr");
    let out_rel = dir.join("out_rel");
    let out_unity = dir.join("out_unity");

    let r1 = Command::new(isurus_bin())
        .args(["build", "--release", main_isr.to_str().unwrap(), "-o", out_rel.to_str().unwrap()])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(r1.status.success(), "release modular build failed: {}", String::from_utf8_lossy(&r1.stderr));

    let r2 = Command::new(isurus_bin())
        .env("ISURUS_UNITY_BUILD", "1")
        .args(["build", "--release", main_isr.to_str().unwrap(), "-o", out_unity.to_str().unwrap()])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(r2.status.success(), "release unity build failed: {}", String::from_utf8_lossy(&r2.stderr));

    let o_rel = Command::new(&out_rel).output().unwrap();
    let o_unity = Command::new(&out_unity).output().unwrap();
    assert!(o_rel.status.success());
    assert_eq!(o_rel.stdout, o_unity.stdout, "release modular vs unity output mismatch");

    let gen_dir = dir.join(".isurus-cache").join("gen").join("release");
    let leaf_h = fs::read_to_string(gen_dir.join("leaf.h")).unwrap();
    assert!(
        leaf_h.contains("static inline int64_t isurus_fn_mix("),
        "expected static inline leaf helper in leaf.h, got:\n{}",
        leaf_h
    );

    let work_h = fs::read_to_string(gen_dir.join("work.h")).unwrap();
    assert!(
        work_h.contains("restrict v"),
        "expected restrict on read-only vec parameter in work.h, got:\n{}",
        work_h
    );

    // Strict ISO C99 -Wall -Wextra -Werror check on every generated modular unit
    for unit in ["leaf.c", "work.c", "main.c"] {
        let obj_check = dir.join(format!("check_{}.o", unit));
        let cc_out = Command::new("cc")
            .args([
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O3",
                "-DNDEBUG",
                "-c",
                gen_dir.join(unit).to_str().unwrap(),
                "-I",
                gen_dir.to_str().unwrap(),
                "-o",
                obj_check.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            cc_out.status.success(),
            "strict C99 -Wall -Wextra -Werror failed for {}:\n{}",
            unit,
            String::from_utf8_lossy(&cc_out.stderr)
        );
    }

    // Strict ISO C99 + ASan/UBSan check on single-file emit-c output if host cc supports sanitizers
    let emit_out = Command::new(isurus_bin())
        .args(["emit-c", main_isr.to_str().unwrap()])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(emit_out.status.success());
    let single_c = dir.join("single.c");
    fs::write(&single_c, &emit_out.stdout).unwrap();

    let san_bin = dir.join("san_bin");
    let san_cc = Command::new("cc")
        .args([
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            single_c.to_str().unwrap(),
            "-lm",
            "-lpthread",
            "-o",
            san_bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    if san_cc.status.success() {
        let san_run = Command::new(&san_bin).output().unwrap();
        assert!(
            san_run.status.success(),
            "ASan/UBSan binary failed: {}",
            String::from_utf8_lossy(&san_run.stderr)
        );
        assert_eq!(san_run.stdout, o_rel.stdout);
    }

}

#[test]
fn release_restrict_soundness_rejects_rebound_or_aliased_mut_vec() {
    let td = TempDir::new("restrict_sound");
    let dir = td.path().to_path_buf();
    let main_isr = dir.join("main.isr");
    let helper_isr = dir.join("helper.isr");

    fs::write(
        &helper_isr,
        r#"mod helper

pub fn dot_readonly(a: vec[i64], b: vec[i64]) -> i64 {
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < a.len() {
        acc = acc + a[i] * b[i]
        i = i + 1
    }
    return acc
}

pub fn rebind_and_mutate(a: vec[i64], b: vec[i64]) -> i64 {
    let mut alias = a
    alias[0] = alias[0] + b[0]
    return alias[0]
}
"#,
    )
    .unwrap();

    fs::write(
        &main_isr,
        r#"mod main
import helper

pub fn main() uses [IO] {
    let v: vec[i64] = [3, 4]
    let d = dot_readonly(v, v)
    let r = rebind_and_mutate(v, v)
    print(f"{d}:{r}")
}
"#,
    )
    .unwrap();

    let bin = dir.join("app_rel");
    let b = Command::new(isurus_bin())
        .args(["build", "--release", main_isr.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(b.status.success(), "build failed: {}", String::from_utf8_lossy(&b.stderr));

    let out = Command::new(&bin).output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "25:6");

    let helper_h = fs::read_to_string(dir.join(".isurus-cache/gen/release/helper.h")).unwrap();
    // dot_readonly has two strictly read-only vec params -> restrict is sound and emitted
    let dot_line = helper_h
        .lines()
        .find(|l| l.contains("isurus_fn_dot_readonly"))
        .expect("dot_readonly decl missing");
    assert!(
        dot_line.contains("restrict a") && dot_line.contains("restrict b"),
        "expected restrict on strictly read-only vec params, got: {}",
        dot_line
    );
    // rebind_and_mutate copies `a` (inc's hdr.rc + mutates through alias) -> neither param may be restrict
    let rebind_line = helper_h
        .lines()
        .find(|l| l.contains("isurus_fn_rebind_and_mutate"))
        .expect("rebind_and_mutate decl missing");
    assert!(
        !rebind_line.contains("restrict"),
        "rebind_and_mutate must NOT emit restrict on potentially aliased/mutated vec params, got: {}",
        rebind_line
    );
}
