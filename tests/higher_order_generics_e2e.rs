use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus_hof_generics_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write .isr fixture");
        path
    }

    fn run_isurus(&self, args: &[&str], file: &Path) -> std::process::Output {
        Command::new(isurus_bin())
            .args(args)
            .arg(file.to_str().expect("utf-8 fixture path"))
            .output()
            .expect("invoke isurus binary")
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn vec_i64_hof_with_inline_lambdas_and_named_fns() {
    let case = TempCase::new("i64_hof");
    let src = r#"mod hof_i64

fn double_it(x: i64) -> i64 {
    return x * 2
}

fn is_even(x: i64) -> bool {
    return x % 2 == 0
}

fn add_acc(acc: i64, x: i64) -> i64 {
    return acc + x
}

pub fn main() uses [IO] {
    let nums = [1, 2, 3, 4, 5]

    let doubled = nums.map(|x| x * 2)
    let doubled_named = nums.map(double_it)
    print(f"map_sum={doubled.fold(0, |a, b| a + b)}")
    print(f"map_named_sum={doubled_named.fold(0, add_acc)}")

    let evens = nums.filter(|x| x % 2 == 0)
    let evens_named = nums.filter(is_even)
    print(f"filt_len={evens.len()},{evens_named.len()}")
    print(f"filt_sum={evens.fold(0, |a, b| a + b)}")

    print(f"any_gt4={nums.any(|x| x > 4)}")
    print(f"any_gt9={nums.any(|x| x > 9)}")
    print(f"all_pos={nums.all(|x| x > 0)}")
    print(f"all_even={nums.all(is_even)}")
    print(f"any_even={nums.any(is_even)}")

    let scale = 3
    let scaled = nums.map(|x| x * scale)
    print(f"scaled_sum={scaled.fold(0, |a, b| a + b)}")
}
"#;
    let file = case.write_file("hof_i64.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "map_sum=30\n\
         map_named_sum=30\n\
         filt_len=2,2\n\
         filt_sum=6\n\
         any_gt4=true\n\
         any_gt9=false\n\
         all_pos=true\n\
         all_even=false\n\
         any_even=true\n\
         scaled_sum=45\n"
    );
}

#[test]
fn vec_hof_chaining_and_empty_vectors() {
    let case = TempCase::new("chain_empty");
    let src = r#"mod hof_chain_empty

pub fn main() uses [IO] {
    let nums = [1, 2, 3, 4, 5]
    let total = nums.filter(|x| x > 2).map(|x| x * 10).fold(0, |a, b| a + b)
    print(f"chain={total}")

    let empty = vec[i64]()
    print(f"e_any={empty.any(|x| x > 0)}")
    print(f"e_all={empty.all(|x| x > 0)}")
    print(f"e_fold={empty.fold(99, |a, b| a + b)}")
    print(f"e_map_len={empty.map(|x| x * 2).len()}")
    print(f"e_filt_len={empty.filter(|x| x > 0).len()}")

    let empty_s = vec[str]()
    print(f"es_any={empty_s.any(|s| s.len() > 0)}")
    print(f"es_all={empty_s.all(|s| s.len() > 0)}")
    print(f"es_fold={empty_s.fold("seed", |a, b| str_concat(a, b))}")
    print(f"es_map_len={empty_s.map(|s| s.len()).len()}")
    print(f"es_filt_len={empty_s.filter(|s| s.len() > 0).len()}")
}
"#;
    let file = case.write_file("chain_empty.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "chain=120\n\
         e_any=false\n\
         e_all=true\n\
         e_fold=99\n\
         e_map_len=0\n\
         e_filt_len=0\n\
         es_any=false\n\
         es_all=true\n\
         es_fold=seed\n\
         es_map_len=0\n\
         es_filt_len=0\n"
    );
}

#[test]
fn vec_str_hof_and_asan_ubsan_perceus_rc() {
    let case = TempCase::new("str_hof_asan");
    let src = r#"mod hof_str

fn is_long(s: str) -> bool {
    return s.len() > 2
}

fn tag(s: str) -> str {
    return str_concat("!", s)
}

pub fn main() uses [IO] {
    let words = ["hi", "rust", "go", "isurus", "c"]
    let prefix = "p:"

    let long_words = words.filter(is_long)
    let prefixed = long_words.map(|w| str_concat(prefix, w))
    let joined = prefixed.fold("", |acc, w| { if acc.len() == 0 { return w } else { return str_concat(str_concat(acc, ","), w) } })
    print(f"joined={joined}")

    let chained = words.filter(|w| w.len() >= 2).map(tag).fold("", |acc, w| str_concat(acc, w))
    print(f"chained={chained}")

    let lens = words.map(|w| w.len())
    print(f"total_len={lens.fold(0, |a, b| a + b)}")
    print(f"any_isurus={words.any(|w| w.starts_with("isu"))}")
    print(f"all_nonempty={words.all(|w| !w.is_empty())}")
}
"#;
    let file = case.write_file("hof_str.isr", src);
    let out = case.run_isurus(&["run"], &file);
    assert!(
        out.status.success(),
        "isurus run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    assert_eq!(
        stdout_norm(&out),
        "joined=p:rust,p:isurus\n\
         chained=!hi!rust!go!isurus\n\
         total_len=15\n\
         any_isurus=true\n\
         all_nonempty=true\n"
    );

    // Emit C99 and compile/run with ASan+UBSan to prove 100% sound Perceus RC.
    let c_file = case.dir.join("hof_str.c");
    let bin_path = case.dir.join("hof_str_asan");
    let emit_out = case.run_isurus(&["emit-c"], &file);
    assert!(
        emit_out.status.success(),
        "isurus emit-c failed:\nstderr:\n{}",
        stderr_norm(&emit_out)
    );
    fs::write(&c_file, &emit_out.stdout).expect("write emitted C");

    let cc = if Command::new("cc").arg("--version").output().is_ok() {
        "cc"
    } else {
        "gcc"
    };
    let rt_inc = format!("{}/runtime", env!("CARGO_MANIFEST_DIR"));
    let compile = Command::new(cc)
        .args([
            "-std=c99",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-I",
            &rt_inc,
            c_file.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("compile generated C with ASan+UBSan");
    assert!(
        compile.status.success(),
        "ASan+UBSan compile failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&compile),
        stderr_norm(&compile)
    );
    let run_asan = Command::new(&bin_path)
        .output()
        .expect("run ASan+UBSan binary");
    assert!(
        run_asan.status.success(),
        "ASan+UBSan run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&run_asan),
        stderr_norm(&run_asan)
    );
    assert_eq!(
        stdout_norm(&run_asan),
        "joined=p:rust,p:isurus\n\
         chained=!hi!rust!go!isurus\n\
         total_len=15\n\
         any_isurus=true\n\
         all_nonempty=true\n"
    );
}

#[test]
fn hof_negative_typechecker_cases() {
    let case = TempCase::new("neg");

    let cases = [
        (
            "bad_map_arity",
            r#"mod bad
pub fn main() {
    let nums = [1, 2, 3]
    let r = nums.map(|a, b| a + b)
}
"#,
            "E205_ARITY_MISMATCH",
        ),
        (
            "bad_fold_arity",
            r#"mod bad
pub fn main() {
    let nums = [1, 2, 3]
    let r = nums.fold(0, |x| x + 1)
}
"#,
            "E205_ARITY_MISMATCH",
        ),
        (
            "bad_filter_non_bool",
            r#"mod bad
pub fn main() {
    let nums = [1, 2, 3]
    let r = nums.filter(|x| x + 1)
}
"#,
            "E202_TYPE_MISMATCH",
        ),
        (
            "bad_any_non_bool",
            r#"mod bad
pub fn main() {
    let nums = [1, 2, 3]
    let r = nums.any(|x| x * 2)
}
"#,
            "E202_TYPE_MISMATCH",
        ),
        (
            "bad_all_non_bool",
            r#"mod bad
pub fn main() {
    let nums = [1, 2, 3]
    let r = nums.all(|x| x)
}
"#,
            "E202_TYPE_MISMATCH",
        ),
        (
            "bad_map_non_fn",
            r#"mod bad
pub fn main() {
    let nums = [1, 2, 3]
    let r = nums.map(42)
}
"#,
            "E202_TYPE_MISMATCH",
        ),
    ];

    for (name, src, expected_code) in cases {
        let f = case.write_file(&format!("{name}.isr"), src);
        let out = case.run_isurus(&["check"], &f);
        assert!(
            !out.status.success(),
            "expected check failure for {name}, but it succeeded"
        );
        let combined = format!("{}{}", stdout_norm(&out), stderr_norm(&out));
        assert!(
            combined.contains(expected_code),
            "for {name}, expected {expected_code}, got:\n{combined}"
        );
    }
}
