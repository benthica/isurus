use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn parens_balanced(s: &str) -> bool {
    let mut depth: i32 = 0;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn run_prove_emit_smt2(tag: &str, src: &str) -> String {
    let tmp = std::env::temp_dir().join(format!("isurus_prove_axioms_{tag}.isr"));
    std::fs::write(&tmp, src).expect("write temp .isr");
    let out = Command::new(isurus_bin())
        .args(["prove", "--emit-smt2", tmp.to_str().unwrap()])
        .output()
        .expect("run isurus prove --emit-smt2");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "prove failed for {tag}: stderr={}\nstdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn prove_emits_vec_slice_and_str_len_axioms() {
    let src = r#"mod vec_slice_axioms

fn vec_len(v: i64) -> i64 uses [] { return 0 }
fn vec_get(v: i64, i: i64) -> i64 uses [] { return 0 }
fn slice_len(v: i64, s: i64, e: i64) -> i64 uses [] { return e - s }
fn in_bounds(v: i64, i: i64) -> bool uses [] { return i >= 0 }

pub fn check_slice(v: i64, s: i64, e: i64) -> i64
    uses []
    pre s >= 0 && s <= e && e <= vec_len(v) && in_bounds(v, s)
    post (r) => r >= 0 && r == e - s && vec_get(v, s) == vec_get(v, s)
{
    return slice_len(v, s, e)
}

pub fn check_str_len(s: str) -> i64
    uses []
    pre str_len(s) >= 0
    post (r) => r >= 0
{
    return str_len(s)
}

fn main() -> i64 { return 0 }
"#;
    let smt = run_prove_emit_smt2("vec_slice", src);
    assert!(parens_balanced(&smt), "unbalanced parens:\n{smt}");
    assert!(
        smt.contains("(declare-fun isurus_vec_len (Int) Int)"),
        "{smt}"
    );
    assert!(
        smt.contains("(assert (forall ((__v Int)) (>= (isurus_vec_len __v) 0)))"),
        "{smt}"
    );
    assert!(
        smt.contains("(declare-fun isurus_vec_get (Int Int) Int)"),
        "{smt}"
    );
    assert!(
        smt.contains("(define-fun isurus_vec_in_bounds ((__v Int) (__i Int)) Bool"),
        "{smt}"
    );
    assert!(
        smt.contains("(declare-fun isurus_slice_len (Int Int Int) Int)"),
        "{smt}"
    );
    assert!(
        smt.contains("(= (isurus_slice_len __v __s __e) (- __e __s))"),
        "{smt}"
    );
}

#[test]
fn prove_nested_while_loop_with_invariant_summary() {
    let src = r#"mod nested_while_ok

pub fn grid_sum(n: i64, m: i64) -> i64
    uses []
    pre n >= 0 && m >= 0
    post (r) => r >= 0
{
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < n
        invariant i >= 0 && i <= n && total >= 0
    {
        let mut j: i64 = 0
        while j < m
            invariant j >= 0 && j <= m && total >= 0
        {
            total = total + 1
            j = j + 1
        }
        i = i + 1
    }
    return total
}

fn main() -> i64 { return 0 }
"#;
    let smt = run_prove_emit_smt2("nested_while", src);
    assert!(parens_balanced(&smt), "unbalanced parens:\n{smt}");
    assert!(
        smt.contains("nested while loop summarized via invariant"),
        "{smt}"
    );
}

#[test]
fn prove_nested_for_loop_with_invariant_summary() {
    let src = r#"mod nested_for_ok

pub fn matrix_count(n: i64, m: i64) -> i64
    uses []
    pre n >= 0 && m >= 0
    post (r) => r >= 0
{
    let mut total: i64 = 0
    for i in 0..n
        invariant i >= 0 && i <= n && total >= 0
    {
        for j in 0..m
            invariant j >= 0 && j <= m && total >= 0
        {
            total = total + 1
        }
    }
    return total
}

fn main() -> i64 { return 0 }
"#;
    let smt = run_prove_emit_smt2("nested_for", src);
    assert!(parens_balanced(&smt), "unbalanced parens:\n{smt}");
    assert!(
        smt.contains("nested for loop summarized via invariant"),
        "{smt}"
    );
}

#[test]
fn prove_cli_emit_smt2_nested_unannotated_loop_havocs() {
    let src = r#"mod nested_havoc

pub fn f(n: i64, m: i64) -> i64
    uses []
    pre n >= 0 && m >= 0
    post (r) => r >= 0
{
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < n
        invariant i >= 0 && i <= n && acc >= 0
    {
        let mut j: i64 = 0
        while j < m {
            acc = acc + 1
            j = j + 1
        }
        i = i + 1
    }
    return acc
}

fn main() -> i64 { return 0 }
"#;
    let smt = run_prove_emit_smt2("nested_havoc", src);
    assert!(parens_balanced(&smt), "unbalanced parens:\n{smt}");
    assert!(
        smt.contains("nested while loop over-approximated (havoc:"),
        "{smt}"
    );
}
