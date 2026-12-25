use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn temp_isr_path(name: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "isurus_for_in_{}_{}_{}.isr",
        name,
        std::process::id(),
        id
    ));
    p
}

fn run_isr(name: &str, src: &str) -> String {
    let path = temp_isr_path(name);
    std::fs::write(&path, src).expect("write temp .isr");
    let out = Command::new(isurus_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("run isurus");
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "run {} failed:\nstdout: {}\nstderr: {}",
        name,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn check_ai_fails(name: &str, src: &str, expected_code: &str) {
    let path = temp_isr_path(name);
    std::fs::write(&path, src).expect("write temp .isr");
    let out = Command::new(isurus_bin())
        .args(["check", "--ai", path.to_str().unwrap()])
        .output()
        .expect("check --ai isurus");
    let _ = std::fs::remove_file(&path);
    assert!(
        !out.status.success(),
        "expected {} to fail with {}, but it succeeded",
        name,
        expected_code
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(expected_code) || stderr.contains(expected_code),
        "expected {} in output:\nstdout: {}\nstderr: {}",
        expected_code,
        stdout,
        stderr
    );
}

#[test]
fn for_in_exclusive_and_inclusive_ranges() {
    let stdout = run_isr(
        "ranges",
        r#"
mod ranges_test
pub fn main() uses [IO] {
    let mut sum_excl = 0
    for i in 0..5 {
        sum_excl = sum_excl + i
    }
    print_i64(sum_excl)

    let mut sum_incl = 0
    for i in 0..=5 {
        sum_incl = sum_incl + i
    }
    print_i64(sum_incl)

    let n = 3
    let mut sum_prec = 0
    for i in 0..n + 1 {
        sum_prec = sum_prec + i
    }
    print_i64(sum_prec)
}
"#,
    );
    assert_eq!(stdout.trim(), "10\n15\n6");
}

#[test]
fn for_in_empty_and_negative_ranges() {
    let stdout = run_isr(
        "empty_neg_ranges",
        r#"
mod empty_neg_ranges_test
pub fn main() uses [IO] {
    let mut count = 0
    for i in 5..0 {
        count = count + 1
    }
    for i in 5..=0 {
        count = count + 1
    }
    for i in 3..3 {
        count = count + 1
    }
    print_i64(count)

    let mut neg_sum = 0
    for i in -3..2 {
        neg_sum = neg_sum + i
    }
    print_i64(neg_sum)

    let mut neg_incl = 0
    for i in -3..=-1 {
        neg_incl = neg_incl + i
    }
    print_i64(neg_incl)
}
"#,
    );
    assert_eq!(stdout.trim(), "0\n-5\n-6");
}

#[test]
fn for_in_int64_max_inclusive_no_overflow() {
    let stdout = run_isr(
        "int64_max_incl",
        r#"
mod int64_max_incl_test
pub fn main() uses [IO] {
    let mut hits = 0
    for i in 9223372036854775807..=9223372036854775807 {
        hits = hits + 1
        print_i64(i)
    }
    print_i64(hits)
}
"#,
    );
    assert_eq!(stdout.trim(), "9223372036854775807\n1");
}

#[test]
fn for_in_range_break_and_continue() {
    let stdout = run_isr(
        "range_break_continue",
        r#"
mod range_break_continue_test
pub fn main() uses [IO] {
    let mut s1 = 0
    for i in 0..10 {
        if i == 2 {
            continue
        }
        if i == 5 {
            break
        }
        s1 = s1 + i
    }
    print_i64(s1)

    let mut s2 = 0
    for i in 0..=5 {
        if i == 2 {
            continue
        }
        if i == 4 {
            break
        }
        s2 = s2 + i
    }
    print_i64(s2)

    let mut s3 = 0
    for i in 0..=3 {
        if i == 3 {
            continue
        }
        s3 = s3 + i
    }
    print_i64(s3)
}
"#,
    );
    assert_eq!(stdout.trim(), "8\n4\n3");
}

#[test]
fn for_in_map_kv_and_key_only() {
    let stdout = run_isr(
        "map_iter",
        r#"
mod map_iter_test
pub fn main() uses [IO] {
    let mut m: map[str, i64] = map[str, i64]()
    m.set("a", 10)
    m.set("b", 20)
    m.set("c", 30)

    let mut total = 0
    for (k, v) in m {
        if k == "b" {
            continue
        }
        total = total + v
    }
    print_i64(total)

    let mut key_count = 0
    for k in m {
        if k == "c" {
            break
        }
        key_count = key_count + 1
    }
    print_i64(key_count)
}
"#,
    );
    assert_eq!(stdout.trim(), "40\n2");
}

#[test]
fn for_in_bytes_n() {
    let stdout = run_isr(
        "bytes_iter",
        r#"
mod bytes_iter_test
pub fn main() uses [IO] {
    let mut buf: bytes[4] = bytes_zero()
    buf.set(0, 1)
    buf.set(1, 2)
    buf.set(2, 3)
    buf.set(3, 4)

    let mut sum: u8 = 0
    for b in buf {
        if b == 2 {
            continue
        }
        if b == 4 {
            break
        }
        sum = sum + b
    }
    print_u8(sum)
}
"#,
    );
    assert_eq!(stdout.trim(), "4");
}

#[test]
fn for_in_no_heap_range_and_bytes() {
    let stdout = run_isr(
        "no_heap_range",
        r#"
mod no_heap_range_test

#[no_heap]
fn sum_range(n: i64) -> i64 {
    let mut acc = 0
    for i in 0..=n {
        acc = acc + i
    }
    return acc
}

#[no_heap]
fn sum_bytes(b: bytes[3]) -> u8 {
    let mut acc: u8 = 0
    for x in b {
        acc = acc + x
    }
    return acc
}

pub fn main() uses [IO] {
    print_i64(sum_range(5))
    let mut b: bytes[3] = bytes_zero()
    b.set(0, 5)
    b.set(1, 6)
    b.set(2, 7)
    print_u8(sum_bytes(b))
}
"#,
    );
    assert_eq!(stdout.trim(), "15\n18");
}

#[test]
fn for_in_secret_range_bound_rejected() {
    check_ai_fails(
        "secret_range_bound",
        r#"
mod secret_range_test
pub fn main() uses [IO] {
    let s: secret[i64] = secret_i64(5)
    for i in 0..s {
        print_i64(i)
    }
}
"#,
        "E217_SECRET_IN_CONTROL_FLOW",
    );
}

#[test]
fn for_in_range_outside_for_and_bad_tuple_rejected() {
    check_ai_fails(
        "range_outside_for",
        r#"
mod range_outside_for_test
pub fn main() -> unit {
    let r = 0..5
}
"#,
        "E202_TYPE_MISMATCH",
    );

    check_ai_fails(
        "tuple_on_vec",
        r#"
mod tuple_on_vec_test
pub fn main() -> unit {
    let xs = [1, 2, 3]
    for (k, v) in xs {
    }
}
"#,
        "E202_TYPE_MISMATCH",
    );
}
