use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

/// Default deterministic seed for 100% reproducible fuzz runs.
const DEFAULT_SEED: u64 = 0x51A7_E0F3_9C2B_4D11;

/// Deterministic xorshift64* PRNG (zero external dependencies).
#[derive(Clone, Copy)]
struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { DEFAULT_SEED } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.gen_range(slice.len())]
    }
}

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isurus_w13_t5_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn is_rust_panic_or_crash(status: &std::process::ExitStatus, stderr: &str) -> bool {
    if stderr.contains("panicked at")
        || stderr.contains("RUST_BACKTRACE")
        || stderr.contains("has overflowed its stack")
        || stderr.contains("fatal runtime error")
        || stderr.contains("SIGSEGV")
        || stderr.contains("SIGABRT")
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if status.signal().is_some() {
            return true;
        }
    }
    false
}

fn audit_seed() -> u64 {
    std::env::var("ISURUS_FUZZ_SEED")
        .ok()
        .and_then(|s| {
            let t = s.trim();
            if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).ok()
            } else {
                t.parse::<u64>().ok()
            }
        })
        .unwrap_or(DEFAULT_SEED)
}

fn mutation_seed_corpus() -> Vec<&'static str> {
    vec![
        // 1. Minimal function + IO
        r#"mod m1
pub fn main() uses [IO] {
    print("hello")
}
"#,
        // 2. Contracts pre/post + pure arithmetic
        r#"mod m2
pub fn clamp(x: i64, lo: i64, hi: i64) -> i64
    pre lo <= hi
    post result >= lo && result <= hi
{
    if x < lo { return lo }
    if x > hi { return hi }
    return x
}
pub fn main() uses [IO] {
    print_i64(clamp(15, 0, 10))
}
"#,
        // 3. Struct with heap str field
        r#"mod m3
struct User {
    id: i64,
    name: str,
    tag: str
}
fn make_user(i: i64) -> User {
    return User { id: i, name: str_concat("u_", i64_to_str(i)), tag: "active" }
}
pub fn main() uses [IO] {
    let u: User = make_user(7)
    print_i64(str_len(u.name))
}
"#,
        // 4. Enum + match
        r#"mod m4
enum Shape {
    Circle(i64),
    Rect(i64),
    Empty
}
fn area(s: Shape) -> i64 {
    return match s {
        Circle(r) => r * r * 3,
        Rect(w) => w * w,
        Empty => 0
    }
}
pub fn main() uses [IO] {
    print_i64(area(Circle(4)))
}
"#,
        // 5. Result + ? propagation
        r#"mod m5
fn parse_pos(x: i64) -> res[i64, str] {
    if x < 0 { return Err("neg") }
    return Ok(x + 1)
}
fn chain(x: i64) -> res[i64, str] {
    let a: i64 = parse_pos(x)?
    let b: i64 = parse_pos(a)?
    return Ok(b)
}
pub fn main() uses [IO] {
    let r: res[i64, str] = chain(5)
    print_i64(r.unwrap_or(-1))
}
"#,
        // 6. Option + unwrap_or
        r#"mod m6
fn maybe_str(flag: bool) -> opt[str] {
    if flag { return Some("yes") }
    return None
}
pub fn main() uses [IO] {
    let s: str = maybe_str(false).unwrap_or("fallback")
    print_i64(str_len(s))
}
"#,
        // 7. vec[str] ergonomics
        r#"mod m7
pub fn main() uses [IO] {
    let mut xs: vec[str] = vec[str]()
    xs.push("alpha")
    xs.push(str_concat("b_", i64_to_str(2)))
    let a: str = xs.first().unwrap_or("")
    let b: str = xs.last().unwrap_or("")
    print_i64(str_len(a) + str_len(b))
}
"#,
        // 8. map[str, str] ergonomics
        r#"mod m8
pub fn main() uses [IO] {
    let mut m: map[str, str] = map[str, str]()
    m.set("k1", "v1")
    m.set("k2", str_concat("v", i64_to_str(2)))
    let v: str = m.get("k2").unwrap_or("missing")
    print_i64(str_len(v))
}
"#,
        // 9. Nested while loop + continue + break
        r#"mod m9
pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < 20 {
        i = i + 1
        if i % 2 == 0 { continue }
        if i > 15 { break }
        acc = acc + i
    }
    print_i64(acc)
}
"#,
        // 10. Nested generics and effects
        r#"mod m10
pub fn helper(xs: vec[i64], m: map[str, i64]) -> opt[i64] uses [IO] {
    if xs.is_empty() || m.is_empty() {
        return None
    }
    return xs.first()
}
pub fn main() uses [IO] {
    let mut xs: vec[i64] = vec[i64]()
    xs.push(42)
    let mut m: map[str, i64] = map[str, i64]()
    m.set("a", 1)
    print_i64(helper(xs, m).unwrap_or(0))
}
"#,
        // 11. Strings & escapes
        r#"mod m11
pub fn main() uses [IO] {
    let s: str = "hello\nworld\t\"quoted\"\\"
    let t: str = str_trim("  abc  ")
    print_i64(str_len(s) + str_len(t))
}
"#,
        // 12. Boolean & comparison expressions
        r#"mod m12
pub fn check(a: i64, b: i64, c: bool) -> bool {
    return (a < b && b <= 100) || (!c && a != 0)
}
pub fn main() uses [IO] {
    if check(1, 2, true) {
        print_i64(1)
    }
}
"#,
    ]
}

fn mutate_input(rng: &mut XorShift64Star, corpus: &[&str], idx: usize) -> Vec<u8> {
    let base = *rng.pick(corpus);
    let mut bytes = base.as_bytes().to_vec();
    let op = rng.gen_range(10);

    match op {
        // 0: Random byte flips
        0 => {
            let flips = 1 + rng.gen_range(6);
            for _ in 0..flips {
                if bytes.is_empty() {
                    break;
                }
                let pos = rng.gen_range(bytes.len());
                bytes[pos] ^= (1 + rng.gen_range(254)) as u8;
            }
        }
        // 1: Token splice from two corpus seeds
        1 => {
            let other = *rng.pick(corpus);
            let t1: Vec<&str> = base.split_whitespace().collect();
            let t2: Vec<&str> = other.split_whitespace().collect();
            let mut out = String::new();
            let n = 1 + rng.gen_range(32);
            for _ in 0..n {
                if rng.gen_bool() && !t1.is_empty() {
                    out.push_str(rng.pick(&t1));
                } else if !t2.is_empty() {
                    out.push_str(rng.pick(&t2));
                }
                out.push(if rng.gen_range(5) == 0 { '\n' } else { ' ' });
            }
            bytes = out.into_bytes();
        }
        // 2: Deep nesting up to depth 64
        2 => {
            let depth = 8 + rng.gen_range(57); // 8..=64
            let kind = rng.gen_range(4);
            let (open, close, core) = match kind {
                0 => ("(", ")", "1"),
                1 => ("{ ", " }", "let x: i64 = 1"),
                2 => ("[", "]", "i64"),
                _ => ("if true { ", " }", "print_i64(0)"),
            };
            let mut s = String::from("mod deep\npub fn main() {\n");
            for _ in 0..depth {
                s.push_str(open);
            }
            s.push_str(core);
            for _ in 0..depth {
                s.push_str(close);
            }
            s.push_str("\n}\n");
            bytes = s.into_bytes();
        }
        // 3: Unclosed strings / escapes / blocks
        3 => {
            let mut s = String::from(base);
            let suffix = *rng.pick(&[
                "\"unclosed string literal",
                "\"trailing backslash\\",
                "\"bad hex \\xZZ",
                "\"bad unicode \\u{",
                "/* unclosed block comment",
                "fn broken(a: i64, b: str -> res[vec[str",
                "struct Unclosed { a: i64, b: str",
                "match x { Some(v) => v",
                "{ { { { { { { {",
            ]);
            s.push('\n');
            s.push_str(suffix);
            bytes = s.into_bytes();
        }
        // 4: Extreme integers and numeric literals
        4 => {
            let lit = *rng.pick(&[
                "999999999999999999999999999999999999999999",
                "-9223372036854775808",
                "-9223372036854775809",
                "18446744073709551615",
                "18446744073709551616",
                "0xFFFFFFFFFFFFFFFFFFFF",
                "0b10101010101010101010101010101010101010101010",
                "1e999999",
                "0.0000000000000000000000000000000001e-9999",
                "123_456___",
            ]);
            let s = format!(
                "mod num_edge\npub fn main() {{\n    let x: i64 = {lit}\n    let y: u64 = {lit}\n    let f: f64 = {lit}\n}}\n"
            );
            bytes = s.into_bytes();
        }
        // 5: Invalid UTF-8 and ASCII control chars
        5 => {
            let pos = if bytes.is_empty() {
                0
            } else {
                rng.gen_range(bytes.len())
            };
            let junk: &[u8] = match rng.gen_range(5) {
                0 => &[0x00, 0x01, 0x07, 0x1B, 0x7F],
                1 => &[0xFF, 0xFE, 0x80, 0xC0, 0xAF],
                2 => &[0xED, 0xA0, 0x80],
                3 => &[0xF4, 0x90, 0x80, 0x80],
                _ => b"\x00\"ctrl\x1b[31m\x7f\"\x00",
            };
            bytes.splice(pos..pos, junk.iter().copied());
        }
        // 6: Malformed generic brackets
        6 => {
            let payload = *rng.pick(&[
                "vec[map[str, opt[i64",
                "res[str, str, str, i64]",
                "fn g[T, U, V](a: T, b: U) -> res[vec[opt[V]], map[str, T]] { return Ok(vec[opt[V]]()) }",
                "let x: vec[] = vec[]()",
                "let x: map[str] = map[str]()",
                "let x: opt[] = None",
                "let x: res[] = Ok(1)",
                "let x: [[[[[[[]]]]]]] = 0",
                "fn f(a: vec[vec[vec[vec[str]]]]) -> opt[map[str, res[i64, str]]] { return None }",
            ]);
            let s = format!("mod gen_bad\n{payload}\npub fn main() {{}}\n");
            bytes = s.into_bytes();
        }
        // 7: Random truncation
        7 => {
            if !bytes.is_empty() {
                let cut = rng.gen_range(bytes.len());
                bytes.truncate(cut);
            }
        }
        // 8: Keyword/symbol soup
        8 => {
            let syms = [
                "fn", "pub", "struct", "enum", "match", "if", "else", "while", "for", "in",
                "let", "mut", "return", "uses", "pre", "post", "try", "?", "=>", "->", "::",
                "==", "!=", "&&", "||", "[", "]", "{", "}", "(", ")", ",", ":", ";", "\"\"",
                "vec", "map", "opt", "res", "str", "i64", "bool", "Some", "None", "Ok", "Err",
            ];
            let count = 1 + rng.gen_range(40);
            let mut s = String::new();
            for i in 0..count {
                s.push_str(rng.pick(&syms));
                if i % 3 == 0 {
                    s.push(' ');
                } else if i % 7 == 0 {
                    s.push('\n');
                }
            }
            bytes = s.into_bytes();
        }
        // 9: Insert random byte slices at multiple locations (incl. duplicate mod/fn)
        _ => {
            let mut s = String::from(base);
            if idx % 2 == 0 {
                s.push_str("\n");
                s.push_str(base);
            } else {
                s = format!("mod m_fuzz_{idx}\n{s}\nfn extra_{idx}() -> opt[str] {{ return Some(1)? }}\n");
            }
            bytes = s.into_bytes();
        }
    }

    bytes
}

#[test]
fn fuzz_lexer_parser_checker_mutation_2000() {
    let start = Instant::now();
    let seed = audit_seed();
    let mut rng = XorShift64Star::new(seed);
    let corpus = mutation_seed_corpus();
    let total_inputs: usize = 2_048;

    let dir = temp_dir("mut_fuzz");
    let mut inputs: Vec<(usize, Vec<u8>)> = Vec::with_capacity(total_inputs);
    for i in 0..total_inputs {
        inputs.push((i, mutate_input(&mut rng, &corpus, i)));
    }

    let num_workers = 8usize;
    let work = Arc::new(Mutex::new(inputs.into_iter()));
    let panics: Arc<Mutex<Vec<(usize, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let checked_ok = Arc::new(Mutex::new(0usize));
    let checked_err = Arc::new(Mutex::new(0usize));
    let dir_arc = Arc::new(dir.clone());

    let mut handles = Vec::with_capacity(num_workers);
    for w in 0..num_workers {
        let work = Arc::clone(&work);
        let panics = Arc::clone(&panics);
        let checked_ok = Arc::clone(&checked_ok);
        let checked_err = Arc::clone(&checked_err);
        let dir_arc = Arc::clone(&dir_arc);
        handles.push(thread::spawn(move || {
            let file_path = dir_arc.join(format!("fuzz_w{w}.isr"));
            loop {
                let item = {
                    let mut guard = work.lock().expect("lock work");
                    guard.next()
                };
                let Some((idx, payload)) = item else {
                    break;
                };
                if fs::write(&file_path, &payload).is_err() {
                    continue;
                }
                let out = Command::new(isurus_bin())
                    .args(["check", "--no-manifest", file_path.to_str().unwrap()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .expect("spawn isurus check");
                let stderr = String::from_utf8_lossy(&out.stderr);
                if is_rust_panic_or_crash(&out.status, &stderr) {
                    let mut p = panics.lock().expect("lock panics");
                    let snippet = String::from_utf8_lossy(&payload)
                        .chars()
                        .take(600)
                        .collect::<String>();
                    p.push((idx, snippet, stderr.into_owned()));
                } else if out.status.success() {
                    *checked_ok.lock().expect("lock ok") += 1;
                } else {
                    *checked_err.lock().expect("lock err") += 1;
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker join");
    }

    let elapsed = start.elapsed();
    let ok_count = *checked_ok.lock().expect("lock ok");
    let err_count = *checked_err.lock().expect("lock err");
    let found_panics = panics.lock().expect("lock panics");
    let _ = fs::remove_dir_all(&dir);

    println!(
        "[FUZZ-1] seed=0x{seed:016x} total={total_inputs} ok={ok_count} rejected_cleanly={err_count} panics={} elapsed={:.2}s",
        found_panics.len(),
        elapsed.as_secs_f64()
    );

    if !found_panics.is_empty() {
        let mut msg = format!(
            "Found {} compiler panic(s)/crash(es) (seed=0x{seed:016x}):\n",
            found_panics.len()
        );
        for (idx, snippet, stderr) in found_panics.iter().take(5) {
            msg.push_str(&format!(
                "--- input #{idx} ---\n{snippet}\n--- stderr ---\n{stderr}\n"
            ));
        }
        panic!("{msg}");
    }
}

fn generate_valid_program(rng: &mut XorShift64Star, idx: usize) -> String {
    let mut s = String::new();
    s.push_str(&format!("mod gen_{idx}\n\n"));

    // Struct containing heap str field
    let has_struct = rng.gen_bool();
    if has_struct {
        s.push_str(
            r#"struct Rec {
    id: i64,
    label: str,
    note: str
}

fn make_rec(i: i64, prefix: str) -> Rec {
    return Rec {
        id: i,
        label: str_concat(prefix, i64_to_str(i)),
        note: str_concat("n_", i64_to_str(i + 1))
    }
}

fn rec_score(r: Rec) -> i64 {
    return r.id + str_len(r.label) + str_len(r.note)
}

"#,
        );
    }

    // Helper returning opt[str]
    s.push_str(
        r#"fn maybe_tag(n: i64) -> opt[str] {
    if n % 2 == 0 {
        return Some(str_concat("even_", i64_to_str(n)))
    }
    return None
}

"#,
    );

    // Helper returning res[str, str] with ?
    let err_lit = *rng.pick(&["\"bad\"", "\"neg\"", "\"err_val\""]);
    s.push_str(&format!(
        r#"fn check_val(n: i64) -> res[str, str] {{
    if n < 0 {{
        return Err({err_lit})
    }}
    return Ok(str_concat("ok_", i64_to_str(n)))
}}

fn chain_val(n: i64) -> res[str, str] {{
    let first: str = check_val(n)?
    let second: str = check_val(n + 1)?
    return Ok(str_concat(first, second))
}}

"#
    ));

    let loop_iters = 2 + rng.gen_range(12);
    let prefix = *rng.pick(&["\"p_\"", "\"item_\"", "\"k_\"", "\"row_\""]);
    let default_str = *rng.pick(&["\"def\"", "\"none\"", "\"fallback\""]);

    s.push_str("pub fn main() uses [IO] {\n");
    s.push_str("    let mut total: i64 = 0\n");
    s.push_str("    let mut xs: vec[str] = vec[str]()\n");
    s.push_str("    let mut m: map[str, str] = map[str, str]()\n");
    s.push_str("    let mut i: i64 = 0\n");
    s.push_str(&format!("    while i < {loop_iters} {{\n"));
    s.push_str(&format!(
        "        let key: str = str_concat({prefix}, i64_to_str(i))\n"
    ));

    // Randomized expression body
    match rng.gen_range(4) {
        0 => {
            s.push_str("        xs.push(key)\n");
            s.push_str(&format!(
                "        let f: str = xs.first().unwrap_or({default_str})\n"
            ));
            s.push_str(&format!(
                "        let l: str = xs.last().unwrap_or({default_str})\n"
            ));
            s.push_str("        total = total + str_len(f) + str_len(l)\n");
        }
        1 => {
            s.push_str("        xs.push(str_concat(key, \"_v\"))\n");
            s.push_str("        m.set(key, str_concat(\"val_\", i64_to_str(i)))\n");
            s.push_str(&format!(
                "        let mv: str = m.get(key).unwrap_or({default_str})\n"
            ));
            s.push_str("        total = total + str_len(mv)\n");
        }
        2 => {
            s.push_str("        xs.push(str_concat(\"a_\", i64_to_str(i)))\n");
            s.push_str(&format!(
                "        let g: str = xs.get(0).unwrap_or({default_str})\n"
            ));
            s.push_str(&format!(
                "        let r: str = chain_val(i).unwrap_or({default_str})\n"
            ));
            s.push_str("        total = total + str_len(g) + str_len(r)\n");
        }
        _ => {
            s.push_str("        let t: str = match maybe_tag(i) {\n");
            s.push_str("            Some(v) => str_concat(\"S:\", v),\n");
            s.push_str(&format!("            None => {default_str}\n"));
            s.push_str("        }\n");
            s.push_str("        xs.push(t)\n");
            s.push_str("        m.set(str_concat(\"m\", i64_to_str(i)), t)\n");
            s.push_str("        total = total + str_len(t)\n");
        }
    }

    if has_struct {
        s.push_str(&format!(
            "        let rec: Rec = make_rec(i, {prefix})\n"
        ));
        s.push_str("        total = total + rec_score(rec)\n");
    }

    // Randomized opt/res/if check
    if rng.gen_bool() {
        s.push_str(&format!(
            "        let ov: str = maybe_tag(i + 1).unwrap_or({default_str})\n"
        ));
        s.push_str("        if str_starts_with(ov, \"e\") {\n");
        s.push_str("            total = total + str_len(ov)\n");
        s.push_str("        } else {\n");
        s.push_str("            total = total + 1\n");
        s.push_str("        }\n");
    }

    if rng.gen_bool() {
        s.push_str(&format!(
            "        let rv: str = check_val(i - 1).unwrap_or({default_str})\n"
        ));
        s.push_str("        total = total + str_len(rv)\n");
    }

    s.push_str("        i = i + 1\n");
    s.push_str("    }\n");

    s.push_str("    if !xs.is_empty() {\n");
    s.push_str("        total = total + xs.len()\n");
    s.push_str("    }\n");
    s.push_str("    if !m.is_empty() {\n");
    s.push_str("        total = total + 1\n");
    s.push_str("    }\n");
    s.push_str("    assert(total >= 0)\n");
    s.push_str("    print_i64(total)\n");
    s.push_str("}\n");

    s
}

#[test]
fn fuzz_grammar_aware_codegen_120() {
    let start = Instant::now();
    let seed = audit_seed() ^ 0xA5A5_5A5A_1234_5678;
    let mut rng = XorShift64Star::new(seed);
    let total = 120usize;

    let dir = temp_dir("grammar_codegen");
    let mut failures: Vec<String> = Vec::new();
    let mut passed = 0usize;

    for i in 0..total {
        let src = generate_valid_program(&mut rng, i);
        let isr_path = dir.join(format!("gen_{i}.isr"));
        let c_path = dir.join(format!("gen_{i}.c"));
        fs::write(&isr_path, &src).expect("write generated .isr");

        let chk = Command::new(isurus_bin())
            .args(["check", "--no-manifest", isr_path.to_str().unwrap()])
            .output()
            .expect("isurus check");
        if !chk.status.success() {
            failures.push(format!(
                "gen_{i}: isurus check failed:\n{}\n--- source ---\n{}",
                String::from_utf8_lossy(&chk.stderr),
                src
            ));
            continue;
        }

        let emit = Command::new(isurus_bin())
            .args(["emit-c", isr_path.to_str().unwrap()])
            .output()
            .expect("isurus emit-c");
        if !emit.status.success() {
            failures.push(format!(
                "gen_{i}: isurus emit-c failed:\n{}\n--- source ---\n{}",
                String::from_utf8_lossy(&emit.stderr),
                src
            ));
            continue;
        }

        fs::write(&c_path, &emit.stdout).expect("write emitted C");
        let cc = Command::new("cc")
            .args([
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                c_path.to_str().unwrap(),
                "-o",
                "/dev/null",
            ])
            .output()
            .expect("invoke cc");
        if !cc.status.success() {
            failures.push(format!(
                "gen_{i}: cc -std=c99 -Wall -Wextra -Werror failed:\n{}\n--- source ---\n{}",
                String::from_utf8_lossy(&cc.stderr),
                src
            ));
            continue;
        }

        passed += 1;
    }

    let elapsed = start.elapsed();
    let _ = fs::remove_dir_all(&dir);

    println!(
        "[FUZZ-2] seed=0x{seed:016x} total={total} passed={passed} failed={} elapsed={:.2}s",
        failures.len(),
        elapsed.as_secs_f64()
    );

    if !failures.is_empty() {
        panic!(
            "Grammar-aware codegen fuzzer failed ({}/{}):\n{}",
            failures.len(),
            total,
            failures.iter().take(3).cloned().collect::<Vec<_>>().join("\n========\n")
        );
    }
}

struct RcStressCase {
    name: &'static str,
    src: &'static str,
}

fn rc_stress_cases() -> Vec<RcStressCase> {
    vec![
        RcStressCase {
            name: "01_vec_str_get_first_last_unwrap_or_loop",
            src: r#"mod rc01
pub fn main() uses [IO] {
    let mut xs: vec[str] = vec[str]()
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 100 {
        xs.push(str_concat("item_", i64_to_str(i)))
        let a: str = xs.get(i).unwrap_or("none")
        let b: str = xs.first().unwrap_or("none")
        let c: str = xs.last().unwrap_or("none")
        let d: str = xs.get(i + 100).unwrap_or(str_concat("miss_", i64_to_str(i)))
        total = total + str_len(a) + str_len(b) + str_len(c) + str_len(d)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "02_map_str_insert_overwrite_get_unwrap_or",
            src: r#"mod rc02
pub fn main() uses [IO] {
    let mut m: map[str, str] = map[str, str]()
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        let k: str = str_concat("k_", i64_to_str(i % 16))
        let v: str = str_concat("v_", i64_to_str(i))
        m.set(k, v)
        let got: str = m.get(k).unwrap_or("missing")
        let miss: str = m.get("absent").unwrap_or(str_concat("fb_", i64_to_str(i)))
        total = total + str_len(got) + str_len(miss)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "03_early_try_return_with_locals",
            src: r#"mod rc03
fn may_fail(i: i64) -> res[str, str] {
    if i % 3 == 0 {
        return Err(str_concat("err_", i64_to_str(i)))
    }
    return Ok(str_concat("ok_", i64_to_str(i)))
}

fn work(i: i64) -> res[str, str] {
    let local_s: str = str_concat("local_", i64_to_str(i))
    let mut local_v: vec[str] = vec[str]()
    local_v.push(str_concat("el1_", i64_to_str(i)))
    local_v.push(str_concat("el2_", i64_to_str(i)))
    let mut local_m: map[str, str] = map[str, str]()
    local_m.set("a", str_concat("mv_", i64_to_str(i)))
    let ok_val: str = may_fail(i)?
    let out: str = str_concat(str_concat(local_s, "_"), ok_val)
    return Ok(out)
}

pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 100 {
        let r: str = work(i).unwrap_or("recovered")
        total = total + str_len(r)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "04_reassign_mut_str_and_vec_in_loops",
            src: r#"mod rc04
pub fn main() uses [IO] {
    let mut s: str = "init"
    let mut xs: vec[str] = vec[str]()
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        s = str_concat("dyn_", i64_to_str(i))
        total = total + str_len(s)
        s = "static_lit"
        s = str_concat(s, "_tail")
        total = total + str_len(s)
        let mut next: vec[str] = vec[str]()
        next.push(str_concat("n_", i64_to_str(i)))
        xs = next
        total = total + str_len(xs.first().unwrap_or(""))
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "05_struct_heap_str_pass_and_return",
            src: r#"mod rc05
struct Pair {
    first: str,
    second: str,
    count: i64
}

fn build_pair(i: i64) -> Pair {
    return Pair {
        first: str_concat("f_", i64_to_str(i)),
        second: str_concat("s_", i64_to_str(i * 2)),
        count: i
    }
}

fn transform_pair(p: Pair) -> Pair {
    return Pair {
        first: str_concat(p.first, "!"),
        second: str_concat(p.second, "?"),
        count: p.count + 1
    }
}

pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        let p1: Pair = build_pair(i)
        let p2: Pair = transform_pair(p1)
        total = total + str_len(p2.first) + str_len(p2.second) + p2.count
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "06_nested_opt_res_match_unwrap_or",
            src: r#"mod rc06
fn opt_dyn(i: i64) -> opt[str] {
    if i % 2 == 0 {
        return Some(str_concat("opt_", i64_to_str(i)))
    }
    return None
}

fn res_dyn(i: i64) -> res[str, str] {
    if i % 3 == 0 {
        return Ok(str_concat("ok_", i64_to_str(i)))
    }
    return Err(str_concat("err_", i64_to_str(i)))
}

pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 100 {
        let a: str = match opt_dyn(i) {
            Some(v) => str_concat("[", v),
            None => str_concat("none_", i64_to_str(i))
        }
        let b: str = match res_dyn(i) {
            Ok(v) => str_concat("O:", v),
            Err(e) => str_concat("E:", e)
        }
        let c: str = opt_dyn(i + 1).unwrap_or(res_dyn(i).unwrap_or("deep_fb"))
        total = total + str_len(a) + str_len(b) + str_len(c)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "07_temp_vec_first_last_unwrap_or",
            src: r#"mod rc07
fn make_vec(i: i64) -> vec[str] {
    let mut v: vec[str] = vec[str]()
    v.push(str_concat("first_", i64_to_str(i)))
    v.push(str_concat("last_", i64_to_str(i)))
    return v
}

pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        let a: str = make_vec(i).first().unwrap_or("x")
        let b: str = make_vec(i).last().unwrap_or("y")
        let c: str = make_vec(i).get(0).unwrap_or("z")
        total = total + str_len(a) + str_len(b) + str_len(c)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "08_temp_map_get_unwrap_or",
            src: r#"mod rc08
fn make_map(i: i64) -> map[str, str] {
    let mut m: map[str, str] = map[str, str]()
    m.set("k", str_concat("v_", i64_to_str(i)))
    return m
}

pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        let a: str = make_map(i).get("k").unwrap_or("miss")
        let b: str = make_map(i).get("nope").unwrap_or(str_concat("fb_", i64_to_str(i)))
        total = total + str_len(a) + str_len(b)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "09_empty_vec_first_last_dynamic_default",
            src: r#"mod rc09
pub fn main() uses [IO] {
    let empty: vec[str] = vec[str]()
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 60 {
        let a: str = empty.first().unwrap_or(str_concat("def_f_", i64_to_str(i)))
        let b: str = empty.last().unwrap_or(str_concat("def_l_", i64_to_str(i)))
        let c: str = empty.get(5).unwrap_or("static_def")
        total = total + str_len(a) + str_len(b) + str_len(c)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "10_loop_break_continue_live_rc",
            src: r#"mod rc10
pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 100 {
        i = i + 1
        let s: str = str_concat("loop_", i64_to_str(i))
        let mut v: vec[str] = vec[str]()
        v.push(str_concat("v_", i64_to_str(i)))
        if i % 3 == 0 {
            total = total + str_len(s)
            continue
        }
        if i == 85 {
            total = total + str_len(v.first().unwrap_or(""))
            break
        }
        total = total + str_len(s) + str_len(v.last().unwrap_or(""))
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "11_res_err_unwrap_or_dynamic_default",
            src: r#"mod rc11
fn always_err(i: i64) -> res[str, str] {
    return Err(str_concat("boom_", i64_to_str(i)))
}

fn sometimes_ok(i: i64) -> res[str, str] {
    if i % 2 == 0 {
        return Ok(str_concat("fine_", i64_to_str(i)))
    }
    return Err(str_concat("nope_", i64_to_str(i)))
}

pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        let a: str = always_err(i).unwrap_or(str_concat("fb_", i64_to_str(i)))
        let b: str = sometimes_ok(i).unwrap_or("static_fb")
        total = total + str_len(a) + str_len(b)
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
        RcStressCase {
            name: "12_str_methods_on_dynamic_temporaries",
            src: r#"mod rc12
pub fn main() uses [IO] {
    let mut i: i64 = 0
    let mut total: i64 = 0
    while i < 80 {
        let base: str = str_concat("/v1/items/", i64_to_str(i))
        if str_concat(base, ".json").ends_with(".json") {
            total = total + 1
        }
        if str_concat("  ", base).starts_with("  /v1/") {
            total = total + 1
        }
        if str_concat(base, "_end").contains("items") {
            total = total + 1
        }
        if !str_concat("x", i64_to_str(i)).is_empty() {
            total = total + str_concat("len_", i64_to_str(i)).len()
        }
        i = i + 1
    }
    assert(total > 0)
}
"#,
        },
    ]
}

fn run_asan_case(dir: &Path, case: &RcStressCase) -> Result<(), String> {
    let isr_path = dir.join(format!("{}.isr", case.name));
    let c_path = dir.join(format!("{}.c", case.name));
    let bin_path = dir.join(case.name);

    fs::write(&isr_path, case.src).map_err(|e| format!("write .isr: {e}"))?;

    let chk = Command::new(isurus_bin())
        .args(["check", "--no-manifest", isr_path.to_str().unwrap()])
        .output()
        .map_err(|e| format!("spawn isurus check: {e}"))?;
    if !chk.status.success() {
        return Err(format!(
            "isurus check failed:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        ));
    }

    let emit = Command::new(isurus_bin())
        .args(["emit-c", isr_path.to_str().unwrap()])
        .output()
        .map_err(|e| format!("spawn isurus emit-c: {e}"))?;
    if !emit.status.success() {
        return Err(format!(
            "isurus emit-c failed:\n{}",
            String::from_utf8_lossy(&emit.stderr)
        ));
    }

    let mut f = fs::File::create(&c_path).map_err(|e| format!("create .c: {e}"))?;
    f.write_all(&emit.stdout)
        .map_err(|e| format!("write .c: {e}"))?;

    let cc = Command::new("cc")
        .args([
            "-std=c99",
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-fsanitize=address,undefined",
            c_path.to_str().unwrap(),
            "-lm",
            "-lpthread",
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("spawn cc: {e}"))?;
    if !cc.status.success() {
        return Err(format!(
            "cc ASan/UBSan compile failed:\n{}",
            String::from_utf8_lossy(&cc.stderr)
        ));
    }

    let run = Command::new(&bin_path)
        .env("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1")
        .env("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        .output()
        .map_err(|e| format!("run binary: {e}"))?;

    if !run.status.success() {
        return Err(format!(
            "ASan/UBSan/LSan FAILURE (status={}):\nstdout:\n{}\nstderr:\n{}",
            run.status,
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        ));
    }

    Ok(())
}

#[test]
fn perceus_rc_asan_ubsan_stress_suite() {
    let start = Instant::now();
    let dir = temp_dir("rc_asan");
    let cases = rc_stress_cases();
    let mut passed = 0usize;
    let mut failures: Vec<(&'static str, String)> = Vec::new();

    for case in &cases {
        match run_asan_case(&dir, case) {
            Ok(()) => {
                println!("[ASan/UBSan PASS] {}", case.name);
                passed += 1;
            }
            Err(err) => {
                println!("[ASan/UBSan FAIL] {}\n{}", case.name, err);
                failures.push((case.name, err));
            }
        }
    }

    let elapsed = start.elapsed();
    let _ = fs::remove_dir_all(&dir);

    println!(
        "[RC-AUDIT] total={} passed={} failed={} elapsed={:.2}s",
        cases.len(),
        passed,
        failures.len(),
        elapsed.as_secs_f64()
    );

    if !failures.is_empty() {
        let mut msg = format!(
            "Perceus RC ASan/UBSan audit found {} failure(s) out of {} cases:\n",
            failures.len(),
            cases.len()
        );
        for (name, err) in &failures {
            msg.push_str(&format!("\n=== {name} ===\n{err}\n"));
        }
        panic!("{msg}");
    }
}
