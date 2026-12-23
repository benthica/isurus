use std::fs;
use std::process::Command;

fn yant_bin() -> &'static str {
    env!("CARGO_BIN_EXE_yant")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("yant_str_rc_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn dynamic_str_rc_nested_concat_format_and_control_flow() {
    let dir = temp_dir("nested");
    let src = dir.join("nested.yant");
    fs::write(
        &src,
        r#"mod nested_str_rc

fn take_and_len(s: str) -> i64 {
    return str_len(s)
}

fn make_greeting(i: i64) -> str {
    let num: str = i64_to_str(i)
    return str_concat(str_concat("hi_", num), "!")
}

fn opt_make(i: i64) -> opt[str] {
    if i % 2 == 0 {
        return Some(str_concat("even_", i64_to_str(i)))
    }
    return None
}

fn res_make(i: i64) -> res[str, str] {
    if i % 2 == 0 {
        return Ok(str_concat("ok_", i64_to_str(i)))
    }
    return Err(str_concat("err_", i64_to_str(i)))
}

fn churn() -> i64 {
    let mut total: i64 = 0
    let mut i: i64 = 0
    while i < 500 {
        // Nested str_concat + i64_to_str + str_format_i64
        let nested: str = str_concat(str_concat("k_", i64_to_str(i)), str_format_i64("_", i, "_end"))
        total = total + str_len(nested)

        // Discarded dynamic str expression statement
        str_concat(str_concat("drop_", i64_to_str(i)), "_x")

        // Temporary passed to user fn and method .len()
        total = total + take_and_len(str_concat("arg_", i64_to_str(i)))
        total = total + str_concat("m_", i64_to_str(i)).len()

        // Temporary in str_eq / == / if condition
        if str_concat("ab", "cd") == str_trim("  abcd  ") {
            let branch_s: str = make_greeting(i)
            total = total + str_len(branch_s)
        }

        // Match expression on owned opt[str] and res[str, str] with nested dynamic arm
        let om: str = match opt_make(i) {
            Some(v) => str_concat(str_concat("[", v), "]"),
            None => "none"
        }
        total = total + str_len(om)

        let rm: str = match res_make(i) {
            Ok(v) => str_concat("O:", v),
            Err(e) => str_concat("E:", e)
        }
        total = total + str_len(rm)

        // Reassignment between static literal and dynamic string
        let mut s: str = "init"
        s = str_replace(str_concat("  ", s), "init", i64_to_str(i))
        s = "static_again"
        s = str_slice(str_concat(s, "_tail"), 0, 6)
        total = total + str_len(s)

        i = i + 1
    }
    return total
}

pub fn main() uses [IO] {
    let total: i64 = churn()
    assert(total > 0)
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .expect("write nested.yant");

    let out = Command::new(yant_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run nested.yant");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "nested.yant failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out).trim(), "0\n0");
}

#[test]
fn dynamic_str_rc_daemon_loop_struct_vec_map_closure_and_io() {
    let dir = temp_dir("daemon");
    let data_file = dir.join("sample.txt");
    fs::write(&data_file, "payload_line").expect("write sample.txt");
    let data_path = data_file.to_str().unwrap().replace('\\', "/");

    let src = dir.join("daemon.yant");
    fs::write(
        &src,
        format!(
            r#"mod daemon_str_rc

struct Entry {{
    key: str,
    val: str
}}

fn run_daemon(path: str) -> i64 uses [FS.Read, Env] {{
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < 200 {{
        // Struct with dynamic str fields and field reassignment
        let mut e: Entry = Entry {{
            key: str_concat("ek_", i64_to_str(i)),
            val: str_concat("ev_", i64_to_str(i))
        }}
        e.val = str_concat(str_concat(e.key, "="), i64_to_str(i))
        acc = acc + str_len(e.val)

        // vec[str] with nested dynamic push + for over owned str_split
        let mut vs: vec[str] = []
        vs.push(str_concat(str_concat("item_", i64_to_str(i)), "_a"))
        vs.push(str_concat("item_", i64_to_str(i)))
        acc = acc + vs.len()

        for part in str_split(str_concat("x,y,", i64_to_str(i)), ",") {{
            acc = acc + str_len(part)
        }}

        // map[str, str] with nested dynamic key/val across set/has/get/remove
        let mut m: map[str, str] = map[str, str]()
        m.set(str_concat("mk_", i64_to_str(i)), str_concat("mv_", i64_to_str(i)))
        if m.has(str_concat("mk_", i64_to_str(i))) {{
            match m.get(str_concat("mk_", i64_to_str(i))) {{
                Some(v) => {{ acc = acc + str_len(v) }}
                None => {{}}
            }}
        }}
        match m.remove(str_concat("mk_", i64_to_str(i))) {{
            Some(v) => {{ acc = acc + str_len(v) }}
            None => {{}}
        }}

        // Closure capturing dynamic str and returning dynamic str
        let prefix: str = str_concat("p_", i64_to_str(i))
        let f: fn(str) -> str = fn(x: str) -> str {{
            return str_concat(str_concat(prefix, ":"), x)
        }}
        let res_s: str = f(str_concat("s_", i64_to_str(i)))
        acc = acc + str_len(res_s)

        // I/O: fs_read (ok path) and env_get (missing path)
        match fs_read(path) {{
            Ok(body) => {{ acc = acc + str_len(body) }}
            Err(_) => {{}}
        }}
        match env_get(str_concat("YANT_NO_SUCH_VAR_", i64_to_str(i))) {{
            Some(v) => {{ acc = acc + str_len(v) }}
            None => {{}}
        }}

        i = i + 1
    }}
    return acc
}}

pub fn main() uses [IO, FS.Read, Env] {{
    let acc: i64 = run_daemon("{data_path}")
    assert(acc > 0)
    print_i64(rc_live())
    print_i64(str_rc_live())
}}
"#
        ),
    )
    .expect("write daemon.yant");

    let out = Command::new(yant_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run daemon.yant");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "daemon.yant failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out).trim(), "0\n0");
}

#[test]
fn static_str_literals_stay_immortal_and_zero_rc() {
    let dir = temp_dir("immortal");
    let src = dir.join("immortal.yant");
    fs::write(
        &src,
        r#"mod immortal_str_rc

struct Tag {
    name: str
}

fn pick(b: bool) -> str {
    if b {
        return "yes"
    }
    return "no"
}

fn check() -> i64 {
    let a: str = "hello"
    let b: str = a
    let mut c: str = "world"
    c = b
    let t: Tag = Tag { name: a }
    let mut v: vec[str] = ["one", "two"]
    v.push(c)
    let mut m: map[str, str] = map[str, str]()
    m.set("k", t.name)
    let p: str = pick(true)
    return str_len(a) + str_len(b) + str_len(c) + str_len(t.name) + str_len(p) + v.len() + m.len()
}

pub fn main() uses [IO] {
    let n: i64 = check()
    assert(n > 0)
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .expect("write immortal.yant");

    let out = Command::new(yant_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run immortal.yant");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "immortal.yant failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out).trim(), "0\n0");
}

#[test]
fn dynamic_str_rc_while_condition_temp_re_evaluates_each_iter() {
    let dir = temp_dir("while_cond_temp");
    let src = dir.join("while_cond_temp.yant");
    fs::write(
        &src,
        r#"mod main

fn count_leading_a(s: str) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = 0
    while i < n && str_eq(str_slice(s, i, i + 1), "a") {
        i = i + 1
    }
    return i
}

pub fn main() uses [IO] {
    let c: i64 = count_leading_a("aaabbb")
    print_i64(c)
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .expect("write while_cond_temp.yant");

    let out = Command::new(yant_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("run while_cond_temp.yant");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "while_cond_temp.yant failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out).trim(), "3\n0\n0");
}
