use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn isurus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_isurus")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "isurus_derive_json_{}_{}",
            label,
            std::process::id()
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

    fn run_isurus(&self, subcmd: &str, file: &Path) -> std::process::Output {
        Command::new(isurus_bin())
            .args([subcmd, file.to_str().expect("utf-8 fixture path")])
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
fn roundtrip_scalars_escapes_nested_and_declaration_order() {
    let case = TempCase::new("roundtrip");
    let src = r#"mod derive_roundtrip
#[derive(Json)]
struct Outer {
    id: i64,
    score: f64,
    active: bool,
    name: str,
    inner: Inner,
}

@derive(Json)
struct Inner {
    tag: str,
    count: i64,
}

pub fn main() uses [IO] {
    let orig: Outer = Outer {
        id: 42,
        score: 3.5,
        active: true,
        name: "a\"b\\c\nd",
        inner: Inner { tag: "nested", count: -7 },
    }
    let encoded: str = Outer_to_json(orig)
    print(encoded)
    match Outer_from_json(encoded) {
        Ok(o) => {
            let reencoded: str = Outer_to_json(o)
            print(reencoded)
            if o.id == 42 && o.active && o.name == "a\"b\\c\nd" && o.inner.tag == "nested" && o.inner.count == -7 {
                print("roundtrip_ok")
            } else {
                print("roundtrip_mismatch")
            }
        }
        Err(e) => {
            print("err:")
            print(e)
        }
    }
}
"#;
    let file = case.write_file("roundtrip.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let expected_json =
        r#"{"id":42,"score":3.5,"active":true,"name":"a\"b\\c\nd","inner":{"tag":"nested","count":-7}}"#;
    let expected = format!("{expected_json}\n{expected_json}\nroundtrip_ok\n");
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn unknown_extra_json_fields_are_ignored() {
    let case = TempCase::new("extra_fields");
    let src = r#"mod derive_extra
@derive(Json)
struct Item {
    id: i64,
    label: str,
}

pub fn main() uses [IO] {
    let raw: str = "{\"id\":99,\"unknown\":123,\"extra_obj\":{\"a\":[1,2]},\"label\":\"ok\"}"
    match Item_from_json(raw) {
        Ok(it) => {
            print(Item_to_json(it))
        }
        Err(e) => {
            print("err:")
            print(e)
        }
    }
}
"#;
    let file = case.write_file("extra_fields.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(stdout_norm(&out), "{\"id\":99,\"label\":\"ok\"}\n");
}

#[test]
fn missing_required_field_returns_err() {
    let case = TempCase::new("missing_field");
    let src = r#"mod derive_missing
#[derive(Json)]
struct Item {
    id: i64,
    label: str,
}

pub fn main() uses [IO] {
    match Item_from_json("{\"id\":99}") {
        Ok(_) => { print("unexpected_ok") }
        Err(e) => { print("err:") print(e) }
    }
}
"#;
    let file = case.write_file("missing_field.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(stdout_norm(&out), "err:\nmissing field: label\n");
}

#[test]
fn wrong_json_field_type_returns_err() {
    let case = TempCase::new("wrong_type");
    let src = r#"mod derive_wrong_type
#[derive(Json)]
struct Rec {
    n: i64,
    f: f64,
    b: bool,
    s: str,
}

pub fn main() uses [IO] {
    match Rec_from_json("{\"n\":\"nope\",\"f\":1.5,\"b\":true,\"s\":\"ok\"}") {
        Ok(_) => { print("unexpected_ok_n") }
        Err(e) => { print("n_err:") print(e) }
    }
    match Rec_from_json("{\"n\":1,\"f\":\"nope\",\"b\":true,\"s\":\"ok\"}") {
        Ok(_) => { print("unexpected_ok_f") }
        Err(e) => { print("f_err:") print(e) }
    }
    match Rec_from_json("{\"n\":1,\"f\":1.5,\"b\":1,\"s\":\"ok\"}") {
        Ok(_) => { print("unexpected_ok_b") }
        Err(e) => { print("b_err:") print(e) }
    }
    match Rec_from_json("{\"n\":1,\"f\":1.5,\"b\":true,\"s\":42}") {
        Ok(_) => { print("unexpected_ok_s") }
        Err(e) => { print("s_err:") print(e) }
    }
}
"#;
    let file = case.write_file("wrong_type.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(
        stdout_norm(&out),
        concat!(
            "n_err:\ninvalid type for field: n\n",
            "f_err:\ninvalid type for field: f\n",
            "b_err:\ninvalid type for field: b\n",
            "s_err:\ninvalid type for field: s\n",
        )
    );
}

#[test]
fn malformed_json_and_oversized_depth_return_err() {
    let case = TempCase::new("malformed_and_depth");
    // ISURUS_MAX_JSON_DEPTH is 64 in runtime/isurus_rt.h; nesting 70 levels exceeds it.
    let deep = format!("{}{}{}", "{\"a\":".repeat(70), "1", "}".repeat(70)).replace('"', "\\\"");
    let src = format!(
        r#"mod derive_bad_json
#[derive(Json)]
struct Pair {{
    x: i64,
}}

pub fn main() uses [IO] {{
    match Pair_from_json("{{not valid") {{
        Ok(_) => {{ print("unexpected_ok_syntax") }}
        Err(e) => {{ print("syntax_err:") print(e) }}
    }}
    match Pair_from_json("[1,2,3]") {{
        Ok(_) => {{ print("unexpected_ok_array") }}
        Err(e) => {{ print("array_err:") print(e) }}
    }}
    match Pair_from_json("{deep}") {{
        Ok(_) => {{ print("unexpected_ok_depth") }}
        Err(e) => {{ print("depth_err:") print(e) }}
    }}
}}
"#
    );
    let file = case.write_file("malformed_and_depth.isr", &src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    assert_eq!(
        stdout_norm(&out),
        concat!(
            "syntax_err:\ninvalid json\n",
            "array_err:\nexpected json object\n",
            "depth_err:\ninvalid json\n",
        )
    );
}

#[test]
fn checker_rejects_unknown_derive_name() {
    let case = TempCase::new("check_unknown");
    let file = case.write_file(
        "check_unknown.isr",
        "mod derive_unknown\n#[derive(Bogus)]\nstruct A { x: i64 }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for unknown derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E201_UNKNOWN_SYMBOL"), "stderr:\n{stderr}");
    assert!(stderr.contains("unknown derive 'Bogus' on struct 'A'"), "stderr:\n{stderr}");
    assert!(stderr.contains("supported derives: Json"), "stderr:\n{stderr}");
}

#[test]
fn checker_rejects_linear_struct_derive() {
    let case = TempCase::new("check_linear");
    let file = case.write_file(
        "check_linear.isr",
        "mod derive_linear\n#[derive(Json)]\nlinear struct L { x: i64 }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for linear struct derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] is not supported on linear struct 'L'"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn checker_rejects_generic_struct_derive() {
    let case = TempCase::new("check_generic");
    let file = case.write_file(
        "check_generic.isr",
        "mod derive_generic\n#[derive(Json)]\nstruct Box[T] { val: T }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for generic struct derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] is not supported on generic struct 'Box'"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn checker_rejects_secret_field_derive() {
    let case = TempCase::new("check_secret");
    let file = case.write_file(
        "check_secret.isr",
        "mod derive_secret\n#[derive(Json)]\nstruct S { key: secret[i64] }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for secret[T] field derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] field 'S.key' has forbidden type 'secret[i64]' (secret[T] cannot be auto-serialized)"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn roundtrip_vec_opt_and_nested_collections() {
    let case = TempCase::new("collections");
    let src = r#"mod derive_collections
#[derive(Json)]
struct Inner {
    tag: str,
    n: i64,
}

#[derive(Json)]
struct Payload {
    ids: vec[i64],
    names: vec[str],
    maybe: opt[str],
    missing: opt[i64],
    inner: opt[Inner],
    inners: vec[Inner],
    nested: vec[vec[i64]],
    opts: vec[opt[str]],
}

pub fn main() uses [IO] {
    let ids: vec[i64] = [1, 2, 3]
    let names: vec[str] = ["a", "b"]
    let inners: vec[Inner] = [Inner { tag: "x", n: 1 }, Inner { tag: "y", n: 2 }]
    let n1: vec[i64] = [4, 5]
    let nested: vec[vec[i64]] = [n1]
    let o1: opt[str] = Some("p")
    let o2: opt[str] = None
    let opts: vec[opt[str]] = [o1, o2]
    let orig = Payload {
        ids: ids, names: names, maybe: Some("hi"), missing: None,
        inner: Some(Inner { tag: "solo", n: -9 }),
        inners: inners, nested: nested, opts: opts,
    }
    let encoded = Payload_to_json(orig)
    print(encoded)
    match Payload_from_json(encoded) {
        Ok(v) => {
            let re = Payload_to_json(v)
            print(re)
            if str_eq(re, encoded) { print("roundtrip_ok") } else { print("roundtrip_mismatch") }
        }
        Err(e) => { print("err:") print(e) }
    }
    match Payload_from_json("{\"ids\":[],\"names\":[],\"maybe\":null,\"missing\":null,\"inner\":null,\"inners\":[],\"nested\":[],\"opts\":[]}") {
        Ok(v) => {
            let mut nulls_ok = true
            match v.maybe { None => {} Some(_) => { nulls_ok = false } }
            match v.missing { None => {} Some(_) => { nulls_ok = false } }
            match v.inner { None => {} Some(_) => { nulls_ok = false } }
            if nulls_ok { print("nulls_ok") } else { print("nulls_bad") }
        }
        Err(e) => { print("null_err:") print(e) }
    }
    match Payload_from_json("{\"ids\":[1,\"x\"],\"names\":[],\"maybe\":null,\"missing\":null,\"inner\":null,\"inners\":[],\"nested\":[],\"opts\":[]}") {
        Ok(_) => print("unexpected_ok"),
        Err(e) => { print("vec_err:") print(e) }
    }
    match Payload_from_json("{\"ids\":[],\"names\":[],\"missing\":null,\"inner\":null,\"inners\":[],\"nested\":[],\"opts\":[]}") {
        Ok(_) => print("unexpected_ok_missing"),
        Err(e) => { print("missing_err:") print(e) }
    }
}
"#;
    let file = case.write_file("collections.isr", src);
    let out = case.run_isurus("run", &file);
    assert!(out.status.success(), "stderr: {}", stderr_norm(&out));
    let encoded = r#"{"ids":[1,2,3],"names":["a","b"],"maybe":"hi","missing":null,"inner":{"tag":"solo","n":-9},"inners":[{"tag":"x","n":1},{"tag":"y","n":2}],"nested":[[4,5]],"opts":["p",null]}"#;
    let expected = format!(
        "{encoded}\n{encoded}\nroundtrip_ok\nnulls_ok\nvec_err:\ninvalid type for field: ids\nmissing_err:\nmissing field: maybe\n"
    );
    assert_eq!(stdout_norm(&out), expected);
}

#[test]
fn checker_rejects_map_field_derive() {
    let case = TempCase::new("check_map");
    let file = case.write_file(
        "check_map.isr",
        "mod derive_map\n#[derive(Json)]\nstruct V { items: map[i64, i64] }\n",
    );
    let out = case.run_isurus("check", &file);
    assert!(!out.status.success(), "expected non-zero exit for map[K, V] field derive");
    let stderr = stderr_norm(&out);
    assert!(stderr.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr}");
    assert!(
        stderr.contains("#[derive(Json)] field 'V.items' has unsupported type 'map[i64, i64]' (supported: i64, f64, bool, str, opt[T], vec[T], and nested #[derive(Json)] structs)"),
        "stderr:\n{stderr}"
    );
}
