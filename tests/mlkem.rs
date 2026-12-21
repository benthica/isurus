#[allow(dead_code)]
#[path = "../src/cc.rs"]
mod cc;

use std::fmt::Write;
use std::fs;
use std::process::Command;

#[test]
fn xwing_round_trip_and_secret_boundaries() {
    let dir = std::env::temp_dir().join(format!("yant_xwing_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("xwing.yant");
    let compiler = dir.join(format!("yant{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_yant"), &compiler).unwrap();
    let program = r#"
mod xwing
fn receive(key: secret[bytes[32]], ct: bytes[1120]) -> secret[bytes[32]] {
    return crypto_xwing_decapsulate(key, ct)
}
fn main() uses [IO, Crypto.Rng] {
    let keys = crypto_xwing_keygen()
    match crypto_xwing_encapsulate(keys.public_key) {
        Ok(enc) => {
            let shared = receive(keys.private_key, enc.ciphertext)
            print_bool(ct_eq(shared, enc.shared_secret))
        }
        Err(e) => { print(e) }
    }
}
"#;
    let invoke = |args: &[&str]| {
        Command::new(&compiler)
            .current_dir(&dir)
            .args(args)
            .arg(&source)
            .output()
            .unwrap()
    };
    for (program, expected) in [
        (
            program.replace("[IO, Crypto.Rng]", "[IO]"),
            "E204_MISSING_CAPABILITY",
        ),
        (
            program.replace(
                "print_bool(ct_eq(shared, enc.shared_secret))",
                "print(shared)",
            ),
            "E216_SECRET_LEAK",
        ),
    ] {
        fs::write(&source, program).unwrap();
        let rejected = invoke(&["check", "--ai"]);
        assert!(!rejected.status.success());
        let docs = String::from_utf8_lossy(&rejected.stdout);
        assert!(docs.contains(expected), "{docs}");
    }
    fs::write(&source, program).unwrap();
    let output = invoke(&["run"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "true");
    fs::remove_dir_all(dir).unwrap();
}

fn append_hex_arrays(source: &mut String, fixture: &str) {
    for line in fixture.lines() {
        if line.starts_with('#') {
            continue;
        }
        let (name, hex) = line.split_once('=').unwrap();
        writeln!(source, "static const uint8_t {name}[] = {{").unwrap();
        assert_eq!(hex.len() % 2, 0);
        for (index, offset) in (0..hex.len()).step_by(2).enumerate() {
            write!(source, "0x{},", &hex[offset..offset + 2]).unwrap();
            if index % 16 == 15 {
                source.push('\n');
            }
        }
        source.push_str("\n};\n");
    }
}

fn native_kat_source() -> String {
    let mut source = String::from(include_str!("../runtime/yant_rt.h"));
    source.push_str(include_str!("../runtime/vendor/mlkem_native.h"));
    append_hex_arrays(&mut source, include_str!("mlkem768_acvp.txt"));
    source.push_str(
        r#"
int main(void) {
    uint8_t coins[64];
    uint8_t pk[1184];
    uint8_t sk[2400];
    uint8_t ct[1088];
    uint8_t key[32];
    memcpy(coins, keygen_d, sizeof(keygen_d));
    memcpy(coins + sizeof(keygen_d), keygen_z, sizeof(keygen_z));
    if (yant_mlkem_native_keypair_derand(pk, sk, coins) != 0 ||
        memcmp(pk, keygen_ek, sizeof(pk)) != 0 ||
        memcmp(sk, keygen_dk, sizeof(sk)) != 0) return 1;
    if (yant_mlkem_native_enc_derand(ct, key, encaps_ek, encaps_m) != 0 ||
        memcmp(ct, encaps_c, sizeof(ct)) != 0 ||
        memcmp(key, encaps_k, sizeof(key)) != 0) return 2;
    if (yant_mlkem_native_dec(key, decaps_c, decaps_dk) != 0 ||
        memcmp(key, decaps_k, sizeof(key)) != 0) return 3;
    if (yant_mlkem_native_dec(key, implicit_rejection_c, implicit_rejection_dk) != 0 ||
        memcmp(key, implicit_rejection_k, sizeof(key)) != 0) return 4;

    /* A non-canonical public coefficient must fail the FIPS 203 key check. */
    memcpy(pk, encaps_ek, sizeof(pk));
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    if (yant_mlkem_native_enc_derand(ct, key, pk, encaps_m) == 0) return 5;
    return 0;
}
"#,
    );
    source
}

#[test]
fn mlkem768_matches_nist_acvp() {
    run_native_kat("mlkem", &native_kat_source());
}

#[test]
fn xwing_matches_pinned_ietf_draft_vector() {
    let mut source = String::from(include_str!("../runtime/yant_rt.h"));
    source.push_str(include_str!("../runtime/vendor/mlkem_native.h"));
    source.push_str(&include_str!("../runtime/vendor/monocypher.c").replacen(
        "#include \"monocypher.h\"",
        include_str!("../runtime/vendor/monocypher.h"),
        1,
    ));
    source.push_str(include_str!("../runtime/yant_xwing_core.h"));
    append_hex_arrays(&mut source, include_str!("xwing_v11.txt"));
    source.push_str(
        r#"
int main(void) {
    uint8_t pk[sizeof(xwing_pk)];
    uint8_t ct[sizeof(xwing_ct)];
    uint8_t ss[sizeof(xwing_ss)];
    yant_xwing_keygen_derand(pk, xwing_seed);
    if (memcmp(pk, xwing_pk, sizeof(pk)) != 0) return 1;
    if (yant_xwing_encaps_derand(ct, ss, xwing_pk, xwing_eseed) != 0 ||
        memcmp(ct, xwing_ct, sizeof(ct)) != 0 ||
        memcmp(ss, xwing_ss, sizeof(ss)) != 0) return 2;
    yant_xwing_decaps(ss, xwing_ct, xwing_seed);
    if (memcmp(ss, xwing_ss, sizeof(ss)) != 0) return 3;
    return 0;
}
"#,
    );
    run_native_kat("xwing", &source);
}

fn run_native_kat(name: &str, contents: &str) {
    let dir = std::env::temp_dir().join(format!("yant_{name}_kat_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("kat.c");
    fs::write(&source, contents).unwrap();
    let binary = cc::compile_c(&source, &dir.join("kat"), cc::OptLevel::Release).unwrap();
    let status = Command::new(binary).status().unwrap();
    assert!(status.success(), "{name} KAT failure: {status}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mlkem768_round_trip_and_declared_capabilities() {
    let dir = std::env::temp_dir().join(format!("yant_mlkem_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("kem.yant");
    let compiler = dir.join(format!("yant{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_yant"), &compiler).unwrap();
    let program = r#"
mod kem
fn receive(key: secret[bytes[2400]], ciphertext: bytes[1088]) -> res[secret[bytes[32]], str] {
    return crypto_mlkem768_decapsulate(key, ciphertext)
}
fn main() -> unit uses [IO, Crypto.Rng] {
    let keys = crypto_mlkem768_keygen()
    let generate = crypto_mlkem768_keygen
    let other_keys = generate()
    assert(!ct_eq(keys.public_key, other_keys.public_key))
    scope { spawn crypto_mlkem768_keygen() }
    match crypto_mlkem768_encapsulate(keys.public_key) {
        Ok(enc) => {
            match receive(keys.private_key, enc.ciphertext) {
                Ok(shared) => { print_bool(ct_eq(shared, enc.shared_secret)) }
                Err(e) => { print(e) }
            }
        }
        Err(e) => { print(e) }
    }
}
"#;
    fs::write(&source, program.replace("[IO, Crypto.Rng]", "[IO]")).unwrap();
    let rejected = Command::new(&compiler)
        .current_dir(&dir)
        .args(["check", "--ai"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    let diagnostics = format!(
        "{}{}",
        String::from_utf8_lossy(&rejected.stdout),
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(
        diagnostics.contains("E204_MISSING_CAPABILITY"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("crypto_mlkem768_keygen"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("crypto_mlkem768_encapsulate"),
        "{diagnostics}"
    );

    fs::write(
        &source,
        program.replace(
            "print_bool(ct_eq(shared, enc.shared_secret))",
            "print(shared)",
        ),
    )
    .unwrap();
    let rejected = Command::new(&compiler)
        .current_dir(&dir)
        .args(["check", "--ai"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    let diagnostics = String::from_utf8_lossy(&rejected.stdout);
    assert!(diagnostics.contains("E216_SECRET_LEAK"), "{diagnostics}");

    fs::write(&source, program).unwrap();
    let round_trip = Command::new(&compiler)
        .current_dir(&dir)
        .arg("run")
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        round_trip.status.success(),
        "{}",
        String::from_utf8_lossy(&round_trip.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&round_trip.stdout).trim(), "true");
    fs::remove_dir_all(dir).unwrap();
}
