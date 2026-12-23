use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[path = "../src/cc.rs"]
mod cc;

#[test]
fn mldsa65_round_trip_capabilities_and_coexistence() {
    let dir = std::env::temp_dir().join(format!("isurus_mldsa_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("dsa.isr");
    let compiler = PathBuf::from(env!("CARGO_BIN_EXE_isurus"));

    let program = r#"
mod dsa

fn main() -> unit uses [IO, Crypto.Rng] {
    let kp = crypto_mldsa65_keygen()
    let xkp = crypto_xwing_keygen()
    match crypto_xwing_encapsulate(xkp.public_key) {
        Ok(xenc) => {
            let xss = crypto_xwing_decapsulate(xkp.private_key, xenc.ciphertext)
            print_bool(ct_eq(xss, xenc.shared_secret))
        }
        Err(e) => { print(e) }
    }
    match crypto_mldsa65_sign(kp.private_key, "hello FIPS 204") {
        Ok(sig) => {
            print_bool(crypto_mldsa65_verify(kp.public_key, "hello FIPS 204", sig))
            print_bool(crypto_mldsa65_verify(kp.public_key, "tampered", sig))
        }
        Err(e) => { print(e) }
    }
}
"#;

    // 1. Missing Crypto.Rng must fail with E204_MISSING_CAPABILITY
    fs::write(&source, program.replace("[IO, Crypto.Rng]", "[IO]")).unwrap();
    let rejected = Command::new(&compiler)
        .current_dir(&dir)
        .args(["check", "--ai"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    let diag = format!(
        "{}{}",
        String::from_utf8_lossy(&rejected.stdout),
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(diag.contains("E204_MISSING_CAPABILITY"), "{diag}");

    // 2. Secret private_key leak must fail with E216_SECRET_LEAK
    let leak_src = dir.join("leak.isr");
    fs::write(
        &leak_src,
        "mod leak\nfn main() -> unit uses [IO, Crypto.Rng] {\n    let kp = crypto_mldsa65_keygen()\n    print(crypto_bytes_to_hex(kp.private_key))\n}\n",
    )
    .unwrap();
    let leaked = Command::new(&compiler)
        .current_dir(&dir)
        .args(["check", "--ai"])
        .arg(&leak_src)
        .output()
        .unwrap();
    assert!(!leaked.status.success());
    let leak_diag = format!(
        "{}{}",
        String::from_utf8_lossy(&leaked.stdout),
        String::from_utf8_lossy(&leaked.stderr)
    );
    assert!(leak_diag.contains("E220_MISSING_DECLASSIFY"), "{leak_diag}");

    // 3. Full ML-DSA-65 + X-Wing coexistence round-trip
    fs::write(&source, program).unwrap();
    let out = Command::new(&compiler)
        .current_dir(&dir)
        .args(["run"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert_eq!(stdout, "true\ntrue\nfalse\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mldsa65_deterministic_c99_self_test() {
    let dir = std::env::temp_dir().join(format!("isurus_mldsa_c99_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("mldsa_check.c");
    let exe = cc::exe_path(&dir.join("mldsa_check"));
    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("runtime");

    let c_src = format!(
        r#"
#include <stdio.h>
#include "{}/vendor/mlkem_native.h"
#include "{}/vendor/mldsa_native.h"

int main(void) {{
    uint8_t pk[1952], sk[4032], sig[3309];
    uint8_t seed[32] = {{0x11}}, rnd[32] = {{0x22}};
    uint8_t pre[2] = {{0, 0}};
    const uint8_t msg[] = "fips-204-self-test";
    if (isurus_mldsa_native_keypair_internal(pk, sk, seed) != 0) return 1;
    if (isurus_mldsa_native_signature_internal(sig, msg, sizeof(msg) - 1, pre, 2, rnd, sk, 0) != 0) return 2;
    if (isurus_mldsa_native_verify(sig, msg, sizeof(msg) - 1, NULL, 0, pk) != 0) return 3;
    sig[10] ^= 0xff;
    if (isurus_mldsa_native_verify(sig, msg, sizeof(msg) - 1, NULL, 0, pk) == 0) return 4;
    puts("mldsa65_c99_ok");
    return 0;
}}
"#,
        runtime.display().to_string().replace('\\', "/"),
        runtime.display().to_string().replace('\\', "/")
    );
    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::Release).unwrap();
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert_eq!(stdout, "mldsa65_c99_ok\n");

    let _ = fs::remove_dir_all(&dir);
}
