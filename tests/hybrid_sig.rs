use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[path = "../src/cc.rs"]
mod cc;

#[test]
fn ed25519_rfc8032_test_vectors() {
    let dir = std::env::temp_dir().join(format!("isurus_ed25519_rfc8032_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("ed25519_rfc8032.c");
    let exe = cc::exe_path(&dir.join("ed25519_rfc8032"));
    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("runtime")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_src = format!(
        r#"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "{runtime}/vendor/monocypher.h"
#include "{runtime}/vendor/monocypher.c"
#include "{runtime}/vendor/mldsa_native.h"
#include "{runtime}/isurus_ed25519.h"

static int hex_val(char c) {{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}}

static void from_hex(uint8_t *out, const char *hex, size_t n) {{
    for (size_t i = 0; i < n; i++) {{
        out[i] = (uint8_t)((hex_val(hex[2*i]) << 4) | hex_val(hex[2*i+1]));
    }}
}}

static int check_vec(const char *seed_h, const char *pk_h, const uint8_t *msg, size_t mlen, const char *sig_h) {{
    uint8_t seed[32], exp_pk[32], got_pk[32], seed_copy[32];
    uint8_t exp_sig[64], got_sig[64];
    from_hex(seed, seed_h, 32);
    from_hex(exp_pk, pk_h, 32);
    from_hex(exp_sig, sig_h, 64);

    isurus_ed25519_keypair(got_pk, seed_copy, seed);
    if (memcmp(got_pk, exp_pk, 32) != 0) return 1;

    isurus_ed25519_sign(got_sig, seed_copy, msg, mlen);
    if (memcmp(got_sig, exp_sig, 64) != 0) return 2;

    if (isurus_ed25519_verify(got_sig, got_pk, msg, mlen) != 0) return 3;
    got_sig[63] ^= 0x01;
    if (isurus_ed25519_verify(got_sig, got_pk, msg, mlen) == 0) return 4;
    return 0;
}}

int main(void) {{
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    if (check_vec(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            (const uint8_t *)"", 0,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b") != 0) return 10;

    /* RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72) */
    const uint8_t m2[1] = {{ 0x72 }};
    if (check_vec(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            m2, 1,
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00") != 0) return 20;

    /* RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf, 0x82) */
    const uint8_t m3[2] = {{ 0xaf, 0x82 }};
    if (check_vec(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            m3, 2,
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a") != 0) return 30;

    puts("ed25519_rfc8032_ok");
    return 0;
}}
"#
    );
    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::Release).unwrap();
    let out = Command::new(&exe).output().unwrap();
    assert!(
        out.status.success(),
        "exit: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        "ed25519_rfc8032_ok\n"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hybrid_sig_c99_domain_separation_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!("isurus_hybrid_sig_c99_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("hybrid_check.c");
    let exe = cc::exe_path(&dir.join("hybrid_check"));
    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("runtime")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_src = format!(
        r#"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "{runtime}/vendor/monocypher.h"
#include "{runtime}/vendor/monocypher.c"
#include "{runtime}/vendor/mldsa_native.h"
#include "{runtime}/isurus_ed25519.h"
#include "{runtime}/isurus_hybrid_sig_core.h"

int main(void) {{
    uint8_t pk[ISURUS_HYBRID_SIG_PK], sk[ISURUS_HYBRID_SIG_SK], sig[ISURUS_HYBRID_SIG_BYTES];
    uint8_t ed_seed[32] = {{0x42}}, ml_seed[32] = {{0x53}}, rnd[32] = {{0x64}};
    const uint8_t msg[] = "isurus-hybrid-domain-sep-test";
    const size_t mlen = sizeof(msg) - 1;

    if (isurus_hybrid_sig_keypair_derand(pk, sk, ed_seed, ml_seed) != ISURUS_HYBRID_SIG_OK) return 1;
    if (isurus_hybrid_sig_sign_internal(sig, msg, mlen, sk, rnd) != ISURUS_HYBRID_SIG_OK) return 2;

    /* Valid hybrid signature */
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig), msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_OK) return 3;

    /* Reject malformed lengths */
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig) - 1, msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_ERR_LEN) return 4;
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig), msg, mlen, pk, sizeof(pk) - 1) != ISURUS_HYBRID_SIG_ERR_LEN) return 5;
    if (isurus_hybrid_sig_verify_bytes(NULL, sizeof(sig), msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_ERR_NULL) return 6;

    /* Reject tampered header / version */
    sig[6] = '2';
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig), msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_ERR_HEADER) return 7;
    sig[6] = '1';

    /* Reject tampered message */
    const uint8_t bad_msg[] = "isurus-hybrid-domain-sep-tesT";
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig), bad_msg, mlen, pk, sizeof(pk)) == ISURUS_HYBRID_SIG_OK) return 8;

    /* Reject tampered Ed25519 half even when ML-DSA-65 half is valid */
    sig[ISURUS_HYBRID_SIG_HEADER + 10] ^= 0xff;
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig), msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_ERR_ED25519) return 9;
    sig[ISURUS_HYBRID_SIG_HEADER + 10] ^= 0xff;

    /* Reject tampered ML-DSA-65 half even when Ed25519 half is valid */
    sig[ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG + 20] ^= 0xff;
    if (isurus_hybrid_sig_verify_bytes(sig, sizeof(sig), msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_ERR_MLDSA) return 10;
    sig[ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG + 20] ^= 0xff;

    /* Domain separation: raw Ed25519 + raw ML-DSA-65 signatures over msg (no domain tag) MUST fail */
    uint8_t raw_sig[ISURUS_HYBRID_SIG_BYTES];
    uint8_t pre[2] = {{0, 0}};
    memcpy(raw_sig, ISURUS_HYBRID_SIG_MAGIC, ISURUS_HYBRID_SIG_HEADER);
    isurus_ed25519_sign(raw_sig + ISURUS_HYBRID_SIG_HEADER, sk, msg, mlen);
    if (isurus_mldsa_native_signature_internal(
            raw_sig + ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG,
            msg, mlen, pre, sizeof(pre), rnd,
            sk + ISURUS_HYBRID_SIG_ED25519_SK, 0) != 0) return 11;
    if (isurus_hybrid_sig_verify_bytes(raw_sig, sizeof(raw_sig), msg, mlen, pk, sizeof(pk)) != ISURUS_HYBRID_SIG_ERR_BOTH) return 12;

    puts("hybrid_sig_c99_ok");
    return 0;
}}
"#
    );
    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::Release).unwrap();
    let out = Command::new(&exe).output().unwrap();
    assert!(
        out.status.success(),
        "exit: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        "hybrid_sig_c99_ok\n"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hybrid_sig_capabilities_secret_leak_and_coexistence() {
    let dir = std::env::temp_dir().join(format!("isurus_hybrid_sig_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("hybrid.isr");
    let compiler = PathBuf::from(env!("CARGO_BIN_EXE_isurus"));

    let program = r#"
mod hybrid

fn main() -> unit uses [IO, Crypto.Rng] {
    let hkp = crypto_hybrid_sig_keygen()
    let mkp = crypto_mldsa65_keygen()
    let xkp = crypto_xwing_keygen()
    match crypto_xwing_encapsulate(xkp.public_key) {
        Ok(xenc) => {
            let xss = crypto_xwing_decapsulate(xkp.private_key, xenc.ciphertext)
            print_bool(ct_eq(xss, xenc.shared_secret))
        }
        Err(e) => { print(e) }
    }
    match crypto_mldsa65_sign(mkp.private_key, "mldsa-ok") {
        Ok(msig) => {
            print_bool(crypto_mldsa65_verify(mkp.public_key, "mldsa-ok", msig))
        }
        Err(e) => { print(e) }
    }
    match crypto_hybrid_sig_sign(hkp.private_key, "hello hybrid") {
        Ok(hsig) => {
            print_bool(crypto_hybrid_sig_verify(hkp.public_key, "hello hybrid", hsig))
            print_bool(crypto_hybrid_sig_verify(hkp.public_key, "tampered", hsig))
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

    // 2. Secret private_key leak must fail with E220_MISSING_DECLASSIFY
    let leak_src = dir.join("leak.isr");
    fs::write(
        &leak_src,
        "mod leak\nfn main() -> unit uses [IO, Crypto.Rng] {\n    let kp = crypto_hybrid_sig_keygen()\n    print(crypto_bytes_to_hex(kp.private_key))\n}\n",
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

    // 3. Full Hybrid Ed25519+ML-DSA-65 + ML-DSA-65 + X-Wing coexistence round-trip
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
    assert_eq!(stdout, "true\ntrue\ntrue\nfalse\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hwkey_unix_dispatch_fail_closed_diagnostics() {
    let dir = std::env::temp_dir().join(format!("isurus_hwkey_probe_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("hwkey_probe.c");
    let exe = cc::exe_path(&dir.join("hwkey_probe"));
    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("runtime")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_src = format!(
        r#"
#define ISURUS_HWKEY_REQUIRE_HARDWARE 1
#include "{runtime}/isurus_rt.h"
#include <stdio.h>
#include <string.h>

int main(void) {{
    int64_t handle = 123;
    if (isurus_raw_hwkey_open("", &handle) != 0 || handle != -1) return 1;
    if (strstr(isurus_hwkey_last_error(), "empty key label") == NULL) return 2;

    if (isurus_raw_hwkey_open("dev-key", &handle) != 0 || handle != -1) return 3;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 4;

    if (isurus_raw_hwkey_sign(-1, "msg") != NULL) return 5;
    if (strstr(isurus_hwkey_last_error(), "invalid handle") == NULL) return 6;

    if (isurus_raw_hwkey_pubkey(-1) != NULL) return 7;
    if (strstr(isurus_hwkey_last_error(), "invalid handle") == NULL) return 8;

#if !defined(_WIN32)
    if (isurus_raw_hwkey_seal("secret") != NULL) return 9;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 10;

    if (isurus_raw_hwkey_unseal("deadbeef") != NULL) return 11;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 12;
#endif

    puts("hwkey_dispatch_ok");
    return 0;
}}
"#
    );
    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::Release).unwrap();
    let out = Command::new(&exe).output().unwrap();
    assert!(
        out.status.success(),
        "exit: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        "hwkey_dispatch_ok\n"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hwkey_require_hardware_zero_vs_one() {
    let dir = std::env::temp_dir().join(format!("isurus_hwkey_zero_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("runtime")
        .display()
        .to_string()
        .replace('\\', "/");

    // ISURUS_HWKEY_REQUIRE_HARDWARE=0 must NOT activate strict hardware mode
    let c0_path = dir.join("hwkey_zero.c");
    let exe0 = cc::exe_path(&dir.join("hwkey_zero"));
    let c0_src = format!(
        r#"
#define ISURUS_HWKEY_REQUIRE_HARDWARE 0
#include "{runtime}/isurus_rt.h"
#include <stdio.h>
#include <string.h>

int main(void) {{
    if (ISURUS_HWKEY_STRICT_HW != 0) return 1;
#if !defined(_WIN32)
    char* sealed = isurus_raw_hwkey_seal("roundtrip-secret");
    if (!sealed) return 2;
    char* unsealed = isurus_raw_hwkey_unseal(sealed);
    if (!unsealed) return 3;
    if (strcmp(unsealed, "roundtrip-secret") != 0) return 4;
#endif
    puts("hwkey_zero_ok");
    return 0;
}}
"#
    );
    fs::write(&c0_path, c0_src).unwrap();
    cc::compile_c(&c0_path, &exe0, cc::OptLevel::Release).unwrap();
    let out0 = Command::new(&exe0).output().unwrap();
    assert!(
        out0.status.success(),
        "exit: {:?}\nstderr: {}",
        out0.status.code(),
        String::from_utf8_lossy(&out0.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out0.stdout).replace("\r\n", "\n"),
        "hwkey_zero_ok\n"
    );

    // ISURUS_HWKEY_REQUIRE_HARDWARE=1 MUST activate strict hardware mode
    let c1_path = dir.join("hwkey_one.c");
    let exe1 = cc::exe_path(&dir.join("hwkey_one"));
    let c1_src = format!(
        r#"
#define ISURUS_HWKEY_REQUIRE_HARDWARE 1
#include "{runtime}/isurus_rt.h"
#include <stdio.h>
#include <string.h>

int main(void) {{
    if (ISURUS_HWKEY_STRICT_HW != 1) return 1;
#if !defined(_WIN32)
    if (isurus_raw_hwkey_seal("secret") != NULL) return 2;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 3;
    if (isurus_raw_hwkey_unseal("deadbeef") != NULL) return 4;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 5;
#endif
    puts("hwkey_one_ok");
    return 0;
}}
"#
    );
    fs::write(&c1_path, c1_src).unwrap();
    cc::compile_c(&c1_path, &exe1, cc::OptLevel::Release).unwrap();
    let out1 = Command::new(&exe1).output().unwrap();
    assert!(
        out1.status.success(),
        "exit: {:?}\nstderr: {}",
        out1.status.code(),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out1.stdout).replace("\r\n", "\n"),
        "hwkey_one_ok\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hwkey_linux_probe_and_backend_info() {
    let dir = std::env::temp_dir().join(format!("isurus_hwkey_linux_probe_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let runtime = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("runtime")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_path = dir.join("hwkey_linux_probe.c");
    let exe = cc::exe_path(&dir.join("hwkey_linux_probe"));
    let c_src = format!(
        r#"
#define ISURUS_HWKEY_REQUIRE_HARDWARE 1
#include "{runtime}/isurus_rt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {{
#if !defined(_WIN32)
    /* 1. Unset DBUS_SESSION_BUS_ADDRESS */
    unsetenv("DBUS_SESSION_BUS_ADDRESS");
    isurus_hwkey_linux_probe_t p0 = isurus_hwkey_probe_linux();
    if (p0.tpmrm0_exists != 0 && p0.tpmrm0_exists != 1) return 1;
    if (p0.tpmrm0_accessible != 0 && p0.tpmrm0_accessible != 1) return 2;
    if (p0.tpmrm0_accessible && !p0.tpmrm0_exists) return 3;
    if (p0.tpm0_exists != 0 && p0.tpm0_exists != 1) return 4;
    if (p0.tpm0_accessible != 0 && p0.tpm0_accessible != 1) return 5;
    if (p0.tpm0_accessible && !p0.tpm0_exists) return 6;
    if (p0.secret_tool_exists != 0 && p0.secret_tool_exists != 1) return 7;
    if (p0.dbus_session_available != 0) return 8;
    if (!p0.tpmrm0_exists && !p0.tpm0_exists &&
        p0.recommended_provider != ISURUS_HWKEY_PROVIDER_NONE) return 9;

    /* 2. Empty DBUS_SESSION_BUS_ADDRESS must be treated as unavailable */
    setenv("DBUS_SESSION_BUS_ADDRESS", "", 1);
    isurus_hwkey_linux_probe_t p1 = isurus_hwkey_probe_linux();
    if (p1.dbus_session_available != 0) return 10;

    /* 3. Non-empty DBUS_SESSION_BUS_ADDRESS sets dbus_session_available = 1 */
    setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-dbus", 1);
    isurus_hwkey_linux_probe_t p2 = isurus_hwkey_probe_linux();
    if (p2.dbus_session_available != 1) return 11;
    if (!p2.tpmrm0_exists && !p2.tpm0_exists) {{
        isurus_hwkey_provider_t expected = p2.secret_tool_exists
            ? ISURUS_HWKEY_PROVIDER_SECRET_TOOL
            : ISURUS_HWKEY_PROVIDER_NONE;
        if (p2.recommended_provider != expected) return 12;
    }}

    /* 4. Diagnostic info string in strict hardware mode */
    const char* info = isurus_hwkey_backend_info();
    if (!info || info[0] == '\0') return 13;
    if (strstr(info, "provider=none_strict_hw") == NULL) return 14;
    if (strstr(info, "strict_hw=1") == NULL) return 15;
    if (strstr(info, "detected=") == NULL) return 16;
    if (strstr(info, "tpmrm0=") == NULL) return 17;
    if (strstr(info, "tpm0=") == NULL) return 18;
    if (strstr(info, "secret_tool=") == NULL) return 19;
    if (strstr(info, "dbus=1") == NULL) return 20;

    /* 5. Strict mode still fails closed */
    if (isurus_raw_hwkey_seal("secret") != NULL) return 21;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 22;
    if (isurus_raw_hwkey_unseal("deadbeef") != NULL) return 23;
    if (strstr(isurus_hwkey_last_error(), "E245_HWKEY_BACKEND_UNAVAILABLE") == NULL) return 24;
#endif
    puts("hwkey_linux_probe_ok");
    return 0;
}}
"#
    );
    fs::write(&c_path, c_src).unwrap();
    cc::compile_c(&c_path, &exe, cc::OptLevel::Release).unwrap();
    let out = Command::new(&exe).output().unwrap();
    assert!(
        out.status.success(),
        "exit: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        "hwkey_linux_probe_ok\n"
    );

    // Also verify backend info reports software_aead_fallback when strict mode is off
    let c0_path = dir.join("hwkey_backend_info_zero.c");
    let exe0 = cc::exe_path(&dir.join("hwkey_backend_info_zero"));
    let c0_src = format!(
        r#"
#define ISURUS_HWKEY_REQUIRE_HARDWARE 0
#include "{runtime}/isurus_rt.h"
#include <stdio.h>
#include <string.h>

int main(void) {{
    const char* info = isurus_hwkey_backend_info();
    if (!info || info[0] == '\0') return 1;
#if !defined(_WIN32)
    if (strstr(info, "provider=software_aead_fallback") == NULL) return 2;
    if (strstr(info, "strict_hw=0") == NULL) return 3;
#endif
    puts("hwkey_info_zero_ok");
    return 0;
}}
"#
    );
    fs::write(&c0_path, c0_src).unwrap();
    cc::compile_c(&c0_path, &exe0, cc::OptLevel::Release).unwrap();
    let out0 = Command::new(&exe0).output().unwrap();
    assert!(
        out0.status.success(),
        "exit: {:?}\nstderr: {}",
        out0.status.code(),
        String::from_utf8_lossy(&out0.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out0.stdout).replace("\r\n", "\n"),
        "hwkey_info_zero_ok\n"
    );

    let _ = fs::remove_dir_all(&dir);
}
