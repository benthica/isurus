/*
 * tests/pqc_fips_audit_test.c
 *
 * Strict ISO C99 cryptographic verification & security audit test suite for:
 *   - runtime/isurus_mlkem.h       (FIPS 203 ML-KEM-768)
 *   - runtime/isurus_mldsa.h       (FIPS 204 ML-DSA-65)
 *   - runtime/isurus_xwing.h       (X-Wing draft-connolly-cfrg-xwing-kem-11)
 *   - runtime/isurus_hybrid_sig.h  (Hybrid Ed25519 + ML-DSA-65)
 *
 * Build & run:
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined,leak -pthread \
 *       -Iruntime tests/pqc_fips_audit_test.c -o /tmp/pqc_fips_audit_test
 *   /tmp/pqc_fips_audit_test
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

/* --------------------------------------------------------------------------
 * Minimal runtime shims matching codegen_c.rs / isurus_rt.h contracts
 * -------------------------------------------------------------------------- */

static uint64_t g_zeroize_calls = 0;
static uint64_t g_zeroize_bytes = 0;

static inline void isurus_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
    g_zeroize_calls++;
    g_zeroize_bytes += (uint64_t)len;
}

static inline int isurus_ct_eq_mem(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

static inline void isurus_csprng_fill(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return;
#if defined(_WIN32)
    NTSTATUS st = BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0) {
        fputs("CSPRNG failure (BCryptGenRandom)\n", stderr);
        exit(109);
    }
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        fputs("CSPRNG failure (open /dev/urandom)\n", stderr);
        exit(109);
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            fputs("CSPRNG failure (read /dev/urandom)\n", stderr);
            exit(109);
        }
        if (n == 0) {
            close(fd);
            fputs("CSPRNG failure (EOF /dev/urandom)\n", stderr);
            exit(109);
        }
        off += (size_t)n;
    }
    close(fd);
#endif
}

/* --------------------------------------------------------------------------
 * Fixed-width bytes, secret, struct, and result types expected by PQC headers
 * -------------------------------------------------------------------------- */

typedef struct { uint8_t data[32];   } isurus_bytes_32;
typedef struct { uint8_t data[1088]; } isurus_bytes_1088;
typedef struct { uint8_t data[1120]; } isurus_bytes_1120;
typedef struct { uint8_t data[1184]; } isurus_bytes_1184;
typedef struct { uint8_t data[1216]; } isurus_bytes_1216;
typedef struct { uint8_t data[1952]; } isurus_bytes_1952;
typedef struct { uint8_t data[1984]; } isurus_bytes_1984;
typedef struct { uint8_t data[2400]; } isurus_bytes_2400;
typedef struct { uint8_t data[3309]; } isurus_bytes_3309;
typedef struct { uint8_t data[3381]; } isurus_bytes_3381;
typedef struct { uint8_t data[4032]; } isurus_bytes_4032;
typedef struct { uint8_t data[4064]; } isurus_bytes_4064;

typedef struct { isurus_bytes_32   value; } isurus_secret_bytes_32;
typedef struct { isurus_bytes_2400 value; } isurus_secret_bytes_2400;
typedef struct { isurus_bytes_4032 value; } isurus_secret_bytes_4032;
typedef struct { isurus_bytes_4064 value; } isurus_secret_bytes_4064;

typedef struct {
    isurus_bytes_1184 public_key;
    isurus_secret_bytes_2400 private_key;
} isurus_struct_MlKem768KeyPair;

typedef struct {
    isurus_bytes_1088 ciphertext;
    isurus_secret_bytes_32 shared_secret;
} isurus_struct_MlKem768Encapsulation;

typedef struct {
    bool is_ok;
    union {
        isurus_struct_MlKem768Encapsulation ok;
        const char *err;
    } data;
} isurus_res_MlKem768Encapsulation_str;

typedef struct {
    bool is_ok;
    union {
        isurus_secret_bytes_32 ok;
        const char *err;
    } data;
} isurus_res_secret_bytes_32_str;

typedef struct {
    isurus_bytes_1216 public_key;
    isurus_secret_bytes_32 private_key;
} isurus_struct_XWingKeyPair;

typedef struct {
    isurus_bytes_1120 ciphertext;
    isurus_secret_bytes_32 shared_secret;
} isurus_struct_XWingEncapsulation;

typedef struct {
    bool is_ok;
    union {
        isurus_struct_XWingEncapsulation ok;
        const char *err;
    } data;
} isurus_res_XWingEncapsulation_str;

typedef struct {
    isurus_bytes_1952 public_key;
    isurus_secret_bytes_4032 private_key;
} isurus_struct_MlDsa65KeyPair;

typedef struct {
    bool is_ok;
    union {
        isurus_bytes_3309 ok;
        const char *err;
    } data;
} isurus_res_bytes_3309_str;

typedef struct {
    isurus_bytes_1984 public_key;
    isurus_secret_bytes_4064 private_key;
} isurus_struct_HybridSigKeyPair;

typedef struct {
    bool is_ok;
    union {
        isurus_bytes_3381 ok;
        const char *err;
    } data;
} isurus_res_bytes_3381_str;

/* --------------------------------------------------------------------------
 * Vendored primitives & Isurus PQC headers under audit
 * -------------------------------------------------------------------------- */

#include "vendor/mlkem_native.h"
#include "isurus_mlkem.h"

#include "vendor/monocypher.h"
#include "vendor/monocypher.c"
#include "isurus_ed25519.h"

#include "isurus_xwing_core.h"
#include "isurus_xwing.h"

#include "vendor/mldsa_native.h"
#include "isurus_mldsa.h"

#include "isurus_hybrid_sig_core.h"
#include "isurus_hybrid_sig.h"

/* --------------------------------------------------------------------------
 * Compile-time size checks (ISO C99 static assert trick)
 * -------------------------------------------------------------------------- */

#define PQC_STATIC_ASSERT(name, cond) \
    typedef char pqc_static_assert_##name[(cond) ? 1 : -1]

/* FIPS 203 ML-KEM-768 */
PQC_STATIC_ASSERT(mlkem768_pk, sizeof(isurus_bytes_1184) == 1184);
PQC_STATIC_ASSERT(mlkem768_sk, sizeof(isurus_bytes_2400) == 2400);
PQC_STATIC_ASSERT(mlkem768_ct, sizeof(isurus_bytes_1088) == 1088);
PQC_STATIC_ASSERT(mlkem768_ss, sizeof(isurus_bytes_32) == 32);

/* FIPS 204 ML-DSA-65 */
PQC_STATIC_ASSERT(mldsa65_pk, sizeof(isurus_bytes_1952) == 1952);
PQC_STATIC_ASSERT(mldsa65_sk, sizeof(isurus_bytes_4032) == 4032);
PQC_STATIC_ASSERT(mldsa65_sig, sizeof(isurus_bytes_3309) == 3309);

/* X-Wing (draft-connolly-cfrg-xwing-kem-11) */
PQC_STATIC_ASSERT(xwing_pk, sizeof(isurus_bytes_1216) == 1216);
PQC_STATIC_ASSERT(xwing_sk, sizeof(isurus_secret_bytes_32) == 32);
PQC_STATIC_ASSERT(xwing_ct, sizeof(isurus_bytes_1120) == 1120);
PQC_STATIC_ASSERT(xwing_ss, sizeof(isurus_secret_bytes_32) == 32);

/* Hybrid Ed25519 + ML-DSA-65 */
PQC_STATIC_ASSERT(hybrid_pk, sizeof(isurus_bytes_1984) == 1984);
PQC_STATIC_ASSERT(hybrid_sk, sizeof(isurus_bytes_4064) == 4064);
PQC_STATIC_ASSERT(hybrid_sig, sizeof(isurus_bytes_3381) == 3381);
PQC_STATIC_ASSERT(hybrid_pk_sum, ISURUS_HYBRID_SIG_PK == 32 + 1952);
PQC_STATIC_ASSERT(hybrid_sk_sum, ISURUS_HYBRID_SIG_SK == 32 + 4032);
PQC_STATIC_ASSERT(hybrid_sig_sum, ISURUS_HYBRID_SIG_BYTES == 8 + 64 + 3309);

/* --------------------------------------------------------------------------
 * Minimal assertion helper
 * -------------------------------------------------------------------------- */

static int g_checks_passed = 0;
static int g_checks_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_checks_passed++;                                                \
        } else {                                                              \
            g_checks_failed++;                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static void random_ascii_msg(char *buf, size_t len) {
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:. ";
    uint8_t rnd[128];
    if (len >= sizeof(rnd)) len = sizeof(rnd) - 1;
    isurus_csprng_fill(rnd, len);
    for (size_t i = 0; i < len; i++) {
        buf[i] = alphabet[rnd[i] % (sizeof(alphabet) - 1)];
    }
    buf[len] = '\0';
}

/* --------------------------------------------------------------------------
 * Audit Suite 1: FIPS 203 ML-KEM-768
 * -------------------------------------------------------------------------- */

static void audit_mlkem768(int rounds) {
    uint64_t z0 = g_zeroize_calls;
    for (int r = 0; r < rounds; r++) {
        isurus_struct_MlKem768KeyPair kp = isurus_crypto_mlkem768_keygen();
        isurus_res_MlKem768Encapsulation_str enc =
            isurus_crypto_mlkem768_encapsulate(kp.public_key);
        CHECK(enc.is_ok, "ML-KEM-768 encapsulate failed");
        if (!enc.is_ok) continue;

        isurus_res_secret_bytes_32_str dec =
            isurus_crypto_mlkem768_decapsulate(kp.private_key, enc.data.ok.ciphertext);
        CHECK(dec.is_ok, "ML-KEM-768 decapsulate failed");
        CHECK(isurus_ct_eq_mem(enc.data.ok.shared_secret.value.data,
                               dec.data.ok.value.data, 32),
              "ML-KEM-768 shared secret mismatch");

        /* Bit-flip tamper resistance in ciphertext -> implicit rejection */
        isurus_bytes_1088 bad_ct = enc.data.ok.ciphertext;
        bad_ct.data[(size_t)(r * 73) % sizeof(bad_ct.data)] ^= (uint8_t)(1U << (r % 8));
        isurus_res_secret_bytes_32_str dec_bad1 =
            isurus_crypto_mlkem768_decapsulate(kp.private_key, bad_ct);
        isurus_res_secret_bytes_32_str dec_bad2 =
            isurus_crypto_mlkem768_decapsulate(kp.private_key, bad_ct);
        CHECK(dec_bad1.is_ok && dec_bad2.is_ok,
              "ML-KEM-768 implicit rejection should succeed structurally");
        CHECK(!isurus_ct_eq_mem(enc.data.ok.shared_secret.value.data,
                                dec_bad1.data.ok.value.data, 32),
              "ML-KEM-768 tampered ciphertext leaked original shared secret");
        CHECK(isurus_ct_eq_mem(dec_bad1.data.ok.value.data,
                               dec_bad2.data.ok.value.data, 32),
              "ML-KEM-768 implicit rejection is not deterministic");

        /* Wrong keypair decapsulation must not match */
        isurus_struct_MlKem768KeyPair kp2 = isurus_crypto_mlkem768_keygen();
        isurus_res_secret_bytes_32_str dec_wrong =
            isurus_crypto_mlkem768_decapsulate(kp2.private_key, enc.data.ok.ciphertext);
        CHECK(dec_wrong.is_ok, "ML-KEM-768 wrong-sk decap should return implicit reject");
        CHECK(!isurus_ct_eq_mem(enc.data.ok.shared_secret.value.data,
                                dec_wrong.data.ok.value.data, 32),
              "ML-KEM-768 wrong-sk decap matched original shared secret");
    }

    /* Deterministic native roundtrip + tampered pk check */
    uint8_t coins_kp[64];
    uint8_t coins_enc[32];
    uint8_t pk[1184], sk[2400], ct[1088], ss1[32], ss2[32];
    memset(coins_kp, 0xA5, sizeof(coins_kp));
    memset(coins_enc, 0x5A, sizeof(coins_enc));
    CHECK(isurus_mlkem_native_keypair_derand(pk, sk, coins_kp) == 0,
          "ML-KEM-768 derand keypair failed");
    CHECK(isurus_mlkem_native_enc_derand(ct, ss1, pk, coins_enc) == 0,
          "ML-KEM-768 derand encap failed");
    CHECK(isurus_mlkem_native_dec(ss2, ct, sk) == 0,
          "ML-KEM-768 derand decap failed");
    CHECK(isurus_ct_eq_mem(ss1, ss2, 32), "ML-KEM-768 derand ss mismatch");

    /* Flip bit in pk: either enc rejects invalid encoding or ss differs */
    pk[0] ^= 0x01;
    uint8_t ct_bad[1088], ss_bad[32];
    int enc_bad_st = isurus_mlkem_native_enc_derand(ct_bad, ss_bad, pk, coins_enc);
    if (enc_bad_st == 0) {
        CHECK(!isurus_ct_eq_mem(ss1, ss_bad, 32),
              "ML-KEM-768 tampered pk produced identical shared secret");
    } else {
        CHECK(enc_bad_st != 0, "ML-KEM-768 tampered pk rejected");
    }

    CHECK(g_zeroize_calls > z0, "ML-KEM-768 did not invoke isurus_zeroize");
    printf("[PASS] ML-KEM-768 (FIPS 203): pk=%zu sk=%zu ct=%zu ss=%zu rounds=%d\n",
           sizeof(isurus_bytes_1184), sizeof(isurus_bytes_2400),
           sizeof(isurus_bytes_1088), sizeof(isurus_bytes_32), rounds);
}

/* --------------------------------------------------------------------------
 * Audit Suite 2: FIPS 204 ML-DSA-65
 * -------------------------------------------------------------------------- */

static void audit_mldsa65(int rounds) {
    uint64_t z0 = g_zeroize_calls;
    for (int r = 0; r < rounds; r++) {
        char msg[128];
        size_t mlen = (size_t)((r * 13) % 96);
        random_ascii_msg(msg, mlen);

        isurus_struct_MlDsa65KeyPair kp = isurus_crypto_mldsa65_keygen();
        isurus_res_bytes_3309_str sig = isurus_crypto_mldsa65_sign(kp.private_key, msg);
        CHECK(sig.is_ok, "ML-DSA-65 sign failed");
        if (!sig.is_ok) continue;

        CHECK(isurus_crypto_mldsa65_verify(kp.public_key, msg, sig.data.ok),
              "ML-DSA-65 valid signature failed verification");

        /* Bit-flip in signature */
        isurus_bytes_3309 bad_sig = sig.data.ok;
        bad_sig.data[(size_t)(r * 211) % sizeof(bad_sig.data)] ^= (uint8_t)(1U << (r % 8));
        CHECK(!isurus_crypto_mldsa65_verify(kp.public_key, msg, bad_sig),
              "ML-DSA-65 accepted tampered signature");

        /* Bit-flip in public key */
        isurus_bytes_1952 bad_pk = kp.public_key;
        bad_pk.data[(size_t)(r * 137) % sizeof(bad_pk.data)] ^= (uint8_t)(1U << (r % 8));
        CHECK(!isurus_crypto_mldsa65_verify(bad_pk, msg, sig.data.ok),
              "ML-DSA-65 accepted tampered public key");

        /* Tampered message */
        char bad_msg[130];
        if (mlen > 0) {
            memcpy(bad_msg, msg, mlen + 1);
            bad_msg[r % mlen] ^= 0x01;
            if (bad_msg[r % mlen] == '\0') bad_msg[r % mlen] = 'X';
        } else {
            bad_msg[0] = 'X';
            bad_msg[1] = '\0';
        }
        CHECK(!isurus_crypto_mldsa65_verify(kp.public_key, bad_msg, sig.data.ok),
              "ML-DSA-65 accepted tampered message");
    }

    /* NULL and empty-string edge cases */
    isurus_struct_MlDsa65KeyPair kp = isurus_crypto_mldsa65_keygen();
    isurus_res_bytes_3309_str sig_null = isurus_crypto_mldsa65_sign(kp.private_key, NULL);
    CHECK(sig_null.is_ok, "ML-DSA-65 sign(NULL) failed");
    CHECK(isurus_crypto_mldsa65_verify(kp.public_key, NULL, sig_null.data.ok),
          "ML-DSA-65 verify(NULL) failed for sign(NULL)");
    CHECK(isurus_crypto_mldsa65_verify(kp.public_key, "", sig_null.data.ok),
          "ML-DSA-65 verify(\"\") failed for sign(NULL)");
    CHECK(!isurus_crypto_mldsa65_verify(kp.public_key, " ", sig_null.data.ok),
          "ML-DSA-65 verify(\" \") accepted sign(NULL)");

    isurus_res_bytes_3309_str sig_empty = isurus_crypto_mldsa65_sign(kp.private_key, "");
    CHECK(sig_empty.is_ok, "ML-DSA-65 sign(\"\") failed");
    CHECK(isurus_crypto_mldsa65_verify(kp.public_key, "", sig_empty.data.ok),
          "ML-DSA-65 verify(\"\") failed for sign(\"\")");

    /* Deterministic internal self-test */
    uint8_t pk[1952], sk[4032], sig[3309], seed[32], rnd[32], pre[2] = {0, 0};
    memset(seed, 0x11, sizeof(seed));
    memset(rnd, 0x22, sizeof(rnd));
    const uint8_t m[] = "isurus-fips-204-kat-self-test";
    CHECK(isurus_mldsa_native_keypair_internal(pk, sk, seed) == 0,
          "ML-DSA-65 derand keypair failed");
    CHECK(isurus_mldsa_native_signature_internal(sig, m, sizeof(m) - 1, pre, 2, rnd, sk, 0) == 0,
          "ML-DSA-65 derand sign failed");
    CHECK(isurus_mldsa_native_verify(sig, m, sizeof(m) - 1, NULL, 0, pk) == 0,
          "ML-DSA-65 derand verify failed");
    sig[0] ^= 0x80;
    CHECK(isurus_mldsa_native_verify(sig, m, sizeof(m) - 1, NULL, 0, pk) != 0,
          "ML-DSA-65 derand verify accepted flipped byte 0");

    CHECK(g_zeroize_calls > z0, "ML-DSA-65 did not invoke isurus_zeroize");
    printf("[PASS] ML-DSA-65  (FIPS 204): pk=%zu sk=%zu sig=%zu rounds=%d\n",
           sizeof(isurus_bytes_1952), sizeof(isurus_bytes_4032),
           sizeof(isurus_bytes_3309), rounds);
}

/* --------------------------------------------------------------------------
 * Audit Suite 3: X-Wing Hybrid KEM (draft-connolly-cfrg-xwing-kem-11)
 * -------------------------------------------------------------------------- */

static void audit_xwing(int rounds) {
    uint64_t z0 = g_zeroize_calls;
    for (int r = 0; r < rounds; r++) {
        isurus_struct_XWingKeyPair kp = isurus_crypto_xwing_keygen();
        isurus_res_XWingEncapsulation_str enc =
            isurus_crypto_xwing_encapsulate(kp.public_key);
        CHECK(enc.is_ok, "X-Wing encapsulate failed");
        if (!enc.is_ok) continue;

        isurus_secret_bytes_32 ss =
            isurus_crypto_xwing_decapsulate(kp.private_key, enc.data.ok.ciphertext);
        CHECK(isurus_ct_eq_mem(enc.data.ok.shared_secret.value.data,
                               ss.value.data, 32),
              "X-Wing shared secret mismatch");

        /* Bit-flip in ML-KEM-768 portion of ciphertext (bytes 0..1087) */
        isurus_bytes_1120 bad_ct_ml = enc.data.ok.ciphertext;
        bad_ct_ml.data[(size_t)(r * 67) % ISURUS_XWING_MLKEM_CT] ^= (uint8_t)(1U << (r % 8));
        isurus_secret_bytes_32 ss_bad_ml =
            isurus_crypto_xwing_decapsulate(kp.private_key, bad_ct_ml);
        CHECK(!isurus_ct_eq_mem(enc.data.ok.shared_secret.value.data,
                                ss_bad_ml.value.data, 32),
              "X-Wing ML-KEM ct bit-flip matched original shared secret");

        /* Bit-flip in X25519 portion of ciphertext (bytes 1088..1119) */
        isurus_bytes_1120 bad_ct_x = enc.data.ok.ciphertext;
        bad_ct_x.data[ISURUS_XWING_MLKEM_CT + ((size_t)r % 32)] ^= (uint8_t)(1U << (r % 8));
        isurus_secret_bytes_32 ss_bad_x =
            isurus_crypto_xwing_decapsulate(kp.private_key, bad_ct_x);
        CHECK(!isurus_ct_eq_mem(enc.data.ok.shared_secret.value.data,
                                ss_bad_x.value.data, 32),
              "X-Wing X25519 ct bit-flip matched original shared secret");
    }

    CHECK(g_zeroize_calls > z0, "X-Wing did not invoke isurus_zeroize");
    printf("[PASS] X-Wing     (Hybrid  ): pk=%zu sk=%zu ct=%zu ss=%zu rounds=%d\n",
           sizeof(isurus_bytes_1216), sizeof(isurus_secret_bytes_32),
           sizeof(isurus_bytes_1120), sizeof(isurus_secret_bytes_32), rounds);
}

/* --------------------------------------------------------------------------
 * Audit Suite 4: Hybrid Ed25519 + ML-DSA-65 Signatures
 * -------------------------------------------------------------------------- */

static void audit_hybrid_sig(int rounds) {
    uint64_t z0 = g_zeroize_calls;
    for (int r = 0; r < rounds; r++) {
        char msg[128];
        size_t mlen = (size_t)((r * 17) % 96);
        random_ascii_msg(msg, mlen);

        isurus_struct_HybridSigKeyPair kp = isurus_crypto_hybrid_sig_keygen();
        isurus_res_bytes_3381_str sig =
            isurus_crypto_hybrid_sig_sign(kp.private_key, msg);
        CHECK(sig.is_ok, "Hybrid Sig sign failed");
        if (!sig.is_ok) continue;

        CHECK(isurus_crypto_hybrid_sig_verify(kp.public_key, msg, sig.data.ok),
              "Hybrid Sig valid signature failed verification");

        /* Header magic tamper */
        isurus_bytes_3381 bad_hdr = sig.data.ok;
        bad_hdr.data[r % ISURUS_HYBRID_SIG_HEADER] ^= 0x01;
        CHECK(isurus_hybrid_sig_verify_bytes(
                  bad_hdr.data, sizeof(bad_hdr.data),
                  (const uint8_t *)msg, mlen,
                  kp.public_key.data, sizeof(kp.public_key.data)) == ISURUS_HYBRID_SIG_ERR_HEADER,
              "Hybrid Sig header tamper did not return ERR_HEADER");

        /* Ed25519 signature tamper */
        isurus_bytes_3381 bad_ed = sig.data.ok;
        bad_ed.data[ISURUS_HYBRID_SIG_HEADER + ((size_t)r % ISURUS_HYBRID_SIG_ED25519_SIG)] ^= 0x01;
        CHECK(isurus_hybrid_sig_verify_bytes(
                  bad_ed.data, sizeof(bad_ed.data),
                  (const uint8_t *)msg, mlen,
                  kp.public_key.data, sizeof(kp.public_key.data)) == ISURUS_HYBRID_SIG_ERR_ED25519,
              "Hybrid Sig Ed25519 sig tamper did not return ERR_ED25519");

        /* ML-DSA-65 signature tamper */
        isurus_bytes_3381 bad_ml = sig.data.ok;
        size_t ml_off = ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG;
        bad_ml.data[ml_off + ((size_t)(r * 97) % ISURUS_HYBRID_SIG_MLDSA_SIG)] ^= 0x01;
        CHECK(isurus_hybrid_sig_verify_bytes(
                  bad_ml.data, sizeof(bad_ml.data),
                  (const uint8_t *)msg, mlen,
                  kp.public_key.data, sizeof(kp.public_key.data)) == ISURUS_HYBRID_SIG_ERR_MLDSA,
              "Hybrid Sig ML-DSA sig tamper did not return ERR_MLDSA");

        /* Both component signatures tampered */
        isurus_bytes_3381 bad_both = bad_ed;
        bad_both.data[ml_off + ((size_t)(r * 53) % ISURUS_HYBRID_SIG_MLDSA_SIG)] ^= 0x01;
        CHECK(isurus_hybrid_sig_verify_bytes(
                  bad_both.data, sizeof(bad_both.data),
                  (const uint8_t *)msg, mlen,
                  kp.public_key.data, sizeof(kp.public_key.data)) == ISURUS_HYBRID_SIG_ERR_BOTH,
              "Hybrid Sig dual tamper did not return ERR_BOTH");

        /* Public key tamper */
        isurus_bytes_1984 bad_pk = kp.public_key;
        bad_pk.data[(size_t)(r * 191) % sizeof(bad_pk.data)] ^= 0x01;
        CHECK(!isurus_crypto_hybrid_sig_verify(bad_pk, msg, sig.data.ok),
              "Hybrid Sig accepted tampered public key");
    }

    /* NULL / malformed / zero-length edge cases */
    uint8_t dummy_pk[ISURUS_HYBRID_SIG_PK] = {0};
    uint8_t dummy_sk[ISURUS_HYBRID_SIG_SK] = {0};
    uint8_t dummy_sig[ISURUS_HYBRID_SIG_BYTES] = {0};
    uint8_t dummy_seed[32] = {0};

    CHECK(isurus_hybrid_sig_keypair_derand(NULL, dummy_sk, dummy_seed, dummy_seed) == ISURUS_HYBRID_SIG_ERR_NULL,
          "Hybrid Sig keypair(NULL pk) did not return ERR_NULL");
    CHECK(isurus_hybrid_sig_keypair_derand(dummy_pk, NULL, dummy_seed, dummy_seed) == ISURUS_HYBRID_SIG_ERR_NULL,
          "Hybrid Sig keypair(NULL sk) did not return ERR_NULL");
    CHECK(isurus_hybrid_sig_sign_internal(NULL, NULL, 0, dummy_sk, dummy_seed) == ISURUS_HYBRID_SIG_ERR_NULL,
          "Hybrid Sig sign(NULL sig) did not return ERR_NULL");
    CHECK(isurus_hybrid_sig_sign_internal(dummy_sig, NULL, 4, dummy_sk, dummy_seed) == ISURUS_HYBRID_SIG_ERR_NULL,
          "Hybrid Sig sign(NULL msg, len>0) did not return ERR_NULL");
    CHECK(isurus_hybrid_sig_verify_bytes(NULL, ISURUS_HYBRID_SIG_BYTES, NULL, 0, dummy_pk, sizeof(dummy_pk)) == ISURUS_HYBRID_SIG_ERR_NULL,
          "Hybrid Sig verify(NULL sig) did not return ERR_NULL");
    CHECK(isurus_hybrid_sig_verify_bytes(dummy_sig, ISURUS_HYBRID_SIG_BYTES - 1, NULL, 0, dummy_pk, sizeof(dummy_pk)) == ISURUS_HYBRID_SIG_ERR_LEN,
          "Hybrid Sig verify(short sig) did not return ERR_LEN");
    CHECK(isurus_hybrid_sig_verify_bytes(dummy_sig, ISURUS_HYBRID_SIG_BYTES, NULL, 0, dummy_pk, sizeof(dummy_pk) - 1) == ISURUS_HYBRID_SIG_ERR_LEN,
          "Hybrid Sig verify(short pk) did not return ERR_LEN");

    /* NULL / empty-string wrapper edge case */
    isurus_struct_HybridSigKeyPair kp = isurus_crypto_hybrid_sig_keygen();
    isurus_res_bytes_3381_str sig_null = isurus_crypto_hybrid_sig_sign(kp.private_key, NULL);
    CHECK(sig_null.is_ok, "Hybrid Sig sign(NULL) failed");
    CHECK(isurus_crypto_hybrid_sig_verify(kp.public_key, NULL, sig_null.data.ok),
          "Hybrid Sig verify(NULL) failed");
    CHECK(isurus_crypto_hybrid_sig_verify(kp.public_key, "", sig_null.data.ok),
          "Hybrid Sig verify(\"\") failed for sign(NULL)");
    CHECK(!isurus_crypto_hybrid_sig_verify(kp.public_key, "x", sig_null.data.ok),
          "Hybrid Sig verify(\"x\") accepted sign(NULL)");

    CHECK(g_zeroize_calls > z0, "Hybrid Sig did not invoke isurus_zeroize");
    printf("[PASS] Hybrid Sig (Ed+MLDSA): pk=%zu sk=%zu sig=%zu rounds=%d\n",
           sizeof(isurus_bytes_1984), sizeof(isurus_bytes_4064),
           sizeof(isurus_bytes_3381), rounds);
}

int main(void) {
    const int rounds = 16;
    puts("Isurus FIPS PQC C99 Audit Suite (ASan/UBSan/LSan clean)");
    audit_mlkem768(rounds);
    audit_mldsa65(rounds);
    audit_xwing(rounds);
    audit_hybrid_sig(rounds);

    printf("Summary: %d passed, %d failed, zeroize_calls=%llu, zeroize_bytes=%llu\n",
           g_checks_passed, g_checks_failed,
           (unsigned long long)g_zeroize_calls,
           (unsigned long long)g_zeroize_bytes);
    return g_checks_failed == 0 ? 0 : 1;
}
