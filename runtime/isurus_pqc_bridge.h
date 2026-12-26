/* Isurus Real FIPS-204 ML-DSA-65 / FIPS-203 ML-KEM-768 / X-Wing PQC Bridge.
 * Strict ISO C99, header-only (static inline), zero -lm, cross-OS POSIX/Win32.
 *
 * Bridges the vendored constant-time native implementations:
 *   - ML-DSA-65 (FIPS-204) via runtime/vendor/mldsa_native.h
 *   - ML-KEM-768 (FIPS-203) via runtime/vendor/mlkem_native.h
 *   - X-Wing (draft-connolly-cfrg-xwing-kem-11) via runtime/isurus_xwing_core.h
 * to hex-encoded isurus_str APIs with zeroization of secret buffers.
 *
 * Include after isurus_rt.h and the required native PQC headers.
 * Guarded by ISURUS_PQC_BRIDGE_MLDSA / ISURUS_PQC_BRIDGE_MLKEM /
 * ISURUS_PQC_BRIDGE_XWING (or MLD_H / MLK_H when detected automatically).
 */
#ifndef ISURUS_PQC_BRIDGE_H
#define ISURUS_PQC_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    ISURUS_PQC_MLDSA65_PK_BYTES = 1952,
    ISURUS_PQC_MLDSA65_SK_BYTES = 4032,
    ISURUS_PQC_MLDSA65_SIG_BYTES = 3309,

    ISURUS_PQC_MLKEM768_PK_BYTES = 1184,
    ISURUS_PQC_MLKEM768_SK_BYTES = 2400,
    ISURUS_PQC_MLKEM768_CT_BYTES = 1088,
    ISURUS_PQC_MLKEM768_SS_BYTES = 32,

    ISURUS_PQC_XWING_PK_BYTES = 1216,
    ISURUS_PQC_XWING_SK_BYTES = 32,
    ISURUS_PQC_XWING_CT_BYTES = 1120,
    ISURUS_PQC_XWING_SS_BYTES = 32
};

static inline int isurus_pqc_br_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static inline bool isurus_pqc_br_hex_decode_fixed(const char* hex, uint8_t* out, size_t out_len) {
    if (!hex || !out) return false;
    if (strlen(hex) != out_len * 2U) return false;
    for (size_t i = 0; i < out_len; i++) {
        int hi = isurus_pqc_br_hex_nibble(hex[i * 2U]);
        int lo = isurus_pqc_br_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            isurus_zeroize(out, out_len);
            return false;
        }
        out[i] = (uint8_t)(((unsigned int)hi << 4) | (unsigned int)lo);
    }
    return true;
}

static inline void isurus_pqc_br_bytes_to_hex_buf(char* out, const uint8_t* in, size_t len) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2U] = hex[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[in[i] & 0x0fU];
    }
    out[len * 2U] = '\0';
}

static inline isurus_str isurus_pqc_br_bytes_to_hex_str(const uint8_t* in, size_t len) {
    char* out = (char*)malloc(len * 2U + 1U);
    if (!out) isurus_oom();
    isurus_pqc_br_bytes_to_hex_buf(out, in, len);
    return isurus_str_own(out);
}

static inline isurus_str isurus_pqc_br_pair_hex_str(
    const uint8_t* a, size_t a_len,
    const uint8_t* b, size_t b_len) {
    size_t a_hex_len = a_len * 2U;
    size_t b_hex_len = b_len * 2U;
    char* out = (char*)malloc(a_hex_len + 1U + b_hex_len + 1U);
    if (!out) isurus_oom();
    isurus_pqc_br_bytes_to_hex_buf(out, a, a_len);
    out[a_hex_len] = ':';
    isurus_pqc_br_bytes_to_hex_buf(out + a_hex_len + 1U, b, b_len);
    return isurus_str_own(out);
}

static inline bool isurus_pqc_br_ct_eq(const void* a, const void* b, size_t len) {
    return isurus_ct_eq_mem(a, b, len);
}

/* === Real FIPS-204 ML-DSA-65 Bridge === */
#if defined(ISURUS_PQC_BRIDGE_MLDSA) || defined(MLD_H)

static inline isurus_str isurus_pqc_mldsa_keygen(void) {
    uint8_t seed[32];
    uint8_t pk[ISURUS_PQC_MLDSA65_PK_BYTES];
    uint8_t sk[ISURUS_PQC_MLDSA65_SK_BYTES];
    isurus_csprng_fill(seed, sizeof(seed));
    int status = isurus_mldsa_native_keypair_internal(pk, sk, seed);
    isurus_zeroize(seed, sizeof(seed));
    if (status != 0) {
        isurus_zeroize(pk, sizeof(pk));
        isurus_zeroize(sk, sizeof(sk));
        fputs("ISURUS ML-DSA-65 KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    isurus_str out = isurus_pqc_br_pair_hex_str(pk, sizeof(pk), sk, sizeof(sk));
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(sk, sizeof(sk));
    return out;
}

static inline isurus_str isurus_pqc_mldsa_sign(isurus_str sk_hex, isurus_str msg) {
    uint8_t sk[ISURUS_PQC_MLDSA65_SK_BYTES];
    uint8_t sig[ISURUS_PQC_MLDSA65_SIG_BYTES];
    uint8_t rnd[32];
    uint8_t pre[2] = {0, 0};
    if (!isurus_pqc_br_hex_decode_fixed(sk_hex, sk, sizeof(sk))) {
        isurus_zeroize(sk, sizeof(sk));
        return "";
    }
    const uint8_t* m = (const uint8_t*)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0U;
    isurus_csprng_fill(rnd, sizeof(rnd));
    int status = isurus_mldsa_native_signature_internal(
        sig, m, mlen, pre, sizeof(pre), rnd, sk, 0);
    isurus_zeroize(rnd, sizeof(rnd));
    isurus_zeroize(sk, sizeof(sk));
    if (status != 0) {
        isurus_zeroize(sig, sizeof(sig));
        return "";
    }
    isurus_str out = isurus_pqc_br_bytes_to_hex_str(sig, sizeof(sig));
    isurus_zeroize(sig, sizeof(sig));
    return out;
}

static inline bool isurus_pqc_mldsa_verify(isurus_str pk_hex, isurus_str msg, isurus_str sig_hex) {
    uint8_t pk[ISURUS_PQC_MLDSA65_PK_BYTES];
    uint8_t sig[ISURUS_PQC_MLDSA65_SIG_BYTES];
    if (!isurus_pqc_br_hex_decode_fixed(pk_hex, pk, sizeof(pk)) ||
        !isurus_pqc_br_hex_decode_fixed(sig_hex, sig, sizeof(sig))) {
        isurus_zeroize(pk, sizeof(pk));
        isurus_zeroize(sig, sizeof(sig));
        return false;
    }
    const uint8_t* m = (const uint8_t*)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0U;
    int status = isurus_mldsa_native_verify(sig, m, mlen, NULL, 0U, pk);
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(sig, sizeof(sig));
    return status == 0;
}

#endif /* ISURUS_PQC_BRIDGE_MLDSA || MLD_H */

/* === Real FIPS-203 ML-KEM-768 Bridge === */
#if defined(ISURUS_PQC_BRIDGE_MLKEM) || defined(MLK_H)

static inline isurus_str isurus_pqc_mlkem_keygen(void) {
    uint8_t coins[64];
    uint8_t pk[ISURUS_PQC_MLKEM768_PK_BYTES];
    uint8_t sk[ISURUS_PQC_MLKEM768_SK_BYTES];
    isurus_csprng_fill(coins, sizeof(coins));
    int status = isurus_mlkem_native_keypair_derand(pk, sk, coins);
    isurus_zeroize(coins, sizeof(coins));
    if (status != 0) {
        isurus_zeroize(pk, sizeof(pk));
        isurus_zeroize(sk, sizeof(sk));
        fputs("ISURUS ML-KEM-768 KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    isurus_str out = isurus_pqc_br_pair_hex_str(pk, sizeof(pk), sk, sizeof(sk));
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(sk, sizeof(sk));
    return out;
}

static inline isurus_str isurus_pqc_mlkem_encap(isurus_str pk_hex) {
    uint8_t pk[ISURUS_PQC_MLKEM768_PK_BYTES];
    uint8_t coins[32];
    uint8_t ct[ISURUS_PQC_MLKEM768_CT_BYTES];
    uint8_t ss[ISURUS_PQC_MLKEM768_SS_BYTES];
    if (!isurus_pqc_br_hex_decode_fixed(pk_hex, pk, sizeof(pk))) {
        isurus_zeroize(pk, sizeof(pk));
        return "";
    }
    isurus_csprng_fill(coins, sizeof(coins));
    int status = isurus_mlkem_native_enc_derand(ct, ss, pk, coins);
    isurus_zeroize(coins, sizeof(coins));
    isurus_zeroize(pk, sizeof(pk));
    if (status != 0) {
        isurus_zeroize(ct, sizeof(ct));
        isurus_zeroize(ss, sizeof(ss));
        return "";
    }
    isurus_str out = isurus_pqc_br_pair_hex_str(ct, sizeof(ct), ss, sizeof(ss));
    isurus_zeroize(ct, sizeof(ct));
    isurus_zeroize(ss, sizeof(ss));
    return out;
}

static inline isurus_str isurus_pqc_mlkem_decap(isurus_str sk_hex, isurus_str ct_hex) {
    uint8_t sk[ISURUS_PQC_MLKEM768_SK_BYTES];
    uint8_t ct[ISURUS_PQC_MLKEM768_CT_BYTES];
    uint8_t ss[ISURUS_PQC_MLKEM768_SS_BYTES];
    if (!isurus_pqc_br_hex_decode_fixed(sk_hex, sk, sizeof(sk)) ||
        !isurus_pqc_br_hex_decode_fixed(ct_hex, ct, sizeof(ct))) {
        isurus_zeroize(sk, sizeof(sk));
        isurus_zeroize(ct, sizeof(ct));
        return "";
    }
    int status = isurus_mlkem_native_dec(ss, ct, sk);
    isurus_zeroize(sk, sizeof(sk));
    isurus_zeroize(ct, sizeof(ct));
    if (status != 0) {
        isurus_zeroize(ss, sizeof(ss));
        return "";
    }
    isurus_str out = isurus_pqc_br_bytes_to_hex_str(ss, sizeof(ss));
    isurus_zeroize(ss, sizeof(ss));
    return out;
}

#endif /* ISURUS_PQC_BRIDGE_MLKEM || MLK_H */

/* === Real X-Wing (ML-KEM-768 + X25519) Hybrid KEM Bridge === */
#if defined(ISURUS_PQC_BRIDGE_XWING)

static inline isurus_str isurus_pqc_xwing_keygen(void) {
    uint8_t sk[ISURUS_PQC_XWING_SK_BYTES];
    uint8_t pk[ISURUS_PQC_XWING_PK_BYTES];
    isurus_csprng_fill(sk, sizeof(sk));
    isurus_xwing_keygen_derand(pk, sk);
    isurus_str out = isurus_pqc_br_pair_hex_str(pk, sizeof(pk), sk, sizeof(sk));
    isurus_zeroize(pk, sizeof(pk));
    isurus_zeroize(sk, sizeof(sk));
    return out;
}

static inline isurus_str isurus_pqc_xwing_encap(isurus_str pk_hex) {
    uint8_t pk[ISURUS_PQC_XWING_PK_BYTES];
    uint8_t seed[64];
    uint8_t ct[ISURUS_PQC_XWING_CT_BYTES];
    uint8_t ss[ISURUS_PQC_XWING_SS_BYTES];
    if (!isurus_pqc_br_hex_decode_fixed(pk_hex, pk, sizeof(pk))) {
        isurus_zeroize(pk, sizeof(pk));
        return "";
    }
    isurus_csprng_fill(seed, sizeof(seed));
    int status = isurus_xwing_encaps_derand(ct, ss, pk, seed);
    isurus_zeroize(seed, sizeof(seed));
    isurus_zeroize(pk, sizeof(pk));
    if (status != 0) {
        isurus_zeroize(ct, sizeof(ct));
        isurus_zeroize(ss, sizeof(ss));
        return "";
    }
    isurus_str out = isurus_pqc_br_pair_hex_str(ct, sizeof(ct), ss, sizeof(ss));
    isurus_zeroize(ct, sizeof(ct));
    isurus_zeroize(ss, sizeof(ss));
    return out;
}

static inline isurus_str isurus_pqc_xwing_decap(isurus_str sk_hex, isurus_str ct_hex) {
    uint8_t sk[ISURUS_PQC_XWING_SK_BYTES];
    uint8_t ct[ISURUS_PQC_XWING_CT_BYTES];
    uint8_t ss[ISURUS_PQC_XWING_SS_BYTES];
    if (!isurus_pqc_br_hex_decode_fixed(sk_hex, sk, sizeof(sk)) ||
        !isurus_pqc_br_hex_decode_fixed(ct_hex, ct, sizeof(ct))) {
        isurus_zeroize(sk, sizeof(sk));
        isurus_zeroize(ct, sizeof(ct));
        return "";
    }
    isurus_xwing_decaps(ss, ct, sk);
    isurus_zeroize(sk, sizeof(sk));
    isurus_zeroize(ct, sizeof(ct));
    isurus_str out = isurus_pqc_br_bytes_to_hex_str(ss, sizeof(ss));
    isurus_zeroize(ss, sizeof(ss));
    return out;
}

#endif /* ISURUS_PQC_BRIDGE_XWING */

#endif /* ISURUS_PQC_BRIDGE_H */
