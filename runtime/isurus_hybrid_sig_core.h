/* Hybrid Ed25519 (RFC 8032) + ML-DSA-65 (FIPS 204) signature combiner.
 *
 * Primitives:
 *   - SHA-512 (FIPS 180-4) implemented inline in strict ISO C99.
 *   - Ed25519 curve/scalar arithmetic from vendored Monocypher.
 *   - ML-DSA-65 from vendored mldsa-native.
 *
 * Wire format:
 *   Public key  (1984 bytes): ed25519_pk[32] || mldsa65_pk[1952]
 *   Private key (4064 bytes): ed25519_seed[32] || mldsa65_sk[4032]
 *   Signature   (3381 bytes): magic_ver[8] || ed25519_sig[64] || mldsa65_sig[3309]
 *     where magic_ver = "YHDSIG1\0".
 *
 * Domain separation:
 *   Both components sign/verify:
 *     "ISURUS-HYBRID-ED25519-MLDSA65-V1\0" (31 bytes) || le64(msg_len) || msg
 *   Raw Ed25519 or raw ML-DSA-65 signatures cannot substitute for a hybrid
 *   signature, and verification fails closed unless both magic/version and
 *   both component signatures validate.
 */

#ifndef ISURUS_HYBRID_SIG_CORE_H
#define ISURUS_HYBRID_SIG_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum {
    ISURUS_HYBRID_SIG_HEADER      = 8,
    ISURUS_HYBRID_SIG_ED25519_PK  = 32,
    ISURUS_HYBRID_SIG_ED25519_SK  = 32,
    ISURUS_HYBRID_SIG_ED25519_SIG = 64,
    ISURUS_HYBRID_SIG_MLDSA_PK    = 1952,
    ISURUS_HYBRID_SIG_MLDSA_SK    = 4032,
    ISURUS_HYBRID_SIG_MLDSA_SIG   = 3309,
    ISURUS_HYBRID_SIG_PK          = ISURUS_HYBRID_SIG_ED25519_PK + ISURUS_HYBRID_SIG_MLDSA_PK,
    ISURUS_HYBRID_SIG_SK          = ISURUS_HYBRID_SIG_ED25519_SK + ISURUS_HYBRID_SIG_MLDSA_SK,
    ISURUS_HYBRID_SIG_BYTES       = ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG + ISURUS_HYBRID_SIG_MLDSA_SIG
};

/* Error codes returned by hybrid signature verification helpers. */
enum {
    ISURUS_HYBRID_SIG_OK             = 0,
    ISURUS_HYBRID_SIG_ERR_NULL       = -1,
    ISURUS_HYBRID_SIG_ERR_LEN        = -2,
    ISURUS_HYBRID_SIG_ERR_HEADER     = -3,
    ISURUS_HYBRID_SIG_ERR_ED25519    = -4,
    ISURUS_HYBRID_SIG_ERR_MLDSA      = -5,
    ISURUS_HYBRID_SIG_ERR_BOTH       = -6,
    ISURUS_HYBRID_SIG_ERR_OOM        = -7
};

static const uint8_t ISURUS_HYBRID_SIG_MAGIC[ISURUS_HYBRID_SIG_HEADER] = {
    'Y', 'H', 'D', 'S', 'I', 'G', '1', 0x00
};

static const uint8_t ISURUS_HYBRID_SIG_DOMAIN[31] = {
    'Y', 'A', 'N', 'T', '-', 'H', 'Y', 'B', 'R', 'I', 'D', '-',
    'E', 'D', '2', '5', '5', '1', '9', '-',
    'M', 'L', 'D', 'S', 'A', '6', '5', '-',
    'V', '1', 0x00
};


/* ---- Domain-separated Ed25519 + ML-DSA-65 hybrid combiner ---- */

static inline void isurus_hybrid_sig_write_le64(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)((v >> (8 * i)) & 0xffU);
    }
}

static inline uint8_t *isurus_hybrid_sig_build_transcript(
    const uint8_t *msg, size_t mlen,
    uint8_t *stack_buf, size_t stack_cap,
    size_t *out_len, int *out_heap) {
    const size_t prefix_len = sizeof(ISURUS_HYBRID_SIG_DOMAIN) + 8U;
    if (mlen > SIZE_MAX - prefix_len) return NULL;
    size_t total = prefix_len + mlen;
    uint8_t *buf;
    if (total <= stack_cap) {
        buf = stack_buf;
        *out_heap = 0;
    } else {
        buf = (uint8_t *)malloc(total);
        if (!buf) return NULL;
        *out_heap = 1;
    }
    memcpy(buf, ISURUS_HYBRID_SIG_DOMAIN, sizeof(ISURUS_HYBRID_SIG_DOMAIN));
    isurus_hybrid_sig_write_le64(buf + sizeof(ISURUS_HYBRID_SIG_DOMAIN), (uint64_t)mlen);
    if (mlen > 0) memcpy(buf + prefix_len, msg, mlen);
    *out_len = total;
    return buf;
}

static inline int isurus_hybrid_sig_keypair_derand(
    uint8_t pk[ISURUS_HYBRID_SIG_PK],
    uint8_t sk[ISURUS_HYBRID_SIG_SK],
    const uint8_t ed25519_seed[32],
    const uint8_t mldsa_seed[32]) {
    if (!pk || !sk || !ed25519_seed || !mldsa_seed) return ISURUS_HYBRID_SIG_ERR_NULL;
    int status = isurus_mldsa_native_keypair_internal(
        pk + ISURUS_HYBRID_SIG_ED25519_PK,
        sk + ISURUS_HYBRID_SIG_ED25519_SK,
        mldsa_seed);
    if (status != 0) {
        crypto_wipe(sk, ISURUS_HYBRID_SIG_SK);
        return ISURUS_HYBRID_SIG_ERR_MLDSA;
    }
    isurus_ed25519_keypair(pk, sk, ed25519_seed);
    return ISURUS_HYBRID_SIG_OK;
}

static inline int isurus_hybrid_sig_sign_internal(
    uint8_t sig[ISURUS_HYBRID_SIG_BYTES],
    const uint8_t *msg, size_t mlen,
    const uint8_t sk[ISURUS_HYBRID_SIG_SK],
    const uint8_t mldsa_rnd[32]) {
    if (!sig || !sk || !mldsa_rnd || (!msg && mlen > 0)) return ISURUS_HYBRID_SIG_ERR_NULL;
    uint8_t stack_buf[1088];
    size_t tlen = 0;
    int heap = 0;
    uint8_t *transcript = isurus_hybrid_sig_build_transcript(
        msg, mlen, stack_buf, sizeof(stack_buf), &tlen, &heap);
    if (!transcript) return ISURUS_HYBRID_SIG_ERR_OOM;

    uint8_t pre[2] = {0, 0};
    memcpy(sig, ISURUS_HYBRID_SIG_MAGIC, ISURUS_HYBRID_SIG_HEADER);
    isurus_ed25519_sign(sig + ISURUS_HYBRID_SIG_HEADER, sk, transcript, tlen);
    int status = isurus_mldsa_native_signature_internal(
        sig + ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG,
        transcript, tlen, pre, sizeof(pre), mldsa_rnd,
        sk + ISURUS_HYBRID_SIG_ED25519_SK, 0);

    crypto_wipe(transcript, tlen);
    if (heap) free(transcript);
    if (status != 0) {
        crypto_wipe(sig, ISURUS_HYBRID_SIG_BYTES);
        return ISURUS_HYBRID_SIG_ERR_MLDSA;
    }
    return ISURUS_HYBRID_SIG_OK;
}

static inline int isurus_hybrid_sig_verify_bytes(
    const uint8_t *sig, size_t sig_len,
    const uint8_t *msg, size_t mlen,
    const uint8_t *pk, size_t pk_len) {
    if (!sig || !pk || (!msg && mlen > 0)) return ISURUS_HYBRID_SIG_ERR_NULL;
    if (sig_len != ISURUS_HYBRID_SIG_BYTES || pk_len != ISURUS_HYBRID_SIG_PK) {
        return ISURUS_HYBRID_SIG_ERR_LEN;
    }
    uint8_t hdr_diff = 0;
    for (size_t i = 0; i < ISURUS_HYBRID_SIG_HEADER; i++) {
        hdr_diff |= (uint8_t)(sig[i] ^ ISURUS_HYBRID_SIG_MAGIC[i]);
    }
    if (hdr_diff != 0) return ISURUS_HYBRID_SIG_ERR_HEADER;

    uint8_t stack_buf[1088];
    size_t tlen = 0;
    int heap = 0;
    uint8_t *transcript = isurus_hybrid_sig_build_transcript(
        msg, mlen, stack_buf, sizeof(stack_buf), &tlen, &heap);
    if (!transcript) return ISURUS_HYBRID_SIG_ERR_OOM;

    /* Evaluate BOTH verifiers (no short-circuit) and fail closed unless both pass. */
    int ed_ok = (isurus_ed25519_verify(
        sig + ISURUS_HYBRID_SIG_HEADER, pk, transcript, tlen) == 0);
    int ml_ok = (isurus_mldsa_native_verify(
        sig + ISURUS_HYBRID_SIG_HEADER + ISURUS_HYBRID_SIG_ED25519_SIG,
        transcript, tlen, NULL, 0,
        pk + ISURUS_HYBRID_SIG_ED25519_PK) == 0);

    crypto_wipe(transcript, tlen);
    if (heap) free(transcript);

    if (ed_ok & ml_ok) return ISURUS_HYBRID_SIG_OK;
    if (!ed_ok && !ml_ok) return ISURUS_HYBRID_SIG_ERR_BOTH;
    return ed_ok ? ISURUS_HYBRID_SIG_ERR_MLDSA : ISURUS_HYBRID_SIG_ERR_ED25519;
}

#endif /* ISURUS_HYBRID_SIG_CORE_H */
