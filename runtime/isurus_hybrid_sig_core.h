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

/* ---- FIPS 180-4 SHA-512 (strict ISO C99, zero external deps) ---- */

typedef struct {
    uint64_t h[8];
    uint64_t bit_len_lo;
    uint64_t bit_len_hi;
    uint8_t buf[128];
    size_t buf_len;
} isurus_sha512_ctx;

static inline uint64_t isurus_sha512_rotr(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

static inline uint64_t isurus_sha512_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |  (uint64_t)p[7];
}

static inline void isurus_sha512_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)(v);
}

static inline void isurus_sha512_compress(isurus_sha512_ctx *ctx, const uint8_t block[128]) {
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = isurus_sha512_load_be64(block + (size_t)i * 8U);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = isurus_sha512_rotr(w[i - 15], 1) ^ isurus_sha512_rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = isurus_sha512_rotr(w[i - 2], 19) ^ isurus_sha512_rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint64_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = isurus_sha512_rotr(e, 14) ^ isurus_sha512_rotr(e, 18) ^ isurus_sha512_rotr(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + K[i] + w[i];
        uint64_t S0 = isurus_sha512_rotr(a, 28) ^ isurus_sha512_rotr(a, 34) ^ isurus_sha512_rotr(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static inline void isurus_sha512_init(isurus_sha512_ctx *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL;
    ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL;
    ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL;
    ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL;
    ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->bit_len_lo = 0;
    ctx->bit_len_hi = 0;
    ctx->buf_len = 0;
}

static inline void isurus_sha512_update(isurus_sha512_ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0 || !data) return;
    uint64_t add_lo = (uint64_t)len << 3;
    uint64_t add_hi = (uint64_t)len >> 61;
    uint64_t prev_lo = ctx->bit_len_lo;
    ctx->bit_len_lo += add_lo;
    ctx->bit_len_hi += add_hi + (ctx->bit_len_lo < prev_lo ? 1ULL : 0ULL);

    while (len > 0) {
        size_t take = 128U - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 128U) {
            isurus_sha512_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
}

static inline void isurus_sha512_final(isurus_sha512_ctx *ctx, uint8_t out[64]) {
    ctx->buf[ctx->buf_len++] = 0x80;
    if (ctx->buf_len > 112U) {
        while (ctx->buf_len < 128U) ctx->buf[ctx->buf_len++] = 0;
        isurus_sha512_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    while (ctx->buf_len < 112U) ctx->buf[ctx->buf_len++] = 0;
    isurus_sha512_store_be64(ctx->buf + 112, ctx->bit_len_hi);
    isurus_sha512_store_be64(ctx->buf + 120, ctx->bit_len_lo);
    isurus_sha512_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        isurus_sha512_store_be64(out + (size_t)i * 8U, ctx->h[i]);
    }
    crypto_wipe(ctx, sizeof(*ctx));
}

static inline void isurus_sha512(uint8_t out[64], const uint8_t *data, size_t len) {
    isurus_sha512_ctx ctx;
    isurus_sha512_init(&ctx);
    isurus_sha512_update(&ctx, data, len);
    isurus_sha512_final(&ctx, out);
}

/* ---- RFC 8032 Ed25519 (using SHA-512 + Monocypher curve arithmetic) ---- */

static inline void isurus_ed25519_keypair(uint8_t pk[32], uint8_t seed_out[32],
                                        const uint8_t seed[32]) {
    uint8_t az[64];
    isurus_sha512(az, seed, 32);
    crypto_eddsa_trim_scalar(az, az);
    crypto_eddsa_scalarbase(pk, az);
    if (seed_out != seed) memcpy(seed_out, seed, 32);
    crypto_wipe(az, sizeof(az));
}

static inline void isurus_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                                     const uint8_t *msg, size_t mlen) {
    uint8_t az[64];
    uint8_t pk[32];
    uint8_t digest[64];
    uint8_t r[32];
    uint8_t k[32];
    uint8_t R[32];
    isurus_sha512_ctx ctx;

    isurus_sha512(az, seed, 32);
    crypto_eddsa_trim_scalar(az, az);
    crypto_eddsa_scalarbase(pk, az);

    isurus_sha512_init(&ctx);
    isurus_sha512_update(&ctx, az + 32, 32);
    isurus_sha512_update(&ctx, msg, mlen);
    isurus_sha512_final(&ctx, digest);
    crypto_eddsa_reduce(r, digest);
    crypto_eddsa_scalarbase(R, r);

    isurus_sha512_init(&ctx);
    isurus_sha512_update(&ctx, R, 32);
    isurus_sha512_update(&ctx, pk, 32);
    isurus_sha512_update(&ctx, msg, mlen);
    isurus_sha512_final(&ctx, digest);
    crypto_eddsa_reduce(k, digest);

    memcpy(sig, R, 32);
    crypto_eddsa_mul_add(sig + 32, k, az, r);

    crypto_wipe(az, sizeof(az));
    crypto_wipe(digest, sizeof(digest));
    crypto_wipe(r, sizeof(r));
}

static inline int isurus_ed25519_verify(const uint8_t sig[64], const uint8_t pk[32],
                                      const uint8_t *msg, size_t mlen) {
    uint8_t digest[64];
    uint8_t k[32];
    isurus_sha512_ctx ctx;
    isurus_sha512_init(&ctx);
    isurus_sha512_update(&ctx, sig, 32);
    isurus_sha512_update(&ctx, pk, 32);
    isurus_sha512_update(&ctx, msg, mlen);
    isurus_sha512_final(&ctx, digest);
    crypto_eddsa_reduce(k, digest);
    return crypto_eddsa_check_equation(sig, pk, k);
}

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
