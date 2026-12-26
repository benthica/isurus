/* Native WebAuthn / FIDO2 Passkey Assertion Verifier for Isurus.
 *
 * Strict ISO C99, header-only, zero external dependencies, co-includable
 * with runtime/isurus_rt.h and runtime/isurus_jwt_jwks.h without symbol
 * collisions (all symbols namespaced with isurus_wa_* / ISURUS_WA_*).
 *
 * Components:
 *   - Constant-time comparison & memory zeroization
 *   - Strict paddingless RFC 4648 section 5 base64url encoder/decoder
 *   - FIPS 180-4 SHA-256
 *   - FIPS 180-4 SHA-512 + RFC 8032 Ed25519 keypair/sign/verify
 *   - Minimal RFC 8949 CBOR decoder for COSE_Key maps (OKP Ed25519, EC2 P-256)
 *   - Binary authenticatorData parser (with optional attestedCredentialData)
 *   - Strict clientDataJSON parser & verifier (type, ct challenge, exact origin)
 *   - Full WebAuthn assertion verifier (RP ID hash, UP/UV, signCount, signature)
 */

#ifndef ISURUS_WEBAUTHN_H
#define ISURUS_WEBAUTHN_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Error codes ---- */

typedef enum {
    ISURUS_WA_OK                      =   0,
    ISURUS_WA_ERR_NULL                =  -1,
    ISURUS_WA_ERR_BUF_TOO_SMALL       =  -2,
    ISURUS_WA_ERR_BASE64URL           =  -3,
    ISURUS_WA_ERR_CBOR                =  -4,
    ISURUS_WA_ERR_COSE_KEY            =  -5,
    ISURUS_WA_ERR_AUTH_DATA_LEN       =  -6,
    ISURUS_WA_ERR_AUTH_DATA_AT        =  -7,
    ISURUS_WA_ERR_JSON                =  -8,
    ISURUS_WA_ERR_CLIENT_TYPE         =  -9,
    ISURUS_WA_ERR_CHALLENGE_MISMATCH  = -10,
    ISURUS_WA_ERR_ORIGIN_MISMATCH     = -11,
    ISURUS_WA_ERR_RP_ID_MISMATCH      = -12,
    ISURUS_WA_ERR_USER_NOT_PRESENT    = -13,
    ISURUS_WA_ERR_USER_NOT_VERIFIED   = -14,
    ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK = -15,
    ISURUS_WA_ERR_SIG_LEN             = -16,
    ISURUS_WA_ERR_SIG_INVALID         = -17,
    ISURUS_WA_ERR_ALG_UNSUPPORTED     = -18,
    ISURUS_WA_ERR_OOM                 = -19
} isurus_wa_err;

static inline const char *isurus_wa_strerror(int err) {
    switch (err) {
    case ISURUS_WA_OK:                      return "ok";
    case ISURUS_WA_ERR_NULL:                return "null argument";
    case ISURUS_WA_ERR_BUF_TOO_SMALL:       return "buffer too small";
    case ISURUS_WA_ERR_BASE64URL:           return "invalid base64url encoding";
    case ISURUS_WA_ERR_CBOR:                return "malformed CBOR";
    case ISURUS_WA_ERR_COSE_KEY:            return "invalid COSE_Key";
    case ISURUS_WA_ERR_AUTH_DATA_LEN:       return "authenticatorData too short";
    case ISURUS_WA_ERR_AUTH_DATA_AT:        return "malformed attested credential data";
    case ISURUS_WA_ERR_JSON:                return "malformed clientDataJSON";
    case ISURUS_WA_ERR_CLIENT_TYPE:         return "clientDataJSON type mismatch";
    case ISURUS_WA_ERR_CHALLENGE_MISMATCH:  return "challenge mismatch";
    case ISURUS_WA_ERR_ORIGIN_MISMATCH:     return "origin mismatch";
    case ISURUS_WA_ERR_RP_ID_MISMATCH:      return "rpIdHash mismatch";
    case ISURUS_WA_ERR_USER_NOT_PRESENT:    return "user presence (UP) flag not set";
    case ISURUS_WA_ERR_USER_NOT_VERIFIED:   return "user verification (UV) flag not set";
    case ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK: return "signCount rollback detected";
    case ISURUS_WA_ERR_SIG_LEN:             return "invalid signature length";
    case ISURUS_WA_ERR_SIG_INVALID:         return "invalid signature";
    case ISURUS_WA_ERR_ALG_UNSUPPORTED:     return "unsupported COSE algorithm/curve";
    case ISURUS_WA_ERR_OOM:                 return "out of memory";
    default:                                return "unknown webauthn error";
    }
}

/* ---- Authenticator data flags (WebAuthn Level 2/3) ---- */

#define ISURUS_WA_FLAG_UP 0x01u /* User Present */
#define ISURUS_WA_FLAG_UV 0x04u /* User Verified */
#define ISURUS_WA_FLAG_BE 0x08u /* Backup Eligibility */
#define ISURUS_WA_FLAG_BS 0x10u /* Backup State */
#define ISURUS_WA_FLAG_AT 0x40u /* Attested Credential Data included */
#define ISURUS_WA_FLAG_ED 0x80u /* Extension Data included */

/* ---- COSE constants (RFC 9052 / RFC 9053) ---- */

#define ISURUS_WA_KTY_OKP       1  /* Octet Key Pair */
#define ISURUS_WA_KTY_EC2       2  /* Elliptic Curve Keys w/ x- and y-coordinate pair */

#define ISURUS_WA_ALG_ES256    (-7) /* ECDSA w/ SHA-256 */
#define ISURUS_WA_ALG_EDDSA    (-8) /* EdDSA */

#define ISURUS_WA_CRV_P256      1  /* P-256 (secp256r1) */
#define ISURUS_WA_CRV_ED25519   6  /* Ed25519 */

/* ---- Constant-time helpers ---- */

static inline void isurus_wa_wipe(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n > 0u) {
        *vp++ = 0u;
        n--;
    }
}

static inline int isurus_wa_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

/* ---- Strict paddingless RFC 4648 section 5 Base64url ---- */

static inline size_t isurus_wa_base64url_encoded_len(size_t in_len) {
    size_t full = (in_len / 3u) * 4u;
    size_t rem  = in_len % 3u;
    if (rem == 1u) return full + 2u;
    if (rem == 2u) return full + 3u;
    return full;
}

static inline int isurus_wa_base64url_encode(const uint8_t *in, size_t in_len,
                                             char *out, size_t out_cap,
                                             size_t *out_len) {
    static const char B64URL[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t needed;
    size_t i = 0u;
    size_t o = 0u;

    if (!out || (!in && in_len > 0u)) return ISURUS_WA_ERR_NULL;
    needed = isurus_wa_base64url_encoded_len(in_len);
    if (out_cap < needed + 1u) return ISURUS_WA_ERR_BUF_TOO_SMALL;

    while (i + 3u <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1u] << 8) |
                      (uint32_t)in[i + 2u];
        out[o++] = B64URL[(v >> 18) & 0x3fu];
        out[o++] = B64URL[(v >> 12) & 0x3fu];
        out[o++] = B64URL[(v >>  6) & 0x3fu];
        out[o++] = B64URL[ v        & 0x3fu];
        i += 3u;
    }
    if (in_len - i == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64URL[(v >> 18) & 0x3fu];
        out[o++] = B64URL[(v >> 12) & 0x3fu];
    } else if (in_len - i == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[o++] = B64URL[(v >> 18) & 0x3fu];
        out[o++] = B64URL[(v >> 12) & 0x3fu];
        out[o++] = B64URL[(v >>  6) & 0x3fu];
    }
    out[o] = '\0';
    if (out_len) *out_len = o;
    return ISURUS_WA_OK;
}

static inline int isurus_wa_b64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static inline int isurus_wa_base64url_decode(const char *in, size_t in_len,
                                             uint8_t *out, size_t out_cap,
                                             size_t *out_len) {
    size_t rem;
    size_t needed;
    size_t i = 0u;
    size_t o = 0u;

    if (!in || (!out && in_len > 0u)) return ISURUS_WA_ERR_NULL;
    rem = in_len % 4u;
    if (rem == 1u) return ISURUS_WA_ERR_BASE64URL;

    needed = (in_len / 4u) * 3u + (rem == 2u ? 1u : (rem == 3u ? 2u : 0u));
    if (out_cap < needed) return ISURUS_WA_ERR_BUF_TOO_SMALL;

    while (i + 4u <= in_len) {
        int a = isurus_wa_b64url_val((unsigned char)in[i]);
        int b = isurus_wa_b64url_val((unsigned char)in[i + 1u]);
        int c = isurus_wa_b64url_val((unsigned char)in[i + 2u]);
        int d = isurus_wa_b64url_val((unsigned char)in[i + 3u]);
        uint32_t v;
        if (a < 0 || b < 0 || c < 0 || d < 0) return ISURUS_WA_ERR_BASE64URL;
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c <<  6) |  (uint32_t)d;
        out[o++] = (uint8_t)((v >> 16) & 0xffu);
        out[o++] = (uint8_t)((v >>  8) & 0xffu);
        out[o++] = (uint8_t)( v        & 0xffu);
        i += 4u;
    }
    if (rem == 2u) {
        int a = isurus_wa_b64url_val((unsigned char)in[i]);
        int b = isurus_wa_b64url_val((unsigned char)in[i + 1u]);
        if (a < 0 || b < 0) return ISURUS_WA_ERR_BASE64URL;
        if ((b & 0x0f) != 0) return ISURUS_WA_ERR_BASE64URL;
        out[o++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
    } else if (rem == 3u) {
        int a = isurus_wa_b64url_val((unsigned char)in[i]);
        int b = isurus_wa_b64url_val((unsigned char)in[i + 1u]);
        int c = isurus_wa_b64url_val((unsigned char)in[i + 2u]);
        if (a < 0 || b < 0 || c < 0) return ISURUS_WA_ERR_BASE64URL;
        if ((c & 0x03) != 0) return ISURUS_WA_ERR_BASE64URL;
        out[o++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
        out[o++] = (uint8_t)((((uint32_t)b & 0x0fu) << 4) | ((uint32_t)c >> 2));
    }
    if (out_len) *out_len = o;
    return ISURUS_WA_OK;
}

/* ---- FIPS 180-4 SHA-256 ---- */

typedef struct {
    uint32_t h[8];
    uint64_t bit_len;
    uint8_t buf[64];
    size_t buf_len;
} isurus_wa_sha256_ctx;

static inline uint32_t isurus_wa_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline void isurus_wa_sha256_compress(isurus_wa_sha256_ctx *ctx,
                                             const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0u; i < 16u; i++) {
        w[i] = ((uint32_t)block[i * 4u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) |
                (uint32_t)block[i * 4u + 3u];
    }
    for (i = 16u; i < 64u; i++) {
        uint32_t s0 = isurus_wa_rotr32(w[i - 15u], 7u) ^
                      isurus_wa_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = isurus_wa_rotr32(w[i - 2u], 17u) ^
                      isurus_wa_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0u; i < 64u; i++) {
        uint32_t S1 = isurus_wa_rotr32(e, 6u) ^ isurus_wa_rotr32(e, 11u) ^ isurus_wa_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = isurus_wa_rotr32(a, 2u) ^ isurus_wa_rotr32(a, 13u) ^ isurus_wa_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static inline void isurus_wa_sha256_init(isurus_wa_sha256_ctx *ctx) {
    ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
    ctx->bit_len = 0u;
    ctx->buf_len = 0u;
}

static inline void isurus_wa_sha256_update(isurus_wa_sha256_ctx *ctx,
                                           const uint8_t *data, size_t len) {
    if (!data || len == 0u) return;
    ctx->bit_len += (uint64_t)len * 8u;
    while (len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            isurus_wa_sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
}

static inline void isurus_wa_sha256_final(isurus_wa_sha256_ctx *ctx, uint8_t out[32]) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) ctx->buf[ctx->buf_len++] = 0u;
        isurus_wa_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 56u) ctx->buf[ctx->buf_len++] = 0u;
    for (i = 0u; i < 8u; i++) {
        ctx->buf[56u + i] = (uint8_t)(ctx->bit_len >> (56u - i * 8u));
    }
    isurus_wa_sha256_compress(ctx, ctx->buf);
    for (i = 0u; i < 8u; i++) {
        out[i * 4u]      = (uint8_t)(ctx->h[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(ctx->h[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(ctx->h[i] >>  8);
        out[i * 4u + 3u] = (uint8_t)(ctx->h[i]);
    }
    isurus_wa_wipe(ctx, sizeof(*ctx));
}

static inline void isurus_wa_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    isurus_wa_sha256_ctx ctx;
    isurus_wa_sha256_init(&ctx);
    isurus_wa_sha256_update(&ctx, data, len);
    isurus_wa_sha256_final(&ctx, out);
}

/* ---- FIPS 180-4 SHA-512 & RFC 8032 Ed25519 (strict C99, UBSan-clean) ---- */

typedef struct {
    uint64_t h[8];
    uint64_t bit_len_lo;
    uint64_t bit_len_hi;
    uint8_t buf[128];
    size_t buf_len;
} isurus_wa_sha512_ctx;

static inline uint64_t isurus_wa_rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint64_t isurus_wa_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
}

static inline void isurus_wa_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8); p[7] = (uint8_t)(v);
}

static inline void isurus_wa_sha512_compress(isurus_wa_sha512_ctx *ctx,
                                             const uint8_t block[128]) {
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
    uint64_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0u; i < 16u; i++) w[i] = isurus_wa_load_be64(block + i * 8u);
    for (i = 16u; i < 80u; i++) {
        uint64_t s0 = isurus_wa_rotr64(w[i - 15u], 1u) ^ isurus_wa_rotr64(w[i - 15u], 8u) ^ (w[i - 15u] >> 7u);
        uint64_t s1 = isurus_wa_rotr64(w[i - 2u], 19u) ^ isurus_wa_rotr64(w[i - 2u], 61u) ^ (w[i - 2u] >> 6u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0u; i < 80u; i++) {
        uint64_t S1 = isurus_wa_rotr64(e, 14u) ^ isurus_wa_rotr64(e, 18u) ^ isurus_wa_rotr64(e, 41u);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + K[i] + w[i];
        uint64_t S0 = isurus_wa_rotr64(a, 28u) ^ isurus_wa_rotr64(a, 34u) ^ isurus_wa_rotr64(a, 39u);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static inline void isurus_wa_sha512_init(isurus_wa_sha512_ctx *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL; ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL; ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL; ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL; ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->bit_len_lo = 0u;
    ctx->bit_len_hi = 0u;
    ctx->buf_len = 0u;
}

static inline void isurus_wa_sha512_update(isurus_wa_sha512_ctx *ctx,
                                           const uint8_t *data, size_t len) {
    uint64_t add_lo, add_hi, prev_lo;
    if (!data || len == 0u) return;
    add_lo = (uint64_t)len << 3;
    add_hi = (uint64_t)len >> 61;
    prev_lo = ctx->bit_len_lo;
    ctx->bit_len_lo += add_lo;
    ctx->bit_len_hi += add_hi + (ctx->bit_len_lo < prev_lo ? 1ULL : 0ULL);
    while (len > 0u) {
        size_t take = 128u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 128u) {
            isurus_wa_sha512_compress(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
}

static inline void isurus_wa_sha512_final(isurus_wa_sha512_ctx *ctx, uint8_t out[64]) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 112u) {
        while (ctx->buf_len < 128u) ctx->buf[ctx->buf_len++] = 0u;
        isurus_wa_sha512_compress(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 112u) ctx->buf[ctx->buf_len++] = 0u;
    isurus_wa_store_be64(ctx->buf + 112u, ctx->bit_len_hi);
    isurus_wa_store_be64(ctx->buf + 120u, ctx->bit_len_lo);
    isurus_wa_sha512_compress(ctx, ctx->buf);
    for (i = 0u; i < 8u; i++) isurus_wa_store_be64(out + i * 8u, ctx->h[i]);
    isurus_wa_wipe(ctx, sizeof(*ctx));
}

static inline void isurus_wa_sha512(uint8_t out[64], const uint8_t *data, size_t len) {
    isurus_wa_sha512_ctx ctx;
    isurus_wa_sha512_init(&ctx);
    isurus_wa_sha512_update(&ctx, data, len);
    isurus_wa_sha512_final(&ctx, out);
}

typedef int64_t isurus_wa_fe[16];

static inline int64_t isurus_wa_fdiv65536(int64_t x) {
    if (x >= 0) return x / 65536;
    return -(((-x) - 1) / 65536 + 1);
}

static inline void isurus_wa_fe_set(isurus_wa_fe o, const isurus_wa_fe a) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i];
}

static inline void isurus_wa_fe_0(isurus_wa_fe o) {
    int i;
    for (i = 0; i < 16; i++) o[i] = 0;
}

static inline void isurus_wa_fe_1(isurus_wa_fe o) {
    isurus_wa_fe_0(o);
    o[0] = 1;
}

static inline void isurus_wa_fe_car(isurus_wa_fe o) {
    int i;
    for (i = 0; i < 16; i++) {
        int64_t c;
        o[i] += 65536;
        c = isurus_wa_fdiv65536(o[i]);
        o[(i + 1) * (i < 15)] += (c - 1) + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static inline void isurus_wa_fe_sel(isurus_wa_fe p, isurus_wa_fe q, int b) {
    int i;
    uint64_t mask = (uint64_t)0 - (uint64_t)(b & 1);
    for (i = 0; i < 16; i++) {
        uint64_t t = mask & ((uint64_t)p[i] ^ (uint64_t)q[i]);
        p[i] = (int64_t)((uint64_t)p[i] ^ t);
        q[i] = (int64_t)((uint64_t)q[i] ^ t);
    }
}

static inline void isurus_wa_fe_add(isurus_wa_fe o, const isurus_wa_fe a, const isurus_wa_fe b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static inline void isurus_wa_fe_sub(isurus_wa_fe o, const isurus_wa_fe a, const isurus_wa_fe b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static inline void isurus_wa_fe_mul(isurus_wa_fe o, const isurus_wa_fe a, const isurus_wa_fe b) {
    int64_t t[31];
    int i, j;
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++) {
        for (j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    isurus_wa_fe_car(o);
    isurus_wa_fe_car(o);
}

static inline void isurus_wa_fe_sq(isurus_wa_fe o, const isurus_wa_fe a) {
    isurus_wa_fe_mul(o, a, a);
}

static inline void isurus_wa_fe_inv(isurus_wa_fe o, const isurus_wa_fe i_in) {
    isurus_wa_fe c;
    int a;
    isurus_wa_fe_set(c, i_in);
    for (a = 253; a >= 0; a--) {
        isurus_wa_fe_sq(c, c);
        if (a != 2 && a != 4) isurus_wa_fe_mul(c, c, i_in);
    }
    isurus_wa_fe_set(o, c);
}

static inline void isurus_wa_fe_pow2523(isurus_wa_fe o, const isurus_wa_fe i_in) {
    isurus_wa_fe c;
    int a;
    isurus_wa_fe_set(c, i_in);
    for (a = 250; a >= 0; a--) {
        isurus_wa_fe_sq(c, c);
        if (a != 1) isurus_wa_fe_mul(c, c, i_in);
    }
    isurus_wa_fe_set(o, c);
}

static inline void isurus_wa_fe_pack(uint8_t o[32], const isurus_wa_fe n) {
    isurus_wa_fe t, m;
    int i, j, b;
    isurus_wa_fe_set(t, n);
    isurus_wa_fe_car(t);
    isurus_wa_fe_car(t);
    isurus_wa_fe_car(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] < 0) ? 1 : 0);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] < 0) ? 1 : 0);
        b = (m[15] < 0) ? 1 : 0;
        m[14] &= 0xffff;
        isurus_wa_fe_sel(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static inline int isurus_wa_fe_neq(const isurus_wa_fe a, const isurus_wa_fe b) {
    uint8_t c[32], d[32];
    isurus_wa_fe_pack(c, a);
    isurus_wa_fe_pack(d, b);
    return !isurus_wa_ct_eq(c, d, 32u);
}

static inline int isurus_wa_fe_par(const isurus_wa_fe a) {
    uint8_t d[32];
    isurus_wa_fe_pack(d, a);
    return d[0] & 1;
}

static inline void isurus_wa_fe_unpack(isurus_wa_fe o, const uint8_t n[32]) {
    int i;
    for (i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] * 256);
    }
    o[15] &= 0x7fff;
}

static inline void isurus_wa_ed_add(isurus_wa_fe p[4], const isurus_wa_fe q[4]) {
    static const isurus_wa_fe D2 = {
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
    };
    isurus_wa_fe a, b, c, d, t, e, f, g, h;
    isurus_wa_fe_sub(a, p[1], p[0]);
    isurus_wa_fe_sub(t, q[1], q[0]);
    isurus_wa_fe_mul(a, a, t);
    isurus_wa_fe_add(b, p[0], p[1]);
    isurus_wa_fe_add(t, q[0], q[1]);
    isurus_wa_fe_mul(b, b, t);
    isurus_wa_fe_mul(c, p[3], q[3]);
    isurus_wa_fe_mul(c, c, D2);
    isurus_wa_fe_mul(d, p[2], q[2]);
    isurus_wa_fe_add(d, d, d);
    isurus_wa_fe_sub(e, b, a);
    isurus_wa_fe_sub(f, d, c);
    isurus_wa_fe_add(g, d, c);
    isurus_wa_fe_add(h, b, a);
    isurus_wa_fe_mul(p[0], e, f);
    isurus_wa_fe_mul(p[1], h, g);
    isurus_wa_fe_mul(p[2], g, f);
    isurus_wa_fe_mul(p[3], e, h);
}

static inline void isurus_wa_ed_cswap(isurus_wa_fe p[4], isurus_wa_fe q[4], int b) {
    int i;
    for (i = 0; i < 4; i++) isurus_wa_fe_sel(p[i], q[i], b);
}

static inline void isurus_wa_ed_pack(uint8_t r[32], isurus_wa_fe p[4]) {
    isurus_wa_fe tx, ty, zi;
    isurus_wa_fe_inv(zi, p[2]);
    isurus_wa_fe_mul(tx, p[0], zi);
    isurus_wa_fe_mul(ty, p[1], zi);
    isurus_wa_fe_pack(r, ty);
    r[31] ^= (uint8_t)(isurus_wa_fe_par(tx) << 7);
}

static inline void isurus_wa_ed_scalarmult(isurus_wa_fe p[4], isurus_wa_fe q[4],
                                           const uint8_t s[32]) {
    int i;
    isurus_wa_fe_0(p[0]);
    isurus_wa_fe_1(p[1]);
    isurus_wa_fe_1(p[2]);
    isurus_wa_fe_0(p[3]);
    for (i = 255; i >= 0; i--) {
        int b = (s[i / 8] >> (i & 7)) & 1;
        isurus_wa_ed_cswap(p, q, b);
        isurus_wa_ed_add(q, p);
        isurus_wa_ed_add(p, p);
        isurus_wa_ed_cswap(p, q, b);
    }
}

static inline void isurus_wa_ed_scalarbase(isurus_wa_fe p[4], const uint8_t s[32]) {
    static const isurus_wa_fe X = {
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
    };
    static const isurus_wa_fe Y = {
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
    };
    isurus_wa_fe q[4];
    isurus_wa_fe_set(q[0], X);
    isurus_wa_fe_set(q[1], Y);
    isurus_wa_fe_1(q[2]);
    isurus_wa_fe_mul(q[3], X, Y);
    isurus_wa_ed_scalarmult(p, q, s);
}

static inline void isurus_wa_ed_modL(uint8_t r[32], int64_t x[64]) {
    static const uint64_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0x10
    };
    int64_t carry, i, j;
    for (i = 63; i >= 32; i--) {
        carry = 0;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (int64_t)L[j - (i - 32)];
            carry = isurus_wa_fdiv65536((x[j] + 128) * 256);
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * (int64_t)L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += isurus_wa_fdiv65536(x[i] * 256);
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static inline void isurus_wa_ed_reduce(uint8_t r[64]) {
    int64_t x[64];
    int i;
    for (i = 0; i < 64; i++) x[i] = (int64_t)r[i];
    for (i = 0; i < 64; i++) r[i] = 0;
    isurus_wa_ed_modL(r, x);
}

static inline int isurus_wa_ed_scalar_lt_L(const uint8_t s[32]) {
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0x10
    };
    int i;
    for (i = 31; i >= 0; i--) {
        if (s[i] < L[i]) return 1;
        if (s[i] > L[i]) return 0;
    }
    return 0;
}

static inline int isurus_wa_ed_unpackneg(isurus_wa_fe r[4], const uint8_t p[32]) {
    static const isurus_wa_fe D = {
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
    };
    static const isurus_wa_fe I = {
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
    };
    isurus_wa_fe t, chk, num, den, den2, den4, den6;
    isurus_wa_fe_1(r[2]);
    isurus_wa_fe_unpack(r[1], p);
    isurus_wa_fe_sq(num, r[1]);
    isurus_wa_fe_mul(den, num, D);
    isurus_wa_fe_sub(num, num, r[2]);
    isurus_wa_fe_add(den, r[2], den);

    isurus_wa_fe_sq(den2, den);
    isurus_wa_fe_sq(den4, den2);
    isurus_wa_fe_mul(den6, den4, den2);
    isurus_wa_fe_mul(t, den6, num);
    isurus_wa_fe_mul(t, t, den);

    isurus_wa_fe_pow2523(t, t);
    isurus_wa_fe_mul(t, t, num);
    isurus_wa_fe_mul(t, t, den);
    isurus_wa_fe_mul(t, t, den);
    isurus_wa_fe_mul(r[0], t, den);

    isurus_wa_fe_sq(chk, r[0]);
    isurus_wa_fe_mul(chk, chk, den);
    if (isurus_wa_fe_neq(chk, num)) isurus_wa_fe_mul(r[0], r[0], I);

    isurus_wa_fe_sq(chk, r[0]);
    isurus_wa_fe_mul(chk, chk, den);
    if (isurus_wa_fe_neq(chk, num)) return -1;

    if (isurus_wa_fe_par(r[0]) == ((p[31] >> 7) & 1)) {
        isurus_wa_fe zero;
        isurus_wa_fe_0(zero);
        isurus_wa_fe_sub(r[0], zero, r[0]);
    }
    isurus_wa_fe_mul(r[3], r[0], r[1]);
    return 0;
}

static inline void isurus_wa_ed25519_keypair(uint8_t pk[32], uint8_t seed_out[32],
                                             const uint8_t seed[32]) {
    uint8_t az[64];
    isurus_wa_fe p[4];
    isurus_wa_sha512(az, seed, 32u);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;
    isurus_wa_ed_scalarbase(p, az);
    isurus_wa_ed_pack(pk, p);
    if (seed_out && seed_out != seed) memcpy(seed_out, seed, 32u);
    isurus_wa_wipe(az, sizeof(az));
}

static inline void isurus_wa_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                                          const uint8_t *msg, size_t mlen) {
    uint8_t az[64];
    uint8_t pk[32];
    uint8_t r[64];
    uint8_t hram[64];
    int64_t x[64];
    isurus_wa_fe p[4];
    isurus_wa_sha512_ctx ctx;
    size_t i, j;

    isurus_wa_sha512(az, seed, 32u);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    isurus_wa_ed_scalarbase(p, az);
    isurus_wa_ed_pack(pk, p);

    isurus_wa_sha512_init(&ctx);
    isurus_wa_sha512_update(&ctx, az + 32u, 32u);
    isurus_wa_sha512_update(&ctx, msg, mlen);
    isurus_wa_sha512_final(&ctx, r);
    isurus_wa_ed_reduce(r);

    isurus_wa_ed_scalarbase(p, r);
    isurus_wa_ed_pack(sig, p);

    isurus_wa_sha512_init(&ctx);
    isurus_wa_sha512_update(&ctx, sig, 32u);
    isurus_wa_sha512_update(&ctx, pk, 32u);
    isurus_wa_sha512_update(&ctx, msg, mlen);
    isurus_wa_sha512_final(&ctx, hram);
    isurus_wa_ed_reduce(hram);

    for (i = 0u; i < 64u; i++) x[i] = 0;
    for (i = 0u; i < 32u; i++) x[i] = (int64_t)r[i];
    for (i = 0u; i < 32u; i++) {
        for (j = 0u; j < 32u; j++) {
            x[i + j] += (int64_t)hram[i] * (int64_t)az[j];
        }
    }
    isurus_wa_ed_modL(sig + 32u, x);

    isurus_wa_wipe(az, sizeof(az));
    isurus_wa_wipe(r, sizeof(r));
    isurus_wa_wipe(x, sizeof(x));
}

static inline int isurus_wa_ed25519_verify(const uint8_t sig[64], const uint8_t pk[32],
                                           const uint8_t *msg, size_t mlen) {
    uint8_t t[32];
    uint8_t h[64];
    isurus_wa_fe p[4], q[4];
    isurus_wa_sha512_ctx ctx;

    if (!isurus_wa_ed_scalar_lt_L(sig + 32u)) return -1;
    if (isurus_wa_ed_unpackneg(q, pk) != 0) return -1;

    isurus_wa_sha512_init(&ctx);
    isurus_wa_sha512_update(&ctx, sig, 32u);
    isurus_wa_sha512_update(&ctx, pk, 32u);
    isurus_wa_sha512_update(&ctx, msg, mlen);
    isurus_wa_sha512_final(&ctx, h);
    isurus_wa_ed_reduce(h);

    isurus_wa_ed_scalarmult(p, q, h);
    isurus_wa_ed_scalarbase(q, sig + 32u);
    isurus_wa_ed_add(p, q);
    isurus_wa_ed_pack(t, p);

    return isurus_wa_ct_eq(t, sig, 32u) ? 0 : -1;
}

/* ---- Minimal RFC 8949 CBOR Decoder & COSE_Key ---- */

typedef struct {
    int kty;          /* ISURUS_WA_KTY_OKP (1) or ISURUS_WA_KTY_EC2 (2) */
    int alg;          /* ISURUS_WA_ALG_EDDSA (-8) or ISURUS_WA_ALG_ES256 (-7) */
    int crv;          /* ISURUS_WA_CRV_ED25519 (6) or ISURUS_WA_CRV_P256 (1) */
    uint8_t x[32];    /* Ed25519 pubkey or P-256 X coordinate */
    uint8_t y[32];    /* P-256 Y coordinate */
    int has_x;
    int has_y;
} isurus_wa_cose_key;

static inline int isurus_wa_cbor_read_arg(const uint8_t *buf, size_t len, size_t *pos,
                                          uint8_t add_info, uint64_t *val) {
    size_t i;
    uint64_t v = 0u;
    if (add_info < 24u) {
        *val = (uint64_t)add_info;
        return ISURUS_WA_OK;
    }
    if (add_info == 24u) {
        if (*pos + 1u > len) return ISURUS_WA_ERR_CBOR;
        *val = (uint64_t)buf[(*pos)++];
        return ISURUS_WA_OK;
    }
    if (add_info == 25u) {
        if (*pos + 2u > len) return ISURUS_WA_ERR_CBOR;
        v = ((uint64_t)buf[*pos] << 8) | (uint64_t)buf[*pos + 1u];
        *pos += 2u;
        *val = v;
        return ISURUS_WA_OK;
    }
    if (add_info == 26u) {
        if (*pos + 4u > len) return ISURUS_WA_ERR_CBOR;
        for (i = 0u; i < 4u; i++) v = (v << 8) | (uint64_t)buf[*pos + i];
        *pos += 4u;
        *val = v;
        return ISURUS_WA_OK;
    }
    if (add_info == 27u) {
        if (*pos + 8u > len) return ISURUS_WA_ERR_CBOR;
        for (i = 0u; i < 8u; i++) v = (v << 8) | (uint64_t)buf[*pos + i];
        *pos += 8u;
        *val = v;
        return ISURUS_WA_OK;
    }
    /* Reject indefinite-length (31) and reserved (28..30). */
    return ISURUS_WA_ERR_CBOR;
}

static inline int isurus_wa_cbor_read_int(const uint8_t *buf, size_t len, size_t *pos,
                                          int64_t *out) {
    uint8_t ib, major, ai;
    uint64_t arg = 0u;
    int rc;
    if (*pos >= len) return ISURUS_WA_ERR_CBOR;
    ib = buf[(*pos)++];
    major = (uint8_t)(ib >> 5);
    ai = (uint8_t)(ib & 0x1fu);
    rc = isurus_wa_cbor_read_arg(buf, len, pos, ai, &arg);
    if (rc != ISURUS_WA_OK) return rc;
    if (major == 0u) {
        if (arg > (uint64_t)INT64_MAX) return ISURUS_WA_ERR_CBOR;
        *out = (int64_t)arg;
        return ISURUS_WA_OK;
    }
    if (major == 1u) {
        if (arg > (uint64_t)INT64_MAX) return ISURUS_WA_ERR_CBOR;
        *out = -1 - (int64_t)arg;
        return ISURUS_WA_OK;
    }
    return ISURUS_WA_ERR_CBOR;
}

static inline int isurus_wa_cbor_read_bstr(const uint8_t *buf, size_t len, size_t *pos,
                                           const uint8_t **out_ptr, size_t *out_len) {
    uint8_t ib, major, ai;
    uint64_t arg = 0u;
    int rc;
    if (*pos >= len) return ISURUS_WA_ERR_CBOR;
    ib = buf[(*pos)++];
    major = (uint8_t)(ib >> 5);
    ai = (uint8_t)(ib & 0x1fu);
    if (major != 2u) return ISURUS_WA_ERR_CBOR;
    rc = isurus_wa_cbor_read_arg(buf, len, pos, ai, &arg);
    if (rc != ISURUS_WA_OK) return rc;
    if (arg > (uint64_t)(len - *pos)) return ISURUS_WA_ERR_CBOR;
    *out_ptr = buf + *pos;
    *out_len = (size_t)arg;
    *pos += (size_t)arg;
    return ISURUS_WA_OK;
}

static inline int isurus_wa_cbor_skip(const uint8_t *buf, size_t len, size_t *pos, int depth) {
    uint8_t ib, major, ai;
    uint64_t arg = 0u;
    uint64_t i;
    int rc;
    if (depth > 8) return ISURUS_WA_ERR_CBOR;
    if (*pos >= len) return ISURUS_WA_ERR_CBOR;
    ib = buf[(*pos)++];
    major = (uint8_t)(ib >> 5);
    ai = (uint8_t)(ib & 0x1fu);
    if (major == 7u) {
        if (ai < 24u) return ISURUS_WA_OK;
        if (ai == 24u) { if (*pos + 1u > len) return ISURUS_WA_ERR_CBOR; (*pos) += 1u; return ISURUS_WA_OK; }
        if (ai == 25u) { if (*pos + 2u > len) return ISURUS_WA_ERR_CBOR; (*pos) += 2u; return ISURUS_WA_OK; }
        if (ai == 26u) { if (*pos + 4u > len) return ISURUS_WA_ERR_CBOR; (*pos) += 4u; return ISURUS_WA_OK; }
        if (ai == 27u) { if (*pos + 8u > len) return ISURUS_WA_ERR_CBOR; (*pos) += 8u; return ISURUS_WA_OK; }
        return ISURUS_WA_ERR_CBOR;
    }
    rc = isurus_wa_cbor_read_arg(buf, len, pos, ai, &arg);
    if (rc != ISURUS_WA_OK) return rc;
    switch (major) {
    case 0u:
    case 1u:
        return ISURUS_WA_OK;
    case 2u:
    case 3u:
        if (arg > (uint64_t)(len - *pos)) return ISURUS_WA_ERR_CBOR;
        *pos += (size_t)arg;
        return ISURUS_WA_OK;
    case 4u:
        for (i = 0u; i < arg; i++) {
            rc = isurus_wa_cbor_skip(buf, len, pos, depth + 1);
            if (rc != ISURUS_WA_OK) return rc;
        }
        return ISURUS_WA_OK;
    case 5u:
        for (i = 0u; i < arg; i++) {
            rc = isurus_wa_cbor_skip(buf, len, pos, depth + 1);
            if (rc != ISURUS_WA_OK) return rc;
            rc = isurus_wa_cbor_skip(buf, len, pos, depth + 1);
            if (rc != ISURUS_WA_OK) return rc;
        }
        return ISURUS_WA_OK;
    case 6u:
        return isurus_wa_cbor_skip(buf, len, pos, depth + 1);
    default:
        return ISURUS_WA_ERR_CBOR;
    }
}

/* Parse a COSE_Key CBOR map starting at buf[0..len].
 * If consumed != NULL, sets *consumed to the number of bytes read.
 */
static inline int isurus_wa_parse_cose_key(const uint8_t *buf, size_t len,
                                           isurus_wa_cose_key *out,
                                           size_t *consumed) {
    size_t pos = 0u;
    uint8_t ib, major, ai;
    uint64_t count = 0u;
    uint64_t i;
    int rc;
    int has_kty = 0, has_alg = 0, has_crv = 0;

    if (!buf || !out) return ISURUS_WA_ERR_NULL;
    if (len == 0u) return ISURUS_WA_ERR_CBOR;
    memset(out, 0, sizeof(*out));

    ib = buf[pos++];
    major = (uint8_t)(ib >> 5);
    ai = (uint8_t)(ib & 0x1fu);
    if (major != 5u) return ISURUS_WA_ERR_COSE_KEY;
    rc = isurus_wa_cbor_read_arg(buf, len, &pos, ai, &count);
    if (rc != ISURUS_WA_OK) return rc;
    if (count > 32u) return ISURUS_WA_ERR_COSE_KEY;

    for (i = 0u; i < count; i++) {
        int64_t label = 0;
        rc = isurus_wa_cbor_read_int(buf, len, &pos, &label);
        if (rc != ISURUS_WA_OK) return rc;

        if (label == 1) { /* kty */
            int64_t v = 0;
            if (has_kty) return ISURUS_WA_ERR_COSE_KEY;
            rc = isurus_wa_cbor_read_int(buf, len, &pos, &v);
            if (rc != ISURUS_WA_OK) return rc;
            if (v != ISURUS_WA_KTY_OKP && v != ISURUS_WA_KTY_EC2) return ISURUS_WA_ERR_ALG_UNSUPPORTED;
            out->kty = (int)v;
            has_kty = 1;
        } else if (label == 3) { /* alg */
            int64_t v = 0;
            if (has_alg) return ISURUS_WA_ERR_COSE_KEY;
            rc = isurus_wa_cbor_read_int(buf, len, &pos, &v);
            if (rc != ISURUS_WA_OK) return rc;
            if (v != ISURUS_WA_ALG_EDDSA && v != ISURUS_WA_ALG_ES256) return ISURUS_WA_ERR_ALG_UNSUPPORTED;
            out->alg = (int)v;
            has_alg = 1;
        } else if (label == -1) { /* crv */
            int64_t v = 0;
            if (has_crv) return ISURUS_WA_ERR_COSE_KEY;
            rc = isurus_wa_cbor_read_int(buf, len, &pos, &v);
            if (rc != ISURUS_WA_OK) return rc;
            if (v != ISURUS_WA_CRV_ED25519 && v != ISURUS_WA_CRV_P256) return ISURUS_WA_ERR_ALG_UNSUPPORTED;
            out->crv = (int)v;
            has_crv = 1;
        } else if (label == -2) { /* x */
            const uint8_t *bp = NULL;
            size_t bl = 0u;
            if (out->has_x) return ISURUS_WA_ERR_COSE_KEY;
            rc = isurus_wa_cbor_read_bstr(buf, len, &pos, &bp, &bl);
            if (rc != ISURUS_WA_OK) return rc;
            if (bl != 32u) return ISURUS_WA_ERR_COSE_KEY;
            memcpy(out->x, bp, 32u);
            out->has_x = 1;
        } else if (label == -3) { /* y */
            const uint8_t *bp = NULL;
            size_t bl = 0u;
            if (out->has_y) return ISURUS_WA_ERR_COSE_KEY;
            rc = isurus_wa_cbor_read_bstr(buf, len, &pos, &bp, &bl);
            if (rc != ISURUS_WA_OK) return rc;
            if (bl != 32u) return ISURUS_WA_ERR_COSE_KEY;
            memcpy(out->y, bp, 32u);
            out->has_y = 1;
        } else {
            rc = isurus_wa_cbor_skip(buf, len, &pos, 0);
            if (rc != ISURUS_WA_OK) return rc;
        }
    }

    if (!has_kty || !has_alg || !has_crv || !out->has_x) {
        return ISURUS_WA_ERR_COSE_KEY;
    }
    if (out->kty == ISURUS_WA_KTY_OKP) {
        if (out->alg != ISURUS_WA_ALG_EDDSA || out->crv != ISURUS_WA_CRV_ED25519 || out->has_y) {
            return ISURUS_WA_ERR_COSE_KEY;
        }
    } else if (out->kty == ISURUS_WA_KTY_EC2) {
        if (out->alg != ISURUS_WA_ALG_ES256 || out->crv != ISURUS_WA_CRV_P256 || !out->has_y) {
            return ISURUS_WA_ERR_COSE_KEY;
        }
    } else {
        return ISURUS_WA_ERR_ALG_UNSUPPORTED;
    }

    if (consumed) *consumed = pos;
    return ISURUS_WA_OK;
}

/* ---- Binary authenticatorData Parser ---- */

typedef struct {
    uint8_t rp_id_hash[32];
    uint8_t flags;
    uint32_t sign_count;
    int has_attested_cred;
    uint8_t aaguid[16];
    const uint8_t *credential_id;
    size_t credential_id_len;
    isurus_wa_cose_key credential_public_key;
    int has_extensions;
    const uint8_t *extensions;
    size_t extensions_len;
} isurus_wa_auth_data;

static inline int isurus_wa_parse_auth_data(const uint8_t *buf, size_t len,
                                            isurus_wa_auth_data *out) {
    size_t pos = 37u;
    if (!buf || !out) return ISURUS_WA_ERR_NULL;
    if (len < 37u) return ISURUS_WA_ERR_AUTH_DATA_LEN;
    memset(out, 0, sizeof(*out));

    memcpy(out->rp_id_hash, buf, 32u);
    out->flags = buf[32u];
    out->sign_count = ((uint32_t)buf[33u] << 24) |
                      ((uint32_t)buf[34u] << 16) |
                      ((uint32_t)buf[35u] <<  8) |
                       (uint32_t)buf[36u];

    if ((out->flags & ISURUS_WA_FLAG_AT) != 0u) {
        uint16_t cred_len;
        size_t cose_consumed = 0u;
        int rc;
        if (pos + 18u > len) return ISURUS_WA_ERR_AUTH_DATA_AT;
        memcpy(out->aaguid, buf + pos, 16u);
        pos += 16u;
        cred_len = (uint16_t)(((uint16_t)buf[pos] << 8) | (uint16_t)buf[pos + 1u]);
        pos += 2u;
        if (pos + (size_t)cred_len > len) return ISURUS_WA_ERR_AUTH_DATA_AT;
        out->credential_id = buf + pos;
        out->credential_id_len = (size_t)cred_len;
        pos += (size_t)cred_len;
        rc = isurus_wa_parse_cose_key(buf + pos, len - pos,
                                      &out->credential_public_key, &cose_consumed);
        if (rc != ISURUS_WA_OK) return rc;
        pos += cose_consumed;
        out->has_attested_cred = 1;
    }

    if ((out->flags & ISURUS_WA_FLAG_ED) != 0u && pos < len) {
        out->has_extensions = 1;
        out->extensions = buf + pos;
        out->extensions_len = len - pos;
    }
    return ISURUS_WA_OK;
}

/* ---- Minimal strict clientDataJSON Parser & Verifier ---- */

#define ISURUS_WA_MAX_TYPE_LEN      32u
#define ISURUS_WA_MAX_CHALLENGE_LEN 256u
#define ISURUS_WA_MAX_ORIGIN_LEN    256u

typedef struct {
    char type[ISURUS_WA_MAX_TYPE_LEN + 1u];
    char challenge[ISURUS_WA_MAX_CHALLENGE_LEN + 1u];
    char origin[ISURUS_WA_MAX_ORIGIN_LEN + 1u];
    int has_type;
    int has_challenge;
    int has_origin;
    int cross_origin;
    int has_cross_origin;
} isurus_wa_client_data;

static inline int isurus_wa_is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline void isurus_wa_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && isurus_wa_is_ws((unsigned char)s[*pos])) (*pos)++;
}

static inline int isurus_wa_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static inline int isurus_wa_parse_json_string(const char *s, size_t len, size_t *pos,
                                              char *out, size_t out_cap, size_t *out_len) {
    size_t n = 0u;
    if (*pos >= len || s[*pos] != '"') return ISURUS_WA_ERR_JSON;
    (*pos)++;
    while (*pos < len) {
        unsigned char c = (unsigned char)s[*pos];
        (*pos)++;
        if (c == '"') {
            if (out && out_cap > 0u) {
                if (n >= out_cap) return ISURUS_WA_ERR_JSON;
                out[n] = '\0';
            }
            if (out_len) *out_len = n;
            return ISURUS_WA_OK;
        }
        if (c < 0x20u) return ISURUS_WA_ERR_JSON;
        if (c == '\\') {
            unsigned char esc;
            if (*pos >= len) return ISURUS_WA_ERR_JSON;
            esc = (unsigned char)s[*pos];
            (*pos)++;
            switch (esc) {
            case '"':  c = '"';  break;
            case '\\': c = '\\'; break;
            case '/':  c = '/';  break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            case 'u': {
                int h0, h1, h2, h3;
                uint32_t cp;
                if (*pos + 4u > len) return ISURUS_WA_ERR_JSON;
                h0 = isurus_wa_hex_val((unsigned char)s[*pos]);
                h1 = isurus_wa_hex_val((unsigned char)s[*pos + 1u]);
                h2 = isurus_wa_hex_val((unsigned char)s[*pos + 2u]);
                h3 = isurus_wa_hex_val((unsigned char)s[*pos + 3u]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return ISURUS_WA_ERR_JSON;
                *pos += 4u;
                cp = ((uint32_t)h0 << 12) | ((uint32_t)h1 << 8) | ((uint32_t)h2 << 4) | (uint32_t)h3;
                if (cp >= 0x80u) return ISURUS_WA_ERR_JSON;
                c = (unsigned char)cp;
                break;
            }
            default:
                return ISURUS_WA_ERR_JSON;
            }
        }
        if (out && out_cap > 0u) {
            if (n + 1u >= out_cap) return ISURUS_WA_ERR_JSON;
            out[n] = (char)c;
        }
        n++;
    }
    return ISURUS_WA_ERR_JSON;
}

static inline int isurus_wa_skip_json_value(const char *s, size_t len, size_t *pos, int depth) {
    char c;
    if (depth > 16) return ISURUS_WA_ERR_JSON;
    isurus_wa_skip_ws(s, len, pos);
    if (*pos >= len) return ISURUS_WA_ERR_JSON;
    c = s[*pos];
    if (c == '"') {
        return isurus_wa_parse_json_string(s, len, pos, NULL, 0u, NULL);
    }
    if (c == '{') {
        int first = 1;
        (*pos)++;
        for (;;) {
            isurus_wa_skip_ws(s, len, pos);
            if (*pos >= len) return ISURUS_WA_ERR_JSON;
            if (s[*pos] == '}') { (*pos)++; return ISURUS_WA_OK; }
            if (!first) {
                if (s[*pos] != ',') return ISURUS_WA_ERR_JSON;
                (*pos)++;
                isurus_wa_skip_ws(s, len, pos);
            }
            first = 0;
            if (isurus_wa_parse_json_string(s, len, pos, NULL, 0u, NULL) != ISURUS_WA_OK)
                return ISURUS_WA_ERR_JSON;
            isurus_wa_skip_ws(s, len, pos);
            if (*pos >= len || s[*pos] != ':') return ISURUS_WA_ERR_JSON;
            (*pos)++;
            if (isurus_wa_skip_json_value(s, len, pos, depth + 1) != ISURUS_WA_OK)
                return ISURUS_WA_ERR_JSON;
        }
    }
    if (c == '[') {
        int first = 1;
        (*pos)++;
        for (;;) {
            isurus_wa_skip_ws(s, len, pos);
            if (*pos >= len) return ISURUS_WA_ERR_JSON;
            if (s[*pos] == ']') { (*pos)++; return ISURUS_WA_OK; }
            if (!first) {
                if (s[*pos] != ',') return ISURUS_WA_ERR_JSON;
                (*pos)++;
            }
            first = 0;
            if (isurus_wa_skip_json_value(s, len, pos, depth + 1) != ISURUS_WA_OK)
                return ISURUS_WA_ERR_JSON;
        }
    }
    if (len - *pos >= 4u && memcmp(s + *pos, "true", 4u) == 0)  { *pos += 4u; return ISURUS_WA_OK; }
    if (len - *pos >= 5u && memcmp(s + *pos, "false", 5u) == 0) { *pos += 5u; return ISURUS_WA_OK; }
    if (len - *pos >= 4u && memcmp(s + *pos, "null", 4u) == 0)  { *pos += 4u; return ISURUS_WA_OK; }
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (s[*pos] == '-') (*pos)++;
        if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return ISURUS_WA_ERR_JSON;
        while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        if (*pos < len && s[*pos] == '.') {
            (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return ISURUS_WA_ERR_JSON;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        if (*pos < len && (s[*pos] == 'e' || s[*pos] == 'E')) {
            (*pos)++;
            if (*pos < len && (s[*pos] == '+' || s[*pos] == '-')) (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return ISURUS_WA_ERR_JSON;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        return ISURUS_WA_OK;
    }
    return ISURUS_WA_ERR_JSON;
}

static inline int isurus_wa_parse_client_data(const char *json, size_t json_len,
                                              isurus_wa_client_data *out) {
    size_t pos = 0u;
    int first = 1;
    if (!json || !out) return ISURUS_WA_ERR_NULL;
    memset(out, 0, sizeof(*out));

    isurus_wa_skip_ws(json, json_len, &pos);
    if (pos >= json_len || json[pos] != '{') return ISURUS_WA_ERR_JSON;
    pos++;

    for (;;) {
        char key[32];
        size_t klen = 0u;
        int rc;
        isurus_wa_skip_ws(json, json_len, &pos);
        if (pos >= json_len) return ISURUS_WA_ERR_JSON;
        if (json[pos] == '}') { pos++; break; }
        if (!first) {
            if (json[pos] != ',') return ISURUS_WA_ERR_JSON;
            pos++;
            isurus_wa_skip_ws(json, json_len, &pos);
        }
        first = 0;

        rc = isurus_wa_parse_json_string(json, json_len, &pos, key, sizeof(key), &klen);
        if (rc != ISURUS_WA_OK) return rc;
        isurus_wa_skip_ws(json, json_len, &pos);
        if (pos >= json_len || json[pos] != ':') return ISURUS_WA_ERR_JSON;
        pos++;
        isurus_wa_skip_ws(json, json_len, &pos);

        if (klen == 4u && strcmp(key, "type") == 0) {
            if (out->has_type) return ISURUS_WA_ERR_JSON;
            rc = isurus_wa_parse_json_string(json, json_len, &pos,
                                             out->type, sizeof(out->type), NULL);
            if (rc != ISURUS_WA_OK) return rc;
            out->has_type = 1;
        } else if (klen == 9u && strcmp(key, "challenge") == 0) {
            if (out->has_challenge) return ISURUS_WA_ERR_JSON;
            rc = isurus_wa_parse_json_string(json, json_len, &pos,
                                             out->challenge, sizeof(out->challenge), NULL);
            if (rc != ISURUS_WA_OK) return rc;
            out->has_challenge = 1;
        } else if (klen == 6u && strcmp(key, "origin") == 0) {
            if (out->has_origin) return ISURUS_WA_ERR_JSON;
            rc = isurus_wa_parse_json_string(json, json_len, &pos,
                                             out->origin, sizeof(out->origin), NULL);
            if (rc != ISURUS_WA_OK) return rc;
            out->has_origin = 1;
        } else if (klen == 11u && strcmp(key, "crossOrigin") == 0) {
            if (json_len - pos >= 4u && memcmp(json + pos, "true", 4u) == 0) {
                out->cross_origin = 1;
                out->has_cross_origin = 1;
                pos += 4u;
            } else if (json_len - pos >= 5u && memcmp(json + pos, "false", 5u) == 0) {
                out->cross_origin = 0;
                out->has_cross_origin = 1;
                pos += 5u;
            } else {
                return ISURUS_WA_ERR_JSON;
            }
        } else {
            rc = isurus_wa_skip_json_value(json, json_len, &pos, 0);
            if (rc != ISURUS_WA_OK) return rc;
        }
    }

    isurus_wa_skip_ws(json, json_len, &pos);
    if (pos != json_len) return ISURUS_WA_ERR_JSON;
    if (!out->has_type || !out->has_challenge || !out->has_origin) {
        return ISURUS_WA_ERR_JSON;
    }
    return ISURUS_WA_OK;
}

static inline int isurus_wa_verify_client_data(const char *json, size_t json_len,
                                               const char *expected_type,
                                               const uint8_t *expected_challenge,
                                               size_t expected_challenge_len,
                                               const char *expected_origin,
                                               isurus_wa_client_data *out) {
    isurus_wa_client_data parsed;
    char exp_b64[ISURUS_WA_MAX_CHALLENGE_LEN + 1u];
    size_t exp_b64_len = 0u;
    size_t got_b64_len;
    int rc;

    if (!json || !expected_type || !expected_origin ||
        (!expected_challenge && expected_challenge_len > 0u)) {
        return ISURUS_WA_ERR_NULL;
    }

    rc = isurus_wa_parse_client_data(json, json_len, &parsed);
    if (rc != ISURUS_WA_OK) return rc;

    if (strcmp(parsed.type, expected_type) != 0) {
        return ISURUS_WA_ERR_CLIENT_TYPE;
    }

    rc = isurus_wa_base64url_encode(expected_challenge, expected_challenge_len,
                                    exp_b64, sizeof(exp_b64), &exp_b64_len);
    if (rc != ISURUS_WA_OK) return rc;

    got_b64_len = strlen(parsed.challenge);
    if (got_b64_len != exp_b64_len ||
        !isurus_wa_ct_eq((const uint8_t *)parsed.challenge,
                         (const uint8_t *)exp_b64, exp_b64_len)) {
        return ISURUS_WA_ERR_CHALLENGE_MISMATCH;
    }

    if (strcmp(parsed.origin, expected_origin) != 0) {
        return ISURUS_WA_ERR_ORIGIN_MISMATCH;
    }

    if (out) *out = parsed;
    return ISURUS_WA_OK;
}

/* ---- Full WebAuthn Assertion Verifier ---- */

typedef int (*isurus_wa_sig_verify_fn)(const isurus_wa_cose_key *key,
                                       const uint8_t *msg, size_t msg_len,
                                       const uint8_t *sig, size_t sig_len,
                                       void *ctx);

typedef struct {
    const char *rp_id;
    const char *expected_origin;
    const uint8_t *expected_challenge;
    size_t expected_challenge_len;
    const uint8_t *authenticator_data;
    size_t authenticator_data_len;
    const char *client_data_json;
    size_t client_data_json_len;
    const uint8_t *signature;
    size_t signature_len;
    const isurus_wa_cose_key *cose_key;
    uint32_t stored_sign_count;
    int require_uv;
    isurus_wa_sig_verify_fn custom_verify;
    void *custom_verify_ctx;
} isurus_wa_assertion_req;

static inline int isurus_wa_verify_assertion(const isurus_wa_assertion_req *req,
                                             isurus_wa_auth_data *out_auth_data) {
    isurus_wa_auth_data auth;
    uint8_t rp_hash[32];
    uint8_t client_hash[32];
    uint8_t stack_buf[512];
    uint8_t *signed_data = stack_buf;
    size_t signed_len;
    int heap_alloc = 0;
    int rc;

    if (!req || !req->rp_id || !req->expected_origin ||
        !req->authenticator_data || !req->client_data_json ||
        !req->signature || !req->cose_key ||
        (!req->expected_challenge && req->expected_challenge_len > 0u)) {
        return ISURUS_WA_ERR_NULL;
    }

    /* 1. Parse binary authenticatorData. */
    rc = isurus_wa_parse_auth_data(req->authenticator_data, req->authenticator_data_len, &auth);
    if (rc != ISURUS_WA_OK) return rc;

    /* 2. Verify SHA256(rp_id) == authData.rpIdHash. */
    isurus_wa_sha256((const uint8_t *)req->rp_id, strlen(req->rp_id), rp_hash);
    if (!isurus_wa_ct_eq(rp_hash, auth.rp_id_hash, 32u)) {
        return ISURUS_WA_ERR_RP_ID_MISMATCH;
    }

    /* 3. Verify UP required, UV optional. */
    if ((auth.flags & ISURUS_WA_FLAG_UP) == 0u) {
        return ISURUS_WA_ERR_USER_NOT_PRESENT;
    }
    if (req->require_uv && (auth.flags & ISURUS_WA_FLAG_UV) == 0u) {
        return ISURUS_WA_ERR_USER_NOT_VERIFIED;
    }

    /* 4. Anti-cloning monotonic signCount check (WebAuthn §7.2 step 21). */
    if (req->stored_sign_count != 0u || auth.sign_count != 0u) {
        if (auth.sign_count <= req->stored_sign_count) {
            return ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK;
        }
    }

    /* 5. Verify clientDataJSON (type, constant-time challenge, exact origin). */
    rc = isurus_wa_verify_client_data(req->client_data_json, req->client_data_json_len,
                                      "webauthn.get",
                                      req->expected_challenge, req->expected_challenge_len,
                                      req->expected_origin, NULL);
    if (rc != ISURUS_WA_OK) return rc;

    /* 6. Compute signed_data = authenticatorData || SHA256(clientDataJSON). */
    isurus_wa_sha256((const uint8_t *)req->client_data_json, req->client_data_json_len, client_hash);
    if (req->authenticator_data_len > SIZE_MAX - 32u) return ISURUS_WA_ERR_AUTH_DATA_LEN;
    signed_len = req->authenticator_data_len + 32u;
    if (signed_len > sizeof(stack_buf)) {
        signed_data = (uint8_t *)malloc(signed_len);
        if (!signed_data) return ISURUS_WA_ERR_OOM;
        heap_alloc = 1;
    }
    memcpy(signed_data, req->authenticator_data, req->authenticator_data_len);
    memcpy(signed_data + req->authenticator_data_len, client_hash, 32u);

    /* 7. Verify signature (pluggable callback or built-in Ed25519). */
    if (req->custom_verify) {
        rc = req->custom_verify(req->cose_key, signed_data, signed_len,
                                req->signature, req->signature_len,
                                req->custom_verify_ctx);
        if (rc != 0) rc = ISURUS_WA_ERR_SIG_INVALID;
    } else if (req->cose_key->kty == ISURUS_WA_KTY_OKP &&
               req->cose_key->alg == ISURUS_WA_ALG_EDDSA &&
               req->cose_key->crv == ISURUS_WA_CRV_ED25519) {
        if (req->signature_len != 64u) {
            rc = ISURUS_WA_ERR_SIG_LEN;
        } else if (isurus_wa_ed25519_verify(req->signature, req->cose_key->x,
                                            signed_data, signed_len) != 0) {
            rc = ISURUS_WA_ERR_SIG_INVALID;
        } else {
            rc = ISURUS_WA_OK;
        }
    } else {
        rc = ISURUS_WA_ERR_ALG_UNSUPPORTED;
    }

    if (heap_alloc) free(signed_data);
    if (rc == ISURUS_WA_OK && out_auth_data) {
        *out_auth_data = auth;
    }
    return rc;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_WEBAUTHN_H */
