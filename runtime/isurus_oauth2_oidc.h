#ifndef ISURUS_OAUTH2_OIDC_H
#define ISURUS_OAUTH2_OIDC_H

/*
 * isurus_oauth2_oidc.h — Self-contained, strict ISO C99 OAuth 2.0 + OIDC +
 * PKCE (RFC 7636) + TOTP/HOTP MFA (RFC 6238 / RFC 4226) + Signed Stateless
 * CSRF Engine (zero external dependencies).
 *
 * Features:
 *   - Namespaced `isurus_oauth_*` symbols (zero collision with `isurus_rt.h`
 *     or other runtime headers)
 *   - FIPS 180-4 SHA-1 & SHA-256 (streaming and one-shot)
 *   - RFC 2104 HMAC-SHA1 & HMAC-SHA256 with volatile secret zeroization
 *   - RFC 4648 Base32 decoder (case-insensitive, optional padding/separators)
 *   - RFC 4648 Section 5 Base64url encoder/decoder (paddingless)
 *   - Constant-time byte comparison (`isurus_oauth_ct_eq`)
 *   - RFC 7636 PKCE: verifier charset/length (43..128) validation, S256
 *     challenge derivation, and constant-time verification
 *   - OAuth 2.0 / OIDC Authorization URL builder (RFC 3986 percent-encoding)
 *     and strict exact-match `redirect_uri` allowlist validator
 *   - HOTP (RFC 4226) & TOTP (RFC 6238) for SHA-1 and SHA-256, 6 or 8 digits,
 *     configurable `step_sec` & `window`, `last_accepted_step` replay guard,
 *     and `otpauth://totp/...` URI formatter
 *   - Signed stateless CSRF token generator/verifier (HMAC-SHA256 bound to
 *     `session_id` + expiry + nonce with delimiter-free canonical input and
 *     constant-time signature verification)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_OAUTH_SHA1_LEN           20U
#define ISURUS_OAUTH_SHA1_HEX_LEN       41U
#define ISURUS_OAUTH_SHA256_LEN         32U
#define ISURUS_OAUTH_SHA256_HEX_LEN     65U
#define ISURUS_OAUTH_PKCE_VERIFIER_MIN  43U
#define ISURUS_OAUTH_PKCE_VERIFIER_MAX  128U
#define ISURUS_OAUTH_PKCE_CHALLENGE_LEN 43U /* BASE64URL(32 bytes) without '=' */
#define ISURUS_OAUTH_CSRF_SIG_LEN       32U
#define ISURUS_OAUTH_CSRF_MAX_NONCE_LEN 64U

typedef enum {
    ISURUS_OAUTH_OK                    = 0,
    ISURUS_OAUTH_ERR_INVALID_ARG       = -1,
    ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL  = -2,
    ISURUS_OAUTH_ERR_INVALID_VERIFIER  = -3,
    ISURUS_OAUTH_ERR_INVALID_BASE32    = -4,
    ISURUS_OAUTH_ERR_INVALID_REDIRECT  = -5,
    ISURUS_OAUTH_ERR_INVALID_CODE      = -6,
    ISURUS_OAUTH_ERR_REPLAY_DETECTED   = -7,
    ISURUS_OAUTH_ERR_INVALID_TOKEN     = -8,
    ISURUS_OAUTH_ERR_TOKEN_EXPIRED     = -9,
    ISURUS_OAUTH_ERR_SIG_MISMATCH      = -10,
    ISURUS_OAUTH_ERR_INVALID_CONFIG    = -11,
    ISURUS_OAUTH_ERR_INVALID_BASE64URL = -12
} isurus_oauth_err_t;

typedef enum {
    ISURUS_OAUTH_HASH_SHA1   = 1,
    ISURUS_OAUTH_HASH_SHA256 = 2
} isurus_oauth_hash_alg_t;

typedef struct {
    uint32_t state[5];
    uint64_t bit_len;
    uint8_t buf[64];
    size_t buf_len;
} isurus_oauth_sha1_ctx_t;

typedef struct {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t buf[64];
    size_t buf_len;
} isurus_oauth_sha256_ctx_t;

typedef struct {
    const char *authorization_endpoint; /* required */
    const char *client_id;              /* required */
    const char *redirect_uri;           /* required */
    const char *scope;                  /* optional, e.g. "openid profile email" */
    const char *state;                  /* optional */
    const char *nonce;                  /* optional (OIDC) */
    const char *code_challenge;         /* optional (PKCE S256) */
    const char *code_challenge_method;  /* optional; defaults to "S256" */
    const char *prompt;                 /* optional */
} isurus_oauth_auth_params_t;

static inline const char *isurus_oauth_err_str(isurus_oauth_err_t err) {
    switch (err) {
        case ISURUS_OAUTH_OK:                    return "ok";
        case ISURUS_OAUTH_ERR_INVALID_ARG:       return "invalid argument";
        case ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL:  return "buffer too small";
        case ISURUS_OAUTH_ERR_INVALID_VERIFIER:  return "invalid PKCE code_verifier";
        case ISURUS_OAUTH_ERR_INVALID_BASE32:    return "invalid base32 input";
        case ISURUS_OAUTH_ERR_INVALID_REDIRECT:  return "invalid or disallowed redirect_uri";
        case ISURUS_OAUTH_ERR_INVALID_CODE:      return "invalid OTP code";
        case ISURUS_OAUTH_ERR_REPLAY_DETECTED:   return "OTP step replay detected";
        case ISURUS_OAUTH_ERR_INVALID_TOKEN:     return "invalid CSRF token format";
        case ISURUS_OAUTH_ERR_TOKEN_EXPIRED:     return "CSRF token expired";
        case ISURUS_OAUTH_ERR_SIG_MISMATCH:      return "signature mismatch";
        case ISURUS_OAUTH_ERR_INVALID_CONFIG:    return "invalid configuration";
        case ISURUS_OAUTH_ERR_INVALID_BASE64URL: return "invalid base64url input";
        default:                                 return "unknown error";
    }
}

/* ── Zeroization, constant-time compare, hex encoding ────────────────────── */

static inline void isurus_oauth_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static inline int isurus_oauth_ct_eq(const void *a, const void *b, size_t len) {
    if (len == 0) {
        return 1;
    }
    if (!a || !b) {
        return 0;
    }
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0 ? 1 : 0;
}

static inline void isurus_oauth_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0FU];
        out[i * 2 + 1] = hex[in[i] & 0x0FU];
    }
    out[len * 2] = '\0';
}

/* ── Big-endian helpers ──────────────────────────────────────────────────── */

static inline uint32_t isurus_oauth_rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static inline uint32_t isurus_oauth_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t isurus_oauth_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void isurus_oauth_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void isurus_oauth_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFU);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8)  & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

/* ── SHA-1 (FIPS 180-4) ──────────────────────────────────────────────────── */

static inline void isurus_oauth_sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = isurus_oauth_load_be32(block + (size_t)i * 4U);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = isurus_oauth_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1U);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999U;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1U;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCU;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6U;
        }
        uint32_t temp = isurus_oauth_rotl32(a, 5U) + f + e + k + w[i];
        e = d;
        d = c;
        c = isurus_oauth_rotl32(b, 30U);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

static inline void isurus_oauth_sha1_init(isurus_oauth_sha1_ctx_t *ctx) {
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->state[4] = 0xC3D2E1F0U;
    ctx->bit_len  = 0;
    ctx->buf_len  = 0;
}

static inline void isurus_oauth_sha1_update(
    isurus_oauth_sha1_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return;
    }
    ctx->bit_len += (uint64_t)len * 8U;
    size_t i = 0;
    if (ctx->buf_len > 0) {
        size_t take = 64U - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64U) {
            isurus_oauth_sha1_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (i + 64U <= len) {
        isurus_oauth_sha1_transform(ctx->state, data + i);
        i += 64U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(ctx->buf, data + i, rem);
        ctx->buf_len = rem;
    }
}

static inline void isurus_oauth_sha1_final(
    isurus_oauth_sha1_ctx_t *ctx, uint8_t out[ISURUS_OAUTH_SHA1_LEN]) {
    uint8_t pad[64];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80U;
    uint8_t len_be[8];
    isurus_oauth_store_be64(len_be, ctx->bit_len);

    size_t pad_len = (ctx->buf_len < 56U) ? (56U - ctx->buf_len) : (120U - ctx->buf_len);
    size_t i = 0;
    while (i < pad_len) {
        size_t chunk = pad_len - i;
        if (chunk > sizeof(pad)) {
            chunk = sizeof(pad);
        }
        /* Copy directly without mutating ctx->bit_len */
        size_t space = 64U - ctx->buf_len;
        size_t take = chunk < space ? chunk : space;
        memcpy(ctx->buf + ctx->buf_len, pad + i, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64U) {
            isurus_oauth_sha1_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    memcpy(ctx->buf + ctx->buf_len, len_be, 8U);
    isurus_oauth_sha1_transform(ctx->state, ctx->buf);

    for (int j = 0; j < 5; j++) {
        isurus_oauth_store_be32(out + (size_t)j * 4U, ctx->state[j]);
    }
    isurus_oauth_zeroize(ctx, sizeof(*ctx));
}

static inline void isurus_oauth_sha1(
    const uint8_t *data, size_t len, uint8_t out[ISURUS_OAUTH_SHA1_LEN]) {
    isurus_oauth_sha1_ctx_t ctx;
    isurus_oauth_sha1_init(&ctx);
    isurus_oauth_sha1_update(&ctx, data, len);
    isurus_oauth_sha1_final(&ctx, out);
}

/* ── SHA-256 (FIPS 180-4) ────────────────────────────────────────────────── */

static inline void isurus_oauth_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = isurus_oauth_load_be32(block + (size_t)i * 4U);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = isurus_oauth_rotr32(w[i - 15], 7U) ^
                      isurus_oauth_rotr32(w[i - 15], 18U) ^
                      (w[i - 15] >> 3U);
        uint32_t s1 = isurus_oauth_rotr32(w[i - 2], 17U) ^
                      isurus_oauth_rotr32(w[i - 2], 19U) ^
                      (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = isurus_oauth_rotr32(e, 6U) ^
                      isurus_oauth_rotr32(e, 11U) ^
                      isurus_oauth_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = isurus_oauth_rotr32(a, 2U) ^
                      isurus_oauth_rotr32(a, 13U) ^
                      isurus_oauth_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static inline void isurus_oauth_sha256_init(isurus_oauth_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bit_len  = 0;
    ctx->buf_len  = 0;
}

static inline void isurus_oauth_sha256_update(
    isurus_oauth_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return;
    }
    ctx->bit_len += (uint64_t)len * 8U;
    size_t i = 0;
    if (ctx->buf_len > 0) {
        size_t take = 64U - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64U) {
            isurus_oauth_sha256_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (i + 64U <= len) {
        isurus_oauth_sha256_transform(ctx->state, data + i);
        i += 64U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(ctx->buf, data + i, rem);
        ctx->buf_len = rem;
    }
}

static inline void isurus_oauth_sha256_final(
    isurus_oauth_sha256_ctx_t *ctx, uint8_t out[ISURUS_OAUTH_SHA256_LEN]) {
    uint8_t pad[64];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80U;
    uint8_t len_be[8];
    isurus_oauth_store_be64(len_be, ctx->bit_len);

    size_t pad_len = (ctx->buf_len < 56U) ? (56U - ctx->buf_len) : (120U - ctx->buf_len);
    size_t i = 0;
    while (i < pad_len) {
        size_t chunk = pad_len - i;
        size_t space = 64U - ctx->buf_len;
        size_t take = chunk < space ? chunk : space;
        memcpy(ctx->buf + ctx->buf_len, pad + i, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64U) {
            isurus_oauth_sha256_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    memcpy(ctx->buf + ctx->buf_len, len_be, 8U);
    isurus_oauth_sha256_transform(ctx->state, ctx->buf);

    for (int j = 0; j < 8; j++) {
        isurus_oauth_store_be32(out + (size_t)j * 4U, ctx->state[j]);
    }
    isurus_oauth_zeroize(ctx, sizeof(*ctx));
}

static inline void isurus_oauth_sha256(
    const uint8_t *data, size_t len, uint8_t out[ISURUS_OAUTH_SHA256_LEN]) {
    isurus_oauth_sha256_ctx_t ctx;
    isurus_oauth_sha256_init(&ctx);
    isurus_oauth_sha256_update(&ctx, data, len);
    isurus_oauth_sha256_final(&ctx, out);
}

/* ── HMAC-SHA1 & HMAC-SHA256 (RFC 2104) ──────────────────────────────────── */

static inline void isurus_oauth_hmac_sha1(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t out[ISURUS_OAUTH_SHA1_LEN]) {
    uint8_t k_pad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[ISURUS_OAUTH_SHA1_LEN];
    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0) {
        if (key_len > 64U) {
            isurus_oauth_sha1(key, key_len, k_pad);
        } else {
            memcpy(k_pad, key, key_len);
        }
    }
    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
    }
    isurus_oauth_sha1_ctx_t ctx;
    isurus_oauth_sha1_init(&ctx);
    isurus_oauth_sha1_update(&ctx, ipad, 64U);
    isurus_oauth_sha1_update(&ctx, data, data_len);
    isurus_oauth_sha1_final(&ctx, inner);

    isurus_oauth_sha1_init(&ctx);
    isurus_oauth_sha1_update(&ctx, opad, 64U);
    isurus_oauth_sha1_update(&ctx, inner, sizeof(inner));
    isurus_oauth_sha1_final(&ctx, out);

    isurus_oauth_zeroize(k_pad, sizeof(k_pad));
    isurus_oauth_zeroize(ipad, sizeof(ipad));
    isurus_oauth_zeroize(opad, sizeof(opad));
    isurus_oauth_zeroize(inner, sizeof(inner));
}

static inline void isurus_oauth_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t out[ISURUS_OAUTH_SHA256_LEN]) {
    uint8_t k_pad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[ISURUS_OAUTH_SHA256_LEN];
    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0) {
        if (key_len > 64U) {
            isurus_oauth_sha256(key, key_len, k_pad);
        } else {
            memcpy(k_pad, key, key_len);
        }
    }
    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
    }
    isurus_oauth_sha256_ctx_t ctx;
    isurus_oauth_sha256_init(&ctx);
    isurus_oauth_sha256_update(&ctx, ipad, 64U);
    isurus_oauth_sha256_update(&ctx, data, data_len);
    isurus_oauth_sha256_final(&ctx, inner);

    isurus_oauth_sha256_init(&ctx);
    isurus_oauth_sha256_update(&ctx, opad, 64U);
    isurus_oauth_sha256_update(&ctx, inner, sizeof(inner));
    isurus_oauth_sha256_final(&ctx, out);

    isurus_oauth_zeroize(k_pad, sizeof(k_pad));
    isurus_oauth_zeroize(ipad, sizeof(ipad));
    isurus_oauth_zeroize(opad, sizeof(opad));
    isurus_oauth_zeroize(inner, sizeof(inner));
}

/* ── Base64url (RFC 4648 Section 5, paddingless) ─────────────────────────── */

static inline int isurus_oauth_b64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static inline isurus_oauth_err_t isurus_oauth_base64url_encode(
    const uint8_t *in, size_t in_len,
    char *out, size_t out_cap, size_t *out_len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if ((!in && in_len > 0) || !out || out_cap == 0) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    size_t full_groups = in_len / 3U;
    size_t rem = in_len % 3U;
    size_t needed = full_groups * 4U + (rem == 0 ? 0U : (rem == 1 ? 2U : 3U));
    if (needed + 1U > out_cap) {
        return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
    }
    size_t o = 0;
    for (size_t i = 0; i < full_groups * 3U; i += 3U) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1U] << 8) |
                     (uint32_t)in[i + 2U];
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
        out[o++] = tbl[(v >> 6)  & 0x3FU];
        out[o++] = tbl[v & 0x3FU];
    }
    size_t tail = full_groups * 3U;
    if (rem == 1U) {
        uint32_t v = (uint32_t)in[tail] << 16;
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)in[tail] << 16) |
                     ((uint32_t)in[tail + 1U] << 8);
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
        out[o++] = tbl[(v >> 6)  & 0x3FU];
    }
    out[o] = '\0';
    if (out_len) {
        *out_len = o;
    }
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_base64url_decode(
    const char *in, size_t in_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((!in && in_len > 0) || !out) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if ((in_len % 4U) == 1U) {
        return ISURUS_OAUTH_ERR_INVALID_BASE64URL;
    }
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        int v = isurus_oauth_b64url_val((unsigned char)in[i]);
        if (v < 0) {
            return ISURUS_OAUTH_ERR_INVALID_BASE64URL;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= out_cap) {
                return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
            }
            out[o++] = (uint8_t)((acc >> bits) & 0xFFU);
        }
    }
    if (bits > 0 && ((acc & ((1U << bits) - 1U)) != 0U)) {
        return ISURUS_OAUTH_ERR_INVALID_BASE64URL;
    }
    if (out_len) {
        *out_len = o;
    }
    return ISURUS_OAUTH_OK;
}

/* ── Base32 (RFC 4648) decoder ───────────────────────────────────────────── */

static inline int isurus_oauth_b32_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a');
    if (c >= '2' && c <= '7') return (int)(c - '2') + 26;
    return -1;
}

static inline isurus_oauth_err_t isurus_oauth_base32_decode(
    const char *in, size_t in_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((!in && in_len > 0) || !out) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    size_t data_chars = 0;
    bool seen_pad = false;

    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '-') {
            continue;
        }
        if (c == '=') {
            seen_pad = true;
            continue;
        }
        if (seen_pad) {
            return ISURUS_OAUTH_ERR_INVALID_BASE32;
        }
        int v = isurus_oauth_b32_val(c);
        if (v < 0) {
            return ISURUS_OAUTH_ERR_INVALID_BASE32;
        }
        data_chars++;
        acc = (acc << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (o >= out_cap) {
                return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
            }
            out[o++] = (uint8_t)((acc >> bits) & 0xFFU);
        }
    }
    /* RFC 4648 valid unpadded data char counts modulo 8: 0, 2, 4, 5, 7 */
    size_t mod = data_chars % 8U;
    if (mod == 1U || mod == 3U || mod == 6U) {
        return ISURUS_OAUTH_ERR_INVALID_BASE32;
    }
    if (out_len) {
        *out_len = o;
    }
    return ISURUS_OAUTH_OK;
}

/* ── RFC 3986 percent-encoding ───────────────────────────────────────────── */

static inline bool isurus_oauth_is_unreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_' || c == '~';
}

static inline isurus_oauth_err_t isurus_oauth_url_encode(
    const char *in, size_t in_len,
    char *out, size_t out_cap, size_t *out_len) {
    static const char hex[] = "0123456789ABCDEF";
    if ((!in && in_len > 0) || !out || out_cap == 0) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    size_t o = 0;
    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isurus_oauth_is_unreserved(c)) {
            if (o + 1U >= out_cap) {
                return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
            }
            out[o++] = (char)c;
        } else {
            if (o + 3U >= out_cap) {
                return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
            }
            out[o++] = '%';
            out[o++] = hex[(c >> 4) & 0x0FU];
            out[o++] = hex[c & 0x0FU];
        }
    }
    out[o] = '\0';
    if (out_len) {
        *out_len = o;
    }
    return ISURUS_OAUTH_OK;
}

/* ── PKCE (RFC 7636) ─────────────────────────────────────────────────────── */

static inline isurus_oauth_err_t isurus_oauth_pkce_validate_verifier(
    const char *verifier, size_t len) {
    if (!verifier) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if (len < ISURUS_OAUTH_PKCE_VERIFIER_MIN || len > ISURUS_OAUTH_PKCE_VERIFIER_MAX) {
        return ISURUS_OAUTH_ERR_INVALID_VERIFIER;
    }
    for (size_t i = 0; i < len; i++) {
        if (!isurus_oauth_is_unreserved((unsigned char)verifier[i])) {
            return ISURUS_OAUTH_ERR_INVALID_VERIFIER;
        }
    }
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_pkce_s256_challenge(
    const char *verifier, size_t verifier_len,
    char *out_challenge, size_t out_cap) {
    if (!out_challenge) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    isurus_oauth_err_t err = isurus_oauth_pkce_validate_verifier(verifier, verifier_len);
    if (err != ISURUS_OAUTH_OK) {
        return err;
    }
    if (out_cap < ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1U) {
        return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
    }
    uint8_t digest[ISURUS_OAUTH_SHA256_LEN];
    isurus_oauth_sha256((const uint8_t *)verifier, verifier_len, digest);
    size_t enc_len = 0;
    err = isurus_oauth_base64url_encode(digest, sizeof(digest), out_challenge, out_cap, &enc_len);
    isurus_oauth_zeroize(digest, sizeof(digest));
    return err;
}

static inline isurus_oauth_err_t isurus_oauth_pkce_verify_s256(
    const char *verifier, size_t verifier_len,
    const char *expected_challenge, size_t expected_len) {
    if (!expected_challenge) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if (expected_len != ISURUS_OAUTH_PKCE_CHALLENGE_LEN) {
        return ISURUS_OAUTH_ERR_SIG_MISMATCH;
    }
    char derived[ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1U];
    isurus_oauth_err_t err = isurus_oauth_pkce_s256_challenge(
        verifier, verifier_len, derived, sizeof(derived));
    if (err != ISURUS_OAUTH_OK) {
        return err;
    }
    int eq = isurus_oauth_ct_eq(derived, expected_challenge, ISURUS_OAUTH_PKCE_CHALLENGE_LEN);
    isurus_oauth_zeroize(derived, sizeof(derived));
    return eq ? ISURUS_OAUTH_OK : ISURUS_OAUTH_ERR_SIG_MISMATCH;
}

/* ── OAuth 2.0 / OIDC redirect_uri validator & auth URL builder ──────────── */

static inline bool isurus_oauth_is_loopback_http(const char *uri, size_t len) {
    static const char *const prefixes[] = {
        "http://localhost",
        "http://127.0.0.1",
        "http://[::1]"
    };
    for (size_t i = 0; i < 3U; i++) {
        size_t plen = strlen(prefixes[i]);
        if (len >= plen && strncmp(uri, prefixes[i], plen) == 0) {
            if (len == plen) {
                return true;
            }
            char next = uri[plen];
            if (next == ':' || next == '/' || next == '?') {
                return true;
            }
        }
    }
    return false;
}

static inline isurus_oauth_err_t isurus_oauth_validate_redirect_uri(
    const char *uri, const char *const *allowlist, size_t allowlist_count) {
    if (!uri || !allowlist || allowlist_count == 0) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    size_t len = strlen(uri);
    if (len == 0) {
        return ISURUS_OAUTH_ERR_INVALID_REDIRECT;
    }
    /* Reject control chars, spaces, backslashes, fragments, or userinfo '@' */
    const char *authority_start = NULL;
    if (len > 8U && strncmp(uri, "https://", 8U) == 0) {
        authority_start = uri + 8;
    } else if (isurus_oauth_is_loopback_http(uri, len)) {
        authority_start = uri + 7;
    } else {
        return ISURUS_OAUTH_ERR_INVALID_REDIRECT;
    }
    bool in_authority = true;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)uri[i];
        if (c <= 0x20U || c == 0x7FU || c == '\\' || c == '#') {
            return ISURUS_OAUTH_ERR_INVALID_REDIRECT;
        }
        if (uri + i >= authority_start && in_authority) {
            if (c == '/' || c == '?') {
                in_authority = false;
            } else if (c == '@') {
                return ISURUS_OAUTH_ERR_INVALID_REDIRECT;
            }
        }
    }
    /* Strict exact-match allowlist check */
    bool matched = false;
    for (size_t i = 0; i < allowlist_count; i++) {
        if (!allowlist[i]) {
            continue;
        }
        size_t alen = strlen(allowlist[i]);
        if (alen == len && isurus_oauth_ct_eq(uri, allowlist[i], len)) {
            matched = true;
        }
    }
    return matched ? ISURUS_OAUTH_OK : ISURUS_OAUTH_ERR_INVALID_REDIRECT;
}

static inline isurus_oauth_err_t isurus_oauth_append_str(
    char *out, size_t out_cap, size_t *pos, const char *s, size_t slen) {
    if (*pos + slen >= out_cap) {
        return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out + *pos, s, slen);
    *pos += slen;
    out[*pos] = '\0';
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_append_qp(
    char *out, size_t out_cap, size_t *pos, bool *has_query,
    const char *key, const char *val) {
    if (!val || val[0] == '\0') {
        return ISURUS_OAUTH_OK;
    }
    char sep = *has_query ? '&' : '?';
    isurus_oauth_err_t err = isurus_oauth_append_str(out, out_cap, pos, &sep, 1U);
    if (err != ISURUS_OAUTH_OK) return err;
    *has_query = true;

    err = isurus_oauth_append_str(out, out_cap, pos, key, strlen(key));
    if (err != ISURUS_OAUTH_OK) return err;

    char eq = '=';
    err = isurus_oauth_append_str(out, out_cap, pos, &eq, 1U);
    if (err != ISURUS_OAUTH_OK) return err;

    size_t enc_len = 0;
    err = isurus_oauth_url_encode(val, strlen(val), out + *pos, out_cap - *pos, &enc_len);
    if (err != ISURUS_OAUTH_OK) return err;
    *pos += enc_len;
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_build_auth_url(
    const isurus_oauth_auth_params_t *p,
    char *out, size_t out_cap, size_t *out_len) {
    if (!p || !p->authorization_endpoint || !p->client_id || !p->redirect_uri ||
        !out || out_cap == 0) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    size_t ep_len = strlen(p->authorization_endpoint);
    if (ep_len == 0 || p->client_id[0] == '\0' || p->redirect_uri[0] == '\0') {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }

    size_t pos = 0;
    out[0] = '\0';
    isurus_oauth_err_t err = isurus_oauth_append_str(
        out, out_cap, &pos, p->authorization_endpoint, ep_len);
    if (err != ISURUS_OAUTH_OK) return err;

    bool has_query = (strchr(p->authorization_endpoint, '?') != NULL);
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "response_type", "code");
    if (err != ISURUS_OAUTH_OK) return err;
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "client_id", p->client_id);
    if (err != ISURUS_OAUTH_OK) return err;
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "redirect_uri", p->redirect_uri);
    if (err != ISURUS_OAUTH_OK) return err;
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "scope", p->scope);
    if (err != ISURUS_OAUTH_OK) return err;
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "state", p->state);
    if (err != ISURUS_OAUTH_OK) return err;
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "nonce", p->nonce);
    if (err != ISURUS_OAUTH_OK) return err;
    if (p->code_challenge && p->code_challenge[0] != '\0') {
        const char *method = (p->code_challenge_method && p->code_challenge_method[0] != '\0')
                                 ? p->code_challenge_method
                                 : "S256";
        err = isurus_oauth_append_qp(
            out, out_cap, &pos, &has_query, "code_challenge", p->code_challenge);
        if (err != ISURUS_OAUTH_OK) return err;
        err = isurus_oauth_append_qp(
            out, out_cap, &pos, &has_query, "code_challenge_method", method);
        if (err != ISURUS_OAUTH_OK) return err;
    }
    err = isurus_oauth_append_qp(out, out_cap, &pos, &has_query, "prompt", p->prompt);
    if (err != ISURUS_OAUTH_OK) return err;

    if (out_len) {
        *out_len = pos;
    }
    return ISURUS_OAUTH_OK;
}

/* ── HOTP (RFC 4226) & TOTP (RFC 6238) ───────────────────────────────────── */

static inline isurus_oauth_err_t isurus_oauth_hotp(
    isurus_oauth_hash_alg_t alg,
    const uint8_t *secret, size_t secret_len,
    uint64_t counter, uint32_t digits,
    char *out_code, size_t out_cap) {
    if (!secret || secret_len == 0 || !out_code) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if (digits != 6U && digits != 8U) {
        return ISURUS_OAUTH_ERR_INVALID_CONFIG;
    }
    if (out_cap < (size_t)digits + 1U) {
        return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t msg[8];
    isurus_oauth_store_be64(msg, counter);

    uint8_t mac[ISURUS_OAUTH_SHA256_LEN];
    size_t mac_len = 0;
    if (alg == ISURUS_OAUTH_HASH_SHA1) {
        isurus_oauth_hmac_sha1(secret, secret_len, msg, sizeof(msg), mac);
        mac_len = ISURUS_OAUTH_SHA1_LEN;
    } else if (alg == ISURUS_OAUTH_HASH_SHA256) {
        isurus_oauth_hmac_sha256(secret, secret_len, msg, sizeof(msg), mac);
        mac_len = ISURUS_OAUTH_SHA256_LEN;
    } else {
        return ISURUS_OAUTH_ERR_INVALID_CONFIG;
    }

    size_t offset = (size_t)(mac[mac_len - 1U] & 0x0FU);
    uint32_t bin_code = ((uint32_t)(mac[offset] & 0x7FU) << 24) |
                        ((uint32_t)mac[offset + 1U] << 16) |
                        ((uint32_t)mac[offset + 2U] << 8)  |
                        ((uint32_t)mac[offset + 3U]);
    uint32_t mod = (digits == 6U) ? 1000000U : 100000000U;
    uint32_t otp = bin_code % mod;

    isurus_oauth_zeroize(mac, sizeof(mac));
    snprintf(out_code, out_cap, (digits == 6U) ? "%06u" : "%08u", (unsigned int)otp);
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_totp(
    isurus_oauth_hash_alg_t alg,
    const uint8_t *secret, size_t secret_len,
    uint64_t unix_time, uint64_t step_sec, uint32_t digits,
    char *out_code, size_t out_cap) {
    if (step_sec == 0) {
        return ISURUS_OAUTH_ERR_INVALID_CONFIG;
    }
    return isurus_oauth_hotp(alg, secret, secret_len, unix_time / step_sec, digits, out_code, out_cap);
}

static inline isurus_oauth_err_t isurus_oauth_totp_verify(
    isurus_oauth_hash_alg_t alg,
    const uint8_t *secret, size_t secret_len,
    const char *code, size_t code_len,
    uint64_t unix_time, uint64_t step_sec, uint32_t digits,
    int32_t window, int64_t *last_accepted_step) {
    if (!secret || secret_len == 0 || !code) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if (step_sec == 0 || (digits != 6U && digits != 8U) || window < 0) {
        return ISURUS_OAUTH_ERR_INVALID_CONFIG;
    }
    if (code_len != (size_t)digits) {
        return ISURUS_OAUTH_ERR_INVALID_CODE;
    }
    for (size_t i = 0; i < code_len; i++) {
        if (code[i] < '0' || code[i] > '9') {
            return ISURUS_OAUTH_ERR_INVALID_CODE;
        }
    }

    int64_t cur_step = (int64_t)(unix_time / step_sec);
    int64_t start_step = cur_step - (int64_t)window;
    if (start_step < 0) {
        start_step = 0;
    }
    int64_t end_step = cur_step + (int64_t)window;

    bool found = false;
    int64_t matched_step = -1;
    char candidate[16];

    for (int64_t s = start_step; s <= end_step; s++) {
        isurus_oauth_err_t err = isurus_oauth_hotp(
            alg, secret, secret_len, (uint64_t)s, digits, candidate, sizeof(candidate));
        if (err != ISURUS_OAUTH_OK) {
            return err;
        }
        if (isurus_oauth_ct_eq(candidate, code, (size_t)digits)) {
            found = true;
            matched_step = s;
        }
        isurus_oauth_zeroize(candidate, sizeof(candidate));
    }

    if (!found) {
        return ISURUS_OAUTH_ERR_INVALID_CODE;
    }
    if (last_accepted_step && matched_step <= *last_accepted_step) {
        return ISURUS_OAUTH_ERR_REPLAY_DETECTED;
    }
    if (last_accepted_step) {
        *last_accepted_step = matched_step;
    }
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_totp_uri(
    const char *issuer, const char *account, const char *secret_base32,
    isurus_oauth_hash_alg_t alg, uint32_t digits, uint64_t period_sec,
    char *out, size_t out_cap, size_t *out_len) {
    if (!issuer || !account || !secret_base32 || !out || out_cap == 0) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if ((digits != 6U && digits != 8U) || period_sec == 0) {
        return ISURUS_OAUTH_ERR_INVALID_CONFIG;
    }
    const char *alg_str = NULL;
    if (alg == ISURUS_OAUTH_HASH_SHA1) {
        alg_str = "SHA1";
    } else if (alg == ISURUS_OAUTH_HASH_SHA256) {
        alg_str = "SHA256";
    } else {
        return ISURUS_OAUTH_ERR_INVALID_CONFIG;
    }

    char enc_issuer[256];
    char enc_account[256];
    size_t ei_len = 0, ea_len = 0;
    isurus_oauth_err_t err;
    err = isurus_oauth_url_encode(issuer, strlen(issuer), enc_issuer, sizeof(enc_issuer), &ei_len);
    if (err != ISURUS_OAUTH_OK) return err;
    err = isurus_oauth_url_encode(account, strlen(account), enc_account, sizeof(enc_account), &ea_len);
    if (err != ISURUS_OAUTH_OK) return err;

    int n = snprintf(
        out, out_cap,
        "otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=%s&digits=%u&period=%llu",
        enc_issuer, enc_account, secret_base32, enc_issuer, alg_str,
        (unsigned int)digits, (unsigned long long)period_sec);
    if (n < 0 || (size_t)n >= out_cap) {
        return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return ISURUS_OAUTH_OK;
}

/* ── Signed Stateless CSRF Engine ────────────────────────────────────────── */

static inline void isurus_oauth_csrf_mac(
    const uint8_t *secret, size_t secret_len,
    const char *session_id, size_t session_id_len,
    uint64_t expires_unix,
    const uint8_t *nonce, size_t nonce_len,
    uint8_t out_mac[ISURUS_OAUTH_CSRF_SIG_LEN]) {
    uint8_t buf[512];
    uint8_t k_pad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[ISURUS_OAUTH_SHA256_LEN];
    memset(k_pad, 0, sizeof(k_pad));
    if (secret_len > 64U) {
        isurus_oauth_sha256(secret, secret_len, k_pad);
    } else {
        memcpy(k_pad, secret, secret_len);
    }
    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5CU);
    }

    isurus_oauth_sha256_ctx_t ctx;
    isurus_oauth_sha256_init(&ctx);
    isurus_oauth_sha256_update(&ctx, ipad, 64U);

    isurus_oauth_store_be32(buf, (uint32_t)session_id_len);
    isurus_oauth_sha256_update(&ctx, buf, 4U);
    if (session_id && session_id_len > 0) {
        isurus_oauth_sha256_update(&ctx, (const uint8_t *)session_id, session_id_len);
    }
    isurus_oauth_store_be64(buf, expires_unix);
    isurus_oauth_sha256_update(&ctx, buf, 8U);
    isurus_oauth_store_be32(buf, (uint32_t)nonce_len);
    isurus_oauth_sha256_update(&ctx, buf, 4U);
    if (nonce && nonce_len > 0) {
        isurus_oauth_sha256_update(&ctx, nonce, nonce_len);
    }
    isurus_oauth_sha256_final(&ctx, inner);

    isurus_oauth_sha256_init(&ctx);
    isurus_oauth_sha256_update(&ctx, opad, 64U);
    isurus_oauth_sha256_update(&ctx, inner, sizeof(inner));
    isurus_oauth_sha256_final(&ctx, out_mac);

    isurus_oauth_zeroize(k_pad, sizeof(k_pad));
    isurus_oauth_zeroize(ipad, sizeof(ipad));
    isurus_oauth_zeroize(opad, sizeof(opad));
    isurus_oauth_zeroize(inner, sizeof(inner));
}

static inline isurus_oauth_err_t isurus_oauth_csrf_sign(
    const uint8_t *secret, size_t secret_len,
    const char *session_id, size_t session_id_len,
    uint64_t expires_unix,
    const uint8_t *nonce, size_t nonce_len,
    char *out_token, size_t out_cap, size_t *out_len) {
    if (!secret || secret_len == 0 || !session_id || session_id_len == 0 ||
        !nonce || nonce_len == 0 || nonce_len > ISURUS_OAUTH_CSRF_MAX_NONCE_LEN ||
        !out_token || out_cap == 0) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }

    uint8_t mac[ISURUS_OAUTH_CSRF_SIG_LEN];
    isurus_oauth_csrf_mac(secret, secret_len, session_id, session_id_len,
                          expires_unix, nonce, nonce_len, mac);

    char nonce_b64[128];
    char sig_b64[64];
    size_t nb_len = 0, sb_len = 0;
    isurus_oauth_err_t err;
    err = isurus_oauth_base64url_encode(nonce, nonce_len, nonce_b64, sizeof(nonce_b64), &nb_len);
    if (err != ISURUS_OAUTH_OK) {
        isurus_oauth_zeroize(mac, sizeof(mac));
        return err;
    }
    err = isurus_oauth_base64url_encode(mac, sizeof(mac), sig_b64, sizeof(sig_b64), &sb_len);
    isurus_oauth_zeroize(mac, sizeof(mac));
    if (err != ISURUS_OAUTH_OK) {
        return err;
    }

    int n = snprintf(out_token, out_cap, "%llx.%s.%s",
                     (unsigned long long)expires_unix, nonce_b64, sig_b64);
    if (n < 0 || (size_t)n >= out_cap) {
        return ISURUS_OAUTH_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return ISURUS_OAUTH_OK;
}

static inline isurus_oauth_err_t isurus_oauth_csrf_verify(
    const uint8_t *secret, size_t secret_len,
    const char *session_id, size_t session_id_len,
    const char *token, size_t token_len,
    uint64_t now_unix) {
    if (!secret || secret_len == 0 || !session_id || session_id_len == 0 || !token) {
        return ISURUS_OAUTH_ERR_INVALID_ARG;
    }
    if (token_len == 0) {
        return ISURUS_OAUTH_ERR_INVALID_TOKEN;
    }

    /* Split strictly into 3 dot-separated parts: <exp_hex>.<nonce_b64>.<sig_b64> */
    size_t dot1 = 0, dot2 = 0;
    int dots = 0;
    for (size_t i = 0; i < token_len; i++) {
        if (token[i] == '.') {
            if (dots == 0) {
                dot1 = i;
            } else if (dots == 1) {
                dot2 = i;
            }
            dots++;
        }
    }
    if (dots != 2 || dot1 == 0 || dot2 <= dot1 + 1U || dot2 + 1U >= token_len) {
        return ISURUS_OAUTH_ERR_INVALID_TOKEN;
    }

    /* Parse hex expiry without overflow */
    if (dot1 > 16U) {
        return ISURUS_OAUTH_ERR_INVALID_TOKEN;
    }
    uint64_t expires_unix = 0;
    for (size_t i = 0; i < dot1; i++) {
        unsigned char c = (unsigned char)token[i];
        uint64_t d;
        if (c >= '0' && c <= '9') {
            d = (uint64_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = (uint64_t)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            d = (uint64_t)(c - 'A' + 10);
        } else {
            return ISURUS_OAUTH_ERR_INVALID_TOKEN;
        }
        expires_unix = (expires_unix << 4) | d;
    }

    const char *nonce_b64 = token + dot1 + 1U;
    size_t nonce_b64_len = dot2 - (dot1 + 1U);
    const char *sig_b64 = token + dot2 + 1U;
    size_t sig_b64_len = token_len - (dot2 + 1U);

    uint8_t nonce[ISURUS_OAUTH_CSRF_MAX_NONCE_LEN];
    size_t nonce_len = 0;
    if (isurus_oauth_base64url_decode(nonce_b64, nonce_b64_len, nonce, sizeof(nonce), &nonce_len)
            != ISURUS_OAUTH_OK || nonce_len == 0) {
        return ISURUS_OAUTH_ERR_INVALID_TOKEN;
    }

    uint8_t provided_sig[ISURUS_OAUTH_CSRF_SIG_LEN];
    size_t provided_sig_len = 0;
    if (isurus_oauth_base64url_decode(sig_b64, sig_b64_len,
                                       provided_sig, sizeof(provided_sig),
                                       &provided_sig_len) != ISURUS_OAUTH_OK ||
        provided_sig_len != ISURUS_OAUTH_CSRF_SIG_LEN) {
        return ISURUS_OAUTH_ERR_INVALID_TOKEN;
    }

    uint8_t expected_sig[ISURUS_OAUTH_CSRF_SIG_LEN];
    isurus_oauth_csrf_mac(secret, secret_len, session_id, session_id_len,
                          expires_unix, nonce, nonce_len, expected_sig);
    int eq = isurus_oauth_ct_eq(expected_sig, provided_sig, ISURUS_OAUTH_CSRF_SIG_LEN);
    isurus_oauth_zeroize(expected_sig, sizeof(expected_sig));
    isurus_oauth_zeroize(provided_sig, sizeof(provided_sig));
    if (!eq) {
        return ISURUS_OAUTH_ERR_SIG_MISMATCH;
    }
    if (now_unix > expires_unix) {
        return ISURUS_OAUTH_ERR_TOKEN_EXPIRED;
    }
    return ISURUS_OAUTH_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_OAUTH2_OIDC_H */
