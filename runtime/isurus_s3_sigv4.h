#ifndef ISURUS_S3_SIGV4_H
#define ISURUS_S3_SIGV4_H

/*
 * isurus_s3_sigv4.h — Self-contained, strict ISO C99 AWS Signature Version 4
 * (SigV4) & S3/R2/MinIO Presigned URL engine (zero external dependencies).
 *
 * Features:
 *   - Namespaced FIPS 180-4 SHA-256 (streaming & one-shot) and RFC 2104
 *     HMAC-SHA256 (`isurus_sigv4_*`, zero collision with `isurus_rt.h`)
 *   - Volatile byte zeroization of derived signing keys and secret buffers
 *   - RFC 3986 URI encoding (`encode_uri_path` preserving '/', and
 *     `encode_query_param` encoding '/')
 *   - Canonical query string sorting (encoded key, then encoded value)
 *   - Canonical headers lowercasing, trimming, whitespace collapsing,
 *     duplicate merging, sorting, and `SignedHeaders` generation
 *   - CanonicalRequest hashing, StringToSign (`AWS4-HMAC-SHA256`), 4-step
 *     signing key derivation (`kDate` -> `kRegion` -> `kService` -> `kSigning`)
 *   - Full `Authorization` header builder
 *   - S3 / Cloudflare R2 / MinIO Presigned URL generator supporting
 *     `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`,
 *     `X-Amz-SignedHeaders`, optional `X-Amz-Security-Token`,
 *     `X-Amz-Signature`, and `UNSIGNED-PAYLOAD`
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_SIGV4_SHA256_LEN      32
#define ISURUS_SIGV4_SHA256_HEX_LEN  65 /* 64 lowercase hex chars + NUL */
#define ISURUS_SIGV4_DATE_STAMP_LEN  8  /* YYYYMMDD */
#define ISURUS_SIGV4_AMZ_DATE_LEN    16 /* YYYYMMDDTHHMMSSZ */
#define ISURUS_SIGV4_MAX_EXPIRES     604800U /* 7 days in seconds */
#define ISURUS_SIGV4_MAX_HEADERS     64
#define ISURUS_SIGV4_MAX_QUERY_PARAMS 64
#define ISURUS_SIGV4_EMPTY_SHA256_HEX \
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#define ISURUS_SIGV4_UNSIGNED_PAYLOAD "UNSIGNED-PAYLOAD"
#define ISURUS_SIGV4_ALGORITHM        "AWS4-HMAC-SHA256"
#define ISURUS_SIGV4_TERMINATOR       "aws4_request"

typedef enum {
    ISURUS_SIGV4_OK                  = 0,
    ISURUS_SIGV4_ERR_INVALID_ARG     = -1,
    ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL = -2,
    ISURUS_SIGV4_ERR_INVALID_DATE    = -3,
    ISURUS_SIGV4_ERR_INVALID_EXPIRES = -4,
    ISURUS_SIGV4_ERR_TOO_MANY_ITEMS  = -5,
    ISURUS_SIGV4_ERR_ALLOC           = -6
} isurus_sigv4_err_t;

typedef struct {
    const char *key;
    const char *value;
} isurus_sigv4_kv_t;

typedef struct {
    const char *method;                 /* e.g. "GET", "PUT", "DELETE" */
    const char *uri_path;               /* e.g. "/test.txt" (raw, unencoded) */
    const isurus_sigv4_kv_t *query;     /* optional raw query parameters */
    size_t query_count;
    const isurus_sigv4_kv_t *headers;   /* HTTP headers (must include host) */
    size_t header_count;
    const char *payload_hash_hex;       /* optional; overrides payload/payload_len */
    const uint8_t *payload;             /* optional; used if payload_hash_hex is NULL */
    size_t payload_len;
    const char *access_key;
    const char *secret_key;
    const char *region;                 /* e.g. "us-east-1", "auto" */
    const char *service;                /* e.g. "s3" */
    const char *amz_date;               /* "YYYYMMDDTHHMMSSZ" */
} isurus_sigv4_request_t;

typedef struct {
    const char *scheme;                 /* optional; defaults to "https" */
    const char *host;                   /* required, e.g. "bucket.s3.amazonaws.com" */
    const char *method;                 /* optional; defaults to "GET" */
    const char *uri_path;               /* optional; defaults to "/" */
    const isurus_sigv4_kv_t *query;     /* optional extra query parameters */
    size_t query_count;
    const char *access_key;             /* required */
    const char *secret_key;             /* required */
    const char *security_token;         /* optional (STS / temp credentials) */
    const char *region;                 /* required, e.g. "us-east-1", "auto" */
    const char *service;                /* optional; defaults to "s3" */
    const char *amz_date;               /* required "YYYYMMDDTHHMMSSZ" */
    uint32_t expires_seconds;           /* 1 .. 604800 */
    const char *payload_hash_hex;       /* optional; defaults to "UNSIGNED-PAYLOAD" */
} isurus_sigv4_presign_t;

typedef struct {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t buf[64];
    size_t buf_len;
} isurus_sigv4_sha256_ctx_t;

static inline const char *isurus_sigv4_err_str(isurus_sigv4_err_t err) {
    switch (err) {
        case ISURUS_SIGV4_OK: return "ok";
        case ISURUS_SIGV4_ERR_INVALID_ARG: return "invalid argument";
        case ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL: return "buffer too small";
        case ISURUS_SIGV4_ERR_INVALID_DATE: return "invalid X-Amz-Date format";
        case ISURUS_SIGV4_ERR_INVALID_EXPIRES: return "invalid X-Amz-Expires range";
        case ISURUS_SIGV4_ERR_TOO_MANY_ITEMS: return "too many headers or query params";
        case ISURUS_SIGV4_ERR_ALLOC: return "memory allocation failed";
        default: return "unknown error";
    }
}

/* ── Secure zeroization ──────────────────────────────────────────────────── */

static inline void isurus_sigv4_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;
    if (!p) {
        return;
    }
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
}

/* ── FIPS 180-4 SHA-256 ──────────────────────────────────────────────────── */

static inline uint32_t isurus_sigv4_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t isurus_sigv4_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void isurus_sigv4_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void isurus_sigv4_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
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
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0; i < 16; i++) {
        w[i] = isurus_sigv4_load_be32(block + i * 4);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = isurus_sigv4_rotr32(w[i - 15], 7) ^
                      isurus_sigv4_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = isurus_sigv4_rotr32(w[i - 2], 17) ^
                      isurus_sigv4_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = isurus_sigv4_rotr32(e, 6) ^
                      isurus_sigv4_rotr32(e, 11) ^
                      isurus_sigv4_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = isurus_sigv4_rotr32(a, 2) ^
                      isurus_sigv4_rotr32(a, 13) ^
                      isurus_sigv4_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static inline void isurus_sigv4_sha256_init(isurus_sigv4_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->bit_len = 0;
    ctx->buf_len = 0;
}

static inline void isurus_sigv4_sha256_update(
    isurus_sigv4_sha256_ctx_t *ctx, const uint8_t *data, size_t len
) {
    size_t i = 0;
    if (len == 0 || !data) {
        return;
    }
    ctx->bit_len += (uint64_t)len * 8U;
    if (ctx->buf_len > 0) {
        size_t need = 64 - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64) {
            isurus_sigv4_sha256_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (i + 64 <= len) {
        isurus_sigv4_sha256_compress(ctx->state, data + i);
        i += 64;
    }
    if (i < len) {
        memcpy(ctx->buf, data + i, len - i);
        ctx->buf_len = len - i;
    }
}

static inline void isurus_sigv4_sha256_final(
    isurus_sigv4_sha256_ctx_t *ctx, uint8_t out[ISURUS_SIGV4_SHA256_LEN]
) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56) {
        memset(ctx->buf + ctx->buf_len, 0, 64 - ctx->buf_len);
        isurus_sigv4_sha256_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56 - ctx->buf_len);
    for (i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bit_len >> (56U - i * 8U));
    }
    isurus_sigv4_sha256_compress(ctx->state, ctx->buf);
    for (i = 0; i < 8; i++) {
        isurus_sigv4_store_be32(out + i * 4, ctx->state[i]);
    }
    isurus_sigv4_zeroize(ctx, sizeof(*ctx));
}

static inline void isurus_sigv4_sha256(
    const uint8_t *data, size_t len, uint8_t out[ISURUS_SIGV4_SHA256_LEN]
) {
    isurus_sigv4_sha256_ctx_t ctx;
    isurus_sigv4_sha256_init(&ctx);
    if (data && len > 0) {
        isurus_sigv4_sha256_update(&ctx, data, len);
    }
    isurus_sigv4_sha256_final(&ctx, out);
}

static inline void isurus_sigv4_hex_encode(
    const uint8_t *in, size_t in_len, char *out_hex
) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < in_len; i++) {
        out_hex[i * 2]     = hex[(in[i] >> 4) & 0x0FU];
        out_hex[i * 2 + 1] = hex[in[i] & 0x0FU];
    }
    out_hex[in_len * 2] = '\0';
}

static inline void isurus_sigv4_sha256_hex(
    const uint8_t *data, size_t len, char out_hex[ISURUS_SIGV4_SHA256_HEX_LEN]
) {
    uint8_t digest[ISURUS_SIGV4_SHA256_LEN];
    isurus_sigv4_sha256(data, len, digest);
    isurus_sigv4_hex_encode(digest, ISURUS_SIGV4_SHA256_LEN, out_hex);
}

/* ── RFC 2104 HMAC-SHA256 ────────────────────────────────────────────────── */

static inline void isurus_sigv4_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t out[ISURUS_SIGV4_SHA256_LEN]
) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[ISURUS_SIGV4_SHA256_LEN];
    isurus_sigv4_sha256_ctx_t ctx;
    size_t i;

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        isurus_sigv4_sha256(key, key_len, k_block);
    } else if (key && key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    isurus_sigv4_sha256_init(&ctx);
    isurus_sigv4_sha256_update(&ctx, ipad, 64);
    if (msg && msg_len > 0) {
        isurus_sigv4_sha256_update(&ctx, msg, msg_len);
    }
    isurus_sigv4_sha256_final(&ctx, inner_hash);

    isurus_sigv4_sha256_init(&ctx);
    isurus_sigv4_sha256_update(&ctx, opad, 64);
    isurus_sigv4_sha256_update(&ctx, inner_hash, ISURUS_SIGV4_SHA256_LEN);
    isurus_sigv4_sha256_final(&ctx, out);

    isurus_sigv4_zeroize(k_block, sizeof(k_block));
    isurus_sigv4_zeroize(ipad, sizeof(ipad));
    isurus_sigv4_zeroize(opad, sizeof(opad));
    isurus_sigv4_zeroize(inner_hash, sizeof(inner_hash));
}

/* ── Internal buffer writer & ASCII helpers ──────────────────────────────── */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} isurus_sigv4_buf_t;

static inline void isurus_sigv4_buf_free(isurus_sigv4_buf_t *b) {
    if (b && b->data) {
        free(b->data);
        b->data = NULL;
    }
    if (b) {
        b->len = 0;
        b->cap = 0;
    }
}

static inline isurus_sigv4_err_t isurus_sigv4_buf_reserve(
    isurus_sigv4_buf_t *b, size_t extra
) {
    size_t needed;
    size_t new_cap;
    char *p;
    if (extra > SIZE_MAX - b->len - 1) {
        return ISURUS_SIGV4_ERR_ALLOC;
    }
    needed = b->len + extra + 1;
    if (needed <= b->cap) {
        return ISURUS_SIGV4_OK;
    }
    new_cap = b->cap ? b->cap : 128;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = needed;
            break;
        }
        new_cap *= 2;
    }
    p = (char *)realloc(b->data, new_cap);
    if (!p) {
        return ISURUS_SIGV4_ERR_ALLOC;
    }
    b->data = p;
    b->cap = new_cap;
    return ISURUS_SIGV4_OK;
}

static inline isurus_sigv4_err_t isurus_sigv4_buf_append(
    isurus_sigv4_buf_t *b, const char *s, size_t n
) {
    isurus_sigv4_err_t err = isurus_sigv4_buf_reserve(b, n);
    if (err != ISURUS_SIGV4_OK) {
        return err;
    }
    if (n > 0) {
        memcpy(b->data + b->len, s, n);
        b->len += n;
    }
    b->data[b->len] = '\0';
    return ISURUS_SIGV4_OK;
}

static inline isurus_sigv4_err_t isurus_sigv4_buf_append_cstr(
    isurus_sigv4_buf_t *b, const char *s
) {
    return isurus_sigv4_buf_append(b, s, strlen(s));
}

static inline isurus_sigv4_err_t isurus_sigv4_buf_append_char(
    isurus_sigv4_buf_t *b, char c
) {
    return isurus_sigv4_buf_append(b, &c, 1);
}

static inline bool isurus_sigv4_is_digit(char c) {
    return c >= '0' && c <= '9';
}

static inline char isurus_sigv4_ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static inline isurus_sigv4_err_t isurus_sigv4_copy_out(
    const char *src, size_t src_len, char *out, size_t out_cap, size_t *out_len
) {
    if (out_len) {
        *out_len = src_len;
    }
    if (!out || out_cap < src_len + 1) {
        return ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL;
    }
    if (src_len > 0) {
        memcpy(out, src, src_len);
    }
    out[src_len] = '\0';
    return ISURUS_SIGV4_OK;
}

/* ── Date validation ─────────────────────────────────────────────────────── */

static inline bool isurus_sigv4_validate_amz_date(const char *amz_date) {
    size_t i;
    if (!amz_date || strlen(amz_date) != ISURUS_SIGV4_AMZ_DATE_LEN) {
        return false;
    }
    for (i = 0; i < ISURUS_SIGV4_AMZ_DATE_LEN; i++) {
        if (i == 8) {
            if (amz_date[i] != 'T') return false;
        } else if (i == 15) {
            if (amz_date[i] != 'Z') return false;
        } else {
            if (!isurus_sigv4_is_digit(amz_date[i])) return false;
        }
    }
    return true;
}

/* ── RFC 3986 URI Encoding ───────────────────────────────────────────────── */

static inline bool isurus_sigv4_is_unreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '_' || c == '.' || c == '~';
}

static inline isurus_sigv4_err_t isurus_sigv4_encode_impl(
    const char *src, size_t src_len, bool preserve_slash,
    char *out, size_t out_cap, size_t *out_len
) {
    static const char hex[] = "0123456789ABCDEF";
    size_t i;
    size_t pos = 0;
    if (!src && src_len > 0) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    if (!out) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    for (i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isurus_sigv4_is_unreserved(c) || (preserve_slash && c == '/')) {
            if (pos + 1 >= out_cap) {
                return ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL;
            }
            out[pos++] = (char)c;
        } else {
            if (pos + 3 >= out_cap) {
                return ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL;
            }
            out[pos++] = '%';
            out[pos++] = hex[(c >> 4) & 0x0FU];
            out[pos++] = hex[c & 0x0FU];
        }
    }
    if (pos >= out_cap) {
        return ISURUS_SIGV4_ERR_BUFFER_TOO_SMALL;
    }
    out[pos] = '\0';
    if (out_len) {
        *out_len = pos;
    }
    return ISURUS_SIGV4_OK;
}

static inline isurus_sigv4_err_t isurus_sigv4_encode_uri_path(
    const char *src, size_t src_len,
    char *out, size_t out_cap, size_t *out_len
) {
    return isurus_sigv4_encode_impl(src, src_len, true, out, out_cap, out_len);
}

static inline isurus_sigv4_err_t isurus_sigv4_encode_query_param(
    const char *src, size_t src_len,
    char *out, size_t out_cap, size_t *out_len
) {
    return isurus_sigv4_encode_impl(src, src_len, false, out, out_cap, out_len);
}

static inline isurus_sigv4_err_t isurus_sigv4_buf_append_encoded(
    isurus_sigv4_buf_t *b, const char *src, size_t src_len, bool preserve_slash
) {
    static const char hex[] = "0123456789ABCDEF";
    size_t i;
    isurus_sigv4_err_t err = isurus_sigv4_buf_reserve(b, src_len);
    if (err != ISURUS_SIGV4_OK) {
        return err;
    }
    for (i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isurus_sigv4_is_unreserved(c) || (preserve_slash && c == '/')) {
            err = isurus_sigv4_buf_append_char(b, (char)c);
        } else {
            char enc[3];
            enc[0] = '%';
            enc[1] = hex[(c >> 4) & 0x0FU];
            enc[2] = hex[c & 0x0FU];
            err = isurus_sigv4_buf_append(b, enc, 3);
        }
        if (err != ISURUS_SIGV4_OK) {
            return err;
        }
    }
    return ISURUS_SIGV4_OK;
}

/* ── Canonical Query String ──────────────────────────────────────────────── */

typedef struct {
    isurus_sigv4_buf_t key;
    isurus_sigv4_buf_t val;
} isurus_sigv4_pair_t;

static inline int isurus_sigv4_pair_cmp(const void *a, const void *b) {
    const isurus_sigv4_pair_t *pa = (const isurus_sigv4_pair_t *)a;
    const isurus_sigv4_pair_t *pb = (const isurus_sigv4_pair_t *)b;
    const char *ka = pa->key.data ? pa->key.data : "";
    const char *kb = pb->key.data ? pb->key.data : "";
    int c = strcmp(ka, kb);
    if (c != 0) {
        return c;
    }
    return strcmp(pa->val.data ? pa->val.data : "", pb->val.data ? pb->val.data : "");
}

static inline isurus_sigv4_err_t isurus_sigv4_build_canonical_query_buf(
    const isurus_sigv4_kv_t *params, size_t count, isurus_sigv4_buf_t *out
) {
    isurus_sigv4_pair_t pairs[ISURUS_SIGV4_MAX_QUERY_PARAMS];
    isurus_sigv4_err_t err = ISURUS_SIGV4_OK;
    size_t i;

    if (count > ISURUS_SIGV4_MAX_QUERY_PARAMS) {
        return ISURUS_SIGV4_ERR_TOO_MANY_ITEMS;
    }
    if (count == 0) {
        return isurus_sigv4_buf_append(out, "", 0);
    }
    if (!params) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    memset(pairs, 0, sizeof(pairs));

    for (i = 0; i < count; i++) {
        const char *k = params[i].key ? params[i].key : "";
        const char *v = params[i].value ? params[i].value : "";
        err = isurus_sigv4_buf_append_encoded(&pairs[i].key, k, strlen(k), false);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
        err = isurus_sigv4_buf_append_encoded(&pairs[i].val, v, strlen(v), false);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
    }

    qsort(pairs, count, sizeof(pairs[0]), isurus_sigv4_pair_cmp);

    for (i = 0; i < count; i++) {
        if (i > 0) {
            err = isurus_sigv4_buf_append_char(out, '&');
            if (err != ISURUS_SIGV4_OK) goto cleanup;
        }
        err = isurus_sigv4_buf_append(out, pairs[i].key.data, pairs[i].key.len);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
        err = isurus_sigv4_buf_append_char(out, '=');
        if (err != ISURUS_SIGV4_OK) goto cleanup;
        err = isurus_sigv4_buf_append(out, pairs[i].val.data, pairs[i].val.len);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
    }

cleanup:
    for (i = 0; i < count; i++) {
        isurus_sigv4_buf_free(&pairs[i].key);
        isurus_sigv4_buf_free(&pairs[i].val);
    }
    return err;
}

static inline isurus_sigv4_err_t isurus_sigv4_canonical_query_string(
    const isurus_sigv4_kv_t *params, size_t count,
    char *out, size_t out_cap, size_t *out_len
) {
    isurus_sigv4_buf_t b;
    isurus_sigv4_err_t err;
    memset(&b, 0, sizeof(b));
    err = isurus_sigv4_build_canonical_query_buf(params, count, &b);
    if (err == ISURUS_SIGV4_OK) {
        err = isurus_sigv4_copy_out(b.data ? b.data : "", b.len, out, out_cap, out_len);
    }
    isurus_sigv4_buf_free(&b);
    return err;
}

/* ── Canonical Headers & SignedHeaders ───────────────────────────────────── */

static inline isurus_sigv4_err_t isurus_sigv4_append_trimmed_header_value(
    isurus_sigv4_buf_t *dst, const char *val
) {
    size_t len;
    size_t start = 0;
    size_t end;
    size_t i;
    bool in_ws = false;

    if (!val) {
        return isurus_sigv4_buf_append(dst, "", 0);
    }
    len = strlen(val);
    while (start < len && (val[start] == ' ' || val[start] == '\t')) {
        start++;
    }
    end = len;
    while (end > start && (val[end - 1] == ' ' || val[end - 1] == '\t')) {
        end--;
    }
    for (i = start; i < end; i++) {
        char c = val[i];
        if (c == ' ' || c == '\t') {
            if (!in_ws) {
                isurus_sigv4_err_t err = isurus_sigv4_buf_append_char(dst, ' ');
                if (err != ISURUS_SIGV4_OK) return err;
                in_ws = true;
            }
        } else {
            isurus_sigv4_err_t err = isurus_sigv4_buf_append_char(dst, c);
            if (err != ISURUS_SIGV4_OK) return err;
            in_ws = false;
        }
    }
    return ISURUS_SIGV4_OK;
}

static inline int isurus_sigv4_hdr_cmp(const void *a, const void *b) {
    const isurus_sigv4_pair_t *pa = (const isurus_sigv4_pair_t *)a;
    const isurus_sigv4_pair_t *pb = (const isurus_sigv4_pair_t *)b;
    return strcmp(pa->key.data ? pa->key.data : "", pb->key.data ? pb->key.data : "");
}

static inline isurus_sigv4_err_t isurus_sigv4_build_canonical_headers_buf(
    const isurus_sigv4_kv_t *headers, size_t count,
    isurus_sigv4_buf_t *canon_hdrs_out, isurus_sigv4_buf_t *signed_hdrs_out
) {
    isurus_sigv4_pair_t items[ISURUS_SIGV4_MAX_HEADERS];
    size_t unique_count = 0;
    isurus_sigv4_err_t err = ISURUS_SIGV4_OK;
    size_t i, j;

    if (count == 0 || !headers) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    if (count > ISURUS_SIGV4_MAX_HEADERS) {
        return ISURUS_SIGV4_ERR_TOO_MANY_ITEMS;
    }
    memset(items, 0, sizeof(items));

    for (i = 0; i < count; i++) {
        const char *raw_k = headers[i].key;
        const char *raw_v = headers[i].value ? headers[i].value : "";
        isurus_sigv4_buf_t lower_k;
        isurus_sigv4_buf_t norm_v;
        size_t klen;
        bool merged = false;

        if (!raw_k || raw_k[0] == '\0') {
            err = ISURUS_SIGV4_ERR_INVALID_ARG;
            goto cleanup;
        }
        memset(&lower_k, 0, sizeof(lower_k));
        memset(&norm_v, 0, sizeof(norm_v));

        klen = strlen(raw_k);
        err = isurus_sigv4_buf_reserve(&lower_k, klen);
        if (err != ISURUS_SIGV4_OK) {
            isurus_sigv4_buf_free(&lower_k);
            goto cleanup;
        }
        {
            size_t s = 0, e = klen;
            while (s < e && (raw_k[s] == ' ' || raw_k[s] == '\t')) s++;
            while (e > s && (raw_k[e - 1] == ' ' || raw_k[e - 1] == '\t')) e--;
            if (s == e) {
                isurus_sigv4_buf_free(&lower_k);
                err = ISURUS_SIGV4_ERR_INVALID_ARG;
                goto cleanup;
            }
            for (j = s; j < e; j++) {
                err = isurus_sigv4_buf_append_char(&lower_k, isurus_sigv4_ascii_lower(raw_k[j]));
                if (err != ISURUS_SIGV4_OK) {
                    isurus_sigv4_buf_free(&lower_k);
                    goto cleanup;
                }
            }
        }

        err = isurus_sigv4_append_trimmed_header_value(&norm_v, raw_v);
        if (err != ISURUS_SIGV4_OK) {
            isurus_sigv4_buf_free(&lower_k);
            isurus_sigv4_buf_free(&norm_v);
            goto cleanup;
        }

        for (j = 0; j < unique_count; j++) {
            if (strcmp(items[j].key.data, lower_k.data) == 0) {
                err = isurus_sigv4_buf_append_char(&items[j].val, ',');
                if (err == ISURUS_SIGV4_OK) {
                    err = isurus_sigv4_buf_append(&items[j].val, norm_v.data ? norm_v.data : "", norm_v.len);
                }
                isurus_sigv4_buf_free(&lower_k);
                isurus_sigv4_buf_free(&norm_v);
                if (err != ISURUS_SIGV4_OK) goto cleanup;
                merged = true;
                break;
            }
        }

        if (!merged) {
            items[unique_count].key = lower_k;
            items[unique_count].val = norm_v;
            unique_count++;
        }
    }

    qsort(items, unique_count, sizeof(items[0]), isurus_sigv4_hdr_cmp);

    for (i = 0; i < unique_count; i++) {
        err = isurus_sigv4_buf_append(canon_hdrs_out, items[i].key.data, items[i].key.len);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
        err = isurus_sigv4_buf_append_char(canon_hdrs_out, ':');
        if (err != ISURUS_SIGV4_OK) goto cleanup;
        err = isurus_sigv4_buf_append(canon_hdrs_out,
                                      items[i].val.data ? items[i].val.data : "",
                                      items[i].val.len);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
        err = isurus_sigv4_buf_append_char(canon_hdrs_out, '\n');
        if (err != ISURUS_SIGV4_OK) goto cleanup;

        if (i > 0) {
            err = isurus_sigv4_buf_append_char(signed_hdrs_out, ';');
            if (err != ISURUS_SIGV4_OK) goto cleanup;
        }
        err = isurus_sigv4_buf_append(signed_hdrs_out, items[i].key.data, items[i].key.len);
        if (err != ISURUS_SIGV4_OK) goto cleanup;
    }

cleanup:
    for (i = 0; i < unique_count; i++) {
        isurus_sigv4_buf_free(&items[i].key);
        isurus_sigv4_buf_free(&items[i].val);
    }
    return err;
}

static inline isurus_sigv4_err_t isurus_sigv4_canonical_headers(
    const isurus_sigv4_kv_t *headers, size_t count,
    char *canon_out, size_t canon_cap, size_t *canon_len,
    char *signed_out, size_t signed_cap, size_t *signed_len
) {
    isurus_sigv4_buf_t ch, sh;
    isurus_sigv4_err_t err;
    memset(&ch, 0, sizeof(ch));
    memset(&sh, 0, sizeof(sh));
    err = isurus_sigv4_build_canonical_headers_buf(headers, count, &ch, &sh);
    if (err == ISURUS_SIGV4_OK) {
        err = isurus_sigv4_copy_out(ch.data ? ch.data : "", ch.len, canon_out, canon_cap, canon_len);
    }
    if (err == ISURUS_SIGV4_OK) {
        err = isurus_sigv4_copy_out(sh.data ? sh.data : "", sh.len, signed_out, signed_cap, signed_len);
    }
    isurus_sigv4_buf_free(&ch);
    isurus_sigv4_buf_free(&sh);
    return err;
}

/* ── 4-Step Signing Key Derivation ───────────────────────────────────────── */

static inline isurus_sigv4_err_t isurus_sigv4_derive_signing_key(
    const char *secret_key,
    const char *date_stamp,
    const char *region,
    const char *service,
    uint8_t out_key[ISURUS_SIGV4_SHA256_LEN]
) {
    size_t sk_len;
    size_t ksecret_len;
    uint8_t *ksecret = NULL;
    uint8_t k_date[ISURUS_SIGV4_SHA256_LEN];
    uint8_t k_region[ISURUS_SIGV4_SHA256_LEN];
    uint8_t k_service[ISURUS_SIGV4_SHA256_LEN];

    if (!secret_key || !date_stamp || !region || !service || !out_key) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    if (strlen(date_stamp) != ISURUS_SIGV4_DATE_STAMP_LEN) {
        return ISURUS_SIGV4_ERR_INVALID_DATE;
    }

    sk_len = strlen(secret_key);
    if (sk_len > SIZE_MAX - 4) {
        return ISURUS_SIGV4_ERR_ALLOC;
    }
    ksecret_len = 4 + sk_len;
    ksecret = (uint8_t *)malloc(ksecret_len);
    if (!ksecret) {
        return ISURUS_SIGV4_ERR_ALLOC;
    }
    memcpy(ksecret, "AWS4", 4);
    memcpy(ksecret + 4, secret_key, sk_len);

    isurus_sigv4_hmac_sha256(ksecret, ksecret_len,
                             (const uint8_t *)date_stamp, ISURUS_SIGV4_DATE_STAMP_LEN,
                             k_date);
    isurus_sigv4_hmac_sha256(k_date, ISURUS_SIGV4_SHA256_LEN,
                             (const uint8_t *)region, strlen(region),
                             k_region);
    isurus_sigv4_hmac_sha256(k_region, ISURUS_SIGV4_SHA256_LEN,
                             (const uint8_t *)service, strlen(service),
                             k_service);
    isurus_sigv4_hmac_sha256(k_service, ISURUS_SIGV4_SHA256_LEN,
                             (const uint8_t *)ISURUS_SIGV4_TERMINATOR,
                             sizeof(ISURUS_SIGV4_TERMINATOR) - 1,
                             out_key);

    isurus_sigv4_zeroize(ksecret, ksecret_len);
    free(ksecret);
    isurus_sigv4_zeroize(k_date, sizeof(k_date));
    isurus_sigv4_zeroize(k_region, sizeof(k_region));
    isurus_sigv4_zeroize(k_service, sizeof(k_service));
    return ISURUS_SIGV4_OK;
}

/* ── Canonical Request Hash & StringToSign ───────────────────────────────── */

static inline isurus_sigv4_err_t isurus_sigv4_hash_canonical_request(
    const char *method,
    const char *canonical_uri,
    const char *canonical_query,
    const char *canonical_headers,
    const char *signed_headers,
    const char *payload_hash_hex,
    char out_hex[ISURUS_SIGV4_SHA256_HEX_LEN]
) {
    isurus_sigv4_sha256_ctx_t ctx;
    uint8_t digest[ISURUS_SIGV4_SHA256_LEN];
    const uint8_t nl = '\n';

    if (!method || !canonical_uri || !canonical_query ||
        !canonical_headers || !signed_headers || !payload_hash_hex || !out_hex) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }

    isurus_sigv4_sha256_init(&ctx);
    isurus_sigv4_sha256_update(&ctx, (const uint8_t *)method, strlen(method));
    isurus_sigv4_sha256_update(&ctx, &nl, 1);
    isurus_sigv4_sha256_update(&ctx, (const uint8_t *)canonical_uri, strlen(canonical_uri));
    isurus_sigv4_sha256_update(&ctx, &nl, 1);
    isurus_sigv4_sha256_update(&ctx, (const uint8_t *)canonical_query, strlen(canonical_query));
    isurus_sigv4_sha256_update(&ctx, &nl, 1);
    isurus_sigv4_sha256_update(&ctx, (const uint8_t *)canonical_headers, strlen(canonical_headers));
    isurus_sigv4_sha256_update(&ctx, &nl, 1);
    isurus_sigv4_sha256_update(&ctx, (const uint8_t *)signed_headers, strlen(signed_headers));
    isurus_sigv4_sha256_update(&ctx, &nl, 1);
    isurus_sigv4_sha256_update(&ctx, (const uint8_t *)payload_hash_hex, strlen(payload_hash_hex));
    isurus_sigv4_sha256_final(&ctx, digest);

    isurus_sigv4_hex_encode(digest, ISURUS_SIGV4_SHA256_LEN, out_hex);
    return ISURUS_SIGV4_OK;
}

static inline isurus_sigv4_err_t isurus_sigv4_sign_string_to_sign(
    const char *secret_key,
    const char *amz_date,
    const char *region,
    const char *service,
    const char *canonical_req_hash_hex,
    char out_sig_hex[ISURUS_SIGV4_SHA256_HEX_LEN]
) {
    char date_stamp[ISURUS_SIGV4_DATE_STAMP_LEN + 1];
    isurus_sigv4_buf_t sts;
    uint8_t signing_key[ISURUS_SIGV4_SHA256_LEN];
    uint8_t sig_raw[ISURUS_SIGV4_SHA256_LEN];
    isurus_sigv4_err_t err;

    if (!isurus_sigv4_validate_amz_date(amz_date)) {
        return ISURUS_SIGV4_ERR_INVALID_DATE;
    }
    memcpy(date_stamp, amz_date, ISURUS_SIGV4_DATE_STAMP_LEN);
    date_stamp[ISURUS_SIGV4_DATE_STAMP_LEN] = '\0';

    memset(&sts, 0, sizeof(sts));
    err = isurus_sigv4_buf_append_cstr(&sts, ISURUS_SIGV4_ALGORITHM "\n");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&sts, amz_date);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&sts, '\n');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&sts, date_stamp);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&sts, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&sts, region);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&sts, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&sts, service);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&sts, "/" ISURUS_SIGV4_TERMINATOR "\n");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&sts, canonical_req_hash_hex);
    if (err != ISURUS_SIGV4_OK) {
        isurus_sigv4_buf_free(&sts);
        return err;
    }

    err = isurus_sigv4_derive_signing_key(secret_key, date_stamp, region, service, signing_key);
    if (err != ISURUS_SIGV4_OK) {
        isurus_sigv4_buf_free(&sts);
        return err;
    }

    isurus_sigv4_hmac_sha256(signing_key, ISURUS_SIGV4_SHA256_LEN,
                             (const uint8_t *)sts.data, sts.len, sig_raw);
    isurus_sigv4_hex_encode(sig_raw, ISURUS_SIGV4_SHA256_LEN, out_sig_hex);

    isurus_sigv4_zeroize(signing_key, sizeof(signing_key));
    isurus_sigv4_zeroize(sig_raw, sizeof(sig_raw));
    isurus_sigv4_buf_free(&sts);
    return ISURUS_SIGV4_OK;
}

/* ── Full Authorization Header Builder ───────────────────────────────────── */

static inline isurus_sigv4_err_t isurus_sigv4_sign_request(
    const isurus_sigv4_request_t *req,
    char *auth_out, size_t auth_cap, size_t *auth_len,
    char sig_hex_out[ISURUS_SIGV4_SHA256_HEX_LEN]
) {
    char date_stamp[ISURUS_SIGV4_DATE_STAMP_LEN + 1];
    char payload_hash_buf[ISURUS_SIGV4_SHA256_HEX_LEN];
    const char *payload_hash;
    char canon_req_hash[ISURUS_SIGV4_SHA256_HEX_LEN];
    char sig_hex[ISURUS_SIGV4_SHA256_HEX_LEN];
    const char *raw_path;
    isurus_sigv4_buf_t canon_uri, canon_query, canon_hdrs, signed_hdrs, auth_buf;
    isurus_sigv4_err_t err;

    if (!req || !req->method || !req->access_key || !req->secret_key ||
        !req->region || !req->service || !req->amz_date || !req->headers ||
        req->header_count == 0) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    if (!isurus_sigv4_validate_amz_date(req->amz_date)) {
        return ISURUS_SIGV4_ERR_INVALID_DATE;
    }
    memcpy(date_stamp, req->amz_date, ISURUS_SIGV4_DATE_STAMP_LEN);
    date_stamp[ISURUS_SIGV4_DATE_STAMP_LEN] = '\0';

    if (req->payload_hash_hex && req->payload_hash_hex[0] != '\0') {
        payload_hash = req->payload_hash_hex;
    } else if (req->payload && req->payload_len > 0) {
        isurus_sigv4_sha256_hex(req->payload, req->payload_len, payload_hash_buf);
        payload_hash = payload_hash_buf;
    } else {
        payload_hash = ISURUS_SIGV4_EMPTY_SHA256_HEX;
    }

    memset(&canon_uri, 0, sizeof(canon_uri));
    memset(&canon_query, 0, sizeof(canon_query));
    memset(&canon_hdrs, 0, sizeof(canon_hdrs));
    memset(&signed_hdrs, 0, sizeof(signed_hdrs));
    memset(&auth_buf, 0, sizeof(auth_buf));

    raw_path = (req->uri_path && req->uri_path[0] != '\0') ? req->uri_path : "/";
    if (raw_path[0] != '/') {
        err = isurus_sigv4_buf_append_char(&canon_uri, '/');
        if (err != ISURUS_SIGV4_OK) goto cleanup;
    }
    err = isurus_sigv4_buf_append_encoded(&canon_uri, raw_path, strlen(raw_path), true);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_build_canonical_query_buf(req->query, req->query_count, &canon_query);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_build_canonical_headers_buf(req->headers, req->header_count,
                                                   &canon_hdrs, &signed_hdrs);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_hash_canonical_request(
        req->method,
        canon_uri.data ? canon_uri.data : "/",
        canon_query.data ? canon_query.data : "",
        canon_hdrs.data ? canon_hdrs.data : "",
        signed_hdrs.data ? signed_hdrs.data : "",
        payload_hash,
        canon_req_hash);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_sign_string_to_sign(req->secret_key, req->amz_date,
                                           req->region, req->service,
                                           canon_req_hash, sig_hex);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_buf_append_cstr(&auth_buf, ISURUS_SIGV4_ALGORITHM " Credential=");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, req->access_key);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&auth_buf, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, date_stamp);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&auth_buf, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, req->region);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&auth_buf, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, req->service);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, "/" ISURUS_SIGV4_TERMINATOR ", SignedHeaders=");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append(&auth_buf, signed_hdrs.data, signed_hdrs.len);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, ", Signature=");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&auth_buf, sig_hex);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    if (auth_out) {
        err = isurus_sigv4_copy_out(auth_buf.data, auth_buf.len, auth_out, auth_cap, auth_len);
    } else if (auth_len) {
        *auth_len = auth_buf.len;
    }
    if (err == ISURUS_SIGV4_OK && sig_hex_out) {
        memcpy(sig_hex_out, sig_hex, ISURUS_SIGV4_SHA256_HEX_LEN);
    }

cleanup:
    isurus_sigv4_buf_free(&canon_uri);
    isurus_sigv4_buf_free(&canon_query);
    isurus_sigv4_buf_free(&canon_hdrs);
    isurus_sigv4_buf_free(&signed_hdrs);
    isurus_sigv4_buf_free(&auth_buf);
    isurus_sigv4_zeroize(sig_hex, sizeof(sig_hex));
    return err;
}

/* ── S3 / R2 / MinIO Presigned URL Generator ─────────────────────────────── */

static inline isurus_sigv4_err_t isurus_sigv4_presign_url(
    const isurus_sigv4_presign_t *req,
    char *url_out, size_t url_cap, size_t *url_len,
    char sig_hex_out[ISURUS_SIGV4_SHA256_HEX_LEN]
) {
    const char *scheme;
    const char *method;
    const char *service;
    const char *raw_path;
    const char *payload_hash;
    char date_stamp[ISURUS_SIGV4_DATE_STAMP_LEN + 1];
    char expires_str[16];
    char canon_req_hash[ISURUS_SIGV4_SHA256_HEX_LEN];
    char sig_hex[ISURUS_SIGV4_SHA256_HEX_LEN];
    isurus_sigv4_kv_t all_query[ISURUS_SIGV4_MAX_QUERY_PARAMS];
    isurus_sigv4_kv_t host_hdr[1];
    size_t qcount = 0;
    size_t i;
    isurus_sigv4_buf_t credential, canon_uri, canon_query, canon_hdrs, signed_hdrs, url_buf;
    isurus_sigv4_err_t err;

    if (!req || !req->host || req->host[0] == '\0' ||
        !req->access_key || !req->secret_key ||
        !req->region || !req->amz_date || !url_out) {
        return ISURUS_SIGV4_ERR_INVALID_ARG;
    }
    if (!isurus_sigv4_validate_amz_date(req->amz_date)) {
        return ISURUS_SIGV4_ERR_INVALID_DATE;
    }
    if (req->expires_seconds == 0 || req->expires_seconds > ISURUS_SIGV4_MAX_EXPIRES) {
        return ISURUS_SIGV4_ERR_INVALID_EXPIRES;
    }

    {
        size_t extra_params = 5 + ((req->security_token && req->security_token[0] != '\0') ? 1U : 0U);
        if (req->query_count > ISURUS_SIGV4_MAX_QUERY_PARAMS - extra_params) {
            return ISURUS_SIGV4_ERR_TOO_MANY_ITEMS;
        }
    }

    scheme = (req->scheme && req->scheme[0] != '\0') ? req->scheme : "https";
    method = (req->method && req->method[0] != '\0') ? req->method : "GET";
    service = (req->service && req->service[0] != '\0') ? req->service : "s3";
    raw_path = (req->uri_path && req->uri_path[0] != '\0') ? req->uri_path : "/";
    payload_hash = (req->payload_hash_hex && req->payload_hash_hex[0] != '\0')
                   ? req->payload_hash_hex
                   : ISURUS_SIGV4_UNSIGNED_PAYLOAD;

    memcpy(date_stamp, req->amz_date, ISURUS_SIGV4_DATE_STAMP_LEN);
    date_stamp[ISURUS_SIGV4_DATE_STAMP_LEN] = '\0';
    snprintf(expires_str, sizeof(expires_str), "%u", (unsigned)req->expires_seconds);

    memset(&credential, 0, sizeof(credential));
    memset(&canon_uri, 0, sizeof(canon_uri));
    memset(&canon_query, 0, sizeof(canon_query));
    memset(&canon_hdrs, 0, sizeof(canon_hdrs));
    memset(&signed_hdrs, 0, sizeof(signed_hdrs));
    memset(&url_buf, 0, sizeof(url_buf));

    err = isurus_sigv4_buf_append_cstr(&credential, req->access_key);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&credential, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&credential, date_stamp);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&credential, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&credential, req->region);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&credential, '/');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&credential, service);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&credential, "/" ISURUS_SIGV4_TERMINATOR);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    all_query[qcount].key = "X-Amz-Algorithm";     all_query[qcount].value = ISURUS_SIGV4_ALGORITHM; qcount++;
    all_query[qcount].key = "X-Amz-Credential";    all_query[qcount].value = credential.data;        qcount++;
    all_query[qcount].key = "X-Amz-Date";          all_query[qcount].value = req->amz_date;          qcount++;
    all_query[qcount].key = "X-Amz-Expires";       all_query[qcount].value = expires_str;            qcount++;
    all_query[qcount].key = "X-Amz-SignedHeaders"; all_query[qcount].value = "host";                 qcount++;
    if (req->security_token && req->security_token[0] != '\0') {
        all_query[qcount].key = "X-Amz-Security-Token";
        all_query[qcount].value = req->security_token;
        qcount++;
    }
    for (i = 0; i < req->query_count; i++) {
        all_query[qcount++] = req->query[i];
    }

    if (raw_path[0] != '/') {
        err = isurus_sigv4_buf_append_char(&canon_uri, '/');
        if (err != ISURUS_SIGV4_OK) goto cleanup;
    }
    err = isurus_sigv4_buf_append_encoded(&canon_uri, raw_path, strlen(raw_path), true);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_build_canonical_query_buf(all_query, qcount, &canon_query);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    host_hdr[0].key = "host";
    host_hdr[0].value = req->host;
    err = isurus_sigv4_build_canonical_headers_buf(host_hdr, 1, &canon_hdrs, &signed_hdrs);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_hash_canonical_request(
        method,
        canon_uri.data ? canon_uri.data : "/",
        canon_query.data ? canon_query.data : "",
        canon_hdrs.data ? canon_hdrs.data : "",
        signed_hdrs.data ? signed_hdrs.data : "",
        payload_hash,
        canon_req_hash);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_sign_string_to_sign(req->secret_key, req->amz_date,
                                           req->region, service,
                                           canon_req_hash, sig_hex);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_buf_append_cstr(&url_buf, scheme);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&url_buf, "://");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&url_buf, req->host);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append(&url_buf, canon_uri.data, canon_uri.len);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_char(&url_buf, '?');
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append(&url_buf, canon_query.data, canon_query.len);
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&url_buf, "&X-Amz-Signature=");
    if (err == ISURUS_SIGV4_OK) err = isurus_sigv4_buf_append_cstr(&url_buf, sig_hex);
    if (err != ISURUS_SIGV4_OK) goto cleanup;

    err = isurus_sigv4_copy_out(url_buf.data, url_buf.len, url_out, url_cap, url_len);
    if (err == ISURUS_SIGV4_OK && sig_hex_out) {
        memcpy(sig_hex_out, sig_hex, ISURUS_SIGV4_SHA256_HEX_LEN);
    }

cleanup:
    isurus_sigv4_buf_free(&credential);
    isurus_sigv4_buf_free(&canon_uri);
    isurus_sigv4_buf_free(&canon_query);
    isurus_sigv4_buf_free(&canon_hdrs);
    isurus_sigv4_buf_free(&signed_hdrs);
    isurus_sigv4_buf_free(&url_buf);
    isurus_sigv4_zeroize(sig_hex, sizeof(sig_hex));
    return err;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_S3_SIGV4_H */
