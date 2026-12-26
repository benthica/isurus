#ifndef ISURUS_WEBHOOK_SEC_H
#define ISURUS_WEBHOOK_SEC_H

/*
 * isurus_webhook_sec.h — Self-contained, strict ISO C99 production webhook
 * signer/verifier, bounded replay-deduplication guard, and SSRF destination
 * IP/URL blocker (zero external dependencies).
 *
 * All symbols are namespaced `isurus_wh_*` / `ISURUS_WH_*` so there is zero
 * collision when co-included with `runtime/isurus_rt.h`.
 *
 * Features:
 *   - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 + volatile zeroization
 *   - Constant-time byte and hex comparison
 *   - Stripe-style webhook signature (`t=<unix_ts>,v1=<hmac_hex>`) signer and
 *     verifier supporting multi-signature rotation (`v1=...,v1=...`),
 *     configurable timestamp tolerance (default 300s), and expired/future
 *     timestamp rejection
 *   - GitHub-style webhook signature (`sha256=<hmac_hex>`) signer & verifier
 *   - Bounded replay-deduplication ring (`event_id` with TTL expiry)
 *   - Strict SSRF destination IP/URL validator blocking loopback, RFC1918
 *     private, CGNAT, link-local / cloud metadata, ULA, unspecified,
 *     multicast/reserved, IPv4-mapped IPv6 (`::ffff:127.0.0.1`,
 *     `::ffff:169.254.169.254`), NAT64/IPv4-compatible, obfuscated numeric
 *     IPv4 encodings, userinfo `@` bypasses, and non-`https://` schemes
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_WH_SHA256_LEN            32
#define ISURUS_WH_SHA256_HEX_LEN        65 /* 64 lowercase hex chars + NUL */
#define ISURUS_WH_HMAC_BLOCK_LEN        64
#define ISURUS_WH_DEFAULT_TOLERANCE_SEC 300
#define ISURUS_WH_MAX_EVENT_ID_LEN      128

typedef enum {
    ISURUS_WH_OK                    = 0,
    ISURUS_WH_ERR_INVALID_ARG       = -1,
    ISURUS_WH_ERR_BUFFER_TOO_SMALL  = -2,
    ISURUS_WH_ERR_BAD_FORMAT        = -3,
    ISURUS_WH_ERR_BAD_SIGNATURE     = -4,
    ISURUS_WH_ERR_TIMESTAMP_EXPIRED = -5,
    ISURUS_WH_ERR_TIMESTAMP_FUTURE  = -6,
    ISURUS_WH_ERR_REPLAY            = -7,
    ISURUS_WH_ERR_SSRF_SCHEME       = -8,
    ISURUS_WH_ERR_SSRF_HOST         = -9,
    ISURUS_WH_ERR_SSRF_BLOCKED_IP   = -10
} isurus_wh_err_t;

/* ------------------------------------------------------------------------- */
/* Utility & Constant-Time Helpers                                           */
/* ------------------------------------------------------------------------- */

static inline void isurus_wh_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static inline bool isurus_wh_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    size_t i;
    if (!a || !b) {
        return false;
    }
    for (i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static inline uint8_t isurus_wh_ascii_lower_u8(uint8_t c) {
    uint8_t is_upper = (uint8_t)((c >= (uint8_t)'A') & (c <= (uint8_t)'Z'));
    return (uint8_t)(c | (uint8_t)(is_upper << 5));
}

static inline bool isurus_wh_is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* Constant-time case-insensitive ASCII hex compare of exact length `len`. */
static inline bool isurus_wh_ct_hexeq(const char *a, const char *b, size_t len) {
    uint8_t diff = 0;
    uint8_t valid = 1;
    size_t i;
    if (!a || !b) {
        return false;
    }
    for (i = 0; i < len; i++) {
        uint8_t ca = isurus_wh_ascii_lower_u8((uint8_t)a[i]);
        uint8_t cb = isurus_wh_ascii_lower_u8((uint8_t)b[i]);
        uint8_t va = (uint8_t)(((ca >= '0') & (ca <= '9')) | ((ca >= 'a') & (ca <= 'f')));
        uint8_t vb = (uint8_t)(((cb >= '0') & (cb <= '9')) | ((cb >= 'a') & (cb <= 'f')));
        valid &= (uint8_t)(va & vb);
        diff |= (uint8_t)(ca ^ cb);
    }
    return (valid != 0) && (diff == 0);
}

static inline int isurus_wh_to_hex(
    const uint8_t *in,
    size_t in_len,
    char *out,
    size_t out_size
) {
    static const char k_hex[] = "0123456789abcdef";
    size_t i;
    if ((!in && in_len > 0) || !out) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    if (out_size < in_len * 2U + 1U) {
        return ISURUS_WH_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0; i < in_len; i++) {
        out[i * 2U]      = k_hex[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = k_hex[in[i] & 0x0fU];
    }
    out[in_len * 2U] = '\0';
    return ISURUS_WH_OK;
}

/* ------------------------------------------------------------------------- */
/* Self-contained SHA-256 (FIPS 180-4) & HMAC-SHA256 (RFC 2104)              */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} isurus_wh_sha256_ctx_t;

static inline uint32_t isurus_wh_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline void isurus_wh_sha256_transform(
    isurus_wh_sha256_ctx_t *ctx,
    const uint8_t block[64]
) {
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
        size_t j = i * 4U;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               ((uint32_t)block[j + 3U]);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = isurus_wh_rotr32(w[i - 15], 7) ^
                      isurus_wh_rotr32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = isurus_wh_rotr32(w[i - 2], 17) ^
                      isurus_wh_rotr32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = isurus_wh_rotr32(e, 6) ^
                      isurus_wh_rotr32(e, 11) ^
                      isurus_wh_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = isurus_wh_rotr32(a, 2) ^
                      isurus_wh_rotr32(a, 13) ^
                      isurus_wh_rotr32(a, 22);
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

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static inline void isurus_wh_sha256_init(isurus_wh_sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
}

static inline void isurus_wh_sha256_update(
    isurus_wh_sha256_ctx_t *ctx,
    const uint8_t *data,
    size_t len
) {
    size_t i;
    for (i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64U) {
            isurus_wh_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512U;
            ctx->datalen = 0;
        }
    }
}

static inline void isurus_wh_sha256_final(
    isurus_wh_sha256_ctx_t *ctx,
    uint8_t out[ISURUS_WH_SHA256_LEN]
) {
    size_t i = ctx->datalen;

    if (ctx->datalen < 56U) {
        ctx->data[i++] = 0x80U;
        while (i < 56U) {
            ctx->data[i++] = 0x00U;
        }
    } else {
        ctx->data[i++] = 0x80U;
        while (i < 64U) {
            ctx->data[i++] = 0x00U;
        }
        isurus_wh_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56U);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8U;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    isurus_wh_sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4U; i++) {
        uint32_t shift = (uint32_t)(24U - i * 8U);
        out[i]       = (uint8_t)((ctx->state[0] >> shift) & 0xffU);
        out[i + 4U]  = (uint8_t)((ctx->state[1] >> shift) & 0xffU);
        out[i + 8U]  = (uint8_t)((ctx->state[2] >> shift) & 0xffU);
        out[i + 12U] = (uint8_t)((ctx->state[3] >> shift) & 0xffU);
        out[i + 16U] = (uint8_t)((ctx->state[4] >> shift) & 0xffU);
        out[i + 20U] = (uint8_t)((ctx->state[5] >> shift) & 0xffU);
        out[i + 24U] = (uint8_t)((ctx->state[6] >> shift) & 0xffU);
        out[i + 28U] = (uint8_t)((ctx->state[7] >> shift) & 0xffU);
    }

    isurus_wh_zeroize(ctx, sizeof(*ctx));
}

static inline void isurus_wh_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t out[ISURUS_WH_SHA256_LEN]
) {
    isurus_wh_sha256_ctx_t ctx;
    isurus_wh_sha256_init(&ctx);
    if (data && len > 0) {
        isurus_wh_sha256_update(&ctx, data, len);
    }
    isurus_wh_sha256_final(&ctx, out);
}

static inline void isurus_wh_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t out[ISURUS_WH_SHA256_LEN]
) {
    uint8_t k_block[ISURUS_WH_HMAC_BLOCK_LEN];
    uint8_t ipad[ISURUS_WH_HMAC_BLOCK_LEN];
    uint8_t opad[ISURUS_WH_HMAC_BLOCK_LEN];
    uint8_t inner[ISURUS_WH_SHA256_LEN];
    isurus_wh_sha256_ctx_t ctx;
    size_t i;

    memset(k_block, 0, sizeof(k_block));
    if (key && key_len > 0) {
        if (key_len > ISURUS_WH_HMAC_BLOCK_LEN) {
            isurus_wh_sha256(key, key_len, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }

    for (i = 0; i < ISURUS_WH_HMAC_BLOCK_LEN; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    isurus_wh_sha256_init(&ctx);
    isurus_wh_sha256_update(&ctx, ipad, sizeof(ipad));
    if (msg && msg_len > 0) {
        isurus_wh_sha256_update(&ctx, msg, msg_len);
    }
    isurus_wh_sha256_final(&ctx, inner);

    isurus_wh_sha256_init(&ctx);
    isurus_wh_sha256_update(&ctx, opad, sizeof(opad));
    isurus_wh_sha256_update(&ctx, inner, sizeof(inner));
    isurus_wh_sha256_final(&ctx, out);

    isurus_wh_zeroize(k_block, sizeof(k_block));
    isurus_wh_zeroize(ipad, sizeof(ipad));
    isurus_wh_zeroize(opad, sizeof(opad));
    isurus_wh_zeroize(inner, sizeof(inner));
}

/* ------------------------------------------------------------------------- */
/* Stripe-style Webhook Signer & Verifier (`t=<unix_ts>,v1=<hmac_hex>`)      */
/* ------------------------------------------------------------------------- */

static inline int isurus_wh_stripe_hmac_hex(
    const uint8_t *secret,
    size_t secret_len,
    const char *ts_str,
    size_t ts_len,
    const uint8_t *payload,
    size_t payload_len,
    char out_hex[ISURUS_WH_SHA256_HEX_LEN]
) {
    uint8_t k_block[ISURUS_WH_HMAC_BLOCK_LEN];
    uint8_t ipad[ISURUS_WH_HMAC_BLOCK_LEN];
    uint8_t opad[ISURUS_WH_HMAC_BLOCK_LEN];
    uint8_t inner[ISURUS_WH_SHA256_LEN];
    uint8_t mac[ISURUS_WH_SHA256_LEN];
    uint8_t dot = (uint8_t)'.';
    isurus_wh_sha256_ctx_t ctx;
    size_t i;
    int rc;

    memset(k_block, 0, sizeof(k_block));
    if (secret && secret_len > 0) {
        if (secret_len > ISURUS_WH_HMAC_BLOCK_LEN) {
            isurus_wh_sha256(secret, secret_len, k_block);
        } else {
            memcpy(k_block, secret, secret_len);
        }
    }

    for (i = 0; i < ISURUS_WH_HMAC_BLOCK_LEN; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    isurus_wh_sha256_init(&ctx);
    isurus_wh_sha256_update(&ctx, ipad, sizeof(ipad));
    isurus_wh_sha256_update(&ctx, (const uint8_t *)ts_str, ts_len);
    isurus_wh_sha256_update(&ctx, &dot, 1U);
    if (payload && payload_len > 0) {
        isurus_wh_sha256_update(&ctx, payload, payload_len);
    }
    isurus_wh_sha256_final(&ctx, inner);

    isurus_wh_sha256_init(&ctx);
    isurus_wh_sha256_update(&ctx, opad, sizeof(opad));
    isurus_wh_sha256_update(&ctx, inner, sizeof(inner));
    isurus_wh_sha256_final(&ctx, mac);

    rc = isurus_wh_to_hex(mac, sizeof(mac), out_hex, ISURUS_WH_SHA256_HEX_LEN);

    isurus_wh_zeroize(k_block, sizeof(k_block));
    isurus_wh_zeroize(ipad, sizeof(ipad));
    isurus_wh_zeroize(opad, sizeof(opad));
    isurus_wh_zeroize(inner, sizeof(inner));
    isurus_wh_zeroize(mac, sizeof(mac));
    return rc;
}

static inline int isurus_wh_format_u64(uint64_t val, char *buf, size_t buf_size) {
    char tmp[24];
    size_t n = 0;
    size_t i;
    if (!buf || buf_size < 2U) {
        return ISURUS_WH_ERR_BUFFER_TOO_SMALL;
    }
    if (val == 0U) {
        buf[0] = '0';
        buf[1] = '\0';
        return 1;
    }
    while (val > 0U) {
        tmp[n++] = (char)('0' + (char)(val % 10U));
        val /= 10U;
    }
    if (n + 1U > buf_size) {
        return ISURUS_WH_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0; i < n; i++) {
        buf[i] = tmp[n - 1U - i];
    }
    buf[n] = '\0';
    return (int)n;
}

static inline int isurus_wh_parse_ts(const char *s, size_t len, int64_t *out) {
    uint64_t acc = 0;
    size_t i;
    if (!s || len == 0 || !out) {
        return ISURUS_WH_ERR_BAD_FORMAT;
    }
    for (i = 0; i < len; i++) {
        unsigned d;
        if (s[i] < '0' || s[i] > '9') {
            return ISURUS_WH_ERR_BAD_FORMAT;
        }
        d = (unsigned)(s[i] - '0');
        if (acc > ((uint64_t)INT64_MAX - (uint64_t)d) / 10U) {
            return ISURUS_WH_ERR_BAD_FORMAT;
        }
        acc = acc * 10U + (uint64_t)d;
    }
    *out = (int64_t)acc;
    return ISURUS_WH_OK;
}

static inline void isurus_wh_trim_slice(const char **p, size_t *len) {
    const char *s = *p;
    size_t n = *len;
    while (n > 0 && (s[0] == ' ' || s[0] == '\t')) {
        s++;
        n--;
    }
    while (n > 0 && (s[n - 1U] == ' ' || s[n - 1U] == '\t')) {
        n--;
    }
    *p = s;
    *len = n;
}

static inline int isurus_wh_stripe_sign_multi(
    const uint8_t *const *secrets,
    const size_t *secret_lens,
    size_t secret_count,
    int64_t timestamp,
    const uint8_t *payload,
    size_t payload_len,
    char *out_header,
    size_t out_size
) {
    char ts_buf[24];
    int ts_len;
    size_t pos = 0;
    size_t i;

    if (!secrets || !secret_lens || secret_count == 0 || !out_header || timestamp < 0) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    if (!payload && payload_len > 0) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }

    ts_len = isurus_wh_format_u64((uint64_t)timestamp, ts_buf, sizeof(ts_buf));
    if (ts_len < 0) {
        return ts_len;
    }

    if (pos + 2U + (size_t)ts_len + 1U > out_size) {
        return ISURUS_WH_ERR_BUFFER_TOO_SMALL;
    }
    out_header[pos++] = 't';
    out_header[pos++] = '=';
    memcpy(out_header + pos, ts_buf, (size_t)ts_len);
    pos += (size_t)ts_len;

    for (i = 0; i < secret_count; i++) {
        char mac_hex[ISURUS_WH_SHA256_HEX_LEN];
        int rc;
        if (!secrets[i] && secret_lens[i] > 0) {
            return ISURUS_WH_ERR_INVALID_ARG;
        }
        rc = isurus_wh_stripe_hmac_hex(
            secrets[i], secret_lens[i],
            ts_buf, (size_t)ts_len,
            payload, payload_len,
            mac_hex
        );
        if (rc != ISURUS_WH_OK) {
            isurus_wh_zeroize(mac_hex, sizeof(mac_hex));
            return rc;
        }
        if (pos + 4U + 64U + 1U > out_size) {
            isurus_wh_zeroize(mac_hex, sizeof(mac_hex));
            return ISURUS_WH_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_header + pos, ",v1=", 4U);
        pos += 4U;
        memcpy(out_header + pos, mac_hex, 64U);
        pos += 64U;
        isurus_wh_zeroize(mac_hex, sizeof(mac_hex));
    }

    out_header[pos] = '\0';
    return ISURUS_WH_OK;
}

static inline int isurus_wh_stripe_sign(
    const uint8_t *secret,
    size_t secret_len,
    int64_t timestamp,
    const uint8_t *payload,
    size_t payload_len,
    char *out_header,
    size_t out_size
) {
    return isurus_wh_stripe_sign_multi(
        &secret, &secret_len, 1U, timestamp, payload, payload_len, out_header, out_size
    );
}

/*
 * Verify a Stripe-style header (`t=<unix_ts>,v1=<hex>[,v1=<hex>...]`).
 * If `tolerance_sec <= 0`, `ISURUS_WH_DEFAULT_TOLERANCE_SEC` (300s) is used.
 */
static inline int isurus_wh_stripe_verify(
    const char *header,
    const uint8_t *secret,
    size_t secret_len,
    const uint8_t *payload,
    size_t payload_len,
    int64_t now_ts,
    int64_t tolerance_sec,
    int64_t *out_ts
) {
    int64_t tol = (tolerance_sec > 0) ? tolerance_sec : ISURUS_WH_DEFAULT_TOLERANCE_SEC;
    const char *p;
    const char *ts_ptr = NULL;
    size_t ts_len = 0;
    int64_t ts = 0;
    bool has_ts = false;
    bool has_v1 = false;
    unsigned matched = 0;
    char expected_hex[ISURUS_WH_SHA256_HEX_LEN];
    int rc;

    if (!header || (!secret && secret_len > 0) || (!payload && payload_len > 0)) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }

    /* First pass: locate `t=` timestamp. */
    p = header;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *tok = p;
        size_t tok_len = comma ? (size_t)(comma - p) : strlen(p);
        const char *eq;
        isurus_wh_trim_slice(&tok, &tok_len);
        eq = (const char *)memchr(tok, '=', tok_len);
        if (eq) {
            const char *k = tok;
            size_t k_len = (size_t)(eq - tok);
            const char *v = eq + 1;
            size_t v_len = tok_len - k_len - 1U;
            isurus_wh_trim_slice(&k, &k_len);
            isurus_wh_trim_slice(&v, &v_len);
            if (k_len == 1U && k[0] == 't') {
                if (has_ts) {
                    return ISURUS_WH_ERR_BAD_FORMAT;
                }
                ts_ptr = v;
                ts_len = v_len;
                has_ts = true;
            }
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }

    if (!has_ts) {
        return ISURUS_WH_ERR_BAD_FORMAT;
    }
    rc = isurus_wh_parse_ts(ts_ptr, ts_len, &ts);
    if (rc != ISURUS_WH_OK) {
        return rc;
    }

    if (ts > now_ts && (ts - now_ts) > tol) {
        return ISURUS_WH_ERR_TIMESTAMP_FUTURE;
    }
    if (now_ts > ts && (now_ts - ts) > tol) {
        return ISURUS_WH_ERR_TIMESTAMP_EXPIRED;
    }

    rc = isurus_wh_stripe_hmac_hex(
        secret, secret_len, ts_ptr, ts_len, payload, payload_len, expected_hex
    );
    if (rc != ISURUS_WH_OK) {
        isurus_wh_zeroize(expected_hex, sizeof(expected_hex));
        return rc;
    }

    /* Second pass: check every `v1=` signature without early exit. */
    p = header;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        const char *tok = p;
        size_t tok_len = comma ? (size_t)(comma - p) : strlen(p);
        const char *eq;
        isurus_wh_trim_slice(&tok, &tok_len);
        eq = (const char *)memchr(tok, '=', tok_len);
        if (eq) {
            const char *k = tok;
            size_t k_len = (size_t)(eq - tok);
            const char *v = eq + 1;
            size_t v_len = tok_len - k_len - 1U;
            isurus_wh_trim_slice(&k, &k_len);
            isurus_wh_trim_slice(&v, &v_len);
            if (k_len == 2U && k[0] == 'v' && k[1] == '1') {
                has_v1 = true;
                if (v_len == 64U) {
                    matched |= (unsigned)isurus_wh_ct_hexeq(v, expected_hex, 64U);
                }
            }
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }

    isurus_wh_zeroize(expected_hex, sizeof(expected_hex));

    if (!has_v1) {
        return ISURUS_WH_ERR_BAD_FORMAT;
    }
    if (matched == 0U) {
        return ISURUS_WH_ERR_BAD_SIGNATURE;
    }
    if (out_ts) {
        *out_ts = ts;
    }
    return ISURUS_WH_OK;
}

/* ------------------------------------------------------------------------- */
/* GitHub-style Webhook Signer & Verifier (`sha256=<hmac_hex>`)              */
/* ------------------------------------------------------------------------- */

static inline int isurus_wh_github_sign(
    const uint8_t *secret,
    size_t secret_len,
    const uint8_t *payload,
    size_t payload_len,
    char *out_header,
    size_t out_size
) {
    uint8_t mac[ISURUS_WH_SHA256_LEN];
    int rc;

    if ((!secret && secret_len > 0) || (!payload && payload_len > 0) || !out_header) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    if (out_size < 7U + 64U + 1U) {
        return ISURUS_WH_ERR_BUFFER_TOO_SMALL;
    }

    isurus_wh_hmac_sha256(secret, secret_len, payload, payload_len, mac);
    memcpy(out_header, "sha256=", 7U);
    rc = isurus_wh_to_hex(mac, sizeof(mac), out_header + 7U, out_size - 7U);
    isurus_wh_zeroize(mac, sizeof(mac));
    return rc;
}

static inline int isurus_wh_github_verify(
    const char *header,
    const uint8_t *secret,
    size_t secret_len,
    const uint8_t *payload,
    size_t payload_len
) {
    uint8_t mac[ISURUS_WH_SHA256_LEN];
    char expected_hex[ISURUS_WH_SHA256_HEX_LEN];
    size_t hdr_len;
    bool eq;
    int rc;

    if (!header || (!secret && secret_len > 0) || (!payload && payload_len > 0)) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }

    hdr_len = strlen(header);
    if (hdr_len != 7U + 64U || strncmp(header, "sha256=", 7U) != 0) {
        return ISURUS_WH_ERR_BAD_FORMAT;
    }

    isurus_wh_hmac_sha256(secret, secret_len, payload, payload_len, mac);
    rc = isurus_wh_to_hex(mac, sizeof(mac), expected_hex, sizeof(expected_hex));
    isurus_wh_zeroize(mac, sizeof(mac));
    if (rc != ISURUS_WH_OK) {
        isurus_wh_zeroize(expected_hex, sizeof(expected_hex));
        return rc;
    }

    eq = isurus_wh_ct_hexeq(header + 7U, expected_hex, 64U);
    isurus_wh_zeroize(expected_hex, sizeof(expected_hex));
    return eq ? ISURUS_WH_OK : ISURUS_WH_ERR_BAD_SIGNATURE;
}

/* ------------------------------------------------------------------------- */
/* Bounded Replay-Deduplication Ring (`event_id` with TTL expiry)            */
/* ------------------------------------------------------------------------- */

typedef struct {
    char    event_id[ISURUS_WH_MAX_EVENT_ID_LEN];
    int64_t expires_at;
    bool    in_use;
} isurus_wh_replay_entry_t;

typedef struct {
    isurus_wh_replay_entry_t *entries;
    size_t  capacity;
    size_t  write_idx;
    int64_t default_ttl_sec;
} isurus_wh_replay_ring_t;

static inline int isurus_wh_replay_init(
    isurus_wh_replay_ring_t *ring,
    isurus_wh_replay_entry_t *backing,
    size_t capacity,
    int64_t default_ttl_sec
) {
    if (!ring || !backing || capacity == 0) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    ring->entries = backing;
    ring->capacity = capacity;
    ring->write_idx = 0;
    ring->default_ttl_sec = (default_ttl_sec > 0)
        ? default_ttl_sec
        : ISURUS_WH_DEFAULT_TOLERANCE_SEC;
    memset(backing, 0, capacity * sizeof(*backing));
    return ISURUS_WH_OK;
}

static inline void isurus_wh_replay_reset(isurus_wh_replay_ring_t *ring) {
    if (!ring || !ring->entries || ring->capacity == 0) {
        return;
    }
    memset(ring->entries, 0, ring->capacity * sizeof(*ring->entries));
    ring->write_idx = 0;
}

static inline size_t isurus_wh_replay_active_count(
    const isurus_wh_replay_ring_t *ring,
    int64_t now_ts
) {
    size_t count = 0;
    size_t i;
    if (!ring || !ring->entries) {
        return 0;
    }
    for (i = 0; i < ring->capacity; i++) {
        if (ring->entries[i].in_use && ring->entries[i].expires_at > now_ts) {
            count++;
        }
    }
    return count;
}

/*
 * Check whether `event_id` is currently active in the replay ring.
 * Expired entries (`expires_at <= now_ts`) are evicted lazily on scan.
 * If unseen/expired, records it in the next ring slot and returns ISURUS_WH_OK.
 * If `ttl_sec <= 0`, `ring->default_ttl_sec` is used.
 */
static inline int isurus_wh_replay_check_and_add(
    isurus_wh_replay_ring_t *ring,
    const char *event_id,
    int64_t now_ts,
    int64_t ttl_sec
) {
    size_t id_len;
    size_t i;
    int64_t eff_ttl;
    isurus_wh_replay_entry_t *slot;

    if (!ring || !ring->entries || ring->capacity == 0 || !event_id) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    id_len = strlen(event_id);
    if (id_len == 0 || id_len >= ISURUS_WH_MAX_EVENT_ID_LEN) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }

    eff_ttl = (ttl_sec > 0) ? ttl_sec : ring->default_ttl_sec;

    for (i = 0; i < ring->capacity; i++) {
        isurus_wh_replay_entry_t *e = &ring->entries[i];
        if (!e->in_use) {
            continue;
        }
        if (e->expires_at <= now_ts) {
            e->in_use = false;
            e->event_id[0] = '\0';
            e->expires_at = 0;
            continue;
        }
        if (strcmp(e->event_id, event_id) == 0) {
            return ISURUS_WH_ERR_REPLAY;
        }
    }

    slot = &ring->entries[ring->write_idx];
    memcpy(slot->event_id, event_id, id_len + 1U);
    slot->expires_at = now_ts + eff_ttl;
    slot->in_use = true;
    ring->write_idx = (ring->write_idx + 1U) % ring->capacity;
    return ISURUS_WH_OK;
}

/* ------------------------------------------------------------------------- */
/* Strict SSRF Destination IP / URL Validator                                */
/* ------------------------------------------------------------------------- */

typedef struct {
    bool allow_http;      /* false: require https:// */
    bool allow_loopback;  /* false: block 127.0.0.0/8, ::1, localhost */
    bool allow_private;   /* false: block RFC1918, CGNAT, ULA */
} isurus_wh_ssrf_config_t;

static inline isurus_wh_ssrf_config_t isurus_wh_ssrf_default_config(void) {
    isurus_wh_ssrf_config_t cfg;
    cfg.allow_http = false;
    cfg.allow_loopback = false;
    cfg.allow_private = false;
    return cfg;
}

/* Strict dotted-quad IPv4 parser (rejects leading zeros, hex, shorthand). */
static inline bool isurus_wh_parse_ipv4(const char *s, size_t len, uint8_t out[4]) {
    size_t pos = 0;
    int octet;
    if (!s || len < 7U || len > 15U || !out) {
        return false;
    }
    for (octet = 0; octet < 4; octet++) {
        size_t digits = 0;
        unsigned val = 0;
        if (pos >= len) {
            return false;
        }
        if (s[pos] == '0' && pos + 1U < len && s[pos + 1U] >= '0' && s[pos + 1U] <= '9') {
            return false; /* reject octal / leading-zero ambiguity */
        }
        while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
            val = val * 10U + (unsigned)(s[pos] - '0');
            pos++;
            digits++;
            if (digits > 3U || val > 255U) {
                return false;
            }
        }
        if (digits == 0U) {
            return false;
        }
        out[octet] = (uint8_t)val;
        if (octet < 3) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            pos++;
        }
    }
    return pos == len;
}

static inline int isurus_wh_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/* Strict RFC 4291 IPv6 literal parser supporting `::` and trailing IPv4. */
static inline bool isurus_wh_parse_ipv6(const char *s, size_t len, uint8_t out[16]) {
    uint16_t head[8];
    uint16_t tail[8];
    size_t head_n = 0;
    size_t tail_n = 0;
    bool seen_dcolon = false;
    size_t pos = 0;
    size_t i;

    if (!s || len < 2U || !out) {
        return false;
    }
    memset(out, 0, 16U);

    if (s[pos] == ':') {
        if (pos + 1U >= len || s[pos + 1U] != ':') {
            return false;
        }
        seen_dcolon = true;
        pos += 2U;
        if (pos == len) {
            return true; /* "::" */
        }
    }

    while (pos < len) {
        const char *seg_start = s + pos;
        size_t digits = 0;
        uint32_t val = 0;
        bool has_dot = false;

        /* Check if remaining segment is an embedded dotted IPv4 address. */
        for (i = pos; i < len && s[i] != ':'; i++) {
            if (s[i] == '.') {
                has_dot = true;
                break;
            }
        }
        if (has_dot) {
            uint8_t v4[4];
            if (!isurus_wh_parse_ipv4(seg_start, len - pos, v4)) {
                return false;
            }
            if ((!seen_dcolon && head_n != 6U) ||
                (seen_dcolon && head_n + tail_n >= 6U)) {
                return false;
            }
            if (!seen_dcolon) {
                head[head_n++] = (uint16_t)(((uint16_t)v4[0] << 8) | v4[1]);
                head[head_n++] = (uint16_t)(((uint16_t)v4[2] << 8) | v4[3]);
            } else {
                tail[tail_n++] = (uint16_t)(((uint16_t)v4[0] << 8) | v4[1]);
                tail[tail_n++] = (uint16_t)(((uint16_t)v4[2] << 8) | v4[3]);
            }
            pos = len;
            break;
        }

        while (pos < len && s[pos] != ':') {
            int hv = isurus_wh_hex_val(s[pos]);
            if (hv < 0 || digits >= 4U) {
                return false;
            }
            val = (val << 4) | (uint32_t)hv;
            pos++;
            digits++;
        }
        if (digits == 0U) {
            return false;
        }
        if (!seen_dcolon) {
            if (head_n >= 8U) {
                return false;
            }
            head[head_n++] = (uint16_t)val;
        } else {
            if (tail_n >= 8U) {
                return false;
            }
            tail[tail_n++] = (uint16_t)val;
        }

        if (pos == len) {
            break;
        }
        if (s[pos] != ':') {
            return false;
        }
        pos++;
        if (pos < len && s[pos] == ':') {
            if (seen_dcolon) {
                return false; /* at most one "::" */
            }
            seen_dcolon = true;
            pos++;
            if (pos == len) {
                break;
            }
        } else if (pos == len) {
            return false; /* trailing single ':' */
        }
    }

    if (!seen_dcolon) {
        if (head_n != 8U) {
            return false;
        }
        for (i = 0; i < 8U; i++) {
            out[i * 2U]      = (uint8_t)(head[i] >> 8);
            out[i * 2U + 1U] = (uint8_t)(head[i] & 0xffU);
        }
    } else {
        size_t zeros;
        if (head_n + tail_n >= 8U) {
            return false;
        }
        zeros = 8U - head_n - tail_n;
        for (i = 0; i < head_n; i++) {
            out[i * 2U]      = (uint8_t)(head[i] >> 8);
            out[i * 2U + 1U] = (uint8_t)(head[i] & 0xffU);
        }
        for (i = 0; i < tail_n; i++) {
            size_t idx = (head_n + zeros + i) * 2U;
            out[idx]      = (uint8_t)(tail[i] >> 8);
            out[idx + 1U] = (uint8_t)(tail[i] & 0xffU);
        }
    }
    return true;
}

static inline bool isurus_wh_looks_like_obfuscated_ipv4(const char *s, size_t len) {
    size_t i;
    bool all_digits_or_dot = true;
    bool all_hex_or_dot = true;
    if (!s || len == 0) {
        return false;
    }
    if (len >= 2U && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        return true;
    }
    for (i = 0; i < len; i++) {
        char c = s[i];
        bool is_dig = (c >= '0' && c <= '9');
        bool is_dot = (c == '.');
        bool is_hex_pref = (c == 'x' || c == 'X');
        if (!is_dig && !is_dot) {
            all_digits_or_dot = false;
        }
        if (!isurus_wh_is_hex_char(c) && !is_dot && !is_hex_pref) {
            all_hex_or_dot = false;
        }
    }
    if (all_digits_or_dot) {
        return true;
    }
    if (all_hex_or_dot && len >= 2U && (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))) {
        return true;
    }
    /* Catch e.g. `127.0x0.0.1` or `0x7f.1` */
    if (all_hex_or_dot && memchr(s, '.', len) != NULL &&
        (memchr(s, 'x', len) != NULL || memchr(s, 'X', len) != NULL)) {
        return true;
    }
    return false;
}

static inline bool isurus_wh_is_blocked_ipv4(
    const uint8_t ip[4],
    const isurus_wh_ssrf_config_t *cfg
) {
    isurus_wh_ssrf_config_t dflt = isurus_wh_ssrf_default_config();
    const isurus_wh_ssrf_config_t *c = cfg ? cfg : &dflt;

    /* 0.0.0.0/8 — unspecified */
    if (ip[0] == 0U) {
        return true;
    }
    /* 127.0.0.0/8 — loopback */
    if (ip[0] == 127U) {
        return !c->allow_loopback;
    }
    /* 169.254.0.0/16 — link-local / cloud metadata (always blocked) */
    if (ip[0] == 169U && ip[1] == 254U) {
        return true;
    }
    /* 10.0.0.0/8 — RFC1918 private */
    if (ip[0] == 10U) {
        return !c->allow_private;
    }
    /* 172.16.0.0/12 — RFC1918 private */
    if (ip[0] == 172U && ip[1] >= 16U && ip[1] <= 31U) {
        return !c->allow_private;
    }
    /* 192.168.0.0/16 — RFC1918 private */
    if (ip[0] == 192U && ip[1] == 168U) {
        return !c->allow_private;
    }
    /* 100.64.0.0/10 — CGNAT (RFC 6598) */
    if (ip[0] == 100U && ip[1] >= 64U && ip[1] <= 127U) {
        return !c->allow_private;
    }
    /* 224.0.0.0/4 — multicast, 240.0.0.0/4 — reserved & broadcast */
    if (ip[0] >= 224U) {
        return true;
    }
    return false;
}

static inline bool isurus_wh_is_blocked_ipv6(
    const uint8_t ip[16],
    const isurus_wh_ssrf_config_t *cfg
) {
    isurus_wh_ssrf_config_t dflt = isurus_wh_ssrf_default_config();
    const isurus_wh_ssrf_config_t *c = cfg ? cfg : &dflt;
    bool lead12_zero = true;
    bool lead10_zero = true;
    size_t i;

    for (i = 0; i < 10U; i++) {
        if (ip[i] != 0U) {
            lead10_zero = false;
            lead12_zero = false;
            break;
        }
    }
    if (lead10_zero && (ip[10] != 0U || ip[11] != 0U)) {
        lead12_zero = false;
    }

    /* :: (unspecified) */
    if (lead12_zero && ip[12] == 0U && ip[13] == 0U && ip[14] == 0U && ip[15] == 0U) {
        return true;
    }
    /* ::1 (loopback) */
    if (lead12_zero && ip[12] == 0U && ip[13] == 0U && ip[14] == 0U && ip[15] == 1U) {
        return !c->allow_loopback;
    }
    /* ::ffff:0:0/96 (IPv4-mapped IPv6) */
    if (lead10_zero && ip[10] == 0xffU && ip[11] == 0xffU) {
        return isurus_wh_is_blocked_ipv4(ip + 12U, c);
    }
    /* ::/96 (deprecated IPv4-compatible IPv6) */
    if (lead12_zero) {
        return isurus_wh_is_blocked_ipv4(ip + 12U, c);
    }
    /* 64:ff9b::/96 (NAT64 well-known prefix) */
    if (ip[0] == 0x00U && ip[1] == 0x64U && ip[2] == 0xffU && ip[3] == 0x9bU &&
        ip[4] == 0U && ip[5] == 0U && ip[6] == 0U && ip[7] == 0U &&
        ip[8] == 0U && ip[9] == 0U && ip[10] == 0U && ip[11] == 0U) {
        return isurus_wh_is_blocked_ipv4(ip + 12U, c);
    }
    /* fe80::/10 (link-local — always blocked) */
    if (ip[0] == 0xfeU && (ip[1] & 0xc0U) == 0x80U) {
        return true;
    }
    /* fc00::/7 (Unique Local Address) */
    if ((ip[0] & 0xfeU) == 0xfcU) {
        return !c->allow_private;
    }
    /* ff00::/8 (multicast) */
    if (ip[0] == 0xffU) {
        return true;
    }
    return false;
}

static inline int isurus_wh_validate_ip(
    const char *ip_str,
    const isurus_wh_ssrf_config_t *cfg
) {
    size_t len;
    uint8_t v4[4];
    uint8_t v6[16];
    if (!ip_str) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    len = strlen(ip_str);
    if (len == 0) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    if (ip_str[0] == '[' && ip_str[len - 1U] == ']') {
        ip_str++;
        len -= 2U;
    }
    if (isurus_wh_parse_ipv4(ip_str, len, v4)) {
        return isurus_wh_is_blocked_ipv4(v4, cfg)
            ? ISURUS_WH_ERR_SSRF_BLOCKED_IP
            : ISURUS_WH_OK;
    }
    if (isurus_wh_parse_ipv6(ip_str, len, v6)) {
        return isurus_wh_is_blocked_ipv6(v6, cfg)
            ? ISURUS_WH_ERR_SSRF_BLOCKED_IP
            : ISURUS_WH_OK;
    }
    return ISURUS_WH_ERR_SSRF_HOST;
}

static inline bool isurus_wh_ieq_n(const char *a, const char *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (isurus_wh_ascii_lower_u8((uint8_t)a[i]) !=
            isurus_wh_ascii_lower_u8((uint8_t)b[i])) {
            return false;
        }
    }
    return true;
}

static inline bool isurus_wh_is_localhost_name(const char *host, size_t len) {
    while (len > 0 && host[len - 1U] == '.') {
        len--;
    }
    if (len == 9U && isurus_wh_ieq_n(host, "localhost", 9U)) {
        return true;
    }
    if (len > 10U && isurus_wh_ieq_n(host + len - 10U, ".localhost", 10U)) {
        return true;
    }
    return false;
}

static inline int isurus_wh_validate_port(const char *p, size_t len) {
    uint32_t port = 0;
    size_t i;
    if (len == 0 || len > 5U) {
        return ISURUS_WH_ERR_SSRF_HOST;
    }
    for (i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return ISURUS_WH_ERR_SSRF_HOST;
        }
        port = port * 10U + (uint32_t)(p[i] - '0');
    }
    if (port == 0U || port > 65535U) {
        return ISURUS_WH_ERR_SSRF_HOST;
    }
    return ISURUS_WH_OK;
}

static inline int isurus_wh_validate_url(
    const char *url,
    const isurus_wh_ssrf_config_t *cfg
) {
    isurus_wh_ssrf_config_t dflt = isurus_wh_ssrf_default_config();
    const isurus_wh_ssrf_config_t *c = cfg ? cfg : &dflt;
    size_t url_len;
    size_t i;
    const char *auth;
    const char *auth_end;
    size_t auth_len;
    const char *host;
    size_t host_len;
    bool is_bracketed_v6 = false;
    uint8_t v4[4];
    uint8_t v6[16];

    if (!url) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    url_len = strlen(url);
    if (url_len == 0) {
        return ISURUS_WH_ERR_INVALID_ARG;
    }
    for (i = 0; i < url_len; i++) {
        unsigned char ch = (unsigned char)url[i];
        if (ch <= 0x20U || ch == 0x7fU) {
            return ISURUS_WH_ERR_BAD_FORMAT;
        }
    }

    if (url_len >= 8U && isurus_wh_ieq_n(url, "https://", 8U)) {
        auth = url + 8U;
    } else if (url_len >= 7U && isurus_wh_ieq_n(url, "http://", 7U)) {
        if (!c->allow_http) {
            return ISURUS_WH_ERR_SSRF_SCHEME;
        }
        auth = url + 7U;
    } else {
        return ISURUS_WH_ERR_SSRF_SCHEME;
    }

    auth_end = auth;
    while (*auth_end != '\0' && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
        auth_end++;
    }
    auth_len = (size_t)(auth_end - auth);
    if (auth_len == 0) {
        return ISURUS_WH_ERR_SSRF_HOST;
    }
    /* Reject userinfo (`user:pass@host`) to prevent parser-differential SSRF. */
    if (memchr(auth, '@', auth_len) != NULL) {
        return ISURUS_WH_ERR_SSRF_HOST;
    }

    if (auth[0] == '[') {
        const char *rb = (const char *)memchr(auth, ']', auth_len);
        if (!rb) {
            return ISURUS_WH_ERR_SSRF_HOST;
        }
        host = auth + 1U;
        host_len = (size_t)(rb - host);
        is_bracketed_v6 = true;
        if (rb + 1U < auth_end) {
            if (rb[1] != ':') {
                return ISURUS_WH_ERR_SSRF_HOST;
            }
            if (isurus_wh_validate_port(rb + 2U, (size_t)(auth_end - (rb + 2U))) != ISURUS_WH_OK) {
                return ISURUS_WH_ERR_SSRF_HOST;
            }
        }
    } else {
        const char *colon = (const char *)memchr(auth, ':', auth_len);
        if (colon) {
            host = auth;
            host_len = (size_t)(colon - auth);
            if (isurus_wh_validate_port(colon + 1U, (size_t)(auth_end - (colon + 1U))) != ISURUS_WH_OK) {
                return ISURUS_WH_ERR_SSRF_HOST;
            }
        } else {
            host = auth;
            host_len = auth_len;
        }
    }

    if (host_len == 0) {
        return ISURUS_WH_ERR_SSRF_HOST;
    }

    if (is_bracketed_v6) {
        if (!isurus_wh_parse_ipv6(host, host_len, v6)) {
            return ISURUS_WH_ERR_SSRF_HOST;
        }
        return isurus_wh_is_blocked_ipv6(v6, c)
            ? ISURUS_WH_ERR_SSRF_BLOCKED_IP
            : ISURUS_WH_OK;
    }

    if (isurus_wh_is_localhost_name(host, host_len)) {
        return c->allow_loopback ? ISURUS_WH_OK : ISURUS_WH_ERR_SSRF_BLOCKED_IP;
    }

    if (isurus_wh_parse_ipv4(host, host_len, v4)) {
        return isurus_wh_is_blocked_ipv4(v4, c)
            ? ISURUS_WH_ERR_SSRF_BLOCKED_IP
            : ISURUS_WH_OK;
    }

    if (isurus_wh_looks_like_obfuscated_ipv4(host, host_len)) {
        return ISURUS_WH_ERR_SSRF_BLOCKED_IP;
    }

    return ISURUS_WH_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_WEBHOOK_SEC_H */
