#ifndef ISURUS_ISR_BRIDGE_H
#define ISURUS_ISR_BRIDGE_H

/*
 * Isurus Native `.isr` <-> C99 54-Module Runtime Bridge
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, no -lm required, cross-OS POSIX/Darwin/Win32 guards.
 *
 * Provides clean flat C-ABI-friendly bridge functions wrapping key
 * `isurus_stack.h` capabilities:
 *   - isurus_bridge_sdk_capabilities_json(...)
 *   - isurus_bridge_http_route_match(...)
 *   - isurus_bridge_kv_resp3_encode_set(...)
 *   - isurus_bridge_kv_resp3_encode_get(...)
 *   - isurus_bridge_ledger_calc_fee_bps(...)
 *   - isurus_bridge_tls_validate_pem_pair(...)
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include "isurus_stack.h"

/* Bridge status codes (flat C-ABI friendly). */
#define ISURUS_BRIDGE_OK            0
#define ISURUS_BRIDGE_ERR_ARG      -1
#define ISURUS_BRIDGE_ERR_BUF      -2
#define ISURUS_BRIDGE_ERR_OVERFLOW -3
#define ISURUS_BRIDGE_ERR_DISABLED -4
#define ISURUS_BRIDGE_ERR_FORMAT   -5
#define ISURUS_BRIDGE_ERR_UNSAFE   -6

/* ---------------------------------------------------------------------------
 * Internal helpers
 * --------------------------------------------------------------------------- */

static inline int isurus_bridge_has_crlf(const char *s) {
    const unsigned char *p;
    if (!s) {
        return 0;
    }
    for (p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') {
            return 1;
        }
    }
    return 0;
}

static inline int isurus_bridge_is_unsafe_path(const char *path) {
    const char *p;
    if (!path || path[0] != '/') {
        return 1;
    }
    if (strstr(path, "..") != NULL || strchr(path, '\\') != NULL) {
        return 1;
    }
    if (strstr(path, "%2e") != NULL || strstr(path, "%2E") != NULL ||
        strstr(path, "%2f") != NULL || strstr(path, "%2F") != NULL ||
        strstr(path, "%5c") != NULL || strstr(path, "%5C") != NULL ||
        strstr(path, "%00") != NULL) {
        return 1;
    }
    for (p = path; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') {
            return 1;
        }
    }
    return 0;
}

static inline int isurus_bridge_is_b64_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '+' || c == '/' || c == '=' ||
           c == '\r' || c == '\n' || c == ' ' || c == '\t';
}

static inline int isurus_bridge_pem_has_valid_block(
    const char *pem,
    const char *begin_marker,
    const char *end_marker
) {
    const char *b;
    const char *e;
    const char *p;
    size_t b_len;
    size_t non_ws = 0u;

    if (!pem || !begin_marker || !end_marker) {
        return 0;
    }
    b = strstr(pem, begin_marker);
    if (!b) {
        return 0;
    }
    b_len = strlen(begin_marker);
    e = strstr(b + b_len, end_marker);
    if (!e || e <= b + b_len) {
        return 0;
    }
    for (p = b + b_len; p < e; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isurus_bridge_is_b64_char(c)) {
            return 0;
        }
        if (c != '\r' && c != '\n' && c != ' ' && c != '\t') {
            non_ws++;
        }
    }
    return non_ws >= 4u;
}

/* ---------------------------------------------------------------------------
 * 1. 54-Module SDK Capabilities Metadata
 * --------------------------------------------------------------------------- */

/*
 * Writes the unified runtime SDK capabilities JSON into `buf` (NUL-terminated).
 * Returns the byte length written (excluding NUL) on success, or negative
 * error code (ISURUS_BRIDGE_ERR_ARG / ISURUS_BRIDGE_ERR_BUF) on failure.
 */
static inline int isurus_bridge_sdk_capabilities_json(char *buf, size_t cap) {
    int n;
    if (!buf || cap == 0u) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    n = isurus_stack_capabilities_json(buf, cap);
    if (n < 0) {
        return ISURUS_BRIDGE_ERR_BUF;
    }
    return n;
}

/* ---------------------------------------------------------------------------
 * 2. Path-Traversal-Safe HTTP Route Pattern Matching
 * --------------------------------------------------------------------------- */

/*
 * Matches `path` against `pattern` (e.g. "/v1/items/:id").
 * Rejects NULL/empty inputs and unsafe/traversal paths.
 * Returns 1 on match, 0 on mismatch or unsafe path, ISURUS_BRIDGE_ERR_ARG (-1)
 * if either pointer is NULL.
 */
static inline int isurus_bridge_http_route_match(
    const char *pattern,
    const char *path
) {
    if (!pattern || !path) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    if (pattern[0] != '/' || isurus_bridge_is_unsafe_path(path)) {
        return 0;
    }
    return isurus_http_route_match((isurus_str)pattern, (isurus_str)path) ? 1 : 0;
}

/* ---------------------------------------------------------------------------
 * 3. KV RESP3 Command Encoding (SET / GET)
 * --------------------------------------------------------------------------- */

/*
 * Encodes a RESP3 SET command (optionally with PX `ttl_ms` when `ttl_ms > 0`)
 * as a NUL-terminated string into `buf`.
 * Returns ISURUS_BRIDGE_OK (0) on success, or a negative error code.
 */
static inline int isurus_bridge_kv_resp3_encode_set(
    char *buf,
    size_t cap,
    size_t *out_len,
    const char *key,
    const char *value,
    uint64_t ttl_ms
) {
#if ISURUS_STACK_HAS_STORAGE
    size_t key_len;
    size_t val_len;
    size_t encoded_len = 0u;
    int rc;

    if (!buf || cap == 0u || !key || !value) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    key_len = strlen(key);
    if (key_len == 0u || isurus_bridge_has_crlf(key)) {
        return ISURUS_BRIDGE_ERR_UNSAFE;
    }
    val_len = strlen(value);

    /* Reserve 1 byte for trailing NUL terminator. */
    rc = isurus_resp_encode_set(
        (uint8_t *)buf,
        cap - 1u,
        &encoded_len,
        key,
        key_len,
        value,
        val_len,
        ttl_ms
    );
    if (rc != ISURUS_RESP_OK) {
        buf[0] = '\0';
        return ISURUS_BRIDGE_ERR_BUF;
    }
    buf[encoded_len] = '\0';
    if (out_len) {
        *out_len = encoded_len;
    }
    return ISURUS_BRIDGE_OK;
#else
    (void)buf;
    (void)cap;
    (void)out_len;
    (void)key;
    (void)value;
    (void)ttl_ms;
    return ISURUS_BRIDGE_ERR_DISABLED;
#endif
}

/*
 * Encodes a RESP3 GET command as a NUL-terminated string into `buf`.
 * Returns ISURUS_BRIDGE_OK (0) on success, or a negative error code.
 */
static inline int isurus_bridge_kv_resp3_encode_get(
    char *buf,
    size_t cap,
    size_t *out_len,
    const char *key
) {
#if ISURUS_STACK_HAS_STORAGE
    size_t key_len;
    size_t encoded_len = 0u;
    int rc;

    if (!buf || cap == 0u || !key) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    key_len = strlen(key);
    if (key_len == 0u || isurus_bridge_has_crlf(key)) {
        return ISURUS_BRIDGE_ERR_UNSAFE;
    }

    rc = isurus_resp_encode_get(
        (uint8_t *)buf,
        cap - 1u,
        &encoded_len,
        key,
        key_len
    );
    if (rc != ISURUS_RESP_OK) {
        buf[0] = '\0';
        return ISURUS_BRIDGE_ERR_BUF;
    }
    buf[encoded_len] = '\0';
    if (out_len) {
        *out_len = encoded_len;
    }
    return ISURUS_BRIDGE_OK;
#else
    (void)buf;
    (void)cap;
    (void)out_len;
    (void)key;
    return ISURUS_BRIDGE_ERR_DISABLED;
#endif
}

/* ---------------------------------------------------------------------------
 * 4. Ledger Banker's-Rounding Minor-Unit Fee Calculator
 * --------------------------------------------------------------------------- */

/*
 * Computes fee = round_half_even(amount_minor * fee_bps / 10000) using
 * `isurus_ledger_money_mul_bps()` from `isurus_ledger.h`.
 * Guarantees fee + net == amount_minor for valid inputs.
 * Returns ISURUS_BRIDGE_OK (0) on success, or a negative error code.
 */
static inline int isurus_bridge_ledger_calc_fee_bps(
    int64_t amount_minor,
    int64_t fee_bps,
    int64_t *out_fee_minor,
    int64_t *out_net_minor
) {
#if ISURUS_STACK_HAS_FINTECH
    isurus_money_t gross;
    isurus_money_t fee;
    isurus_ledger_err_t err;

    if (!out_fee_minor || amount_minor < 0 || fee_bps < 0 || fee_bps > 10000) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    err = isurus_ledger_money_make(amount_minor, "USD", 2u, &gross);
    if (err != ISURUS_LEDGER_OK) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    err = isurus_ledger_money_mul_bps(gross, fee_bps, &fee);
    if (err == ISURUS_LEDGER_ERR_OVERFLOW) {
        return ISURUS_BRIDGE_ERR_OVERFLOW;
    }
    if (err != ISURUS_LEDGER_OK) {
        return ISURUS_BRIDGE_ERR_ARG;
    }
    if (fee.amount_minor < 0 || fee.amount_minor > amount_minor) {
        return ISURUS_BRIDGE_ERR_OVERFLOW;
    }
    *out_fee_minor = fee.amount_minor;
    if (out_net_minor) {
        *out_net_minor = amount_minor - fee.amount_minor;
    }
    return ISURUS_BRIDGE_OK;
#else
    (void)amount_minor;
    (void)fee_bps;
    (void)out_fee_minor;
    (void)out_net_minor;
    return ISURUS_BRIDGE_ERR_DISABLED;
#endif
}

/* ---------------------------------------------------------------------------
 * 5. TLS PEM Certificate / Private-Key Pair Validation
 * --------------------------------------------------------------------------- */

/*
 * Validates an in-memory TLS PEM certificate and private key pair without
 * requiring OpenSSL or external dependencies.
 * Accepts standard PKCS#8 ("PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY"),
 * SEC1 ("EC PRIVATE KEY"), and Ed25519/modern PEM private key blocks.
 * Returns ISURUS_BRIDGE_OK (0) when both PEM blocks are structurally valid,
 * ISURUS_BRIDGE_ERR_ARG (-1) on NULL/empty input, or ISURUS_BRIDGE_ERR_FORMAT
 * (-5) when headers/footers/base64 body are invalid.
 */
static inline int isurus_bridge_tls_validate_pem_pair(
    const char *cert_pem,
    const char *key_pem
) {
    int cert_ok;
    int key_ok;

    if (!cert_pem || !key_pem || cert_pem[0] == '\0' || key_pem[0] == '\0') {
        return ISURUS_BRIDGE_ERR_ARG;
    }

    cert_ok = isurus_bridge_pem_has_valid_block(
        cert_pem,
        "-----BEGIN CERTIFICATE-----",
        "-----END CERTIFICATE-----"
    );
    if (!cert_ok) {
        return ISURUS_BRIDGE_ERR_FORMAT;
    }

    key_ok =
        isurus_bridge_pem_has_valid_block(
            key_pem,
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----"
        ) ||
        isurus_bridge_pem_has_valid_block(
            key_pem,
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----"
        ) ||
        isurus_bridge_pem_has_valid_block(
            key_pem,
            "-----BEGIN EC PRIVATE KEY-----",
            "-----END EC PRIVATE KEY-----"
        );
    if (!key_ok) {
        return ISURUS_BRIDGE_ERR_FORMAT;
    }

    return ISURUS_BRIDGE_OK;
}

#endif /* ISURUS_ISR_BRIDGE_H */
