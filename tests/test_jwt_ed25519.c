/* Standalone C99 test & helper for Ed25519 (EdDSA) JWT verification.
 *
 * Reuses the repository's vendored Monocypher (crypto_eddsa_check) and
 * Wave R's strict unpadded base64url helpers (isurus_base64url_encode /
 * isurus_base64url_decode) from runtime/isurus_rt.h without modifying it.
 *
 * NOTE: Monocypher's crypto_eddsa_check uses Curve25519 + BLAKE2b (not
 * RFC 8032 SHA-512). See summary.md for the RFC 8032 / isurus_hybrid_sig_core.h
 * note when verifying externally-signed RFC 8037 EdDSA JWTs.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher.h"
#include "isurus_rt.h"

enum {
    ISURUS_JWT_OK            = 0,
    ISURUS_JWT_ERR_NULL      = -1,
    ISURUS_JWT_ERR_FORMAT    = -2,
    ISURUS_JWT_ERR_BASE64URL = -3,
    ISURUS_JWT_ERR_ALG       = -4,
    ISURUS_JWT_ERR_SIG_LEN   = -5,
    ISURUS_JWT_ERR_SIG       = -6,
    ISURUS_JWT_ERR_OOM       = -7
};

static int isurus_jwt_is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Parse a JSON string token starting at s[*pos] == '"'.
 * Writes up to out_cap - 1 unescaped bytes into out (simple ASCII/escape skip)
 * and sets *out_len to the raw decoded length (rejecting truncated/control). */
static int isurus_jwt_read_json_string(const char *s, size_t len, size_t *pos,
                                       char *out, size_t out_cap, size_t *out_len) {
    if (*pos >= len || s[*pos] != '"') return -1;
    (*pos)++;
    size_t n = 0U;
    while (*pos < len) {
        unsigned char c = (unsigned char)s[*pos];
        (*pos)++;
        if (c == '"') {
            if (out && out_cap > n) out[n] = '\0';
            if (out_len) *out_len = n;
            return 0;
        }
        if (c < 0x20U) return -1;
        if (c == '\\') {
            if (*pos >= len) return -1;
            unsigned char esc = (unsigned char)s[*pos];
            (*pos)++;
            c = esc;
        }
        if (out && n + 1U < out_cap) {
            out[n] = (char)c;
        }
        n++;
    }
    return -1;
}

/* Skip a JSON value (for ignoring unrelated top-level header fields). */
static int ed_jwt_skip_json_value(const char *s, size_t len, size_t *pos) {
    while (*pos < len && isurus_jwt_is_ws((unsigned char)s[*pos])) (*pos)++;
    if (*pos >= len) return -1;
    char c = s[*pos];
    if (c == '"') {
        return isurus_jwt_read_json_string(s, len, pos, NULL, 0U, NULL);
    }
    if (c == '{' || c == '[') {
        char stack[32];
        size_t sp = 0U;
        stack[sp++] = c;
        (*pos)++;
        while (*pos < len && sp > 0U) {
            char ch = s[*pos];
            if (ch == '"') {
                if (isurus_jwt_read_json_string(s, len, pos, NULL, 0U, NULL) != 0) return -1;
                continue;
            }
            (*pos)++;
            if (ch == '{' || ch == '[') {
                if (sp >= sizeof(stack)) return -1;
                stack[sp++] = ch;
            } else if (ch == '}') {
                if (stack[--sp] != '{') return -1;
            } else if (ch == ']') {
                if (stack[--sp] != '[') return -1;
            }
        }
        return (sp == 0U) ? 0 : -1;
    }
    /* primitive: number, true, false, null */
    size_t start = *pos;
    while (*pos < len) {
        char ch = s[*pos];
        if (ch == ',' || ch == '}' || ch == ']' || isurus_jwt_is_ws((unsigned char)ch)) break;
        (*pos)++;
    }
    return (*pos > start) ? 0 : -1;
}

/* Strictly verify that decoded JWT header JSON has exactly one top-level "alg"
 * field whose string value is "EdDSA". */
static int isurus_jwt_header_require_eddsa(const uint8_t *hdr, size_t hdr_len) {
    const char *s = (const char *)hdr;
    size_t pos = 0U;
    int found_alg = 0;
    int alg_ok = 0;

    while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;
    if (pos >= hdr_len || s[pos] != '{') return -1;
    pos++;

    while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;
    if (pos < hdr_len && s[pos] == '}') {
        pos++;
    } else {
        for (;;) {
            while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;
            char key[32];
            size_t key_len = 0U;
            if (isurus_jwt_read_json_string(s, hdr_len, &pos, key, sizeof(key), &key_len) != 0) {
                return -1;
            }
            while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;
            if (pos >= hdr_len || s[pos] != ':') return -1;
            pos++;
            while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;

            if (key_len == 3U && memcmp(key, "alg", 3U) == 0) {
                if (found_alg) return -1; /* reject duplicate "alg" */
                found_alg = 1;
                char val[32];
                size_t val_len = 0U;
                if (isurus_jwt_read_json_string(s, hdr_len, &pos, val, sizeof(val), &val_len) != 0) {
                    return -1;
                }
                if (val_len == 5U && memcmp(val, "EdDSA", 5U) == 0) {
                    alg_ok = 1;
                } else {
                    return -1;
                }
            } else {
                if (ed_jwt_skip_json_value(s, hdr_len, &pos) != 0) return -1;
            }

            while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;
            if (pos >= hdr_len) return -1;
            if (s[pos] == '}') {
                pos++;
                break;
            }
            if (s[pos] != ',') return -1;
            pos++;
        }
    }

    while (pos < hdr_len && isurus_jwt_is_ws((unsigned char)s[pos])) pos++;
    if (pos != hdr_len) return -1;
    return (found_alg && alg_ok) ? 0 : -1;
}

/* Verify a compact Ed25519 JWT (<hdr_b64>.<payload_b64>.<sig_b64>) against
 * a 32-byte Ed25519 public key using Monocypher's crypto_eddsa_check and
 * Wave R's isurus_base64url_decode. Returns ISURUS_JWT_OK (0) on success. */
static int isurus_ed25519_jwt_verify(const char *token, size_t token_len,
                                     const uint8_t pubkey[32]) {
    if (!token || !pubkey) return ISURUS_JWT_ERR_NULL;

    /* Locate exactly two '.' separators. */
    size_t dot1 = (size_t)-1;
    size_t dot2 = (size_t)-1;
    for (size_t i = 0U; i < token_len; i++) {
        if (token[i] == '.') {
            if (dot1 == (size_t)-1) {
                dot1 = i;
            } else if (dot2 == (size_t)-1) {
                dot2 = i;
            } else {
                return ISURUS_JWT_ERR_FORMAT; /* >2 dots */
            }
        }
    }
    if (dot1 == (size_t)-1 || dot2 == (size_t)-1) return ISURUS_JWT_ERR_FORMAT;

    size_t hdr_b64_len = dot1;
    size_t pay_b64_len = dot2 - dot1 - 1U;
    size_t sig_b64_len = token_len - dot2 - 1U;
    if (hdr_b64_len == 0U || sig_b64_len == 0U) return ISURUS_JWT_ERR_FORMAT;

    /* Decode header (strict unpadded base64url). */
    size_t hdr_cap = (hdr_b64_len / 4U + 1U) * 3U;
    uint8_t *hdr_buf = (uint8_t *)malloc(hdr_cap > 0U ? hdr_cap : 1U);
    if (!hdr_buf) return ISURUS_JWT_ERR_OOM;
    size_t hdr_len = 0U;
    if (isurus_base64url_decode(token, hdr_b64_len, hdr_buf, hdr_cap, &hdr_len) != 0) {
        free(hdr_buf);
        return ISURUS_JWT_ERR_BASE64URL;
    }

    int alg_rc = isurus_jwt_header_require_eddsa(hdr_buf, hdr_len);
    free(hdr_buf);
    if (alg_rc != 0) return ISURUS_JWT_ERR_ALG;

    /* Validate payload segment is also strict unpadded base64url. */
    if (pay_b64_len > 0U) {
        size_t pay_cap = (pay_b64_len / 4U + 1U) * 3U;
        uint8_t *pay_buf = (uint8_t *)malloc(pay_cap);
        if (!pay_buf) return ISURUS_JWT_ERR_OOM;
        size_t pay_len = 0U;
        int pay_rc = isurus_base64url_decode(token + dot1 + 1U, pay_b64_len,
                                            pay_buf, pay_cap, &pay_len);
        free(pay_buf);
        if (pay_rc != 0) return ISURUS_JWT_ERR_BASE64URL;
    }

    /* Decode signature; reject wrong length after strict base64url decode. */
    uint8_t sig_buf[128];
    if (sig_b64_len > 170U) return ISURUS_JWT_ERR_SIG_LEN;
    size_t sig_len = 0U;
    if (isurus_base64url_decode(token + dot2 + 1U, sig_b64_len,
                                sig_buf, sizeof(sig_buf), &sig_len) != 0) {
        return ISURUS_JWT_ERR_BASE64URL;
    }
    if (sig_len != 64U) return ISURUS_JWT_ERR_SIG_LEN;

    /* Verify signature over the exact ASCII bytes "<hdr_b64>.<payload_b64>". */
    int ok = crypto_eddsa_check(sig_buf, pubkey, (const uint8_t *)token, dot2);
    return (ok == 0) ? ISURUS_JWT_OK : ISURUS_JWT_ERR_SIG;
}

/* ---- Test harness ---- */

static int g_passed = 0;
static int g_failed = 0;

static void check_eq(const char *name, int got, int expected) {
    if (got == expected) {
        printf("[PASS] %s (rc=%d)\n", name, got);
        g_passed++;
    } else {
        printf("[FAIL] %s (got=%d expected=%d)\n", name, got, expected);
        g_failed++;
    }
}

/* Build a compact JWT signed with Monocypher's crypto_eddsa_sign. */
static size_t build_signed_jwt(char *out, size_t out_cap,
                               const char *hdr_json,
                               const char *pay_json,
                               const uint8_t sk[64],
                               size_t sig_bytes_len) {
    char hdr_b64[256];
    char pay_b64[512];
    char sig_b64[256];
    size_t hl = isurus_base64url_encode((const uint8_t *)hdr_json, strlen(hdr_json),
                                        hdr_b64, sizeof(hdr_b64));
    size_t pl = isurus_base64url_encode((const uint8_t *)pay_json, strlen(pay_json),
                                        pay_b64, sizeof(pay_b64));
    if (hl == (size_t)-1 || pl == (size_t)-1) return 0U;

    int prefix_n = snprintf(out, out_cap, "%s.%s", hdr_b64, pay_b64);
    if (prefix_n <= 0 || (size_t)prefix_n >= out_cap) return 0U;

    uint8_t sig[65];
    memset(sig, 0x42, sizeof(sig));
    crypto_eddsa_sign(sig, sk, (const uint8_t *)out, (size_t)prefix_n);

    size_t sl = isurus_base64url_encode(sig, sig_bytes_len, sig_b64, sizeof(sig_b64));
    if (sl == (size_t)-1) return 0U;

    int total_n = snprintf(out + prefix_n, out_cap - (size_t)prefix_n, ".%s", sig_b64);
    if (total_n <= 0 || (size_t)total_n >= out_cap - (size_t)prefix_n) return 0U;
    return (size_t)prefix_n + (size_t)total_n;
}

int main(void) {
    uint8_t seed1[32] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };
    uint8_t seed2[32];
    memset(seed2, 0xaa, sizeof(seed2));

    uint8_t sk1[64], pk1[32];
    uint8_t sk2[64], pk2[32];
    crypto_eddsa_key_pair(sk1, pk1, seed1);
    crypto_eddsa_key_pair(sk2, pk2, seed2);

    char jwt[2048];
    size_t jlen;

    /* 1. Valid EdDSA token */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}",
                            "{\"sub\":\"user123\",\"exp\":2000000000}",
                            sk1, 64U);
    check_eq("valid EdDSA token",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_OK);

    /* 2. Valid EdDSA token with extra header fields */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"typ\":\"JWT\",\"kid\":\"key-1\",\"meta\":{\"v\":1},\"alg\":\"EdDSA\"}",
                            "{\"sub\":\"admin\",\"scope\":\"read\"}",
                            sk1, 64U);
    check_eq("valid EdDSA token with extra headers",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_OK);

    /* 3. Wrong public key */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}",
                            "{\"sub\":\"user123\"}",
                            sk1, 64U);
    check_eq("wrong pubkey rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk2), ISURUS_JWT_ERR_SIG);

    /* 4. Tampered payload (mutate a char in payload segment) */
    {
        char *d1 = strchr(jwt, '.');
        char orig = d1[2];
        d1[2] = (orig == 'A') ? 'B' : 'A';
        check_eq("tampered payload rejected",
                 isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_SIG);
        d1[2] = orig;
    }

    /* 5. Tampered signature */
    {
        char orig = jwt[jlen - 2U];
        jwt[jlen - 2U] = (orig == 'A') ? 'B' : 'A';
        int rc = isurus_ed25519_jwt_verify(jwt, jlen, pk1);
        check_eq("tampered signature rejected",
                 (rc == ISURUS_JWT_ERR_SIG || rc == ISURUS_JWT_ERR_BASE64URL) ? 1 : 0, 1);
    }

    /* 6. Wrong signature length (short: 63 bytes) */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"EdDSA\"}",
                            "{\"sub\":\"u\"}",
                            sk1, 63U);
    check_eq("wrong signature length (63 bytes) rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_SIG_LEN);

    /* 7. Wrong signature length (long: 65 bytes) */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"EdDSA\"}",
                            "{\"sub\":\"u\"}",
                            sk1, 65U);
    check_eq("wrong signature length (65 bytes) rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_SIG_LEN);

    /* 8. alg: none rejection */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"none\",\"typ\":\"JWT\"}",
                            "{\"sub\":\"attacker\"}",
                            sk1, 64U);
    check_eq("alg: none rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_ALG);

    /* 9. alg: HS256 rejection */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
                            "{\"sub\":\"attacker\"}",
                            sk1, 64U);
    check_eq("alg: HS256 rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_ALG);

    /* 10. Missing alg rejection */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"typ\":\"JWT\"}",
                            "{\"sub\":\"attacker\"}",
                            sk1, 64U);
    check_eq("missing alg rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_ALG);

    /* 11. Duplicate alg rejection */
    jlen = build_signed_jwt(jwt, sizeof(jwt),
                            "{\"alg\":\"EdDSA\",\"alg\":\"none\"}",
                            "{\"sub\":\"attacker\"}",
                            sk1, 64U);
    check_eq("duplicate alg rejected",
             isurus_ed25519_jwt_verify(jwt, jlen, pk1), ISURUS_JWT_ERR_ALG);

    /* 12. Malformed format (2 segments, empty sig, 4 segments) */
    check_eq("2 segments rejected",
             isurus_ed25519_jwt_verify("aaa.bbb", 7U, pk1), ISURUS_JWT_ERR_FORMAT);
    check_eq("empty signature segment rejected",
             isurus_ed25519_jwt_verify("aaa.bbb.", 8U, pk1), ISURUS_JWT_ERR_FORMAT);
    check_eq("4 segments rejected",
             isurus_ed25519_jwt_verify("a.b.c.d", 7U, pk1), ISURUS_JWT_ERR_FORMAT);

    /* 13. Padded base64url signature rejected */
    {
        const char *hdr = "{\"alg\":\"EdDSA\"}";
        const char *pay = "{\"sub\":\"u\"}";
        char hb[64], pb[64];
        isurus_base64url_encode((const uint8_t *)hdr, strlen(hdr), hb, sizeof(hb));
        isurus_base64url_encode((const uint8_t *)pay, strlen(pay), pb, sizeof(pb));
        int n = snprintf(jwt, sizeof(jwt), "%s.%s.AAAA=", hb, pb);
        check_eq("padded base64url signature rejected",
                 isurus_ed25519_jwt_verify(jwt, (size_t)n, pk1), ISURUS_JWT_ERR_BASE64URL);
    }

    /* 14. NULL pointer inputs rejected */
    check_eq("NULL token rejected",
             isurus_ed25519_jwt_verify(NULL, 10U, pk1), ISURUS_JWT_ERR_NULL);
    check_eq("NULL pubkey rejected",
             isurus_ed25519_jwt_verify(jwt, 10U, NULL), ISURUS_JWT_ERR_NULL);

    crypto_wipe(sk1, sizeof(sk1));
    crypto_wipe(sk2, sizeof(sk2));

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
