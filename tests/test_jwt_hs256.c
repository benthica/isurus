#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"

static int build_jwt_hs256(const char* hdr_json, const char* pay_json,
                           const uint8_t* secret, size_t secret_len,
                           char* out, size_t out_cap) {
    char hdr_b64[2048];
    char pay_b64[2048];
    char sig_b64[128];
    uint8_t mac[32];

    size_t hlen = isurus_base64url_encode((const uint8_t*)hdr_json, strlen(hdr_json),
                                         hdr_b64, sizeof(hdr_b64));
    size_t plen = isurus_base64url_encode((const uint8_t*)pay_json, strlen(pay_json),
                                         pay_b64, sizeof(pay_b64));
    if (hlen == (size_t)-1 || plen == (size_t)-1) return -1;

    if (hlen + 1U + plen >= out_cap) return -1;
    memcpy(out, hdr_b64, hlen);
    out[hlen] = '.';
    memcpy(out + hlen + 1U, pay_b64, plen);
    size_t si_len = hlen + 1U + plen;

    isurus_hmac_sha256(secret, secret_len, (const uint8_t*)out, si_len, mac);
    size_t slen = isurus_base64url_encode(mac, sizeof(mac), sig_b64, sizeof(sig_b64));
    isurus_zeroize(mac, sizeof(mac));
    if (slen == (size_t)-1) return -1;

    if (si_len + 1U + slen + 1U > out_cap) return -1;
    out[si_len] = '.';
    memcpy(out + si_len + 1U, sig_b64, slen);
    out[si_len + 1U + slen] = '\0';
    return 0;
}

static int build_jwt_custom_sig(const char* hdr_json, const char* pay_json,
                                const uint8_t* sig, size_t sig_len,
                                char* out, size_t out_cap) {
    char hdr_b64[2048];
    char pay_b64[2048];
    char sig_b64[256];

    size_t hlen = isurus_base64url_encode((const uint8_t*)hdr_json, strlen(hdr_json),
                                         hdr_b64, sizeof(hdr_b64));
    size_t plen = isurus_base64url_encode((const uint8_t*)pay_json, strlen(pay_json),
                                         pay_b64, sizeof(pay_b64));
    size_t slen = isurus_base64url_encode(sig, sig_len, sig_b64, sizeof(sig_b64));
    if (hlen == (size_t)-1 || plen == (size_t)-1 || slen == (size_t)-1) return -1;
    if (hlen + 1U + plen + 1U + slen + 1U > out_cap) return -1;
    int n = snprintf(out, out_cap, "%.*s.%.*s.%.*s",
                     (int)hlen, hdr_b64, (int)plen, pay_b64, (int)slen, sig_b64);
    return (n > 0) ? 0 : -1;
}

static int g_passed = 0;
static void check_eq(const char* name, int got, int expected) {
    if (got != expected) {
        fprintf(stderr, "FAIL: %s (got %d, expected %d)\n", name, got, expected);
        exit(1);
    }
    g_passed++;
    printf("PASS: %s -> %d\n", name, got);
}

int main(void) {
    const uint8_t secret[] = "super-secret-hs256-key-32-bytes!";
    const size_t secret_len = sizeof(secret) - 1U;
    const uint8_t wrong_secret[] = "wrong-secret-hs256-key-32-bytes!";
    const size_t wrong_secret_len = sizeof(wrong_secret) - 1U;

    char tok[4096];
    char tok_tampered[4096];

    /* 1. Valid RFC 7515 Appendix A.1 HS256 JWT vector. */
    const char* rfc_jwt =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
        "."
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
        "."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const char* rfc_key_b64 =
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
    uint8_t rfc_key[64];
    size_t rfc_key_len = 0U;
    assert(isurus_base64url_decode(rfc_key_b64, strlen(rfc_key_b64),
                                   rfc_key, sizeof(rfc_key), &rfc_key_len) == 0);
    assert(rfc_key_len == 64U);
    check_eq("rfc7515_a1_valid",
             isurus_jwt_verify_hs256(rfc_jwt, strlen(rfc_jwt), rfc_key, rfc_key_len), 0);
    check_eq("rfc7515_a1_wrong_key",
             isurus_jwt_verify_hs256(rfc_jwt, strlen(rfc_jwt), wrong_secret, wrong_secret_len), -7);

    /* 2. Valid HS256 token with typ, kid, nested meta object. */
    const char* hdr_ok = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"k1\",\"meta\":{\"v\":1,\"ok\":true}}";
    const char* pay_ok = "{\"sub\":\"alice\",\"iat\":1700000000}";
    assert(build_jwt_hs256(hdr_ok, pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("valid_hs256_token",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), 0);

    /* 3. Wrong secret. */
    check_eq("wrong_secret",
             isurus_jwt_verify_hs256(tok, strlen(tok), wrong_secret, wrong_secret_len), -7);

    /* 4. Tampered payload (single char flip in payload segment). */
    strcpy(tok_tampered, tok);
    char* d1 = strchr(tok_tampered, '.');
    assert(d1 != NULL);
    d1[1] = (d1[1] == 'a') ? 'b' : 'a';
    check_eq("tampered_payload",
             isurus_jwt_verify_hs256(tok_tampered, strlen(tok_tampered), secret, secret_len), -7);

    /* 5. alg: none */
    assert(build_jwt_hs256("{\"alg\":\"none\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("alg_none_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -5);

    /* 6. alg: RS256 */
    assert(build_jwt_hs256("{\"alg\":\"RS256\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("alg_rs256_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -5);

    /* 7. alg: EdDSA */
    assert(build_jwt_hs256("{\"alg\":\"EdDSA\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("alg_eddsa_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -5);

    /* 8. Missing alg */
    assert(build_jwt_hs256("{\"typ\":\"JWT\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("missing_alg_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -4);

    /* 9. Duplicate alg keys */
    assert(build_jwt_hs256("{\"alg\":\"RS256\",\"alg\":\"HS256\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("duplicate_alg_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -4);

    /* 10. Invalid JSON header */
    assert(build_jwt_hs256("{alg:\"HS256\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("invalid_json_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -4);

    /* 11. Trailing garbage after JSON header */
    assert(build_jwt_hs256("{\"alg\":\"HS256\"} junk", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    check_eq("trailing_garbage_json_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -4);

    /* 12. Embedded NUL in decoded header JSON */
    {
        const char hdr_nul[] = "{\"alg\":\"HS256\"}\0extra";
        char hdr_b64[128], pay_b64[128], sig_b64[128];
        uint8_t mac[32];
        size_t hl = isurus_base64url_encode((const uint8_t*)hdr_nul, sizeof(hdr_nul) - 1U,
                                            hdr_b64, sizeof(hdr_b64));
        size_t pl = isurus_base64url_encode((const uint8_t*)pay_ok, strlen(pay_ok),
                                            pay_b64, sizeof(pay_b64));
        assert(hl != (size_t)-1 && pl != (size_t)-1);
        int n = snprintf(tok, sizeof(tok), "%.*s.%.*s", (int)hl, hdr_b64, (int)pl, pay_b64);
        assert(n > 0);
        isurus_hmac_sha256(secret, secret_len, (const uint8_t*)tok, (size_t)n, mac);
        size_t sl = isurus_base64url_encode(mac, sizeof(mac), sig_b64, sizeof(sig_b64));
        assert(sl != (size_t)-1);
        snprintf(tok + n, sizeof(tok) - (size_t)n, ".%.*s", (int)sl, sig_b64);
        check_eq("embedded_nul_header_rejected",
                 isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -4);
    }

    /* 13. 2 segments and 4 segments */
    const char* two_seg = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0";
    check_eq("two_segments_rejected",
             isurus_jwt_verify_hs256(two_seg, strlen(two_seg), secret, secret_len), -2);
    const char* four_seg = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.AAAA.BBBB";
    check_eq("four_segments_rejected",
             isurus_jwt_verify_hs256(four_seg, strlen(four_seg), secret, secret_len), -2);

    /* 14. Empty segments and whitespace */
    const char* empty_seg = "eyJhbGciOiJIUzI1NiJ9..AAAA";
    check_eq("empty_segment_rejected",
             isurus_jwt_verify_hs256(empty_seg, strlen(empty_seg), secret, secret_len), -2);
    const char* ws_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0. AAAA";
    check_eq("whitespace_rejected",
             isurus_jwt_verify_hs256(ws_tok, strlen(ws_tok), secret, secret_len), -2);

    /* 15. Padding '=' in token */
    const char* pad_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk=";
    check_eq("padding_eq_rejected",
             isurus_jwt_verify_hs256(pad_tok, strlen(pad_tok), secret, secret_len), -2);

    /* 16. Wrong signature length (31 bytes and 33 bytes) */
    uint8_t sig31[31];
    uint8_t sig33[33];
    memset(sig31, 0x42, sizeof(sig31));
    memset(sig33, 0x42, sizeof(sig33));
    assert(build_jwt_custom_sig("{\"alg\":\"HS256\"}", pay_ok, sig31, sizeof(sig31), tok, sizeof(tok)) == 0);
    check_eq("sig_len_31_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -6);
    assert(build_jwt_custom_sig("{\"alg\":\"HS256\"}", pay_ok, sig33, sizeof(sig33), tok, sizeof(tok)) == 0);
    check_eq("sig_len_33_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -6);

    /* 17. Non-canonical base64url trailing bits in header ("{\"alg\":\"HS256\"}" -> last char altered). */
    assert(build_jwt_hs256("{\"alg\":\"HS256\"}", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    /* len("{\"alg\":\"HS256\"}") == 15 -> 20 b64url chars; test rem==2/3 via extra space */
    assert(build_jwt_hs256("{\"alg\":\"HS256\"} ", pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
    d1 = strchr(tok, '.');
    assert(d1 != NULL && d1 > tok);
    /* 'Q'->16 (low 2 bits 0) => 'R'->17 (non-zero trailing bit) */
    d1[-1] = 'R';
    check_eq("non_canonical_b64url_rejected",
             isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), -3);

    /* 18. NULL / empty args */
    check_eq("null_token", isurus_jwt_verify_hs256(NULL, 10U, secret, secret_len), -1);
    check_eq("empty_token", isurus_jwt_verify_hs256("", 0U, secret, secret_len), -1);
    check_eq("null_secret", isurus_jwt_verify_hs256(rfc_jwt, strlen(rfc_jwt), NULL, 10U), -1);
    check_eq("empty_secret", isurus_jwt_verify_hs256(rfc_jwt, strlen(rfc_jwt), secret, 0U), -1);

    /* 19. Large header (> 512 bytes decoded) exercises heap path + zeroize + free. */
    {
        char big_hdr[700];
        size_t pos = (size_t)snprintf(big_hdr, sizeof(big_hdr), "{\"alg\":\"HS256\",\"pad\":\"");
        memset(big_hdr + pos, 'x', 580U);
        pos += 580U;
        strcpy(big_hdr + pos, "\"}");
        assert(build_jwt_hs256(big_hdr, pay_ok, secret, secret_len, tok, sizeof(tok)) == 0);
        check_eq("large_heap_header_valid",
                 isurus_jwt_verify_hs256(tok, strlen(tok), secret, secret_len), 0);
    }

    isurus_zeroize(rfc_key, sizeof(rfc_key));
    printf("\nALL %d TESTS PASSED\n", g_passed);
    return 0;
}
