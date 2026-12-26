/* Strict ISO C99 test suite for runtime/isurus_jwt_jwks.h.
 * Co-includes runtime/isurus_rt.h to guarantee zero symbol collisions.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"
#include "isurus_jwt_jwks.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
    } \
} while (0)

#define CHECK_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d [%s], expected %d [%s])\n", \
                __FILE__, __LINE__, msg, _a, isurus_jwt_strerror(_a), _e, isurus_jwt_strerror(_e)); \
    } \
} while (0)

static void test_base64url_strict(void) {
    static const uint8_t raw[] = { 0xfb, 0xff, 0xfe, 0x00, 0x01 };
    char enc[32];
    uint8_t dec[32];
    size_t elen = 0u, dlen = 0u;

    CHECK_EQ_INT(isurus_jwt_base64url_encode(raw, sizeof(raw), enc, sizeof(enc), &elen),
                 ISURUS_JWT_OK, "b64url encode ok");
    CHECK(strchr(enc, '=') == NULL, "b64url has no padding");
    CHECK(strchr(enc, '+') == NULL && strchr(enc, '/') == NULL, "b64url uses URL-safe alphabet");
    CHECK_EQ_INT(isurus_jwt_base64url_decode(enc, elen, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_OK, "b64url decode ok");
    CHECK(dlen == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0, "b64url roundtrip matches");

    /* Reject padding, standard alphabet, whitespace, invalid length, non-canonical bits */
    CHECK_EQ_INT(isurus_jwt_base64url_decode("AQ==", 4u, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_ERR_BASE64URL, "b64url rejects padding");
    CHECK_EQ_INT(isurus_jwt_base64url_decode("ab+d", 4u, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_ERR_BASE64URL, "b64url rejects +");
    CHECK_EQ_INT(isurus_jwt_base64url_decode("ab/d", 4u, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_ERR_BASE64URL, "b64url rejects /");
    CHECK_EQ_INT(isurus_jwt_base64url_decode("a", 1u, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_ERR_BASE64URL, "b64url rejects len%4==1");
    CHECK_EQ_INT(isurus_jwt_base64url_decode("AB", 2u, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_ERR_BASE64URL, "b64url rejects non-canonical 2-char tail");
    CHECK_EQ_INT(isurus_jwt_base64url_decode("AAB", 3u, dec, sizeof(dec), &dlen),
                 ISURUS_JWT_ERR_BASE64URL, "b64url rejects non-canonical 3-char tail");
}

static void test_rfc8032_ed25519_vector1(void) {
    /* RFC 8032 section 7.1 TEST 1 (empty message) */
    static const uint8_t seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    static const uint8_t exp_pk[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    static const uint8_t exp_sig[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
    };
    uint8_t pk[32], sk_copy[32], sig[64];
    isurus_jwt_ed25519_keypair(pk, sk_copy, seed);
    CHECK(memcmp(pk, exp_pk, 32u) == 0, "RFC 8032 TEST 1 public key matches");
    isurus_jwt_ed25519_sign(sig, seed, (const uint8_t *)"", 0u);
    CHECK(memcmp(sig, exp_sig, 64u) == 0, "RFC 8032 TEST 1 signature matches");
    CHECK_EQ_INT(isurus_jwt_ed25519_verify(sig, pk, (const uint8_t *)"", 0u),
                 0, "RFC 8032 TEST 1 verify ok");
    sig[0] ^= 0x01u;
    CHECK(isurus_jwt_ed25519_verify(sig, pk, (const uint8_t *)"", 0u) != 0,
          "RFC 8032 tampered sig rejected");
}

static void build_unsigned_token(const char *hdr_json, const char *payload_json,
                                 const char *sig_b64, char *out, size_t out_cap) {
    size_t h_len = 0u, p_len = 0u;
    int rc;
    rc = isurus_jwt_base64url_encode((const uint8_t *)hdr_json, strlen(hdr_json),
                                     out, out_cap, &h_len);
    CHECK_EQ_INT(rc, ISURUS_JWT_OK, "encode hdr");
    out[h_len] = '.';
    rc = isurus_jwt_base64url_encode((const uint8_t *)payload_json, strlen(payload_json),
                                     out + h_len + 1u, out_cap - (h_len + 1u), &p_len);
    CHECK_EQ_INT(rc, ISURUS_JWT_OK, "encode payload");
    out[h_len + 1u + p_len] = '.';
    strcpy(out + h_len + 1u + p_len + 1u, sig_b64);
}

static void test_hs256_eddsa_roundtrips_and_rotation(void) {
    static const uint8_t hs_k1[] = "super-secret-hs256-key-one-32byt";
    static const uint8_t hs_k2[] = "super-secret-hs256-key-two-32byt";
    static const uint8_t ed_seed1[32] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
    };
    static const uint8_t ed_seed2[32] = {
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
        57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72
    };
    uint8_t ed_pk1[32], ed_pk2[32];
    isurus_jwks_keyring ring;
    isurus_jwt_validate_opts opts;
    isurus_jwt_header hdr;
    isurus_jwt_claims cl;
    char tok_hs1[1024], tok_hs2[1024], tok_ed1[1024], tok_ed2[1024];
    size_t tlen_hs1 = 0u, tlen_hs2 = 0u, tlen_ed1 = 0u, tlen_ed2 = 0u;
    const char *payload =
        "{\"iss\":\"https://auth.isurus.dev\","
        "\"sub\":\"user-42\","
        "\"aud\":[\"api-v1\",\"admin\"],"
        "\"jti\":\"jti-001\","
        "\"iat\":1700000000,\"nbf\":1700000000,\"exp\":1700003600}";

    isurus_jwt_ed25519_keypair(ed_pk1, NULL, ed_seed1);
    isurus_jwt_ed25519_keypair(ed_pk2, NULL, ed_seed2);

    isurus_jwks_init(&ring);
    CHECK_EQ_INT(isurus_jwks_add_hs256(&ring, "hs-1", hs_k1, sizeof(hs_k1) - 1u),
                 ISURUS_JWT_OK, "add hs-1");
    CHECK_EQ_INT(isurus_jwks_add_hs256(&ring, "hs-2", hs_k2, sizeof(hs_k2) - 1u),
                 ISURUS_JWT_OK, "add hs-2");
    CHECK_EQ_INT(isurus_jwks_add_ed25519(&ring, "ed-1", ed_pk1),
                 ISURUS_JWT_OK, "add ed-1");
    CHECK_EQ_INT(isurus_jwks_add_ed25519(&ring, "ed-2", ed_pk2),
                 ISURUS_JWT_OK, "add ed-2");

    /* Sign all four tokens */
    CHECK_EQ_INT(isurus_jwt_sign_hs256("hs-1", hs_k1, sizeof(hs_k1) - 1u, payload,
                                       tok_hs1, sizeof(tok_hs1), &tlen_hs1),
                 ISURUS_JWT_OK, "sign hs-1");
    CHECK_EQ_INT(isurus_jwt_sign_hs256("hs-2", hs_k2, sizeof(hs_k2) - 1u, payload,
                                       tok_hs2, sizeof(tok_hs2), &tlen_hs2),
                 ISURUS_JWT_OK, "sign hs-2");
    CHECK_EQ_INT(isurus_jwt_sign_eddsa("ed-1", ed_seed1, payload,
                                       tok_ed1, sizeof(tok_ed1), &tlen_ed1),
                 ISURUS_JWT_OK, "sign ed-1");
    CHECK_EQ_INT(isurus_jwt_sign_eddsa("ed-2", ed_seed2, payload,
                                       tok_ed2, sizeof(tok_ed2), &tlen_ed2),
                 ISURUS_JWT_OK, "sign ed-2");

    memset(&opts, 0, sizeof(opts));
    opts.now_sec = 1700001000;
    opts.clock_skew_sec = 30;
    opts.required_iss = "https://auth.isurus.dev";
    opts.required_aud = "api-v1";
    opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_ALL;
    opts.require_exp = 1;
    opts.require_nbf = 1;
    opts.require_iat = 1;
    opts.require_kid = 1;

    CHECK_EQ_INT(isurus_jwt_validate(tok_hs1, tlen_hs1, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_OK, "validate hs-1");
    CHECK(hdr.alg == ISURUS_JWT_ALG_HS256 && strcmp(hdr.kid, "hs-1") == 0, "hs-1 header fields");
    CHECK(strcmp(cl.sub, "user-42") == 0 && strcmp(cl.jti, "jti-001") == 0 && cl.aud_count == 2u,
          "hs-1 claims parsed");

    CHECK_EQ_INT(isurus_jwt_validate(tok_ed1, tlen_ed1, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_OK, "validate ed-1");
    CHECK(hdr.alg == ISURUS_JWT_ALG_EDDSA && strcmp(hdr.kid, "ed-1") == 0, "ed-1 header fields");

    /* Revoke hs-1 and ed-1; rotation keeps hs-2 and ed-2 valid */
    CHECK_EQ_INT(isurus_jwks_revoke(&ring, "hs-1"), ISURUS_JWT_OK, "revoke hs-1");
    CHECK_EQ_INT(isurus_jwks_revoke(&ring, "ed-1"), ISURUS_JWT_OK, "revoke ed-1");

    CHECK_EQ_INT(isurus_jwt_validate(tok_hs1, tlen_hs1, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_ERR_KEY_REVOKED, "revoked hs-1 rejected");
    CHECK_EQ_INT(isurus_jwt_validate(tok_hs2, tlen_hs2, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_OK, "rotated hs-2 accepted");
    CHECK_EQ_INT(isurus_jwt_validate(tok_ed1, tlen_ed1, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_ERR_KEY_REVOKED, "revoked ed-1 rejected");
    CHECK_EQ_INT(isurus_jwt_validate(tok_ed2, tlen_ed2, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_OK, "rotated ed-2 accepted");

    /* Allowed algorithm mask restriction */
    opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_EDDSA;
    CHECK_EQ_INT(isurus_jwt_validate(tok_hs2, tlen_hs2, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_ERR_ALG_DISALLOWED, "HS256 rejected when only EdDSA allowed");
    CHECK_EQ_INT(isurus_jwt_validate(tok_ed2, tlen_ed2, &ring, &opts, &hdr, &cl),
                 ISURUS_JWT_OK, "EdDSA accepted when EdDSA allowed");

    /* Algorithm-confusion attack: sign HS256 using Ed25519 public key bytes as secret */
    {
        char forged[1024];
        size_t flen = 0u;
        opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_ALL;
        CHECK_EQ_INT(isurus_jwt_sign_hs256("ed-2", ed_pk2, sizeof(ed_pk2), payload,
                                           forged, sizeof(forged), &flen),
                     ISURUS_JWT_OK, "attacker builds forged HS256 with ed-2 pubkey");
        CHECK_EQ_INT(isurus_jwt_validate(forged, flen, &ring, &opts, &hdr, &cl),
                     ISURUS_JWT_ERR_ALG_MISMATCH, "algorithm confusion rejected");
    }

    isurus_jwks_wipe(&ring);
}

static void test_alg_none_malformed_and_tampering(void) {
    static const uint8_t hs_k[] = "test-secret-for-tamper-checks-32";
    isurus_jwks_keyring ring;
    isurus_jwt_validate_opts opts;
    char tok[1024];
    char bad[1024];
    size_t tlen = 0u;
    char *dot1;
    char *dot2;

    isurus_jwks_init(&ring);
    CHECK_EQ_INT(isurus_jwks_add_hs256(&ring, "k1", hs_k, sizeof(hs_k) - 1u),
                 ISURUS_JWT_OK, "add k1");
    memset(&opts, 0, sizeof(opts));
    opts.now_sec = 1700001000;

    /* alg: "none", "NONE", missing alg, duplicate alg */
    build_unsigned_token("{\"alg\":\"none\",\"typ\":\"JWT\"}", "{\"sub\":\"u\"}", "AA", bad, sizeof(bad));
    CHECK_EQ_INT(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_ALG_NONE, "alg none rejected");

    build_unsigned_token("{\"alg\":\"NONE\",\"typ\":\"JWT\"}", "{\"sub\":\"u\"}", "AA", bad, sizeof(bad));
    CHECK_EQ_INT(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_ALG_NONE, "alg NONE rejected");

    build_unsigned_token("{\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"sub\":\"u\"}", "AA", bad, sizeof(bad));
    CHECK_EQ_INT(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_ALG_MISSING, "missing alg rejected");

    build_unsigned_token("{\"alg\":\"HS256\",\"alg\":\"none\",\"kid\":\"k1\"}", "{\"sub\":\"u\"}", "AA", bad, sizeof(bad));
    CHECK_EQ_INT(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_JSON, "duplicate alg rejected");

    /* Malformed 2-part, 4-part, empty sig */
    CHECK_EQ_INT(isurus_jwt_validate("aaa.bbb", 7u, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_FORMAT, "2-part rejected");
    CHECK_EQ_INT(isurus_jwt_validate("aaa.bbb.ccc.ddd", 15u, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_FORMAT, "4-part rejected");
    CHECK_EQ_INT(isurus_jwt_validate("aaa.bbb.", 8u, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_FORMAT, "empty sig rejected");

    /* Tampered payload, header, signature */
    CHECK_EQ_INT(isurus_jwt_sign_hs256("k1", hs_k, sizeof(hs_k) - 1u,
                                       "{\"sub\":\"alice\",\"exp\":1700002000}",
                                       tok, sizeof(tok), &tlen),
                 ISURUS_JWT_OK, "sign valid token");
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_OK, "untampered token valid");

    strcpy(bad, tok);
    dot1 = strchr(bad, '.');
    dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
    CHECK(dot1 != NULL && dot2 != NULL, "dots found");
    if (dot1 && dot2) {
        /* flip a char in header */
        bad[1] = (bad[1] == 'A') ? 'B' : 'A';
        CHECK(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL) != ISURUS_JWT_OK,
              "tampered header rejected");

        /* flip a char in payload */
        strcpy(bad, tok);
        dot1 = strchr(bad, '.');
        dot1[2] = (dot1[2] == 'A') ? 'B' : 'A';
        CHECK(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL) != ISURUS_JWT_OK,
              "tampered payload rejected");

        /* flip a char in signature */
        strcpy(bad, tok);
        dot2 = strrchr(bad, '.');
        dot2[2] = (dot2[2] == 'A') ? 'B' : 'A';
        CHECK_EQ_INT(isurus_jwt_validate(bad, strlen(bad), &ring, &opts, NULL, NULL),
                     ISURUS_JWT_ERR_SIG, "tampered signature rejected");
    }

    isurus_jwks_wipe(&ring);
}

static void test_time_claims_and_iss_aud(void) {
    static const uint8_t hs_k[] = "time-claims-secret-key-32-bytes!";
    isurus_jwks_keyring ring;
    isurus_jwt_validate_opts opts;
    char tok[1024];
    size_t tlen = 0u;

    isurus_jwks_init(&ring);
    CHECK_EQ_INT(isurus_jwks_add_hs256(&ring, "t1", hs_k, sizeof(hs_k) - 1u),
                 ISURUS_JWT_OK, "add t1");

    CHECK_EQ_INT(isurus_jwt_sign_hs256(
                     "t1", hs_k, sizeof(hs_k) - 1u,
                     "{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\","
                     "\"iat\":1000,\"nbf\":1050,\"exp\":2000}",
                     tok, sizeof(tok), &tlen),
                 ISURUS_JWT_OK, "sign time-claims token");

    memset(&opts, 0, sizeof(opts));
    opts.clock_skew_sec = 10;
    opts.required_iss = "https://issuer.example";
    opts.required_aud = "svc-a";

    /* Valid inside window */
    opts.now_sec = 1500;
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_OK, "inside exp/nbf window");

    /* nbf with skew: now=1040, skew=10 => 1050 >= 1050 valid; now=1039 => rejected */
    opts.now_sec = 1040;
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_OK, "nbf boundary accepted with skew");
    opts.now_sec = 1039;
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_NOT_BEFORE, "nbf rejected beyond skew");

    /* exp with skew: now=2009, skew=10 => 1999 < 2000 valid; now=2010 => 2000 >= 2000 expired */
    opts.now_sec = 2009;
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_OK, "exp boundary accepted with skew");
    opts.now_sec = 2010;
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_EXPIRED, "exp rejected beyond skew");

    /* Wrong iss / aud */
    opts.now_sec = 1500;
    opts.required_iss = "https://wrong.example";
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_ISS, "wrong iss rejected");
    opts.required_iss = "https://issuer.example";
    opts.required_aud = "svc-b";
    CHECK_EQ_INT(isurus_jwt_validate(tok, tlen, &ring, &opts, NULL, NULL),
                 ISURUS_JWT_ERR_AUD, "wrong aud rejected");

    isurus_jwks_wipe(&ring);
}

int main(void) {
    test_base64url_strict();
    test_rfc8032_ed25519_vector1();
    test_hs256_eddsa_roundtrips_and_rotation();
    test_alg_none_malformed_and_tampering();
    test_time_claims_and_iss_aud();

    printf("test_jwt_jwks: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
