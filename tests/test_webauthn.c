/* Test suite for runtime/isurus_webauthn.h (WebAuthn / FIDO2 Assertion Verifier) */

#include "isurus_rt.h"
#include "isurus_webauthn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define WA_CHECK(cond, msg) do {                                        \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fail++;                                                       \
    } else {                                                            \
        g_pass++;                                                       \
    }                                                                   \
} while (0)

/* Encode an OKP Ed25519 COSE_Key CBOR map: {1: 1, 3: -8, -1: 6, -2: bstr(32)} */
static size_t build_cose_ed25519(uint8_t *out, const uint8_t pk[32]) {
    size_t n = 0u;
    out[n++] = 0xa4u; /* map(4) */
    out[n++] = 0x01u; /* 1 (kty) */
    out[n++] = 0x01u; /* 1 (OKP) */
    out[n++] = 0x03u; /* 3 (alg) */
    out[n++] = 0x27u; /* -8 (EdDSA) */
    out[n++] = 0x20u; /* -1 (crv) */
    out[n++] = 0x06u; /* 6 (Ed25519) */
    out[n++] = 0x21u; /* -2 (x) */
    out[n++] = 0x58u; /* bstr(1-byte len) */
    out[n++] = 0x20u; /* 32 */
    memcpy(out + n, pk, 32u);
    n += 32u;
    return n;
}

/* Encode an EC2 P-256 COSE_Key CBOR map: {1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32)} */
static size_t build_cose_p256(uint8_t *out, const uint8_t x[32], const uint8_t y[32]) {
    size_t n = 0u;
    out[n++] = 0xa5u; /* map(5) */
    out[n++] = 0x01u; /* 1 (kty) */
    out[n++] = 0x02u; /* 2 (EC2) */
    out[n++] = 0x03u; /* 3 (alg) */
    out[n++] = 0x26u; /* -7 (ES256) */
    out[n++] = 0x20u; /* -1 (crv) */
    out[n++] = 0x01u; /* 1 (P-256) */
    out[n++] = 0x21u; /* -2 (x) */
    out[n++] = 0x58u; /* bstr(1-byte len) */
    out[n++] = 0x20u; /* 32 */
    memcpy(out + n, x, 32u);
    n += 32u;
    out[n++] = 0x22u; /* -3 (y) */
    out[n++] = 0x58u; /* bstr(1-byte len) */
    out[n++] = 0x20u; /* 32 */
    memcpy(out + n, y, 32u);
    n += 32u;
    return n;
}

static void build_auth_data_minimal(uint8_t out[37], const char *rp_id,
                                    uint8_t flags, uint32_t sign_count) {
    isurus_wa_sha256((const uint8_t *)rp_id, strlen(rp_id), out);
    out[32] = flags;
    out[33] = (uint8_t)(sign_count >> 24);
    out[34] = (uint8_t)(sign_count >> 16);
    out[35] = (uint8_t)(sign_count >>  8);
    out[36] = (uint8_t)(sign_count);
}

static size_t build_client_data_json(char *out, size_t cap,
                                     const char *type,
                                     const uint8_t *challenge, size_t ch_len,
                                     const char *origin,
                                     const char *extra_field) {
    char ch_b64[ISURUS_WA_MAX_CHALLENGE_LEN + 1u];
    size_t ch_b64_len = 0u;
    int rc = isurus_wa_base64url_encode(challenge, ch_len, ch_b64, sizeof(ch_b64), &ch_b64_len);
    int n;
    (void)rc;
    if (extra_field) {
        n = snprintf(out, cap,
                     "{\"type\":\"%s\",\"challenge\":\"%s\",\"origin\":\"%s\",%s}",
                     type, ch_b64, origin, extra_field);
    } else {
        n = snprintf(out, cap,
                     "{\"type\":\"%s\",\"challenge\":\"%s\",\"origin\":\"%s\",\"crossOrigin\":false}",
                     type, ch_b64, origin);
    }
    return n > 0 ? (size_t)n : 0u;
}

static void sign_assertion_ed25519(uint8_t sig[64], const uint8_t seed[32],
                                    const uint8_t *auth_data, size_t auth_len,
                                    const char *client_json, size_t client_len) {
    uint8_t client_hash[32];
    uint8_t signed_data[512];
    isurus_wa_sha256((const uint8_t *)client_json, client_len, client_hash);
    memcpy(signed_data, auth_data, auth_len);
    memcpy(signed_data + auth_len, client_hash, 32u);
    isurus_wa_ed25519_sign(sig, seed, signed_data, auth_len + 32u);
}

typedef struct {
    int called;
    int return_val;
    size_t last_msg_len;
    size_t last_sig_len;
} mock_verifier_ctx;

static int mock_p256_verify(const isurus_wa_cose_key *key,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len,
                            void *ctx) {
    mock_verifier_ctx *m = (mock_verifier_ctx *)ctx;
    (void)msg;
    (void)sig;
    m->called++;
    m->last_msg_len = msg_len;
    m->last_sig_len = sig_len;
    if (key->kty != ISURUS_WA_KTY_EC2 || key->alg != ISURUS_WA_ALG_ES256) return -1;
    return m->return_val;
}

static void test_cose_key_cbor(void) {
    uint8_t pk[32], x[32], y[32];
    uint8_t cbor[128];
    size_t cbor_len, consumed = 0u;
    isurus_wa_cose_key key;
    size_t i;

    for (i = 0u; i < 32u; i++) {
        pk[i] = (uint8_t)(0x10u + i);
        x[i]  = (uint8_t)(0x40u + i);
        y[i]  = (uint8_t)(0x80u + i);
    }

    /* Ed25519 OKP */
    cbor_len = build_cose_ed25519(cbor, pk);
    WA_CHECK(isurus_wa_parse_cose_key(cbor, cbor_len, &key, &consumed) == ISURUS_WA_OK,
             "parse Ed25519 COSE_Key");
    WA_CHECK(consumed == cbor_len, "Ed25519 COSE_Key consumed exact bytes");
    WA_CHECK(key.kty == ISURUS_WA_KTY_OKP && key.alg == ISURUS_WA_ALG_EDDSA &&
             key.crv == ISURUS_WA_CRV_ED25519, "Ed25519 COSE_Key fields");
    WA_CHECK(memcmp(key.x, pk, 32u) == 0 && !key.has_y, "Ed25519 COSE_Key pubkey bytes");

    /* P-256 EC2 */
    cbor_len = build_cose_p256(cbor, x, y);
    WA_CHECK(isurus_wa_parse_cose_key(cbor, cbor_len, &key, &consumed) == ISURUS_WA_OK,
             "parse P-256 COSE_Key");
    WA_CHECK(consumed == cbor_len, "P-256 COSE_Key consumed exact bytes");
    WA_CHECK(key.kty == ISURUS_WA_KTY_EC2 && key.alg == ISURUS_WA_ALG_ES256 &&
             key.crv == ISURUS_WA_CRV_P256, "P-256 COSE_Key fields");
    WA_CHECK(memcmp(key.x, x, 32u) == 0 && memcmp(key.y, y, 32u) == 0,
             "P-256 COSE_Key x/y bytes");

    /* Truncated CBOR rejected */
    WA_CHECK(isurus_wa_parse_cose_key(cbor, cbor_len - 1u, &key, NULL) != ISURUS_WA_OK,
             "truncated COSE_Key rejected");

    /* Mismatched kty/alg (OKP with ES256) rejected */
    cbor_len = build_cose_ed25519(cbor, pk);
    cbor[4] = 0x26u; /* -7 ES256 instead of -8 EdDSA */
    WA_CHECK(isurus_wa_parse_cose_key(cbor, cbor_len, &key, NULL) == ISURUS_WA_ERR_COSE_KEY,
             "mismatched kty/alg COSE_Key rejected");

    /* Wrong pubkey length (31 bytes) rejected */
    cbor_len = build_cose_ed25519(cbor, pk);
    cbor[9] = 0x1fu;
    WA_CHECK(isurus_wa_parse_cose_key(cbor, cbor_len - 1u, &key, NULL) == ISURUS_WA_ERR_COSE_KEY,
             "short Ed25519 pubkey rejected");

    /* Duplicate label rejected */
    {
        uint8_t dup[] = { 0xa2u, 0x01u, 0x01u, 0x01u, 0x01u };
        WA_CHECK(isurus_wa_parse_cose_key(dup, sizeof(dup), &key, NULL) == ISURUS_WA_ERR_COSE_KEY,
                 "duplicate COSE_Key label rejected");
    }

    /* Non-map CBOR rejected */
    {
        uint8_t arr[] = { 0x82u, 0x01u, 0x02u };
        WA_CHECK(isurus_wa_parse_cose_key(arr, sizeof(arr), &key, NULL) == ISURUS_WA_ERR_COSE_KEY,
                 "non-map CBOR rejected");
    }
}

static void test_authenticator_data(void) {
    uint8_t auth_min[37];
    uint8_t auth_at[128];
    uint8_t pk[32];
    isurus_wa_auth_data parsed;
    size_t n, i;

    for (i = 0u; i < 32u; i++) pk[i] = (uint8_t)(0xa0u + i);

    /* Minimal 37 bytes */
    build_auth_data_minimal(auth_min, "example.com",
                            ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV | ISURUS_WA_FLAG_BE,
                            0x01020304u);
    WA_CHECK(isurus_wa_parse_auth_data(auth_min, 37u, &parsed) == ISURUS_WA_OK,
             "parse minimal 37B authenticatorData");
    WA_CHECK(parsed.flags == (ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV | ISURUS_WA_FLAG_BE),
             "authData flags preserved");
    WA_CHECK(parsed.sign_count == 0x01020304u, "authData BE signCount decoded");
    WA_CHECK(!parsed.has_attested_cred && !parsed.has_extensions,
             "no AT/ED in minimal authData");

    /* Truncated (<37 bytes) rejected */
    WA_CHECK(isurus_wa_parse_auth_data(auth_min, 36u, &parsed) == ISURUS_WA_ERR_AUTH_DATA_LEN,
             "36B authData rejected");

    /* With AT (attestedCredentialData) + ED (extensions) */
    build_auth_data_minimal(auth_at, "example.com",
                            ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_AT | ISURUS_WA_FLAG_ED,
                            7u);
    n = 37u;
    memset(auth_at + n, 0x55, 16u); /* AAGUID */
    n += 16u;
    auth_at[n++] = 0x00u;
    auth_at[n++] = 0x04u; /* credentialIdLength = 4 */
    auth_at[n++] = 0xdeu; auth_at[n++] = 0xadu; auth_at[n++] = 0xbeu; auth_at[n++] = 0xefu;
    n += build_cose_ed25519(auth_at + n, pk);
    auth_at[n++] = 0xa0u; /* empty CBOR extension map {} */

    WA_CHECK(isurus_wa_parse_auth_data(auth_at, n, &parsed) == ISURUS_WA_OK,
             "parse AT+ED authenticatorData");
    WA_CHECK(parsed.has_attested_cred, "AT flag parsed");
    WA_CHECK(parsed.credential_id_len == 4u && parsed.credential_id[0] == 0xdeu,
             "credentialId extracted");
    WA_CHECK(parsed.credential_public_key.kty == ISURUS_WA_KTY_OKP &&
             memcmp(parsed.credential_public_key.x, pk, 32u) == 0,
             "embedded COSE_Key extracted");
    WA_CHECK(parsed.has_extensions && parsed.extensions_len == 1u &&
             parsed.extensions[0] == 0xa0u,
             "ED extensions extracted");

    /* Truncated AT data rejected */
    WA_CHECK(isurus_wa_parse_auth_data(auth_at, 40u, &parsed) == ISURUS_WA_ERR_AUTH_DATA_AT,
             "truncated AT authData rejected");
}

static void test_client_data_json(void) {
    const uint8_t challenge[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    const uint8_t bad_challenge[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,17 };
    char json[512];
    size_t jlen;
    isurus_wa_client_data cd;

    /* Valid webauthn.get with extra nested fields */
    jlen = build_client_data_json(json, sizeof(json), "webauthn.get",
                                  challenge, sizeof(challenge),
                                  "https://example.com",
                                  "\"extra\":{\"nested\":[1,true,null,\"ok\"]}");
    WA_CHECK(isurus_wa_verify_client_data(json, jlen, "webauthn.get",
                                          challenge, sizeof(challenge),
                                          "https://example.com", &cd) == ISURUS_WA_OK,
             "valid clientDataJSON webauthn.get");

    /* Valid webauthn.create */
    jlen = build_client_data_json(json, sizeof(json), "webauthn.create",
                                  challenge, sizeof(challenge),
                                  "https://example.com", NULL);
    WA_CHECK(isurus_wa_verify_client_data(json, jlen, "webauthn.create",
                                          challenge, sizeof(challenge),
                                          "https://example.com", &cd) == ISURUS_WA_OK,
             "valid clientDataJSON webauthn.create");
    WA_CHECK(cd.has_cross_origin && cd.cross_origin == 0, "crossOrigin=false parsed");

    /* Wrong type */
    WA_CHECK(isurus_wa_verify_client_data(json, jlen, "webauthn.get",
                                          challenge, sizeof(challenge),
                                          "https://example.com", NULL) == ISURUS_WA_ERR_CLIENT_TYPE,
             "wrong clientData type rejected");

    /* Wrong challenge */
    jlen = build_client_data_json(json, sizeof(json), "webauthn.get",
                                  bad_challenge, sizeof(bad_challenge),
                                  "https://example.com", NULL);
    WA_CHECK(isurus_wa_verify_client_data(json, jlen, "webauthn.get",
                                          challenge, sizeof(challenge),
                                          "https://example.com", NULL) == ISURUS_WA_ERR_CHALLENGE_MISMATCH,
             "wrong challenge rejected");

    /* Wrong origin */
    jlen = build_client_data_json(json, sizeof(json), "webauthn.get",
                                  challenge, sizeof(challenge),
                                  "https://evil.example.com", NULL);
    WA_CHECK(isurus_wa_verify_client_data(json, jlen, "webauthn.get",
                                          challenge, sizeof(challenge),
                                          "https://example.com", NULL) == ISURUS_WA_ERR_ORIGIN_MISMATCH,
             "wrong origin rejected");

    /* Trailing garbage rejected */
    {
        const char *garbage = "{\"type\":\"webauthn.get\",\"challenge\":\"AQID\",\"origin\":\"https://example.com\"} x";
        WA_CHECK(isurus_wa_parse_client_data(garbage, strlen(garbage), &cd) == ISURUS_WA_ERR_JSON,
                 "trailing garbage in clientDataJSON rejected");
    }

    /* Duplicate key rejected */
    {
        const char *dup = "{\"type\":\"webauthn.get\",\"type\":\"webauthn.get\",\"challenge\":\"AQID\",\"origin\":\"https://example.com\"}";
        WA_CHECK(isurus_wa_parse_client_data(dup, strlen(dup), &cd) == ISURUS_WA_ERR_JSON,
                 "duplicate key in clientDataJSON rejected");
    }
}

static void test_assertion_roundtrip_and_negatives(void) {
    /* Deterministic Ed25519 seed & keypair */
    uint8_t seed[32];
    uint8_t pk[32];
    uint8_t cose_buf[64];
    size_t cose_len;
    isurus_wa_cose_key cose_key;
    const uint8_t challenge[32] = {
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,
        0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50,
        0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,
        0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x60
    };
    const uint8_t wrong_challenge[32] = { 0xff };
    uint8_t auth_data[37];
    char client_json[512];
    size_t client_len;
    uint8_t sig[64];
    uint8_t bad_sig[64];
    isurus_wa_assertion_req req;
    isurus_wa_auth_data out_auth;
    size_t i;

    for (i = 0u; i < 32u; i++) seed[i] = (uint8_t)(0x21u + i);
    isurus_wa_ed25519_keypair(pk, NULL, seed);

    cose_len = build_cose_ed25519(cose_buf, pk);
    WA_CHECK(isurus_wa_parse_cose_key(cose_buf, cose_len, &cose_key, NULL) == ISURUS_WA_OK,
             "parse roundtrip COSE_Key");

    build_auth_data_minimal(auth_data, "app.example.com",
                            ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV |
                            ISURUS_WA_FLAG_BE | ISURUS_WA_FLAG_BS,
                            5u);
    client_len = build_client_data_json(client_json, sizeof(client_json),
                                        "webauthn.get",
                                        challenge, sizeof(challenge),
                                        "https://app.example.com", NULL);
    sign_assertion_ed25519(sig, seed, auth_data, sizeof(auth_data), client_json, client_len);

    memset(&req, 0, sizeof(req));
    req.rp_id = "app.example.com";
    req.expected_origin = "https://app.example.com";
    req.expected_challenge = challenge;
    req.expected_challenge_len = sizeof(challenge);
    req.authenticator_data = auth_data;
    req.authenticator_data_len = sizeof(auth_data);
    req.client_data_json = client_json;
    req.client_data_json_len = client_len;
    req.signature = sig;
    req.signature_len = sizeof(sig);
    req.cose_key = &cose_key;
    req.stored_sign_count = 4u;
    req.require_uv = 1;

    /* 1. Happy path */
    WA_CHECK(isurus_wa_verify_assertion(&req, &out_auth) == ISURUS_WA_OK,
             "valid Ed25519 passkey assertion");
    WA_CHECK(out_auth.sign_count == 5u, "returned updated signCount=5");

    /* 2. Both signCount == 0 allowed (non-counting authenticator) */
    {
        uint8_t auth0[37];
        uint8_t sig0[64];
        isurus_wa_assertion_req req0 = req;
        build_auth_data_minimal(auth0, "app.example.com",
                                ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 0u);
        sign_assertion_ed25519(sig0, seed, auth0, sizeof(auth0), client_json, client_len);
        req0.authenticator_data = auth0;
        req0.signature = sig0;
        req0.stored_sign_count = 0u;
        WA_CHECK(isurus_wa_verify_assertion(&req0, NULL) == ISURUS_WA_OK,
                 "signCount 0==0 allowed");
    }

    /* 3. Wrong RP ID */
    {
        isurus_wa_assertion_req r = req;
        r.rp_id = "other.example.com";
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_RP_ID_MISMATCH,
                 "wrong RP ID rejected");
    }

    /* 4. Wrong origin */
    {
        isurus_wa_assertion_req r = req;
        r.expected_origin = "https://other.example.com";
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_ORIGIN_MISMATCH,
                 "wrong origin rejected");
    }

    /* 5. Wrong challenge */
    {
        isurus_wa_assertion_req r = req;
        r.expected_challenge = wrong_challenge;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_CHALLENGE_MISMATCH,
                 "wrong challenge rejected");
    }

    /* 6. UP=0 rejected */
    {
        uint8_t auth_noup[37];
        uint8_t sig_noup[64];
        isurus_wa_assertion_req r = req;
        build_auth_data_minimal(auth_noup, "app.example.com", ISURUS_WA_FLAG_UV, 6u);
        sign_assertion_ed25519(sig_noup, seed, auth_noup, sizeof(auth_noup), client_json, client_len);
        r.authenticator_data = auth_noup;
        r.signature = sig_noup;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_USER_NOT_PRESENT,
                 "UP=0 rejected");
    }

    /* 7. UV=0 rejected when require_uv=1, accepted when require_uv=0 */
    {
        uint8_t auth_nouv[37];
        uint8_t sig_nouv[64];
        isurus_wa_assertion_req r = req;
        build_auth_data_minimal(auth_nouv, "app.example.com", ISURUS_WA_FLAG_UP, 6u);
        sign_assertion_ed25519(sig_nouv, seed, auth_nouv, sizeof(auth_nouv), client_json, client_len);
        r.authenticator_data = auth_nouv;
        r.signature = sig_nouv;
        r.require_uv = 1;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_USER_NOT_VERIFIED,
                 "UV=0 rejected when required");
        r.require_uv = 0;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_OK,
                 "UV=0 accepted when optional");
    }

    /* 8. Cloned authenticator signCount rollback (equal & less) */
    {
        isurus_wa_assertion_req r = req;
        r.stored_sign_count = 5u;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK,
                 "signCount equal rollback rejected");
        r.stored_sign_count = 9u;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK,
                 "signCount lesser rollback rejected");
    }

    /* 9. Tampered signature */
    {
        isurus_wa_assertion_req r = req;
        memcpy(bad_sig, sig, 64u);
        bad_sig[0] ^= 0x01u;
        r.signature = bad_sig;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_SIG_INVALID,
                 "tampered signature R rejected");

        memcpy(bad_sig, sig, 64u);
        bad_sig[40] ^= 0x08u;
        r.signature = bad_sig;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_SIG_INVALID,
                 "tampered signature S rejected");
    }

    /* 10. Invalid signature length */
    {
        isurus_wa_assertion_req r = req;
        r.signature_len = 63u;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_SIG_LEN,
                 "invalid signature length rejected");
    }

    /* 11. P-256 COSE_Key with pluggable verifier callback */
    {
        uint8_t px[32], py[32], pbuf[96];
        isurus_wa_cose_key pkey;
        mock_verifier_ctx mctx;
        isurus_wa_assertion_req r = req;
        uint8_t der_sig[70];
        memset(px, 0x11, 32u);
        memset(py, 0x22, 32u);
        memset(der_sig, 0x30, sizeof(der_sig));
        cose_len = build_cose_p256(pbuf, px, py);
        WA_CHECK(isurus_wa_parse_cose_key(pbuf, cose_len, &pkey, NULL) == ISURUS_WA_OK,
                 "parse P-256 for callback test");
        r.cose_key = &pkey;
        r.signature = der_sig;
        r.signature_len = sizeof(der_sig);

        /* Without callback -> unsupported */
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_ERR_ALG_UNSUPPORTED,
                 "P-256 without callback returns unsupported");

        /* With callback returning 0 -> OK */
        memset(&mctx, 0, sizeof(mctx));
        mctx.return_val = 0;
        r.custom_verify = mock_p256_verify;
        r.custom_verify_ctx = &mctx;
        WA_CHECK(isurus_wa_verify_assertion(&r, NULL) == ISURUS_WA_OK,
                 "P-256 with custom verifier callback succeeds");
        WA_CHECK(mctx.called == 1 && mctx.last_msg_len == 69u && mctx.last_sig_len == 70u,
                 "custom verifier received signed_data (37+32=69B) and sig");
    }
}

int main(void) {
    /* Smoke-check co-inclusion with isurus_rt.h */
    WA_CHECK(isurus_wa_strerror(ISURUS_WA_OK) != NULL, "strerror non-null");
    test_cose_key_cbor();
    test_authenticator_data();
    test_client_data_json();
    test_assertion_roundtrip_and_negatives();

    printf("test_webauthn: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
