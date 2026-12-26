/*
 * test_authd.c — Unit & integration tests for isurus-authd
 *
 * Strict ISO C99, zero external deps, NO -lm.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "authd_core.h"

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg) do { \
    g_tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_tests_failed++; \
    } \
} while (0)

static void base64_encode_std(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0u, o = 0u;
    while (i < in_len && o + 4u < out_cap) {
        uint32_t a = in[i++];
        uint32_t b = (i < in_len) ? in[i++] : 0u;
        uint32_t c = (i < in_len) ? in[i++] : 0u;
        uint32_t triple = (a << 16) | (b << 8) | c;
        size_t rem = in_len - (i - ((b || c) ? 0u : 0u));
        (void)rem;
        out[o++] = tbl[(triple >> 18) & 0x3Fu];
        out[o++] = tbl[(triple >> 12) & 0x3Fu];
        out[o++] = tbl[(triple >> 6) & 0x3Fu];
        out[o++] = tbl[triple & 0x3Fu];
    }
    if (in_len % 3u == 1u && o >= 2u) {
        out[o - 1u] = '=';
        out[o - 2u] = '=';
    } else if (in_len % 3u == 2u && o >= 1u) {
        out[o - 1u] = '=';
    }
    out[o] = '\0';
}

static void test_passkey_login_and_anticloning(void) {
    authd_state_t *s = (authd_state_t *)calloc(1u, sizeof(*s));
    int64_t now = 1766739600;
    uint8_t wa_seed[32], wa_seed_copy[32], wa_pk[32];
    uint8_t cred_id[16] = { 10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25 };
    isurus_wa_cose_key ck;
    uint8_t chal[16] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00 };
    uint8_t ad[37], sig[64], bad_sig[64];
    char cd[256];
    size_t cd_len = 0u;
    char jwt[AUTHD_MAX_JWT_LEN];
    size_t jwt_len = 0u;
    int rc;

    CHECK(s != NULL, "alloc state");
    CHECK(authd_demo_seed(s) == AUTHD_OK, "demo seed");

    memset(wa_seed, 0x33, sizeof(wa_seed));
    isurus_wa_ed25519_keypair(wa_pk, wa_seed_copy, wa_seed);
    memset(&ck, 0, sizeof(ck));
    ck.kty = ISURUS_WA_KTY_OKP;
    ck.alg = ISURUS_WA_ALG_EDDSA;
    ck.crv = ISURUS_WA_CRV_ED25519;
    memcpy(ck.x, wa_pk, 32u);
    ck.has_x = 1;

    CHECK(authd_register_passkey(s, "acme", "alice", cred_id, sizeof(cred_id), &ck, 10u) >= 0,
          "register passkey");

    /* Valid assertion with signCount=11 */
    CHECK(authd_build_test_assertion(s->rp_id, s->origin, chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 11u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build assertion 11");
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_OK, "passkey login signCount=11 succeeds");
    CHECK(authd_find_passkey(s, cred_id, sizeof(cred_id))->sign_count == 11u,
          "sign_count updated to 11");

    /* Anti-cloning: same signCount=11 must fail */
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK,
          "cloning rollback signCount=11 rejected");

    /* Anti-cloning: lower signCount=9 must fail */
    CHECK(authd_build_test_assertion(s->rp_id, s->origin, chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 9u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build assertion 9");
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK,
          "cloning rollback signCount=9 rejected");

    /* Corrupted signature with signCount=12 must fail and NOT advance sign_count */
    CHECK(authd_build_test_assertion(s->rp_id, s->origin, chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 12u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build assertion 12");
    memcpy(bad_sig, sig, sizeof(bad_sig));
    bad_sig[0] ^= 0xFFu;
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, bad_sig, sizeof(bad_sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_SIG_INVALID,
          "bad Ed25519 signature rejected");
    CHECK(authd_find_passkey(s, cred_id, sizeof(cred_id))->sign_count == 11u,
          "sign_count unchanged after failed assertion");

    /* Missing UV when require_uv=1 must fail */
    CHECK(authd_build_test_assertion(s->rp_id, s->origin, chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP, 12u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build assertion without UV");
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_USER_NOT_VERIFIED,
          "missing UV rejected when required");

    /* Wrong origin must fail */
    CHECK(authd_build_test_assertion(s->rp_id, "https://evil.example", chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 12u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build assertion bad origin");
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_ORIGIN_MISMATCH,
          "wrong origin rejected");

    authd_wipe(s);
    free(s);
}

static void test_oauth2_pkce_totp_csrf(void) {
    authd_state_t *s = (authd_state_t *)calloc(1u, sizeof(*s));
    uint64_t now = 1766739600u;
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const char *wrong_verifier = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    char challenge[ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1u];
    char csrf[AUTHD_MAX_CSRF_LEN], csrf_bad[AUTHD_MAX_CSRF_LEN];
    uint8_t nonce[16] = { 1,3,5,7,9,11,13,15,2,4,6,8,10,12,14,16 };
    char totp[16];
    char jwt[AUTHD_MAX_JWT_LEN];
    size_t jwt_len = 0u;
    int rc;

    CHECK(authd_demo_seed(s) == AUTHD_OK, "demo seed");
    CHECK(isurus_oauth_pkce_s256_challenge(verifier, strlen(verifier),
                                           challenge, sizeof(challenge)) == ISURUS_OAUTH_OK,
          "compute PKCE S256 challenge");
    CHECK(authd_issue_csrf_state(s, "sess-42", now + 120u,
                                 nonce, sizeof(nonce), csrf, sizeof(csrf), NULL) == AUTHD_OK,
          "issue csrf state");

    /* Bad redirect_uri rejected */
    rc = authd_oauth_authorize(s, "acme", "alice", "cli-app",
                               "http://evil.example/cb", "sess-42",
                               challenge, csrf, "code-bad-redir", now, 60u);
    CHECK(rc == AUTHD_ERR_REDIRECT_MISMATCH, "non-allowlisted redirect_uri rejected");

    /* Tampered CSRF state rejected */
    authd_str_copy(csrf_bad, sizeof(csrf_bad), csrf);
    csrf_bad[strlen(csrf_bad) - 1u] ^= 0x01;
    rc = authd_oauth_authorize(s, "acme", "alice", "cli-app",
                               "https://app.isurus.local/callback", "sess-42",
                               challenge, csrf_bad, "code-bad-csrf", now, 60u);
    CHECK(rc == AUTHD_ERR_CSRF_INVALID, "tampered csrf rejected");

    /* Valid authorize */
    rc = authd_oauth_authorize(s, "acme", "alice", "cli-app",
                               "https://app.isurus.local/callback", "sess-42",
                               challenge, csrf, "code-good-1", now, 60u);
    CHECK(rc == AUTHD_OK, "authorize valid PKCE + CSRF");

    CHECK(isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA1, s->users[0].totp_secret,
                            s->users[0].totp_secret_len, now, 30u, 6u,
                            totp, sizeof(totp)) == ISURUS_OAUTH_OK,
          "compute TOTP");

    /* Wrong PKCE verifier rejected */
    rc = authd_oauth_token_exchange(s, "code-good-1", "cli-app",
                                    "https://app.isurus.local/callback", wrong_verifier,
                                    "sess-42", csrf, totp, now, "isurus-api",
                                    jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_PKCE_MISMATCH, "wrong PKCE verifier rejected");

    /* Wrong TOTP rejected */
    rc = authd_oauth_token_exchange(s, "code-good-1", "cli-app",
                                    "https://app.isurus.local/callback", verifier,
                                    "sess-42", csrf, "000000", now, "isurus-api",
                                    jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_TOTP_INVALID, "wrong TOTP rejected");

    /* Valid exchange succeeds */
    rc = authd_oauth_token_exchange(s, "code-good-1", "cli-app",
                                    "https://app.isurus.local/callback", verifier,
                                    "sess-42", csrf, totp, now, "isurus-api",
                                    jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_OK, "valid PKCE + CSRF + TOTP exchange succeeds");

    /* Single-use auth code replay rejected */
    rc = authd_oauth_token_exchange(s, "code-good-1", "cli-app",
                                    "https://app.isurus.local/callback", verifier,
                                    "sess-42", csrf, totp, now, "isurus-api",
                                    jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_CODE_USED, "replayed auth code rejected");

    /* TOTP replay in same 30s window rejected on a fresh auth code */
    rc = authd_oauth_authorize(s, "acme", "alice", "cli-app",
                               "https://app.isurus.local/callback", "sess-42",
                               challenge, csrf, "code-good-2", now, 60u);
    CHECK(rc == AUTHD_OK, "authorize second code");
    rc = authd_oauth_token_exchange(s, "code-good-2", "cli-app",
                                    "https://app.isurus.local/callback", verifier,
                                    "sess-42", csrf, totp, now, "isurus-api",
                                    jwt, sizeof(jwt), &jwt_len);
    CHECK(rc == AUTHD_ERR_TOTP_REPLAY, "TOTP replay rejected");

    authd_wipe(s);
    free(s);
}

static void test_jwt_jwks_rotation_and_revocation(void) {
    authd_state_t *s = (authd_state_t *)calloc(1u, sizeof(*s));
    int64_t now = 1766739600;
    char jwt1[AUTHD_MAX_JWT_LEN], jwt2[AUTHD_MAX_JWT_LEN], jwks[AUTHD_MAX_JWKS_LEN];
    size_t len1 = 0u, len2 = 0u, jlen = 0u;
    isurus_jwt_header hdr;
    isurus_jwt_claims cl;
    static const uint8_t new_seed[32] = { 0x55 };

    CHECK(authd_demo_seed(s) == AUTHD_OK, "demo seed");
    CHECK(authd_issue_jwt(s, &s->users[0], "isurus-api", "webauthn",
                          now, 600, jwt1, sizeof(jwt1), &len1) == AUTHD_OK,
          "issue jwt1");
    CHECK(authd_verify_jwt(s, jwt1, len1, "isurus-api", now, &hdr, &cl) == AUTHD_OK,
          "verify jwt1");
    CHECK(strcmp(hdr.kid, "isurus-ed25519-k1") == 0, "jwt1 kid matches");

    /* Wrong audience rejected */
    CHECK(authd_verify_jwt(s, jwt1, len1, "wrong-aud", now, &hdr, &cl) ==
          AUTHD_ERR_JWT_BASE + ISURUS_JWT_ERR_AUD, "wrong audience rejected");

    /* Expired token rejected */
    CHECK(authd_verify_jwt(s, jwt1, len1, "isurus-api", now + 700, &hdr, &cl) ==
          AUTHD_ERR_JWT_BASE + ISURUS_JWT_ERR_EXPIRED, "expired token rejected");

    /* Rotate key & revoke old key */
    CHECK(authd_rotate_jwt_key(s, "isurus-ed25519-k2", new_seed) == AUTHD_OK, "rotate key");
    CHECK(authd_issue_jwt(s, &s->users[0], "isurus-api", "webauthn",
                          now, 600, jwt2, sizeof(jwt2), &len2) == AUTHD_OK,
          "issue jwt2");
    CHECK(authd_revoke_jwt_key(s, "isurus-ed25519-k1") == AUTHD_OK, "revoke k1");
    CHECK(authd_verify_jwt(s, jwt1, len1, "isurus-api", now, &hdr, &cl) ==
          AUTHD_ERR_JWT_BASE + ISURUS_JWT_ERR_KEY_REVOKED, "revoked k1 jwt rejected");
    CHECK(authd_verify_jwt(s, jwt2, len2, "isurus-api", now, &hdr, &cl) == AUTHD_OK,
          "active k2 jwt accepted");

    /* JWKS JSON contains k2 and NOT revoked k1 */
    CHECK(authd_jwks_json(s, jwks, sizeof(jwks), &jlen) == AUTHD_OK, "jwks json");
    CHECK(strstr(jwks, "isurus-ed25519-k2") != NULL, "jwks includes active k2");
    CHECK(strstr(jwks, "isurus-ed25519-k1") == NULL, "jwks omits revoked k1");

    authd_wipe(s);
    free(s);
}

static void test_x509_mtls_and_rbac_abac(void) {
    authd_state_t *s = (authd_state_t *)calloc(1u, sizeof(*s));
    int64_t now = 1766739600; /* 2025-12-26 */
    uint8_t der[1024], der_out[1024];
    size_t der_len, der_out_len = 0u;
    const uint8_t ip_ok[4] = { 10, 0, 1, 42 };
    const uint8_t ip_bad[4] = { 10, 0, 1, 99 };
    char b64[2048], pem[2304];
    isurus_x509_cert cert;
    isurus_authz_decision_t dec;

    CHECK(authd_demo_seed(s) == AUTHD_OK, "demo seed");

    der_len = authd_build_test_x509_der("gw.acme.local", "gw.acme.local",
                                        ip_ok, "240101000000Z", "300101000000Z",
                                        der, sizeof(der));
    CHECK(der_len > 0u, "build test DER cert");
    CHECK(authd_verify_mtls_der(s, der, der_len, now, "gw.acme.local", ip_ok, 4u, &cert) == AUTHD_OK,
          "DER mTLS valid host + IP");
    CHECK(authd_verify_mtls_der(s, der, der_len, now, "evil.acme.local", NULL, 0u, &cert) ==
          AUTHD_ERR_X509_BASE + ISURUS_X509_ERR_HOST_MISMATCH, "DER SAN DNS mismatch rejected");
    CHECK(authd_verify_mtls_der(s, der, der_len, now, NULL, ip_bad, 4u, &cert) ==
          AUTHD_ERR_X509_BASE + ISURUS_X509_ERR_HOST_MISMATCH, "DER SAN IP mismatch rejected");
    CHECK(authd_verify_mtls_der(s, der, der_len, 1956528000, "gw.acme.local", NULL, 0u, &cert) ==
          AUTHD_ERR_X509_BASE + ISURUS_X509_ERR_EXPIRED, "expired cert rejected");
    CHECK(authd_verify_mtls_der(s, der, der_len, 1609459200, "gw.acme.local", NULL, 0u, &cert) ==
          AUTHD_ERR_X509_BASE + ISURUS_X509_ERR_NOT_YET_VALID, "not-yet-valid cert rejected");

    /* PEM roundtrip */
    base64_encode_std(der, der_len, b64, sizeof(b64));
    snprintf(pem, sizeof(pem),
             "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", b64);
    CHECK(authd_verify_mtls_pem(s, pem, strlen(pem), der_out, sizeof(der_out), &der_out_len,
                                now, "gw.acme.local", ip_ok, 4u, &cert) == AUTHD_OK,
          "PEM mTLS valid");

    /* Multi-Tenant RBAC/ABAC */
    dec = authd_authorize(s, "acme", "alice", "editor", "eng",
                          "acme", "doc.spec", "alice", "staging", "read", "false");
    CHECK(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC,
          "editor inherits viewer read permission");

    dec = authd_authorize(s, "acme", "alice", "editor", "eng",
                          "acme", "secret.key", "alice", "prod", "delete", "true");
    CHECK(!dec.allowed, "editor cannot delete secret");

    dec = authd_authorize(s, "acme", "alice", "admin", "eng",
                          "tenant-b", "doc.spec", "bob", "prod", "read", "true");
    CHECK(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_TENANT_MISMATCH,
          "cross-tenant access denied");

    dec = authd_authorize(s, "acme", "alice", "viewer", "eng",
                          "acme", "svc.auth", "alice", "prod", "deploy", "false");
    CHECK(!dec.allowed, "ABAC blocks prod deploy without mTLS");

    dec = authd_authorize(s, "acme", "alice", "viewer", "eng",
                          "acme", "svc.auth", "alice", "prod", "deploy", "true");
    CHECK(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_ABAC,
          "ABAC allows prod deploy with eng + mTLS");

    authd_wipe(s);
    free(s);
}

static void test_disk_persistence_and_crash_recovery(void) {
    const char *dir = "/tmp/isurus_authd_test_store_w9";
    char snap_path[256], wal_path[256];
    authd_state_t *s1 = (authd_state_t *)calloc(1u, sizeof(*s1));
    authd_state_t *s2 = (authd_state_t *)calloc(1u, sizeof(*s2));
    int64_t now = 1766739600;
    uint8_t wa_seed[32], wa_seed_copy[32], wa_pk[32];
    uint8_t cred_id[12] = { 0xA1,0xA2,0xA3,0xA4,0xB1,0xB2,0xB3,0xB4,0xC1,0xC2,0xC3,0xC4 };
    isurus_wa_cose_key ck;
    uint8_t chal[16] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 };
    uint8_t ad[37], sig[64];
    char cd[256];
    size_t cd_len = 0u, jwt_len = 0u;
    char jwt[AUTHD_MAX_JWT_LEN];
    char rtok1[AUTHD_REFRESH_TOKEN_LEN + 1u], fam_id[AUTHD_FAMILY_ID_LEN];
    char rtok2[AUTHD_REFRESH_TOKEN_LEN + 1u];
    isurus_jwt_header hdr;
    isurus_jwt_claims cl;
    FILE *fp;

    snprintf(snap_path, sizeof(snap_path), "%s/authd.snapshot", dir);
    snprintf(wal_path, sizeof(wal_path), "%s/authd.wal", dir);
    (void)unlink(snap_path);
    (void)unlink(wal_path);
    (void)rmdir(dir);

    CHECK(s1 != NULL && s2 != NULL, "alloc states for persistence test");
    CHECK(authd_demo_seed(s1) == AUTHD_OK, "demo seed s1");
    CHECK(authd_open_store(s1, dir) == AUTHD_OK, "open store s1");

    /* Register user bob + role + passkey, advance signCount 20 -> 21 */
    CHECK(authd_register_user(s1, "acme", "bob", "bob@acme.local", "sec", NULL, 0u) >= 0,
          "register bob persisted");
    CHECK(authd_user_add_role(s1, "acme", "bob", "admin") == AUTHD_OK, "add role bob");

    memset(wa_seed, 0x77, sizeof(wa_seed));
    isurus_wa_ed25519_keypair(wa_pk, wa_seed_copy, wa_seed);
    memset(&ck, 0, sizeof(ck));
    ck.kty = ISURUS_WA_KTY_OKP; ck.alg = ISURUS_WA_ALG_EDDSA; ck.crv = ISURUS_WA_CRV_ED25519;
    memcpy(ck.x, wa_pk, 32u); ck.has_x = 1;
    CHECK(authd_register_passkey(s1, "acme", "bob", cred_id, sizeof(cred_id), &ck, 20u) >= 0,
          "register bob passkey");
    CHECK(authd_build_test_assertion(s1->rp_id, s1->origin, chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 21u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build bob assertion 21");
    CHECK(authd_login_passkey(s1, cred_id, sizeof(cred_id), chal, sizeof(chal),
                              ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                              1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len) == AUTHD_OK,
          "bob passkey login signCount=21");

    /* Issue refresh token & revoke a JWT JTI */
    CHECK(authd_issue_refresh_token(s1, "acme", "bob", "cli-app", "isurus-api",
                                    now, 86400, rtok1, fam_id) == AUTHD_OK,
          "issue refresh token persisted");
    CHECK(authd_revoke_jwt_jti(s1, "jti-persisted-revoked", now, now + 3600) == AUTHD_OK,
          "revoke jti persisted");

    /* Snapshot compaction, then add one more WAL write + simulate torn tail write */
    CHECK(authd_save_snapshot(s1) == AUTHD_OK, "write atomic snapshot");
    CHECK(authd_build_test_assertion(s1->rp_id, s1->origin, chal, sizeof(chal),
                                     ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 22u,
                                     wa_seed, ad, cd, &cd_len, sig) == AUTHD_OK,
          "build bob assertion 22");
    CHECK(authd_login_passkey(s1, cred_id, sizeof(cred_id), chal, sizeof(chal),
                              ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                              1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len) == AUTHD_OK,
          "bob passkey login signCount=22 (WAL after snapshot)");

    /* Append garbage bytes to WAL to simulate a crash mid-write */
    fp = fopen(wal_path, "ab");
    CHECK(fp != NULL, "open WAL for torn write simulation");
    if (fp) {
        const char torn[] = "TORN_WAL_TAIL";
        (void)fwrite(torn, 1u, sizeof(torn) - 1u, fp);
        fclose(fp);
    }

    authd_wipe(s1);
    free(s1);

    /* Restart: load snapshot + replay valid WAL + stop cleanly at torn tail */
    CHECK(authd_demo_seed(s2) == AUTHD_OK, "demo seed s2");
    CHECK(authd_open_store(s2, dir) == AUTHD_OK, "reopen store s2 after restart");
    CHECK(s2->store.wal_corrupt_stopped == 1u, "torn WAL tail safely stopped replay");
    CHECK(authd_find_user_idx(s2, "acme", "bob") >= 0, "bob recovered from disk");
    CHECK(authd_find_passkey(s2, cred_id, sizeof(cred_id)) != NULL, "bob passkey recovered");
    CHECK(authd_find_passkey(s2, cred_id, sizeof(cred_id))->sign_count == 22u,
          "monotonic signCount=22 recovered from WAL after snapshot");

    /* Replay signCount=22 after restart must be rejected */
    CHECK(authd_login_passkey(s2, cred_id, sizeof(cred_id), chal, sizeof(chal),
                              ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                              1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len) ==
          AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK,
          "anti-cloning rollback works across restart");

    /* Revoked JTI survived restart */
    CHECK(authd_store_is_jti_revoked(&s2->store, "jti-persisted-revoked") == 1,
          "revoked JTI survived restart");

    /* Refresh token survived restart and can rotate */
    CHECK(authd_rotate_refresh_token(s2, rtok1, "cli-app", now + 10, 86400,
                                     rtok2, jwt, &jwt_len, NULL) == AUTHD_OK,
          "refresh token rotated after restart");
    CHECK(authd_verify_jwt(s2, jwt, jwt_len, "isurus-api", now + 10, &hdr, &cl) == AUTHD_OK,
          "rotated JWT verifies cleanly");

    authd_wipe(s2);
    free(s2);

    (void)unlink(snap_path);
    (void)unlink(wal_path);
    (void)rmdir(dir);
}

static void test_rfc9700_rotation_reuse_and_http_routes(void) {
    authd_state_t *s = (authd_state_t *)calloc(1u, sizeof(*s));
    int64_t now = 1766739600;
    char rtok1[AUTHD_REFRESH_TOKEN_LEN + 1u], fam_id[AUTHD_FAMILY_ID_LEN];
    char rtok2[AUTHD_REFRESH_TOKEN_LEN + 1u], rtok3[AUTHD_REFRESH_TOKEN_LEN + 1u];
    char jwt[AUTHD_MAX_JWT_LEN], resp[4096], body[2304];
    size_t jwt_len = 0u, rlen = 0u;
    int status = 0;
    const char *reason = "";
    isurus_jwt_header hdr;
    isurus_jwt_claims cl;

    CHECK(authd_demo_seed(s) == AUTHD_OK, "demo seed");

    /* 1. OIDC discovery JSON */
    CHECK(authd_http_handle_oauth_route(s, "GET", "/.well-known/openid-configuration", "",
                                        now, &status, &reason, resp, sizeof(resp), &rlen) == 1,
          "oidc discovery route handled");
    CHECK(status == 200, "oidc discovery HTTP 200");
    CHECK(strstr(resp, "\"revocation_endpoint\"") != NULL, "oidc includes revocation_endpoint");
    CHECK(strstr(resp, "\"introspection_endpoint\"") != NULL, "oidc includes introspection_endpoint");
    CHECK(strstr(resp, "\"refresh_token\"") != NULL, "oidc includes refresh_token grant");
    CHECK(strstr(resp, "\"EdDSA\"") != NULL, "oidc includes EdDSA alg");

    /* 2. Issue root refresh token & rotate rtok1 -> rtok2 via HTTP route */
    CHECK(authd_issue_refresh_token(s, "acme", "alice", "spa-app", "isurus-api",
                                    now, 86400, rtok1, fam_id) == AUTHD_OK,
          "issue root refresh token");
    snprintf(body, sizeof(body), "refresh_token=%s&client_id=spa-app", rtok1);
    CHECK(authd_http_handle_oauth_route(s, "POST", "/oauth/refresh", body,
                                        now + 5, &status, &reason, resp, sizeof(resp), &rlen) == 1,
          "oauth refresh route handled");
    CHECK(status == 200 && strstr(resp, "\"generation\":1") != NULL,
          "refresh rotation rtok1->rtok2 returned generation 1");

    /* Extract rtok2 from JSON response */
    {
        const char *p = strstr(resp, "\"refresh_token\":\"");
        CHECK(p != NULL, "response contains new refresh_token");
        if (p) {
            p += strlen("\"refresh_token\":\"");
            memcpy(rtok2, p, AUTHD_REFRESH_TOKEN_LEN);
            rtok2[AUTHD_REFRESH_TOKEN_LEN] = '\0';
        }
    }

    /* 3. RFC 9700 Reuse Attack: re-present consumed rtok1 -> HTTP 403 + ENTIRE family revoked */
    snprintf(body, sizeof(body), "refresh_token=%s&client_id=spa-app", rtok1);
    CHECK(authd_http_handle_oauth_route(s, "POST", "/oauth/refresh", body,
                                        now + 10, &status, &reason, resp, sizeof(resp), &rlen) == 1,
          "reuse attack route handled");
    CHECK(status == 403, "reuse attack returns HTTP 403 Forbidden");
    CHECK(s->store.refresh_reuse_attacks == 1u, "reuse attack counter incremented");
    CHECK(s->store.sec_event_count >= 1u, "security event logged on reuse");

    /* Child rtok2 MUST now also be revoked! */
    CHECK(authd_rotate_refresh_token(s, rtok2, "spa-app", now + 15, 86400,
                                     rtok3, jwt, &jwt_len, NULL) == AUTHD_STORE_ERR_REFRESH_REVOKED,
          "child refresh token revoked after parent reuse attack");

    /* 4. JTI Introspection & Revocation via HTTP routes */
    CHECK(authd_issue_jwt(s, &s->users[0], "isurus-api", "webauthn",
                          now, 600, jwt, sizeof(jwt), &jwt_len) == AUTHD_OK,
          "issue jwt for introspect/revoke");
    snprintf(body, sizeof(body), "token=%s", jwt);
    CHECK(authd_http_handle_oauth_route(s, "POST", "/oauth/introspect", body,
                                        now, &status, &reason, resp, sizeof(resp), &rlen) == 1,
          "introspect active handled");
    CHECK(status == 200 && strstr(resp, "\"active\":true") != NULL,
          "introspect reports active=true before revoke");

    CHECK(authd_http_handle_oauth_route(s, "POST", "/oauth/revoke", body,
                                        now + 1, &status, &reason, resp, sizeof(resp), &rlen) == 1,
          "revoke jwt handled");
    CHECK(status == 200 && strstr(resp, "\"revoked\":true") != NULL,
          "revoke reports revoked=true");

    CHECK(authd_http_handle_oauth_route(s, "POST", "/oauth/introspect", body,
                                        now + 2, &status, &reason, resp, sizeof(resp), &rlen) == 1,
          "introspect after revoke handled");
    CHECK(status == 200 && strstr(resp, "\"active\":false") != NULL,
          "introspect reports active=false after revoke");

    CHECK(authd_verify_jwt(s, jwt, jwt_len, "isurus-api", now + 2, &hdr, &cl) ==
          AUTHD_STORE_ERR_TOKEN_REVOKED,
          "authd_verify_jwt rejects revoked JTI");

    authd_wipe(s);
    free(s);
}

static void test_bruteforce_lockout_exponential_backoff(void) {
    authd_store_t st;
    int64_t now = 1766739600;
    int64_t locked_until = 0, retry_after = 0;

    authd_store_init(&st);
    st.lockout_threshold = 3u;
    st.lockout_base_sec = 30;
    st.lockout_max_sec = 300;

    CHECK(authd_store_lockout_check(&st, "ip:203.0.113.9", now, &retry_after) == AUTHD_STORE_OK,
          "initially unlocked");

    CHECK(authd_store_lockout_record_failure(&st, "ip:203.0.113.9", now, &locked_until) == AUTHD_STORE_OK,
          "fail 1");
    CHECK(locked_until == 0, "fail 1 not locked");
    CHECK(authd_store_lockout_record_failure(&st, "ip:203.0.113.9", now + 1, &locked_until) == AUTHD_STORE_OK,
          "fail 2");
    CHECK(locked_until == 0, "fail 2 not locked");
    CHECK(authd_store_lockout_record_failure(&st, "ip:203.0.113.9", now + 2, &locked_until) == AUTHD_STORE_OK,
          "fail 3 triggers lock level 1");
    CHECK(locked_until == (now + 2) + 30, "level 1 lockout = 30s");

    CHECK(authd_store_lockout_check(&st, "ip:203.0.113.9", now + 10, &retry_after) ==
          AUTHD_STORE_ERR_LOCKED_OUT, "locked during window");
    CHECK(retry_after == 22, "retry_after exact");

    /* After expiry, allowed again */
    CHECK(authd_store_lockout_check(&st, "ip:203.0.113.9", now + 33, &retry_after) == AUTHD_STORE_OK,
          "unlocked after level 1 expiry");

    /* Next failure triggers exponential backoff: level 2 = 60s */
    CHECK(authd_store_lockout_record_failure(&st, "ip:203.0.113.9", now + 34, &locked_until) == AUTHD_STORE_OK,
          "fail 4 triggers lock level 2");
    CHECK(locked_until == (now + 34) + 60, "level 2 lockout = 60s exponential backoff");

    /* Reset clears lockout */
    CHECK(authd_store_lockout_reset(&st, "ip:203.0.113.9") == AUTHD_STORE_OK, "reset lockout");
    CHECK(authd_store_lockout_check(&st, "ip:203.0.113.9", now + 35, &retry_after) == AUTHD_STORE_OK,
          "unlocked immediately after reset");
}

int main(void) {
    test_passkey_login_and_anticloning();
    test_oauth2_pkce_totp_csrf();
    test_jwt_jwks_rotation_and_revocation();
    test_x509_mtls_and_rbac_abac();
    test_disk_persistence_and_crash_recovery();
    test_rfc9700_rotation_reuse_and_http_routes();
    test_bruteforce_lockout_exponential_backoff();

    if (g_tests_failed == 0) {
        printf("test_authd: PASS (%d/%d checks passed)\n", g_tests_run, g_tests_run);
        return 0;
    }
    fprintf(stderr, "test_authd: FAIL (%d/%d checks failed)\n", g_tests_failed, g_tests_run);
    return 1;
}
