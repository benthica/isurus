/*
 * authd_core.h — isurus-authd: Zero-Trust Identity Provider Core
 *
 * Strict ISO C99, header-only (all static inline), zero external deps, NO -lm.
 * Composes existing Isurus runtime headers:
 *   - isurus_webauthn.h    (Passkey Ed25519 WebAuthn assertion + signCount)
 *   - isurus_oauth2_oidc.h (OAuth2 PKCE S256 + TOTP MFA + CSRF state)
 *   - isurus_jwt_jwks.h    (EdDSA JWT signing/verification + JWKS keyring)
 *   - isurus_rbac_abac.h   (Multi-Tenant RBAC/ABAC policy engine)
 *   - isurus_x509_der.h    (X.509 DER/PEM validity + SAN DNS/IP matching)
 */
#ifndef ISURUS_AUTHD_CORE_H
#define ISURUS_AUTHD_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_webauthn.h"
#include "isurus_oauth2_oidc.h"
#include "isurus_jwt_jwks.h"
#include "isurus_rbac_abac.h"
#include "isurus_x509_der.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Limits ─────────────────────────────────────────────────────────────── */

#define AUTHD_MAX_USERS          32u
#define AUTHD_MAX_CREDS          64u
#define AUTHD_MAX_AUTH_CODES     64u
#define AUTHD_MAX_USER_ROLES      8u
#define AUTHD_MAX_REDIRECTS       8u
#define AUTHD_MAX_ID_LEN         64u
#define AUTHD_MAX_EMAIL_LEN     128u
#define AUTHD_MAX_URI_LEN       256u
#define AUTHD_MAX_CODE_LEN       64u
#define AUTHD_MAX_CSRF_LEN      160u
#define AUTHD_MAX_CRED_ID_LEN    64u
#define AUTHD_MAX_TOTP_SEC_LEN   32u
#define AUTHD_MAX_JWT_LEN      2048u
#define AUTHD_MAX_JWKS_LEN     8192u

/* ── Status codes ───────────────────────────────────────────────────────── */

typedef enum {
    AUTHD_OK                    =   0,
    AUTHD_ERR_NULL              =  -1,
    AUTHD_ERR_FULL              =  -2,
    AUTHD_ERR_NOT_FOUND         =  -3,
    AUTHD_ERR_ALREADY_EXISTS    =  -4,
    AUTHD_ERR_INVALID_ARG       =  -5,
    AUTHD_ERR_BUF_TOO_SMALL     =  -6,
    AUTHD_ERR_CODE_USED         =  -7,
    AUTHD_ERR_CODE_EXPIRED      =  -8,
    AUTHD_ERR_CLIENT_MISMATCH   =  -9,
    AUTHD_ERR_REDIRECT_MISMATCH = -10,
    AUTHD_ERR_CSRF_INVALID      = -11,
    AUTHD_ERR_PKCE_MISMATCH     = -12,
    AUTHD_ERR_TOTP_INVALID      = -13,
    AUTHD_ERR_TOTP_REPLAY       = -14,
    AUTHD_ERR_WEBAUTHN_BASE     = -100, /* + isurus_wa_err */
    AUTHD_ERR_JWT_BASE          = -200, /* + isurus_jwt_err */
    AUTHD_ERR_X509_BASE         = -300, /* + isurus_x509_err */
    AUTHD_ERR_AUTHZ_DENIED      = -400
} authd_err_t;

/* ── Data structures ────────────────────────────────────────────────────── */

typedef struct {
    int active;
    char tenant_id[AUTHD_MAX_ID_LEN];
    char user_id[AUTHD_MAX_ID_LEN];
    char email[AUTHD_MAX_EMAIL_LEN];
    char dept[AUTHD_MAX_ID_LEN];
    char roles[AUTHD_MAX_USER_ROLES][ISURUS_AUTHZ_MAX_NAME];
    size_t role_count;
    int totp_enabled;
    uint8_t totp_secret[AUTHD_MAX_TOTP_SEC_LEN];
    size_t totp_secret_len;
    int64_t totp_last_step;
} authd_user_t;

typedef struct {
    int active;
    size_t user_idx;
    uint8_t cred_id[AUTHD_MAX_CRED_ID_LEN];
    size_t cred_id_len;
    isurus_wa_cose_key cose_key;
    uint32_t sign_count;
} authd_passkey_t;

typedef struct {
    int active;
    int used;
    char code[AUTHD_MAX_CODE_LEN];
    char client_id[AUTHD_MAX_ID_LEN];
    size_t user_idx;
    char redirect_uri[AUTHD_MAX_URI_LEN];
    char code_challenge[ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1u];
    char csrf_state[AUTHD_MAX_CSRF_LEN];
    uint64_t expires_at;
} authd_auth_code_t;

typedef struct {
    uint64_t logins_passkey;
    uint64_t logins_oauth_pkce;
    uint64_t totp_verifications;
    uint64_t mtls_verifications;
    uint64_t tokens_issued;
    uint64_t tokens_verified;
    uint64_t authz_allows;
    uint64_t authz_denies;
} authd_stats_t;

typedef struct {
    char issuer[AUTHD_MAX_EMAIL_LEN];
    char rp_id[AUTHD_MAX_EMAIL_LEN];
    char origin[AUTHD_MAX_URI_LEN];
    char redirect_allowlist[AUTHD_MAX_REDIRECTS][AUTHD_MAX_URI_LEN];
    size_t redirect_count;

    char active_kid[ISURUS_JWKS_MAX_KID_LEN + 1u];
    uint8_t jwt_ed_seed[32];
    uint8_t jwt_ed_pub[32];
    uint8_t csrf_secret[32];
    uint64_t jti_seq;

    isurus_jwks_keyring keyring;
    isurus_authz_store_t authz;

    authd_user_t users[AUTHD_MAX_USERS];
    authd_passkey_t creds[AUTHD_MAX_CREDS];
    authd_auth_code_t auth_codes[AUTHD_MAX_AUTH_CODES];

    authd_stats_t stats;
} authd_state_t;

/* ── Small helpers ──────────────────────────────────────────────────────── */

static inline void authd_str_copy(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline const char *authd_strerror(int err) {
    if (err == AUTHD_OK) return "ok";
    if (err <= AUTHD_ERR_WEBAUTHN_BASE && err > AUTHD_ERR_JWT_BASE) {
        return isurus_wa_strerror(err - AUTHD_ERR_WEBAUTHN_BASE);
    }
    if (err <= AUTHD_ERR_JWT_BASE && err > AUTHD_ERR_X509_BASE) {
        return isurus_jwt_strerror(err - AUTHD_ERR_JWT_BASE);
    }
    if (err <= AUTHD_ERR_X509_BASE && err > AUTHD_ERR_AUTHZ_DENIED) {
        return isurus_x509_strerror(err - AUTHD_ERR_X509_BASE);
    }
    switch (err) {
        case AUTHD_ERR_NULL:              return "null argument";
        case AUTHD_ERR_FULL:              return "registry full";
        case AUTHD_ERR_NOT_FOUND:         return "not found";
        case AUTHD_ERR_ALREADY_EXISTS:    return "already exists";
        case AUTHD_ERR_INVALID_ARG:       return "invalid argument";
        case AUTHD_ERR_BUF_TOO_SMALL:     return "buffer too small";
        case AUTHD_ERR_CODE_USED:         return "authorization code already used";
        case AUTHD_ERR_CODE_EXPIRED:      return "authorization code expired";
        case AUTHD_ERR_CLIENT_MISMATCH:   return "client_id mismatch";
        case AUTHD_ERR_REDIRECT_MISMATCH: return "redirect_uri mismatch";
        case AUTHD_ERR_CSRF_INVALID:      return "invalid or expired csrf state";
        case AUTHD_ERR_PKCE_MISMATCH:     return "pkce S256 verification failed";
        case AUTHD_ERR_TOTP_INVALID:      return "invalid TOTP code";
        case AUTHD_ERR_TOTP_REPLAY:       return "TOTP code replay detected";
        case AUTHD_ERR_AUTHZ_DENIED:      return "authorization denied";
        default:                          return "unknown error";
    }
}

/* ── Lifecycle & Key Management ─────────────────────────────────────────── */

static inline int authd_init(
    authd_state_t *s,
    const char *issuer,
    const char *rp_id,
    const char *origin,
    const char *active_kid,
    const uint8_t jwt_seed[32],
    const uint8_t csrf_secret[32]
) {
    int rc;
    if (!s || !issuer || !rp_id || !origin || !active_kid || !jwt_seed || !csrf_secret) {
        return AUTHD_ERR_NULL;
    }
    memset(s, 0, sizeof(*s));
    authd_str_copy(s->issuer, sizeof(s->issuer), issuer);
    authd_str_copy(s->rp_id, sizeof(s->rp_id), rp_id);
    authd_str_copy(s->origin, sizeof(s->origin), origin);
    authd_str_copy(s->active_kid, sizeof(s->active_kid), active_kid);
    memcpy(s->jwt_ed_seed, jwt_seed, 32u);
    memcpy(s->csrf_secret, csrf_secret, 32u);
    s->jti_seq = 1u;

    isurus_jwks_init(&s->keyring);
    isurus_authz_store_init(&s->authz);

    isurus_jwt_ed25519_keypair(s->jwt_ed_pub, s->jwt_ed_seed, jwt_seed);
    rc = isurus_jwks_add_ed25519(&s->keyring, s->active_kid, s->jwt_ed_pub);
    if (rc != ISURUS_JWT_OK) {
        return AUTHD_ERR_JWT_BASE + rc;
    }
    return AUTHD_OK;
}

static inline void authd_wipe(authd_state_t *s) {
    if (!s) return;
    isurus_jwks_wipe(&s->keyring);
    isurus_jwt_wipe(s, sizeof(*s));
}

static inline int authd_add_redirect_uri(authd_state_t *s, const char *uri) {
    if (!s || !uri || uri[0] == '\0') return AUTHD_ERR_INVALID_ARG;
    if (s->redirect_count >= AUTHD_MAX_REDIRECTS) return AUTHD_ERR_FULL;
    authd_str_copy(s->redirect_allowlist[s->redirect_count],
                   sizeof(s->redirect_allowlist[s->redirect_count]), uri);
    s->redirect_count++;
    return AUTHD_OK;
}

static inline int authd_rotate_jwt_key(
    authd_state_t *s,
    const char *new_kid,
    const uint8_t new_seed[32]
) {
    uint8_t new_pub[32];
    uint8_t seed_copy[32];
    int rc;
    if (!s || !new_kid || !new_seed) return AUTHD_ERR_NULL;
    isurus_jwt_ed25519_keypair(new_pub, seed_copy, new_seed);
    rc = isurus_jwks_add_ed25519(&s->keyring, new_kid, new_pub);
    if (rc != ISURUS_JWT_OK) {
        isurus_jwt_wipe(seed_copy, sizeof(seed_copy));
        return AUTHD_ERR_JWT_BASE + rc;
    }
    memcpy(s->jwt_ed_seed, seed_copy, 32u);
    memcpy(s->jwt_ed_pub, new_pub, 32u);
    authd_str_copy(s->active_kid, sizeof(s->active_kid), new_kid);
    isurus_jwt_wipe(seed_copy, sizeof(seed_copy));
    return AUTHD_OK;
}

static inline int authd_revoke_jwt_key(authd_state_t *s, const char *kid) {
    int rc;
    if (!s || !kid) return AUTHD_ERR_NULL;
    rc = isurus_jwks_revoke(&s->keyring, kid);
    return (rc == ISURUS_JWT_OK) ? AUTHD_OK : (AUTHD_ERR_JWT_BASE + rc);
}

/* Exports RFC 7517 JWKS JSON for active (non-revoked) Ed25519 keys. */
static inline int authd_jwks_json(
    const authd_state_t *s,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t pos = 0u;
    size_t i;
    int first = 1;
    int n;

    if (!s || !out || out_cap == 0u) return AUTHD_ERR_NULL;
    n = snprintf(out, out_cap, "{\"keys\":[");
    if (n < 0 || (size_t)n >= out_cap) return AUTHD_ERR_BUF_TOO_SMALL;
    pos = (size_t)n;

    for (i = 0u; i < ISURUS_JWKS_MAX_KEYS; i++) {
        const isurus_jwks_key *k = &s->keyring.keys[i];
        char x_b64[64];
        size_t x_len = 0u;
        int rc;

        if (!k->active || k->revoked) continue;
        if (k->kty != ISURUS_JWKS_KTY_OKP_ED25519 || k->key_len != 32u) continue;

        rc = isurus_jwt_base64url_encode(k->key_bytes, 32u, x_b64, sizeof(x_b64), &x_len);
        if (rc != ISURUS_JWT_OK) return AUTHD_ERR_JWT_BASE + rc;

        n = snprintf(out + pos, out_cap - pos,
                     "%s{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\","
                     "\"alg\":\"EdDSA\",\"kid\":\"%s\",\"x\":\"%s\"}",
                     first ? "" : ",", k->kid, x_b64);
        if (n < 0 || (size_t)n >= out_cap - pos) return AUTHD_ERR_BUF_TOO_SMALL;
        pos += (size_t)n;
        first = 0;
    }

    n = snprintf(out + pos, out_cap - pos, "]}");
    if (n < 0 || (size_t)n >= out_cap - pos) return AUTHD_ERR_BUF_TOO_SMALL;
    pos += (size_t)n;
    if (out_len) *out_len = pos;
    return AUTHD_OK;
}

/* ── User & Passkey Registry ────────────────────────────────────────────── */

static inline int authd_find_user_idx(
    const authd_state_t *s,
    const char *tenant_id,
    const char *user_id
) {
    size_t i;
    if (!s || !tenant_id || !user_id) return -1;
    for (i = 0u; i < AUTHD_MAX_USERS; i++) {
        if (s->users[i].active &&
            strcmp(s->users[i].tenant_id, tenant_id) == 0 &&
            strcmp(s->users[i].user_id, user_id) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline int authd_register_user(
    authd_state_t *s,
    const char *tenant_id,
    const char *user_id,
    const char *email,
    const char *dept,
    const uint8_t *totp_secret,
    size_t totp_secret_len
) {
    size_t i;
    int slot = -1;
    authd_user_t *u;

    if (!s || !tenant_id || !user_id || !email) return AUTHD_ERR_NULL;
    if (tenant_id[0] == '\0' || user_id[0] == '\0') return AUTHD_ERR_INVALID_ARG;
    if (totp_secret && totp_secret_len > AUTHD_MAX_TOTP_SEC_LEN) return AUTHD_ERR_INVALID_ARG;
    if (authd_find_user_idx(s, tenant_id, user_id) >= 0) return AUTHD_ERR_ALREADY_EXISTS;

    for (i = 0u; i < AUTHD_MAX_USERS; i++) {
        if (!s->users[i].active) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) return AUTHD_ERR_FULL;

    u = &s->users[slot];
    memset(u, 0, sizeof(*u));
    u->active = 1;
    authd_str_copy(u->tenant_id, sizeof(u->tenant_id), tenant_id);
    authd_str_copy(u->user_id, sizeof(u->user_id), user_id);
    authd_str_copy(u->email, sizeof(u->email), email);
    authd_str_copy(u->dept, sizeof(u->dept), dept ? dept : "general");
    u->totp_last_step = -1;
    if (totp_secret && totp_secret_len > 0u) {
        u->totp_enabled = 1;
        memcpy(u->totp_secret, totp_secret, totp_secret_len);
        u->totp_secret_len = totp_secret_len;
    }
    return slot;
}

static inline int authd_user_add_role(
    authd_state_t *s,
    const char *tenant_id,
    const char *user_id,
    const char *role_name
) {
    int idx;
    authd_user_t *u;
    size_t i;

    if (!s || !tenant_id || !user_id || !role_name) return AUTHD_ERR_NULL;
    idx = authd_find_user_idx(s, tenant_id, user_id);
    if (idx < 0) return AUTHD_ERR_NOT_FOUND;
    u = &s->users[idx];
    for (i = 0u; i < u->role_count; i++) {
        if (strcmp(u->roles[i], role_name) == 0) return AUTHD_OK;
    }
    if (u->role_count >= AUTHD_MAX_USER_ROLES) return AUTHD_ERR_FULL;
    authd_str_copy(u->roles[u->role_count], sizeof(u->roles[u->role_count]), role_name);
    u->role_count++;
    return AUTHD_OK;
}

static inline int authd_register_passkey(
    authd_state_t *s,
    const char *tenant_id,
    const char *user_id,
    const uint8_t *cred_id,
    size_t cred_id_len,
    const isurus_wa_cose_key *cose_key,
    uint32_t initial_sign_count
) {
    int uidx;
    size_t i;
    int slot = -1;
    authd_passkey_t *pk;

    if (!s || !tenant_id || !user_id || !cred_id || !cose_key) return AUTHD_ERR_NULL;
    if (cred_id_len == 0u || cred_id_len > AUTHD_MAX_CRED_ID_LEN) return AUTHD_ERR_INVALID_ARG;
    uidx = authd_find_user_idx(s, tenant_id, user_id);
    if (uidx < 0) return AUTHD_ERR_NOT_FOUND;

    for (i = 0u; i < AUTHD_MAX_CREDS; i++) {
        if (s->creds[i].active &&
            s->creds[i].cred_id_len == cred_id_len &&
            memcmp(s->creds[i].cred_id, cred_id, cred_id_len) == 0) {
            return AUTHD_ERR_ALREADY_EXISTS;
        }
        if (!s->creds[i].active && slot < 0) {
            slot = (int)i;
        }
    }
    if (slot < 0) return AUTHD_ERR_FULL;

    pk = &s->creds[slot];
    memset(pk, 0, sizeof(*pk));
    pk->active = 1;
    pk->user_idx = (size_t)uidx;
    memcpy(pk->cred_id, cred_id, cred_id_len);
    pk->cred_id_len = cred_id_len;
    pk->cose_key = *cose_key;
    pk->sign_count = initial_sign_count;
    return slot;
}

static inline authd_passkey_t *authd_find_passkey(
    authd_state_t *s,
    const uint8_t *cred_id,
    size_t cred_id_len
) {
    size_t i;
    if (!s || !cred_id || cred_id_len == 0u) return NULL;
    for (i = 0u; i < AUTHD_MAX_CREDS; i++) {
        if (s->creds[i].active &&
            s->creds[i].cred_id_len == cred_id_len &&
            memcmp(s->creds[i].cred_id, cred_id, cred_id_len) == 0) {
            return &s->creds[i];
        }
    }
    return NULL;
}

/* ── JWT Issue & Verify ─────────────────────────────────────────────────── */

static inline int authd_issue_jwt(
    authd_state_t *s,
    const authd_user_t *user,
    const char *aud,
    const char *amr,
    int64_t now_sec,
    int64_t ttl_sec,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    char payload[1024];
    int n;
    int rc;
    int64_t exp_sec;

    if (!s || !user || !aud || !amr || !out || out_cap == 0u) return AUTHD_ERR_NULL;
    if (ttl_sec <= 0) return AUTHD_ERR_INVALID_ARG;
    exp_sec = now_sec + ttl_sec;

    n = snprintf(payload, sizeof(payload),
                 "{\"iss\":\"%s\",\"sub\":\"%s\",\"aud\":\"%s\","
                 "\"tid\":\"%s\",\"email\":\"%s\",\"amr\":\"%s\","
                 "\"jti\":\"jti-%llu\",\"iat\":%lld,\"nbf\":%lld,\"exp\":%lld}",
                 s->issuer, user->user_id, aud,
                 user->tenant_id, user->email, amr,
                 (unsigned long long)s->jti_seq,
                 (long long)now_sec, (long long)now_sec, (long long)exp_sec);
    if (n < 0 || (size_t)n >= sizeof(payload)) return AUTHD_ERR_BUF_TOO_SMALL;

    rc = isurus_jwt_sign_eddsa(s->active_kid, s->jwt_ed_seed, payload, out, out_cap, out_len);
    if (rc != ISURUS_JWT_OK) return AUTHD_ERR_JWT_BASE + rc;
    s->jti_seq++;
    s->stats.tokens_issued++;
    return AUTHD_OK;
}

static inline int authd_verify_jwt(
    authd_state_t *s,
    const char *token,
    size_t token_len,
    const char *required_aud,
    int64_t now_sec,
    isurus_jwt_header *hdr_out,
    isurus_jwt_claims *claims_out
) {
    isurus_jwt_validate_opts opts;
    int rc;

    if (!s || !token) return AUTHD_ERR_NULL;
    memset(&opts, 0, sizeof(opts));
    opts.now_sec = now_sec;
    opts.clock_skew_sec = 30;
    opts.required_iss = s->issuer;
    opts.required_aud = required_aud;
    opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_EDDSA;
    opts.require_exp = 1;
    opts.require_nbf = 1;
    opts.require_iat = 1;
    opts.require_kid = 1;

    rc = isurus_jwt_validate(token, token_len, &s->keyring, &opts, hdr_out, claims_out);
    if (rc != ISURUS_JWT_OK) return AUTHD_ERR_JWT_BASE + rc;
    s->stats.tokens_verified++;
    return AUTHD_OK;
}

/* ── Pillar 1: Passkey Ed25519 WebAuthn Login (+ anti-cloning signCount) ── */

static inline int authd_login_passkey(
    authd_state_t *s,
    const uint8_t *cred_id,
    size_t cred_id_len,
    const uint8_t *challenge,
    size_t challenge_len,
    const uint8_t *auth_data,
    size_t auth_data_len,
    const char *client_data_json,
    size_t client_data_json_len,
    const uint8_t *signature,
    size_t signature_len,
    int require_uv,
    int64_t now_sec,
    const char *aud,
    char *jwt_out,
    size_t jwt_cap,
    size_t *jwt_len_out
) {
    authd_passkey_t *pk;
    isurus_wa_assertion_req req;
    isurus_wa_auth_data out_auth;
    int rc;

    if (!s || !cred_id || !challenge || !auth_data || !client_data_json || !signature || !aud) {
        return AUTHD_ERR_NULL;
    }
    pk = authd_find_passkey(s, cred_id, cred_id_len);
    if (!pk) return AUTHD_ERR_NOT_FOUND;

    memset(&req, 0, sizeof(req));
    req.rp_id = s->rp_id;
    req.expected_origin = s->origin;
    req.expected_challenge = challenge;
    req.expected_challenge_len = challenge_len;
    req.authenticator_data = auth_data;
    req.authenticator_data_len = auth_data_len;
    req.client_data_json = client_data_json;
    req.client_data_json_len = client_data_json_len;
    req.signature = signature;
    req.signature_len = signature_len;
    req.cose_key = &pk->cose_key;
    req.stored_sign_count = pk->sign_count;
    req.require_uv = require_uv;

    memset(&out_auth, 0, sizeof(out_auth));
    rc = isurus_wa_verify_assertion(&req, &out_auth);
    if (rc != ISURUS_WA_OK) {
        return AUTHD_ERR_WEBAUTHN_BASE + rc;
    }

    /* Persist incremented signCount to defeat cloned authenticators. */
    pk->sign_count = out_auth.sign_count;
    s->stats.logins_passkey++;

    return authd_issue_jwt(s, &s->users[pk->user_idx], aud, "webauthn",
                           now_sec, 3600, jwt_out, jwt_cap, jwt_len_out);
}

/* ── Pillar 2: OAuth2 Auth Code + PKCE S256 + TOTP MFA + CSRF ───────────── */

static inline int authd_issue_csrf_state(
    const authd_state_t *s,
    const char *session_id,
    uint64_t expires_at,
    const uint8_t *nonce,
    size_t nonce_len,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    isurus_oauth_err_t oerr;
    if (!s || !session_id || !nonce || !out) return AUTHD_ERR_NULL;
    oerr = isurus_oauth_csrf_sign(s->csrf_secret, sizeof(s->csrf_secret),
                                  session_id, strlen(session_id),
                                  expires_at, nonce, nonce_len,
                                  out, out_cap, out_len);
    return (oerr == ISURUS_OAUTH_OK) ? AUTHD_OK : AUTHD_ERR_CSRF_INVALID;
}

static inline int authd_verify_csrf_state(
    const authd_state_t *s,
    const char *session_id,
    const char *state,
    uint64_t now_sec
) {
    isurus_oauth_err_t oerr;
    if (!s || !session_id || !state) return AUTHD_ERR_NULL;
    oerr = isurus_oauth_csrf_verify(s->csrf_secret, sizeof(s->csrf_secret),
                                    session_id, strlen(session_id),
                                    state, strlen(state), now_sec);
    return (oerr == ISURUS_OAUTH_OK) ? AUTHD_OK : AUTHD_ERR_CSRF_INVALID;
}

static inline int authd_oauth_authorize(
    authd_state_t *s,
    const char *tenant_id,
    const char *user_id,
    const char *client_id,
    const char *redirect_uri,
    const char *session_id,
    const char *code_challenge,
    const char *csrf_state,
    const char *code_value,
    uint64_t now_sec,
    uint64_t ttl_sec
) {
    int uidx;
    size_t i;
    int slot = -1;
    const char *allowlist[AUTHD_MAX_REDIRECTS];
    isurus_oauth_err_t oerr;
    authd_auth_code_t *ac;

    if (!s || !tenant_id || !user_id || !client_id || !redirect_uri ||
        !session_id || !code_challenge || !csrf_state || !code_value) {
        return AUTHD_ERR_NULL;
    }
    if (ttl_sec == 0u || strlen(code_challenge) != ISURUS_OAUTH_PKCE_CHALLENGE_LEN) {
        return AUTHD_ERR_INVALID_ARG;
    }
    uidx = authd_find_user_idx(s, tenant_id, user_id);
    if (uidx < 0) return AUTHD_ERR_NOT_FOUND;

    for (i = 0u; i < s->redirect_count; i++) {
        allowlist[i] = s->redirect_allowlist[i];
    }
    oerr = isurus_oauth_validate_redirect_uri(redirect_uri, allowlist, s->redirect_count);
    if (oerr != ISURUS_OAUTH_OK) {
        return AUTHD_ERR_REDIRECT_MISMATCH;
    }

    if (authd_verify_csrf_state(s, session_id, csrf_state, now_sec) != AUTHD_OK) {
        return AUTHD_ERR_CSRF_INVALID;
    }

    for (i = 0u; i < AUTHD_MAX_AUTH_CODES; i++) {
        if (!s->auth_codes[i].active) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) return AUTHD_ERR_FULL;

    ac = &s->auth_codes[slot];
    memset(ac, 0, sizeof(*ac));
    ac->active = 1;
    ac->used = 0;
    authd_str_copy(ac->code, sizeof(ac->code), code_value);
    authd_str_copy(ac->client_id, sizeof(ac->client_id), client_id);
    ac->user_idx = (size_t)uidx;
    authd_str_copy(ac->redirect_uri, sizeof(ac->redirect_uri), redirect_uri);
    authd_str_copy(ac->code_challenge, sizeof(ac->code_challenge), code_challenge);
    authd_str_copy(ac->csrf_state, sizeof(ac->csrf_state), csrf_state);
    ac->expires_at = now_sec + ttl_sec;
    return AUTHD_OK;
}

static inline int authd_oauth_token_exchange(
    authd_state_t *s,
    const char *code,
    const char *client_id,
    const char *redirect_uri,
    const char *code_verifier,
    const char *session_id,
    const char *csrf_state,
    const char *totp_code,
    uint64_t now_sec,
    const char *aud,
    char *jwt_out,
    size_t jwt_cap,
    size_t *jwt_len_out
) {
    size_t i;
    authd_auth_code_t *ac = NULL;
    authd_user_t *user;
    isurus_oauth_err_t oerr;

    if (!s || !code || !client_id || !redirect_uri || !code_verifier ||
        !session_id || !csrf_state || !aud) {
        return AUTHD_ERR_NULL;
    }

    for (i = 0u; i < AUTHD_MAX_AUTH_CODES; i++) {
        if (s->auth_codes[i].active && strcmp(s->auth_codes[i].code, code) == 0) {
            ac = &s->auth_codes[i];
            break;
        }
    }
    if (!ac) return AUTHD_ERR_NOT_FOUND;
    if (ac->used) return AUTHD_ERR_CODE_USED;
    if (now_sec > ac->expires_at) return AUTHD_ERR_CODE_EXPIRED;
    if (strcmp(ac->client_id, client_id) != 0) return AUTHD_ERR_CLIENT_MISMATCH;
    if (strcmp(ac->redirect_uri, redirect_uri) != 0) return AUTHD_ERR_REDIRECT_MISMATCH;
    if (strcmp(ac->csrf_state, csrf_state) != 0) return AUTHD_ERR_CSRF_INVALID;

    if (authd_verify_csrf_state(s, session_id, csrf_state, now_sec) != AUTHD_OK) {
        return AUTHD_ERR_CSRF_INVALID;
    }

    oerr = isurus_oauth_pkce_verify_s256(code_verifier, strlen(code_verifier),
                                         ac->code_challenge, strlen(ac->code_challenge));
    if (oerr != ISURUS_OAUTH_OK) {
        return AUTHD_ERR_PKCE_MISMATCH;
    }

    user = &s->users[ac->user_idx];
    if (user->totp_enabled) {
        if (!totp_code) return AUTHD_ERR_TOTP_INVALID;
        oerr = isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1,
                                        user->totp_secret, user->totp_secret_len,
                                        totp_code, strlen(totp_code),
                                        now_sec, 30u, 6u, 1, &user->totp_last_step);
        if (oerr == ISURUS_OAUTH_ERR_REPLAY_DETECTED) return AUTHD_ERR_TOTP_REPLAY;
        if (oerr != ISURUS_OAUTH_OK) return AUTHD_ERR_TOTP_INVALID;
        s->stats.totp_verifications++;
    }

    /* Single-use authorization code. */
    ac->used = 1;
    s->stats.logins_oauth_pkce++;

    return authd_issue_jwt(s, user, aud,
                           user->totp_enabled ? "pkce+totp" : "pkce",
                           (int64_t)now_sec, 3600, jwt_out, jwt_cap, jwt_len_out);
}

/* ── Pillar 4: X.509 DER/PEM mTLS Verification ──────────────────────────── */

static inline int authd_verify_mtls_der(
    authd_state_t *s,
    const uint8_t *der,
    size_t der_len,
    int64_t now_epoch,
    const char *expected_hostname,
    const uint8_t *expected_ip,
    size_t expected_ip_len,
    isurus_x509_cert *cert_out
) {
    isurus_x509_cert cert;
    int rc;

    if (!der || der_len == 0u) return AUTHD_ERR_NULL;
    memset(&cert, 0, sizeof(cert));
    rc = isurus_x509_parse_der(der, der_len, &cert);
    if (rc != ISURUS_X509_OK) return AUTHD_ERR_X509_BASE + rc;

    rc = isurus_x509_check_validity(&cert, now_epoch);
    if (rc != ISURUS_X509_OK) return AUTHD_ERR_X509_BASE + rc;

    if (expected_hostname && expected_hostname[0] != '\0') {
        rc = isurus_x509_match_hostname(&cert, expected_hostname);
        if (rc != ISURUS_X509_OK) return AUTHD_ERR_X509_BASE + rc;
    }
    if (expected_ip && expected_ip_len > 0u) {
        rc = isurus_x509_match_san_ip(&cert, expected_ip, expected_ip_len);
        if (rc != ISURUS_X509_OK) return AUTHD_ERR_X509_BASE + rc;
    }

    if (s) s->stats.mtls_verifications++;
    if (cert_out) *cert_out = cert;
    return AUTHD_OK;
}

static inline int authd_verify_mtls_pem(
    authd_state_t *s,
    const char *pem,
    size_t pem_len,
    uint8_t *der_buf,
    size_t der_cap,
    size_t *der_len_out,
    int64_t now_epoch,
    const char *expected_hostname,
    const uint8_t *expected_ip,
    size_t expected_ip_len,
    isurus_x509_cert *cert_out
) {
    size_t dlen = 0u;
    int rc;

    if (!pem || !der_buf || der_cap == 0u) return AUTHD_ERR_NULL;
    rc = isurus_x509_pem_decode(pem, pem_len, der_buf, der_cap, &dlen);
    if (rc != ISURUS_X509_OK) return AUTHD_ERR_X509_BASE + rc;
    if (der_len_out) *der_len_out = dlen;
    return authd_verify_mtls_der(s, der_buf, dlen, now_epoch,
                                 expected_hostname, expected_ip, expected_ip_len, cert_out);
}

/* ── Pillar 5: Multi-Tenant RBAC/ABAC Authorization ─────────────────────── */

static inline isurus_authz_decision_t authd_authorize(
    authd_state_t *s,
    const char *subject_tenant,
    const char *user_id,
    const char *role_name,
    const char *subject_dept,
    const char *resource_tenant,
    const char *resource_name,
    const char *resource_owner,
    const char *resource_env,
    const char *action,
    const char *env_mtls_verified
) {
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_env_t env;
    isurus_authz_decision_t dec;

    isurus_authz_subject_init(&subj, subject_tenant, user_id, false);
    if (role_name && role_name[0] != '\0') {
        (void)isurus_authz_subject_add_role(&subj, role_name);
    }
    if (subject_dept && subject_dept[0] != '\0') {
        (void)isurus_authz_subject_set_attr(&subj, "dept", subject_dept);
    }

    isurus_authz_resource_init(&res, resource_tenant, resource_name, resource_owner);
    if (resource_env && resource_env[0] != '\0') {
        (void)isurus_authz_resource_set_attr(&res, "env", resource_env);
    }

    isurus_authz_env_init(&env);
    if (env_mtls_verified && env_mtls_verified[0] != '\0') {
        (void)isurus_authz_env_set_attr(&env, "mtls_verified", env_mtls_verified);
    }

    dec = isurus_authz_evaluate(&s->authz, &subj, &res, action, &env);
    if (s) {
        if (dec.allowed) s->stats.authz_allows++;
        else s->stats.authz_denies++;
    }
    return dec;
}

/* ── Demo seed & minimal DER test cert builder ──────────────────────────── */

static inline size_t authd_der_write_len(uint8_t *buf, size_t len) {
    if (len < 128u) {
        buf[0] = (uint8_t)len;
        return 1u;
    }
    if (len < 256u) {
        buf[0] = 0x81u;
        buf[1] = (uint8_t)len;
        return 2u;
    }
    buf[0] = 0x82u;
    buf[1] = (uint8_t)((len >> 8) & 0xFFu);
    buf[2] = (uint8_t)(len & 0xFFu);
    return 3u;
}

static inline size_t authd_der_wrap_tlv(uint8_t tag, const uint8_t *val, size_t vlen, uint8_t *out) {
    uint8_t lbuf[4];
    size_t lbytes = authd_der_write_len(lbuf, vlen);
    if (vlen > 0u) memmove(out + 1u + lbytes, val, vlen);
    out[0] = tag;
    memcpy(out + 1u, lbuf, lbytes);
    return 1u + lbytes + vlen;
}

/* Builds a minimal valid X.509 v3 DER certificate with SAN dNSName + IPv4. */
static inline size_t authd_build_test_x509_der(
    const char *cn,
    const char *san_dns,
    const uint8_t san_ipv4[4],
    const char *not_before_utc, /* YYMMDDHHMMSSZ */
    const char *not_after_utc,  /* YYMMDDHHMMSSZ */
    uint8_t *out,
    size_t out_cap
) {
    /* OIDs */
    static const uint8_t oid_sha256_rsa[] = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B };
    static const uint8_t oid_cn[]         = { 0x55,0x04,0x03 };
    static const uint8_t oid_san[]        = { 0x55,0x1D,0x11 };
    static const uint8_t serial_val[]     = { 0x01 };
    static const uint8_t ver_val[]        = { 0x02 }; /* v3 */
    static const uint8_t spki_alg_null[]  = { 0x05,0x00 };
    static const uint8_t dummy_bits[]     = { 0x00,0xAA,0xBB,0xCC,0xDD };

    uint8_t alg_id[32];
    size_t alg_pos = 0u, alg_len;
    uint8_t name_buf[128], rdn_buf[112], atv_buf[96], cn_val[64];
    size_t n_len, r_len, a_len, cn_len;
    uint8_t val_buf[64], nb_buf[32], na_buf[32];
    size_t v_pos = 0u, v_len;
    uint8_t spki_buf[64], bs_buf[16];
    size_t spki_pos = 0u, spki_len, bs_len;
    uint8_t san_inner[128], san_seq[140], san_oct[148], san_ext[160], exts_seq[170], exts_ctx[180];
    size_t si_pos = 0u, s_len;
    uint8_t tbs_inner[512], tbs_seq[540], ver_int[8], ver_ctx[16];
    size_t ti_pos = 0u, tbs_len;
    uint8_t cert_inner[640], sig_bits[16];
    size_t ci_pos = 0u, cert_len;

    if (!cn || !not_before_utc || !not_after_utc || !out || out_cap < 640u) return 0u;

    /* AlgorithmIdentifier: sha256WithRSAEncryption + NULL */
    alg_pos += authd_der_wrap_tlv(0x06u, oid_sha256_rsa, sizeof(oid_sha256_rsa), alg_id + alg_pos);
    memcpy(alg_id + alg_pos, spki_alg_null, sizeof(spki_alg_null));
    alg_pos += sizeof(spki_alg_null);
    alg_len = authd_der_wrap_tlv(0x30u, alg_id, alg_pos, alg_id);

    /* Name (issuer & subject): SEQUENCE { SET { SEQUENCE { OID cn, UTF8String cn } } } */
    cn_len = strlen(cn);
    if (cn_len > 60u) cn_len = 60u;
    a_len = authd_der_wrap_tlv(0x06u, oid_cn, sizeof(oid_cn), atv_buf);
    a_len += authd_der_wrap_tlv(0x0Cu, (const uint8_t *)cn, cn_len, cn_val);
    /* Rebuild cleanly inside atv_buf */
    a_len = authd_der_wrap_tlv(0x06u, oid_cn, sizeof(oid_cn), atv_buf);
    a_len += authd_der_wrap_tlv(0x0Cu, (const uint8_t *)cn, cn_len, atv_buf + a_len);
    r_len = authd_der_wrap_tlv(0x30u, atv_buf, a_len, rdn_buf);
    n_len = authd_der_wrap_tlv(0x31u, rdn_buf, r_len, name_buf);
    n_len = authd_der_wrap_tlv(0x30u, name_buf, n_len, name_buf);

    /* Validity */
    v_pos += authd_der_wrap_tlv(0x17u, (const uint8_t *)not_before_utc, strlen(not_before_utc), val_buf + v_pos);
    v_pos += authd_der_wrap_tlv(0x17u, (const uint8_t *)not_after_utc, strlen(not_after_utc), val_buf + v_pos);
    (void)nb_buf; (void)na_buf;
    v_len = authd_der_wrap_tlv(0x30u, val_buf, v_pos, val_buf);

    /* SPKI */
    memcpy(spki_buf, alg_id, alg_len);
    spki_pos = alg_len;
    bs_len = authd_der_wrap_tlv(0x03u, dummy_bits, sizeof(dummy_bits), bs_buf);
    memcpy(spki_buf + spki_pos, bs_buf, bs_len);
    spki_pos += bs_len;
    spki_len = authd_der_wrap_tlv(0x30u, spki_buf, spki_pos, spki_buf);

    /* Version [0] EXPLICIT INTEGER 2 (v3) */
    ver_int[0] = 0x02u; ver_int[1] = 0x01u; ver_int[2] = ver_val[0];
    s_len = authd_der_wrap_tlv(0xA0u, ver_int, 3u, ver_ctx);

    /* TBSCertificate body */
    memcpy(tbs_inner + ti_pos, ver_ctx, s_len); ti_pos += s_len;
    ti_pos += authd_der_wrap_tlv(0x02u, serial_val, sizeof(serial_val), tbs_inner + ti_pos);
    memcpy(tbs_inner + ti_pos, alg_id, alg_len); ti_pos += alg_len;
    memcpy(tbs_inner + ti_pos, name_buf, n_len); ti_pos += n_len;
    memcpy(tbs_inner + ti_pos, val_buf, v_len); ti_pos += v_len;
    memcpy(tbs_inner + ti_pos, name_buf, n_len); ti_pos += n_len;
    memcpy(tbs_inner + ti_pos, spki_buf, spki_len); ti_pos += spki_len;

    /* Optional SAN extension */
    if (san_dns || san_ipv4) {
        size_t sl;
        if (san_dns) {
            si_pos += authd_der_wrap_tlv(0x82u, (const uint8_t *)san_dns, strlen(san_dns), san_inner + si_pos);
        }
        if (san_ipv4) {
            si_pos += authd_der_wrap_tlv(0x87u, san_ipv4, 4u, san_inner + si_pos);
        }
        sl = authd_der_wrap_tlv(0x30u, san_inner, si_pos, san_seq);
        sl = authd_der_wrap_tlv(0x04u, san_seq, sl, san_oct);
        {
            size_t ep = authd_der_wrap_tlv(0x06u, oid_san, sizeof(oid_san), san_ext);
            memcpy(san_ext + ep, san_oct, sl);
            ep += sl;
            ep = authd_der_wrap_tlv(0x30u, san_ext, ep, san_ext);
            ep = authd_der_wrap_tlv(0x30u, san_ext, ep, exts_seq);
            ep = authd_der_wrap_tlv(0xA3u, exts_seq, ep, exts_ctx);
            memcpy(tbs_inner + ti_pos, exts_ctx, ep);
            ti_pos += ep;
        }
    }

    tbs_len = authd_der_wrap_tlv(0x30u, tbs_inner, ti_pos, tbs_seq);
    memcpy(cert_inner + ci_pos, tbs_seq, tbs_len); ci_pos += tbs_len;
    memcpy(cert_inner + ci_pos, alg_id, alg_len); ci_pos += alg_len;
    bs_len = authd_der_wrap_tlv(0x03u, dummy_bits, sizeof(dummy_bits), sig_bits);
    memcpy(cert_inner + ci_pos, sig_bits, bs_len); ci_pos += bs_len;

    cert_len = authd_der_wrap_tlv(0x30u, cert_inner, ci_pos, out);
    return (cert_len <= out_cap) ? cert_len : 0u;
}

static inline int authd_demo_seed(authd_state_t *s) {
    static const uint8_t jwt_seed[32] = {
        0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,
        0x98,0xA9,0xBA,0xCB,0xDC,0xED,0xFE,0x0F,
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
        0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01
    };
    static const uint8_t csrf_sec[32] = {
        0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x18,
        0x29,0x3A,0x4B,0x5C,0x6D,0x7E,0x8F,0x90,
        0x13,0x24,0x35,0x46,0x57,0x68,0x79,0x8A,
        0x9B,0xAC,0xBD,0xCE,0xDF,0xE0,0xF1,0x02
    };
    static const uint8_t totp_sec[20] = "12345678901234567890";
    size_t rule_idx = 0u;
    int rc;

    rc = authd_init(s, "https://auth.isurus.local", "auth.isurus.local",
                    "https://auth.isurus.local", "isurus-ed25519-k1",
                    jwt_seed, csrf_sec);
    if (rc != AUTHD_OK) return rc;

    rc = authd_add_redirect_uri(s, "https://app.isurus.local/callback");
    if (rc != AUTHD_OK) return rc;

    /* Tenant "acme" RBAC hierarchy: admin -> editor -> viewer */
    if (isurus_authz_add_role(&s->authz, "acme", "viewer") != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_add_role(&s->authz, "acme", "editor") != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_add_role(&s->authz, "acme", "admin") != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_role_inherits(&s->authz, "acme", "editor", "viewer") != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_role_inherits(&s->authz, "acme", "admin", "editor") != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_grant_role_perm(&s->authz, "acme", "viewer", "doc.*:read", ISURUS_AUTHZ_EFFECT_ALLOW) != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_grant_role_perm(&s->authz, "acme", "editor", "doc.*:write", ISURUS_AUTHZ_EFFECT_ALLOW) != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;
    if (isurus_authz_grant_role_perm(&s->authz, "acme", "admin", "secret.*:delete", ISURUS_AUTHZ_EFFECT_ALLOW) != ISURUS_AUTHZ_OK) return AUTHD_ERR_INVALID_ARG;

    /* ABAC rule: require mTLS for prod deploy */
    if (isurus_authz_add_abac_rule(&s->authz, "allow-prod-mtls-eng", "acme",
                                   ISURUS_AUTHZ_EFFECT_ALLOW, "svc.*", "deploy", &rule_idx) != ISURUS_AUTHZ_OK) {
        return AUTHD_ERR_INVALID_ARG;
    }
    if (isurus_authz_rule_add_pred(&s->authz, rule_idx, ISURUS_ATTR_SRC_SUBJECT,
                                   ISURUS_ABAC_OP_EQ, "dept", "eng") != ISURUS_AUTHZ_OK) {
        return AUTHD_ERR_INVALID_ARG;
    }
    if (isurus_authz_rule_add_pred(&s->authz, rule_idx, ISURUS_ATTR_SRC_RESOURCE,
                                   ISURUS_ABAC_OP_EQ, "env", "prod") != ISURUS_AUTHZ_OK) {
        return AUTHD_ERR_INVALID_ARG;
    }
    if (isurus_authz_rule_add_pred(&s->authz, rule_idx, ISURUS_ATTR_SRC_ENV,
                                   ISURUS_ABAC_OP_EQ, "mtls_verified", "true") != ISURUS_AUTHZ_OK) {
        return AUTHD_ERR_INVALID_ARG;
    }

    rc = authd_register_user(s, "acme", "alice", "alice@acme.local", "eng",
                             totp_sec, sizeof(totp_sec));
    if (rc < 0) return rc;
    rc = authd_user_add_role(s, "acme", "alice", "editor");
    return rc;
}

/* Helper to build a signed WebAuthn assertion (authData + clientDataJSON + Ed25519 sig). */
static inline int authd_build_test_assertion(
    const char *rp_id,
    const char *origin,
    const uint8_t *challenge,
    size_t challenge_len,
    uint8_t flags,
    uint32_t sign_count,
    const uint8_t wa_seed[32],
    uint8_t auth_data_out[37],
    char client_data_out[256],
    size_t *client_data_len_out,
    uint8_t sig_out[64]
) {
    char chal_b64[128];
    size_t chal_b64_len = 0u;
    uint8_t client_hash[32];
    uint8_t signed_buf[69];
    int n;

    isurus_wa_sha256((const uint8_t *)rp_id, strlen(rp_id), auth_data_out);
    auth_data_out[32] = flags;
    auth_data_out[33] = (uint8_t)((sign_count >> 24) & 0xFFu);
    auth_data_out[34] = (uint8_t)((sign_count >> 16) & 0xFFu);
    auth_data_out[35] = (uint8_t)((sign_count >> 8) & 0xFFu);
    auth_data_out[36] = (uint8_t)(sign_count & 0xFFu);

    if (isurus_wa_base64url_encode(challenge, challenge_len,
                                   chal_b64, sizeof(chal_b64), &chal_b64_len) != ISURUS_WA_OK) {
        return AUTHD_ERR_BUF_TOO_SMALL;
    }
    n = snprintf(client_data_out, 256u,
                 "{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"%s\"}",
                 chal_b64, origin);
    if (n < 0 || n >= 256) return AUTHD_ERR_BUF_TOO_SMALL;
    *client_data_len_out = (size_t)n;

    isurus_wa_sha256((const uint8_t *)client_data_out, (size_t)n, client_hash);
    memcpy(signed_buf, auth_data_out, 37u);
    memcpy(signed_buf + 37u, client_hash, 32u);
    isurus_wa_ed25519_sign(sig_out, wa_seed, signed_buf, 69u);
    return AUTHD_OK;
}

static inline int authd_self_test(void) {
    authd_state_t *s = (authd_state_t *)calloc(1u, sizeof(*s));
    int rc;
    int64_t now = 1766739600; /* 2025-12-26T09:00:00Z */
    uint8_t wa_seed[32], wa_seed_copy[32], wa_pk[32];
    uint8_t cred_id[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    isurus_wa_cose_key ck;
    uint8_t chal[16] = { 0xDE,0xAD,0xBE,0xEF,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C };
    uint8_t ad[37], sig[64];
    char cd[256];
    size_t cd_len = 0u;
    char jwt[AUTHD_MAX_JWT_LEN], jwks[AUTHD_MAX_JWKS_LEN];
    size_t jwt_len = 0u, jwks_len = 0u;
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char challenge_s256[ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1u];
    char csrf[AUTHD_MAX_CSRF_LEN];
    uint8_t nonce[16] = { 0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0x11,0x22,0x33,0x44,0xAA,0x55,0x00,0xFF };
    char totp[16];
    uint8_t der[1024];
    size_t der_len;
    const uint8_t ip4[4] = { 10, 0, 1, 42 };
    isurus_x509_cert cert;
    isurus_authz_decision_t dec;
    isurus_jwt_header hdr;
    isurus_jwt_claims cl;

    if (!s) return 1;
    rc = authd_demo_seed(s);
    if (rc != AUTHD_OK) { free(s); return 2; }

    /* 1. Passkey Ed25519 WebAuthn assertion login + anti-cloning signCount */
    memset(wa_seed, 0x42, sizeof(wa_seed));
    isurus_wa_ed25519_keypair(wa_pk, wa_seed_copy, wa_seed);
    memset(&ck, 0, sizeof(ck));
    ck.kty = ISURUS_WA_KTY_OKP;
    ck.alg = ISURUS_WA_ALG_EDDSA;
    ck.crv = ISURUS_WA_CRV_ED25519;
    memcpy(ck.x, wa_pk, 32u);
    ck.has_x = 1;

    if (authd_register_passkey(s, "acme", "alice", cred_id, sizeof(cred_id), &ck, 5u) < 0) { free(s); return 3; }
    if (authd_build_test_assertion(s->rp_id, s->origin, chal, sizeof(chal),
                                   ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV, 6u,
                                   wa_seed, ad, cd, &cd_len, sig) != AUTHD_OK) { free(s); return 4; }
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    if (rc != AUTHD_OK) { free(s); return 5; }

    /* Replay with stale signCount=6 (must rollback-fail!) */
    rc = authd_login_passkey(s, cred_id, sizeof(cred_id), chal, sizeof(chal),
                             ad, sizeof(ad), cd, cd_len, sig, sizeof(sig),
                             1, now, "isurus-api", jwt, sizeof(jwt), &jwt_len);
    if (rc != AUTHD_ERR_WEBAUTHN_BASE + ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK) { free(s); return 6; }

    /* 2. OAuth2 PKCE S256 + CSRF + TOTP MFA */
    if (isurus_oauth_pkce_s256_challenge(verifier, strlen(verifier),
                                         challenge_s256, sizeof(challenge_s256)) != ISURUS_OAUTH_OK) {
        free(s); return 7;
    }
    if (authd_issue_csrf_state(s, "sess-1", (uint64_t)now + 300u,
                               nonce, sizeof(nonce), csrf, sizeof(csrf), NULL) != AUTHD_OK) {
        free(s); return 8;
    }
    if (authd_oauth_authorize(s, "acme", "alice", "cli-web",
                              "https://app.isurus.local/callback", "sess-1",
                              challenge_s256, csrf, "code-abc-123",
                              (uint64_t)now, 60u) != AUTHD_OK) {
        free(s); return 9;
    }
    if (isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA1, s->users[0].totp_secret,
                          s->users[0].totp_secret_len, (uint64_t)now, 30u, 6u,
                          totp, sizeof(totp)) != ISURUS_OAUTH_OK) {
        free(s); return 10;
    }
    rc = authd_oauth_token_exchange(s, "code-abc-123", "cli-web",
                                    "https://app.isurus.local/callback", verifier,
                                    "sess-1", csrf, totp, (uint64_t)now,
                                    "isurus-api", jwt, sizeof(jwt), &jwt_len);
    if (rc != AUTHD_OK) { free(s); return 11; }

    /* 3. Verify JWT + export JWKS */
    if (authd_verify_jwt(s, jwt, jwt_len, "isurus-api", now, &hdr, &cl) != AUTHD_OK) { free(s); return 12; }
    if (strcmp(cl.sub, "alice") != 0) { free(s); return 13; }
    if (authd_jwks_json(s, jwks, sizeof(jwks), &jwks_len) != AUTHD_OK) { free(s); return 14; }
    if (!strstr(jwks, "\"kty\":\"OKP\"") || !strstr(jwks, s->active_kid)) { free(s); return 15; }

    /* 4. X.509 DER validity + SAN DNS/IP */
    der_len = authd_build_test_x509_der("svc-auth.acme.local", "svc-auth.acme.local",
                                        ip4, "240101000000Z", "300101000000Z",
                                        der, sizeof(der));
    if (der_len == 0u) { free(s); return 16; }
    rc = authd_verify_mtls_der(s, der, der_len, now, "svc-auth.acme.local", ip4, 4u, &cert);
    if (rc != AUTHD_OK) { free(s); return 17; }

    /* 5. Multi-Tenant RBAC/ABAC */
    dec = authd_authorize(s, "acme", "alice", "editor", "eng",
                          "acme", "doc.design", "alice", "prod", "read", "true");
    if (!dec.allowed) { free(s); return 18; }
    dec = authd_authorize(s, "acme", "alice", "editor", "eng",
                          "other-tenant", "doc.design", "bob", "prod", "read", "true");
    if (dec.allowed || dec.reason_code != ISURUS_AUTHZ_DENY_TENANT_MISMATCH) { free(s); return 19; }
    dec = authd_authorize(s, "acme", "alice", "editor", "eng",
                          "acme", "svc.payments", "alice", "prod", "deploy", "true");
    if (!dec.allowed || dec.reason_code != ISURUS_AUTHZ_ALLOW_ABAC) { free(s); return 20; }

    authd_wipe(s);
    free(s);
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_AUTHD_CORE_H */
