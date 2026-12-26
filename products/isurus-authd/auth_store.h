/*
 * auth_store.h — isurus-authd Crash-Safe Disk Store, RFC 9700 Refresh Token
 *                Rotation & Reuse Detection, JTI Revocation, Brute-Force Lockout
 *
 * Strict ISO C99, header-only (all static inline), zero external deps, NO -lm.
 */
#ifndef ISURUS_AUTHD_STORE_H
#define ISURUS_AUTHD_STORE_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "isurus_jwt_jwks.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Limits & constants ─────────────────────────────────────────────────── */

#define AUTHD_STORE_SNAP_MAGIC       0x4953534Eu /* "ISSN" */
#define AUTHD_STORE_WAL_MAGIC        0x4953574Cu /* "ISWL" */
#define AUTHD_STORE_VERSION          1u

#define AUTHD_STORE_MAX_USERS        32u
#define AUTHD_STORE_MAX_CREDS        64u
#define AUTHD_STORE_MAX_USER_ROLES    8u
#define AUTHD_STORE_MAX_ID_LEN       64u
#define AUTHD_STORE_MAX_EMAIL_LEN   128u
#define AUTHD_STORE_MAX_CRED_ID_LEN  64u
#define AUTHD_STORE_MAX_TOTP_LEN     32u

#define AUTHD_MAX_REFRESH_FAMILIES   64u
#define AUTHD_MAX_REFRESH_TOKENS    256u
#define AUTHD_MAX_REVOKED_JTIS      256u
#define AUTHD_MAX_LOCKOUT_ENTRIES   128u
#define AUTHD_MAX_SEC_EVENTS        128u

#define AUTHD_REFRESH_TOKEN_LEN      64u
#define AUTHD_FAMILY_ID_LEN          48u
#define AUTHD_JTI_LEN                64u
#define AUTHD_LOCKOUT_KEY_LEN       128u
#define AUTHD_STORE_PATH_MAX        512u

#define AUTHD_LOCKOUT_THRESHOLD_DEF   5u
#define AUTHD_LOCKOUT_BASE_SEC_DEF   30
#define AUTHD_LOCKOUT_MAX_SEC_DEF  3600

#define AUTHD_WAL_COMPACT_THRESHOLD  64u

/* ── Store status codes ─────────────────────────────────────────────────── */

typedef enum {
    AUTHD_STORE_OK                      =    0,
    AUTHD_STORE_ERR_NULL                = -500,
    AUTHD_STORE_ERR_FULL                = -501,
    AUTHD_STORE_ERR_IO                  = -502,
    AUTHD_STORE_ERR_CORRUPT             = -503,
    AUTHD_STORE_ERR_INVALID_ARG         = -504,
    AUTHD_STORE_ERR_NOT_FOUND           = -505,
    AUTHD_STORE_ERR_REFRESH_EXPIRED     = -506,
    AUTHD_STORE_ERR_REFRESH_REVOKED     = -507,
    AUTHD_STORE_ERR_REFRESH_REUSE       = -508,
    AUTHD_STORE_ERR_TOKEN_REVOKED       = -509,
    AUTHD_STORE_ERR_LOCKED_OUT          = -510,
    AUTHD_STORE_ERR_BUF_TOO_SMALL       = -511
} authd_store_err_t;

/* ── WAL record types ───────────────────────────────────────────────────── */

typedef enum {
    AUTHD_WAL_USER_UPSERT       = 1u,
    AUTHD_WAL_PASSKEY_UPSERT    = 2u,
    AUTHD_WAL_PASSKEY_SIGNCOUNT = 3u,
    AUTHD_WAL_FAMILY_UPSERT     = 4u,
    AUTHD_WAL_REFRESH_UPSERT    = 5u,
    AUTHD_WAL_JTI_REVOKE        = 6u,
    AUTHD_WAL_LOCKOUT_UPSERT    = 7u
} authd_wal_type_t;

/* ── On-disk wire structures ────────────────────────────────────────────── */

typedef struct {
    uint32_t magic;
    uint16_t type;
    uint16_t reserved;
    uint32_t payload_len;
    uint8_t  sha256[32];
} authd_wal_hdr_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t token_seq;
    uint64_t family_seq;
    uint32_t user_count;
    uint32_t cred_count;
    uint32_t family_count;
    uint32_t refresh_count;
    uint32_t jti_count;
    uint32_t lockout_count;
    uint8_t  sha256[32];
} authd_snap_hdr_t;

typedef struct {
    char     tenant_id[AUTHD_STORE_MAX_ID_LEN];
    char     user_id[AUTHD_STORE_MAX_ID_LEN];
    char     email[AUTHD_STORE_MAX_EMAIL_LEN];
    char     dept[AUTHD_STORE_MAX_ID_LEN];
    char     roles[AUTHD_STORE_MAX_USER_ROLES][64];
    uint32_t role_count;
    int32_t  totp_enabled;
    uint8_t  totp_secret[AUTHD_STORE_MAX_TOTP_LEN];
    uint32_t totp_secret_len;
    int64_t  totp_last_step;
} authd_disk_user_t;

typedef struct {
    char     tenant_id[AUTHD_STORE_MAX_ID_LEN];
    char     user_id[AUTHD_STORE_MAX_ID_LEN];
    uint8_t  cred_id[AUTHD_STORE_MAX_CRED_ID_LEN];
    uint32_t cred_id_len;
    int32_t  kty;
    int32_t  alg;
    int32_t  crv;
    uint8_t  pk_x[32];
    uint32_t sign_count;
} authd_disk_passkey_t;

typedef struct {
    uint8_t  cred_id[AUTHD_STORE_MAX_CRED_ID_LEN];
    uint32_t cred_id_len;
    uint32_t sign_count;
} authd_disk_signcount_t;

/* ── Runtime & persisted auth records ───────────────────────────────────── */

typedef struct {
    int32_t active;
    int32_t revoked;
    char    family_id[AUTHD_FAMILY_ID_LEN];
    char    tenant_id[AUTHD_STORE_MAX_ID_LEN];
    char    user_id[AUTHD_STORE_MAX_ID_LEN];
    char    client_id[AUTHD_STORE_MAX_ID_LEN];
    int64_t created_at;
    int64_t revoked_at;
    char    revoke_reason[64];
} authd_refresh_family_t;

typedef struct {
    int32_t  active;
    int32_t  consumed;
    int32_t  revoked;
    uint8_t  token_hash[32];
    char     family_id[AUTHD_FAMILY_ID_LEN];
    char     tenant_id[AUTHD_STORE_MAX_ID_LEN];
    char     user_id[AUTHD_STORE_MAX_ID_LEN];
    char     client_id[AUTHD_STORE_MAX_ID_LEN];
    char     aud[AUTHD_STORE_MAX_EMAIL_LEN];
    uint32_t generation;
    int64_t  issued_at;
    int64_t  expires_at;
} authd_refresh_token_t;

typedef struct {
    int32_t active;
    char    jti[AUTHD_JTI_LEN];
    int64_t revoked_at;
    int64_t expires_at;
} authd_revoked_jti_t;

typedef struct {
    int32_t  active;
    char     key[AUTHD_LOCKOUT_KEY_LEN];
    uint32_t fail_count;
    uint32_t lock_level;
    int64_t  last_fail_at;
    int64_t  locked_until;
} authd_lockout_entry_t;

typedef struct {
    int64_t ts;
    char    kind[48];
    char    subject[AUTHD_STORE_MAX_ID_LEN];
    char    family_id[AUTHD_FAMILY_ID_LEN];
    char    detail[128];
} authd_sec_event_t;

typedef struct {
    char     data_dir[AUTHD_STORE_PATH_MAX];
    int      persistent;
    uint64_t wal_records_since_snapshot;
    uint64_t token_seq;
    uint64_t family_seq;

    uint32_t lockout_threshold;
    int64_t  lockout_base_sec;
    int64_t  lockout_max_sec;

    authd_refresh_family_t families[AUTHD_MAX_REFRESH_FAMILIES];
    authd_refresh_token_t  refresh_tokens[AUTHD_MAX_REFRESH_TOKENS];
    authd_revoked_jti_t    revoked_jtis[AUTHD_MAX_REVOKED_JTIS];
    authd_lockout_entry_t  lockouts[AUTHD_MAX_LOCKOUT_ENTRIES];

    authd_sec_event_t sec_events[AUTHD_MAX_SEC_EVENTS];
    size_t sec_event_count;
    size_t sec_event_head;

    /* Counters */
    uint64_t refresh_issued;
    uint64_t refresh_rotated;
    uint64_t refresh_reuse_attacks;
    uint64_t jtis_revoked;
    uint64_t lockouts_triggered;
    uint64_t wal_appends;
    uint64_t snapshots_written;
    uint64_t wal_replayed;
    uint64_t wal_corrupt_stopped;
} authd_store_t;

/* ── Small helpers ──────────────────────────────────────────────────────── */

static inline void authd_store_str_copy(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!dst || cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline void authd_store_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0u; i < len; i++) {
        out[i * 2u]      = hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = hex[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static inline const char *authd_store_strerror(int err) {
    switch (err) {
        case AUTHD_STORE_OK:                  return "ok";
        case AUTHD_STORE_ERR_NULL:            return "null store argument";
        case AUTHD_STORE_ERR_FULL:            return "store table full";
        case AUTHD_STORE_ERR_IO:              return "disk store I/O error";
        case AUTHD_STORE_ERR_CORRUPT:         return "disk store corrupt";
        case AUTHD_STORE_ERR_INVALID_ARG:     return "invalid store argument";
        case AUTHD_STORE_ERR_NOT_FOUND:       return "store entry not found";
        case AUTHD_STORE_ERR_REFRESH_EXPIRED: return "refresh token expired";
        case AUTHD_STORE_ERR_REFRESH_REVOKED: return "refresh token revoked";
        case AUTHD_STORE_ERR_REFRESH_REUSE:   return "refresh token reuse detected (family revoked)";
        case AUTHD_STORE_ERR_TOKEN_REVOKED:   return "token JTI revoked";
        case AUTHD_STORE_ERR_LOCKED_OUT:      return "subject or IP temporarily locked out";
        case AUTHD_STORE_ERR_BUF_TOO_SMALL:   return "store buffer too small";
        default:                              return "unknown store error";
    }
}

static inline void authd_store_log_event(
    authd_store_t *st,
    int64_t ts,
    const char *kind,
    const char *subject,
    const char *family_id,
    const char *detail
) {
    authd_sec_event_t *ev;
    if (!st) return;
    ev = &st->sec_events[st->sec_event_head];
    memset(ev, 0, sizeof(*ev));
    ev->ts = ts;
    authd_store_str_copy(ev->kind, sizeof(ev->kind), kind);
    authd_store_str_copy(ev->subject, sizeof(ev->subject), subject);
    authd_store_str_copy(ev->family_id, sizeof(ev->family_id), family_id);
    authd_store_str_copy(ev->detail, sizeof(ev->detail), detail);
    st->sec_event_head = (st->sec_event_head + 1u) % AUTHD_MAX_SEC_EVENTS;
    if (st->sec_event_count < AUTHD_MAX_SEC_EVENTS) {
        st->sec_event_count++;
    }
}

static inline void authd_store_init(authd_store_t *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->token_seq = 1u;
    st->family_seq = 1u;
    st->lockout_threshold = AUTHD_LOCKOUT_THRESHOLD_DEF;
    st->lockout_base_sec = AUTHD_LOCKOUT_BASE_SEC_DEF;
    st->lockout_max_sec = AUTHD_LOCKOUT_MAX_SEC_DEF;
}

static inline int authd_store_path(
    const authd_store_t *st,
    const char *filename,
    char *out,
    size_t cap
) {
    int n;
    if (!st || !filename || !out || cap == 0u) return AUTHD_STORE_ERR_NULL;
    n = snprintf(out, cap, "%s/%s", st->data_dir, filename);
    if (n < 0 || (size_t)n >= cap) return AUTHD_STORE_ERR_BUF_TOO_SMALL;
    return AUTHD_STORE_OK;
}

static inline int authd_store_mkdir_p(const char *path) {
    struct stat sb;
    if (!path || path[0] == '\0') return AUTHD_STORE_ERR_INVALID_ARG;
    if (stat(path, &sb) == 0) {
        return S_ISDIR(sb.st_mode) ? AUTHD_STORE_OK : AUTHD_STORE_ERR_IO;
    }
    if (mkdir(path, 0700) == 0 || errno == EEXIST) {
        return AUTHD_STORE_OK;
    }
    return AUTHD_STORE_ERR_IO;
}

/* ── Append-only WAL writer ─────────────────────────────────────────────── */

static inline int authd_store_wal_append(
    authd_store_t *st,
    uint16_t type,
    const void *payload,
    size_t payload_len
) {
    char path[AUTHD_STORE_PATH_MAX];
    authd_wal_hdr_t hdr;
    FILE *fp;
    int fd;

    if (!st || !st->persistent) return AUTHD_STORE_OK;
    if (payload_len > 0u && !payload) return AUTHD_STORE_ERR_NULL;
    if (authd_store_path(st, "authd.wal", path, sizeof(path)) != AUTHD_STORE_OK) {
        return AUTHD_STORE_ERR_BUF_TOO_SMALL;
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = AUTHD_STORE_WAL_MAGIC;
    hdr.type = type;
    hdr.reserved = 0u;
    hdr.payload_len = (uint32_t)payload_len;
    isurus_jwt_sha256(payload_len > 0u ? (const uint8_t *)payload : (const uint8_t *)"",
                      payload_len, hdr.sha256);

    fp = fopen(path, "ab");
    if (!fp) return AUTHD_STORE_ERR_IO;
    if (fwrite(&hdr, 1u, sizeof(hdr), fp) != sizeof(hdr)) {
        fclose(fp);
        return AUTHD_STORE_ERR_IO;
    }
    if (payload_len > 0u && fwrite(payload, 1u, payload_len, fp) != payload_len) {
        fclose(fp);
        return AUTHD_STORE_ERR_IO;
    }
    if (fflush(fp) != 0) {
        fclose(fp);
        return AUTHD_STORE_ERR_IO;
    }
    fd = fileno(fp);
    if (fd >= 0) {
        (void)fsync(fd);
    }
    fclose(fp);

    st->wal_records_since_snapshot++;
    st->wal_appends++;
    return AUTHD_STORE_OK;
}

/* ── JTI Revocation List ────────────────────────────────────────────────── */

static inline int authd_store_is_jti_revoked(const authd_store_t *st, const char *jti) {
    size_t i;
    if (!st || !jti || jti[0] == '\0') return 0;
    for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++) {
        if (st->revoked_jtis[i].active && strcmp(st->revoked_jtis[i].jti, jti) == 0) {
            return 1;
        }
    }
    return 0;
}

static inline int authd_store_revoke_jti(
    authd_store_t *st,
    const char *jti,
    int64_t now_sec,
    int64_t expires_at
) {
    size_t i;
    int slot = -1;
    authd_revoked_jti_t *rj;

    if (!st || !jti || jti[0] == '\0') return AUTHD_STORE_ERR_INVALID_ARG;
    for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++) {
        if (st->revoked_jtis[i].active && strcmp(st->revoked_jtis[i].jti, jti) == 0) {
            return AUTHD_STORE_OK;
        }
        if (!st->revoked_jtis[i].active && slot < 0) {
            slot = (int)i;
        }
    }
    /* Evict oldest expired entry if table is full */
    if (slot < 0) {
        for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++) {
            if (st->revoked_jtis[i].active && st->revoked_jtis[i].expires_at > 0 &&
                now_sec > st->revoked_jtis[i].expires_at) {
                slot = (int)i;
                break;
            }
        }
    }
    if (slot < 0) return AUTHD_STORE_ERR_FULL;

    rj = &st->revoked_jtis[slot];
    memset(rj, 0, sizeof(*rj));
    rj->active = 1;
    authd_store_str_copy(rj->jti, sizeof(rj->jti), jti);
    rj->revoked_at = now_sec;
    rj->expires_at = expires_at;
    st->jtis_revoked++;

    authd_store_log_event(st, now_sec, "jti_revoked", "", "", jti);
    return authd_store_wal_append(st, (uint16_t)AUTHD_WAL_JTI_REVOKE, rj, sizeof(*rj));
}

/* ── RFC 9700 Refresh Token Rotation & Reuse Detection ──────────────────── */

static inline int authd_store_find_family_idx(const authd_store_t *st, const char *family_id) {
    size_t i;
    if (!st || !family_id || family_id[0] == '\0') return -1;
    for (i = 0u; i < AUTHD_MAX_REFRESH_FAMILIES; i++) {
        if (st->families[i].active && strcmp(st->families[i].family_id, family_id) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline int authd_store_revoke_family(
    authd_store_t *st,
    const char *family_id,
    int64_t now_sec,
    const char *reason
) {
    int fidx;
    size_t i;
    authd_refresh_family_t *fam;

    if (!st || !family_id || family_id[0] == '\0') return AUTHD_STORE_ERR_INVALID_ARG;
    fidx = authd_store_find_family_idx(st, family_id);
    if (fidx < 0) return AUTHD_STORE_ERR_NOT_FOUND;

    fam = &st->families[fidx];
    fam->revoked = 1;
    fam->revoked_at = now_sec;
    authd_store_str_copy(fam->revoke_reason, sizeof(fam->revoke_reason),
                         reason ? reason : "revoked");
    (void)authd_store_wal_append(st, (uint16_t)AUTHD_WAL_FAMILY_UPSERT, fam, sizeof(*fam));

    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (st->refresh_tokens[i].active &&
            strcmp(st->refresh_tokens[i].family_id, family_id) == 0 &&
            !st->refresh_tokens[i].revoked) {
            st->refresh_tokens[i].revoked = 1;
            (void)authd_store_wal_append(st, (uint16_t)AUTHD_WAL_REFRESH_UPSERT,
                                         &st->refresh_tokens[i],
                                         sizeof(st->refresh_tokens[i]));
        }
    }
    return AUTHD_STORE_OK;
}

static inline void authd_store_make_refresh_token(
    const authd_store_t *st,
    const uint8_t secret[32],
    uint64_t seq,
    const char *family_id,
    char out[AUTHD_REFRESH_TOKEN_LEN + 1u]
) {
    uint8_t msg[128];
    uint8_t digest[32];
    size_t mlen = 0u;
    size_t flen = family_id ? strlen(family_id) : 0u;
    if (flen > 48u) flen = 48u;
    memcpy(msg + mlen, secret, 32u); mlen += 32u;
    msg[mlen++] = (uint8_t)(seq >> 56);
    msg[mlen++] = (uint8_t)(seq >> 48);
    msg[mlen++] = (uint8_t)(seq >> 40);
    msg[mlen++] = (uint8_t)(seq >> 32);
    msg[mlen++] = (uint8_t)(seq >> 24);
    msg[mlen++] = (uint8_t)(seq >> 16);
    msg[mlen++] = (uint8_t)(seq >>  8);
    msg[mlen++] = (uint8_t)(seq);
    if (flen > 0u) {
        memcpy(msg + mlen, family_id, flen);
        mlen += flen;
    }
    (void)st;
    isurus_jwt_sha256(msg, mlen, digest);
    authd_store_hex_encode(digest, 32u, out);
}

static inline int authd_store_issue_refresh_token(
    authd_store_t *st,
    const uint8_t secret[32],
    const char *tenant_id,
    const char *user_id,
    const char *client_id,
    const char *aud,
    int64_t now_sec,
    int64_t ttl_sec,
    char token_out[AUTHD_REFRESH_TOKEN_LEN + 1u],
    char family_id_out[AUTHD_FAMILY_ID_LEN]
) {
    int fslot = -1, tslot = -1;
    size_t i;
    authd_refresh_family_t *fam;
    authd_refresh_token_t *rt;

    if (!st || !secret || !tenant_id || !user_id || !client_id || !aud || !token_out) {
        return AUTHD_STORE_ERR_NULL;
    }
    if (ttl_sec <= 0) return AUTHD_STORE_ERR_INVALID_ARG;

    for (i = 0u; i < AUTHD_MAX_REFRESH_FAMILIES; i++) {
        if (!st->families[i].active) { fslot = (int)i; break; }
    }
    if (fslot < 0) return AUTHD_STORE_ERR_FULL;

    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (!st->refresh_tokens[i].active) { tslot = (int)i; break; }
    }
    if (tslot < 0) return AUTHD_STORE_ERR_FULL;

    fam = &st->families[fslot];
    memset(fam, 0, sizeof(*fam));
    fam->active = 1;
    fam->revoked = 0;
    snprintf(fam->family_id, sizeof(fam->family_id), "fam-%llu-%lld",
             (unsigned long long)st->family_seq++, (long long)now_sec);
    authd_store_str_copy(fam->tenant_id, sizeof(fam->tenant_id), tenant_id);
    authd_store_str_copy(fam->user_id, sizeof(fam->user_id), user_id);
    authd_store_str_copy(fam->client_id, sizeof(fam->client_id), client_id);
    fam->created_at = now_sec;

    authd_store_make_refresh_token(st, secret, st->token_seq++, fam->family_id, token_out);

    rt = &st->refresh_tokens[tslot];
    memset(rt, 0, sizeof(*rt));
    rt->active = 1;
    rt->consumed = 0;
    rt->revoked = 0;
    isurus_jwt_sha256((const uint8_t *)token_out, strlen(token_out), rt->token_hash);
    authd_store_str_copy(rt->family_id, sizeof(rt->family_id), fam->family_id);
    authd_store_str_copy(rt->tenant_id, sizeof(rt->tenant_id), tenant_id);
    authd_store_str_copy(rt->user_id, sizeof(rt->user_id), user_id);
    authd_store_str_copy(rt->client_id, sizeof(rt->client_id), client_id);
    authd_store_str_copy(rt->aud, sizeof(rt->aud), aud);
    rt->generation = 0u;
    rt->issued_at = now_sec;
    rt->expires_at = now_sec + ttl_sec;

    if (family_id_out) {
        authd_store_str_copy(family_id_out, AUTHD_FAMILY_ID_LEN, fam->family_id);
    }
    st->refresh_issued++;

    (void)authd_store_wal_append(st, (uint16_t)AUTHD_WAL_FAMILY_UPSERT, fam, sizeof(*fam));
    return authd_store_wal_append(st, (uint16_t)AUTHD_WAL_REFRESH_UPSERT, rt, sizeof(*rt));
}

/*
 * RFC 9700 Refresh Token Rotation & Reuse Detection.
 * - Unknown token -> AUTHD_STORE_ERR_NOT_FOUND
 * - Family revoked or token revoked -> AUTHD_STORE_ERR_REFRESH_REVOKED
 * - Already consumed token -> revokes ENTIRE family, logs security event,
 *   returns AUTHD_STORE_ERR_REFRESH_REUSE
 * - Expired token -> AUTHD_STORE_ERR_REFRESH_EXPIRED
 * - Valid token -> marks parent consumed, issues child in same family.
 */
static inline int authd_store_rotate_refresh_token(
    authd_store_t *st,
    const uint8_t secret[32],
    const char *presented_token,
    const char *client_id,
    int64_t now_sec,
    int64_t ttl_sec,
    char new_token_out[AUTHD_REFRESH_TOKEN_LEN + 1u],
    authd_refresh_token_t *meta_out
) {
    uint8_t thash[32];
    size_t i;
    authd_refresh_token_t *parent = NULL;
    int fidx;
    int child_slot = -1;
    authd_refresh_token_t *child;
    int rc;

    if (!st || !secret || !presented_token || !new_token_out) {
        return AUTHD_STORE_ERR_NULL;
    }
    if (ttl_sec <= 0 || presented_token[0] == '\0') {
        return AUTHD_STORE_ERR_INVALID_ARG;
    }

    isurus_jwt_sha256((const uint8_t *)presented_token, strlen(presented_token), thash);
    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (st->refresh_tokens[i].active &&
            memcmp(st->refresh_tokens[i].token_hash, thash, 32u) == 0) {
            parent = &st->refresh_tokens[i];
            break;
        }
    }
    if (!parent) return AUTHD_STORE_ERR_NOT_FOUND;

    if (client_id && client_id[0] != '\0' && strcmp(parent->client_id, client_id) != 0) {
        return AUTHD_STORE_ERR_REFRESH_REVOKED;
    }

    fidx = authd_store_find_family_idx(st, parent->family_id);
    if (fidx >= 0 && st->families[fidx].revoked) {
        return AUTHD_STORE_ERR_REFRESH_REVOKED;
    }

    if (parent->consumed) {
        /* RFC 9700 reuse attack: immediately revoke entire family + log! */
        st->refresh_reuse_attacks++;
        authd_store_log_event(st, now_sec, "refresh_reuse_detected",
                              parent->user_id, parent->family_id,
                              "consumed refresh token re-presented; family revoked");
        (void)authd_store_revoke_family(st, parent->family_id, now_sec, "token_reuse_detected");
        return AUTHD_STORE_ERR_REFRESH_REUSE;
    }

    if (parent->revoked) {
        return AUTHD_STORE_ERR_REFRESH_REVOKED;
    }

    if (now_sec > parent->expires_at) {
        return AUTHD_STORE_ERR_REFRESH_EXPIRED;
    }

    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (!st->refresh_tokens[i].active) { child_slot = (int)i; break; }
    }
    if (child_slot < 0) return AUTHD_STORE_ERR_FULL;

    parent->consumed = 1;
    rc = authd_store_wal_append(st, (uint16_t)AUTHD_WAL_REFRESH_UPSERT, parent, sizeof(*parent));
    if (rc != AUTHD_STORE_OK) return rc;

    authd_store_make_refresh_token(st, secret, st->token_seq++, parent->family_id, new_token_out);

    child = &st->refresh_tokens[child_slot];
    memset(child, 0, sizeof(*child));
    child->active = 1;
    child->consumed = 0;
    child->revoked = 0;
    isurus_jwt_sha256((const uint8_t *)new_token_out, strlen(new_token_out), child->token_hash);
    authd_store_str_copy(child->family_id, sizeof(child->family_id), parent->family_id);
    authd_store_str_copy(child->tenant_id, sizeof(child->tenant_id), parent->tenant_id);
    authd_store_str_copy(child->user_id, sizeof(child->user_id), parent->user_id);
    authd_store_str_copy(child->client_id, sizeof(child->client_id), parent->client_id);
    authd_store_str_copy(child->aud, sizeof(child->aud), parent->aud);
    child->generation = parent->generation + 1u;
    child->issued_at = now_sec;
    child->expires_at = now_sec + ttl_sec;

    st->refresh_rotated++;
    if (meta_out) *meta_out = *child;

    return authd_store_wal_append(st, (uint16_t)AUTHD_WAL_REFRESH_UPSERT, child, sizeof(*child));
}

static inline int authd_store_revoke_refresh_token(
    authd_store_t *st,
    const char *presented_token,
    int64_t now_sec
) {
    uint8_t thash[32];
    size_t i;
    if (!st || !presented_token || presented_token[0] == '\0') {
        return AUTHD_STORE_ERR_INVALID_ARG;
    }
    isurus_jwt_sha256((const uint8_t *)presented_token, strlen(presented_token), thash);
    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (st->refresh_tokens[i].active &&
            memcmp(st->refresh_tokens[i].token_hash, thash, 32u) == 0) {
            return authd_store_revoke_family(st, st->refresh_tokens[i].family_id,
                                             now_sec, "explicit_revoke");
        }
    }
    return AUTHD_STORE_ERR_NOT_FOUND;
}

/* ── Brute-Force Lockout (exponential backoff per subject/IP) ───────────── */

static inline int authd_store_lockout_check(
    const authd_store_t *st,
    const char *key,
    int64_t now_sec,
    int64_t *retry_after_out
) {
    size_t i;
    if (retry_after_out) *retry_after_out = 0;
    if (!st || !key || key[0] == '\0') return AUTHD_STORE_OK;
    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
        if (st->lockouts[i].active && strcmp(st->lockouts[i].key, key) == 0) {
            if (st->lockouts[i].locked_until > now_sec) {
                if (retry_after_out) {
                    *retry_after_out = st->lockouts[i].locked_until - now_sec;
                }
                return AUTHD_STORE_ERR_LOCKED_OUT;
            }
            return AUTHD_STORE_OK;
        }
    }
    return AUTHD_STORE_OK;
}

static inline int authd_store_lockout_record_failure(
    authd_store_t *st,
    const char *key,
    int64_t now_sec,
    int64_t *locked_until_out
) {
    size_t i;
    int slot = -1;
    authd_lockout_entry_t *e;
    int64_t dur;

    if (locked_until_out) *locked_until_out = 0;
    if (!st || !key || key[0] == '\0') return AUTHD_STORE_ERR_INVALID_ARG;

    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
        if (st->lockouts[i].active && strcmp(st->lockouts[i].key, key) == 0) {
            slot = (int)i;
            break;
        }
        if (!st->lockouts[i].active && slot < 0) {
            slot = (int)i;
        }
    }
    if (slot < 0) {
        /* Evict oldest unlocked entry */
        for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
            if (st->lockouts[i].locked_until <= now_sec) {
                slot = (int)i;
                memset(&st->lockouts[slot], 0, sizeof(st->lockouts[slot]));
                break;
            }
        }
    }
    if (slot < 0) return AUTHD_STORE_ERR_FULL;

    e = &st->lockouts[slot];
    if (!e->active) {
        memset(e, 0, sizeof(*e));
        e->active = 1;
        authd_store_str_copy(e->key, sizeof(e->key), key);
    }

    e->fail_count++;
    e->last_fail_at = now_sec;

    if (e->fail_count >= st->lockout_threshold) {
        uint32_t shift;
        e->lock_level++;
        shift = (e->lock_level > 1u) ? (e->lock_level - 1u) : 0u;
        if (shift > 10u) shift = 10u;
        dur = st->lockout_base_sec;
        while (shift > 0u && dur < st->lockout_max_sec) {
            dur *= 2;
            shift--;
        }
        if (dur > st->lockout_max_sec) dur = st->lockout_max_sec;
        e->locked_until = now_sec + dur;
        st->lockouts_triggered++;
        authd_store_log_event(st, now_sec, "lockout_triggered", key, "",
                              "failed login threshold exceeded");
        if (locked_until_out) *locked_until_out = e->locked_until;
    }

    return authd_store_wal_append(st, (uint16_t)AUTHD_WAL_LOCKOUT_UPSERT, e, sizeof(*e));
}

static inline int authd_store_lockout_reset(
    authd_store_t *st,
    const char *key
) {
    size_t i;
    if (!st || !key || key[0] == '\0') return AUTHD_STORE_OK;
    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
        if (st->lockouts[i].active && strcmp(st->lockouts[i].key, key) == 0) {
            st->lockouts[i].fail_count = 0u;
            st->lockouts[i].lock_level = 0u;
            st->lockouts[i].locked_until = 0;
            return authd_store_wal_append(st, (uint16_t)AUTHD_WAL_LOCKOUT_UPSERT,
                                          &st->lockouts[i], sizeof(st->lockouts[i]));
        }
    }
    return AUTHD_STORE_OK;
}

/* ── Atomic Snapshot & WAL Compaction ───────────────────────────────────── */

static inline int authd_store_write_snapshot(
    authd_store_t *st,
    const authd_disk_user_t *users,
    uint32_t user_count,
    const authd_disk_passkey_t *creds,
    uint32_t cred_count
) {
    char tmp_path[AUTHD_STORE_PATH_MAX];
    char dst_path[AUTHD_STORE_PATH_MAX];
    char wal_path[AUTHD_STORE_PATH_MAX];
    authd_snap_hdr_t hdr;
    isurus_jwt_sha256_ctx sha;
    FILE *fp;
    int fd;
    uint32_t i;
    uint32_t fam_n = 0u, rt_n = 0u, jti_n = 0u, lo_n = 0u;

    if (!st || !st->persistent) return AUTHD_STORE_OK;
    if (authd_store_mkdir_p(st->data_dir) != AUTHD_STORE_OK) return AUTHD_STORE_ERR_IO;
    if (authd_store_path(st, "authd.snapshot.tmp", tmp_path, sizeof(tmp_path)) != AUTHD_STORE_OK ||
        authd_store_path(st, "authd.snapshot", dst_path, sizeof(dst_path)) != AUTHD_STORE_OK ||
        authd_store_path(st, "authd.wal", wal_path, sizeof(wal_path)) != AUTHD_STORE_OK) {
        return AUTHD_STORE_ERR_BUF_TOO_SMALL;
    }

    for (i = 0u; i < AUTHD_MAX_REFRESH_FAMILIES; i++) if (st->families[i].active) fam_n++;
    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++)   if (st->refresh_tokens[i].active) rt_n++;
    for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++)     if (st->revoked_jtis[i].active) jti_n++;
    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++)  if (st->lockouts[i].active) lo_n++;

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = AUTHD_STORE_SNAP_MAGIC;
    hdr.version = AUTHD_STORE_VERSION;
    hdr.token_seq = st->token_seq;
    hdr.family_seq = st->family_seq;
    hdr.user_count = user_count;
    hdr.cred_count = cred_count;
    hdr.family_count = fam_n;
    hdr.refresh_count = rt_n;
    hdr.jti_count = jti_n;
    hdr.lockout_count = lo_n;

    isurus_jwt_sha256_init(&sha);
    for (i = 0u; i < user_count; i++) {
        isurus_jwt_sha256_update(&sha, (const uint8_t *)&users[i], sizeof(users[i]));
    }
    for (i = 0u; i < cred_count; i++) {
        isurus_jwt_sha256_update(&sha, (const uint8_t *)&creds[i], sizeof(creds[i]));
    }
    for (i = 0u; i < AUTHD_MAX_REFRESH_FAMILIES; i++) {
        if (st->families[i].active) {
            isurus_jwt_sha256_update(&sha, (const uint8_t *)&st->families[i], sizeof(st->families[i]));
        }
    }
    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (st->refresh_tokens[i].active) {
            isurus_jwt_sha256_update(&sha, (const uint8_t *)&st->refresh_tokens[i], sizeof(st->refresh_tokens[i]));
        }
    }
    for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++) {
        if (st->revoked_jtis[i].active) {
            isurus_jwt_sha256_update(&sha, (const uint8_t *)&st->revoked_jtis[i], sizeof(st->revoked_jtis[i]));
        }
    }
    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
        if (st->lockouts[i].active) {
            isurus_jwt_sha256_update(&sha, (const uint8_t *)&st->lockouts[i], sizeof(st->lockouts[i]));
        }
    }
    isurus_jwt_sha256_final(&sha, hdr.sha256);

    fp = fopen(tmp_path, "wb");
    if (!fp) return AUTHD_STORE_ERR_IO;

    if (fwrite(&hdr, 1u, sizeof(hdr), fp) != sizeof(hdr)) goto fail;
    for (i = 0u; i < user_count; i++) {
        if (fwrite(&users[i], 1u, sizeof(users[i]), fp) != sizeof(users[i])) goto fail;
    }
    for (i = 0u; i < cred_count; i++) {
        if (fwrite(&creds[i], 1u, sizeof(creds[i]), fp) != sizeof(creds[i])) goto fail;
    }
    for (i = 0u; i < AUTHD_MAX_REFRESH_FAMILIES; i++) {
        if (st->families[i].active &&
            fwrite(&st->families[i], 1u, sizeof(st->families[i]), fp) != sizeof(st->families[i])) goto fail;
    }
    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (st->refresh_tokens[i].active &&
            fwrite(&st->refresh_tokens[i], 1u, sizeof(st->refresh_tokens[i]), fp) != sizeof(st->refresh_tokens[i])) goto fail;
    }
    for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++) {
        if (st->revoked_jtis[i].active &&
            fwrite(&st->revoked_jtis[i], 1u, sizeof(st->revoked_jtis[i]), fp) != sizeof(st->revoked_jtis[i])) goto fail;
    }
    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
        if (st->lockouts[i].active &&
            fwrite(&st->lockouts[i], 1u, sizeof(st->lockouts[i]), fp) != sizeof(st->lockouts[i])) goto fail;
    }

    if (fflush(fp) != 0) goto fail;
    fd = fileno(fp);
    if (fd >= 0) (void)fsync(fd);
    fclose(fp);

    if (rename(tmp_path, dst_path) != 0) {
        (void)unlink(tmp_path);
        return AUTHD_STORE_ERR_IO;
    }

    /* Truncate WAL after atomic snapshot swap */
    fp = fopen(wal_path, "wb");
    if (fp) {
        (void)fflush(fp);
        fd = fileno(fp);
        if (fd >= 0) (void)fsync(fd);
        fclose(fp);
    }

    st->wal_records_since_snapshot = 0u;
    st->snapshots_written++;
    return AUTHD_STORE_OK;

fail:
    fclose(fp);
    (void)unlink(tmp_path);
    return AUTHD_STORE_ERR_IO;
}

/* ── Snapshot + WAL Recovery helpers ────────────────────────────────────── */

static inline void authd_store_apply_family(authd_store_t *st, const authd_refresh_family_t *fam) {
    size_t i;
    int slot = -1;
    for (i = 0u; i < AUTHD_MAX_REFRESH_FAMILIES; i++) {
        if (st->families[i].active && strcmp(st->families[i].family_id, fam->family_id) == 0) {
            st->families[i] = *fam;
            return;
        }
        if (!st->families[i].active && slot < 0) slot = (int)i;
    }
    if (slot >= 0) st->families[slot] = *fam;
}

static inline void authd_store_apply_refresh(authd_store_t *st, const authd_refresh_token_t *rt) {
    size_t i;
    int slot = -1;
    for (i = 0u; i < AUTHD_MAX_REFRESH_TOKENS; i++) {
        if (st->refresh_tokens[i].active &&
            memcmp(st->refresh_tokens[i].token_hash, rt->token_hash, 32u) == 0) {
            st->refresh_tokens[i] = *rt;
            return;
        }
        if (!st->refresh_tokens[i].active && slot < 0) slot = (int)i;
    }
    if (slot >= 0) st->refresh_tokens[slot] = *rt;
}

static inline void authd_store_apply_jti(authd_store_t *st, const authd_revoked_jti_t *rj) {
    size_t i;
    int slot = -1;
    for (i = 0u; i < AUTHD_MAX_REVOKED_JTIS; i++) {
        if (st->revoked_jtis[i].active && strcmp(st->revoked_jtis[i].jti, rj->jti) == 0) {
            st->revoked_jtis[i] = *rj;
            return;
        }
        if (!st->revoked_jtis[i].active && slot < 0) slot = (int)i;
    }
    if (slot >= 0) st->revoked_jtis[slot] = *rj;
}

static inline void authd_store_apply_lockout(authd_store_t *st, const authd_lockout_entry_t *lo) {
    size_t i;
    int slot = -1;
    for (i = 0u; i < AUTHD_MAX_LOCKOUT_ENTRIES; i++) {
        if (st->lockouts[i].active && strcmp(st->lockouts[i].key, lo->key) == 0) {
            st->lockouts[i] = *lo;
            return;
        }
        if (!st->lockouts[i].active && slot < 0) slot = (int)i;
    }
    if (slot >= 0) st->lockouts[slot] = *lo;
}

static inline void authd_store_apply_disk_user(
    authd_disk_user_t *users,
    uint32_t *user_count,
    const authd_disk_user_t *u
) {
    uint32_t i;
    for (i = 0u; i < *user_count; i++) {
        if (strcmp(users[i].tenant_id, u->tenant_id) == 0 &&
            strcmp(users[i].user_id, u->user_id) == 0) {
            users[i] = *u;
            return;
        }
    }
    if (*user_count < AUTHD_STORE_MAX_USERS) {
        users[(*user_count)++] = *u;
    }
}

static inline void authd_store_apply_disk_passkey(
    authd_disk_passkey_t *creds,
    uint32_t *cred_count,
    const authd_disk_passkey_t *pk
) {
    uint32_t i;
    for (i = 0u; i < *cred_count; i++) {
        if (creds[i].cred_id_len == pk->cred_id_len &&
            memcmp(creds[i].cred_id, pk->cred_id, pk->cred_id_len) == 0) {
            creds[i] = *pk;
            return;
        }
    }
    if (*cred_count < AUTHD_STORE_MAX_CREDS) {
        creds[(*cred_count)++] = *pk;
    }
}

static inline int authd_store_load_from_disk(
    authd_store_t *st,
    authd_disk_user_t *users_out,
    uint32_t *user_count_out,
    authd_disk_passkey_t *creds_out,
    uint32_t *cred_count_out
) {
    char snap_path[AUTHD_STORE_PATH_MAX];
    char wal_path[AUTHD_STORE_PATH_MAX];
    FILE *fp;
    uint32_t u_cnt = 0u, c_cnt = 0u;

    if (!st || !users_out || !user_count_out || !creds_out || !cred_count_out) {
        return AUTHD_STORE_ERR_NULL;
    }
    *user_count_out = 0u;
    *cred_count_out = 0u;
    if (!st->persistent) return AUTHD_STORE_OK;

    if (authd_store_path(st, "authd.snapshot", snap_path, sizeof(snap_path)) != AUTHD_STORE_OK ||
        authd_store_path(st, "authd.wal", wal_path, sizeof(wal_path)) != AUTHD_STORE_OK) {
        return AUTHD_STORE_ERR_BUF_TOO_SMALL;
    }

    /* 1. Load snapshot if present */
    fp = fopen(snap_path, "rb");
    if (fp) {
        authd_snap_hdr_t hdr;
        if (fread(&hdr, 1u, sizeof(hdr), fp) == sizeof(hdr) &&
            hdr.magic == AUTHD_STORE_SNAP_MAGIC &&
            hdr.version == AUTHD_STORE_VERSION &&
            hdr.user_count <= AUTHD_STORE_MAX_USERS &&
            hdr.cred_count <= AUTHD_STORE_MAX_CREDS &&
            hdr.family_count <= AUTHD_MAX_REFRESH_FAMILIES &&
            hdr.refresh_count <= AUTHD_MAX_REFRESH_TOKENS &&
            hdr.jti_count <= AUTHD_MAX_REVOKED_JTIS &&
            hdr.lockout_count <= AUTHD_MAX_LOCKOUT_ENTRIES) {
            isurus_jwt_sha256_ctx sha;
            uint8_t digest[32];
            uint32_t i;
            int ok = 1;

            authd_disk_user_t *tmp_u = (authd_disk_user_t *)calloc(AUTHD_STORE_MAX_USERS, sizeof(*tmp_u));
            authd_disk_passkey_t *tmp_c = (authd_disk_passkey_t *)calloc(AUTHD_STORE_MAX_CREDS, sizeof(*tmp_c));
            authd_refresh_family_t *tmp_f = (authd_refresh_family_t *)calloc(AUTHD_MAX_REFRESH_FAMILIES, sizeof(*tmp_f));
            authd_refresh_token_t *tmp_r = (authd_refresh_token_t *)calloc(AUTHD_MAX_REFRESH_TOKENS, sizeof(*tmp_r));
            authd_revoked_jti_t *tmp_j = (authd_revoked_jti_t *)calloc(AUTHD_MAX_REVOKED_JTIS, sizeof(*tmp_j));
            authd_lockout_entry_t *tmp_l = (authd_lockout_entry_t *)calloc(AUTHD_MAX_LOCKOUT_ENTRIES, sizeof(*tmp_l));

            if (!tmp_u || !tmp_c || !tmp_f || !tmp_r || !tmp_j || !tmp_l) {
                free(tmp_u); free(tmp_c); free(tmp_f); free(tmp_r); free(tmp_j); free(tmp_l);
                fclose(fp);
                return AUTHD_STORE_ERR_IO;
            }

            isurus_jwt_sha256_init(&sha);
            for (i = 0u; i < hdr.user_count && ok; i++) {
                if (fread(&tmp_u[i], 1u, sizeof(tmp_u[i]), fp) != sizeof(tmp_u[i])) ok = 0;
                else isurus_jwt_sha256_update(&sha, (const uint8_t *)&tmp_u[i], sizeof(tmp_u[i]));
            }
            for (i = 0u; i < hdr.cred_count && ok; i++) {
                if (fread(&tmp_c[i], 1u, sizeof(tmp_c[i]), fp) != sizeof(tmp_c[i])) ok = 0;
                else isurus_jwt_sha256_update(&sha, (const uint8_t *)&tmp_c[i], sizeof(tmp_c[i]));
            }
            for (i = 0u; i < hdr.family_count && ok; i++) {
                if (fread(&tmp_f[i], 1u, sizeof(tmp_f[i]), fp) != sizeof(tmp_f[i])) ok = 0;
                else isurus_jwt_sha256_update(&sha, (const uint8_t *)&tmp_f[i], sizeof(tmp_f[i]));
            }
            for (i = 0u; i < hdr.refresh_count && ok; i++) {
                if (fread(&tmp_r[i], 1u, sizeof(tmp_r[i]), fp) != sizeof(tmp_r[i])) ok = 0;
                else isurus_jwt_sha256_update(&sha, (const uint8_t *)&tmp_r[i], sizeof(tmp_r[i]));
            }
            for (i = 0u; i < hdr.jti_count && ok; i++) {
                if (fread(&tmp_j[i], 1u, sizeof(tmp_j[i]), fp) != sizeof(tmp_j[i])) ok = 0;
                else isurus_jwt_sha256_update(&sha, (const uint8_t *)&tmp_j[i], sizeof(tmp_j[i]));
            }
            for (i = 0u; i < hdr.lockout_count && ok; i++) {
                if (fread(&tmp_l[i], 1u, sizeof(tmp_l[i]), fp) != sizeof(tmp_l[i])) ok = 0;
                else isurus_jwt_sha256_update(&sha, (const uint8_t *)&tmp_l[i], sizeof(tmp_l[i]));
            }
            isurus_jwt_sha256_final(&sha, digest);

            if (ok && memcmp(digest, hdr.sha256, 32u) == 0) {
                if (hdr.token_seq > st->token_seq) st->token_seq = hdr.token_seq;
                if (hdr.family_seq > st->family_seq) st->family_seq = hdr.family_seq;
                for (i = 0u; i < hdr.user_count; i++) authd_store_apply_disk_user(users_out, &u_cnt, &tmp_u[i]);
                for (i = 0u; i < hdr.cred_count; i++) authd_store_apply_disk_passkey(creds_out, &c_cnt, &tmp_c[i]);
                for (i = 0u; i < hdr.family_count; i++) authd_store_apply_family(st, &tmp_f[i]);
                for (i = 0u; i < hdr.refresh_count; i++) authd_store_apply_refresh(st, &tmp_r[i]);
                for (i = 0u; i < hdr.jti_count; i++) authd_store_apply_jti(st, &tmp_j[i]);
                for (i = 0u; i < hdr.lockout_count; i++) authd_store_apply_lockout(st, &tmp_l[i]);
            } else {
                free(tmp_u); free(tmp_c); free(tmp_f); free(tmp_r); free(tmp_j); free(tmp_l);
                fclose(fp);
                return AUTHD_STORE_ERR_CORRUPT;
            }
            free(tmp_u); free(tmp_c); free(tmp_f); free(tmp_r); free(tmp_j); free(tmp_l);
        } else {
            fclose(fp);
            return AUTHD_STORE_ERR_CORRUPT;
        }
        fclose(fp);
    }

    /* 2. Replay WAL records; stop cleanly on torn/corrupt tail record */
    fp = fopen(wal_path, "rb");
    if (fp) {
        for (;;) {
            authd_wal_hdr_t whdr;
            uint8_t payload_buf[1024];
            uint8_t digest[32];
            size_t got = fread(&whdr, 1u, sizeof(whdr), fp);
            if (got == 0u) break;
            if (got != sizeof(whdr) || whdr.magic != AUTHD_STORE_WAL_MAGIC ||
                whdr.payload_len > sizeof(payload_buf)) {
                st->wal_corrupt_stopped++;
                break;
            }
            if (whdr.payload_len > 0u &&
                fread(payload_buf, 1u, whdr.payload_len, fp) != whdr.payload_len) {
                st->wal_corrupt_stopped++;
                break;
            }
            isurus_jwt_sha256(whdr.payload_len > 0u ? payload_buf : (const uint8_t *)"",
                              whdr.payload_len, digest);
            if (memcmp(digest, whdr.sha256, 32u) != 0) {
                st->wal_corrupt_stopped++;
                break;
            }

            switch (whdr.type) {
                case AUTHD_WAL_USER_UPSERT:
                    if (whdr.payload_len == sizeof(authd_disk_user_t)) {
                        authd_disk_user_t du;
                        memcpy(&du, payload_buf, sizeof(du));
                        authd_store_apply_disk_user(users_out, &u_cnt, &du);
                    }
                    break;
                case AUTHD_WAL_PASSKEY_UPSERT:
                    if (whdr.payload_len == sizeof(authd_disk_passkey_t)) {
                        authd_disk_passkey_t dp;
                        memcpy(&dp, payload_buf, sizeof(dp));
                        authd_store_apply_disk_passkey(creds_out, &c_cnt, &dp);
                    }
                    break;
                case AUTHD_WAL_PASSKEY_SIGNCOUNT:
                    if (whdr.payload_len == sizeof(authd_disk_signcount_t)) {
                        authd_disk_signcount_t sc;
                        uint32_t i;
                        memcpy(&sc, payload_buf, sizeof(sc));
                        for (i = 0u; i < c_cnt; i++) {
                            if (creds_out[i].cred_id_len == sc.cred_id_len &&
                                memcmp(creds_out[i].cred_id, sc.cred_id, sc.cred_id_len) == 0) {
                                if (sc.sign_count > creds_out[i].sign_count) {
                                    creds_out[i].sign_count = sc.sign_count;
                                }
                                break;
                            }
                        }
                    }
                    break;
                case AUTHD_WAL_FAMILY_UPSERT:
                    if (whdr.payload_len == sizeof(authd_refresh_family_t)) {
                        authd_refresh_family_t fam;
                        memcpy(&fam, payload_buf, sizeof(fam));
                        authd_store_apply_family(st, &fam);
                        st->family_seq++;
                    }
                    break;
                case AUTHD_WAL_REFRESH_UPSERT:
                    if (whdr.payload_len == sizeof(authd_refresh_token_t)) {
                        authd_refresh_token_t rt;
                        memcpy(&rt, payload_buf, sizeof(rt));
                        authd_store_apply_refresh(st, &rt);
                        st->token_seq++;
                    }
                    break;
                case AUTHD_WAL_JTI_REVOKE:
                    if (whdr.payload_len == sizeof(authd_revoked_jti_t)) {
                        authd_revoked_jti_t rj;
                        memcpy(&rj, payload_buf, sizeof(rj));
                        authd_store_apply_jti(st, &rj);
                    }
                    break;
                case AUTHD_WAL_LOCKOUT_UPSERT:
                    if (whdr.payload_len == sizeof(authd_lockout_entry_t)) {
                        authd_lockout_entry_t lo;
                        memcpy(&lo, payload_buf, sizeof(lo));
                        authd_store_apply_lockout(st, &lo);
                    }
                    break;
                default:
                    break;
            }
            st->wal_replayed++;
            st->wal_records_since_snapshot++;
        }
        fclose(fp);
    }

    *user_count_out = u_cnt;
    *cred_count_out = c_cnt;
    return AUTHD_STORE_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_AUTHD_STORE_H */
