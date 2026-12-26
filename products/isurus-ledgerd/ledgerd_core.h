#ifndef ISURUS_LEDGERD_CORE_H
#define ISURUS_LEDGERD_CORE_H

/*
 * products/isurus-ledgerd/ledgerd_core.h
 *
 * Turnkey Product 3: FinTech Double-Entry Ledger & Webhook Engine.
 * Strict ISO C99, header-only (all static inline), zero external deps, NO -lm.
 *
 * Composes benthica/isurus runtime headers:
 *   - runtime/isurus_ledger.h            (fixed-point money, double-entry ledger, trial balance)
 *   - runtime/isurus_dlock_lease.h       (distributed lock & monotonic fencing tokens)
 *   - runtime/isurus_saga_outbox.h       (transactional outbox & retry/lease relay)
 *   - runtime/isurus_webhook_sec.h       (Stripe-style HMAC-SHA256 & SSRF URL guard)
 *   - runtime/isurus_json_schema_patch.h (RFC 9457 Problem Details serialization)
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <pthread.h>
#endif

#include "isurus_ledger.h"
#include "isurus_dlock_lease.h"
#include "isurus_saga_outbox.h"
#include "isurus_webhook_sec.h"
#include "isurus_json_schema_patch.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants ─────────────────────────────────────────────────────────────── */

#define LEDGERD_MAX_URL_LEN          512U
#define LEDGERD_MAX_SECRET_LEN       128U
#define LEDGERD_MAX_ENDPOINT_ID_LEN   64U
#define LEDGERD_MAX_OWNER_LEN         64U
#define LEDGERD_MAX_SIG_HEADER_LEN   256U
#define LEDGERD_DEFAULT_LOCK_TTL_MS 5000LL
#define LEDGERD_DEFAULT_OUTBOX_CAP  1024U
#define LEDGERD_PROBLEM_BASE_URI    "https://isurus.dev/problems/ledgerd/"

/* ── Error Codes ───────────────────────────────────────────────────────────── */

typedef enum {
    LEDGERD_OK                     =   0,
    LEDGERD_ERR_INVALID_ARG        =  -1,
    LEDGERD_ERR_ACCOUNT_EXISTS     =  -2,
    LEDGERD_ERR_ACCOUNT_NOT_FOUND  =  -3,
    LEDGERD_ERR_UNBALANCED         =  -4,
    LEDGERD_ERR_OVERDRAFT          =  -5,
    LEDGERD_ERR_DUPLICATE_KEY      =  -6,
    LEDGERD_ERR_LOCK_HELD          =  -7,
    LEDGERD_ERR_STALE_FENCING      =  -8,
    LEDGERD_ERR_SSRF_BLOCKED       =  -9,
    LEDGERD_ERR_TRIAL_BALANCE      = -10,
    LEDGERD_ERR_OVERFLOW           = -11,
    LEDGERD_ERR_CURRENCY_MISMATCH  = -12,
    LEDGERD_ERR_SCALE_MISMATCH     = -13,
    LEDGERD_ERR_OUTBOX_FULL        = -14,
    LEDGERD_ERR_NOT_FOUND          = -15,
    LEDGERD_ERR_OOM                = -16,
    LEDGERD_ERR_INTERNAL           = -17
} ledgerd_err_t;

static inline int ledgerd_err_http_status(ledgerd_err_t err) {
    switch (err) {
        case LEDGERD_OK:                    return 200;
        case LEDGERD_ERR_DUPLICATE_KEY:     return 200;
        case LEDGERD_ERR_INVALID_ARG:       return 400;
        case LEDGERD_ERR_SSRF_BLOCKED:      return 400;
        case LEDGERD_ERR_ACCOUNT_NOT_FOUND: return 404;
        case LEDGERD_ERR_NOT_FOUND:         return 404;
        case LEDGERD_ERR_ACCOUNT_EXISTS:    return 409;
        case LEDGERD_ERR_LOCK_HELD:         return 409;
        case LEDGERD_ERR_STALE_FENCING:     return 409;
        case LEDGERD_ERR_UNBALANCED:        return 422;
        case LEDGERD_ERR_OVERDRAFT:         return 422;
        case LEDGERD_ERR_OVERFLOW:          return 422;
        case LEDGERD_ERR_CURRENCY_MISMATCH: return 422;
        case LEDGERD_ERR_SCALE_MISMATCH:    return 422;
        case LEDGERD_ERR_OUTBOX_FULL:       return 503;
        case LEDGERD_ERR_TRIAL_BALANCE:     return 500;
        case LEDGERD_ERR_OOM:               return 500;
        case LEDGERD_ERR_INTERNAL:
        default:                            return 500;
    }
}

static inline const char *ledgerd_err_slug(ledgerd_err_t err) {
    switch (err) {
        case LEDGERD_OK:                    return "ok";
        case LEDGERD_ERR_INVALID_ARG:       return "invalid-argument";
        case LEDGERD_ERR_ACCOUNT_EXISTS:    return "account-exists";
        case LEDGERD_ERR_ACCOUNT_NOT_FOUND: return "account-not-found";
        case LEDGERD_ERR_UNBALANCED:        return "unbalanced-entry";
        case LEDGERD_ERR_OVERDRAFT:         return "overdraft-denied";
        case LEDGERD_ERR_DUPLICATE_KEY:     return "idempotent-replay";
        case LEDGERD_ERR_LOCK_HELD:         return "lock-held";
        case LEDGERD_ERR_STALE_FENCING:     return "stale-fencing-token";
        case LEDGERD_ERR_SSRF_BLOCKED:      return "ssrf-url-blocked";
        case LEDGERD_ERR_TRIAL_BALANCE:     return "trial-balance-mismatch";
        case LEDGERD_ERR_OVERFLOW:          return "arithmetic-overflow";
        case LEDGERD_ERR_CURRENCY_MISMATCH: return "currency-mismatch";
        case LEDGERD_ERR_SCALE_MISMATCH:    return "scale-mismatch";
        case LEDGERD_ERR_OUTBOX_FULL:       return "outbox-full";
        case LEDGERD_ERR_NOT_FOUND:         return "not-found";
        case LEDGERD_ERR_OOM:               return "out-of-memory";
        case LEDGERD_ERR_INTERNAL:
        default:                            return "internal-error";
    }
}

static inline const char *ledgerd_err_title(ledgerd_err_t err) {
    switch (err) {
        case LEDGERD_OK:                    return "OK";
        case LEDGERD_ERR_INVALID_ARG:       return "Invalid Request Argument";
        case LEDGERD_ERR_ACCOUNT_EXISTS:    return "Account Already Exists";
        case LEDGERD_ERR_ACCOUNT_NOT_FOUND: return "Account Not Found";
        case LEDGERD_ERR_UNBALANCED:        return "Unbalanced Double-Entry Posting";
        case LEDGERD_ERR_OVERDRAFT:         return "Insufficient Funds (Overdraft Denied)";
        case LEDGERD_ERR_DUPLICATE_KEY:     return "Idempotent Replay";
        case LEDGERD_ERR_LOCK_HELD:         return "Account Lock Currently Held";
        case LEDGERD_ERR_STALE_FENCING:     return "Stale Fencing Token Rejected";
        case LEDGERD_ERR_SSRF_BLOCKED:      return "Webhook Destination Blocked by SSRF Policy";
        case LEDGERD_ERR_TRIAL_BALANCE:     return "Trial Balance Invariant Violation";
        case LEDGERD_ERR_OVERFLOW:          return "Integer Arithmetic Overflow";
        case LEDGERD_ERR_CURRENCY_MISMATCH: return "Currency Mismatch";
        case LEDGERD_ERR_SCALE_MISMATCH:    return "Currency Scale Mismatch";
        case LEDGERD_ERR_OUTBOX_FULL:       return "Transactional Outbox Capacity Reached";
        case LEDGERD_ERR_NOT_FOUND:         return "Resource Not Found";
        case LEDGERD_ERR_OOM:               return "Out of Memory";
        case LEDGERD_ERR_INTERNAL:
        default:                            return "Internal Ledger Error";
    }
}

static inline ledgerd_err_t ledgerd_map_ledger_err(isurus_ledger_err_t rc) {
    switch (rc) {
        case ISURUS_LEDGER_OK:                    return LEDGERD_OK;
        case ISURUS_LEDGER_ERR_INVALID_ARG:       return LEDGERD_ERR_INVALID_ARG;
        case ISURUS_LEDGER_ERR_INVALID_AMOUNT:    return LEDGERD_ERR_INVALID_ARG;
        case ISURUS_LEDGER_ERR_EMPTY_ENTRY:       return LEDGERD_ERR_INVALID_ARG;
        case ISURUS_LEDGER_ERR_PARSE:             return LEDGERD_ERR_INVALID_ARG;
        case ISURUS_LEDGER_ERR_BUF_TOO_SMALL:     return LEDGERD_ERR_INVALID_ARG;
        case ISURUS_LEDGER_ERR_ACCOUNT_EXISTS:    return LEDGERD_ERR_ACCOUNT_EXISTS;
        case ISURUS_LEDGER_ERR_ACCOUNT_NOT_FOUND: return LEDGERD_ERR_ACCOUNT_NOT_FOUND;
        case ISURUS_LEDGER_ERR_UNBALANCED:        return LEDGERD_ERR_UNBALANCED;
        case ISURUS_LEDGER_ERR_OVERDRAFT:         return LEDGERD_ERR_OVERDRAFT;
        case ISURUS_LEDGER_ERR_DUPLICATE_KEY:     return LEDGERD_ERR_DUPLICATE_KEY;
        case ISURUS_LEDGER_ERR_OVERFLOW:          return LEDGERD_ERR_OVERFLOW;
        case ISURUS_LEDGER_ERR_CURRENCY_MISMATCH: return LEDGERD_ERR_CURRENCY_MISMATCH;
        case ISURUS_LEDGER_ERR_SCALE_MISMATCH:    return LEDGERD_ERR_SCALE_MISMATCH;
        case ISURUS_LEDGER_ERR_TRIAL_BALANCE:     return LEDGERD_ERR_TRIAL_BALANCE;
        case ISURUS_LEDGER_ERR_OUT_OF_MEMORY:     return LEDGERD_ERR_OOM;
        default:                                  return LEDGERD_ERR_INTERNAL;
    }
}

static inline ledgerd_err_t ledgerd_map_wh_err(int rc) {
    switch (rc) {
        case ISURUS_WH_OK:                  return LEDGERD_OK;
        case ISURUS_WH_ERR_SSRF_SCHEME:
        case ISURUS_WH_ERR_SSRF_HOST:
        case ISURUS_WH_ERR_SSRF_BLOCKED_IP: return LEDGERD_ERR_SSRF_BLOCKED;
        default:                            return LEDGERD_ERR_INVALID_ARG;
    }
}

/* ── Small String / Time Helpers ───────────────────────────────────────────── */

static inline void ledgerd_copy_str(char *dst, size_t cap, const char *src) {
    size_t len;
    if (!dst || cap == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= cap) {
        len = cap - 1U;
    }
    if (len > 0U) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static inline int64_t ledgerd_now_unix_sec(void) {
    time_t t = time(NULL);
    return (t < 0) ? 0LL : (int64_t)t;
}

static inline int64_t ledgerd_now_unix_ms(void) {
#ifdef _WIN32
    return (int64_t)time(NULL) * 1000LL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return (int64_t)time(NULL) * 1000LL;
#endif
}

static inline size_t ledgerd_json_escape(const char *src, char *dst, size_t cap) {
    size_t pos = 0U;
    const unsigned char *p = (const unsigned char *)(src ? src : "");
    if (!dst || cap == 0U) {
        return 0U;
    }
    while (*p != '\0' && pos + 2U < cap) {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            if (pos + 3U >= cap) {
                break;
            }
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else if (c == '\n') {
            if (pos + 3U >= cap) {
                break;
            }
            dst[pos++] = '\\';
            dst[pos++] = 'n';
        } else if (c == '\r') {
            if (pos + 3U >= cap) {
                break;
            }
            dst[pos++] = '\\';
            dst[pos++] = 'r';
        } else if (c == '\t') {
            if (pos + 3U >= cap) {
                break;
            }
            dst[pos++] = '\\';
            dst[pos++] = 't';
        } else if (c >= 0x20U) {
            dst[pos++] = (char)c;
        }
    }
    dst[pos] = '\0';
    return pos;
}

/* ── RFC 9457 Problem Details Serializer ───────────────────────────────────── */

static inline int ledgerd_format_problem_json(
    ledgerd_err_t err,
    const char *detail,
    const char *instance,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    char type_uri[160];
    isurus_jsp_problem_t prob;
    isurus_jsp_status_t st;

    snprintf(type_uri, sizeof(type_uri), "%s%s", LEDGERD_PROBLEM_BASE_URI, ledgerd_err_slug(err));
    prob.type = type_uri;
    prob.title = ledgerd_err_title(err);
    prob.status = ledgerd_err_http_status(err);
    prob.detail = detail ? detail : ledgerd_err_title(err);
    prob.instance = instance;
    prob.validation = NULL;

    st = isurus_jsp_problem_serialize(&prob, out, out_cap, out_len);
    return (st == ISURUS_JSP_OK) ? 0 : -1;
}

/* ── Data Structures ───────────────────────────────────────────────────────── */

typedef struct {
    char account_id[ISURUS_LEDGER_MAX_ID_LEN];
    uint64_t last_fencing_token;
} ledgerd_acct_fence_t;

typedef struct {
    char id[LEDGERD_MAX_ENDPOINT_ID_LEN];
    char url[LEDGERD_MAX_URL_LEN];
    uint8_t secret[LEDGERD_MAX_SECRET_LEN];
    size_t secret_len;
    bool active;
} ledgerd_webhook_endpoint_t;

typedef struct {
    uint64_t event_id;
    char endpoint_id[LEDGERD_MAX_ENDPOINT_ID_LEN];
    char url[LEDGERD_MAX_URL_LEN];
    char topic[ISURUS_OUTBOX_MAX_TOPIC_LEN];
    char signature_header[LEDGERD_MAX_SIG_HEADER_LEN];
    int64_t timestamp_sec;
    char *payload;
    size_t payload_len;
    int http_status;
} ledgerd_delivered_webhook_t;

typedef struct {
    const char *idempotency_key;
    const char *memo;
    const char *owner_id;
    uint64_t incoming_fencing_token; /* 0 = auto acquire fresh lease; >0 = validate fencing token */
    const char *from_account_id;
    const char *to_account_id;
    const char *fee_account_id;      /* Optional; required if fee_bps > 0 */
    int64_t amount_minor;
    const char *currency;
    uint8_t scale;
    int64_t fee_bps;                 /* Basis points (1 bps = 0.01%), banker's rounding */
    int64_t timestamp_ms;
} ledgerd_transfer_req_t;

typedef struct {
    uint64_t entry_id;
    uint64_t outbox_event_id;
    uint64_t fencing_token;
    int64_t net_amount_minor;
    int64_t fee_amount_minor;
    bool idempotent_replay;
} ledgerd_transfer_res_t;

typedef struct {
    bool init_ok;
    int64_t lock_ttl_ms;
    isurus_wh_ssrf_config_t ssrf_cfg;

    isurus_ledger_t ledger;
    isurus_dlock_mgr_t dlock;
    isurus_outbox_t outbox;

    ledgerd_acct_fence_t *fences;
    size_t fence_count;
    size_t fence_cap;

    ledgerd_webhook_endpoint_t *endpoints;
    size_t endpoint_count;
    size_t endpoint_cap;

    ledgerd_delivered_webhook_t *deliveries;
    size_t delivery_count;
    size_t delivery_cap;

#ifndef _WIN32
    pthread_mutex_t mu;
#endif
} ledgerd_t;

/* ── Internal Locking & Storage Helpers ────────────────────────────────────── */

static inline void ledgerd__lock(ledgerd_t *svc) {
#ifndef _WIN32
    pthread_mutex_lock(&svc->mu);
#else
    (void)svc;
#endif
}

static inline void ledgerd__unlock(ledgerd_t *svc) {
#ifndef _WIN32
    pthread_mutex_unlock(&svc->mu);
#else
    (void)svc;
#endif
}

static inline ledgerd_acct_fence_t *ledgerd__get_or_add_fence_locked(
    ledgerd_t *svc,
    const char *account_id
) {
    size_t i;
    for (i = 0; i < svc->fence_count; i++) {
        if (strcmp(svc->fences[i].account_id, account_id) == 0) {
            return &svc->fences[i];
        }
    }
    if (svc->fence_count >= svc->fence_cap) {
        size_t new_cap = (svc->fence_cap == 0U) ? 16U : (svc->fence_cap * 2U);
        ledgerd_acct_fence_t *grown = (ledgerd_acct_fence_t *)realloc(
            svc->fences, new_cap * sizeof(*grown)
        );
        if (!grown) {
            return NULL;
        }
        svc->fences = grown;
        svc->fence_cap = new_cap;
    }
    {
        ledgerd_acct_fence_t *f = &svc->fences[svc->fence_count++];
        memset(f, 0, sizeof(*f));
        ledgerd_copy_str(f->account_id, sizeof(f->account_id), account_id);
        f->last_fencing_token = 0ULL;
        return f;
    }
}

static inline bool ledgerd__record_delivery_locked(
    ledgerd_t *svc,
    uint64_t event_id,
    const ledgerd_webhook_endpoint_t *ep,
    const char *topic,
    const char *sig_header,
    int64_t ts_sec,
    const char *payload,
    size_t payload_len,
    int http_status
) {
    ledgerd_delivered_webhook_t *rec;
    char *copy;
    if (svc->delivery_count >= svc->delivery_cap) {
        size_t new_cap = (svc->delivery_cap == 0U) ? 16U : (svc->delivery_cap * 2U);
        ledgerd_delivered_webhook_t *grown = (ledgerd_delivered_webhook_t *)realloc(
            svc->deliveries, new_cap * sizeof(*grown)
        );
        if (!grown) {
            return false;
        }
        svc->deliveries = grown;
        svc->delivery_cap = new_cap;
    }
    copy = (char *)malloc(payload_len + 1U);
    if (!copy) {
        return false;
    }
    if (payload_len > 0U) {
        memcpy(copy, payload, payload_len);
    }
    copy[payload_len] = '\0';

    rec = &svc->deliveries[svc->delivery_count++];
    memset(rec, 0, sizeof(*rec));
    rec->event_id = event_id;
    ledgerd_copy_str(rec->endpoint_id, sizeof(rec->endpoint_id), ep->id);
    ledgerd_copy_str(rec->url, sizeof(rec->url), ep->url);
    ledgerd_copy_str(rec->topic, sizeof(rec->topic), topic);
    ledgerd_copy_str(rec->signature_header, sizeof(rec->signature_header), sig_header);
    rec->timestamp_sec = ts_sec;
    rec->payload = copy;
    rec->payload_len = payload_len;
    rec->http_status = http_status;
    return true;
}

static inline void ledgerd__sort_unique_ids(const char **ids, size_t *count) {
    size_t i;
    size_t j;
    size_t n = *count;
    for (i = 0; i < n; i++) {
        for (j = i + 1U; j < n; j++) {
            if (strcmp(ids[i], ids[j]) > 0) {
                const char *tmp = ids[i];
                ids[i] = ids[j];
                ids[j] = tmp;
            }
        }
    }
    if (n > 1U) {
        size_t w = 1U;
        for (i = 1U; i < n; i++) {
            if (strcmp(ids[i], ids[w - 1U]) != 0) {
                ids[w++] = ids[i];
            }
        }
        *count = w;
    }
}

/* ── Lifecycle ─────────────────────────────────────────────────────────────── */

static inline ledgerd_err_t ledgerd_init(ledgerd_t *svc, size_t outbox_cap) {
    isurus_outbox_config_t ob_cfg;
    isurus_dlock_config_t dl_cfg;
    if (!svc) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    memset(svc, 0, sizeof(*svc));
    svc->lock_ttl_ms = LEDGERD_DEFAULT_LOCK_TTL_MS;
    svc->ssrf_cfg = isurus_wh_ssrf_default_config();

    isurus_ledger_init(&svc->ledger);

    dl_cfg = isurus_dlock_default_config();
    if (isurus_dlock_mgr_init(&svc->dlock, &dl_cfg) != ISURUS_DLOCK_OK) {
        isurus_ledger_free(&svc->ledger);
        return LEDGERD_ERR_INTERNAL;
    }

    ob_cfg = isurus_outbox_default_config(outbox_cap > 0U ? outbox_cap : LEDGERD_DEFAULT_OUTBOX_CAP);
    if (isurus_outbox_init(&svc->outbox, &ob_cfg) != ISURUS_OUTBOX_OK) {
        isurus_dlock_mgr_destroy(&svc->dlock);
        isurus_ledger_free(&svc->ledger);
        return LEDGERD_ERR_OOM;
    }

#ifndef _WIN32
    if (pthread_mutex_init(&svc->mu, NULL) != 0) {
        isurus_outbox_destroy(&svc->outbox);
        isurus_dlock_mgr_destroy(&svc->dlock);
        isurus_ledger_free(&svc->ledger);
        return LEDGERD_ERR_INTERNAL;
    }
#endif
    svc->init_ok = true;
    return LEDGERD_OK;
}

static inline void ledgerd_destroy(ledgerd_t *svc) {
    size_t i;
    if (!svc || !svc->init_ok) {
        return;
    }
    for (i = 0; i < svc->endpoint_count; i++) {
        isurus_wh_zeroize(svc->endpoints[i].secret, sizeof(svc->endpoints[i].secret));
    }
    free(svc->endpoints);
    svc->endpoints = NULL;

    for (i = 0; i < svc->delivery_count; i++) {
        free(svc->deliveries[i].payload);
        svc->deliveries[i].payload = NULL;
    }
    free(svc->deliveries);
    svc->deliveries = NULL;

    free(svc->fences);
    svc->fences = NULL;

    isurus_outbox_destroy(&svc->outbox);
    isurus_dlock_mgr_destroy(&svc->dlock);
    isurus_ledger_free(&svc->ledger);

#ifndef _WIN32
    pthread_mutex_destroy(&svc->mu);
#endif
    svc->init_ok = false;
}

/* ── Account Management ────────────────────────────────────────────────────── */

static inline ledgerd_err_t ledgerd_create_account(
    ledgerd_t *svc,
    const char *account_id,
    const char *name,
    isurus_ledger_account_type_t type,
    const char *currency,
    uint8_t scale,
    bool allow_overdraft
) {
    isurus_ledger_err_t rc;
    if (!svc || !svc->init_ok) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    ledgerd__lock(svc);
    rc = isurus_ledger_create_account(
        &svc->ledger, account_id, name, type, currency, scale, allow_overdraft
    );
    if (rc == ISURUS_LEDGER_OK) {
        if (!ledgerd__get_or_add_fence_locked(svc, account_id)) {
            ledgerd__unlock(svc);
            return LEDGERD_ERR_OOM;
        }
    }
    ledgerd__unlock(svc);
    return ledgerd_map_ledger_err(rc);
}

static inline ledgerd_err_t ledgerd_get_balance(
    ledgerd_t *svc,
    const char *account_id,
    isurus_money_t *out
) {
    isurus_ledger_err_t rc;
    if (!svc || !svc->init_ok || !out) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    ledgerd__lock(svc);
    rc = isurus_ledger_get_balance(&svc->ledger, account_id, out);
    ledgerd__unlock(svc);
    return ledgerd_map_ledger_err(rc);
}

/* ── Distributed Lock & Fencing Token Controls ─────────────────────────────── */

static inline ledgerd_err_t ledgerd_acquire_account_lease(
    ledgerd_t *svc,
    const char *account_id,
    const char *owner_id,
    int64_t ttl_ms,
    int64_t now_ms,
    isurus_dlock_lease_t *out_lease
) {
    char key[ISURUS_DLOCK_MAX_KEY_LEN];
    isurus_dlock_status_t st;
    if (!svc || !svc->init_ok || !account_id || !owner_id) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    snprintf(key, sizeof(key), "acct:%s", account_id);
    st = isurus_dlock_try_acquire(
        &svc->dlock, key, owner_id,
        ttl_ms > 0 ? ttl_ms : svc->lock_ttl_ms,
        now_ms,
        out_lease
    );
    if (st == ISURUS_DLOCK_OK) {
        return LEDGERD_OK;
    }
    if (st == ISURUS_DLOCK_HELD) {
        return LEDGERD_ERR_LOCK_HELD;
    }
    return LEDGERD_ERR_INVALID_ARG;
}

static inline ledgerd_err_t ledgerd_release_account_lease(
    ledgerd_t *svc,
    const char *account_id,
    const char *owner_id,
    uint64_t fencing_token,
    int64_t now_ms
) {
    char key[ISURUS_DLOCK_MAX_KEY_LEN];
    isurus_dlock_status_t st;
    if (!svc || !svc->init_ok || !account_id || !owner_id) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    snprintf(key, sizeof(key), "acct:%s", account_id);
    st = isurus_dlock_release(&svc->dlock, key, owner_id, fencing_token, now_ms);
    if (st == ISURUS_DLOCK_OK) {
        return LEDGERD_OK;
    }
    if (st == ISURUS_DLOCK_STALE_TOKEN || st == ISURUS_DLOCK_OWNER_MISMATCH) {
        return LEDGERD_ERR_STALE_FENCING;
    }
    return LEDGERD_ERR_NOT_FOUND;
}

/* ── Fee Split Helper (Banker's Rounding via isurus_ledger_money_mul_bps) ─── */

static inline ledgerd_err_t ledgerd_compute_fee_split(
    int64_t amount_minor,
    const char *currency,
    uint8_t scale,
    int64_t fee_bps,
    int64_t *out_fee_minor,
    int64_t *out_net_minor
) {
    isurus_money_t gross;
    isurus_money_t fee;
    isurus_money_t net;
    isurus_ledger_err_t rc;

    if (!out_fee_minor || !out_net_minor || amount_minor <= 0 || fee_bps < 0 || fee_bps > 10000) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    rc = isurus_ledger_money_make(amount_minor, currency, scale, &gross);
    if (rc != ISURUS_LEDGER_OK) {
        return ledgerd_map_ledger_err(rc);
    }
    if (fee_bps == 0) {
        *out_fee_minor = 0;
        *out_net_minor = amount_minor;
        return LEDGERD_OK;
    }
    rc = isurus_ledger_money_mul_bps(gross, fee_bps, &fee);
    if (rc != ISURUS_LEDGER_OK) {
        return ledgerd_map_ledger_err(rc);
    }
    rc = isurus_ledger_money_sub(gross, fee, &net);
    if (rc != ISURUS_LEDGER_OK) {
        return ledgerd_map_ledger_err(rc);
    }
    *out_fee_minor = fee.amount_minor;
    *out_net_minor = net.amount_minor;
    return LEDGERD_OK;
}

/* ── Transactional Double-Entry Transfer with Lock + Fencing + Outbox ─────── */

static inline ledgerd_err_t ledgerd_post_entry(
    ledgerd_t *svc,
    const char *idempotency_key,
    const char *memo,
    const char *owner_id,
    uint64_t incoming_fencing_token,
    int64_t timestamp_ms,
    const isurus_ledger_leg_input_t *legs,
    size_t leg_count,
    uint64_t *out_entry_id,
    uint64_t *out_outbox_event_id,
    uint64_t *out_fencing_token,
    bool *out_idempotent_replay
) {
    const char *acct_ids[ISURUS_LEDGER_MAX_ENTRY_LEGS];
    size_t unique_count = 0U;
    isurus_dlock_lease_t leases[ISURUS_LEDGER_MAX_ENTRY_LEGS];
    size_t acquired = 0U;
    bool auto_lock = (incoming_fencing_token == 0ULL);
    uint64_t max_token = incoming_fencing_token;
    int64_t now_ms;
    const char *effective_owner = (owner_id && owner_id[0] != '\0') ? owner_id : "ledgerd-core";
    isurus_ledger_err_t lrc;
    uint64_t entry_id = 0ULL;
    uint64_t ev_id = 0ULL;
    size_t i;
    ledgerd_err_t ret = LEDGERD_OK;

    if (out_idempotent_replay) {
        *out_idempotent_replay = false;
    }
    if (!svc || !svc->init_ok || !legs || leg_count < 2U ||
        leg_count > ISURUS_LEDGER_MAX_ENTRY_LEGS ||
        !idempotency_key || idempotency_key[0] == '\0') {
        return LEDGERD_ERR_INVALID_ARG;
    }

    now_ms = (timestamp_ms > 0) ? timestamp_ms : isurus_dlock_mono_ms();

    /* Collect and canonically sort unique account IDs for deadlock-free locking. */
    for (i = 0; i < leg_count; i++) {
        if (!legs[i].account_id || legs[i].account_id[0] == '\0') {
            return LEDGERD_ERR_INVALID_ARG;
        }
        acct_ids[unique_count++] = legs[i].account_id;
    }
    ledgerd__sort_unique_ids(acct_ids, &unique_count);

    if (auto_lock) {
        for (i = 0; i < unique_count; i++) {
            char key[ISURUS_DLOCK_MAX_KEY_LEN];
            isurus_dlock_status_t st;
            snprintf(key, sizeof(key), "acct:%s", acct_ids[i]);
            st = isurus_dlock_try_acquire(
                &svc->dlock, key, effective_owner, svc->lock_ttl_ms, now_ms, &leases[i]
            );
            if (st != ISURUS_DLOCK_OK) {
                ret = (st == ISURUS_DLOCK_HELD) ? LEDGERD_ERR_LOCK_HELD : LEDGERD_ERR_INVALID_ARG;
                goto release_locks;
            }
            acquired++;
            if (leases[i].fencing_token > max_token) {
                max_token = leases[i].fencing_token;
            }
        }
    }

    ledgerd__lock(svc);

    /* Storage-side monotonic fencing guard prevents split-brain double-spend. */
    for (i = 0; i < unique_count; i++) {
        ledgerd_acct_fence_t *fence = ledgerd__get_or_add_fence_locked(svc, acct_ids[i]);
        uint64_t tok = auto_lock ? leases[i].fencing_token : incoming_fencing_token;
        if (!fence) {
            ret = LEDGERD_ERR_OOM;
            ledgerd__unlock(svc);
            goto release_locks;
        }
        if (isurus_fencing_guard_apply(&fence->last_fencing_token, tok) != ISURUS_DLOCK_OK) {
            ret = LEDGERD_ERR_STALE_FENCING;
            ledgerd__unlock(svc);
            goto release_locks;
        }
    }

    lrc = isurus_ledger_post_entry(
        &svc->ledger,
        idempotency_key,
        memo ? memo : "",
        (timestamp_ms > 0) ? timestamp_ms : ledgerd_now_unix_ms(),
        legs,
        leg_count,
        &entry_id
    );

    if (lrc == ISURUS_LEDGER_ERR_DUPLICATE_KEY) {
        if (out_entry_id) {
            *out_entry_id = entry_id;
        }
        if (out_fencing_token) {
            *out_fencing_token = max_token;
        }
        if (out_idempotent_replay) {
            *out_idempotent_replay = true;
        }
        ledgerd__unlock(svc);
        ret = LEDGERD_ERR_DUPLICATE_KEY;
        goto release_locks;
    }

    if (lrc != ISURUS_LEDGER_OK) {
        ret = ledgerd_map_ledger_err(lrc);
        ledgerd__unlock(svc);
        goto release_locks;
    }

    /* Emit transactional outbox event for the committed journal entry. */
    {
        char payload[1024];
        char esc_idem[192];
        char esc_memo[256];
        int plen;
        isurus_outbox_err_t orc;
        ledgerd_json_escape(idempotency_key, esc_idem, sizeof(esc_idem));
        ledgerd_json_escape(memo ? memo : "", esc_memo, sizeof(esc_memo));
        plen = snprintf(
            payload, sizeof(payload),
            "{\"event\":\"ledger.entry.posted\",\"entry_id\":%llu,"
            "\"idempotency_key\":\"%s\",\"memo\":\"%s\","
            "\"fencing_token\":%llu,\"leg_count\":%zu,\"currency\":\"%.3s\","
            "\"amount_minor\":%lld}",
            (unsigned long long)entry_id,
            esc_idem,
            esc_memo,
            (unsigned long long)max_token,
            leg_count,
            legs[0].amount.currency,
            (long long)legs[0].amount.amount_minor
        );
        if (plen < 0 || (size_t)plen >= sizeof(payload)) {
            plen = (int)(sizeof(payload) - 1U);
        }
        orc = isurus_outbox_append_event(
            &svc->outbox,
            idempotency_key,
            "ledger.entry.posted",
            payload,
            (size_t)plen,
            (timestamp_ms > 0) ? timestamp_ms : ledgerd_now_unix_ms(),
            &ev_id
        );
        if (orc == ISURUS_OUTBOX_ERR_FULL) {
            ret = LEDGERD_ERR_OUTBOX_FULL;
            ledgerd__unlock(svc);
            goto release_locks;
        }
    }

    ledgerd__unlock(svc);

    if (out_entry_id) {
        *out_entry_id = entry_id;
    }
    if (out_outbox_event_id) {
        *out_outbox_event_id = ev_id;
    }
    if (out_fencing_token) {
        *out_fencing_token = max_token;
    }

release_locks:
    if (auto_lock) {
        while (acquired > 0U) {
            char key[ISURUS_DLOCK_MAX_KEY_LEN];
            acquired--;
            snprintf(key, sizeof(key), "acct:%s", acct_ids[acquired]);
            (void)isurus_dlock_release(
                &svc->dlock, key, effective_owner, leases[acquired].fencing_token, now_ms
            );
        }
    }
    return ret;
}

static inline ledgerd_err_t ledgerd_transfer(
    ledgerd_t *svc,
    const ledgerd_transfer_req_t *req,
    ledgerd_transfer_res_t *out
) {
    int64_t fee_minor = 0;
    int64_t net_minor = 0;
    isurus_ledger_leg_input_t legs[3];
    size_t leg_count = 0U;
    isurus_money_t gross_m;
    isurus_money_t net_m;
    isurus_money_t fee_m;
    ledgerd_err_t err;

    if (!svc || !req || !out || !req->from_account_id || !req->to_account_id ||
        !req->currency || req->amount_minor <= 0) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    err = ledgerd_compute_fee_split(
        req->amount_minor, req->currency, req->scale, req->fee_bps, &fee_minor, &net_minor
    );
    if (err != LEDGERD_OK) {
        return err;
    }
    if (fee_minor > 0 && (!req->fee_account_id || req->fee_account_id[0] == '\0')) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    if (isurus_ledger_money_make(req->amount_minor, req->currency, req->scale, &gross_m) != ISURUS_LEDGER_OK ||
        isurus_ledger_money_make(net_minor, req->currency, req->scale, &net_m) != ISURUS_LEDGER_OK ||
        isurus_ledger_money_make(fee_minor, req->currency, req->scale, &fee_m) != ISURUS_LEDGER_OK) {
        return LEDGERD_ERR_INVALID_ARG;
    }

    /* Double-entry transfer:
     *   - For ASSET-to-ASSET transfer: CREDIT source (decreases), DEBIT dest (increases),
     *     and if fee > 0, CREDIT fee REVENUE account (increases).
     *   - Wait: sum(debits) must equal sum(credits)!
     *     Standard fee-deducted payout where recipient gets net and platform earns fee:
     *       DEBIT  to_account   net_minor
     *       DEBIT  fee_account  fee_minor  (if EXPENSE) OR
     *     Actually for a platform fee where sender pays gross, receiver gets net, platform gets fee:
     *       CREDIT from_account (ASSET)   net_minor + fee_minor  (= gross)
     *       DEBIT  to_account   (ASSET)   net_minor
     *       DEBIT  fee_account  (ASSET)   fee_minor  (platform cash/fee asset account)
     *     So SUM(DEBIT) == net + fee == gross == SUM(CREDIT)!
     *     Works cleanly with Assets + Expenses == Liabilities + Equity + Revenue.
     */
    legs[leg_count].account_id = req->from_account_id;
    legs[leg_count].side = ISURUS_LEDGER_CREDIT;
    legs[leg_count].amount = gross_m;
    leg_count++;

    if (net_minor > 0) {
        legs[leg_count].account_id = req->to_account_id;
        legs[leg_count].side = ISURUS_LEDGER_DEBIT;
        legs[leg_count].amount = net_m;
        leg_count++;
    }

    if (fee_minor > 0) {
        legs[leg_count].account_id = req->fee_account_id;
        legs[leg_count].side = ISURUS_LEDGER_DEBIT;
        legs[leg_count].amount = fee_m;
        leg_count++;
    }

    out->net_amount_minor = net_minor;
    out->fee_amount_minor = fee_minor;

    return ledgerd_post_entry(
        svc,
        req->idempotency_key,
        req->memo,
        req->owner_id,
        req->incoming_fencing_token,
        req->timestamp_ms,
        legs,
        leg_count,
        &out->entry_id,
        &out->outbox_event_id,
        &out->fencing_token,
        &out->idempotent_replay
    );
}

/* ── Webhook Registration, SSRF Guard & Stripe-Style HMAC-SHA256 Relay ─────── */

static inline ledgerd_err_t ledgerd_register_webhook(
    ledgerd_t *svc,
    const char *endpoint_id,
    const char *url,
    const char *secret,
    size_t secret_len
) {
    int wh_rc;
    ledgerd_webhook_endpoint_t *ep;
    if (!svc || !svc->init_ok || !endpoint_id || endpoint_id[0] == '\0' ||
        !url || url[0] == '\0' || !secret || secret_len == 0U ||
        secret_len > LEDGERD_MAX_SECRET_LEN) {
        return LEDGERD_ERR_INVALID_ARG;
    }

    /* Strict SSRF validation: blocks private RFC1918, loopback, link-local,
     * cloud metadata 169.254.169.254, IPv6 ULA/loopback, and non-HTTPS URLs. */
    wh_rc = isurus_wh_validate_url(url, &svc->ssrf_cfg);
    if (wh_rc != ISURUS_WH_OK) {
        return ledgerd_map_wh_err(wh_rc);
    }

    ledgerd__lock(svc);
    if (svc->endpoint_count >= svc->endpoint_cap) {
        size_t new_cap = (svc->endpoint_cap == 0U) ? 8U : (svc->endpoint_cap * 2U);
        ledgerd_webhook_endpoint_t *grown = (ledgerd_webhook_endpoint_t *)realloc(
            svc->endpoints, new_cap * sizeof(*grown)
        );
        if (!grown) {
            ledgerd__unlock(svc);
            return LEDGERD_ERR_OOM;
        }
        svc->endpoints = grown;
        svc->endpoint_cap = new_cap;
    }
    ep = &svc->endpoints[svc->endpoint_count++];
    memset(ep, 0, sizeof(*ep));
    ledgerd_copy_str(ep->id, sizeof(ep->id), endpoint_id);
    ledgerd_copy_str(ep->url, sizeof(ep->url), url);
    memcpy(ep->secret, secret, secret_len);
    ep->secret_len = secret_len;
    ep->active = true;
    ledgerd__unlock(svc);
    return LEDGERD_OK;
}

static inline int ledgerd_verify_webhook_sig(
    const char *sig_header,
    const uint8_t *secret,
    size_t secret_len,
    const uint8_t *payload,
    size_t payload_len,
    int64_t now_ts,
    int64_t tolerance_sec,
    int64_t *out_ts
) {
    return isurus_wh_stripe_verify(
        sig_header, secret, secret_len, payload, payload_len, now_ts, tolerance_sec, out_ts
    );
}

/*
 * Claims pending outbox events, re-validates every active webhook endpoint URL
 * against SSRF policy, signs each payload using Stripe-style HMAC-SHA256
 * (`t=<unix_ts>,v1=<hex>`), records signed deliveries, and marks outbox events
 * PUBLISHED. Returns number of outbox events processed.
 */
static inline size_t ledgerd_relay_outbox(
    ledgerd_t *svc,
    int64_t now_ms,
    int64_t sign_timestamp_sec,
    size_t max_events,
    size_t *out_deliveries
) {
    size_t processed = 0U;
    size_t delivered = 0U;
    if (!svc || !svc->init_ok) {
        return 0U;
    }
    if (max_events == 0U) {
        max_events = 64U;
    }
    if (sign_timestamp_sec <= 0) {
        sign_timestamp_sec = ledgerd_now_unix_sec();
    }

    ledgerd__lock(svc);
    while (processed < max_events) {
        isurus_outbox_claim_t claim;
        isurus_outbox_err_t orc = isurus_outbox_claim_next(
            &svc->outbox, now_ms, svc->lock_ttl_ms, &claim
        );
        if (orc != ISURUS_OUTBOX_OK) {
            break;
        }
        {
            size_t i;
            bool any_failed = false;
            for (i = 0; i < svc->endpoint_count; i++) {
                const ledgerd_webhook_endpoint_t *ep = &svc->endpoints[i];
                char sig[LEDGERD_MAX_SIG_HEADER_LEN];
                if (!ep->active) {
                    continue;
                }
                if (isurus_wh_validate_url(ep->url, &svc->ssrf_cfg) != ISURUS_WH_OK) {
                    any_failed = true;
                    continue;
                }
                if (isurus_wh_stripe_sign(
                        ep->secret,
                        ep->secret_len,
                        sign_timestamp_sec,
                        (const uint8_t *)claim.payload,
                        claim.payload_len,
                        sig,
                        sizeof(sig)) != ISURUS_WH_OK) {
                    any_failed = true;
                    continue;
                }
                if (ledgerd__record_delivery_locked(
                        svc, claim.id, ep, claim.topic, sig, sign_timestamp_sec,
                        claim.payload, claim.payload_len, 200)) {
                    delivered++;
                } else {
                    any_failed = true;
                }
            }
            if (any_failed) {
                (void)isurus_outbox_mark_failed(
                    &svc->outbox, claim.id, claim.lease_token, now_ms, "webhook signing/ssrf error"
                );
            } else {
                (void)isurus_outbox_mark_published(&svc->outbox, claim.id, claim.lease_token);
            }
        }
        processed++;
    }
    ledgerd__unlock(svc);

    if (out_deliveries) {
        *out_deliveries = delivered;
    }
    return processed;
}

/* ── Trial Balance Audit Report ────────────────────────────────────────────── */

static inline ledgerd_err_t ledgerd_audit_trial_balance(
    ledgerd_t *svc,
    const char *currency,
    isurus_ledger_trial_balance_t *out_tb,
    char *json_out,
    size_t json_cap
) {
    isurus_ledger_err_t global_rc;
    isurus_ledger_err_t ccy_rc;
    isurus_ledger_trial_balance_t tb;
    size_t ob_pending = 0U;
    size_t ob_published = 0U;
    size_t ob_dlq = 0U;
    int64_t lhs;
    int64_t rhs;

    if (!svc || !svc->init_ok || !currency) {
        return LEDGERD_ERR_INVALID_ARG;
    }

    ledgerd__lock(svc);
    global_rc = isurus_ledger_verify_trial_balance(&svc->ledger);
    ccy_rc = isurus_ledger_trial_balance_for_currency(&svc->ledger, currency, &tb);
    ob_pending = isurus_outbox_count_by_state(&svc->outbox, ISURUS_OUTBOX_STATE_PENDING);
    ob_published = isurus_outbox_count_by_state(&svc->outbox, ISURUS_OUTBOX_STATE_PUBLISHED);
    ob_dlq = isurus_outbox_count_by_state(&svc->outbox, ISURUS_OUTBOX_STATE_DEAD_LETTER);
    ledgerd__unlock(svc);

    if (out_tb) {
        *out_tb = tb;
    }

    lhs = tb.assets + tb.expenses;
    rhs = tb.liabilities + tb.equity + tb.revenue;

    if (json_out && json_cap > 0U) {
        snprintf(
            json_out, json_cap,
            "{\"currency\":\"%.3s\",\"scale\":%u,"
            "\"assets\":%lld,\"expenses\":%lld,"
            "\"liabilities\":%lld,\"equity\":%lld,\"revenue\":%lld,"
            "\"lhs_assets_plus_expenses\":%lld,"
            "\"rhs_liabilities_plus_equity_plus_revenue\":%lld,"
            "\"balanced\":%s,"
            "\"equation\":\"Assets + Expenses == Liabilities + Equity + Revenue\","
            "\"outbox\":{\"pending\":%zu,\"published\":%zu,\"dead_letter\":%zu}}",
            tb.currency, (unsigned)tb.scale,
            (long long)tb.assets, (long long)tb.expenses,
            (long long)tb.liabilities, (long long)tb.equity, (long long)tb.revenue,
            (long long)lhs, (long long)rhs,
            (global_rc == ISURUS_LEDGER_OK && ccy_rc == ISURUS_LEDGER_OK && tb.balanced) ? "true" : "false",
            ob_pending, ob_published, ob_dlq
        );
    }

    if (global_rc != ISURUS_LEDGER_OK) {
        return ledgerd_map_ledger_err(global_rc);
    }
    return ledgerd_map_ledger_err(ccy_rc);
}

/* ── Lightweight JSON Field Extraction & In-Process HTTP Router ────────────── */

static inline bool ledgerd__json_get_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    const char *p;
    size_t pos = 0U;
    if (!json || !key || !out || cap == 0U) {
        return false;
    }
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return false;
    p++;
    while (*p != '\0' && *p != '"' && pos + 1U < cap) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
        }
        out[pos++] = *p++;
    }
    out[pos] = '\0';
    return true;
}

static inline bool ledgerd__json_get_i64(const char *json, const char *key, int64_t *out) {
    char pat[96];
    const char *p;
    char *endptr = NULL;
    long long val;
    if (!json || !key || !out) {
        return false;
    }
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    val = strtoll(p, &endptr, 10);
    if (endptr == p) {
        return false;
    }
    *out = (int64_t)val;
    return true;
}

static inline bool ledgerd__json_get_bool(const char *json, const char *key, bool *out) {
    char pat[96];
    const char *p;
    if (!json || !key || !out) {
        return false;
    }
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (strncmp(p, "true", 4U) == 0) {
        *out = true;
        return true;
    }
    if (strncmp(p, "false", 5U) == 0) {
        *out = false;
        return true;
    }
    return false;
}

static inline bool ledgerd__parse_acct_type(const char *s, isurus_ledger_account_type_t *out) {
    if (!s || !out) return false;
    if (strcmp(s, "ASSET") == 0)     { *out = ISURUS_LEDGER_ASSET; return true; }
    if (strcmp(s, "LIABILITY") == 0) { *out = ISURUS_LEDGER_LIABILITY; return true; }
    if (strcmp(s, "EQUITY") == 0)    { *out = ISURUS_LEDGER_EQUITY; return true; }
    if (strcmp(s, "REVENUE") == 0)   { *out = ISURUS_LEDGER_REVENUE; return true; }
    if (strcmp(s, "EXPENSE") == 0)   { *out = ISURUS_LEDGER_EXPENSE; return true; }
    return false;
}

static inline int ledgerd_handle_http_request(
    ledgerd_t *svc,
    const char *method,
    const char *path,
    const char *body,
    int *out_status,
    const char **out_content_type,
    char *out_body,
    size_t out_body_cap
) {
    if (!svc || !method || !path || !out_status || !out_content_type || !out_body || out_body_cap == 0U) {
        return -1;
    }
    *out_content_type = "application/json";
    out_body[0] = '\0';

    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        *out_status = 200;
        snprintf(out_body, out_body_cap, "{\"status\":\"ok\",\"service\":\"isurus-ledgerd\"}");
        return 0;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/accounts") == 0) {
        char id[ISURUS_LEDGER_MAX_ID_LEN] = {0};
        char name[ISURUS_LEDGER_MAX_NAME_LEN] = {0};
        char type_s[24] = "ASSET";
        char ccy[8] = "USD";
        int64_t scale = 2;
        bool allow_od = false;
        isurus_ledger_account_type_t acct_type = ISURUS_LEDGER_ASSET;
        ledgerd_err_t err;

        if (!ledgerd__json_get_str(body, "id", id, sizeof(id)) ||
            (ledgerd__json_get_str(body, "type", type_s, sizeof(type_s)) &&
             !ledgerd__parse_acct_type(type_s, &acct_type))) {
            *out_status = 400;
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(
                LEDGERD_ERR_INVALID_ARG, "Missing or invalid account id/type", path,
                out_body, out_body_cap, NULL
            );
            return 0;
        }
        (void)ledgerd__json_get_str(body, "name", name, sizeof(name));
        (void)ledgerd__json_get_str(body, "currency", ccy, sizeof(ccy));
        (void)ledgerd__json_get_i64(body, "scale", &scale);
        (void)ledgerd__json_get_bool(body, "allow_overdraft", &allow_od);

        err = ledgerd_create_account(
            svc, id, name[0] ? name : id, acct_type, ccy, (uint8_t)scale, allow_od
        );
        if (err != LEDGERD_OK) {
            *out_status = ledgerd_err_http_status(err);
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(err, NULL, path, out_body, out_body_cap, NULL);
            return 0;
        }
        *out_status = 201;
        snprintf(out_body, out_body_cap,
            "{\"id\":\"%s\",\"type\":\"%s\",\"currency\":\"%.3s\",\"scale\":%lld,\"balance_minor\":0}",
            id, isurus_ledger_account_type_str(acct_type), ccy, (long long)scale
        );
        return 0;
    }

    if (strcmp(method, "GET") == 0 && strncmp(path, "/v1/accounts/", 13U) == 0) {
        const char *acct_id = path + 13U;
        isurus_money_t bal;
        ledgerd_err_t err = ledgerd_get_balance(svc, acct_id, &bal);
        if (err != LEDGERD_OK) {
            *out_status = ledgerd_err_http_status(err);
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(err, "Account does not exist", path, out_body, out_body_cap, NULL);
            return 0;
        }
        *out_status = 200;
        snprintf(out_body, out_body_cap,
            "{\"id\":\"%s\",\"currency\":\"%.3s\",\"scale\":%u,\"balance_minor\":%lld}",
            acct_id, bal.currency, (unsigned)bal.scale, (long long)bal.amount_minor
        );
        return 0;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/transfers") == 0) {
        char idem[ISURUS_LEDGER_MAX_IDEM_LEN] = {0};
        char memo[ISURUS_LEDGER_MAX_MEMO_LEN] = {0};
        char owner[LEDGERD_MAX_OWNER_LEN] = "http-client";
        char from_id[ISURUS_LEDGER_MAX_ID_LEN] = {0};
        char to_id[ISURUS_LEDGER_MAX_ID_LEN] = {0};
        char fee_id[ISURUS_LEDGER_MAX_ID_LEN] = {0};
        char ccy[8] = "USD";
        int64_t amount = 0;
        int64_t fee_bps = 0;
        int64_t scale = 2;
        int64_t fence_tok = 0;
        ledgerd_transfer_req_t req;
        ledgerd_transfer_res_t res;
        ledgerd_err_t err;

        if (!ledgerd__json_get_str(body, "idempotency_key", idem, sizeof(idem)) ||
            !ledgerd__json_get_str(body, "from_account_id", from_id, sizeof(from_id)) ||
            !ledgerd__json_get_str(body, "to_account_id", to_id, sizeof(to_id)) ||
            !ledgerd__json_get_i64(body, "amount_minor", &amount)) {
            *out_status = 400;
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(
                LEDGERD_ERR_INVALID_ARG,
                "Required fields: idempotency_key, from_account_id, to_account_id, amount_minor",
                path, out_body, out_body_cap, NULL
            );
            return 0;
        }
        (void)ledgerd__json_get_str(body, "memo", memo, sizeof(memo));
        (void)ledgerd__json_get_str(body, "owner_id", owner, sizeof(owner));
        (void)ledgerd__json_get_str(body, "fee_account_id", fee_id, sizeof(fee_id));
        (void)ledgerd__json_get_str(body, "currency", ccy, sizeof(ccy));
        (void)ledgerd__json_get_i64(body, "fee_bps", &fee_bps);
        (void)ledgerd__json_get_i64(body, "scale", &scale);
        (void)ledgerd__json_get_i64(body, "fencing_token", &fence_tok);

        memset(&req, 0, sizeof(req));
        req.idempotency_key = idem;
        req.memo = memo;
        req.owner_id = owner;
        req.incoming_fencing_token = (fence_tok > 0) ? (uint64_t)fence_tok : 0ULL;
        req.from_account_id = from_id;
        req.to_account_id = to_id;
        req.fee_account_id = fee_id[0] ? fee_id : NULL;
        req.amount_minor = amount;
        req.currency = ccy;
        req.scale = (uint8_t)scale;
        req.fee_bps = fee_bps;
        req.timestamp_ms = ledgerd_now_unix_ms();

        err = ledgerd_transfer(svc, &req, &res);
        if (err != LEDGERD_OK && err != LEDGERD_ERR_DUPLICATE_KEY) {
            *out_status = ledgerd_err_http_status(err);
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(err, NULL, path, out_body, out_body_cap, NULL);
            return 0;
        }
        *out_status = (err == LEDGERD_ERR_DUPLICATE_KEY) ? 200 : 201;
        snprintf(out_body, out_body_cap,
            "{\"entry_id\":%llu,\"outbox_event_id\":%llu,\"fencing_token\":%llu,"
            "\"net_amount_minor\":%lld,\"fee_amount_minor\":%lld,\"idempotent_replay\":%s}",
            (unsigned long long)res.entry_id,
            (unsigned long long)res.outbox_event_id,
            (unsigned long long)res.fencing_token,
            (long long)res.net_amount_minor,
            (long long)res.fee_amount_minor,
            res.idempotent_replay ? "true" : "false"
        );
        return 0;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/webhooks") == 0) {
        char id[LEDGERD_MAX_ENDPOINT_ID_LEN] = {0};
        char url[LEDGERD_MAX_URL_LEN] = {0};
        char secret[LEDGERD_MAX_SECRET_LEN] = {0};
        ledgerd_err_t err;

        if (!ledgerd__json_get_str(body, "id", id, sizeof(id)) ||
            !ledgerd__json_get_str(body, "url", url, sizeof(url)) ||
            !ledgerd__json_get_str(body, "secret", secret, sizeof(secret))) {
            *out_status = 400;
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(
                LEDGERD_ERR_INVALID_ARG, "Required fields: id, url, secret", path,
                out_body, out_body_cap, NULL
            );
            return 0;
        }
        err = ledgerd_register_webhook(svc, id, url, secret, strlen(secret));
        if (err != LEDGERD_OK) {
            *out_status = ledgerd_err_http_status(err);
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(
                err, "Webhook URL rejected by SSRF validation policy", path,
                out_body, out_body_cap, NULL
            );
            return 0;
        }
        *out_status = 201;
        snprintf(out_body, out_body_cap, "{\"id\":\"%s\",\"url\":\"%s\",\"active\":true}", id, url);
        return 0;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/outbox/relay") == 0) {
        size_t deliveries = 0U;
        size_t events = ledgerd_relay_outbox(
            svc, ledgerd_now_unix_ms(), ledgerd_now_unix_sec(), 64U, &deliveries
        );
        *out_status = 200;
        snprintf(out_body, out_body_cap,
            "{\"events_processed\":%zu,\"signed_deliveries\":%zu}", events, deliveries
        );
        return 0;
    }

    if (strcmp(method, "GET") == 0 && strncmp(path, "/v1/audit/trial-balance", 23U) == 0) {
        const char *ccy = "USD";
        const char *q = strstr(path, "currency=");
        char ccy_buf[8];
        ledgerd_err_t err;
        if (q && strlen(q + 9U) >= 3U) {
            ccy_buf[0] = q[9U];
            ccy_buf[1] = q[10U];
            ccy_buf[2] = q[11U];
            ccy_buf[3] = '\0';
            ccy = ccy_buf;
        }
        err = ledgerd_audit_trial_balance(svc, ccy, NULL, out_body, out_body_cap);
        *out_status = (err == LEDGERD_OK) ? 200 : 500;
        if (err != LEDGERD_OK && out_body[0] == '\0') {
            *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
            (void)ledgerd_format_problem_json(err, NULL, path, out_body, out_body_cap, NULL);
        }
        return 0;
    }

    *out_status = 404;
    *out_content_type = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
    (void)ledgerd_format_problem_json(
        LEDGERD_ERR_NOT_FOUND, "No route matched request method and path", path,
        out_body, out_body_cap, NULL
    );
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_LEDGERD_CORE_H */
