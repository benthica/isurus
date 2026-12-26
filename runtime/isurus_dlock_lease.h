#ifndef ISURUS_DLOCK_LEASE_H
#define ISURUS_DLOCK_LEASE_H

/*
 * Thread-safe keyed distributed lock & monotonic fencing-token lease manager
 * with injectable clock support and a storage-side fencing guard validator.
 *
 * Part of benthica/isurus Wave 6 #58.
 * Compiles cleanly under strict ISO C99 (-std=c99 -Wall -Wextra -Werror -pthread)
 * on Linux, macOS, and Windows (MSVC/MinGW/Clang) with zero external deps.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --- Constants & Status Codes --- */

#define ISURUS_DLOCK_MAX_KEY_LEN   128U
#define ISURUS_DLOCK_MAX_OWNER_LEN 128U

typedef enum {
    ISURUS_DLOCK_ERR            = -1,
    ISURUS_DLOCK_OK             =  0,
    ISURUS_DLOCK_HELD           =  1,
    ISURUS_DLOCK_EXPIRED        =  2,
    ISURUS_DLOCK_NOT_FOUND      =  3,
    ISURUS_DLOCK_STALE_TOKEN    =  4,
    ISURUS_DLOCK_OWNER_MISMATCH =  5,
    ISURUS_DLOCK_FULL           =  6
} isurus_dlock_status_t;

/* --- Time Helpers --- */

static inline int64_t isurus_dlock_mono_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return 0;
#endif
}

static inline int64_t isurus_dlock_add_ms(int64_t base, int64_t delta) {
    if (delta <= 0) return base;
    if (base > INT64_MAX - delta) return INT64_MAX;
    return base + delta;
}

/* --- Storage-Side Fencing Guard --- */

/*
 * Returns true iff incoming_token is accepted against storage_last_token.
 * Rejects token 0 (never issued) and any stale split-brain write where
 * incoming_token < storage_last_token. Equal tokens are accepted so the
 * current lease holder can perform multiple writes under its active token.
 */
static inline bool isurus_fencing_guard_check(uint64_t storage_last_token,
                                              uint64_t incoming_token) {
    if (incoming_token == 0ULL) return false;
    return incoming_token >= storage_last_token;
}

/*
 * Validates incoming_token against *storage_last_token and advances
 * *storage_last_token when accepted.
 */
static inline isurus_dlock_status_t isurus_fencing_guard_apply(
    uint64_t* storage_last_token,
    uint64_t incoming_token) {
    if (!storage_last_token) return ISURUS_DLOCK_ERR;
    if (!isurus_fencing_guard_check(*storage_last_token, incoming_token)) {
        return ISURUS_DLOCK_STALE_TOKEN;
    }
    *storage_last_token = incoming_token;
    return ISURUS_DLOCK_OK;
}

/* --- Types --- */

typedef struct {
    size_t max_keys; /* 0 = unlimited */
} isurus_dlock_config_t;

typedef struct {
    char     key[ISURUS_DLOCK_MAX_KEY_LEN];
    char     owner_id[ISURUS_DLOCK_MAX_OWNER_LEN];
    uint64_t fencing_token;
    int64_t  acquired_at_ms;
    int64_t  expires_at_ms;
} isurus_dlock_lease_t;

typedef struct {
    char     key[ISURUS_DLOCK_MAX_KEY_LEN];
    char     owner_id[ISURUS_DLOCK_MAX_OWNER_LEN];
    bool     held;
    uint64_t last_token;    /* Strictly monotonically increasing per key. */
    uint64_t fencing_token; /* Active token when held == true, else 0. */
    int64_t  acquired_at_ms;
    int64_t  expires_at_ms;
} isurus_dlock_entry_t;

typedef struct {
    size_t   total_keys;
    size_t   active_leases;
    uint64_t acquires;
    uint64_t takeovers;
    uint64_t contentions;
    uint64_t renews;
    uint64_t renew_rejected;
    uint64_t releases;
    uint64_t release_rejected;
} isurus_dlock_stats_t;

typedef struct {
    isurus_dlock_config_t cfg;
    bool                  init_ok;

    isurus_dlock_entry_t* entries;
    size_t                entry_count;
    size_t                entry_cap;

    uint64_t stats_acquires;
    uint64_t stats_takeovers;
    uint64_t stats_contentions;
    uint64_t stats_renews;
    uint64_t stats_renew_rejected;
    uint64_t stats_releases;
    uint64_t stats_release_rejected;

#ifdef _WIN32
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t  mu;
#endif
} isurus_dlock_mgr_t;

/* --- Internal Lock Helpers --- */

static inline void isurus_dlock_lock(isurus_dlock_mgr_t* mgr) {
#ifdef _WIN32
    EnterCriticalSection(&mgr->mu);
#else
    pthread_mutex_lock(&mgr->mu);
#endif
}

static inline void isurus_dlock_unlock(isurus_dlock_mgr_t* mgr) {
#ifdef _WIN32
    LeaveCriticalSection(&mgr->mu);
#else
    pthread_mutex_unlock(&mgr->mu);
#endif
}

static inline bool isurus_dlock_valid_str(const char* s, size_t max_len) {
    size_t len;
    if (!s || s[0] == '\0') return false;
    len = strlen(s);
    return len > 0 && len < max_len;
}

static inline int isurus_dlock_find_locked(const isurus_dlock_mgr_t* mgr,
                                           const char* key) {
    size_t i;
    for (i = 0; i < mgr->entry_count; i++) {
        if (strcmp(mgr->entries[i].key, key) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline void isurus_dlock_fill_lease(isurus_dlock_lease_t* out,
                                           const isurus_dlock_entry_t* e) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    memcpy(out->key, e->key, sizeof(out->key));
    memcpy(out->owner_id, e->owner_id, sizeof(out->owner_id));
    out->fencing_token  = e->fencing_token;
    out->acquired_at_ms = e->acquired_at_ms;
    out->expires_at_ms  = e->expires_at_ms;
}

/* --- Public API --- */

static inline isurus_dlock_config_t isurus_dlock_default_config(void) {
    isurus_dlock_config_t cfg;
    cfg.max_keys = 0;
    return cfg;
}

static inline int isurus_dlock_mgr_init(isurus_dlock_mgr_t* mgr,
                                        const isurus_dlock_config_t* cfg) {
    if (!mgr) return ISURUS_DLOCK_ERR;
    memset(mgr, 0, sizeof(*mgr));
    mgr->cfg = cfg ? *cfg : isurus_dlock_default_config();

#ifdef _WIN32
    InitializeCriticalSection(&mgr->mu);
#else
    if (pthread_mutex_init(&mgr->mu, NULL) != 0) {
        return ISURUS_DLOCK_ERR;
    }
#endif
    mgr->init_ok = true;
    return ISURUS_DLOCK_OK;
}

static inline void isurus_dlock_mgr_destroy(isurus_dlock_mgr_t* mgr) {
    if (!mgr || !mgr->init_ok) return;
    free(mgr->entries);
    mgr->entries = NULL;
    mgr->entry_count = 0;
    mgr->entry_cap = 0;
#ifdef _WIN32
    DeleteCriticalSection(&mgr->mu);
#else
    pthread_mutex_destroy(&mgr->mu);
#endif
    mgr->init_ok = false;
}

/*
 * Attempts to acquire a lease for `key` on behalf of `owner_id` for `ttl_ms`
 * starting at `now_ms`.
 *
 * Grants the lock if the key is free or its previous lease has expired
 * (`now_ms >= expires_at_ms`). Every grant issues a strictly monotonically
 * increasing per-key `fencing_token` (>= 1).
 */
static inline isurus_dlock_status_t isurus_dlock_try_acquire(
    isurus_dlock_mgr_t* mgr,
    const char* key,
    const char* owner_id,
    int64_t ttl_ms,
    int64_t now_ms,
    isurus_dlock_lease_t* out_lease) {
    int idx;
    bool was_expired_takeover = false;
    isurus_dlock_entry_t* e;
    size_t key_len;
    size_t owner_len;

    if (!mgr || !mgr->init_ok || ttl_ms <= 0) return ISURUS_DLOCK_ERR;
    if (!isurus_dlock_valid_str(key, ISURUS_DLOCK_MAX_KEY_LEN)) {
        return ISURUS_DLOCK_ERR;
    }
    if (!isurus_dlock_valid_str(owner_id, ISURUS_DLOCK_MAX_OWNER_LEN)) {
        return ISURUS_DLOCK_ERR;
    }

    key_len = strlen(key);
    owner_len = strlen(owner_id);

    isurus_dlock_lock(mgr);

    idx = isurus_dlock_find_locked(mgr, key);
    if (idx < 0) {
        if (mgr->cfg.max_keys > 0 && mgr->entry_count >= mgr->cfg.max_keys) {
            isurus_dlock_unlock(mgr);
            return ISURUS_DLOCK_FULL;
        }
        if (mgr->entry_count == mgr->entry_cap) {
            size_t new_cap = (mgr->entry_cap == 0) ? 16U : mgr->entry_cap * 2U;
            isurus_dlock_entry_t* arr;
            if (new_cap < mgr->entry_cap) {
                isurus_dlock_unlock(mgr);
                return ISURUS_DLOCK_ERR;
            }
            arr = (isurus_dlock_entry_t*)realloc(
                mgr->entries, new_cap * sizeof(isurus_dlock_entry_t));
            if (!arr) {
                isurus_dlock_unlock(mgr);
                return ISURUS_DLOCK_ERR;
            }
            mgr->entries = arr;
            mgr->entry_cap = new_cap;
        }
        e = &mgr->entries[mgr->entry_count++];
        memset(e, 0, sizeof(*e));
        memcpy(e->key, key, key_len + 1U);
    } else {
        e = &mgr->entries[idx];
        if (e->held) {
            if (now_ms < e->expires_at_ms) {
                mgr->stats_contentions++;
                isurus_dlock_unlock(mgr);
                return ISURUS_DLOCK_HELD;
            }
            was_expired_takeover = true;
        }
    }

    if (e->last_token == UINT64_MAX) {
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_ERR;
    }

    e->last_token += 1ULL;
    e->fencing_token = e->last_token;
    e->held = true;
    memset(e->owner_id, 0, sizeof(e->owner_id));
    memcpy(e->owner_id, owner_id, owner_len + 1U);
    e->acquired_at_ms = now_ms;
    e->expires_at_ms  = isurus_dlock_add_ms(now_ms, ttl_ms);

    mgr->stats_acquires++;
    if (was_expired_takeover) {
        mgr->stats_takeovers++;
    }

    isurus_dlock_fill_lease(out_lease, e);

    isurus_dlock_unlock(mgr);
    return ISURUS_DLOCK_OK;
}

/*
 * Extends the lease TTL for `key` ONLY if `owner_id` AND `fencing_token`
 * match the active lease AND the lease has not expired (`now_ms < expires_at_ms`).
 */
static inline isurus_dlock_status_t isurus_dlock_renew(
    isurus_dlock_mgr_t* mgr,
    const char* key,
    const char* owner_id,
    uint64_t fencing_token,
    int64_t ttl_ms,
    int64_t now_ms) {
    int idx;
    isurus_dlock_entry_t* e;

    if (!mgr || !mgr->init_ok || fencing_token == 0ULL || ttl_ms <= 0) {
        return ISURUS_DLOCK_ERR;
    }
    if (!isurus_dlock_valid_str(key, ISURUS_DLOCK_MAX_KEY_LEN)) {
        return ISURUS_DLOCK_ERR;
    }
    if (!isurus_dlock_valid_str(owner_id, ISURUS_DLOCK_MAX_OWNER_LEN)) {
        return ISURUS_DLOCK_ERR;
    }

    isurus_dlock_lock(mgr);

    idx = isurus_dlock_find_locked(mgr, key);
    if (idx < 0 || !mgr->entries[idx].held) {
        mgr->stats_renew_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_NOT_FOUND;
    }

    e = &mgr->entries[idx];
    if (e->fencing_token != fencing_token) {
        mgr->stats_renew_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_STALE_TOKEN;
    }
    if (strcmp(e->owner_id, owner_id) != 0) {
        mgr->stats_renew_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_OWNER_MISMATCH;
    }
    if (now_ms >= e->expires_at_ms) {
        mgr->stats_renew_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_EXPIRED;
    }

    e->expires_at_ms = isurus_dlock_add_ms(now_ms, ttl_ms);
    mgr->stats_renews++;

    isurus_dlock_unlock(mgr);
    return ISURUS_DLOCK_OK;
}

/*
 * Releases the lock for `key` ONLY if `owner_id` AND `fencing_token` match
 * the active lease. Stale owners attempting to release a newer owner's lock
 * are rejected with ISURUS_DLOCK_STALE_TOKEN. Preserves `last_token` so future
 * acquires on this key continue issuing strictly higher fencing tokens.
 */
static inline isurus_dlock_status_t isurus_dlock_release(
    isurus_dlock_mgr_t* mgr,
    const char* key,
    const char* owner_id,
    uint64_t fencing_token,
    int64_t now_ms) {
    int idx;
    isurus_dlock_entry_t* e;

    (void)now_ms;

    if (!mgr || !mgr->init_ok || fencing_token == 0ULL) {
        return ISURUS_DLOCK_ERR;
    }
    if (!isurus_dlock_valid_str(key, ISURUS_DLOCK_MAX_KEY_LEN)) {
        return ISURUS_DLOCK_ERR;
    }
    if (!isurus_dlock_valid_str(owner_id, ISURUS_DLOCK_MAX_OWNER_LEN)) {
        return ISURUS_DLOCK_ERR;
    }

    isurus_dlock_lock(mgr);

    idx = isurus_dlock_find_locked(mgr, key);
    if (idx < 0 || !mgr->entries[idx].held) {
        mgr->stats_release_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_NOT_FOUND;
    }

    e = &mgr->entries[idx];
    if (e->fencing_token != fencing_token) {
        mgr->stats_release_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_STALE_TOKEN;
    }
    if (strcmp(e->owner_id, owner_id) != 0) {
        mgr->stats_release_rejected++;
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_OWNER_MISMATCH;
    }

    e->held = false;
    e->fencing_token = 0ULL;
    e->owner_id[0] = '\0';
    e->acquired_at_ms = 0;
    e->expires_at_ms = 0;
    mgr->stats_releases++;

    isurus_dlock_unlock(mgr);
    return ISURUS_DLOCK_OK;
}

/*
 * Returns ISURUS_DLOCK_OK and populates `out_lease` if `key` currently holds
 * an unexpired lease at `now_ms`.
 */
static inline isurus_dlock_status_t isurus_dlock_peek(
    isurus_dlock_mgr_t* mgr,
    const char* key,
    int64_t now_ms,
    isurus_dlock_lease_t* out_lease) {
    int idx;
    const isurus_dlock_entry_t* e;

    if (!mgr || !mgr->init_ok) return ISURUS_DLOCK_ERR;
    if (!isurus_dlock_valid_str(key, ISURUS_DLOCK_MAX_KEY_LEN)) {
        return ISURUS_DLOCK_ERR;
    }

    isurus_dlock_lock(mgr);
    idx = isurus_dlock_find_locked(mgr, key);
    if (idx < 0 || !mgr->entries[idx].held) {
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_NOT_FOUND;
    }
    e = &mgr->entries[idx];
    if (now_ms >= e->expires_at_ms) {
        isurus_dlock_unlock(mgr);
        return ISURUS_DLOCK_EXPIRED;
    }
    isurus_dlock_fill_lease(out_lease, e);
    isurus_dlock_unlock(mgr);
    return ISURUS_DLOCK_OK;
}

static inline isurus_dlock_status_t isurus_dlock_get_stats(
    isurus_dlock_mgr_t* mgr,
    int64_t now_ms,
    isurus_dlock_stats_t* out_stats) {
    size_t i;
    size_t active = 0;
    if (!mgr || !mgr->init_ok || !out_stats) return ISURUS_DLOCK_ERR;

    isurus_dlock_lock(mgr);
    for (i = 0; i < mgr->entry_count; i++) {
        if (mgr->entries[i].held && now_ms < mgr->entries[i].expires_at_ms) {
            active++;
        }
    }
    out_stats->total_keys       = mgr->entry_count;
    out_stats->active_leases    = active;
    out_stats->acquires         = mgr->stats_acquires;
    out_stats->takeovers        = mgr->stats_takeovers;
    out_stats->contentions      = mgr->stats_contentions;
    out_stats->renews           = mgr->stats_renews;
    out_stats->renew_rejected   = mgr->stats_renew_rejected;
    out_stats->releases         = mgr->stats_releases;
    out_stats->release_rejected = mgr->stats_release_rejected;
    isurus_dlock_unlock(mgr);
    return ISURUS_DLOCK_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_DLOCK_LEASE_H */
