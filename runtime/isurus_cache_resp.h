#ifndef ISURUS_CACHE_RESP_H
#define ISURUS_CACHE_RESP_H

/*
 * isurus_cache_resp.h - Thread-safe LRU+TTL Cache & Strict Bounds-Checked
 * RESP2/RESP3 Protocol Codec (Redis/Valkey) in strict ISO C99.
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 *
 * Compiles cleanly under:
 *   cc -std=c99 -Wall -Wextra -Werror -pthread -I runtime
 */

#ifndef _WIN32
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#include <time.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. Thread-Safe In-Process LRU + TTL Cache (isurus_lru_t)
 * ========================================================================= */

#define ISURUS_CACHE_OK             0
#define ISURUS_CACHE_MISS           1
#define ISURUS_CACHE_ERR_ARG       -1
#define ISURUS_CACHE_ERR_TOO_LARGE -2
#define ISURUS_CACHE_ERR_BUF_SMALL -3
#define ISURUS_CACHE_ERR_NOMEM     -4

typedef uint64_t (*isurus_lru_clock_fn)(void *ctx);

typedef struct isurus_lru_entry {
    uint64_t                 hash;
    uint8_t                 *key;
    size_t                   key_len;
    uint8_t                 *val;
    size_t                   val_len;
    uint64_t                 expire_ms; /* 0 = no expiration; >0 = monotonic ms */
    struct isurus_lru_entry *h_next;    /* hash bucket chain */
    struct isurus_lru_entry *prev;      /* LRU list: head = MRU, tail = LRU */
    struct isurus_lru_entry *next;
} isurus_lru_entry_t;

typedef struct {
    uint64_t hits;
    uint64_t misses;
    uint64_t evictions;
    uint64_t expirations;
    size_t   live_bytes;
    size_t   live_entries;
} isurus_lru_stats_t;

typedef struct {
    isurus_lru_entry_t **buckets;
    size_t               bucket_count;
    isurus_lru_entry_t  *head;
    isurus_lru_entry_t  *tail;
    size_t               count;
    size_t               live_bytes;
    size_t               max_entries; /* 0 = unlimited */
    size_t               max_bytes;   /* 0 = unlimited */

    uint64_t             hits;
    uint64_t             misses;
    uint64_t             evictions;
    uint64_t             expirations;

    isurus_lru_clock_fn  clock_fn;
    void                *clock_ctx;
    int                  initialized;

#ifdef _WIN32
    CRITICAL_SECTION     mu;
#else
    pthread_mutex_t      mu;
#endif
} isurus_lru_t;

static inline uint64_t isurus_lru_default_now_ms(void *ctx) {
    (void)ctx;
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static inline uint64_t isurus_lru_now_ms_locked(const isurus_lru_t *c) {
    if (c->clock_fn != NULL) {
        return c->clock_fn(c->clock_ctx);
    }
    return isurus_lru_default_now_ms(NULL);
}

static inline void isurus_lru_lock(isurus_lru_t *c) {
#ifdef _WIN32
    EnterCriticalSection(&c->mu);
#else
    (void)pthread_mutex_lock(&c->mu);
#endif
}

static inline void isurus_lru_unlock(isurus_lru_t *c) {
#ifdef _WIN32
    LeaveCriticalSection(&c->mu);
#else
    (void)pthread_mutex_unlock(&c->mu);
#endif
}

static inline uint64_t isurus_lru_hash(const uint8_t *data, size_t len) {
    /* FNV-1a 64-bit */
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static inline size_t isurus_lru_next_pow2(size_t n) {
    size_t p = 16;
    while (p < n) {
        if (p > SIZE_MAX / 2) {
            return p;
        }
        p *= 2;
    }
    return p;
}

static inline int isurus_lru_is_expired(const isurus_lru_entry_t *e, uint64_t now_ms) {
    return (e->expire_ms != 0 && now_ms >= e->expire_ms);
}

static inline void isurus_lru_list_unlink(isurus_lru_t *c, isurus_lru_entry_t *e) {
    if (e->prev != NULL) {
        e->prev->next = e->next;
    } else {
        c->head = e->next;
    }
    if (e->next != NULL) {
        e->next->prev = e->prev;
    } else {
        c->tail = e->prev;
    }
    e->prev = NULL;
    e->next = NULL;
}

static inline void isurus_lru_list_push_front(isurus_lru_t *c, isurus_lru_entry_t *e) {
    e->prev = NULL;
    e->next = c->head;
    if (c->head != NULL) {
        c->head->prev = e;
    } else {
        c->tail = e;
    }
    c->head = e;
}

static inline void isurus_lru_list_move_front(isurus_lru_t *c, isurus_lru_entry_t *e) {
    if (c->head == e) {
        return;
    }
    isurus_lru_list_unlink(c, e);
    isurus_lru_list_push_front(c, e);
}

static inline void isurus_lru_entry_free(isurus_lru_entry_t *e) {
    if (e == NULL) {
        return;
    }
    free(e->key);
    free(e->val);
    free(e);
}

static inline void isurus_lru_hash_remove(isurus_lru_t *c, isurus_lru_entry_t *target) {
    size_t idx = (size_t)(target->hash & (uint64_t)(c->bucket_count - 1));
    isurus_lru_entry_t **pp = &c->buckets[idx];
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->h_next;
            target->h_next = NULL;
            return;
        }
        pp = &(*pp)->h_next;
    }
}

static inline void isurus_lru_remove_entry(isurus_lru_t *c, isurus_lru_entry_t *e) {
    isurus_lru_hash_remove(c, e);
    isurus_lru_list_unlink(c, e);
    if (c->count > 0) {
        c->count--;
    }
    if (c->live_bytes >= e->key_len + e->val_len) {
        c->live_bytes -= (e->key_len + e->val_len);
    } else {
        c->live_bytes = 0;
    }
    isurus_lru_entry_free(e);
}

static inline isurus_lru_entry_t *isurus_lru_find_locked(
    const isurus_lru_t *c, const uint8_t *key, size_t key_len, uint64_t hash) {
    size_t idx = (size_t)(hash & (uint64_t)(c->bucket_count - 1));
    isurus_lru_entry_t *cur = c->buckets[idx];
    while (cur != NULL) {
        if (cur->hash == hash && cur->key_len == key_len) {
            if (key_len == 0 || memcmp(cur->key, key, key_len) == 0) {
                return cur;
            }
        }
        cur = cur->h_next;
    }
    return NULL;
}

static inline int isurus_lru_maybe_rehash_locked(isurus_lru_t *c) {
    size_t new_cap;
    isurus_lru_entry_t **nb;
    size_t i;

    if (c->count < c->bucket_count) {
        return ISURUS_CACHE_OK;
    }
    if (c->bucket_count > SIZE_MAX / 2) {
        return ISURUS_CACHE_OK;
    }
    new_cap = c->bucket_count * 2;
    nb = (isurus_lru_entry_t **)calloc(new_cap, sizeof(isurus_lru_entry_t *));
    if (nb == NULL) {
        return ISURUS_CACHE_ERR_NOMEM;
    }
    for (i = 0; i < c->bucket_count; i++) {
        isurus_lru_entry_t *e = c->buckets[i];
        while (e != NULL) {
            isurus_lru_entry_t *next = e->h_next;
            size_t idx = (size_t)(e->hash & (uint64_t)(new_cap - 1));
            e->h_next = nb[idx];
            nb[idx] = e;
            e = next;
        }
    }
    free(c->buckets);
    c->buckets = nb;
    c->bucket_count = new_cap;
    return ISURUS_CACHE_OK;
}

static inline int isurus_lru_init(isurus_lru_t *c, size_t max_entries, size_t max_bytes) {
    size_t init_buckets;
    if (c == NULL) {
        return ISURUS_CACHE_ERR_ARG;
    }
    memset(c, 0, sizeof(*c));
    init_buckets = 64;
    if (max_entries > 0) {
        size_t want = max_entries <= SIZE_MAX / 2 ? max_entries * 2 : max_entries;
        if (want > 65536) {
            want = 65536;
        }
        init_buckets = isurus_lru_next_pow2(want);
    }
    c->buckets = (isurus_lru_entry_t **)calloc(init_buckets, sizeof(isurus_lru_entry_t *));
    if (c->buckets == NULL) {
        return ISURUS_CACHE_ERR_NOMEM;
    }
    c->bucket_count = init_buckets;
    c->max_entries = max_entries;
    c->max_bytes = max_bytes;
#ifdef _WIN32
    InitializeCriticalSection(&c->mu);
#else
    if (pthread_mutex_init(&c->mu, NULL) != 0) {
        free(c->buckets);
        c->buckets = NULL;
        c->bucket_count = 0;
        return ISURUS_CACHE_ERR_NOMEM;
    }
#endif
    c->initialized = 1;
    return ISURUS_CACHE_OK;
}

static inline void isurus_lru_destroy(isurus_lru_t *c) {
    isurus_lru_entry_t *e;
    if (c == NULL || !c->initialized) {
        return;
    }
    isurus_lru_lock(c);
    e = c->head;
    while (e != NULL) {
        isurus_lru_entry_t *next = e->next;
        isurus_lru_entry_free(e);
        e = next;
    }
    free(c->buckets);
    c->buckets = NULL;
    c->bucket_count = 0;
    c->head = NULL;
    c->tail = NULL;
    c->count = 0;
    c->live_bytes = 0;
    c->initialized = 0;
    isurus_lru_unlock(c);
#ifdef _WIN32
    DeleteCriticalSection(&c->mu);
#else
    (void)pthread_mutex_destroy(&c->mu);
#endif
}

static inline void isurus_lru_set_clock(isurus_lru_t *c, isurus_lru_clock_fn fn, void *ctx) {
    if (c == NULL || !c->initialized) {
        return;
    }
    isurus_lru_lock(c);
    c->clock_fn = fn;
    c->clock_ctx = ctx;
    isurus_lru_unlock(c);
}

static inline int isurus_lru_put(
    isurus_lru_t *c,
    const void *key, size_t key_len,
    const void *val, size_t val_len,
    uint64_t ttl_ms) {
    uint64_t hash;
    uint64_t now_ms;
    uint64_t expire_ms;
    size_t entry_bytes;
    isurus_lru_entry_t *existing;
    uint8_t *new_val = NULL;
    uint8_t *new_key = NULL;
    isurus_lru_entry_t *entry = NULL;

    if (c == NULL || !c->initialized) {
        return ISURUS_CACHE_ERR_ARG;
    }
    if ((key_len > 0 && key == NULL) || (val_len > 0 && val == NULL)) {
        return ISURUS_CACHE_ERR_ARG;
    }
    if (val_len > SIZE_MAX - key_len) {
        return ISURUS_CACHE_ERR_TOO_LARGE;
    }
    entry_bytes = key_len + val_len;
    if (c->max_bytes > 0 && entry_bytes > c->max_bytes) {
        return ISURUS_CACHE_ERR_TOO_LARGE;
    }

    hash = isurus_lru_hash((const uint8_t *)key, key_len);

    isurus_lru_lock(c);
    now_ms = isurus_lru_now_ms_locked(c);
    if (ttl_ms > 0) {
        expire_ms = (ttl_ms > UINT64_MAX - now_ms) ? UINT64_MAX : (now_ms + ttl_ms);
    } else {
        expire_ms = 0;
    }

    existing = isurus_lru_find_locked(c, (const uint8_t *)key, key_len, hash);
    if (existing != NULL) {
        if (isurus_lru_is_expired(existing, now_ms)) {
            c->expirations++;
            isurus_lru_remove_entry(c, existing);
            existing = NULL;
        }
    }

    if (existing != NULL) {
        size_t old_bytes = existing->key_len + existing->val_len;
        if (val_len > 0) {
            new_val = (uint8_t *)malloc(val_len);
            if (new_val == NULL) {
                isurus_lru_unlock(c);
                return ISURUS_CACHE_ERR_NOMEM;
            }
            memcpy(new_val, val, val_len);
        }
        free(existing->val);
        existing->val = new_val;
        existing->val_len = val_len;
        existing->expire_ms = expire_ms;
        if (c->live_bytes >= old_bytes) {
            c->live_bytes -= old_bytes;
        } else {
            c->live_bytes = 0;
        }
        c->live_bytes += entry_bytes;
        isurus_lru_list_move_front(c, existing);

        while (c->max_bytes > 0 && c->live_bytes > c->max_bytes && c->tail != NULL && c->tail != existing) {
            isurus_lru_entry_t *victim = c->tail;
            if (isurus_lru_is_expired(victim, now_ms)) {
                c->expirations++;
            } else {
                c->evictions++;
            }
            isurus_lru_remove_entry(c, victim);
        }
        isurus_lru_unlock(c);
        return ISURUS_CACHE_OK;
    }

    /* Evict from LRU tail before inserting new entry. */
    while (c->tail != NULL &&
           ((c->max_entries > 0 && c->count >= c->max_entries) ||
            (c->max_bytes > 0 && (c->live_bytes > c->max_bytes || entry_bytes > c->max_bytes - c->live_bytes)))) {
        isurus_lru_entry_t *victim = c->tail;
        if (isurus_lru_is_expired(victim, now_ms)) {
            c->expirations++;
        } else {
            c->evictions++;
        }
        isurus_lru_remove_entry(c, victim);
    }

    (void)isurus_lru_maybe_rehash_locked(c);

    entry = (isurus_lru_entry_t *)calloc(1, sizeof(*entry));
    if (entry == NULL) {
        isurus_lru_unlock(c);
        return ISURUS_CACHE_ERR_NOMEM;
    }
    if (key_len > 0) {
        new_key = (uint8_t *)malloc(key_len);
        if (new_key == NULL) {
            free(entry);
            isurus_lru_unlock(c);
            return ISURUS_CACHE_ERR_NOMEM;
        }
        memcpy(new_key, key, key_len);
    }
    if (val_len > 0) {
        new_val = (uint8_t *)malloc(val_len);
        if (new_val == NULL) {
            free(new_key);
            free(entry);
            isurus_lru_unlock(c);
            return ISURUS_CACHE_ERR_NOMEM;
        }
        memcpy(new_val, val, val_len);
    }

    entry->hash = hash;
    entry->key = new_key;
    entry->key_len = key_len;
    entry->val = new_val;
    entry->val_len = val_len;
    entry->expire_ms = expire_ms;

    {
        size_t idx = (size_t)(hash & (uint64_t)(c->bucket_count - 1));
        entry->h_next = c->buckets[idx];
        c->buckets[idx] = entry;
    }
    isurus_lru_list_push_front(c, entry);
    c->count++;
    c->live_bytes += entry_bytes;

    isurus_lru_unlock(c);
    return ISURUS_CACHE_OK;
}

static inline int isurus_lru_get_copy(
    isurus_lru_t *c,
    const void *key, size_t key_len,
    uint8_t *out_buf, size_t out_cap,
    size_t *out_len) {
    uint64_t hash;
    uint64_t now_ms;
    isurus_lru_entry_t *e;

    if (c == NULL || !c->initialized || (key_len > 0 && key == NULL)) {
        return ISURUS_CACHE_ERR_ARG;
    }
    hash = isurus_lru_hash((const uint8_t *)key, key_len);

    isurus_lru_lock(c);
    now_ms = isurus_lru_now_ms_locked(c);
    e = isurus_lru_find_locked(c, (const uint8_t *)key, key_len, hash);
    if (e == NULL) {
        c->misses++;
        isurus_lru_unlock(c);
        return ISURUS_CACHE_MISS;
    }
    if (isurus_lru_is_expired(e, now_ms)) {
        c->expirations++;
        c->misses++;
        isurus_lru_remove_entry(c, e);
        isurus_lru_unlock(c);
        return ISURUS_CACHE_MISS;
    }
    isurus_lru_list_move_front(c, e);
    if (out_len != NULL) {
        *out_len = e->val_len;
    }
    if (e->val_len > 0 && (out_buf == NULL || out_cap < e->val_len)) {
        c->hits++;
        isurus_lru_unlock(c);
        return ISURUS_CACHE_ERR_BUF_SMALL;
    }
    if (e->val_len > 0) {
        memcpy(out_buf, e->val, e->val_len);
    }
    c->hits++;
    isurus_lru_unlock(c);
    return ISURUS_CACHE_OK;
}

static inline int isurus_lru_get_alloc(
    isurus_lru_t *c,
    const void *key, size_t key_len,
    uint8_t **out_val, size_t *out_len) {
    uint64_t hash;
    uint64_t now_ms;
    isurus_lru_entry_t *e;
    uint8_t *copy;

    if (c == NULL || !c->initialized || out_val == NULL || out_len == NULL) {
        return ISURUS_CACHE_ERR_ARG;
    }
    if (key_len > 0 && key == NULL) {
        return ISURUS_CACHE_ERR_ARG;
    }
    *out_val = NULL;
    *out_len = 0;

    hash = isurus_lru_hash((const uint8_t *)key, key_len);

    isurus_lru_lock(c);
    now_ms = isurus_lru_now_ms_locked(c);
    e = isurus_lru_find_locked(c, (const uint8_t *)key, key_len, hash);
    if (e == NULL) {
        c->misses++;
        isurus_lru_unlock(c);
        return ISURUS_CACHE_MISS;
    }
    if (isurus_lru_is_expired(e, now_ms)) {
        c->expirations++;
        c->misses++;
        isurus_lru_remove_entry(c, e);
        isurus_lru_unlock(c);
        return ISURUS_CACHE_MISS;
    }
    copy = (uint8_t *)malloc(e->val_len + 1);
    if (copy == NULL) {
        isurus_lru_unlock(c);
        return ISURUS_CACHE_ERR_NOMEM;
    }
    if (e->val_len > 0) {
        memcpy(copy, e->val, e->val_len);
    }
    copy[e->val_len] = '\0';
    isurus_lru_list_move_front(c, e);
    c->hits++;
    *out_val = copy;
    *out_len = e->val_len;
    isurus_lru_unlock(c);
    return ISURUS_CACHE_OK;
}

static inline int isurus_lru_del(isurus_lru_t *c, const void *key, size_t key_len) {
    uint64_t hash;
    uint64_t now_ms;
    isurus_lru_entry_t *e;

    if (c == NULL || !c->initialized || (key_len > 0 && key == NULL)) {
        return ISURUS_CACHE_ERR_ARG;
    }
    hash = isurus_lru_hash((const uint8_t *)key, key_len);

    isurus_lru_lock(c);
    now_ms = isurus_lru_now_ms_locked(c);
    e = isurus_lru_find_locked(c, (const uint8_t *)key, key_len, hash);
    if (e == NULL) {
        isurus_lru_unlock(c);
        return 0;
    }
    if (isurus_lru_is_expired(e, now_ms)) {
        c->expirations++;
        isurus_lru_remove_entry(c, e);
        isurus_lru_unlock(c);
        return 0;
    }
    isurus_lru_remove_entry(c, e);
    isurus_lru_unlock(c);
    return 1;
}

static inline size_t isurus_lru_purge_expired(isurus_lru_t *c) {
    uint64_t now_ms;
    isurus_lru_entry_t *e;
    size_t purged = 0;

    if (c == NULL || !c->initialized) {
        return 0;
    }
    isurus_lru_lock(c);
    now_ms = isurus_lru_now_ms_locked(c);
    e = c->head;
    while (e != NULL) {
        isurus_lru_entry_t *next = e->next;
        if (isurus_lru_is_expired(e, now_ms)) {
            c->expirations++;
            isurus_lru_remove_entry(c, e);
            purged++;
        }
        e = next;
    }
    isurus_lru_unlock(c);
    return purged;
}

static inline void isurus_lru_stats(isurus_lru_t *c, isurus_lru_stats_t *out) {
    if (c == NULL || !c->initialized || out == NULL) {
        return;
    }
    isurus_lru_lock(c);
    out->hits = c->hits;
    out->misses = c->misses;
    out->evictions = c->evictions;
    out->expirations = c->expirations;
    out->live_bytes = c->live_bytes;
    out->live_entries = c->count;
    isurus_lru_unlock(c);
}

static inline void isurus_lru_clear(isurus_lru_t *c) {
    isurus_lru_entry_t *e;
    if (c == NULL || !c->initialized) {
        return;
    }
    isurus_lru_lock(c);
    e = c->head;
    while (e != NULL) {
        isurus_lru_entry_t *next = e->next;
        isurus_lru_entry_free(e);
        e = next;
    }
    memset(c->buckets, 0, c->bucket_count * sizeof(isurus_lru_entry_t *));
    c->head = NULL;
    c->tail = NULL;
    c->count = 0;
    c->live_bytes = 0;
    isurus_lru_unlock(c);
}

/* =========================================================================
 * 2. Strict Bounds-Checked RESP2 / RESP3 Protocol Codec
 * ========================================================================= */

#define ISURUS_RESP_OK               0
#define ISURUS_RESP_INCOMPLETE       1
#define ISURUS_RESP_ERR_SYNTAX      -1
#define ISURUS_RESP_ERR_DEPTH       -2
#define ISURUS_RESP_ERR_LIMIT       -3
#define ISURUS_RESP_ERR_NOMEM       -4
#define ISURUS_RESP_ERR_INVALID_ARG -5
#define ISURUS_RESP_ERR_BUF_SMALL   -6

#define ISURUS_RESP_DEFAULT_MAX_DEPTH          32U
#define ISURUS_RESP_DEFAULT_MAX_BULK_LEN       (16U * 1024U * 1024U)
#define ISURUS_RESP_DEFAULT_MAX_COLLECTION_LEN 65536U
#define ISURUS_RESP_DEFAULT_MAX_LINE_LEN       65536U
#define ISURUS_RESP_DEFAULT_MAX_ALLOC_BYTES    (32U * 1024U * 1024U)

typedef struct {
    size_t max_depth;
    size_t max_bulk_len;
    size_t max_collection_len;
    size_t max_line_len;
    size_t max_alloc_bytes;
} isurus_resp_limits_t;

typedef enum {
    ISURUS_RESP_NULL          = 0, /* _, $-1, *-1 */
    ISURUS_RESP_SIMPLE_STRING = 1, /* + */
    ISURUS_RESP_ERROR         = 2, /* - */
    ISURUS_RESP_INTEGER       = 3, /* : */
    ISURUS_RESP_BULK_STRING   = 4, /* $ */
    ISURUS_RESP_ARRAY         = 5, /* * */
    ISURUS_RESP_BOOL          = 6, /* # */
    ISURUS_RESP_MAP           = 7  /* % (elements stored as k0,v0,k1,v1,...) */
} isurus_resp_type_t;

typedef struct isurus_resp_value {
    isurus_resp_type_t         type;
    union {
        struct {
            uint8_t *data;
            size_t   len;
        } str;
        int64_t integer;
        int     boolean;
        struct {
            struct isurus_resp_value *items;
            size_t                    count; /* For ARRAY: n items. For MAP: n pairs (2*n items). */
        } col;
    } v;
} isurus_resp_value_t;

static inline isurus_resp_limits_t isurus_resp_default_limits(void) {
    isurus_resp_limits_t lim;
    lim.max_depth = ISURUS_RESP_DEFAULT_MAX_DEPTH;
    lim.max_bulk_len = ISURUS_RESP_DEFAULT_MAX_BULK_LEN;
    lim.max_collection_len = ISURUS_RESP_DEFAULT_MAX_COLLECTION_LEN;
    lim.max_line_len = ISURUS_RESP_DEFAULT_MAX_LINE_LEN;
    lim.max_alloc_bytes = ISURUS_RESP_DEFAULT_MAX_ALLOC_BYTES;
    return lim;
}

static inline void isurus_resp_value_free(isurus_resp_value_t *val) {
    size_t i;
    size_t total;
    if (val == NULL) {
        return;
    }
    switch (val->type) {
    case ISURUS_RESP_SIMPLE_STRING:
    case ISURUS_RESP_ERROR:
    case ISURUS_RESP_BULK_STRING:
        free(val->v.str.data);
        break;
    case ISURUS_RESP_ARRAY:
        total = val->v.col.count;
        for (i = 0; i < total; i++) {
            isurus_resp_value_free(&val->v.col.items[i]);
        }
        free(val->v.col.items);
        break;
    case ISURUS_RESP_MAP:
        total = val->v.col.count * 2U;
        for (i = 0; i < total; i++) {
            isurus_resp_value_free(&val->v.col.items[i]);
        }
        free(val->v.col.items);
        break;
    case ISURUS_RESP_NULL:
    case ISURUS_RESP_INTEGER:
    case ISURUS_RESP_BOOL:
    default:
        break;
    }
    memset(val, 0, sizeof(*val));
}

/* ---- Encoder helpers ---- */

static inline int isurus_resp_buf_append(
    uint8_t *buf, size_t cap, size_t *pos, const void *src, size_t len) {
    if (len > cap - *pos) {
        return ISURUS_RESP_ERR_BUF_SMALL;
    }
    if (len > 0) {
        memcpy(buf + *pos, src, len);
        *pos += len;
    }
    return ISURUS_RESP_OK;
}

static inline int isurus_resp_format_u64(char out[32], uint64_t val, size_t *out_len) {
    char tmp[32];
    size_t n = 0;
    size_t i;
    if (val == 0) {
        out[0] = '0';
        *out_len = 1;
        return ISURUS_RESP_OK;
    }
    while (val > 0) {
        tmp[n++] = (char)('0' + (val % 10U));
        val /= 10U;
    }
    for (i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    *out_len = n;
    return ISURUS_RESP_OK;
}

static inline int isurus_resp_format_i64(char out[32], int64_t val, size_t *out_len) {
    uint64_t mag;
    char digits[32];
    size_t n = 0;
    if (val < 0) {
        /* Safe negation avoiding signed overflow on INT64_MIN. */
        mag = (uint64_t)(-(val + 1)) + 1ULL;
        (void)isurus_resp_format_u64(digits, mag, &n);
        out[0] = '-';
        memcpy(out + 1, digits, n);
        *out_len = n + 1;
    } else {
        (void)isurus_resp_format_u64(out, (uint64_t)val, out_len);
    }
    return ISURUS_RESP_OK;
}

static inline int isurus_resp_encode_cmd(
    uint8_t *buf, size_t cap, size_t *out_len,
    const uint8_t *const *argv, const size_t *argv_len, size_t argc) {
    size_t pos = 0;
    char num[32];
    size_t nlen = 0;
    size_t i;
    int rc;

    if (buf == NULL || out_len == NULL || (argc > 0 && (argv == NULL || argv_len == NULL))) {
        return ISURUS_RESP_ERR_INVALID_ARG;
    }
    (void)isurus_resp_format_u64(num, (uint64_t)argc, &nlen);
    if ((rc = isurus_resp_buf_append(buf, cap, &pos, "*", 1)) != ISURUS_RESP_OK ||
        (rc = isurus_resp_buf_append(buf, cap, &pos, num, nlen)) != ISURUS_RESP_OK ||
        (rc = isurus_resp_buf_append(buf, cap, &pos, "\r\n", 2)) != ISURUS_RESP_OK) {
        return rc;
    }
    for (i = 0; i < argc; i++) {
        if (argv_len[i] > 0 && argv[i] == NULL) {
            return ISURUS_RESP_ERR_INVALID_ARG;
        }
        (void)isurus_resp_format_u64(num, (uint64_t)argv_len[i], &nlen);
        if ((rc = isurus_resp_buf_append(buf, cap, &pos, "$", 1)) != ISURUS_RESP_OK ||
            (rc = isurus_resp_buf_append(buf, cap, &pos, num, nlen)) != ISURUS_RESP_OK ||
            (rc = isurus_resp_buf_append(buf, cap, &pos, "\r\n", 2)) != ISURUS_RESP_OK ||
            (rc = isurus_resp_buf_append(buf, cap, &pos, argv[i], argv_len[i])) != ISURUS_RESP_OK ||
            (rc = isurus_resp_buf_append(buf, cap, &pos, "\r\n", 2)) != ISURUS_RESP_OK) {
            return rc;
        }
    }
    *out_len = pos;
    return ISURUS_RESP_OK;
}

static inline int isurus_resp_encode_get(
    uint8_t *buf, size_t cap, size_t *out_len,
    const void *key, size_t key_len) {
    const uint8_t *argv[2];
    size_t lens[2];
    argv[0] = (const uint8_t *)"GET";
    lens[0] = 3;
    argv[1] = (const uint8_t *)key;
    lens[1] = key_len;
    return isurus_resp_encode_cmd(buf, cap, out_len, argv, lens, 2);
}

static inline int isurus_resp_encode_set(
    uint8_t *buf, size_t cap, size_t *out_len,
    const void *key, size_t key_len,
    const void *val, size_t val_len,
    uint64_t ttl_ms) {
    const uint8_t *argv[5];
    size_t lens[5];
    char ttl_buf[32];
    size_t ttl_len = 0;

    argv[0] = (const uint8_t *)"SET";
    lens[0] = 3;
    argv[1] = (const uint8_t *)key;
    lens[1] = key_len;
    argv[2] = (const uint8_t *)val;
    lens[2] = val_len;
    if (ttl_ms > 0) {
        (void)isurus_resp_format_u64(ttl_buf, ttl_ms, &ttl_len);
        argv[3] = (const uint8_t *)"PX";
        lens[3] = 2;
        argv[4] = (const uint8_t *)ttl_buf;
        lens[4] = ttl_len;
        return isurus_resp_encode_cmd(buf, cap, out_len, argv, lens, 5);
    }
    return isurus_resp_encode_cmd(buf, cap, out_len, argv, lens, 3);
}

static inline int isurus_resp_encode_del(
    uint8_t *buf, size_t cap, size_t *out_len,
    const void *key, size_t key_len) {
    const uint8_t *argv[2];
    size_t lens[2];
    argv[0] = (const uint8_t *)"DEL";
    lens[0] = 3;
    argv[1] = (const uint8_t *)key;
    lens[1] = key_len;
    return isurus_resp_encode_cmd(buf, cap, out_len, argv, lens, 2);
}

static inline int isurus_resp_encode_expire(
    uint8_t *buf, size_t cap, size_t *out_len,
    const void *key, size_t key_len,
    int64_t ttl_sec) {
    const uint8_t *argv[3];
    size_t lens[3];
    char ttl_buf[32];
    size_t ttl_len = 0;
    (void)isurus_resp_format_i64(ttl_buf, ttl_sec, &ttl_len);
    argv[0] = (const uint8_t *)"EXPIRE";
    lens[0] = 6;
    argv[1] = (const uint8_t *)key;
    lens[1] = key_len;
    argv[2] = (const uint8_t *)ttl_buf;
    lens[2] = ttl_len;
    return isurus_resp_encode_cmd(buf, cap, out_len, argv, lens, 3);
}

static inline int isurus_resp_encode_hello3(
    uint8_t *buf, size_t cap, size_t *out_len,
    const char *auth_user, const char *auth_pass,
    const char *client_name) {
    const uint8_t *argv[7];
    size_t lens[7];
    size_t argc = 0;
    argv[argc] = (const uint8_t *)"HELLO";
    lens[argc++] = 5;
    argv[argc] = (const uint8_t *)"3";
    lens[argc++] = 1;
    if (auth_user != NULL && auth_pass != NULL) {
        argv[argc] = (const uint8_t *)"AUTH";
        lens[argc++] = 4;
        argv[argc] = (const uint8_t *)auth_user;
        lens[argc++] = strlen(auth_user);
        argv[argc] = (const uint8_t *)auth_pass;
        lens[argc++] = strlen(auth_pass);
    }
    if (client_name != NULL) {
        argv[argc] = (const uint8_t *)"SETNAME";
        lens[argc++] = 7;
        argv[argc] = (const uint8_t *)client_name;
        lens[argc++] = strlen(client_name);
    }
    return isurus_resp_encode_cmd(buf, cap, out_len, argv, lens, argc);
}

/* ---- Streaming Parser helpers ---- */

typedef struct {
    const uint8_t       *buf;
    size_t               len;
    size_t               pos;
    size_t               alloc_used;
    isurus_resp_limits_t limits;
} isurus_resp_parser_t;

static inline int isurus_resp_charge_alloc(isurus_resp_parser_t *p, size_t bytes) {
    if (bytes > p->limits.max_alloc_bytes - p->alloc_used) {
        return ISURUS_RESP_ERR_LIMIT;
    }
    p->alloc_used += bytes;
    return ISURUS_RESP_OK;
}

/* Read until \r\n; rejects bare \r or \n and enforces max_line_len. */
static inline int isurus_resp_read_line(
    isurus_resp_parser_t *p, const uint8_t **out_ptr, size_t *out_len) {
    size_t start = p->pos;
    size_t i = start;
    while (i < p->len) {
        uint8_t ch = p->buf[i];
        if (ch == '\r') {
            if (i + 1 >= p->len) {
                return ISURUS_RESP_INCOMPLETE;
            }
            if (p->buf[i + 1] != '\n') {
                return ISURUS_RESP_ERR_SYNTAX;
            }
            *out_ptr = p->buf + start;
            *out_len = i - start;
            p->pos = i + 2;
            return ISURUS_RESP_OK;
        }
        if (ch == '\n') {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        if ((i - start) >= p->limits.max_line_len) {
            return ISURUS_RESP_ERR_LIMIT;
        }
        i++;
    }
    return ISURUS_RESP_INCOMPLETE;
}

/* Parse strict signed 64-bit decimal integer with overflow detection. */
static inline int isurus_resp_parse_i64(const uint8_t *s, size_t len, int64_t *out) {
    size_t i = 0;
    int neg = 0;
    uint64_t acc = 0;
    uint64_t limit;

    if (len == 0) {
        return ISURUS_RESP_ERR_SYNTAX;
    }
    if (s[0] == '-') {
        if (len == 1) {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        neg = 1;
        i = 1;
        limit = ((uint64_t)INT64_MAX) + 1ULL;
    } else {
        limit = (uint64_t)INT64_MAX;
    }
    for (; i < len; i++) {
        uint8_t c = s[i];
        uint64_t d;
        if (c < '0' || c > '9') {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        d = (uint64_t)(c - '0');
        if (acc > (limit - d) / 10ULL) {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        acc = acc * 10ULL + d;
    }
    if (neg) {
        if (acc == ((uint64_t)INT64_MAX) + 1ULL) {
            *out = INT64_MIN;
        } else {
            *out = -(int64_t)acc;
        }
    } else {
        *out = (int64_t)acc;
    }
    return ISURUS_RESP_OK;
}

static inline int isurus_resp_parse_rec(
    isurus_resp_parser_t *p, isurus_resp_value_t *out, size_t depth) {
    uint8_t prefix;
    const uint8_t *line = NULL;
    size_t line_len = 0;
    int rc;

    memset(out, 0, sizeof(*out));
    if (depth > p->limits.max_depth) {
        return ISURUS_RESP_ERR_DEPTH;
    }
    if (p->pos >= p->len) {
        return ISURUS_RESP_INCOMPLETE;
    }
    prefix = p->buf[p->pos++];

    switch (prefix) {
    case '+':
    case '-': {
        uint8_t *copy;
        rc = isurus_resp_read_line(p, &line, &line_len);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        rc = isurus_resp_charge_alloc(p, line_len + 1);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        copy = (uint8_t *)malloc(line_len + 1);
        if (copy == NULL) {
            return ISURUS_RESP_ERR_NOMEM;
        }
        if (line_len > 0) {
            memcpy(copy, line, line_len);
        }
        copy[line_len] = '\0';
        out->type = (prefix == '+') ? ISURUS_RESP_SIMPLE_STRING : ISURUS_RESP_ERROR;
        out->v.str.data = copy;
        out->v.str.len = line_len;
        return ISURUS_RESP_OK;
    }

    case ':': {
        int64_t val = 0;
        rc = isurus_resp_read_line(p, &line, &line_len);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        rc = isurus_resp_parse_i64(line, line_len, &val);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        out->type = ISURUS_RESP_INTEGER;
        out->v.integer = val;
        return ISURUS_RESP_OK;
    }

    case '_': {
        rc = isurus_resp_read_line(p, &line, &line_len);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        if (line_len != 0) {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        out->type = ISURUS_RESP_NULL;
        return ISURUS_RESP_OK;
    }

    case '#': {
        rc = isurus_resp_read_line(p, &line, &line_len);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        if (line_len != 1 || (line[0] != 't' && line[0] != 'f')) {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        out->type = ISURUS_RESP_BOOL;
        out->v.boolean = (line[0] == 't') ? 1 : 0;
        return ISURUS_RESP_OK;
    }

    case '$': {
        int64_t blen = 0;
        size_t ulen;
        uint8_t *copy;
        rc = isurus_resp_read_line(p, &line, &line_len);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        rc = isurus_resp_parse_i64(line, line_len, &blen);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        if (blen == -1) {
            out->type = ISURUS_RESP_NULL;
            return ISURUS_RESP_OK;
        }
        if (blen < -1) {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        if ((uint64_t)blen > (uint64_t)p->limits.max_bulk_len) {
            return ISURUS_RESP_ERR_LIMIT;
        }
        ulen = (size_t)blen;
        if (p->len - p->pos < ulen + 2) {
            if (ulen > SIZE_MAX - 2) {
                return ISURUS_RESP_ERR_LIMIT;
            }
            return ISURUS_RESP_INCOMPLETE;
        }
        if (p->buf[p->pos + ulen] != '\r' || p->buf[p->pos + ulen + 1] != '\n') {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        rc = isurus_resp_charge_alloc(p, ulen + 1);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        copy = (uint8_t *)malloc(ulen + 1);
        if (copy == NULL) {
            return ISURUS_RESP_ERR_NOMEM;
        }
        if (ulen > 0) {
            memcpy(copy, p->buf + p->pos, ulen);
        }
        copy[ulen] = '\0';
        p->pos += ulen + 2;
        out->type = ISURUS_RESP_BULK_STRING;
        out->v.str.data = copy;
        out->v.str.len = ulen;
        return ISURUS_RESP_OK;
    }

    case '*':
    case '%': {
        int64_t count = 0;
        size_t ucount;
        size_t total_items;
        size_t alloc_bytes;
        isurus_resp_value_t *items = NULL;
        size_t i;

        rc = isurus_resp_read_line(p, &line, &line_len);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        rc = isurus_resp_parse_i64(line, line_len, &count);
        if (rc != ISURUS_RESP_OK) {
            return rc;
        }
        if (prefix == '*' && count == -1) {
            out->type = ISURUS_RESP_NULL;
            return ISURUS_RESP_OK;
        }
        if (count < 0) {
            return ISURUS_RESP_ERR_SYNTAX;
        }
        if ((uint64_t)count > (uint64_t)p->limits.max_collection_len) {
            return ISURUS_RESP_ERR_LIMIT;
        }
        ucount = (size_t)count;
        if (prefix == '%') {
            if (ucount > SIZE_MAX / 2) {
                return ISURUS_RESP_ERR_LIMIT;
            }
            total_items = ucount * 2U;
        } else {
            total_items = ucount;
        }

        if (total_items > 0) {
            if (total_items > SIZE_MAX / sizeof(isurus_resp_value_t)) {
                return ISURUS_RESP_ERR_LIMIT;
            }
            alloc_bytes = total_items * sizeof(isurus_resp_value_t);
            rc = isurus_resp_charge_alloc(p, alloc_bytes);
            if (rc != ISURUS_RESP_OK) {
                return rc;
            }
            items = (isurus_resp_value_t *)calloc(total_items, sizeof(isurus_resp_value_t));
            if (items == NULL) {
                return ISURUS_RESP_ERR_NOMEM;
            }
            for (i = 0; i < total_items; i++) {
                rc = isurus_resp_parse_rec(p, &items[i], depth + 1);
                if (rc != ISURUS_RESP_OK) {
                    size_t j;
                    for (j = 0; j < i; j++) {
                        isurus_resp_value_free(&items[j]);
                    }
                    free(items);
                    return rc;
                }
            }
        }
        out->type = (prefix == '*') ? ISURUS_RESP_ARRAY : ISURUS_RESP_MAP;
        out->v.col.items = items;
        out->v.col.count = ucount;
        return ISURUS_RESP_OK;
    }

    default:
        return ISURUS_RESP_ERR_SYNTAX;
    }
}

static inline int isurus_resp_parse(
    const uint8_t *buf, size_t len,
    const isurus_resp_limits_t *limits,
    isurus_resp_value_t *out,
    size_t *consumed) {
    isurus_resp_parser_t p;
    int rc;

    if (out == NULL || consumed == NULL || (len > 0 && buf == NULL)) {
        return ISURUS_RESP_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    *consumed = 0;

    if (len == 0) {
        return ISURUS_RESP_INCOMPLETE;
    }

    p.buf = buf;
    p.len = len;
    p.pos = 0;
    p.alloc_used = 0;
    p.limits = (limits != NULL) ? *limits : isurus_resp_default_limits();

    rc = isurus_resp_parse_rec(&p, out, 0);
    if (rc == ISURUS_RESP_OK) {
        *consumed = p.pos;
    } else {
        isurus_resp_value_free(out);
    }
    return rc;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_CACHE_RESP_H */
