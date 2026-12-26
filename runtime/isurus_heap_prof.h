/* Lightweight, strict ISO C99 heap profiler header for Isurus runtime diagnostics.
 *
 * Features:
 *   - Tracks total allocs/frees, live allocs/bytes, peak bytes, total bytes allocated
 *   - Per-allocation tag tracking for leak reporting (text and JSON)
 *   - Zero external dependencies; compiles cleanly under -std=c99 -Wall -Wextra -Werror
 *   - Optional thread safety via -DISURUS_HEAP_PROF_THREADSAFE (POSIX pthread / Win32 CS)
 *   - Zero-overhead compile-out via -DISURUS_HEAP_PROF_DISABLE=1
 *
 * Usage:
 *   #include "isurus_heap_prof.h"
 *   void* p = ISURUS_HP_MALLOC(128, "vec_i64");
 *   ISURUS_HP_FREE(p);
 *   isurus_hp_dump_report(stderr);
 *   isurus_hp_shutdown();
 */

#ifndef ISURUS_HEAP_PROF_H
#define ISURUS_HEAP_PROF_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t total_allocs;
    uint64_t total_frees;
    uint64_t live_allocs;
    size_t live_bytes;
    size_t peak_bytes;
    uint64_t total_bytes_allocated;
} isurus_hp_stats_t;

#if defined(ISURUS_HEAP_PROF_DISABLE) && ISURUS_HEAP_PROF_DISABLE

static inline void* isurus_hp_alloc(size_t size, const char* tag) {
    (void)tag;
    return malloc(size);
}
static inline void* isurus_hp_calloc(size_t nmemb, size_t size, const char* tag) {
    (void)tag;
    return calloc(nmemb, size);
}
static inline void* isurus_hp_realloc(void* ptr, size_t size, const char* tag) {
    (void)tag;
    return realloc(ptr, size);
}
static inline void isurus_hp_free(void* ptr) {
    free(ptr);
}
static inline void isurus_hp_stats(isurus_hp_stats_t* out) {
    if (out) memset(out, 0, sizeof(*out));
}
static inline void isurus_hp_reset(void) {}
static inline void isurus_hp_shutdown(void) {}
static inline void isurus_hp_dump_report(FILE* out) {
    if (out) fprintf(out, "[isurus_heap_prof] disabled\n");
}
static inline void isurus_hp_dump_json(FILE* out) {
    if (out) fprintf(out, "{\"enabled\":false}\n");
}

#else /* !ISURUS_HEAP_PROF_DISABLE */

#if defined(ISURUS_HEAP_PROF_THREADSAFE)
#  if defined(_WIN32)
#    include <windows.h>
     static CRITICAL_SECTION isurus_hp_cs_;
     static LONG isurus_hp_cs_init_ = 0;
     static inline void isurus_hp_lock(void) {
         if (InterlockedCompareExchange(&isurus_hp_cs_init_, 1, 0) == 0) {
             InitializeCriticalSection(&isurus_hp_cs_);
             InterlockedExchange(&isurus_hp_cs_init_, 2);
         } else {
             while (InterlockedCompareExchange(&isurus_hp_cs_init_, 2, 2) != 2) {}
         }
         EnterCriticalSection(&isurus_hp_cs_);
     }
     static inline void isurus_hp_unlock(void) {
         LeaveCriticalSection(&isurus_hp_cs_);
     }
#  else
#    include <pthread.h>
     static pthread_mutex_t isurus_hp_mu_ = PTHREAD_MUTEX_INITIALIZER;
     static inline void isurus_hp_lock(void) { (void)pthread_mutex_lock(&isurus_hp_mu_); }
     static inline void isurus_hp_unlock(void) { (void)pthread_mutex_unlock(&isurus_hp_mu_); }
#  endif
#else
static inline void isurus_hp_lock(void) {}
static inline void isurus_hp_unlock(void) {}
#endif

typedef struct {
    void* ptr;
    size_t size;
    const char* tag;
    unsigned char state; /* 0 = empty, 1 = occupied, 2 = tombstone */
} isurus_hp_entry_t;

typedef struct {
    isurus_hp_entry_t* tab;
    size_t cap;
    size_t used;
    isurus_hp_stats_t stats;
} isurus_hp_state_t;

static isurus_hp_state_t isurus_hp_g_ = { NULL, 0, 0, { 0, 0, 0, 0, 0, 0 } };

static inline size_t isurus_hp_hash_ptr(const void* ptr) {
    uintptr_t x = (uintptr_t)ptr;
    x ^= x >> 16;
    x *= (uintptr_t)0x45d9f3bU;
    x ^= x >> 16;
    return (size_t)x;
}

static inline int isurus_hp_rehash(size_t new_cap) {
    isurus_hp_entry_t* ntab = (isurus_hp_entry_t*)calloc(new_cap, sizeof(isurus_hp_entry_t));
    size_t i;
    if (!ntab) return 0;
    if (isurus_hp_g_.tab) {
        for (i = 0; i < isurus_hp_g_.cap; i++) {
            if (isurus_hp_g_.tab[i].state == 1) {
                size_t mask = new_cap - 1U;
                size_t idx = isurus_hp_hash_ptr(isurus_hp_g_.tab[i].ptr) & mask;
                while (ntab[idx].state == 1) {
                    idx = (idx + 1U) & mask;
                }
                ntab[idx] = isurus_hp_g_.tab[i];
            }
        }
        free(isurus_hp_g_.tab);
    }
    isurus_hp_g_.tab = ntab;
    isurus_hp_g_.cap = new_cap;
    isurus_hp_g_.used = (size_t)isurus_hp_g_.stats.live_allocs;
    return 1;
}

static inline void isurus_hp_record_alloc(void* ptr, size_t size, const char* tag) {
    size_t mask, idx, first_tomb;
    if (!ptr) return;
    isurus_hp_lock();
    if (isurus_hp_g_.cap == 0 || (isurus_hp_g_.used + 1U) * 10U >= isurus_hp_g_.cap * 7U) {
        size_t next_cap = isurus_hp_g_.cap == 0 ? 128U : isurus_hp_g_.cap * 2U;
        if (!isurus_hp_rehash(next_cap)) {
            isurus_hp_unlock();
            return;
        }
    }
    mask = isurus_hp_g_.cap - 1U;
    idx = isurus_hp_hash_ptr(ptr) & mask;
    first_tomb = isurus_hp_g_.cap;
    while (isurus_hp_g_.tab[idx].state != 0) {
        if (isurus_hp_g_.tab[idx].state == 1 && isurus_hp_g_.tab[idx].ptr == ptr) {
            size_t old_sz = isurus_hp_g_.tab[idx].size;
            if (isurus_hp_g_.stats.live_bytes >= old_sz) {
                isurus_hp_g_.stats.live_bytes -= old_sz;
            }
            isurus_hp_g_.tab[idx].size = size;
            isurus_hp_g_.tab[idx].tag = tag ? tag : "untagged";
            isurus_hp_g_.stats.live_bytes += size;
            if (isurus_hp_g_.stats.live_bytes > isurus_hp_g_.stats.peak_bytes) {
                isurus_hp_g_.stats.peak_bytes = isurus_hp_g_.stats.live_bytes;
            }
            isurus_hp_unlock();
            return;
        }
        if (isurus_hp_g_.tab[idx].state == 2 && first_tomb == isurus_hp_g_.cap) {
            first_tomb = idx;
        }
        idx = (idx + 1U) & mask;
    }
    if (first_tomb != isurus_hp_g_.cap) {
        idx = first_tomb;
    } else {
        isurus_hp_g_.used++;
    }
    isurus_hp_g_.tab[idx].ptr = ptr;
    isurus_hp_g_.tab[idx].size = size;
    isurus_hp_g_.tab[idx].tag = tag ? tag : "untagged";
    isurus_hp_g_.tab[idx].state = 1;

    isurus_hp_g_.stats.total_allocs++;
    isurus_hp_g_.stats.live_allocs++;
    isurus_hp_g_.stats.live_bytes += size;
    isurus_hp_g_.stats.total_bytes_allocated += (uint64_t)size;
    if (isurus_hp_g_.stats.live_bytes > isurus_hp_g_.stats.peak_bytes) {
        isurus_hp_g_.stats.peak_bytes = isurus_hp_g_.stats.live_bytes;
    }
    isurus_hp_unlock();
}

static inline size_t isurus_hp_record_free(void* ptr) {
    size_t mask, idx, old_sz = 0;
    if (!ptr) return 0;
    isurus_hp_lock();
    if (isurus_hp_g_.cap == 0 || !isurus_hp_g_.tab) {
        isurus_hp_unlock();
        return 0;
    }
    mask = isurus_hp_g_.cap - 1U;
    idx = isurus_hp_hash_ptr(ptr) & mask;
    while (isurus_hp_g_.tab[idx].state != 0) {
        if (isurus_hp_g_.tab[idx].state == 1 && isurus_hp_g_.tab[idx].ptr == ptr) {
            old_sz = isurus_hp_g_.tab[idx].size;
            isurus_hp_g_.tab[idx].ptr = NULL;
            isurus_hp_g_.tab[idx].size = 0;
            isurus_hp_g_.tab[idx].tag = NULL;
            isurus_hp_g_.tab[idx].state = 2;
            isurus_hp_g_.stats.total_frees++;
            if (isurus_hp_g_.stats.live_allocs > 0) {
                isurus_hp_g_.stats.live_allocs--;
            }
            if (isurus_hp_g_.stats.live_bytes >= old_sz) {
                isurus_hp_g_.stats.live_bytes -= old_sz;
            } else {
                isurus_hp_g_.stats.live_bytes = 0;
            }
            break;
        }
        idx = (idx + 1U) & mask;
    }
    isurus_hp_unlock();
    return old_sz;
}

static inline void* isurus_hp_alloc(size_t size, const char* tag) {
    void* p = malloc(size > 0 ? size : 1U);
    if (p) {
        isurus_hp_record_alloc(p, size, tag);
    }
    return p;
}

static inline void* isurus_hp_calloc(size_t nmemb, size_t size, const char* tag) {
    size_t total;
    void* p;
    if (nmemb != 0 && size > SIZE_MAX / nmemb) {
        return NULL;
    }
    total = nmemb * size;
    p = calloc(nmemb > 0 ? nmemb : 1U, size > 0 ? size : 1U);
    if (p) {
        isurus_hp_record_alloc(p, total, tag);
    }
    return p;
}

static inline void isurus_hp_free(void* ptr) {
    if (!ptr) return;
    (void)isurus_hp_record_free(ptr);
    free(ptr);
}

static inline void* isurus_hp_realloc(void* ptr, size_t size, const char* tag) {
    void* np;
    int had_entry = 0;
    size_t old_sz = 0;
    const char* old_tag = NULL;
    uintptr_t old_addr = (uintptr_t)ptr;
    if (!ptr) {
        return isurus_hp_alloc(size, tag);
    }
    if (size == 0) {
        isurus_hp_free(ptr);
        return NULL;
    }
    isurus_hp_lock();
    if (isurus_hp_g_.cap > 0 && isurus_hp_g_.tab) {
        size_t mask = isurus_hp_g_.cap - 1U;
        size_t idx = isurus_hp_hash_ptr((const void*)old_addr) & mask;
        while (isurus_hp_g_.tab[idx].state != 0) {
            if (isurus_hp_g_.tab[idx].state == 1 && (uintptr_t)isurus_hp_g_.tab[idx].ptr == old_addr) {
                had_entry = 1;
                old_sz = isurus_hp_g_.tab[idx].size;
                old_tag = isurus_hp_g_.tab[idx].tag;
                isurus_hp_g_.tab[idx].ptr = NULL;
                isurus_hp_g_.tab[idx].size = 0;
                isurus_hp_g_.tab[idx].tag = NULL;
                isurus_hp_g_.tab[idx].state = 2;
                if (isurus_hp_g_.stats.live_allocs > 0) {
                    isurus_hp_g_.stats.live_allocs--;
                }
                if (isurus_hp_g_.stats.live_bytes >= old_sz) {
                    isurus_hp_g_.stats.live_bytes -= old_sz;
                } else {
                    isurus_hp_g_.stats.live_bytes = 0;
                }
                if (isurus_hp_g_.stats.total_allocs > 0) {
                    isurus_hp_g_.stats.total_allocs--;
                }
                isurus_hp_g_.stats.total_bytes_allocated -=
                    (isurus_hp_g_.stats.total_bytes_allocated >= (uint64_t)old_sz)
                        ? (uint64_t)old_sz
                        : isurus_hp_g_.stats.total_bytes_allocated;
                break;
            }
            idx = (idx + 1U) & mask;
        }
    }
    isurus_hp_unlock();

    np = realloc(ptr, size);
    if (!np) {
        if (had_entry) {
            isurus_hp_record_alloc((void*)old_addr, old_sz, old_tag);
        }
        return NULL;
    }
    isurus_hp_record_alloc(np, size, tag ? tag : (had_entry ? old_tag : NULL));
    return np;
}

static inline void isurus_hp_stats(isurus_hp_stats_t* out) {
    if (!out) return;
    isurus_hp_lock();
    *out = isurus_hp_g_.stats;
    isurus_hp_unlock();
}

static inline void isurus_hp_reset(void) {
    isurus_hp_lock();
    if (isurus_hp_g_.tab) {
        memset(isurus_hp_g_.tab, 0, isurus_hp_g_.cap * sizeof(isurus_hp_entry_t));
    }
    isurus_hp_g_.used = 0;
    memset(&isurus_hp_g_.stats, 0, sizeof(isurus_hp_g_.stats));
    isurus_hp_unlock();
}

static inline void isurus_hp_shutdown(void) {
    isurus_hp_lock();
    free(isurus_hp_g_.tab);
    isurus_hp_g_.tab = NULL;
    isurus_hp_g_.cap = 0;
    isurus_hp_g_.used = 0;
    memset(&isurus_hp_g_.stats, 0, sizeof(isurus_hp_g_.stats));
    isurus_hp_unlock();
}

static inline void isurus_hp_dump_report(FILE* out) {
    size_t i;
    if (!out) return;
    isurus_hp_lock();
    fprintf(out,
            "[isurus_heap_prof] total_allocs=%llu total_frees=%llu live_allocs=%llu "
            "live_bytes=%lu peak_bytes=%lu total_bytes=%llu\n",
            (unsigned long long)isurus_hp_g_.stats.total_allocs,
            (unsigned long long)isurus_hp_g_.stats.total_frees,
            (unsigned long long)isurus_hp_g_.stats.live_allocs,
            (unsigned long)isurus_hp_g_.stats.live_bytes,
            (unsigned long)isurus_hp_g_.stats.peak_bytes,
            (unsigned long long)isurus_hp_g_.stats.total_bytes_allocated);
    if (isurus_hp_g_.stats.live_allocs > 0 && isurus_hp_g_.tab) {
        fprintf(out, "[isurus_heap_prof] live allocations:\n");
        for (i = 0; i < isurus_hp_g_.cap; i++) {
            if (isurus_hp_g_.tab[i].state == 1) {
                fprintf(out, "  - tag=%s size=%lu ptr=%p\n",
                        isurus_hp_g_.tab[i].tag ? isurus_hp_g_.tab[i].tag : "untagged",
                        (unsigned long)isurus_hp_g_.tab[i].size,
                        isurus_hp_g_.tab[i].ptr);
            }
        }
    }
    isurus_hp_unlock();
}

static inline void isurus_hp_write_json_escaped(FILE* out, const char* s) {
    const unsigned char* p = (const unsigned char*)(s ? s : "untagged");
    fputc('"', out);
    while (*p) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', out);
            fputc((int)*p, out);
        } else if (*p < 0x20U) {
            fprintf(out, "\\u%04x", (unsigned int)*p);
        } else {
            fputc((int)*p, out);
        }
        p++;
    }
    fputc('"', out);
}

static inline void isurus_hp_dump_json(FILE* out) {
    size_t i;
    int first = 1;
    if (!out) return;
    isurus_hp_lock();
    fprintf(out,
            "{\"enabled\":true,\"total_allocs\":%llu,\"total_frees\":%llu,"
            "\"live_allocs\":%llu,\"live_bytes\":%lu,\"peak_bytes\":%lu,"
            "\"total_bytes_allocated\":%llu,\"leaks\":[",
            (unsigned long long)isurus_hp_g_.stats.total_allocs,
            (unsigned long long)isurus_hp_g_.stats.total_frees,
            (unsigned long long)isurus_hp_g_.stats.live_allocs,
            (unsigned long)isurus_hp_g_.stats.live_bytes,
            (unsigned long)isurus_hp_g_.stats.peak_bytes,
            (unsigned long long)isurus_hp_g_.stats.total_bytes_allocated);
    if (isurus_hp_g_.tab) {
        for (i = 0; i < isurus_hp_g_.cap; i++) {
            if (isurus_hp_g_.tab[i].state == 1) {
                if (!first) fputc(',', out);
                first = 0;
                fputs("{\"tag\":", out);
                isurus_hp_write_json_escaped(out, isurus_hp_g_.tab[i].tag);
                fprintf(out, ",\"size\":%lu}", (unsigned long)isurus_hp_g_.tab[i].size);
            }
        }
    }
    fputs("]}\n", out);
    isurus_hp_unlock();
}

#endif /* ISURUS_HEAP_PROF_DISABLE */

#define ISURUS_HP_MALLOC(sz, tag)      isurus_hp_alloc((sz), (tag))
#define ISURUS_HP_CALLOC(n, sz, tag)   isurus_hp_calloc((n), (sz), (tag))
#define ISURUS_HP_REALLOC(p, sz, tag)  isurus_hp_realloc((p), (sz), (tag))
#define ISURUS_HP_FREE(p)              isurus_hp_free((p))

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_HEAP_PROF_H */
