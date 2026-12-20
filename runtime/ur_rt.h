#ifndef UR_RT_H
#define UR_RT_H

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

typedef const char* ur_str;

/* Global Perceus RC telemetry (useful for leak & reuse verification) */
static int64_t ur_rc_live_allocs = 0;
static int64_t ur_rc_in_place_reuses = 0;

static inline int64_t ur_str_len(ur_str s) {
    return s ? (int64_t)strlen(s) : 0;
}

static inline void ur_print(ur_str s) {
    printf("%s\n", s ? s : "");
    fflush(stdout);
}

static inline void ur_print_i64(int64_t n) {
    printf("%lld\n", (long long)n);
    fflush(stdout);
}

static inline void ur_print_bool(bool b) {
    printf("%s\n", b ? "true" : "false");
    fflush(stdout);
}

static inline int64_t ur_rc_live(void) {
    return ur_rc_live_allocs;
}

static inline int64_t ur_rc_reuses(void) {
    return ur_rc_in_place_reuses;
}

static inline int64_t ur_clock_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static inline void ur_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    fprintf(stderr, "UR CONTRACT FAILURE [%s] in %s (line %d): %s\n", kind, fn_name, line, expr);
    exit(101);
}

static inline void ur_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "UR BOUNDS FAILURE: index %lld out of bounds for vec of len %lld\n",
            (long long)idx, (long long)len);
    exit(102);
}

static inline void ur_oom(void) {
    fprintf(stderr, "UR OOM: allocation failed\n");
    exit(103);
}

/* Perceus-style Reference Counting header */
typedef struct {
    uint64_t rc;
} ur_rc_hdr;

/* Optional value template: opt[T] */
#define UR_DEFINE_OPT(NAME, T) \
    typedef struct { \
        bool is_some; \
        T value; \
    } NAME; \
    static inline NAME NAME##_some(T v) { \
        NAME o; o.is_some = true; o.value = v; return o; \
    } \
    static inline NAME NAME##_none(void) { \
        NAME o; memset(&o, 0, sizeof(o)); o.is_some = false; return o; \
    }

/* Result value template: res[T, E] */
#define UR_DEFINE_RES(NAME, T, E) \
    typedef struct { \
        bool is_ok; \
        union { \
            T ok; \
            E err; \
        } data; \
    } NAME; \
    static inline NAME NAME##_ok(T v) { \
        NAME r; r.is_ok = true; r.data.ok = v; return r; \
    } \
    static inline NAME NAME##_err(E e) { \
        NAME r; r.is_ok = false; r.data.err = e; return r; \
    }

/* Perceus-RC Vec template: vec[T] with unique in-place reuse & COW on shared rc > 1 */
#define UR_DEFINE_VEC(NAME, ELEM_T, OPT_T) \
    typedef struct { \
        ur_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        ELEM_T* data; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(void) { \
        NAME b = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!b) ur_oom(); \
        b->hdr.rc = 1; \
        b->len = 0; \
        b->cap = 0; \
        b->data = NULL; \
        ur_rc_live_allocs++; \
        return b; \
    } \
    static inline NAME NAME##_inc(NAME v) { \
        if (v) v->hdr.rc++; \
        return v; \
    } \
    static inline void NAME##_dec(NAME v) { \
        if (!v) return; \
        if (v->hdr.rc > 1) { \
            v->hdr.rc--; \
        } else { \
            free(v->data); \
            free(v); \
            ur_rc_live_allocs--; \
        } \
    } \
    static inline NAME NAME##_ensure_unique(NAME v) { \
        if (v->hdr.rc == 1) { \
            ur_rc_in_place_reuses++; \
            return v; \
        } \
        NAME copy = NAME##_new(); \
        if (v->len > 0) { \
            copy->cap = v->len; \
            copy->len = v->len; \
            copy->data = (ELEM_T*)malloc((size_t)copy->cap * sizeof(ELEM_T)); \
            if (!copy->data) ur_oom(); \
            memcpy(copy->data, v->data, (size_t)v->len * sizeof(ELEM_T)); \
        } \
        NAME##_dec(v); \
        return copy; \
    } \
    static inline NAME NAME##_push(NAME v, ELEM_T elem) { \
        v = NAME##_ensure_unique(v); \
        if (v->len >= v->cap) { \
            int64_t ncap = v->cap == 0 ? 4 : v->cap * 2; \
            ELEM_T* ndata = (ELEM_T*)realloc(v->data, (size_t)ncap * sizeof(ELEM_T)); \
            if (!ndata) ur_oom(); \
            v->data = ndata; \
            v->cap = ncap; \
        } \
        v->data[v->len++] = elem; \
        return v; \
    } \
    static inline OPT_T NAME##_pop(NAME* vp) { \
        NAME v = *vp; \
        if (!v || v->len == 0) return OPT_T##_none(); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        ELEM_T out = v->data[--v->len]; \
        return OPT_T##_some(out); \
    } \
    static inline int64_t NAME##_len(NAME v) { \
        return v ? v->len : 0; \
    } \
    static inline OPT_T NAME##_get(NAME v, int64_t idx) { \
        if (!v || idx < 0 || idx >= v->len) return OPT_T##_none(); \
        return OPT_T##_some(v->data[idx]); \
    } \
    static inline ELEM_T NAME##_at(NAME v, int64_t idx) { \
        if (!v || idx < 0 || idx >= v->len) ur_bounds_fail(idx, v ? v->len : 0); \
        return v->data[idx]; \
    }

/* Structured Concurrency Scope (POSIX threads, automatic lexical join) */
typedef struct {
    pthread_t* threads;
    int64_t len;
    int64_t cap;
} ur_scope;

static inline ur_scope ur_scope_new(void) {
    ur_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void ur_scope_spawn(ur_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        pthread_t* nt = (pthread_t*)realloc(s->threads, (size_t)ncap * sizeof(pthread_t));
        if (!nt) ur_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    if (pthread_create(&s->threads[s->len], NULL, fn, arg) != 0) {
        fprintf(stderr, "UR CONCURRENCY FAILURE: pthread_create failed\n");
        exit(104);
    }
    s->len++;
}

static inline void ur_scope_join(ur_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        pthread_join(s->threads[i], NULL);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}

/* Raw stdlib helpers used by capability-gated builtins (fs_read, fs_write, env_get) */
static inline char* ur_raw_fs_read(ur_str path) {
    FILE* fp = fopen(path ? path : "", "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); ur_oom(); }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static inline int64_t ur_raw_fs_write(ur_str path, ur_str content) {
    FILE* fp = fopen(path ? path : "", "wb");
    if (!fp) return -1;
    size_t len = content ? strlen(content) : 0;
    size_t written = fwrite(content ? content : "", 1, len, fp);
    fclose(fp);
    if (written != len) return -1;
    return (int64_t)written;
}

static inline ur_str ur_raw_env_get(ur_str key) {
    if (!key) return NULL;
    return getenv(key);
}


/* Key equality helpers for map[K, V] */
static inline bool ur_eq_i64(int64_t a, int64_t b) { return a == b; }
static inline bool ur_eq_bool(bool a, bool b) { return a == b; }
static inline bool ur_eq_str(ur_str a, ur_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

/* Perceus-RC Map template: map[K, V] with unique in-place reuse & COW on shared rc > 1 */
#define UR_DEFINE_MAP(NAME, K, V, OPT_V, EQ_FN) \
    typedef struct { \
        K key; \
        V val; \
    } NAME##_entry; \
    typedef struct { \
        ur_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        NAME##_entry* entries; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(void) { \
        NAME m = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!m) ur_oom(); \
        m->hdr.rc = 1; \
        m->len = 0; \
        m->cap = 0; \
        m->entries = NULL; \
        ur_rc_live_allocs++; \
        return m; \
    } \
    static inline NAME NAME##_inc(NAME m) { \
        if (m) m->hdr.rc++; \
        return m; \
    } \
    static inline void NAME##_dec(NAME m) { \
        if (!m) return; \
        if (m->hdr.rc > 1) { \
            m->hdr.rc--; \
        } else { \
            free(m->entries); \
            free(m); \
            ur_rc_live_allocs--; \
        } \
    } \
    static inline NAME NAME##_ensure_unique(NAME m) { \
        if (m->hdr.rc == 1) { \
            ur_rc_in_place_reuses++; \
            return m; \
        } \
        NAME copy = NAME##_new(); \
        if (m->len > 0) { \
            copy->cap = m->len; \
            copy->len = m->len; \
            copy->entries = (NAME##_entry*)malloc((size_t)copy->cap * sizeof(NAME##_entry)); \
            if (!copy->entries) ur_oom(); \
            memcpy(copy->entries, m->entries, (size_t)m->len * sizeof(NAME##_entry)); \
        } \
        NAME##_dec(m); \
        return copy; \
    } \
    static inline NAME NAME##_set(NAME m, K key, V val) { \
        m = NAME##_ensure_unique(m); \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                m->entries[i].val = val; \
                return m; \
            } \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* ne = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!ne) ur_oom(); \
            m->entries = ne; \
            m->cap = ncap; \
        } \
        m->entries[m->len].key = key; \
        m->entries[m->len].val = val; \
        m->len++; \
        return m; \
    } \
    static inline OPT_V NAME##_get(NAME m, K key) { \
        if (!m) return OPT_V##_none(); \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                return OPT_V##_some(m->entries[i].val); \
            } \
        } \
        return OPT_V##_none(); \
    } \
    static inline bool NAME##_has(NAME m, K key) { \
        if (!m) return false; \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) return true; \
        } \
        return false; \
    } \
    static inline OPT_V NAME##_remove(NAME* mp, K key) { \
        NAME m = *mp; \
        if (!m) return OPT_V##_none(); \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                m = NAME##_ensure_unique(m); \
                *mp = m; \
                V old = m->entries[i].val; \
                m->entries[i] = m->entries[m->len - 1]; \
                m->len--; \
                return OPT_V##_some(old); \
            } \
        } \
        return OPT_V##_none(); \
    } \
    static inline int64_t NAME##_len(NAME m) { \
        return m ? m->len : 0; \
    }

#endif /* UR_RT_H */
