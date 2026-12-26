/* Native Full-Text Search & Okapi BM25 Ranking Engine for Isurus (strict ISO C99).
 *
 * Features:
 *   - ASCII case-folding + UTF-8 byte-preserving alphanumeric tokenizer
 *   - Dynamic inverted index with add/update/remove (tombstone & generation safe)
 *   - Okapi BM25 scoring with configurable k1 (default 1.2) and b (default 0.75)
 *   - Pure C99 natural logarithm (no <math.h> / no -lm required; accuracy < 1e-12)
 *   - Query modes: ISURUS_BM25_MODE_OR (default), ISURUS_BM25_MODE_AND
 *   - Prefix term matching (term*)
 *   - Deterministic top-K sorting by (score desc, doc_id asc)
 *   - Zero external dependencies; co-includable with isurus_rt.h
 *   - Compiles cleanly with: cc -std=c99 -Wall -Wextra -Werror -pthread
 */

#ifndef ISURUS_BM25_SEARCH_H
#define ISURUS_BM25_SEARCH_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --- Default Okapi BM25 parameters --- */
#define ISURUS_BM25_DEFAULT_K1 1.2
#define ISURUS_BM25_DEFAULT_B  0.75

/* --- Status codes --- */
#define ISURUS_BM25_OK            0
#define ISURUS_BM25_ERR_ARG      (-1)
#define ISURUS_BM25_ERR_NOMEM    (-2)
#define ISURUS_BM25_ERR_NOTFOUND (-3)

/* --- Query modes --- */
typedef enum {
    ISURUS_BM25_MODE_OR  = 0,
    ISURUS_BM25_MODE_AND = 1
} isurus_bm25_mode_t;

/* --- Search result item --- */
typedef struct {
    uint64_t doc_id;
    double   score;
} isurus_bm25_result_t;

/* --- Internal posting list entry --- */
typedef struct {
    size_t   doc_slot;
    uint32_t doc_gen;
    uint32_t tf;
} isurus_bm25_posting_t;

/* --- Internal term entry --- */
typedef struct {
    char*                  term;
    size_t                 term_len;
    uint64_t               hash;
    size_t                 df;
    isurus_bm25_posting_t* postings;
    size_t                 postings_len;
    size_t                 postings_cap;
} isurus_bm25_term_t;

/* --- Internal document entry --- */
typedef struct {
    uint64_t doc_id;
    uint32_t gen;
    bool     active;
    size_t   length;
    size_t*  term_ids;
    size_t   term_ids_len;
} isurus_bm25_doc_t;

/* --- Dynamic Okapi BM25 inverted index --- */
typedef struct {
    double k1;
    double b;

    size_t doc_count;
    size_t total_dl;
    double avgdl;

    isurus_bm25_doc_t*  docs;
    size_t              docs_len;
    size_t              docs_cap;

    /* Open-addressing map: doc_id -> doc_slot + 1 (0 = empty, ~0 = tombstone) */
    uint64_t* doc_map_keys;
    size_t*   doc_map_vals;
    size_t    doc_map_cap;
    size_t    doc_map_used;

    isurus_bm25_term_t* terms;
    size_t              terms_len;
    size_t              terms_cap;

    /* Open-addressing map: term string -> term_id + 1 (0 = empty) */
    size_t* term_map_vals;
    size_t  term_map_cap;
    size_t  term_map_used;
} isurus_bm25_index_t;

/* ============================================================================
 * Pure C99 natural logarithm (no <math.h> / -lm required)
 * Accurate to < 1e-12 for all finite positive doubles.
 * ============================================================================ */
static inline double isurus_bm25_ln(double x) {
    static const double LN2 = 0.693147180559945309417232121458176568;
    static const double SQRT2 = 1.414213562373095048801688724209698079;
    static const double INV_SQRT2 = 0.707106781186547524400844362104849039;
    int64_t k = 0;
    double m = x;
    double u, u2, u_pow, sum;

    if (!(x > 0.0)) {
        return 0.0;
    }

    /* Coarse range reduction for very large / very small values */
    while (m >= 1024.0) {
        m *= (1.0 / 1024.0);
        k += 10;
    }
    while (m < (1.0 / 1024.0)) {
        m *= 1024.0;
        k -= 10;
    }
    /* Fine range reduction into [1/sqrt(2), sqrt(2)) */
    while (m >= SQRT2) {
        m *= 0.5;
        k += 1;
    }
    while (m < INV_SQRT2) {
        m *= 2.0;
        k -= 1;
    }

    /* atanh series: ln(m) = 2 * sum_{n=0}^{inf} u^(2n+1) / (2n+1), u=(m-1)/(m+1) */
    u = (m - 1.0) / (m + 1.0);
    u2 = u * u;
    u_pow = u;
    sum = u_pow;
    u_pow *= u2; sum += u_pow * (1.0 / 3.0);
    u_pow *= u2; sum += u_pow * (1.0 / 5.0);
    u_pow *= u2; sum += u_pow * (1.0 / 7.0);
    u_pow *= u2; sum += u_pow * (1.0 / 9.0);
    u_pow *= u2; sum += u_pow * (1.0 / 11.0);
    u_pow *= u2; sum += u_pow * (1.0 / 13.0);
    u_pow *= u2; sum += u_pow * (1.0 / 15.0);

    return (2.0 * sum) + ((double)k * LN2);
}

/* ============================================================================
 * Hashing & Tokenizer Helpers
 * ============================================================================ */
static inline uint64_t isurus_bm25_hash_bytes(const char* s, size_t len) {
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static inline uint64_t isurus_bm25_hash_u64(uint64_t x) {
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static inline bool isurus_bm25_is_tok_byte(unsigned char c) {
    if (c >= 0x80u) {
        return true; /* Preserve UTF-8 multi-byte bytes verbatim */
    }
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

static inline unsigned char isurus_bm25_fold_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static inline char* isurus_bm25_dup_lower(const char* s, size_t len) {
    char* out = (char*)malloc(len + 1u);
    size_t i;
    if (!out) return NULL;
    for (i = 0; i < len; i++) {
        out[i] = (char)isurus_bm25_fold_ascii((unsigned char)s[i]);
    }
    out[len] = '\0';
    return out;
}

/* Extract next folded token from text[*pos .. text_len).
 * If allow_prefix is true and the token is immediately followed by '*',
 * *out_is_prefix is set to true and '*' is consumed.
 */
static inline bool isurus_bm25_next_token(
    const char* text,
    size_t text_len,
    size_t* pos,
    bool allow_prefix,
    char** out_tok,
    size_t* out_len,
    bool* out_is_prefix
) {
    size_t p = *pos;
    size_t start, end;
    char* buf;

    if (out_is_prefix) *out_is_prefix = false;

    while (p < text_len && !isurus_bm25_is_tok_byte((unsigned char)text[p])) {
        p++;
    }
    if (p >= text_len) {
        *pos = p;
        return false;
    }

    start = p;
    while (p < text_len && isurus_bm25_is_tok_byte((unsigned char)text[p])) {
        p++;
    }
    end = p;

    if (allow_prefix && p < text_len && text[p] == '*') {
        if (out_is_prefix) *out_is_prefix = true;
        p++;
    }

    buf = isurus_bm25_dup_lower(text + start, end - start);
    if (!buf) {
        *pos = text_len;
        *out_tok = NULL;
        *out_len = 0;
        return false;
    }

    *pos = p;
    *out_tok = buf;
    *out_len = end - start;
    return true;
}

/* ============================================================================
 * Internal Hash Maps
 * ============================================================================ */
#define ISURUS_BM25_MAP_EMPTY     ((size_t)0)
#define ISURUS_BM25_MAP_TOMBSTONE ((size_t)(~(size_t)0))

static inline int isurus_bm25_doc_map_grow(isurus_bm25_index_t* idx, size_t new_cap) {
    uint64_t* keys = (uint64_t*)calloc(new_cap, sizeof(uint64_t));
    size_t* vals = (size_t*)calloc(new_cap, sizeof(size_t));
    size_t mask = new_cap - 1u;
    size_t i;

    if (!keys || !vals) {
        free(keys);
        free(vals);
        return ISURUS_BM25_ERR_NOMEM;
    }

    for (i = 0; i < idx->doc_map_cap; i++) {
        size_t v = idx->doc_map_vals[i];
        if (v != ISURUS_BM25_MAP_EMPTY && v != ISURUS_BM25_MAP_TOMBSTONE) {
            size_t slot = (size_t)(isurus_bm25_hash_u64(idx->doc_map_keys[i]) & mask);
            while (vals[slot] != ISURUS_BM25_MAP_EMPTY) {
                slot = (slot + 1u) & mask;
            }
            keys[slot] = idx->doc_map_keys[i];
            vals[slot] = v;
        }
    }

    free(idx->doc_map_keys);
    free(idx->doc_map_vals);
    idx->doc_map_keys = keys;
    idx->doc_map_vals = vals;
    idx->doc_map_cap = new_cap;
    idx->doc_map_used = idx->doc_count;
    return ISURUS_BM25_OK;
}

static inline bool isurus_bm25_doc_map_find(const isurus_bm25_index_t* idx, uint64_t doc_id, size_t* out_slot) {
    size_t mask, pos;
    if (idx->doc_map_cap == 0) return false;
    mask = idx->doc_map_cap - 1u;
    pos = (size_t)(isurus_bm25_hash_u64(doc_id) & mask);
    for (;;) {
        size_t v = idx->doc_map_vals[pos];
        if (v == ISURUS_BM25_MAP_EMPTY) {
            return false;
        }
        if (v != ISURUS_BM25_MAP_TOMBSTONE && idx->doc_map_keys[pos] == doc_id) {
            *out_slot = v - 1u;
            return true;
        }
        pos = (pos + 1u) & mask;
    }
}

static inline int isurus_bm25_doc_map_put(isurus_bm25_index_t* idx, uint64_t doc_id, size_t doc_slot) {
    size_t mask, pos;
    size_t first_tomb = (size_t)(~(size_t)0);

    if (idx->doc_map_cap == 0 || (idx->doc_map_used + 1u) * 10u >= idx->doc_map_cap * 7u) {
        size_t new_cap = idx->doc_map_cap == 0 ? 32u : idx->doc_map_cap * 2u;
        int rc = isurus_bm25_doc_map_grow(idx, new_cap);
        if (rc != ISURUS_BM25_OK) return rc;
    }

    mask = idx->doc_map_cap - 1u;
    pos = (size_t)(isurus_bm25_hash_u64(doc_id) & mask);
    for (;;) {
        size_t v = idx->doc_map_vals[pos];
        if (v == ISURUS_BM25_MAP_EMPTY) {
            size_t dst = (first_tomb != (size_t)(~(size_t)0)) ? first_tomb : pos;
            idx->doc_map_keys[dst] = doc_id;
            idx->doc_map_vals[dst] = doc_slot + 1u;
            if (first_tomb == (size_t)(~(size_t)0)) {
                idx->doc_map_used++;
            }
            return ISURUS_BM25_OK;
        }
        if (v == ISURUS_BM25_MAP_TOMBSTONE) {
            if (first_tomb == (size_t)(~(size_t)0)) {
                first_tomb = pos;
            }
        } else if (idx->doc_map_keys[pos] == doc_id) {
            idx->doc_map_vals[pos] = doc_slot + 1u;
            return ISURUS_BM25_OK;
        }
        pos = (pos + 1u) & mask;
    }
}

static inline void isurus_bm25_doc_map_erase(isurus_bm25_index_t* idx, uint64_t doc_id) {
    size_t mask, pos;
    if (idx->doc_map_cap == 0) return;
    mask = idx->doc_map_cap - 1u;
    pos = (size_t)(isurus_bm25_hash_u64(doc_id) & mask);
    for (;;) {
        size_t v = idx->doc_map_vals[pos];
        if (v == ISURUS_BM25_MAP_EMPTY) {
            return;
        }
        if (v != ISURUS_BM25_MAP_TOMBSTONE && idx->doc_map_keys[pos] == doc_id) {
            idx->doc_map_vals[pos] = ISURUS_BM25_MAP_TOMBSTONE;
            return;
        }
        pos = (pos + 1u) & mask;
    }
}

static inline int isurus_bm25_term_map_grow(isurus_bm25_index_t* idx, size_t new_cap) {
    size_t* vals = (size_t*)calloc(new_cap, sizeof(size_t));
    size_t mask = new_cap - 1u;
    size_t i;

    if (!vals) return ISURUS_BM25_ERR_NOMEM;

    for (i = 0; i < idx->term_map_cap; i++) {
        size_t v = idx->term_map_vals[i];
        if (v != ISURUS_BM25_MAP_EMPTY) {
            size_t term_id = v - 1u;
            size_t slot = (size_t)(idx->terms[term_id].hash & mask);
            while (vals[slot] != ISURUS_BM25_MAP_EMPTY) {
                slot = (slot + 1u) & mask;
            }
            vals[slot] = v;
        }
    }

    free(idx->term_map_vals);
    idx->term_map_vals = vals;
    idx->term_map_cap = new_cap;
    return ISURUS_BM25_OK;
}

static inline bool isurus_bm25_term_find(const isurus_bm25_index_t* idx, const char* tok, size_t tok_len, uint64_t hash, size_t* out_term_id) {
    size_t mask, pos;
    if (idx->term_map_cap == 0) return false;
    mask = idx->term_map_cap - 1u;
    pos = (size_t)(hash & mask);
    for (;;) {
        size_t v = idx->term_map_vals[pos];
        if (v == ISURUS_BM25_MAP_EMPTY) {
            return false;
        }
        {
            size_t tid = v - 1u;
            const isurus_bm25_term_t* t = &idx->terms[tid];
            if (t->hash == hash && t->term_len == tok_len && memcmp(t->term, tok, tok_len) == 0) {
                *out_term_id = tid;
                return true;
            }
        }
        pos = (pos + 1u) & mask;
    }
}

static inline int isurus_bm25_term_intern(isurus_bm25_index_t* idx, const char* tok, size_t tok_len, uint64_t hash, size_t* out_term_id) {
    size_t tid;
    size_t mask, pos;

    if (isurus_bm25_term_find(idx, tok, tok_len, hash, &tid)) {
        *out_term_id = tid;
        return ISURUS_BM25_OK;
    }

    if (idx->term_map_cap == 0 || (idx->term_map_used + 1u) * 10u >= idx->term_map_cap * 7u) {
        size_t new_cap = idx->term_map_cap == 0 ? 64u : idx->term_map_cap * 2u;
        int rc = isurus_bm25_term_map_grow(idx, new_cap);
        if (rc != ISURUS_BM25_OK) return rc;
    }

    if (idx->terms_len == idx->terms_cap) {
        size_t new_cap = idx->terms_cap == 0 ? 32u : idx->terms_cap * 2u;
        isurus_bm25_term_t* arr = (isurus_bm25_term_t*)realloc(idx->terms, new_cap * sizeof(isurus_bm25_term_t));
        if (!arr) return ISURUS_BM25_ERR_NOMEM;
        idx->terms = arr;
        idx->terms_cap = new_cap;
    }

    tid = idx->terms_len;
    {
        char* copy = (char*)malloc(tok_len + 1u);
        if (!copy) return ISURUS_BM25_ERR_NOMEM;
        memcpy(copy, tok, tok_len);
        copy[tok_len] = '\0';

        idx->terms[tid].term = copy;
        idx->terms[tid].term_len = tok_len;
        idx->terms[tid].hash = hash;
        idx->terms[tid].df = 0;
        idx->terms[tid].postings = NULL;
        idx->terms[tid].postings_len = 0;
        idx->terms[tid].postings_cap = 0;
        idx->terms_len++;
    }

    mask = idx->term_map_cap - 1u;
    pos = (size_t)(hash & mask);
    while (idx->term_map_vals[pos] != ISURUS_BM25_MAP_EMPTY) {
        pos = (pos + 1u) & mask;
    }
    idx->term_map_vals[pos] = tid + 1u;
    idx->term_map_used++;

    *out_term_id = tid;
    return ISURUS_BM25_OK;
}

static inline void isurus_bm25_prune_postings(const isurus_bm25_index_t* idx, isurus_bm25_term_t* t) {
    size_t i, write = 0;
    for (i = 0; i < t->postings_len; i++) {
        const isurus_bm25_posting_t* p = &t->postings[i];
        const isurus_bm25_doc_t* d = &idx->docs[p->doc_slot];
        if (d->active && d->gen == p->doc_gen) {
            t->postings[write++] = *p;
        }
    }
    t->postings_len = write;
}

static inline int isurus_bm25_posting_push(isurus_bm25_index_t* idx, size_t term_id, size_t doc_slot, uint32_t doc_gen, uint32_t tf) {
    isurus_bm25_term_t* t = &idx->terms[term_id];
    if (t->postings_len == t->postings_cap) {
        if (t->postings_len > (t->df * 2u) + 16u) {
            isurus_bm25_prune_postings(idx, t);
        }
    }
    if (t->postings_len == t->postings_cap) {
        size_t new_cap = t->postings_cap == 0 ? 8u : t->postings_cap * 2u;
        isurus_bm25_posting_t* arr = (isurus_bm25_posting_t*)realloc(t->postings, new_cap * sizeof(isurus_bm25_posting_t));
        if (!arr) return ISURUS_BM25_ERR_NOMEM;
        t->postings = arr;
        t->postings_cap = new_cap;
    }
    t->postings[t->postings_len].doc_slot = doc_slot;
    t->postings[t->postings_len].doc_gen = doc_gen;
    t->postings[t->postings_len].tf = tf;
    t->postings_len++;
    t->df++;
    return ISURUS_BM25_OK;
}

/* ============================================================================
 * Public Lifecycle & Indexing API
 * ============================================================================ */
static inline int isurus_bm25_init_params(isurus_bm25_index_t* idx, double k1, double b) {
    if (!idx) return ISURUS_BM25_ERR_ARG;
    if (k1 < 0.0 || b < 0.0 || b > 1.0) return ISURUS_BM25_ERR_ARG;
    memset(idx, 0, sizeof(*idx));
    idx->k1 = k1;
    idx->b = b;
    return ISURUS_BM25_OK;
}

static inline int isurus_bm25_init(isurus_bm25_index_t* idx) {
    return isurus_bm25_init_params(idx, ISURUS_BM25_DEFAULT_K1, ISURUS_BM25_DEFAULT_B);
}

static inline void isurus_bm25_free(isurus_bm25_index_t* idx) {
    size_t i;
    if (!idx) return;
    if (idx->docs) {
        for (i = 0; i < idx->docs_len; i++) {
            free(idx->docs[i].term_ids);
        }
        free(idx->docs);
    }
    if (idx->terms) {
        for (i = 0; i < idx->terms_len; i++) {
            free(idx->terms[i].term);
            free(idx->terms[i].postings);
        }
        free(idx->terms);
    }
    free(idx->doc_map_keys);
    free(idx->doc_map_vals);
    free(idx->term_map_vals);
    memset(idx, 0, sizeof(*idx));
}

static inline void isurus_bm25_recompute_avgdl(isurus_bm25_index_t* idx) {
    if (idx->doc_count == 0) {
        idx->avgdl = 0.0;
    } else {
        idx->avgdl = (double)idx->total_dl / (double)idx->doc_count;
    }
}

static inline int isurus_bm25_remove_doc(isurus_bm25_index_t* idx, uint64_t doc_id) {
    size_t doc_slot;
    isurus_bm25_doc_t* d;
    size_t i;

    if (!idx) return ISURUS_BM25_ERR_ARG;
    if (!isurus_bm25_doc_map_find(idx, doc_id, &doc_slot)) {
        return ISURUS_BM25_ERR_NOTFOUND;
    }

    d = &idx->docs[doc_slot];
    if (!d->active) {
        return ISURUS_BM25_ERR_NOTFOUND;
    }

    for (i = 0; i < d->term_ids_len; i++) {
        size_t tid = d->term_ids[i];
        if (idx->terms[tid].df > 0) {
            idx->terms[tid].df--;
        }
    }

    free(d->term_ids);
    d->term_ids = NULL;
    d->term_ids_len = 0;
    d->active = false;
    d->gen++;

    if (idx->total_dl >= d->length) {
        idx->total_dl -= d->length;
    } else {
        idx->total_dl = 0;
    }
    d->length = 0;

    if (idx->doc_count > 0) {
        idx->doc_count--;
    }
    isurus_bm25_doc_map_erase(idx, doc_id);
    isurus_bm25_recompute_avgdl(idx);
    return ISURUS_BM25_OK;
}

typedef struct {
    size_t   term_id;
    uint32_t tf;
} isurus_bm25_tf_pair_t;

static inline int isurus_bm25_add_doc_n(isurus_bm25_index_t* idx, uint64_t doc_id, const char* text, size_t text_len) {
    size_t pos = 0;
    size_t doc_len = 0;
    isurus_bm25_tf_pair_t* pairs = NULL;
    size_t pairs_len = 0, pairs_cap = 0;
    size_t* doc_term_ids = NULL;
    size_t doc_slot;
    uint32_t doc_gen;
    size_t i;
    int rc = ISURUS_BM25_OK;

    if (!idx || (!text && text_len > 0)) return ISURUS_BM25_ERR_ARG;

    /* If doc_id already exists, remove old version first (tombstone/re-index safe). */
    if (isurus_bm25_doc_map_find(idx, doc_id, &doc_slot)) {
        (void)isurus_bm25_remove_doc(idx, doc_id);
    }

    /* Tokenize document and aggregate term frequencies. */
    while (pos < text_len) {
        char* tok = NULL;
        size_t tok_len = 0;
        uint64_t h;
        size_t tid;
        bool found = false;

        if (!isurus_bm25_next_token(text, text_len, &pos, false, &tok, &tok_len, NULL)) {
            if (tok) free(tok);
            if (pos < text_len) {
                rc = ISURUS_BM25_ERR_NOMEM;
                goto fail;
            }
            break;
        }

        h = isurus_bm25_hash_bytes(tok, tok_len);
        rc = isurus_bm25_term_intern(idx, tok, tok_len, h, &tid);
        free(tok);
        if (rc != ISURUS_BM25_OK) goto fail;

        doc_len++;

        for (i = 0; i < pairs_len; i++) {
            if (pairs[i].term_id == tid) {
                pairs[i].tf++;
                found = true;
                break;
            }
        }
        if (!found) {
            if (pairs_len == pairs_cap) {
                size_t new_cap = pairs_cap == 0 ? 16u : pairs_cap * 2u;
                isurus_bm25_tf_pair_t* arr = (isurus_bm25_tf_pair_t*)realloc(pairs, new_cap * sizeof(isurus_bm25_tf_pair_t));
                if (!arr) {
                    rc = ISURUS_BM25_ERR_NOMEM;
                    goto fail;
                }
                pairs = arr;
                pairs_cap = new_cap;
            }
            pairs[pairs_len].term_id = tid;
            pairs[pairs_len].tf = 1u;
            pairs_len++;
        }
    }

    if (pairs_len > 0) {
        doc_term_ids = (size_t*)malloc(pairs_len * sizeof(size_t));
        if (!doc_term_ids) {
            rc = ISURUS_BM25_ERR_NOMEM;
            goto fail;
        }
    }

    /* Allocate new doc slot (append-only for clean tombstone/generation safety). */
    if (idx->docs_len == idx->docs_cap) {
        size_t new_cap = idx->docs_cap == 0 ? 16u : idx->docs_cap * 2u;
        isurus_bm25_doc_t* arr = (isurus_bm25_doc_t*)realloc(idx->docs, new_cap * sizeof(isurus_bm25_doc_t));
        if (!arr) {
            rc = ISURUS_BM25_ERR_NOMEM;
            goto fail;
        }
        idx->docs = arr;
        idx->docs_cap = new_cap;
    }

    doc_slot = idx->docs_len++;
    doc_gen = 1u;
    idx->docs[doc_slot].doc_id = doc_id;
    idx->docs[doc_slot].gen = doc_gen;
    idx->docs[doc_slot].active = true;
    idx->docs[doc_slot].length = doc_len;
    idx->docs[doc_slot].term_ids = doc_term_ids;
    idx->docs[doc_slot].term_ids_len = pairs_len;
    doc_term_ids = NULL;

    for (i = 0; i < pairs_len; i++) {
        idx->docs[doc_slot].term_ids[i] = pairs[i].term_id;
        rc = isurus_bm25_posting_push(idx, pairs[i].term_id, doc_slot, doc_gen, pairs[i].tf);
        if (rc != ISURUS_BM25_OK) goto fail;
    }

    rc = isurus_bm25_doc_map_put(idx, doc_id, doc_slot);
    if (rc != ISURUS_BM25_OK) goto fail;

    idx->doc_count++;
    idx->total_dl += doc_len;
    isurus_bm25_recompute_avgdl(idx);

    free(pairs);
    return ISURUS_BM25_OK;

fail:
    free(pairs);
    free(doc_term_ids);
    return rc;
}

static inline int isurus_bm25_add_doc(isurus_bm25_index_t* idx, uint64_t doc_id, const char* text) {
    if (!idx || !text) return ISURUS_BM25_ERR_ARG;
    return isurus_bm25_add_doc_n(idx, doc_id, text, strlen(text));
}

/* ============================================================================
 * Query & Okapi BM25 Scoring API
 * ============================================================================ */
typedef struct {
    char*  tok;
    size_t len;
    bool   is_prefix;
} isurus_bm25_qterm_t;

static inline double isurus_bm25_idf(size_t n_docs, size_t df) {
    double n = (double)n_docs;
    double d = (double)df;
    double ratio = (n - d + 0.5) / (d + 0.5);
    if (ratio < -1.0) ratio = 0.0;
    return isurus_bm25_ln(ratio + 1.0);
}

static inline int isurus_bm25_result_cmp(const void* a, const void* b) {
    const isurus_bm25_result_t* ra = (const isurus_bm25_result_t*)a;
    const isurus_bm25_result_t* rb = (const isurus_bm25_result_t*)b;
    if (ra->score > rb->score) return -1;
    if (ra->score < rb->score) return 1;
    if (ra->doc_id < rb->doc_id) return -1;
    if (ra->doc_id > rb->doc_id) return 1;
    return 0;
}

static inline void isurus_bm25_score_term(
    const isurus_bm25_index_t* idx,
    size_t term_id,
    size_t q_idx,
    double* scores,
    size_t* last_q,
    uint32_t* match_count
) {
    const isurus_bm25_term_t* t = &idx->terms[term_id];
    double idf;
    size_t p_idx;

    if (t->df == 0 || idx->doc_count == 0) return;
    idf = isurus_bm25_idf(idx->doc_count, t->df);

    for (p_idx = 0; p_idx < t->postings_len; p_idx++) {
        const isurus_bm25_posting_t* p = &t->postings[p_idx];
        const isurus_bm25_doc_t* d = &idx->docs[p->doc_slot];
        double tf, dl, denom, term_score;

        if (!d->active || d->gen != p->doc_gen) continue;

        tf = (double)p->tf;
        dl = (double)d->length;
        if (idx->avgdl > 0.0) {
            denom = tf + idx->k1 * (1.0 - idx->b + idx->b * (dl / idx->avgdl));
        } else {
            denom = tf + idx->k1;
        }
        term_score = (denom > 0.0) ? (idf * (tf * (idx->k1 + 1.0)) / denom) : 0.0;
        scores[p->doc_slot] += term_score;

        if (last_q[p->doc_slot] != q_idx + 1u) {
            last_q[p->doc_slot] = q_idx + 1u;
            match_count[p->doc_slot]++;
        }
    }
}

/* Search the index and return up to max_results ranked hits in out_results.
 * Returns the number of results written to out_results (0..max_results),
 * or a negative ISURUS_BM25_ERR_* code on error.
 * If total_matches is non-NULL, stores the total number of matching documents
 * before top-K truncation.
 */
static inline int isurus_bm25_search_ex(
    const isurus_bm25_index_t* idx,
    const char* query,
    isurus_bm25_mode_t mode,
    isurus_bm25_result_t* out_results,
    size_t max_results,
    size_t* out_total_matches
) {
    isurus_bm25_qterm_t* qterms = NULL;
    size_t qlen = 0, qcap = 0;
    size_t pos = 0, query_len;
    double* scores = NULL;
    size_t* last_q = NULL;
    uint32_t* match_count = NULL;
    isurus_bm25_result_t* all_hits = NULL;
    size_t hits_len = 0;
    size_t i, j, to_copy;

    if (out_total_matches) *out_total_matches = 0;
    if (!idx || !query) return ISURUS_BM25_ERR_ARG;
    if (max_results > 0 && !out_results) return ISURUS_BM25_ERR_ARG;
    if (idx->doc_count == 0 || idx->docs_len == 0) return 0;

    query_len = strlen(query);
    while (pos < query_len) {
        char* tok = NULL;
        size_t tok_len = 0;
        bool is_prefix = false;
        bool dup = false;

        if (!isurus_bm25_next_token(query, query_len, &pos, true, &tok, &tok_len, &is_prefix)) {
            if (tok) free(tok);
            break;
        }

        /* Deduplicate identical query tokens */
        for (i = 0; i < qlen; i++) {
            if (qterms[i].is_prefix == is_prefix &&
                qterms[i].len == tok_len &&
                memcmp(qterms[i].tok, tok, tok_len) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            free(tok);
            continue;
        }

        if (qlen == qcap) {
            size_t new_cap = qcap == 0 ? 8u : qcap * 2u;
            isurus_bm25_qterm_t* arr = (isurus_bm25_qterm_t*)realloc(qterms, new_cap * sizeof(isurus_bm25_qterm_t));
            if (!arr) {
                free(tok);
                for (i = 0; i < qlen; i++) free(qterms[i].tok);
                free(qterms);
                return ISURUS_BM25_ERR_NOMEM;
            }
            qterms = arr;
            qcap = new_cap;
        }
        qterms[qlen].tok = tok;
        qterms[qlen].len = tok_len;
        qterms[qlen].is_prefix = is_prefix;
        qlen++;
    }

    if (qlen == 0) {
        free(qterms);
        return 0;
    }

    scores = (double*)calloc(idx->docs_len, sizeof(double));
    last_q = (size_t*)calloc(idx->docs_len, sizeof(size_t));
    match_count = (uint32_t*)calloc(idx->docs_len, sizeof(uint32_t));
    if (!scores || !last_q || !match_count) {
        free(scores);
        free(last_q);
        free(match_count);
        for (i = 0; i < qlen; i++) free(qterms[i].tok);
        free(qterms);
        return ISURUS_BM25_ERR_NOMEM;
    }

    for (i = 0; i < qlen; i++) {
        if (qterms[i].is_prefix) {
            for (j = 0; j < idx->terms_len; j++) {
                const isurus_bm25_term_t* t = &idx->terms[j];
                if (t->df > 0 &&
                    t->term_len >= qterms[i].len &&
                    memcmp(t->term, qterms[i].tok, qterms[i].len) == 0) {
                    isurus_bm25_score_term(idx, j, i, scores, last_q, match_count);
                }
            }
        } else {
            uint64_t h = isurus_bm25_hash_bytes(qterms[i].tok, qterms[i].len);
            size_t tid;
            if (isurus_bm25_term_find(idx, qterms[i].tok, qterms[i].len, h, &tid)) {
                isurus_bm25_score_term(idx, tid, i, scores, last_q, match_count);
            }
        }
    }

    all_hits = (isurus_bm25_result_t*)malloc(idx->doc_count * sizeof(isurus_bm25_result_t));
    if (!all_hits) {
        free(scores);
        free(last_q);
        free(match_count);
        for (i = 0; i < qlen; i++) free(qterms[i].tok);
        free(qterms);
        return ISURUS_BM25_ERR_NOMEM;
    }

    for (i = 0; i < idx->docs_len; i++) {
        if (!idx->docs[i].active) continue;
        if (mode == ISURUS_BM25_MODE_AND) {
            if ((size_t)match_count[i] == qlen) {
                all_hits[hits_len].doc_id = idx->docs[i].doc_id;
                all_hits[hits_len].score = scores[i];
                hits_len++;
            }
        } else {
            if (match_count[i] > 0u) {
                all_hits[hits_len].doc_id = idx->docs[i].doc_id;
                all_hits[hits_len].score = scores[i];
                hits_len++;
            }
        }
    }

    if (hits_len > 1u) {
        qsort(all_hits, hits_len, sizeof(isurus_bm25_result_t), isurus_bm25_result_cmp);
    }

    if (out_total_matches) *out_total_matches = hits_len;
    to_copy = hits_len < max_results ? hits_len : max_results;
    if (to_copy > 0 && out_results) {
        memcpy(out_results, all_hits, to_copy * sizeof(isurus_bm25_result_t));
    }

    free(all_hits);
    free(scores);
    free(last_q);
    free(match_count);
    for (i = 0; i < qlen; i++) free(qterms[i].tok);
    free(qterms);
    return (int)to_copy;
}

static inline int isurus_bm25_search(
    const isurus_bm25_index_t* idx,
    const char* query,
    isurus_bm25_mode_t mode,
    isurus_bm25_result_t* out_results,
    size_t max_results
) {
    return isurus_bm25_search_ex(idx, query, mode, out_results, max_results, NULL);
}

#ifdef __cplusplus
}
#endif

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_BM25_SEARCH_H */
