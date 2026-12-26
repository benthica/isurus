/* isurus-searchd — Hybrid Full-Text BM25 + Geospatial Discovery Engine Core.
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, NO -lm required.
 *
 * Composes:
 *   - runtime/isurus_rt.h
 *   - runtime/isurus_bm25_search.h
 *   - runtime/isurus_geo.h
 *   - runtime/isurus_feature_flags.h
 *   - runtime/isurus_json_schema_patch.h (RFC 9457 Problem Details + strict JSON)
 */

#ifndef ISURUS_SEARCHD_CORE_H
#define ISURUS_SEARCHD_CORE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"
#include "isurus_bm25_search.h"
#include "isurus_geo.h"
#include "isurus_feature_flags.h"
#include "isurus_json_schema_patch.h"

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

/* --- Constants --- */
#define ISURUS_SEARCHD_FLAG_KEY            "hybrid_ranking"
#define ISURUS_SEARCHD_DEFAULT_GEOHASH_PREC 7
#define ISURUS_SEARCHD_DEFAULT_TEXT_WEIGHT  0.70
#define ISURUS_SEARCHD_DEFAULT_GEO_WEIGHT   0.30
#define ISURUS_SEARCHD_DEFAULT_DECAY_M      1500.0
#define ISURUS_SEARCHD_MAX_TITLE_LEN        512u
#define ISURUS_SEARCHD_MAX_BODY_LEN         4096u
#define ISURUS_SEARCHD_PROBLEM_BUF_SIZE     1024u

/* --- Status codes --- */
#define ISURUS_SEARCHD_OK             0
#define ISURUS_SEARCHD_ERR_ARG       (-1)
#define ISURUS_SEARCHD_ERR_NOMEM     (-2)
#define ISURUS_SEARCHD_ERR_NOTFOUND  (-3)
#define ISURUS_SEARCHD_ERR_BAD_GEO   (-4)
#define ISURUS_SEARCHD_ERR_BAD_QUERY (-5)
#define ISURUS_SEARCHD_ERR_BUF_SMALL (-6)

/* --- Ranking weights resolved from Feature Flag A/B evaluation --- */
typedef struct {
    double            text_weight;
    double            geo_weight;
    double            decay_scale_m;
    char              variant[ISURUS_FF_MAX_ID];
    isurus_ff_reason_t reason;
    uint32_t          bucket_bps;
    bool              flag_enabled;
} isurus_searchd_weights_t;

/* --- Indexed document metadata --- */
typedef struct {
    uint64_t doc_id;
    char*    title;
    char*    body;
    double   lat;
    double   lon;
    char     geohash[ISURUS_GEO_HASH_BUF_SIZE];
    bool     active;
} isurus_searchd_doc_t;

/* --- Query request --- */
typedef struct {
    const char*        query;
    isurus_bm25_mode_t mode;
    bool               has_geo;
    double             lat;
    double             lon;
    double             radius_m;
    size_t             limit;
    const char*        subject_key;
    const char*        region;
    const char*        tier;
    const char*        app_version;
} isurus_searchd_query_t;

/* --- Ranked search hit --- */
typedef struct {
    uint64_t    doc_id;
    const char* title;
    const char* body;
    double      lat;
    double      lon;
    const char* geohash;
    double      distance_m;   /* -1.0 if non-geo query */
    double      bm25_score;
    double      geo_score;    /* 1 / (1 + distance_m / decay_scale_m) */
    double      hybrid_score;
} isurus_searchd_hit_t;

/* --- Engine state --- */
typedef struct {
    isurus_bm25_index_t      bm25;
    isurus_geo_index_t       geo;
    isurus_ff_store_t        flags;
    isurus_searchd_doc_t*    docs;
    size_t                   docs_len;
    size_t                   docs_cap;
    size_t                   active_count;
    int                      geohash_precision;
    isurus_searchd_weights_t default_weights;

    /* Open-addressing map: doc_id -> docs slot + 1 (0 = empty, SIZE_MAX = tombstone) */
    uint64_t* map_keys;
    size_t*   map_vals;
    size_t    map_cap;
    size_t    map_used;
} isurus_searchd_t;

/* ============================================================================
 * Internal buffer writer & JSON escaping helpers
 * ============================================================================ */
typedef struct {
    char*  buf;
    size_t cap;
    size_t pos;
    bool   overflow;
} isurus_searchd_writer_t;

static inline void isurus_searchd__w_char(isurus_searchd_writer_t* w, char c) {
    if (w->pos + 1u < w->cap) {
        w->buf[w->pos] = c;
        w->buf[w->pos + 1u] = '\0';
    } else {
        w->overflow = true;
    }
    w->pos++;
}

static inline void isurus_searchd__w_raw(isurus_searchd_writer_t* w, const char* s, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        isurus_searchd__w_char(w, s[i]);
    }
}

static inline void isurus_searchd__w_cstr(isurus_searchd_writer_t* w, const char* s) {
    if (s) isurus_searchd__w_raw(w, s, strlen(s));
}

static inline void isurus_searchd__w_json_str(isurus_searchd_writer_t* w, const char* s) {
    static const char hex[] = "0123456789abcdef";
    const unsigned char* p = (const unsigned char*)(s ? s : "");
    isurus_searchd__w_char(w, '"');
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
            case '"':  isurus_searchd__w_raw(w, "\\\"", 2u); break;
            case '\\': isurus_searchd__w_raw(w, "\\\\", 2u); break;
            case '\b': isurus_searchd__w_raw(w, "\\b", 2u);  break;
            case '\f': isurus_searchd__w_raw(w, "\\f", 2u);  break;
            case '\n': isurus_searchd__w_raw(w, "\\n", 2u);  break;
            case '\r': isurus_searchd__w_raw(w, "\\r", 2u);  break;
            case '\t': isurus_searchd__w_raw(w, "\\t", 2u);  break;
            default:
                if (c < 0x20u) {
                    char esc[6];
                    esc[0] = '\\'; esc[1] = 'u'; esc[2] = '0'; esc[3] = '0';
                    esc[4] = hex[(c >> 4) & 0x0Fu];
                    esc[5] = hex[c & 0x0Fu];
                    isurus_searchd__w_raw(w, esc, 6u);
                } else {
                    isurus_searchd__w_char(w, (char)c);
                }
                break;
        }
    }
    isurus_searchd__w_char(w, '"');
}

static inline void isurus_searchd__w_double(isurus_searchd_writer_t* w, double v, int prec) {
    char tmp[64];
    int n;
    if (!isurus_geo_isfinite(v)) {
        isurus_searchd__w_raw(w, "0", 1u);
        return;
    }
    if (prec == 6) {
        n = snprintf(tmp, sizeof(tmp), "%.6f", v);
    } else if (prec == 2) {
        n = snprintf(tmp, sizeof(tmp), "%.2f", v);
    } else {
        n = snprintf(tmp, sizeof(tmp), "%.4f", v);
    }
    if (n > 0) {
        isurus_searchd__w_raw(w, tmp, (size_t)n);
    }
}

static inline void isurus_searchd__w_u64(isurus_searchd_writer_t* w, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n > 0) {
        isurus_searchd__w_raw(w, tmp, (size_t)n);
    }
}

/* ============================================================================
 * RFC 9457 Problem Details helper (delegates to isurus_json_schema_patch.h)
 * ============================================================================ */
static inline int isurus_searchd_format_problem_json(
    int status,
    const char* type_uri,
    const char* title,
    const char* detail,
    const char* instance,
    char* out,
    size_t out_cap,
    size_t* out_len
) {
    isurus_jsp_problem_t p;
    isurus_jsp_status_t st;
    memset(&p, 0, sizeof(p));
    p.type = type_uri ? type_uri : "about:blank";
    p.title = title;
    p.status = status;
    p.detail = detail;
    p.instance = instance;
    st = isurus_jsp_problem_serialize(&p, out, out_cap, out_len);
    if (st == ISURUS_JSP_ERR_BUFFER_TOO_SMALL) {
        return ISURUS_SEARCHD_ERR_BUF_SMALL;
    }
    return (st == ISURUS_JSP_OK) ? ISURUS_SEARCHD_OK : ISURUS_SEARCHD_ERR_ARG;
}

/* ============================================================================
 * Feature flag ranking weight parser & evaluator
 * ============================================================================ */
static inline void isurus_searchd__str_copy(char* dst, size_t cap, const char* src) {
    size_t n;
    if (!dst || cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline char* isurus_searchd__strdup(const char* s) {
    size_t len;
    char* copy;
    if (!s) s = "";
    len = strlen(s);
    copy = (char*)malloc(len + 1u);
    if (!copy) return NULL;
    memcpy(copy, s, len + 1u);
    return copy;
}

/* Parse payload of the form "tw=0.40;gw=0.60;decay=800". */
static inline void isurus_searchd_parse_weight_payload(
    const char* payload,
    isurus_searchd_weights_t* w
) {
    const char* p = payload;
    if (!payload || !w) return;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ';') p++;
        if (strncmp(p, "tw=", 3u) == 0) {
            char* endp = NULL;
            double v = strtod(p + 3, &endp);
            if (endp != p + 3 && isurus_geo_isfinite(v) && v >= 0.0) {
                w->text_weight = v;
            }
            p = endp ? endp : p + 3;
        } else if (strncmp(p, "gw=", 3u) == 0) {
            char* endp = NULL;
            double v = strtod(p + 3, &endp);
            if (endp != p + 3 && isurus_geo_isfinite(v) && v >= 0.0) {
                w->geo_weight = v;
            }
            p = endp ? endp : p + 3;
        } else if (strncmp(p, "decay=", 6u) == 0) {
            char* endp = NULL;
            double v = strtod(p + 6, &endp);
            if (endp != p + 6 && isurus_geo_isfinite(v) && v > 0.0) {
                w->decay_scale_m = v;
            }
            p = endp ? endp : p + 6;
        } else {
            while (*p != '\0' && *p != ';') p++;
        }
    }
}

static inline int isurus_searchd_init_default_flags(isurus_searchd_t* sd) {
    isurus_ff_err_t rc;
    if (!sd) return ISURUS_SEARCHD_ERR_ARG;

    isurus_ff_store_init(&sd->flags);
    rc = isurus_ff_add_flag(&sd->flags, ISURUS_SEARCHD_FLAG_KEY, "searchd-v1", true, "control");
    if (rc != ISURUS_FF_OK) return ISURUS_SEARCHD_ERR_ARG;

    /* A/B experiment: 50% text-heavy control, 50% geo-heavy treatment */
    rc = isurus_ff_add_variant(&sd->flags, ISURUS_SEARCHD_FLAG_KEY,
                               "control", 5000u, true,
                               "tw=0.75;gw=0.25;decay=1500");
    if (rc != ISURUS_FF_OK) return ISURUS_SEARCHD_ERR_ARG;

    rc = isurus_ff_add_variant(&sd->flags, ISURUS_SEARCHD_FLAG_KEY,
                               "geo_heavy", 5000u, true,
                               "tw=0.35;gw=0.65;decay=800");
    if (rc != ISURUS_FF_OK) return ISURUS_SEARCHD_ERR_ARG;

    return ISURUS_SEARCHD_OK;
}

static inline void isurus_searchd_resolve_weights(
    const isurus_searchd_t* sd,
    const char* subject_key,
    const char* region,
    const char* tier,
    const char* app_version,
    isurus_searchd_weights_t* out
) {
    isurus_ff_context_t ctx;
    isurus_ff_eval_t ev;

    *out = sd->default_weights;
    out->reason = ISURUS_FF_REASON_DEFAULT;
    out->bucket_bps = 0u;
    out->flag_enabled = false;

    isurus_ff_context_init(&ctx, (subject_key && subject_key[0] != '\0') ? subject_key : "anon");
    if (region && region[0] != '\0') {
        (void)isurus_ff_context_set_attr(&ctx, "region", region);
    }
    if (tier && tier[0] != '\0') {
        (void)isurus_ff_context_set_attr(&ctx, "tier", tier);
    }
    if (app_version && app_version[0] != '\0') {
        (void)isurus_ff_context_set_attr(&ctx, "app_version", app_version);
    }

    ev = isurus_ff_evaluate(&sd->flags, ISURUS_SEARCHD_FLAG_KEY, &ctx);
    out->reason = ev.reason;
    out->bucket_bps = ev.bucket_bps;
    out->flag_enabled = ev.enabled;

    if (ev.reason != ISURUS_FF_REASON_FLAG_NOT_FOUND && ev.variant[0] != '\0') {
        isurus_searchd__str_copy(out->variant, sizeof(out->variant), ev.variant);
    }
    if (ev.payload[0] != '\0') {
        isurus_searchd_parse_weight_payload(ev.payload, out);
    } else if (strcmp(ev.variant, "geo_heavy") == 0) {
        isurus_searchd_parse_weight_payload("tw=0.35;gw=0.65;decay=800", out);
    } else if (strcmp(ev.variant, "control") == 0) {
        isurus_searchd_parse_weight_payload("tw=0.75;gw=0.25;decay=1500", out);
    }
}

/* ============================================================================
 * Internal doc map helpers
 * ============================================================================ */
static inline uint64_t isurus_searchd__hash_u64(uint64_t x) {
    return isurus_geo_hash_u64(x);
}

static inline int isurus_searchd__map_rehash(isurus_searchd_t* sd, size_t new_cap) {
    uint64_t* new_keys = (uint64_t*)malloc(new_cap * sizeof(uint64_t));
    size_t*   new_vals = (size_t*)calloc(new_cap, sizeof(size_t));
    size_t mask = new_cap - 1u;
    size_t i, used = 0u;

    if (!new_keys || !new_vals) {
        free(new_keys);
        free(new_vals);
        return ISURUS_SEARCHD_ERR_NOMEM;
    }
    for (i = 0u; i < sd->docs_len; i++) {
        size_t pos;
        if (!sd->docs[i].active) continue;
        pos = (size_t)(isurus_searchd__hash_u64(sd->docs[i].doc_id) & mask);
        while (new_vals[pos] != 0u) pos = (pos + 1u) & mask;
        new_keys[pos] = sd->docs[i].doc_id;
        new_vals[pos] = i + 1u;
        used++;
    }
    free(sd->map_keys);
    free(sd->map_vals);
    sd->map_keys = new_keys;
    sd->map_vals = new_vals;
    sd->map_cap = new_cap;
    sd->map_used = used;
    return ISURUS_SEARCHD_OK;
}

static inline size_t isurus_searchd__map_find(const isurus_searchd_t* sd, uint64_t doc_id, bool* out_found) {
    size_t mask, pos, first_tomb = SIZE_MAX;
    *out_found = false;
    if (sd->map_cap == 0u) return SIZE_MAX;
    mask = sd->map_cap - 1u;
    pos = (size_t)(isurus_searchd__hash_u64(doc_id) & mask);
    for (;;) {
        size_t val = sd->map_vals[pos];
        if (val == 0u) {
            return first_tomb != SIZE_MAX ? first_tomb : pos;
        }
        if (val == SIZE_MAX) {
            if (first_tomb == SIZE_MAX) first_tomb = pos;
        } else if (sd->map_keys[pos] == doc_id) {
            *out_found = true;
            return pos;
        }
        pos = (pos + 1u) & mask;
    }
}

/* ============================================================================
 * Public Lifecycle & Document Indexing API
 * ============================================================================ */
static inline int isurus_searchd_init(isurus_searchd_t* sd, int geohash_precision) {
    int rc;
    if (!sd) return ISURUS_SEARCHD_ERR_ARG;
    if (geohash_precision < ISURUS_GEO_HASH_MIN_PRECISION ||
        geohash_precision > ISURUS_GEO_HASH_MAX_PRECISION) {
        geohash_precision = ISURUS_SEARCHD_DEFAULT_GEOHASH_PREC;
    }
    memset(sd, 0, sizeof(*sd));
    sd->geohash_precision = geohash_precision;
    sd->default_weights.text_weight = ISURUS_SEARCHD_DEFAULT_TEXT_WEIGHT;
    sd->default_weights.geo_weight = ISURUS_SEARCHD_DEFAULT_GEO_WEIGHT;
    sd->default_weights.decay_scale_m = ISURUS_SEARCHD_DEFAULT_DECAY_M;
    isurus_searchd__str_copy(sd->default_weights.variant,
                             sizeof(sd->default_weights.variant), "control");

    rc = isurus_bm25_init(&sd->bm25);
    if (rc != ISURUS_BM25_OK) return ISURUS_SEARCHD_ERR_NOMEM;

    rc = isurus_geo_index_init(&sd->geo);
    if (rc != ISURUS_GEO_OK) {
        isurus_bm25_free(&sd->bm25);
        return ISURUS_SEARCHD_ERR_NOMEM;
    }

    rc = isurus_searchd_init_default_flags(sd);
    if (rc != ISURUS_SEARCHD_OK) {
        isurus_geo_index_free(&sd->geo);
        isurus_bm25_free(&sd->bm25);
        return rc;
    }
    return ISURUS_SEARCHD_OK;
}

static inline void isurus_searchd_free(isurus_searchd_t* sd) {
    size_t i;
    if (!sd) return;
    isurus_bm25_free(&sd->bm25);
    isurus_geo_index_free(&sd->geo);
    for (i = 0u; i < sd->docs_len; i++) {
        free(sd->docs[i].title);
        free(sd->docs[i].body);
    }
    free(sd->docs);
    free(sd->map_keys);
    free(sd->map_vals);
    memset(sd, 0, sizeof(*sd));
}

static inline size_t isurus_searchd_count(const isurus_searchd_t* sd) {
    return sd ? sd->active_count : 0u;
}

static inline const isurus_searchd_doc_t* isurus_searchd_get(const isurus_searchd_t* sd, uint64_t doc_id) {
    bool found = false;
    size_t pos;
    if (!sd) return NULL;
    pos = isurus_searchd__map_find(sd, doc_id, &found);
    if (!found) return NULL;
    return &sd->docs[sd->map_vals[pos] - 1u];
}

static inline int isurus_searchd_upsert(
    isurus_searchd_t* sd,
    uint64_t doc_id,
    const char* title,
    const char* body,
    double lat,
    double lon
) {
    char geohash[ISURUS_GEO_HASH_BUF_SIZE];
    char* title_copy = NULL;
    char* body_copy = NULL;
    char* combined = NULL;
    size_t tlen, blen, clen;
    bool found = false;
    size_t pos;
    int rc;

    if (!sd || !title || !body) return ISURUS_SEARCHD_ERR_ARG;
    if (!isurus_geo_valid_latlon(lat, lon)) return ISURUS_SEARCHD_ERR_BAD_GEO;

    rc = isurus_geo_hash_encode(lat, lon, sd->geohash_precision, geohash, sizeof(geohash));
    if (rc != ISURUS_GEO_OK) return ISURUS_SEARCHD_ERR_BAD_GEO;

    tlen = strlen(title);
    blen = strlen(body);
    /* Boost title by repeating it twice in the indexed BM25 text. */
    clen = tlen + 1u + tlen + 1u + blen;
    combined = (char*)malloc(clen + 1u);
    title_copy = isurus_searchd__strdup(title);
    body_copy = isurus_searchd__strdup(body);
    if (!combined || !title_copy || !body_copy) {
        free(combined);
        free(title_copy);
        free(body_copy);
        return ISURUS_SEARCHD_ERR_NOMEM;
    }
    memcpy(combined, title, tlen);
    combined[tlen] = ' ';
    memcpy(combined + tlen + 1u, title, tlen);
    combined[tlen + 1u + tlen] = ' ';
    memcpy(combined + tlen + 1u + tlen + 1u, body, blen);
    combined[clen] = '\0';

    rc = isurus_bm25_add_doc_n(&sd->bm25, doc_id, combined, clen);
    free(combined);
    if (rc != ISURUS_BM25_OK) {
        free(title_copy);
        free(body_copy);
        return ISURUS_SEARCHD_ERR_NOMEM;
    }

    rc = isurus_geo_index_add(&sd->geo, doc_id, lat, lon);
    if (rc != ISURUS_GEO_OK) {
        (void)isurus_bm25_remove_doc(&sd->bm25, doc_id);
        free(title_copy);
        free(body_copy);
        return ISURUS_SEARCHD_ERR_NOMEM;
    }

    if (sd->map_cap == 0u) {
        rc = isurus_searchd__map_rehash(sd, 16u);
        if (rc != ISURUS_SEARCHD_OK) {
            free(title_copy);
            free(body_copy);
            return rc;
        }
    } else if ((sd->map_used + 1u) * 10u >= sd->map_cap * 7u) {
        rc = isurus_searchd__map_rehash(sd, sd->map_cap * 2u);
        if (rc != ISURUS_SEARCHD_OK) {
            free(title_copy);
            free(body_copy);
            return rc;
        }
    }

    pos = isurus_searchd__map_find(sd, doc_id, &found);
    if (found) {
        size_t slot = sd->map_vals[pos] - 1u;
        free(sd->docs[slot].title);
        free(sd->docs[slot].body);
        sd->docs[slot].title = title_copy;
        sd->docs[slot].body = body_copy;
        sd->docs[slot].lat = lat;
        sd->docs[slot].lon = lon;
        memcpy(sd->docs[slot].geohash, geohash, sizeof(geohash));
        return ISURUS_SEARCHD_OK;
    }

    if (sd->docs_len == sd->docs_cap) {
        size_t new_cap = sd->docs_cap == 0u ? 16u : sd->docs_cap * 2u;
        isurus_searchd_doc_t* grown = (isurus_searchd_doc_t*)realloc(
            sd->docs, new_cap * sizeof(isurus_searchd_doc_t));
        if (!grown) {
            free(title_copy);
            free(body_copy);
            return ISURUS_SEARCHD_ERR_NOMEM;
        }
        sd->docs = grown;
        sd->docs_cap = new_cap;
    }

    {
        size_t slot = sd->docs_len++;
        sd->docs[slot].doc_id = doc_id;
        sd->docs[slot].title = title_copy;
        sd->docs[slot].body = body_copy;
        sd->docs[slot].lat = lat;
        sd->docs[slot].lon = lon;
        memcpy(sd->docs[slot].geohash, geohash, sizeof(geohash));
        sd->docs[slot].active = true;

        if (sd->map_vals[pos] == 0u) sd->map_used++;
        sd->map_keys[pos] = doc_id;
        sd->map_vals[pos] = slot + 1u;
        sd->active_count++;
    }
    return ISURUS_SEARCHD_OK;
}

static inline int isurus_searchd_remove(isurus_searchd_t* sd, uint64_t doc_id) {
    bool found = false;
    size_t pos, slot;
    if (!sd) return ISURUS_SEARCHD_ERR_ARG;
    pos = isurus_searchd__map_find(sd, doc_id, &found);
    if (!found) return ISURUS_SEARCHD_ERR_NOTFOUND;

    slot = sd->map_vals[pos] - 1u;
    free(sd->docs[slot].title);
    free(sd->docs[slot].body);
    sd->docs[slot].title = NULL;
    sd->docs[slot].body = NULL;
    sd->docs[slot].active = false;
    sd->map_vals[pos] = SIZE_MAX;
    sd->active_count--;

    (void)isurus_bm25_remove_doc(&sd->bm25, doc_id);
    (void)isurus_geo_index_remove(&sd->geo, doc_id);
    return ISURUS_SEARCHD_OK;
}

/* ============================================================================
 * Hybrid BM25 + Geospatial Search Engine
 * ============================================================================ */
static inline int isurus_searchd__hit_cmp(const void* a, const void* b) {
    const isurus_searchd_hit_t* ha = (const isurus_searchd_hit_t*)a;
    const isurus_searchd_hit_t* hb = (const isurus_searchd_hit_t*)b;
    if (ha->hybrid_score > hb->hybrid_score) return -1;
    if (ha->hybrid_score < hb->hybrid_score) return 1;
    if (ha->distance_m >= 0.0 && hb->distance_m >= 0.0) {
        if (ha->distance_m < hb->distance_m) return -1;
        if (ha->distance_m > hb->distance_m) return 1;
    }
    if (ha->doc_id < hb->doc_id) return -1;
    if (ha->doc_id > hb->doc_id) return 1;
    return 0;
}

static inline double isurus_searchd_distance_decay(double distance_m, double decay_scale_m) {
    if (distance_m < 0.0 || decay_scale_m <= 0.0) return 0.0;
    return 1.0 / (1.0 + (distance_m / decay_scale_m));
}

static inline int isurus_searchd_search(
    const isurus_searchd_t* sd,
    const isurus_searchd_query_t* q,
    isurus_searchd_hit_t* out_hits,
    size_t max_hits,
    size_t* out_total,
    isurus_searchd_weights_t* out_weights,
    char* problem_buf,
    size_t problem_buf_cap
) {
    bool has_text;
    isurus_searchd_weights_t weights;
    size_t cap;
    isurus_bm25_result_t* bm25_hits = NULL;
    int bm25_n = 0;
    isurus_geo_result_t* geo_hits = NULL;
    int geo_n = 0;
    isurus_searchd_hit_t* merged = NULL;
    size_t merged_len = 0u;
    size_t i, to_copy;

    if (out_total) *out_total = 0u;
    if (problem_buf && problem_buf_cap > 0u) problem_buf[0] = '\0';

    if (!sd || !q || (max_hits > 0u && !out_hits)) {
        if (problem_buf && problem_buf_cap > 0u) {
            (void)isurus_searchd_format_problem_json(
                400, "urn:isurus:searchd:invalid-request", "Invalid Request",
                "Missing required search parameters.", "/search",
                problem_buf, problem_buf_cap, NULL);
        }
        return ISURUS_SEARCHD_ERR_ARG;
    }

    has_text = (q->query != NULL && q->query[0] != '\0');
    if (q->has_geo) {
        if (!isurus_geo_valid_latlon(q->lat, q->lon)) {
            if (problem_buf && problem_buf_cap > 0u) {
                (void)isurus_searchd_format_problem_json(
                    400, "urn:isurus:searchd:invalid-coordinates", "Invalid Coordinates",
                    "Latitude must be in [-90, 90] and longitude must be in [-180, 180].",
                    "/search", problem_buf, problem_buf_cap, NULL);
            }
            return ISURUS_SEARCHD_ERR_BAD_GEO;
        }
        if (!isurus_geo_isfinite(q->radius_m) || q->radius_m < 0.0) {
            if (problem_buf && problem_buf_cap > 0u) {
                (void)isurus_searchd_format_problem_json(
                    400, "urn:isurus:searchd:invalid-radius", "Invalid Radius",
                    "radius_m must be a finite non-negative number in meters.",
                    "/search", problem_buf, problem_buf_cap, NULL);
            }
            return ISURUS_SEARCHD_ERR_BAD_GEO;
        }
    }

    if (!has_text && !q->has_geo) {
        if (problem_buf && problem_buf_cap > 0u) {
            (void)isurus_searchd_format_problem_json(
                400, "urn:isurus:searchd:empty-query", "Empty Query",
                "Provide a non-empty text query (q) and/or geo filter (lat, lon, radius_m).",
                "/search", problem_buf, problem_buf_cap, NULL);
        }
        return ISURUS_SEARCHD_ERR_BAD_QUERY;
    }

    isurus_searchd_resolve_weights(sd, q->subject_key, q->region, q->tier,
                                   q->app_version, &weights);
    if (out_weights) *out_weights = weights;

    cap = sd->active_count;
    if (cap == 0u) {
        return 0;
    }

    if (has_text) {
        bm25_hits = (isurus_bm25_result_t*)malloc(cap * sizeof(isurus_bm25_result_t));
        if (!bm25_hits) return ISURUS_SEARCHD_ERR_NOMEM;
        bm25_n = isurus_bm25_search(&sd->bm25, q->query, q->mode, bm25_hits, cap);
        if (bm25_n < 0) {
            free(bm25_hits);
            if (problem_buf && problem_buf_cap > 0u) {
                (void)isurus_searchd_format_problem_json(
                    400, "urn:isurus:searchd:query-error", "Query Error",
                    "Failed to evaluate BM25 query.", "/search",
                    problem_buf, problem_buf_cap, NULL);
            }
            return ISURUS_SEARCHD_ERR_BAD_QUERY;
        }
    }

    if (q->has_geo) {
        geo_hits = (isurus_geo_result_t*)malloc(cap * sizeof(isurus_geo_result_t));
        if (!geo_hits) {
            free(bm25_hits);
            return ISURUS_SEARCHD_ERR_NOMEM;
        }
        geo_n = isurus_geo_index_radius_search(&sd->geo, q->lat, q->lon, q->radius_m,
                                               geo_hits, cap);
        if (geo_n < 0) {
            free(bm25_hits);
            free(geo_hits);
            return ISURUS_SEARCHD_ERR_BAD_GEO;
        }
    }

    merged = (isurus_searchd_hit_t*)malloc(cap * sizeof(isurus_searchd_hit_t));
    if (!merged) {
        free(bm25_hits);
        free(geo_hits);
        return ISURUS_SEARCHD_ERR_NOMEM;
    }

    if (has_text && q->has_geo) {
        /* Intersection: must satisfy both text query and geo radius filter. */
        for (i = 0u; i < (size_t)bm25_n; i++) {
            size_t j;
            int found_geo = -1;
            const isurus_searchd_doc_t* doc;
            double bm25_norm, geo_s;
            for (j = 0u; j < (size_t)geo_n; j++) {
                if (geo_hits[j].id == bm25_hits[i].doc_id) {
                    found_geo = (int)j;
                    break;
                }
            }
            if (found_geo < 0) continue;
            doc = isurus_searchd_get(sd, bm25_hits[i].doc_id);
            if (!doc) continue;

            bm25_norm = bm25_hits[i].score / (bm25_hits[i].score + 1.0);
            geo_s = isurus_searchd_distance_decay(geo_hits[found_geo].distance_m,
                                                  weights.decay_scale_m);
            merged[merged_len].doc_id = doc->doc_id;
            merged[merged_len].title = doc->title;
            merged[merged_len].body = doc->body;
            merged[merged_len].lat = doc->lat;
            merged[merged_len].lon = doc->lon;
            merged[merged_len].geohash = doc->geohash;
            merged[merged_len].distance_m = geo_hits[found_geo].distance_m;
            merged[merged_len].bm25_score = bm25_hits[i].score;
            merged[merged_len].geo_score = geo_s;
            merged[merged_len].hybrid_score =
                (weights.text_weight * bm25_norm) + (weights.geo_weight * geo_s);
            merged_len++;
        }
    } else if (has_text) {
        for (i = 0u; i < (size_t)bm25_n; i++) {
            const isurus_searchd_doc_t* doc = isurus_searchd_get(sd, bm25_hits[i].doc_id);
            if (!doc) continue;
            merged[merged_len].doc_id = doc->doc_id;
            merged[merged_len].title = doc->title;
            merged[merged_len].body = doc->body;
            merged[merged_len].lat = doc->lat;
            merged[merged_len].lon = doc->lon;
            merged[merged_len].geohash = doc->geohash;
            merged[merged_len].distance_m = -1.0;
            merged[merged_len].bm25_score = bm25_hits[i].score;
            merged[merged_len].geo_score = 0.0;
            merged[merged_len].hybrid_score = bm25_hits[i].score;
            merged_len++;
        }
    } else {
        for (i = 0u; i < (size_t)geo_n; i++) {
            const isurus_searchd_doc_t* doc = isurus_searchd_get(sd, geo_hits[i].id);
            double geo_s;
            if (!doc) continue;
            geo_s = isurus_searchd_distance_decay(geo_hits[i].distance_m,
                                                  weights.decay_scale_m);
            merged[merged_len].doc_id = doc->doc_id;
            merged[merged_len].title = doc->title;
            merged[merged_len].body = doc->body;
            merged[merged_len].lat = doc->lat;
            merged[merged_len].lon = doc->lon;
            merged[merged_len].geohash = doc->geohash;
            merged[merged_len].distance_m = geo_hits[i].distance_m;
            merged[merged_len].bm25_score = 0.0;
            merged[merged_len].geo_score = geo_s;
            merged[merged_len].hybrid_score = weights.geo_weight * geo_s;
            merged_len++;
        }
    }

    if (merged_len > 1u) {
        qsort(merged, merged_len, sizeof(isurus_searchd_hit_t), isurus_searchd__hit_cmp);
    }

    if (out_total) *out_total = merged_len;
    to_copy = merged_len < max_hits ? merged_len : max_hits;
    if (q->limit > 0u && q->limit < to_copy) {
        to_copy = q->limit;
    }
    if (to_copy > 0u) {
        memcpy(out_hits, merged, to_copy * sizeof(isurus_searchd_hit_t));
    }

    free(merged);
    free(bm25_hits);
    free(geo_hits);
    return (int)to_copy;
}

/* ============================================================================
 * JSON Serialization
 * ============================================================================ */
static inline int isurus_searchd_format_results_json(
    const isurus_searchd_query_t* q,
    const isurus_searchd_weights_t* weights,
    const isurus_searchd_hit_t* hits,
    size_t count,
    size_t total,
    char* out,
    size_t out_cap,
    size_t* out_len
) {
    isurus_searchd_writer_t w;
    size_t i;

    if (!out || out_cap == 0u) return ISURUS_SEARCHD_ERR_ARG;
    out[0] = '\0';
    w.buf = out;
    w.cap = out_cap;
    w.pos = 0u;
    w.overflow = false;

    isurus_searchd__w_cstr(&w, "{\"query\":");
    isurus_searchd__w_json_str(&w, (q && q->query) ? q->query : "");
    isurus_searchd__w_cstr(&w, ",\"mode\":");
    isurus_searchd__w_json_str(&w, (q && q->mode == ISURUS_BM25_MODE_AND) ? "and" : "or");
    isurus_searchd__w_cstr(&w, ",\"total\":");
    isurus_searchd__w_u64(&w, (uint64_t)total);
    isurus_searchd__w_cstr(&w, ",\"count\":");
    isurus_searchd__w_u64(&w, (uint64_t)count);

    if (weights) {
        isurus_searchd__w_cstr(&w, ",\"ranking\":{\"variant\":");
        isurus_searchd__w_json_str(&w, weights->variant);
        isurus_searchd__w_cstr(&w, ",\"reason\":");
        isurus_searchd__w_json_str(&w, isurus_ff_reason_name(weights->reason));
        isurus_searchd__w_cstr(&w, ",\"text_weight\":");
        isurus_searchd__w_double(&w, weights->text_weight, 4);
        isurus_searchd__w_cstr(&w, ",\"geo_weight\":");
        isurus_searchd__w_double(&w, weights->geo_weight, 4);
        isurus_searchd__w_cstr(&w, ",\"decay_scale_m\":");
        isurus_searchd__w_double(&w, weights->decay_scale_m, 2);
        isurus_searchd__w_char(&w, '}');
    }

    isurus_searchd__w_cstr(&w, ",\"results\":[");
    for (i = 0u; i < count; i++) {
        if (i > 0u) isurus_searchd__w_char(&w, ',');
        isurus_searchd__w_cstr(&w, "{\"doc_id\":");
        isurus_searchd__w_u64(&w, hits[i].doc_id);
        isurus_searchd__w_cstr(&w, ",\"title\":");
        isurus_searchd__w_json_str(&w, hits[i].title);
        isurus_searchd__w_cstr(&w, ",\"body\":");
        isurus_searchd__w_json_str(&w, hits[i].body);
        isurus_searchd__w_cstr(&w, ",\"lat\":");
        isurus_searchd__w_double(&w, hits[i].lat, 6);
        isurus_searchd__w_cstr(&w, ",\"lon\":");
        isurus_searchd__w_double(&w, hits[i].lon, 6);
        isurus_searchd__w_cstr(&w, ",\"geohash\":");
        isurus_searchd__w_json_str(&w, hits[i].geohash);
        if (hits[i].distance_m >= 0.0) {
            isurus_searchd__w_cstr(&w, ",\"distance_m\":");
            isurus_searchd__w_double(&w, hits[i].distance_m, 2);
        } else {
            isurus_searchd__w_cstr(&w, ",\"distance_m\":null");
        }
        isurus_searchd__w_cstr(&w, ",\"bm25_score\":");
        isurus_searchd__w_double(&w, hits[i].bm25_score, 6);
        isurus_searchd__w_cstr(&w, ",\"geo_score\":");
        isurus_searchd__w_double(&w, hits[i].geo_score, 6);
        isurus_searchd__w_cstr(&w, ",\"hybrid_score\":");
        isurus_searchd__w_double(&w, hits[i].hybrid_score, 6);
        isurus_searchd__w_char(&w, '}');
    }
    isurus_searchd__w_cstr(&w, "]}");

    if (out_len) *out_len = w.pos;
    return w.overflow ? ISURUS_SEARCHD_ERR_BUF_SMALL : ISURUS_SEARCHD_OK;
}

/* ============================================================================
 * Demo dataset loader for --self-test and interactive server startup
 * ============================================================================ */
static inline int isurus_searchd_load_demo_data(isurus_searchd_t* sd) {
    int rc = 0;
    rc |= isurus_searchd_upsert(sd, 101, "Ari Espresso Bar",
        "Specialty coffee roaster with pour-over espresso and quiet workspace",
        13.7796, 100.5446);
    rc |= isurus_searchd_upsert(sd, 102, "Chatuchak Artisan Coffee",
        "Single-origin espresso beans cold brew and bakery near weekend market",
        13.8000, 100.5504);
    rc |= isurus_searchd_upsert(sd, 103, "Lumpini Park Pavilion",
        "Public green park lake running trail and outdoor fitness area",
        13.7306, 100.5418);
    rc |= isurus_searchd_upsert(sd, 104, "Sukhumvit Matcha Lab",
        "Ceremonial matcha latte espresso tonic and Japanese desserts",
        13.7376, 100.5604);
    rc |= isurus_searchd_upsert(sd, 105, "Lak Si Noodle House",
        "Handmade egg noodles duck broth and iced Thai coffee",
        13.8878, 100.5790);
    rc |= isurus_searchd_upsert(sd, 106, "Siam Book & Brew",
        "Independent bookstore reading lounge with espresso and pastries",
        13.7462, 100.5347);
    rc |= isurus_searchd_upsert(sd, 107, "Bangna Roastery Warehouse",
        "Wholesale espresso roasting espresso tasting espresso bar training",
        13.6682, 100.6048);
    rc |= isurus_searchd_upsert(sd, 108, "Shibuya Pour-Over Cafe",
        "Tokyo specialty coffee espresso bar and minimalist roastery",
        35.6595, 139.7004);
    return rc;
}

#ifdef __cplusplus
}
#endif

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_SEARCHD_CORE_H */
