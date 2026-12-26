/* Thread-safe Prometheus / OpenMetrics native registry for Isurus (strict ISO C99).
 *
 * Features:
 *   - Counter (monotonic non-negative inc/add)
 *   - Gauge (set/inc/dec/add/sub)
 *   - Histogram (sorted deduplicated custom buckets, cumulative _bucket{le="..."},
 *     _bucket{le="+Inf"}, _sum, _count)
 *   - Strict Prometheus metric name validation: [a-zA-Z_:][a-zA-Z0-9_:]*
 *   - Strict Prometheus label name validation:  [a-zA-Z_][a-zA-Z0-9_]*
 *   - Label value escaping for '\', '"', and '\n'
 *   - Help text escaping for '\' and '\n'
 *   - Thread-safe registry and metric operations via Win32 CRITICAL_SECTION or POSIX pthread_mutex_t
 *   - Zero external dependencies; compiles cleanly under -std=c99 -Wall -Wextra -Werror -pthread
 */

#ifndef ISURUS_METRICS_H
#define ISURUS_METRICS_H

#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_METRICS_OK        0
#define ISURUS_METRICS_ERR_ARG  (-1)
#define ISURUS_METRICS_ERR_NAME (-2)
#define ISURUS_METRICS_ERR_TYPE (-3)
#define ISURUS_METRICS_ERR_NOMEM (-4)
#define ISURUS_METRICS_ERR_VAL  (-5)

typedef enum {
    ISURUS_METRIC_COUNTER   = 0,
    ISURUS_METRIC_GAUGE     = 1,
    ISURUS_METRIC_HISTOGRAM = 2
} isurus_metric_type_t;

typedef struct {
    const char* name;
    const char* value;
} isurus_metric_label_t;

typedef struct isurus_metrics_reg isurus_metrics_reg_t;
typedef struct isurus_metric isurus_metric_t;

typedef struct {
    char* name;
    char* value;
} isurus_metrics_label_owned_t;

struct isurus_metric {
    isurus_metrics_reg_t* reg;
    isurus_metric_type_t type;
    char* name;
    isurus_metrics_label_owned_t* labels;
    size_t nlabels;
    double value;
    /* Histogram fields (unused for Counter/Gauge). */
    double* bucket_bounds;
    uint64_t* bucket_counts; /* length = nbuckets + 1; last slot is overflow (> max bound) */
    size_t nbuckets;
    uint64_t hist_count;
    double hist_sum;
};

typedef struct {
    char* name;
    char* help;
    isurus_metric_type_t type;
    isurus_metric_t** series;
    size_t series_len;
    size_t series_cap;
} isurus_metric_family_t;

struct isurus_metrics_reg {
#ifdef _WIN32
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
    int initialized;
    isurus_metric_family_t** families;
    size_t len;
    size_t cap;
};

/* ---- Internal mutex helpers ---- */

static inline int isurus_metrics_mu_init_(isurus_metrics_reg_t* reg) {
#ifdef _WIN32
    InitializeCriticalSection(&reg->mu);
    return ISURUS_METRICS_OK;
#else
    return pthread_mutex_init(&reg->mu, NULL) == 0 ? ISURUS_METRICS_OK : ISURUS_METRICS_ERR_ARG;
#endif
}

static inline void isurus_metrics_mu_destroy_(isurus_metrics_reg_t* reg) {
#ifdef _WIN32
    DeleteCriticalSection(&reg->mu);
#else
    (void)pthread_mutex_destroy(&reg->mu);
#endif
}

static inline void isurus_metrics_lock_(isurus_metrics_reg_t* reg) {
#ifdef _WIN32
    EnterCriticalSection(&reg->mu);
#else
    (void)pthread_mutex_lock(&reg->mu);
#endif
}

static inline void isurus_metrics_unlock_(isurus_metrics_reg_t* reg) {
#ifdef _WIN32
    LeaveCriticalSection(&reg->mu);
#else
    (void)pthread_mutex_unlock(&reg->mu);
#endif
}

/* ---- Internal string & validation helpers ---- */

static inline int isurus_metrics_is_ascii_alpha_(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline int isurus_metrics_is_ascii_digit_(char c) {
    return c >= '0' && c <= '9';
}

static inline int isurus_metrics_is_ascii_alnum_(char c) {
    return isurus_metrics_is_ascii_alpha_(c) || isurus_metrics_is_ascii_digit_(c);
}

/* Validates Prometheus metric name: [a-zA-Z_:][a-zA-Z0-9_:]* */
static inline int isurus_metrics_valid_name(const char* name) {
    size_t i;
    if (!name || name[0] == '\0') return 0;
    if (!isurus_metrics_is_ascii_alpha_(name[0]) && name[0] != '_' && name[0] != ':') {
        return 0;
    }
    for (i = 1; name[i] != '\0'; i++) {
        if (!isurus_metrics_is_ascii_alnum_(name[i]) && name[i] != '_' && name[i] != ':') {
            return 0;
        }
    }
    return 1;
}

/* Validates Prometheus label name: [a-zA-Z_][a-zA-Z0-9_]* */
static inline int isurus_metrics_valid_label_name(const char* name) {
    size_t i;
    if (!name || name[0] == '\0') return 0;
    if (!isurus_metrics_is_ascii_alpha_(name[0]) && name[0] != '_') {
        return 0;
    }
    for (i = 1; name[i] != '\0'; i++) {
        if (!isurus_metrics_is_ascii_alnum_(name[i]) && name[i] != '_') {
            return 0;
        }
    }
    return 1;
}

static inline char* isurus_metrics_strdup_(const char* s) {
    size_t n;
    char* copy;
    if (!s) return NULL;
    n = strlen(s);
    copy = (char*)malloc(n + 1);
    if (!copy) return NULL;
    memcpy(copy, s, n + 1);
    return copy;
}

static inline int isurus_metrics_label_cmp_(const void* a, const void* b) {
    const isurus_metrics_label_owned_t* la = (const isurus_metrics_label_owned_t*)a;
    const isurus_metrics_label_owned_t* lb = (const isurus_metrics_label_owned_t*)b;
    return strcmp(la->name, lb->name);
}

static inline int isurus_metrics_double_cmp_(const void* a, const void* b) {
    double da = *(const double*)a;
    double db = *(const double*)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static inline void isurus_metrics_free_labels_(isurus_metrics_label_owned_t* labels, size_t n) {
    size_t i;
    if (!labels) return;
    for (i = 0; i < n; i++) {
        free(labels[i].name);
        free(labels[i].value);
    }
    free(labels);
}

static inline int isurus_metrics_copy_and_validate_labels_(
    isurus_metric_type_t type,
    const isurus_metric_label_t* in,
    size_t nlabels,
    isurus_metrics_label_owned_t** out_labels
) {
    isurus_metrics_label_owned_t* owned;
    size_t i;

    *out_labels = NULL;
    if (nlabels == 0) return ISURUS_METRICS_OK;
    if (!in) return ISURUS_METRICS_ERR_ARG;

    owned = (isurus_metrics_label_owned_t*)calloc(nlabels, sizeof(*owned));
    if (!owned) return ISURUS_METRICS_ERR_NOMEM;

    for (i = 0; i < nlabels; i++) {
        if (!isurus_metrics_valid_label_name(in[i].name)) {
            isurus_metrics_free_labels_(owned, nlabels);
            return ISURUS_METRICS_ERR_NAME;
        }
        if (type == ISURUS_METRIC_HISTOGRAM && strcmp(in[i].name, "le") == 0) {
            isurus_metrics_free_labels_(owned, nlabels);
            return ISURUS_METRICS_ERR_NAME;
        }
        if (!in[i].value) {
            isurus_metrics_free_labels_(owned, nlabels);
            return ISURUS_METRICS_ERR_ARG;
        }
        owned[i].name = isurus_metrics_strdup_(in[i].name);
        owned[i].value = isurus_metrics_strdup_(in[i].value);
        if (!owned[i].name || !owned[i].value) {
            isurus_metrics_free_labels_(owned, nlabels);
            return ISURUS_METRICS_ERR_NOMEM;
        }
    }

    if (nlabels > 1) {
        qsort(owned, nlabels, sizeof(*owned), isurus_metrics_label_cmp_);
        for (i = 1; i < nlabels; i++) {
            if (strcmp(owned[i - 1].name, owned[i].name) == 0) {
                isurus_metrics_free_labels_(owned, nlabels);
                return ISURUS_METRICS_ERR_NAME;
            }
        }
    }

    *out_labels = owned;
    return ISURUS_METRICS_OK;
}

static inline int isurus_metrics_labels_equal_(
    const isurus_metrics_label_owned_t* a, size_t na,
    const isurus_metrics_label_owned_t* b, size_t nb
) {
    size_t i;
    if (na != nb) return 0;
    for (i = 0; i < na; i++) {
        if (strcmp(a[i].name, b[i].name) != 0) return 0;
        if (strcmp(a[i].value, b[i].value) != 0) return 0;
    }
    return 1;
}

/* ---- Registry lifecycle ---- */

static inline int isurus_metrics_init(isurus_metrics_reg_t* reg) {
    int rc;
    if (!reg) return ISURUS_METRICS_ERR_ARG;
    memset(reg, 0, sizeof(*reg));
    rc = isurus_metrics_mu_init_(reg);
    if (rc == ISURUS_METRICS_OK) {
        reg->initialized = 1;
    }
    return rc;
}

static inline void isurus_metrics_destroy(isurus_metrics_reg_t* reg) {
    size_t i, j;
    if (!reg || !reg->initialized) return;
    isurus_metrics_lock_(reg);
    for (i = 0; i < reg->len; i++) {
        isurus_metric_family_t* fam = reg->families[i];
        if (!fam) continue;
        for (j = 0; j < fam->series_len; j++) {
            isurus_metric_t* m = fam->series[j];
            if (!m) continue;
            free(m->name);
            isurus_metrics_free_labels_(m->labels, m->nlabels);
            free(m->bucket_bounds);
            free(m->bucket_counts);
            free(m);
        }
        free(fam->series);
        free(fam->name);
        free(fam->help);
        free(fam);
    }
    free(reg->families);
    reg->families = NULL;
    reg->len = 0;
    reg->cap = 0;
    reg->initialized = 0;
    isurus_metrics_unlock_(reg);
    isurus_metrics_mu_destroy_(reg);
}

/* ---- Internal family/series lookup & registration ---- */

static inline isurus_metric_family_t* isurus_metrics_find_or_add_family_(
    isurus_metrics_reg_t* reg,
    const char* name,
    const char* help,
    isurus_metric_type_t type
) {
    size_t i;
    isurus_metric_family_t* fam;

    for (i = 0; i < reg->len; i++) {
        if (strcmp(reg->families[i]->name, name) == 0) {
            if (reg->families[i]->type != type) {
                return NULL;
            }
            if ((!reg->families[i]->help || reg->families[i]->help[0] == '\0') && help && help[0] != '\0') {
                char* h = isurus_metrics_strdup_(help);
                if (h) {
                    free(reg->families[i]->help);
                    reg->families[i]->help = h;
                }
            }
            return reg->families[i];
        }
    }

    if (reg->len == reg->cap) {
        size_t new_cap = reg->cap == 0 ? 8 : reg->cap * 2;
        isurus_metric_family_t** next = (isurus_metric_family_t**)realloc(
            reg->families, new_cap * sizeof(*next)
        );
        if (!next) return NULL;
        reg->families = next;
        reg->cap = new_cap;
    }

    fam = (isurus_metric_family_t*)calloc(1, sizeof(*fam));
    if (!fam) return NULL;
    fam->name = isurus_metrics_strdup_(name);
    if (!fam->name) {
        free(fam);
        return NULL;
    }
    if (help && help[0] != '\0') {
        fam->help = isurus_metrics_strdup_(help);
        if (!fam->help) {
            free(fam->name);
            free(fam);
            return NULL;
        }
    }
    fam->type = type;
    reg->families[reg->len++] = fam;
    return fam;
}

static inline int isurus_metrics_prepare_buckets_(
    const double* in_buckets,
    size_t in_nbuckets,
    double** out_bounds,
    size_t* out_nbuckets
) {
    double* sorted;
    size_t i, count = 0;

    *out_bounds = NULL;
    *out_nbuckets = 0;

    if (in_nbuckets == 0) return ISURUS_METRICS_OK;
    if (!in_buckets) return ISURUS_METRICS_ERR_ARG;

    sorted = (double*)malloc(in_nbuckets * sizeof(*sorted));
    if (!sorted) return ISURUS_METRICS_ERR_NOMEM;

    for (i = 0; i < in_nbuckets; i++) {
        double v = in_buckets[i];
        if (isnan(v) || isinf(v)) continue;
        sorted[count++] = v;
    }

    if (count > 1) {
        size_t write_idx = 1;
        qsort(sorted, count, sizeof(*sorted), isurus_metrics_double_cmp_);
        for (i = 1; i < count; i++) {
            if (sorted[i] != sorted[write_idx - 1]) {
                sorted[write_idx++] = sorted[i];
            }
        }
        count = write_idx;
    }

    if (count == 0) {
        free(sorted);
        return ISURUS_METRICS_OK;
    }

    *out_bounds = sorted;
    *out_nbuckets = count;
    return ISURUS_METRICS_OK;
}

static inline isurus_metric_t* isurus_metrics_register_(
    isurus_metrics_reg_t* reg,
    isurus_metric_type_t type,
    const char* name,
    const char* help,
    const isurus_metric_label_t* labels,
    size_t nlabels,
    const double* buckets,
    size_t nbuckets
) {
    isurus_metrics_label_owned_t* owned = NULL;
    isurus_metric_family_t* fam;
    isurus_metric_t* m;
    double* bounds = NULL;
    size_t clean_nbuckets = 0;
    size_t i;

    if (!reg || !reg->initialized) return NULL;
    if (!isurus_metrics_valid_name(name)) return NULL;
    if (isurus_metrics_copy_and_validate_labels_(type, labels, nlabels, &owned) != ISURUS_METRICS_OK) {
        return NULL;
    }
    if (type == ISURUS_METRIC_HISTOGRAM) {
        if (isurus_metrics_prepare_buckets_(buckets, nbuckets, &bounds, &clean_nbuckets) != ISURUS_METRICS_OK) {
            isurus_metrics_free_labels_(owned, nlabels);
            return NULL;
        }
    }

    isurus_metrics_lock_(reg);
    fam = isurus_metrics_find_or_add_family_(reg, name, help, type);
    if (!fam) {
        isurus_metrics_unlock_(reg);
        isurus_metrics_free_labels_(owned, nlabels);
        free(bounds);
        return NULL;
    }

    for (i = 0; i < fam->series_len; i++) {
        isurus_metric_t* existing = fam->series[i];
        if (isurus_metrics_labels_equal_(existing->labels, existing->nlabels, owned, nlabels)) {
            isurus_metrics_unlock_(reg);
            isurus_metrics_free_labels_(owned, nlabels);
            free(bounds);
            return existing;
        }
    }

    if (fam->series_len == fam->series_cap) {
        size_t new_cap = fam->series_cap == 0 ? 4 : fam->series_cap * 2;
        isurus_metric_t** next = (isurus_metric_t**)realloc(
            fam->series, new_cap * sizeof(*next)
        );
        if (!next) {
            isurus_metrics_unlock_(reg);
            isurus_metrics_free_labels_(owned, nlabels);
            free(bounds);
            return NULL;
        }
        fam->series = next;
        fam->series_cap = new_cap;
    }

    m = (isurus_metric_t*)calloc(1, sizeof(*m));
    if (!m) {
        isurus_metrics_unlock_(reg);
        isurus_metrics_free_labels_(owned, nlabels);
        free(bounds);
        return NULL;
    }
    m->reg = reg;
    m->type = type;
    m->name = isurus_metrics_strdup_(name);
    if (!m->name) {
        free(m);
        isurus_metrics_unlock_(reg);
        isurus_metrics_free_labels_(owned, nlabels);
        free(bounds);
        return NULL;
    }
    m->labels = owned;
    m->nlabels = nlabels;

    if (type == ISURUS_METRIC_HISTOGRAM) {
        m->bucket_bounds = bounds;
        m->nbuckets = clean_nbuckets;
        m->bucket_counts = (uint64_t*)calloc(clean_nbuckets + 1, sizeof(uint64_t));
        if (!m->bucket_counts) {
            free(m->name);
            free(m);
            isurus_metrics_unlock_(reg);
            isurus_metrics_free_labels_(owned, nlabels);
            free(bounds);
            return NULL;
        }
    }

    fam->series[fam->series_len++] = m;
    isurus_metrics_unlock_(reg);
    return m;
}

/* ---- Public registration API ---- */

static inline isurus_metric_t* isurus_metrics_counter(
    isurus_metrics_reg_t* reg,
    const char* name,
    const char* help,
    const isurus_metric_label_t* labels,
    size_t nlabels
) {
    return isurus_metrics_register_(reg, ISURUS_METRIC_COUNTER, name, help, labels, nlabels, NULL, 0);
}

static inline isurus_metric_t* isurus_metrics_gauge(
    isurus_metrics_reg_t* reg,
    const char* name,
    const char* help,
    const isurus_metric_label_t* labels,
    size_t nlabels
) {
    return isurus_metrics_register_(reg, ISURUS_METRIC_GAUGE, name, help, labels, nlabels, NULL, 0);
}

static inline isurus_metric_t* isurus_metrics_histogram(
    isurus_metrics_reg_t* reg,
    const char* name,
    const char* help,
    const isurus_metric_label_t* labels,
    size_t nlabels,
    const double* buckets,
    size_t nbuckets
) {
    return isurus_metrics_register_(reg, ISURUS_METRIC_HISTOGRAM, name, help, labels, nlabels, buckets, nbuckets);
}

/* ---- Counter operations ---- */

static inline int isurus_counter_add(isurus_metric_t* c, double delta) {
    if (!c || !c->reg || c->type != ISURUS_METRIC_COUNTER) return ISURUS_METRICS_ERR_TYPE;
    if (isnan(delta) || isinf(delta) || delta < 0.0) return ISURUS_METRICS_ERR_VAL;
    isurus_metrics_lock_(c->reg);
    c->value += delta;
    isurus_metrics_unlock_(c->reg);
    return ISURUS_METRICS_OK;
}

static inline int isurus_counter_inc(isurus_metric_t* c) {
    return isurus_counter_add(c, 1.0);
}

static inline double isurus_counter_get(const isurus_metric_t* c) {
    double v;
    isurus_metrics_reg_t* reg;
    if (!c || !c->reg || c->type != ISURUS_METRIC_COUNTER) return 0.0;
    reg = (isurus_metrics_reg_t*)c->reg;
    isurus_metrics_lock_(reg);
    v = c->value;
    isurus_metrics_unlock_(reg);
    return v;
}

/* ---- Gauge operations ---- */

static inline int isurus_gauge_set(isurus_metric_t* g, double value) {
    if (!g || !g->reg || g->type != ISURUS_METRIC_GAUGE) return ISURUS_METRICS_ERR_TYPE;
    if (isnan(value)) return ISURUS_METRICS_ERR_VAL;
    isurus_metrics_lock_(g->reg);
    g->value = value;
    isurus_metrics_unlock_(g->reg);
    return ISURUS_METRICS_OK;
}

static inline int isurus_gauge_add(isurus_metric_t* g, double delta) {
    if (!g || !g->reg || g->type != ISURUS_METRIC_GAUGE) return ISURUS_METRICS_ERR_TYPE;
    if (isnan(delta)) return ISURUS_METRICS_ERR_VAL;
    isurus_metrics_lock_(g->reg);
    g->value += delta;
    isurus_metrics_unlock_(g->reg);
    return ISURUS_METRICS_OK;
}

static inline int isurus_gauge_sub(isurus_metric_t* g, double delta) {
    return isurus_gauge_add(g, -delta);
}

static inline int isurus_gauge_inc(isurus_metric_t* g) {
    return isurus_gauge_add(g, 1.0);
}

static inline int isurus_gauge_dec(isurus_metric_t* g) {
    return isurus_gauge_add(g, -1.0);
}

static inline double isurus_gauge_get(const isurus_metric_t* g) {
    double v;
    isurus_metrics_reg_t* reg;
    if (!g || !g->reg || g->type != ISURUS_METRIC_GAUGE) return 0.0;
    reg = (isurus_metrics_reg_t*)g->reg;
    isurus_metrics_lock_(reg);
    v = g->value;
    isurus_metrics_unlock_(reg);
    return v;
}

/* ---- Histogram operations ---- */

static inline int isurus_histogram_observe(isurus_metric_t* h, double value) {
    size_t i;
    if (!h || !h->reg || h->type != ISURUS_METRIC_HISTOGRAM) return ISURUS_METRICS_ERR_TYPE;
    if (isnan(value)) return ISURUS_METRICS_ERR_VAL;

    isurus_metrics_lock_(h->reg);
    for (i = 0; i < h->nbuckets; i++) {
        if (value <= h->bucket_bounds[i]) {
            h->bucket_counts[i]++;
            break;
        }
    }
    if (i == h->nbuckets) {
        h->bucket_counts[h->nbuckets]++;
    }
    h->hist_count++;
    h->hist_sum += value;
    isurus_metrics_unlock_(h->reg);
    return ISURUS_METRICS_OK;
}

static inline uint64_t isurus_histogram_count(const isurus_metric_t* h) {
    uint64_t c;
    isurus_metrics_reg_t* reg;
    if (!h || !h->reg || h->type != ISURUS_METRIC_HISTOGRAM) return 0;
    reg = (isurus_metrics_reg_t*)h->reg;
    isurus_metrics_lock_(reg);
    c = h->hist_count;
    isurus_metrics_unlock_(reg);
    return c;
}

static inline double isurus_histogram_sum(const isurus_metric_t* h) {
    double s;
    isurus_metrics_reg_t* reg;
    if (!h || !h->reg || h->type != ISURUS_METRIC_HISTOGRAM) return 0.0;
    reg = (isurus_metrics_reg_t*)h->reg;
    isurus_metrics_lock_(reg);
    s = h->hist_sum;
    isurus_metrics_unlock_(reg);
    return s;
}

/* ---- Exposition rendering helpers ---- */

typedef struct {
    char* buf;
    size_t cap;
    size_t len;
} isurus_metrics_writer_t;

static inline void isurus_metrics_w_char_(isurus_metrics_writer_t* w, char c) {
    if (w->buf && w->len + 1 < w->cap) {
        w->buf[w->len] = c;
    }
    w->len++;
}

static inline void isurus_metrics_w_str_(isurus_metrics_writer_t* w, const char* s) {
    size_t i;
    if (!s) return;
    for (i = 0; s[i] != '\0'; i++) {
        isurus_metrics_w_char_(w, s[i]);
    }
}

static inline void isurus_metrics_w_escaped_help_(isurus_metrics_writer_t* w, const char* s) {
    size_t i;
    if (!s) return;
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\\') {
            isurus_metrics_w_char_(w, '\\');
            isurus_metrics_w_char_(w, '\\');
        } else if (s[i] == '\n') {
            isurus_metrics_w_char_(w, '\\');
            isurus_metrics_w_char_(w, 'n');
        } else {
            isurus_metrics_w_char_(w, s[i]);
        }
    }
}

static inline void isurus_metrics_w_escaped_label_val_(isurus_metrics_writer_t* w, const char* s) {
    size_t i;
    if (!s) return;
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\\') {
            isurus_metrics_w_char_(w, '\\');
            isurus_metrics_w_char_(w, '\\');
        } else if (s[i] == '"') {
            isurus_metrics_w_char_(w, '\\');
            isurus_metrics_w_char_(w, '"');
        } else if (s[i] == '\n') {
            isurus_metrics_w_char_(w, '\\');
            isurus_metrics_w_char_(w, 'n');
        } else {
            isurus_metrics_w_char_(w, s[i]);
        }
    }
}

static inline void isurus_metrics_w_double_(isurus_metrics_writer_t* w, double v) {
    char tmp[64];
    if (isnan(v)) {
        isurus_metrics_w_str_(w, "NaN");
        return;
    }
    if (isinf(v)) {
        isurus_metrics_w_str_(w, v > 0.0 ? "+Inf" : "-Inf");
        return;
    }
    if (v == 0.0) {
        isurus_metrics_w_char_(w, '0');
        return;
    }
    (void)snprintf(tmp, sizeof(tmp), "%.15g", v);
    isurus_metrics_w_str_(w, tmp);
}

static inline void isurus_metrics_w_u64_(isurus_metrics_writer_t* w, uint64_t v) {
    char tmp[32];
    (void)snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    isurus_metrics_w_str_(w, tmp);
}

static inline void isurus_metrics_w_labels_(
    isurus_metrics_writer_t* w,
    const isurus_metrics_label_owned_t* labels,
    size_t nlabels,
    const char* extra_name,
    const char* extra_value
) {
    size_t i;
    int first = 1;
    if (nlabels == 0 && !extra_name) return;

    isurus_metrics_w_char_(w, '{');
    for (i = 0; i < nlabels; i++) {
        if (!first) isurus_metrics_w_char_(w, ',');
        first = 0;
        isurus_metrics_w_str_(w, labels[i].name);
        isurus_metrics_w_str_(w, "=\"");
        isurus_metrics_w_escaped_label_val_(w, labels[i].value);
        isurus_metrics_w_char_(w, '"');
    }
    if (extra_name && extra_value) {
        if (!first) isurus_metrics_w_char_(w, ',');
        isurus_metrics_w_str_(w, extra_name);
        isurus_metrics_w_str_(w, "=\"");
        isurus_metrics_w_escaped_label_val_(w, extra_value);
        isurus_metrics_w_char_(w, '"');
    }
    isurus_metrics_w_char_(w, '}');
}

static inline const char* isurus_metrics_type_str_(isurus_metric_type_t t) {
    switch (t) {
        case ISURUS_METRIC_COUNTER:   return "counter";
        case ISURUS_METRIC_GAUGE:     return "gauge";
        case ISURUS_METRIC_HISTOGRAM: return "histogram";
    }
    return "untyped";
}

static inline void isurus_metrics_render_locked_(
    isurus_metrics_reg_t* reg,
    isurus_metrics_writer_t* w
) {
    size_t i, j, b;
    for (i = 0; i < reg->len; i++) {
        const isurus_metric_family_t* fam = reg->families[i];
        if (!fam || fam->series_len == 0) continue;

        if (fam->help && fam->help[0] != '\0') {
            isurus_metrics_w_str_(w, "# HELP ");
            isurus_metrics_w_str_(w, fam->name);
            isurus_metrics_w_char_(w, ' ');
            isurus_metrics_w_escaped_help_(w, fam->help);
            isurus_metrics_w_char_(w, '\n');
        }
        isurus_metrics_w_str_(w, "# TYPE ");
        isurus_metrics_w_str_(w, fam->name);
        isurus_metrics_w_char_(w, ' ');
        isurus_metrics_w_str_(w, isurus_metrics_type_str_(fam->type));
        isurus_metrics_w_char_(w, '\n');

        for (j = 0; j < fam->series_len; j++) {
            const isurus_metric_t* m = fam->series[j];
            if (fam->type == ISURUS_METRIC_COUNTER || fam->type == ISURUS_METRIC_GAUGE) {
                isurus_metrics_w_str_(w, m->name);
                isurus_metrics_w_labels_(w, m->labels, m->nlabels, NULL, NULL);
                isurus_metrics_w_char_(w, ' ');
                isurus_metrics_w_double_(w, m->value);
                isurus_metrics_w_char_(w, '\n');
            } else if (fam->type == ISURUS_METRIC_HISTOGRAM) {
                uint64_t cum = 0;
                char le_buf[64];
                for (b = 0; b < m->nbuckets; b++) {
                    cum += m->bucket_counts[b];
                    if (m->bucket_bounds[b] == 0.0) {
                        le_buf[0] = '0';
                        le_buf[1] = '\0';
                    } else {
                        (void)snprintf(le_buf, sizeof(le_buf), "%.15g", m->bucket_bounds[b]);
                    }
                    isurus_metrics_w_str_(w, m->name);
                    isurus_metrics_w_str_(w, "_bucket");
                    isurus_metrics_w_labels_(w, m->labels, m->nlabels, "le", le_buf);
                    isurus_metrics_w_char_(w, ' ');
                    isurus_metrics_w_u64_(w, cum);
                    isurus_metrics_w_char_(w, '\n');
                }
                cum += m->bucket_counts[m->nbuckets];
                isurus_metrics_w_str_(w, m->name);
                isurus_metrics_w_str_(w, "_bucket");
                isurus_metrics_w_labels_(w, m->labels, m->nlabels, "le", "+Inf");
                isurus_metrics_w_char_(w, ' ');
                isurus_metrics_w_u64_(w, cum);
                isurus_metrics_w_char_(w, '\n');

                isurus_metrics_w_str_(w, m->name);
                isurus_metrics_w_str_(w, "_sum");
                isurus_metrics_w_labels_(w, m->labels, m->nlabels, NULL, NULL);
                isurus_metrics_w_char_(w, ' ');
                isurus_metrics_w_double_(w, m->hist_sum);
                isurus_metrics_w_char_(w, '\n');

                isurus_metrics_w_str_(w, m->name);
                isurus_metrics_w_str_(w, "_count");
                isurus_metrics_w_labels_(w, m->labels, m->nlabels, NULL, NULL);
                isurus_metrics_w_char_(w, ' ');
                isurus_metrics_w_u64_(w, m->hist_count);
                isurus_metrics_w_char_(w, '\n');
            }
        }
    }

    if (w->buf && w->cap > 0) {
        size_t nul_pos = w->len < w->cap ? w->len : (w->cap - 1);
        w->buf[nul_pos] = '\0';
    }
}

/* Renders into caller-supplied buffer. Returns total required byte length (excluding NUL).
 * Passing buf=NULL, cap=0 measures the required length without writing. */
static inline size_t isurus_metrics_render(isurus_metrics_reg_t* reg, char* buf, size_t cap) {
    isurus_metrics_writer_t w;
    if (!reg || !reg->initialized) {
        if (buf && cap > 0) buf[0] = '\0';
        return 0;
    }
    w.buf = buf;
    w.cap = cap;
    w.len = 0;

    isurus_metrics_lock_(reg);
    isurus_metrics_render_locked_(reg, &w);
    isurus_metrics_unlock_(reg);
    return w.len;
}

/* Renders into a newly heap-allocated NUL-terminated string (caller frees with free()). */
static inline char* isurus_metrics_render_alloc(isurus_metrics_reg_t* reg, size_t* out_len) {
    isurus_metrics_writer_t w;
    char* out;
    size_t needed;

    if (out_len) *out_len = 0;
    if (!reg || !reg->initialized) return NULL;

    isurus_metrics_lock_(reg);
    w.buf = NULL;
    w.cap = 0;
    w.len = 0;
    isurus_metrics_render_locked_(reg, &w);
    needed = w.len;

    out = (char*)malloc(needed + 1);
    if (!out) {
        isurus_metrics_unlock_(reg);
        return NULL;
    }
    w.buf = out;
    w.cap = needed + 1;
    w.len = 0;
    isurus_metrics_render_locked_(reg, &w);
    isurus_metrics_unlock_(reg);

    if (out_len) *out_len = needed;
    return out;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_METRICS_H */
