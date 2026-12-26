/* isurus-telemetryd: PromQL Subset Engine, Alerting State Machine & Disk-Backed
 * Gorilla TSDB Block Persistence with CRC32 & Retention (strict ISO C99).
 *
 * All functions are static inline; zero external dependencies, NO -lm.
 * Compiles cleanly under:
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread
 */

#ifndef ISURUS_TELEMETRYD_PROMQL_ALERT_H
#define ISURUS_TELEMETRYD_PROMQL_ALERT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <dirent.h>
#include <sys/stat.h>
#include <errno.h>
#endif

#include "telemetryd_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

/* ---- Constants & Limits ---- */

#define PROMQL_MAX_MATCHERS     8u
#define PROMQL_MAX_BY_LABELS    4u
#define PROMQL_MAX_RESULTS      64u
#define PROMQL_MAX_EXPR_LEN     256u
#define PROMQL_MAX_VALUE_LEN    128u

#define ALERT_MAX_RULES         32u
#define ALERT_MAX_NAME_LEN      64u
#define ALERT_MAX_SUMMARY_LEN   160u
#define ALERT_MAX_SEVERITY_LEN  32u

#define TSDB_BLOCK_MAGIC        0x44535449u /* "ITSD" little-endian */
#define TSDB_BLOCK_VERSION      1u
#define TSDB_BLOCK_HEADER_SIZE  40u
#define TSDB_BLOCK_EXT          ".itb"
#define TSDB_DEFAULT_RETENTION  (86400LL * 7LL) /* 7 days */

/* ---- Error codes ---- */

#define PROMQL_OK               0
#define PROMQL_ERR_ARG         (-1)
#define PROMQL_ERR_PARSE       (-2)
#define PROMQL_ERR_FULL        (-3)
#define PROMQL_ERR_NOT_FOUND   (-4)
#define PROMQL_ERR_IO          (-5)
#define PROMQL_ERR_CORRUPT     (-6)
#define PROMQL_ERR_CRC         (-7)

/* ========================================================================== */
/* 1. PromQL Subset Parser & Evaluator                                        */
/* ========================================================================== */

typedef enum {
    PROMQL_MATCH_EQ       = 0, /* =  exact equality */
    PROMQL_MATCH_NEQ      = 1, /* != exact inequality */
    PROMQL_MATCH_PREFIX   = 2, /* ^= or =~ "^..." prefix match */
    PROMQL_MATCH_SUBSTR   = 3, /* =~ substring match */
    PROMQL_MATCH_NSUBSTR  = 4  /* !~ negated substring/prefix match */
} promql_match_op_t;

typedef enum {
    PROMQL_FUNC_NONE     = 0,
    PROMQL_FUNC_RATE     = 1,
    PROMQL_FUNC_INCREASE = 2
} promql_func_t;

typedef enum {
    PROMQL_AGG_NONE  = 0,
    PROMQL_AGG_SUM   = 1,
    PROMQL_AGG_AVG   = 2,
    PROMQL_AGG_MIN   = 3,
    PROMQL_AGG_MAX   = 4,
    PROMQL_AGG_COUNT = 5
} promql_agg_t;

typedef struct {
    char label[TELEMETRYD_MAX_LABEL_LEN];
    char value[PROMQL_MAX_VALUE_LEN];
    promql_match_op_t op;
} promql_matcher_t;

typedef struct {
    char metric[TELEMETRYD_MAX_NAME_LEN];
    promql_matcher_t matchers[PROMQL_MAX_MATCHERS];
    size_t matcher_count;
    int64_t range_seconds; /* > 0 if [Ns]/[Nm]/[Nh]/[Nd] range vector specified */
    promql_func_t func;    /* NONE, RATE, INCREASE */
    promql_agg_t agg;      /* NONE, SUM, AVG, MIN, MAX, COUNT */
    char by_labels[PROMQL_MAX_BY_LABELS][TELEMETRYD_MAX_LABEL_LEN];
    size_t by_count;
} promql_query_t;

typedef struct {
    char metric[TELEMETRYD_MAX_NAME_LEN];
    char tenant[TELEMETRYD_MAX_LABEL_LEN];
    char service[TELEMETRYD_MAX_LABEL_LEN];
    int has_tenant;
    int has_service;
    int64_t ts;
    double value;
} promql_sample_t;

typedef struct {
    promql_sample_t items[PROMQL_MAX_RESULTS];
    size_t count;
    int64_t eval_ts;
} promql_result_t;

static inline int promql_is_space_(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline int promql_is_ident_char_(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == ':';
}

static inline void promql_skip_ws_(const char** p) {
    while (**p && promql_is_space_(**p)) {
        (*p)++;
    }
}

static inline int promql_parse_ident_(const char** p, char* out, size_t cap) {
    size_t n = 0;
    promql_skip_ws_(p);
    while (**p && promql_is_ident_char_(**p)) {
        if (n + 1u >= cap) return PROMQL_ERR_PARSE;
        out[n++] = *(*p)++;
    }
    if (n == 0) return PROMQL_ERR_PARSE;
    out[n] = '\0';
    return PROMQL_OK;
}

static inline int promql_parse_quoted_(const char** p, char* out, size_t cap) {
    char quote;
    size_t n = 0;
    promql_skip_ws_(p);
    quote = **p;
    if (quote != '"' && quote != '\'') return PROMQL_ERR_PARSE;
    (*p)++;
    while (**p && **p != quote) {
        char c = *(*p)++;
        if (c == '\\' && **p) {
            c = *(*p)++;
        }
        if (n + 1u >= cap) return PROMQL_ERR_PARSE;
        out[n++] = c;
    }
    if (**p != quote) return PROMQL_ERR_PARSE;
    (*p)++;
    out[n] = '\0';
    return PROMQL_OK;
}

static inline int promql_parse_duration_(const char** p, int64_t* out_sec) {
    int64_t val = 0;
    int digits = 0;
    char unit;
    promql_skip_ws_(p);
    if (**p != '[') return PROMQL_ERR_PARSE;
    (*p)++;
    promql_skip_ws_(p);
    while (**p >= '0' && **p <= '9') {
        int64_t d = (int64_t)(**p - '0');
        if (val > (9223372036854775807LL - d) / 10LL) return PROMQL_ERR_PARSE;
        val = val * 10LL + d;
        digits++;
        (*p)++;
    }
    if (digits == 0 || val <= 0) return PROMQL_ERR_PARSE;
    unit = **p;
    if (unit == 's' || unit == 'S') {
        (*p)++;
    } else if (unit == 'm' || unit == 'M') {
        val *= 60LL;
        (*p)++;
    } else if (unit == 'h' || unit == 'H') {
        val *= 3600LL;
        (*p)++;
    } else if (unit == 'd' || unit == 'D') {
        val *= 86400LL;
        (*p)++;
    } else if (unit != ']' && !promql_is_space_(unit)) {
        return PROMQL_ERR_PARSE;
    }
    promql_skip_ws_(p);
    if (**p != ']') return PROMQL_ERR_PARSE;
    (*p)++;
    *out_sec = val;
    return PROMQL_OK;
}

static inline int promql_parse_by_clause_(const char** p, promql_query_t* q) {
    const char* save = *p;
    char kw[16];
    promql_skip_ws_(p);
    if (promql_parse_ident_(p, kw, sizeof(kw)) != PROMQL_OK ||
        !telemetryd_str_ieq_(kw, "by")) {
        *p = save;
        return PROMQL_OK;
    }
    promql_skip_ws_(p);
    if (**p != '(') return PROMQL_ERR_PARSE;
    (*p)++;
    for (;;) {
        char lbl[TELEMETRYD_MAX_LABEL_LEN];
        promql_skip_ws_(p);
        if (**p == ')') {
            (*p)++;
            break;
        }
        if (q->by_count >= PROMQL_MAX_BY_LABELS) return PROMQL_ERR_PARSE;
        if (promql_parse_ident_(p, lbl, sizeof(lbl)) != PROMQL_OK) return PROMQL_ERR_PARSE;
        (void)telemetryd_copy_str_(q->by_labels[q->by_count++], TELEMETRYD_MAX_LABEL_LEN, lbl);
        promql_skip_ws_(p);
        if (**p == ',') {
            (*p)++;
            continue;
        }
        if (**p == ')') {
            (*p)++;
            break;
        }
        return PROMQL_ERR_PARSE;
    }
    return PROMQL_OK;
}

static inline int promql_parse_selector_(const char** p, promql_query_t* q) {
    promql_skip_ws_(p);
    if (promql_parse_ident_(p, q->metric, sizeof(q->metric)) != PROMQL_OK) {
        return PROMQL_ERR_PARSE;
    }
    promql_skip_ws_(p);
    if (**p == '{') {
        (*p)++;
        for (;;) {
            promql_matcher_t* m;
            promql_skip_ws_(p);
            if (**p == '}') {
                (*p)++;
                break;
            }
            if (q->matcher_count >= PROMQL_MAX_MATCHERS) return PROMQL_ERR_PARSE;
            m = &q->matchers[q->matcher_count];
            if (promql_parse_ident_(p, m->label, sizeof(m->label)) != PROMQL_OK) {
                return PROMQL_ERR_PARSE;
            }
            promql_skip_ws_(p);
            if (**p == '=' && (*p)[1] == '~') {
                m->op = PROMQL_MATCH_SUBSTR;
                (*p) += 2;
            } else if (**p == '!' && (*p)[1] == '~') {
                m->op = PROMQL_MATCH_NSUBSTR;
                (*p) += 2;
            } else if (**p == '!' && (*p)[1] == '=') {
                m->op = PROMQL_MATCH_NEQ;
                (*p) += 2;
            } else if (**p == '^' && (*p)[1] == '=') {
                m->op = PROMQL_MATCH_PREFIX;
                (*p) += 2;
            } else if (**p == '=') {
                m->op = PROMQL_MATCH_EQ;
                (*p) += 1;
            } else {
                return PROMQL_ERR_PARSE;
            }
            if (promql_parse_quoted_(p, m->value, sizeof(m->value)) != PROMQL_OK) {
                return PROMQL_ERR_PARSE;
            }
            /* Handle ^prefix anchor inside =~ "^..." */
            if (m->op == PROMQL_MATCH_SUBSTR && m->value[0] == '^') {
                size_t len = strlen(m->value);
                memmove(m->value, m->value + 1, len);
                m->op = PROMQL_MATCH_PREFIX;
            }
            /* Strip optional trailing ".*" for regex-lite convenience */
            if (m->op == PROMQL_MATCH_PREFIX || m->op == PROMQL_MATCH_SUBSTR) {
                size_t len = strlen(m->value);
                if (len >= 2u && m->value[len - 2u] == '.' && m->value[len - 1u] == '*') {
                    m->value[len - 2u] = '\0';
                }
            }
            q->matcher_count++;
            promql_skip_ws_(p);
            if (**p == ',') {
                (*p)++;
                continue;
            }
            if (**p == '}') {
                (*p)++;
                break;
            }
            return PROMQL_ERR_PARSE;
        }
    }
    promql_skip_ws_(p);
    if (**p == '[') {
        if (promql_parse_duration_(p, &q->range_seconds) != PROMQL_OK) {
            return PROMQL_ERR_PARSE;
        }
    }
    return PROMQL_OK;
}

static inline int promql_parse(const char* expr, promql_query_t* out) {
    const char* p;
    char word[64];
    const char* after_word;
    int agg_open = 0;
    int func_open = 0;

    if (!expr || !out) return PROMQL_ERR_ARG;
    memset(out, 0, sizeof(*out));
    p = expr;
    promql_skip_ws_(&p);
    if (*p == '\0') return PROMQL_ERR_PARSE;

    /* Check for optional leading aggregation: sum/avg/min/max/count */
    after_word = p;
    if (promql_parse_ident_(&after_word, word, sizeof(word)) == PROMQL_OK) {
        promql_agg_t agg = PROMQL_AGG_NONE;
        if (telemetryd_str_ieq_(word, "sum"))        agg = PROMQL_AGG_SUM;
        else if (telemetryd_str_ieq_(word, "avg"))   agg = PROMQL_AGG_AVG;
        else if (telemetryd_str_ieq_(word, "min"))   agg = PROMQL_AGG_MIN;
        else if (telemetryd_str_ieq_(word, "max"))   agg = PROMQL_AGG_MAX;
        else if (telemetryd_str_ieq_(word, "count")) agg = PROMQL_AGG_COUNT;

        if (agg != PROMQL_AGG_NONE) {
            const char* q = after_word;
            promql_skip_ws_(&q);
            if (*q == '(') {
                out->agg = agg;
                p = q + 1;
                agg_open = 1;
            } else if (promql_parse_by_clause_(&q, out) == PROMQL_OK && out->by_count > 0) {
                promql_skip_ws_(&q);
                if (*q != '(') return PROMQL_ERR_PARSE;
                out->agg = agg;
                p = q + 1;
                agg_open = 1;
            }
        }
    }

    /* Check for optional range function: rate(...) or increase(...) */
    after_word = p;
    if (promql_parse_ident_(&after_word, word, sizeof(word)) == PROMQL_OK) {
        promql_func_t fn = PROMQL_FUNC_NONE;
        if (telemetryd_str_ieq_(word, "rate"))          fn = PROMQL_FUNC_RATE;
        else if (telemetryd_str_ieq_(word, "increase")) fn = PROMQL_FUNC_INCREASE;
        if (fn != PROMQL_FUNC_NONE) {
            const char* q = after_word;
            promql_skip_ws_(&q);
            if (*q == '(') {
                out->func = fn;
                p = q + 1;
                func_open = 1;
            }
        }
    }

    if (promql_parse_selector_(&p, out) != PROMQL_OK) {
        return PROMQL_ERR_PARSE;
    }

    if (func_open) {
        promql_skip_ws_(&p);
        if (*p != ')') return PROMQL_ERR_PARSE;
        p++;
        if (out->range_seconds <= 0) return PROMQL_ERR_PARSE;
    }

    if (agg_open) {
        promql_skip_ws_(&p);
        if (*p != ')') return PROMQL_ERR_PARSE;
        p++;
        /* Optional trailing `by (label)` */
        if (out->by_count == 0) {
            if (promql_parse_by_clause_(&p, out) != PROMQL_OK) {
                return PROMQL_ERR_PARSE;
            }
        }
    }

    promql_skip_ws_(&p);
    if (*p != '\0') return PROMQL_ERR_PARSE;
    return PROMQL_OK;
}

static inline int promql_match_label_(const char* actual, const promql_matcher_t* m) {
    size_t vlen = strlen(m->value);
    switch (m->op) {
        case PROMQL_MATCH_EQ:
            return strcmp(actual, m->value) == 0;
        case PROMQL_MATCH_NEQ:
            return strcmp(actual, m->value) != 0;
        case PROMQL_MATCH_PREFIX:
            return strncmp(actual, m->value, vlen) == 0;
        case PROMQL_MATCH_SUBSTR:
            return strstr(actual, m->value) != NULL;
        case PROMQL_MATCH_NSUBSTR:
            return strstr(actual, m->value) == NULL;
        default:
            return 0;
    }
}

static inline int promql_series_matches_(const telemetryd_series_entry_t* e,
                                         const promql_query_t* q) {
    size_t i;
    if (strcmp(e->metric, q->metric) != 0) {
        return 0;
    }
    for (i = 0; i < q->matcher_count; i++) {
        const promql_matcher_t* m = &q->matchers[i];
        const char* val = "";
        if (strcmp(m->label, "tenant") == 0) {
            val = e->tenant;
        } else if (strcmp(m->label, "service") == 0) {
            val = e->service;
        } else if (strcmp(m->label, "__name__") == 0) {
            val = e->metric;
        } else {
            val = "";
        }
        if (!promql_match_label_(val, m)) {
            return 0;
        }
    }
    return 1;
}

static inline int promql_eval_series_value_(const telemetryd_series_entry_t* e,
                                            const promql_query_t* q,
                                            int64_t eval_ts,
                                            double* out_val,
                                            int64_t* out_ts) {
    int64_t start_ts = (q->range_seconds > 0) ? (eval_ts - q->range_seconds) : 0;
    int64_t end_ts = eval_ts;
    size_t c_idx;
    size_t count = 0;
    int64_t first_ts = 0, last_ts = 0;
    double first_val = 0.0, last_val = 0.0, prev_val = 0.0;
    double increase = 0.0;

    for (c_idx = 0; c_idx < e->tsdb.num_chunks; c_idx++) {
        const isurus_tsdb_chunk_t* ch = &e->tsdb.chunks[c_idx];
        isurus_tsdb_decoder_t dec;
        int64_t ts = 0;
        double val = 0.0;

        if (ch->count == 0) continue;
        if (ch->first_ts > end_ts) break;
        if (q->range_seconds > 0 && ch->last_ts < start_ts) continue;

        if (isurus_tsdb_decoder_init(&dec, ch) != ISURUS_TSDB_OK) continue;
        while (isurus_tsdb_decoder_next(&dec, &ts, &val) == ISURUS_TSDB_OK) {
            if (ts > end_ts) break;
            if (q->range_seconds > 0 && ts < start_ts) continue;
            if (count == 0) {
                first_ts = ts;
                first_val = val;
                prev_val = val;
                increase = 0.0;
            } else {
                if (val >= prev_val) {
                    increase += (val - prev_val);
                } else {
                    /* Counter reset detected */
                    increase += val;
                }
                prev_val = val;
            }
            last_ts = ts;
            last_val = val;
            count++;
        }
    }

    if (count == 0) {
        return PROMQL_ERR_NOT_FOUND;
    }

    if (q->func == PROMQL_FUNC_RATE) {
        int64_t dt;
        if (count < 2u || last_ts <= first_ts) {
            return PROMQL_ERR_NOT_FOUND;
        }
        dt = last_ts - first_ts;
        *out_val = increase / (double)dt;
        *out_ts = last_ts;
        return PROMQL_OK;
    }
    if (q->func == PROMQL_FUNC_INCREASE) {
        if (count < 2u) {
            return PROMQL_ERR_NOT_FOUND;
        }
        (void)first_val;
        *out_val = increase;
        *out_ts = last_ts;
        return PROMQL_OK;
    }

    /* Instant vector: latest value at or before eval_ts */
    *out_val = last_val;
    *out_ts = last_ts;
    return PROMQL_OK;
}

static inline int promql_has_by_label_(const promql_query_t* q, const char* label) {
    size_t i;
    for (i = 0; i < q->by_count; i++) {
        if (strcmp(q->by_labels[i], label) == 0) return 1;
    }
    return 0;
}

static inline int promql_eval(telemetryd_t* td,
                              const char* expr,
                              int64_t eval_ts,
                              promql_result_t* out) {
    promql_query_t q;
    promql_sample_t raw[TELEMETRYD_MAX_SERIES];
    size_t raw_count = 0;
    size_t i;
    int rc;

    if (!td || !td->initialized || !expr || !out) {
        return PROMQL_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->eval_ts = eval_ts;

    rc = promql_parse(expr, &q);
    if (rc != PROMQL_OK) {
        return rc;
    }

    td->queries_served++;
    (void)isurus_counter_inc(td->m_queries_total);

    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        const telemetryd_series_entry_t* e = &td->series[i];
        double val = 0.0;
        int64_t ts = 0;
        if (!e->in_use) continue;
        if (!promql_series_matches_(e, &q)) continue;
        if (promql_eval_series_value_(e, &q, eval_ts, &val, &ts) == PROMQL_OK) {
            promql_sample_t* s = &raw[raw_count++];
            memset(s, 0, sizeof(*s));
            (void)telemetryd_copy_str_(s->metric, sizeof(s->metric), e->metric);
            (void)telemetryd_copy_str_(s->tenant, sizeof(s->tenant), e->tenant);
            (void)telemetryd_copy_str_(s->service, sizeof(s->service), e->service);
            s->has_tenant = 1;
            s->has_service = 1;
            s->ts = ts;
            s->value = val;
        }
    }

    if (q.agg == PROMQL_AGG_NONE) {
        size_t lim = (raw_count < PROMQL_MAX_RESULTS) ? raw_count : PROMQL_MAX_RESULTS;
        for (i = 0; i < lim; i++) {
            out->items[i] = raw[i];
        }
        out->count = lim;
        return PROMQL_OK;
    }

    /* Group by `by_labels` and aggregate */
    {
        size_t counts[PROMQL_MAX_RESULTS];
        int keep_tenant = promql_has_by_label_(&q, "tenant");
        int keep_service = promql_has_by_label_(&q, "service");
        memset(counts, 0, sizeof(counts));

        for (i = 0; i < raw_count; i++) {
            const promql_sample_t* s = &raw[i];
            size_t g;
            int found = -1;
            for (g = 0; g < out->count; g++) {
                const promql_sample_t* existing = &out->items[g];
                int t_eq = (!keep_tenant) || (strcmp(existing->tenant, s->tenant) == 0);
                int s_eq = (!keep_service) || (strcmp(existing->service, s->service) == 0);
                if (t_eq && s_eq) {
                    found = (int)g;
                    break;
                }
            }
            if (found < 0) {
                promql_sample_t* grp;
                if (out->count >= PROMQL_MAX_RESULTS) continue;
                g = out->count++;
                grp = &out->items[g];
                memset(grp, 0, sizeof(*grp));
                if (keep_tenant) {
                    (void)telemetryd_copy_str_(grp->tenant, sizeof(grp->tenant), s->tenant);
                    grp->has_tenant = 1;
                }
                if (keep_service) {
                    (void)telemetryd_copy_str_(grp->service, sizeof(grp->service), s->service);
                    grp->has_service = 1;
                }
                grp->ts = eval_ts;
                grp->value = (q.agg == PROMQL_AGG_COUNT) ? 1.0 : s->value;
                counts[g] = 1u;
            } else {
                promql_sample_t* grp = &out->items[found];
                counts[found]++;
                switch (q.agg) {
                    case PROMQL_AGG_SUM:
                    case PROMQL_AGG_AVG:
                        grp->value += s->value;
                        break;
                    case PROMQL_AGG_MIN:
                        if (s->value < grp->value) grp->value = s->value;
                        break;
                    case PROMQL_AGG_MAX:
                        if (s->value > grp->value) grp->value = s->value;
                        break;
                    case PROMQL_AGG_COUNT:
                        grp->value += 1.0;
                        break;
                    default:
                        break;
                }
            }
        }
        if (q.agg == PROMQL_AGG_AVG) {
            for (i = 0; i < out->count; i++) {
                if (counts[i] > 0) {
                    out->items[i].value /= (double)counts[i];
                }
            }
        }
    }

    return PROMQL_OK;
}

static inline int promql_render_json(const promql_result_t* res, char* buf, size_t cap) {
    telemetryd_strbuf_t sb;
    char tmp[256];
    size_t i;

    if (!res || !buf || cap == 0) return PROMQL_ERR_ARG;
    if (telemetryd_sb_init_(&sb, 512u) != TELEMETRYD_OK) return PROMQL_ERR_FULL;

    if (telemetryd_sb_append_(&sb, "{\"status\":\"success\",\"data\":{\"resultType\":\"vector\",\"result\":[") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return PROMQL_ERR_FULL;
    }

    for (i = 0; i < res->count; i++) {
        const promql_sample_t* s = &res->items[i];
        int first = 1;
        if (i > 0 && telemetryd_sb_append_len_(&sb, ",", 1u) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return PROMQL_ERR_FULL;
        }
        if (telemetryd_sb_append_(&sb, "{\"metric\":{") != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return PROMQL_ERR_FULL;
        }
        if (s->metric[0] != '\0') {
            if (telemetryd_sb_append_(&sb, "\"__name__\":") != TELEMETRYD_OK ||
                telemetryd_sb_append_json_str_(&sb, s->metric) != TELEMETRYD_OK) {
                telemetryd_sb_destroy_(&sb);
                return PROMQL_ERR_FULL;
            }
            first = 0;
        }
        if (s->has_tenant) {
            if ((!first && telemetryd_sb_append_len_(&sb, ",", 1u) != TELEMETRYD_OK) ||
                telemetryd_sb_append_(&sb, "\"tenant\":") != TELEMETRYD_OK ||
                telemetryd_sb_append_json_str_(&sb, s->tenant) != TELEMETRYD_OK) {
                telemetryd_sb_destroy_(&sb);
                return PROMQL_ERR_FULL;
            }
            first = 0;
        }
        if (s->has_service) {
            if ((!first && telemetryd_sb_append_len_(&sb, ",", 1u) != TELEMETRYD_OK) ||
                telemetryd_sb_append_(&sb, "\"service\":") != TELEMETRYD_OK ||
                telemetryd_sb_append_json_str_(&sb, s->service) != TELEMETRYD_OK) {
                telemetryd_sb_destroy_(&sb);
                return PROMQL_ERR_FULL;
            }
        }
        {
            int n = snprintf(tmp, sizeof(tmp), "},\"value\":[%lld,\"%.6f\"]}",
                             (long long)s->ts, s->value);
            if (n < 0 || telemetryd_sb_append_len_(&sb, tmp, (size_t)n) != TELEMETRYD_OK) {
                telemetryd_sb_destroy_(&sb);
                return PROMQL_ERR_FULL;
            }
        }
    }

    if (telemetryd_sb_append_(&sb, "]}}\n") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return PROMQL_ERR_FULL;
    }
    if (sb.len >= cap) {
        telemetryd_sb_destroy_(&sb);
        return PROMQL_ERR_FULL;
    }
    memcpy(buf, sb.buf, sb.len + 1u);
    {
        int out_len = (int)sb.len;
        telemetryd_sb_destroy_(&sb);
        return out_len;
    }
}

/* ========================================================================== */
/* 2. Alert Rules State Machine                                               */
/* ========================================================================== */

typedef enum {
    ALERT_OP_GT  = 0, /* >  */
    ALERT_OP_LT  = 1, /* <  */
    ALERT_OP_GTE = 2, /* >= */
    ALERT_OP_LTE = 3  /* <= */
} alert_op_t;

typedef enum {
    ALERT_STATE_INACTIVE = 0,
    ALERT_STATE_PENDING  = 1,
    ALERT_STATE_FIRING   = 2,
    ALERT_STATE_RESOLVED = 3
} alert_state_t;

typedef struct {
    int in_use;
    char name[ALERT_MAX_NAME_LEN];
    char expr[PROMQL_MAX_EXPR_LEN];
    char severity[ALERT_MAX_SEVERITY_LEN];
    char summary[ALERT_MAX_SUMMARY_LEN];
    alert_op_t op;
    double threshold;
    int64_t for_seconds;

    alert_state_t state;
    int64_t pending_since;
    int64_t firing_since;
    int64_t resolved_at;
    int64_t last_eval_ts;
    double last_value;
    uint64_t fire_count;
} alert_rule_t;

typedef struct {
    alert_rule_t rules[ALERT_MAX_RULES];
    size_t count;
} alert_engine_t;

static inline const char* alert_state_name(alert_state_t s) {
    switch (s) {
        case ALERT_STATE_INACTIVE: return "inactive";
        case ALERT_STATE_PENDING:  return "pending";
        case ALERT_STATE_FIRING:   return "firing";
        case ALERT_STATE_RESOLVED: return "resolved";
        default:                   return "unknown";
    }
}

static inline const char* alert_op_str(alert_op_t op) {
    switch (op) {
        case ALERT_OP_GT:  return ">";
        case ALERT_OP_LT:  return "<";
        case ALERT_OP_GTE: return ">=";
        case ALERT_OP_LTE: return "<=";
        default:           return "?";
    }
}

static inline int alert_engine_init(alert_engine_t* eng) {
    if (!eng) return PROMQL_ERR_ARG;
    memset(eng, 0, sizeof(*eng));
    return PROMQL_OK;
}

static inline int alert_engine_add_rule(alert_engine_t* eng,
                                        const char* name,
                                        const char* expr,
                                        alert_op_t op,
                                        double threshold,
                                        int64_t for_seconds,
                                        const char* severity,
                                        const char* summary) {
    alert_rule_t* r;
    if (!eng || !name || !expr || for_seconds < 0) return PROMQL_ERR_ARG;
    if (eng->count >= ALERT_MAX_RULES) return PROMQL_ERR_FULL;
    r = &eng->rules[eng->count];
    memset(r, 0, sizeof(*r));
    if (telemetryd_copy_str_(r->name, sizeof(r->name), name) != TELEMETRYD_OK ||
        telemetryd_copy_str_(r->expr, sizeof(r->expr), expr) != TELEMETRYD_OK) {
        return PROMQL_ERR_ARG;
    }
    (void)telemetryd_copy_str_(r->severity, sizeof(r->severity),
                               severity ? severity : "warning");
    (void)telemetryd_copy_str_(r->summary, sizeof(r->summary),
                               summary ? summary : name);
    r->op = op;
    r->threshold = threshold;
    r->for_seconds = for_seconds;
    r->state = ALERT_STATE_INACTIVE;
    r->in_use = 1;
    eng->count++;
    return PROMQL_OK;
}

static inline int alert_eval_cond_(double val, alert_op_t op, double threshold) {
    switch (op) {
        case ALERT_OP_GT:  return val > threshold;
        case ALERT_OP_LT:  return val < threshold;
        case ALERT_OP_GTE: return val >= threshold;
        case ALERT_OP_LTE: return val <= threshold;
        default:           return 0;
    }
}

static inline int alert_engine_eval_all(alert_engine_t* eng,
                                        telemetryd_t* td,
                                        int64_t now_ts) {
    size_t i;
    if (!eng || !td || !td->initialized) return PROMQL_ERR_ARG;
    for (i = 0; i < eng->count; i++) {
        alert_rule_t* r = &eng->rules[i];
        promql_result_t res;
        int triggered = 0;
        double sample_val = 0.0;
        size_t j;

        if (!r->in_use) continue;
        r->last_eval_ts = now_ts;
        if (promql_eval(td, r->expr, now_ts, &res) == PROMQL_OK && res.count > 0) {
            sample_val = res.items[0].value;
            for (j = 0; j < res.count; j++) {
                if (alert_eval_cond_(res.items[j].value, r->op, r->threshold)) {
                    triggered = 1;
                    sample_val = res.items[j].value;
                    break;
                }
            }
        }
        r->last_value = sample_val;

        switch (r->state) {
            case ALERT_STATE_INACTIVE:
            case ALERT_STATE_RESOLVED:
                if (triggered) {
                    if (r->for_seconds == 0) {
                        r->state = ALERT_STATE_FIRING;
                        r->pending_since = now_ts;
                        r->firing_since = now_ts;
                        r->fire_count++;
                    } else {
                        r->state = ALERT_STATE_PENDING;
                        r->pending_since = now_ts;
                    }
                } else if (r->state == ALERT_STATE_RESOLVED) {
                    r->state = ALERT_STATE_INACTIVE;
                }
                break;

            case ALERT_STATE_PENDING:
                if (!triggered) {
                    r->state = ALERT_STATE_INACTIVE;
                    r->pending_since = 0;
                } else if ((now_ts - r->pending_since) >= r->for_seconds) {
                    r->state = ALERT_STATE_FIRING;
                    r->firing_since = now_ts;
                    r->fire_count++;
                }
                break;

            case ALERT_STATE_FIRING:
                if (!triggered) {
                    r->state = ALERT_STATE_RESOLVED;
                    r->resolved_at = now_ts;
                }
                break;

            default:
                r->state = ALERT_STATE_INACTIVE;
                break;
        }
    }
    return PROMQL_OK;
}

static inline int alert_engine_render_json(const alert_engine_t* eng,
                                           char* buf,
                                           size_t cap) {
    telemetryd_strbuf_t sb;
    char tmp[384];
    size_t i;

    if (!eng || !buf || cap == 0) return PROMQL_ERR_ARG;
    if (telemetryd_sb_init_(&sb, 512u) != TELEMETRYD_OK) return PROMQL_ERR_FULL;

    if (telemetryd_sb_append_(&sb, "{\"status\":\"success\",\"data\":{\"alerts\":[") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return PROMQL_ERR_FULL;
    }

    for (i = 0; i < eng->count; i++) {
        const alert_rule_t* r = &eng->rules[i];
        int n;
        if (!r->in_use) continue;
        if (i > 0 && telemetryd_sb_append_len_(&sb, ",", 1u) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return PROMQL_ERR_FULL;
        }
        if (telemetryd_sb_append_(&sb, "{\"name\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, r->name) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, ",\"state\":\"") != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, alert_state_name(r->state)) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, "\",\"severity\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, r->severity) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, ",\"summary\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, r->summary) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, ",\"expr\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, r->expr) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return PROMQL_ERR_FULL;
        }
        n = snprintf(tmp, sizeof(tmp),
            ",\"op\":\"%s\",\"threshold\":%.6f,\"for_seconds\":%lld,"
            "\"value\":%.6f,\"pending_since\":%lld,\"firing_since\":%lld,"
            "\"resolved_at\":%lld,\"fire_count\":%llu}",
            alert_op_str(r->op),
            r->threshold,
            (long long)r->for_seconds,
            r->last_value,
            (long long)r->pending_since,
            (long long)r->firing_since,
            (long long)r->resolved_at,
            (unsigned long long)r->fire_count);
        if (n < 0 || telemetryd_sb_append_len_(&sb, tmp, (size_t)n) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return PROMQL_ERR_FULL;
        }
    }

    if (telemetryd_sb_append_(&sb, "]}}\n") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return PROMQL_ERR_FULL;
    }
    if (sb.len >= cap) {
        telemetryd_sb_destroy_(&sb);
        return PROMQL_ERR_FULL;
    }
    memcpy(buf, sb.buf, sb.len + 1u);
    {
        int out_len = (int)sb.len;
        telemetryd_sb_destroy_(&sb);
        return out_len;
    }
}

/* ========================================================================== */
/* 3. Disk-Backed Gorilla TSDB Block Persistence, CRC32 & Retention           */
/* ========================================================================== */

static inline uint32_t tsdb_crc32_update_(uint32_t crc, const uint8_t* data, size_t len) {
    size_t i;
    int b;
    for (i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

static inline uint32_t tsdb_crc32_(const uint8_t* data, size_t len) {
    return ~tsdb_crc32_update_(0xFFFFFFFFu, data, len);
}

static inline void tsdb_put_u32_le_(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void tsdb_put_u64_le_(uint8_t* p, uint64_t v) {
    tsdb_put_u32_le_(p, (uint32_t)(v & 0xFFFFFFFFu));
    tsdb_put_u32_le_(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t tsdb_get_u32_le_(const uint8_t* p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t tsdb_get_u64_le_(const uint8_t* p) {
    return ((uint64_t)tsdb_get_u32_le_(p)) |
           ((uint64_t)tsdb_get_u32_le_(p + 4) << 32);
}

static inline int tsdb_buf_append_(uint8_t** buf, size_t* len, size_t* cap,
                                   const void* data, size_t n) {
    if (*len + n > *cap) {
        size_t new_cap = (*cap == 0) ? 1024u : *cap;
        uint8_t* grown;
        while (new_cap < *len + n) {
            if (new_cap > (size_t)(-1) / 2u) {
                new_cap = *len + n;
                break;
            }
            new_cap *= 2u;
        }
        grown = (uint8_t*)realloc(*buf, new_cap);
        if (!grown) return PROMQL_ERR_IO;
        *buf = grown;
        *cap = new_cap;
    }
    if (n > 0) {
        memcpy(*buf + *len, data, n);
        *len += n;
    }
    return PROMQL_OK;
}

static inline int tsdb_ensure_dir_(const char* dir) {
#if defined(__unix__) || defined(__APPLE__)
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
        return PROMQL_ERR_IO;
    }
#else
    (void)dir;
#endif
    return PROMQL_OK;
}

/* Saves all active Gorilla TSDB series chunks into a CRC32-verified block file.
 * Format:
 *   Header (40 bytes):
 *     [0..3]   magic "ITSD"
 *     [4..7]   version (1)
 *     [8..15]  block_id (u64)
 *     [16..23] min_ts (i64)
 *     [24..31] max_ts (i64)
 *     [32..35] series_count (u32)
 *     [36..39] payload_crc32 (u32)
 *   Payload:
 *     For each series:
 *       u16 metric_len, metric bytes
 *       u16 tenant_len, tenant bytes
 *       u16 service_len, service bytes
 *       u32 chunk_count
 *       For each chunk:
 *         i64 first_ts, i64 last_ts, u32 sample_count, u64 bit_len, u32 byte_len
 *         raw Gorilla compressed bytes[byte_len]
 */
static inline int telemetryd_tsdb_save_block(const telemetryd_t* td,
                                             const char* data_dir,
                                             uint64_t block_id,
                                             char* out_path,
                                             size_t out_path_cap) {
    uint8_t* payload = NULL;
    size_t plen = 0, pcap = 0;
    uint8_t hdr[TSDB_BLOCK_HEADER_SIZE];
    int64_t min_ts = 0, max_ts = 0;
    int has_ts = 0;
    uint32_t saved_series = 0;
    uint32_t crc;
    size_t i;
    char tmp_path[512];
    char final_path[512];
    FILE* fp;
    int n;

    if (!td || !td->initialized || !data_dir || data_dir[0] == '\0') {
        return PROMQL_ERR_ARG;
    }
    if (tsdb_ensure_dir_(data_dir) != PROMQL_OK) {
        return PROMQL_ERR_IO;
    }

    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        const telemetryd_series_entry_t* e = &td->series[i];
        uint8_t meta[10];
        uint32_t c;
        size_t mlen, tlen, slen;
        if (!e->in_use || e->tsdb.num_chunks == 0) continue;

        mlen = strlen(e->metric);
        tlen = strlen(e->tenant);
        slen = strlen(e->service);
        meta[0] = (uint8_t)(mlen & 0xFFu);
        meta[1] = (uint8_t)((mlen >> 8) & 0xFFu);
        meta[2] = (uint8_t)(tlen & 0xFFu);
        meta[3] = (uint8_t)((tlen >> 8) & 0xFFu);
        meta[4] = (uint8_t)(slen & 0xFFu);
        meta[5] = (uint8_t)((slen >> 8) & 0xFFu);
        tsdb_put_u32_le_(meta + 6, (uint32_t)e->tsdb.num_chunks);

        if (tsdb_buf_append_(&payload, &plen, &pcap, meta, 2u) != PROMQL_OK ||
            tsdb_buf_append_(&payload, &plen, &pcap, e->metric, mlen) != PROMQL_OK ||
            tsdb_buf_append_(&payload, &plen, &pcap, meta + 2, 2u) != PROMQL_OK ||
            tsdb_buf_append_(&payload, &plen, &pcap, e->tenant, tlen) != PROMQL_OK ||
            tsdb_buf_append_(&payload, &plen, &pcap, meta + 4, 2u) != PROMQL_OK ||
            tsdb_buf_append_(&payload, &plen, &pcap, e->service, slen) != PROMQL_OK ||
            tsdb_buf_append_(&payload, &plen, &pcap, meta + 6, 4u) != PROMQL_OK) {
            free(payload);
            return PROMQL_ERR_IO;
        }

        for (c = 0; c < (uint32_t)e->tsdb.num_chunks; c++) {
            const isurus_tsdb_chunk_t* ch = &e->tsdb.chunks[c];
            size_t comp_bytes = isurus_tsdb_chunk_compressed_bytes(ch);
            uint8_t chdr[32];
            if (ch->count > 0) {
                if (!has_ts) {
                    min_ts = ch->first_ts;
                    max_ts = ch->last_ts;
                    has_ts = 1;
                } else {
                    if (ch->first_ts < min_ts) min_ts = ch->first_ts;
                    if (ch->last_ts > max_ts) max_ts = ch->last_ts;
                }
            }
            tsdb_put_u64_le_(chdr + 0, (uint64_t)ch->first_ts);
            tsdb_put_u64_le_(chdr + 8, (uint64_t)ch->last_ts);
            tsdb_put_u32_le_(chdr + 16, (uint32_t)ch->count);
            tsdb_put_u64_le_(chdr + 20, (uint64_t)ch->bits.bit_len);
            tsdb_put_u32_le_(chdr + 28, (uint32_t)comp_bytes);
            if (tsdb_buf_append_(&payload, &plen, &pcap, chdr, sizeof(chdr)) != PROMQL_OK ||
                (comp_bytes > 0 &&
                 tsdb_buf_append_(&payload, &plen, &pcap, ch->bits.data, comp_bytes) != PROMQL_OK)) {
                free(payload);
                return PROMQL_ERR_IO;
            }
        }
        saved_series++;
    }

    crc = payload ? tsdb_crc32_(payload, plen) : tsdb_crc32_((const uint8_t*)"", 0u);
    tsdb_put_u32_le_(hdr + 0, TSDB_BLOCK_MAGIC);
    tsdb_put_u32_le_(hdr + 4, TSDB_BLOCK_VERSION);
    tsdb_put_u64_le_(hdr + 8, block_id);
    tsdb_put_u64_le_(hdr + 16, (uint64_t)min_ts);
    tsdb_put_u64_le_(hdr + 24, (uint64_t)max_ts);
    tsdb_put_u32_le_(hdr + 32, saved_series);
    tsdb_put_u32_le_(hdr + 36, crc);

    n = snprintf(final_path, sizeof(final_path), "%s/block_%lld_%lld_%llu%s",
                 data_dir, (long long)min_ts, (long long)max_ts,
                 (unsigned long long)block_id, TSDB_BLOCK_EXT);
    if (n < 0 || (size_t)n >= sizeof(final_path)) {
        free(payload);
        return PROMQL_ERR_ARG;
    }
    n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", final_path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        free(payload);
        return PROMQL_ERR_ARG;
    }

    fp = fopen(tmp_path, "wb");
    if (!fp) {
        free(payload);
        return PROMQL_ERR_IO;
    }
    if (fwrite(hdr, 1u, sizeof(hdr), fp) != sizeof(hdr) ||
        (plen > 0 && fwrite(payload, 1u, plen, fp) != plen) ||
        fclose(fp) != 0) {
        free(payload);
        (void)remove(tmp_path);
        return PROMQL_ERR_IO;
    }
    free(payload);

    if (rename(tmp_path, final_path) != 0) {
        (void)remove(tmp_path);
        return PROMQL_ERR_IO;
    }
    if (out_path && out_path_cap > 0) {
        (void)telemetryd_copy_str_(out_path, out_path_cap, final_path);
    }
    return PROMQL_OK;
}

/* Loads a single CRC32-verified block file into td. */
static inline int telemetryd_tsdb_load_block(telemetryd_t* td, const char* path) {
    FILE* fp;
    long fsize;
    uint8_t* raw = NULL;
    size_t rlen;
    uint32_t magic, ver, series_count, stored_crc, calc_crc;
    size_t pos;
    uint32_t s;

    if (!td || !td->initialized || !path) return PROMQL_ERR_ARG;
    fp = fopen(path, "rb");
    if (!fp) return PROMQL_ERR_IO;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return PROMQL_ERR_IO;
    }
    fsize = ftell(fp);
    if (fsize < (long)TSDB_BLOCK_HEADER_SIZE) {
        fclose(fp);
        return PROMQL_ERR_CORRUPT;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return PROMQL_ERR_IO;
    }
    rlen = (size_t)fsize;
    raw = (uint8_t*)malloc(rlen);
    if (!raw) {
        fclose(fp);
        return PROMQL_ERR_IO;
    }
    if (fread(raw, 1u, rlen, fp) != rlen) {
        free(raw);
        fclose(fp);
        return PROMQL_ERR_IO;
    }
    fclose(fp);

    magic = tsdb_get_u32_le_(raw + 0);
    ver = tsdb_get_u32_le_(raw + 4);
    series_count = tsdb_get_u32_le_(raw + 32);
    stored_crc = tsdb_get_u32_le_(raw + 36);
    if (magic != TSDB_BLOCK_MAGIC || ver != TSDB_BLOCK_VERSION) {
        free(raw);
        return PROMQL_ERR_CORRUPT;
    }
    calc_crc = tsdb_crc32_(raw + TSDB_BLOCK_HEADER_SIZE, rlen - TSDB_BLOCK_HEADER_SIZE);
    if (calc_crc != stored_crc) {
        free(raw);
        return PROMQL_ERR_CRC;
    }

    pos = TSDB_BLOCK_HEADER_SIZE;
    for (s = 0; s < series_count; s++) {
        char metric[TELEMETRYD_MAX_NAME_LEN];
        char tenant[TELEMETRYD_MAX_LABEL_LEN];
        char service[TELEMETRYD_MAX_LABEL_LEN];
        uint16_t mlen, tlen, slen;
        uint32_t ccount, c;

        if (pos + 2u > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        mlen = (uint16_t)((uint16_t)raw[pos] | ((uint16_t)raw[pos + 1] << 8));
        pos += 2u;
        if (mlen >= sizeof(metric) || pos + mlen > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        memcpy(metric, raw + pos, mlen); metric[mlen] = '\0'; pos += mlen;

        if (pos + 2u > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        tlen = (uint16_t)((uint16_t)raw[pos] | ((uint16_t)raw[pos + 1] << 8));
        pos += 2u;
        if (tlen >= sizeof(tenant) || pos + tlen > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        memcpy(tenant, raw + pos, tlen); tenant[tlen] = '\0'; pos += tlen;

        if (pos + 2u > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        slen = (uint16_t)((uint16_t)raw[pos] | ((uint16_t)raw[pos + 1] << 8));
        pos += 2u;
        if (slen >= sizeof(service) || pos + slen > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        memcpy(service, raw + pos, slen); service[slen] = '\0'; pos += slen;

        if (pos + 4u > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
        ccount = tsdb_get_u32_le_(raw + pos);
        pos += 4u;

        for (c = 0; c < ccount; c++) {
            uint32_t sample_count, byte_len;
            uint64_t bit_len;
            isurus_tsdb_decoder_t dec;
            int64_t ts = 0;
            double val = 0.0;

            if (pos + 32u > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }
            sample_count = tsdb_get_u32_le_(raw + pos + 16);
            bit_len = tsdb_get_u64_le_(raw + pos + 20);
            byte_len = tsdb_get_u32_le_(raw + pos + 28);
            pos += 32u;
            if (pos + byte_len > rlen) { free(raw); return PROMQL_ERR_CORRUPT; }

            if (isurus_tsdb_decoder_init_raw(&dec, raw + pos, byte_len,
                                             (size_t)bit_len, (size_t)sample_count) == ISURUS_TSDB_OK) {
                while (isurus_tsdb_decoder_next(&dec, &ts, &val) == ISURUS_TSDB_OK) {
                    (void)telemetryd_ingest(td, metric, tenant, service, ts, val, -1.0);
                }
            }
            pos += byte_len;
        }
    }

    free(raw);
    return PROMQL_OK;
}

static inline int tsdb_has_ext_(const char* name, const char* ext) {
    size_t nlen = strlen(name);
    size_t elen = strlen(ext);
    if (nlen < elen) return 0;
    return strcmp(name + nlen - elen, ext) == 0;
}

static inline int telemetryd_tsdb_load_dir(telemetryd_t* td,
                                           const char* data_dir,
                                           size_t* out_loaded) {
#if defined(__unix__) || defined(__APPLE__)
    DIR* d;
    struct dirent* ent;
    size_t loaded = 0;
    if (!td || !td->initialized || !data_dir) return PROMQL_ERR_ARG;
    d = opendir(data_dir);
    if (!d) {
        if (out_loaded) *out_loaded = 0;
        return PROMQL_OK;
    }
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "block_", 6u) == 0 &&
            tsdb_has_ext_(ent->d_name, TSDB_BLOCK_EXT)) {
            char path[512];
            int n = snprintf(path, sizeof(path), "%s/%s", data_dir, ent->d_name);
            if (n > 0 && (size_t)n < sizeof(path)) {
                if (telemetryd_tsdb_load_block(td, path) == PROMQL_OK) {
                    loaded++;
                }
            }
        }
    }
    closedir(d);
    if (out_loaded) *out_loaded = loaded;
    return PROMQL_OK;
#else
    (void)td; (void)data_dir;
    if (out_loaded) *out_loaded = 0;
    return PROMQL_OK;
#endif
}

/* Prunes block files whose max_ts < (now_ts - retention_seconds). */
static inline int telemetryd_tsdb_prune_blocks(const char* data_dir,
                                               int64_t now_ts,
                                               int64_t retention_seconds,
                                               size_t* out_pruned) {
#if defined(__unix__) || defined(__APPLE__)
    DIR* d;
    struct dirent* ent;
    size_t pruned = 0;
    int64_t cutoff;
    if (!data_dir || retention_seconds < 0) return PROMQL_ERR_ARG;
    cutoff = now_ts - retention_seconds;
    d = opendir(data_dir);
    if (!d) {
        if (out_pruned) *out_pruned = 0;
        return PROMQL_OK;
    }
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "block_", 6u) == 0 &&
            tsdb_has_ext_(ent->d_name, TSDB_BLOCK_EXT)) {
            char path[512];
            FILE* fp;
            uint8_t hdr[TSDB_BLOCK_HEADER_SIZE];
            int n = snprintf(path, sizeof(path), "%s/%s", data_dir, ent->d_name);
            if (n <= 0 || (size_t)n >= sizeof(path)) continue;
            fp = fopen(path, "rb");
            if (!fp) continue;
            if (fread(hdr, 1u, sizeof(hdr), fp) == sizeof(hdr)) {
                uint32_t magic = tsdb_get_u32_le_(hdr + 0);
                int64_t max_ts = (int64_t)tsdb_get_u64_le_(hdr + 24);
                fclose(fp);
                if (magic == TSDB_BLOCK_MAGIC && max_ts < cutoff) {
                    if (remove(path) == 0) {
                        pruned++;
                    }
                }
            } else {
                fclose(fp);
            }
        }
    }
    closedir(d);
    if (out_pruned) *out_pruned = pruned;
    return PROMQL_OK;
#else
    (void)data_dir; (void)now_ts; (void)retention_seconds;
    if (out_pruned) *out_pruned = 0;
    return PROMQL_OK;
#endif
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_TELEMETRYD_PROMQL_ALERT_H */
