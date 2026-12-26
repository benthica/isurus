/* isurus-telemetryd: Gorilla Time-Series & Observability Collector Core (strict ISO C99).
 *
 * Composes existing Isurus runtime headers with zero external dependencies and NO -lm:
 *   - runtime/isurus_tsdb.h     : Gorilla delta-of-delta + IEEE-754 XOR TSDB & rollups
 *   - runtime/isurus_sketches.h : 1KB HyperLogLog (p=10), Bloom filter, reservoir quantiles
 *   - runtime/isurus_metrics.h  : Thread-safe Prometheus/OpenMetrics self-observability
 *   - runtime/isurus_compress.h : RFC 1951/1952 Gzip snapshot compression
 *
 * Note: The Prometheus registry header in this repository is runtime/isurus_metrics.h.
 *
 * All functions are static inline; compiles cleanly under:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread
 */

#ifndef ISURUS_TELEMETRYD_CORE_H
#define ISURUS_TELEMETRYD_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_tsdb.h"
#include "isurus_sketches.h"
#include "isurus_metrics.h"
#include "isurus_compress.h"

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

#define TELEMETRYD_OK               0
#define TELEMETRYD_ERR_ARG         (-1)
#define TELEMETRYD_ERR_NOMEM       (-2)
#define TELEMETRYD_ERR_FULL        (-3)
#define TELEMETRYD_ERR_NOT_FOUND   (-4)
#define TELEMETRYD_ERR_OOO         (-5)
#define TELEMETRYD_ERR_PARSE       (-6)
#define TELEMETRYD_ERR_COMPRESS    (-7)

#define TELEMETRYD_MAX_SERIES             64u
#define TELEMETRYD_MAX_NAME_LEN           128u
#define TELEMETRYD_MAX_LABEL_LEN          64u
#define TELEMETRYD_DEFAULT_CHUNK_CAP      1024u
#define TELEMETRYD_DEFAULT_BLOOM_BITS     8192u
#define TELEMETRYD_DEFAULT_BLOOM_HASHES   5u
#define TELEMETRYD_DEFAULT_QUANTILE_CAP   2048u

typedef struct {
    int in_use;
    char metric[TELEMETRYD_MAX_NAME_LEN];
    char tenant[TELEMETRYD_MAX_LABEL_LEN];
    char service[TELEMETRYD_MAX_LABEL_LEN];
    isurus_tsdb_series_t tsdb;
    isurus_quantiles_t quantiles;
} telemetryd_series_entry_t;

typedef struct {
    size_t active_series;
    uint64_t samples_ingested;
    uint64_t samples_rejected;
    uint64_t queries_served;
    uint64_t snapshots_exported;
    size_t tsdb_raw_bytes;
    size_t tsdb_compressed_bytes;
    double compression_ratio;
    double unique_tenants_est;
    double unique_services_est;
    uint64_t bloom_inserts;
    isurus_quantile_summary_t latency;
} telemetryd_stats_t;

typedef struct {
    telemetryd_series_entry_t series[TELEMETRYD_MAX_SERIES];
    size_t series_count;
    size_t chunk_capacity;

    isurus_hll_t tenant_hll;          /* Fixed 1 KB (p=10, 1024 registers) */
    isurus_hll_t service_hll;         /* Fixed 1 KB (p=10, 1024 registers) */
    isurus_bloom_t entity_bloom;      /* Tracks "tenant:service" pairs */
    isurus_quantiles_t latency_q;     /* Streaming latency p50/p90/p95/p99/p99.9 */

    uint64_t samples_ingested;
    uint64_t samples_rejected;
    uint64_t queries_served;
    uint64_t snapshots_exported;

    isurus_metrics_reg_t prom_reg;
    isurus_metric_t* m_ingested_total;
    isurus_metric_t* m_rejected_total;
    isurus_metric_t* m_queries_total;
    isurus_metric_t* m_snapshots_total;
    isurus_metric_t* m_active_series;
    isurus_metric_t* m_raw_bytes;
    isurus_metric_t* m_compressed_bytes;
    isurus_metric_t* m_unique_tenants;
    isurus_metric_t* m_unique_services;
    isurus_metric_t* m_latency_ms;
    int initialized;
} telemetryd_t;

/* ---- Internal string & JSON helpers ---- */

static inline int telemetryd_copy_str_(char* dst, size_t dst_cap, const char* src) {
    size_t len;
    if (!dst || dst_cap == 0 || !src) {
        return TELEMETRYD_ERR_ARG;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        return TELEMETRYD_ERR_ARG;
    }
    memcpy(dst, src, len + 1u);
    return TELEMETRYD_OK;
}

static inline int telemetryd_ascii_lower_(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

static inline int telemetryd_str_ieq_(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (telemetryd_ascii_lower_((unsigned char)*a) !=
            telemetryd_ascii_lower_((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static inline int telemetryd_parse_agg(const char* name, isurus_tsdb_agg_t* out) {
    if (!name || !out) {
        return TELEMETRYD_ERR_ARG;
    }
    if (telemetryd_str_ieq_(name, "MIN"))   { *out = ISURUS_TSDB_AGG_MIN;   return TELEMETRYD_OK; }
    if (telemetryd_str_ieq_(name, "MAX"))   { *out = ISURUS_TSDB_AGG_MAX;   return TELEMETRYD_OK; }
    if (telemetryd_str_ieq_(name, "AVG"))   { *out = ISURUS_TSDB_AGG_AVG;   return TELEMETRYD_OK; }
    if (telemetryd_str_ieq_(name, "SUM"))   { *out = ISURUS_TSDB_AGG_SUM;   return TELEMETRYD_OK; }
    if (telemetryd_str_ieq_(name, "COUNT")) { *out = ISURUS_TSDB_AGG_COUNT; return TELEMETRYD_OK; }
    if (telemetryd_str_ieq_(name, "RATE"))  { *out = ISURUS_TSDB_AGG_RATE;  return TELEMETRYD_OK; }
    return TELEMETRYD_ERR_ARG;
}

static inline const char* telemetryd_agg_name(isurus_tsdb_agg_t agg) {
    switch (agg) {
        case ISURUS_TSDB_AGG_MIN:   return "MIN";
        case ISURUS_TSDB_AGG_MAX:   return "MAX";
        case ISURUS_TSDB_AGG_AVG:   return "AVG";
        case ISURUS_TSDB_AGG_SUM:   return "SUM";
        case ISURUS_TSDB_AGG_COUNT: return "COUNT";
        case ISURUS_TSDB_AGG_RATE:  return "RATE";
        default:                    return "UNKNOWN";
    }
}

static inline int telemetryd_make_entity_key_(char* buf, size_t cap,
                                              const char* tenant,
                                              const char* service) {
    int n = snprintf(buf, cap, "%s:%s", tenant, service);
    if (n < 0 || (size_t)n >= cap) {
        return TELEMETRYD_ERR_ARG;
    }
    return TELEMETRYD_OK;
}

static inline int telemetryd_is_ws_(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Finds `"<key>"` followed by `:` inside a flat JSON object. */
static inline const char* telemetryd_json_find_val_(const char* json, size_t len, const char* key) {
    size_t klen = strlen(key);
    size_t i = 0;
    while (i < len) {
        if (json[i] == '"') {
            size_t start = i + 1u;
            size_t end = start;
            while (end < len && json[end] != '"') {
                if (json[end] == '\\' && end + 1u < len) {
                    end += 2u;
                } else {
                    end++;
                }
            }
            if (end >= len) return NULL;
            if ((end - start) == klen && memcmp(json + start, key, klen) == 0) {
                size_t p = end + 1u;
                while (p < len && telemetryd_is_ws_(json[p])) p++;
                if (p < len && json[p] == ':') {
                    p++;
                    while (p < len && telemetryd_is_ws_(json[p])) p++;
                    return (p < len) ? (json + p) : NULL;
                }
            }
            i = end + 1u;
        } else {
            i++;
        }
    }
    return NULL;
}

static inline int telemetryd_json_get_str_(const char* json, size_t len,
                                           const char* key,
                                           char* out, size_t out_cap) {
    const char* p = telemetryd_json_find_val_(json, len, key);
    const char* end = json + len;
    size_t w = 0;
    if (!p || *p != '"' || out_cap == 0) {
        return TELEMETRYD_ERR_PARSE;
    }
    p++;
    while (p < end && *p != '"') {
        char c = *p++;
        if (c == '\\') {
            if (p >= end) return TELEMETRYD_ERR_PARSE;
            c = *p++;
        }
        if (w + 1u >= out_cap) {
            return TELEMETRYD_ERR_ARG;
        }
        out[w++] = c;
    }
    if (p >= end || *p != '"') {
        return TELEMETRYD_ERR_PARSE;
    }
    out[w] = '\0';
    return TELEMETRYD_OK;
}

static inline int telemetryd_json_get_i64_(const char* json, size_t len,
                                           const char* key, int64_t* out) {
    const char* p = telemetryd_json_find_val_(json, len, key);
    char tmp[64];
    size_t n = 0;
    char* endp = NULL;
    long long v;
    const char* end = json + len;
    if (!p || !out) return TELEMETRYD_ERR_PARSE;
    while (p < end && n + 1u < sizeof(tmp)) {
        char c = *p;
        if ((c >= '0' && c <= '9') || c == '-' || c == '+') {
            tmp[n++] = c;
            p++;
        } else {
            break;
        }
    }
    if (n == 0) return TELEMETRYD_ERR_PARSE;
    tmp[n] = '\0';
    v = strtoll(tmp, &endp, 10);
    if (!endp || *endp != '\0') return TELEMETRYD_ERR_PARSE;
    *out = (int64_t)v;
    return TELEMETRYD_OK;
}

static inline int telemetryd_json_get_double_(const char* json, size_t len,
                                              const char* key, double* out) {
    const char* p = telemetryd_json_find_val_(json, len, key);
    char tmp[64];
    size_t n = 0;
    char* endp = NULL;
    double v;
    const char* end = json + len;
    if (!p || !out) return TELEMETRYD_ERR_PARSE;
    while (p < end && n + 1u < sizeof(tmp)) {
        char c = *p;
        if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') {
            tmp[n++] = c;
            p++;
        } else {
            break;
        }
    }
    if (n == 0) return TELEMETRYD_ERR_PARSE;
    tmp[n] = '\0';
    v = strtod(tmp, &endp);
    if (!endp || *endp != '\0') return TELEMETRYD_ERR_PARSE;
    *out = v;
    return TELEMETRYD_OK;
}

/* ---- Dynamic string builder for snapshot export ---- */

typedef struct {
    char* buf;
    size_t len;
    size_t cap;
} telemetryd_strbuf_t;

static inline int telemetryd_sb_init_(telemetryd_strbuf_t* sb, size_t initial_cap) {
    size_t cap = initial_cap ? initial_cap : 1024u;
    sb->buf = (char*)malloc(cap);
    if (!sb->buf) {
        sb->len = 0;
        sb->cap = 0;
        return TELEMETRYD_ERR_NOMEM;
    }
    sb->buf[0] = '\0';
    sb->len = 0;
    sb->cap = cap;
    return TELEMETRYD_OK;
}

static inline void telemetryd_sb_destroy_(telemetryd_strbuf_t* sb) {
    free(sb->buf);
    sb->buf = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static inline int telemetryd_sb_reserve_(telemetryd_strbuf_t* sb, size_t extra) {
    size_t needed;
    size_t new_cap;
    char* grown;
    if (extra + 1u > (size_t)(-1) - sb->len) {
        return TELEMETRYD_ERR_NOMEM;
    }
    needed = sb->len + extra + 1u;
    if (needed <= sb->cap) {
        return TELEMETRYD_OK;
    }
    new_cap = sb->cap ? sb->cap : 1024u;
    while (new_cap < needed) {
        if (new_cap > (size_t)(-1) / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    grown = (char*)realloc(sb->buf, new_cap);
    if (!grown) {
        return TELEMETRYD_ERR_NOMEM;
    }
    sb->buf = grown;
    sb->cap = new_cap;
    return TELEMETRYD_OK;
}

static inline int telemetryd_sb_append_len_(telemetryd_strbuf_t* sb, const char* s, size_t n) {
    int rc = telemetryd_sb_reserve_(sb, n);
    if (rc != TELEMETRYD_OK) return rc;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
    return TELEMETRYD_OK;
}

static inline int telemetryd_sb_append_(telemetryd_strbuf_t* sb, const char* s) {
    return telemetryd_sb_append_len_(sb, s, strlen(s));
}

static inline int telemetryd_sb_append_json_str_(telemetryd_strbuf_t* sb, const char* s) {
    int rc = telemetryd_sb_append_len_(sb, "\"", 1u);
    if (rc != TELEMETRYD_OK) return rc;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c == '"' || c == '\\') {
            char esc[2];
            esc[0] = '\\';
            esc[1] = (char)c;
            rc = telemetryd_sb_append_len_(sb, esc, 2u);
        } else if (c == '\n') {
            rc = telemetryd_sb_append_len_(sb, "\\n", 2u);
        } else if (c == '\r') {
            rc = telemetryd_sb_append_len_(sb, "\\r", 2u);
        } else if (c == '\t') {
            rc = telemetryd_sb_append_len_(sb, "\\t", 2u);
        } else if (c < 0x20u) {
            char esc[7];
            snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
            rc = telemetryd_sb_append_len_(sb, esc, 6u);
        } else {
            char ch = (char)c;
            rc = telemetryd_sb_append_len_(sb, &ch, 1u);
        }
        if (rc != TELEMETRYD_OK) return rc;
    }
    return telemetryd_sb_append_len_(sb, "\"", 1u);
}

/* ---- Collector Lifecycle ---- */

static inline int telemetryd_init(telemetryd_t* td) {
    static const double latency_buckets[] = {
        0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0
    };
    int rc;

    if (!td) {
        return TELEMETRYD_ERR_ARG;
    }
    memset(td, 0, sizeof(*td));
    td->chunk_capacity = TELEMETRYD_DEFAULT_CHUNK_CAP;

    isurus_hll_init(&td->tenant_hll);
    isurus_hll_init(&td->service_hll);

    rc = isurus_bloom_init(&td->entity_bloom,
                           TELEMETRYD_DEFAULT_BLOOM_BITS,
                           TELEMETRYD_DEFAULT_BLOOM_HASHES);
    if (rc != ISURUS_SKETCH_OK) {
        return TELEMETRYD_ERR_NOMEM;
    }

    rc = isurus_quantiles_init(&td->latency_q, TELEMETRYD_DEFAULT_QUANTILE_CAP);
    if (rc != ISURUS_SKETCH_OK) {
        isurus_bloom_destroy(&td->entity_bloom);
        return TELEMETRYD_ERR_NOMEM;
    }

    rc = isurus_metrics_init(&td->prom_reg);
    if (rc != ISURUS_METRICS_OK) {
        isurus_quantiles_destroy(&td->latency_q);
        isurus_bloom_destroy(&td->entity_bloom);
        return TELEMETRYD_ERR_NOMEM;
    }

    td->m_ingested_total = isurus_metrics_counter(
        &td->prom_reg, "telemetryd_samples_ingested_total",
        "Total telemetry samples ingested into Gorilla TSDB.", NULL, 0);
    td->m_rejected_total = isurus_metrics_counter(
        &td->prom_reg, "telemetryd_samples_rejected_total",
        "Total telemetry samples rejected (out-of-order or capacity).", NULL, 0);
    td->m_queries_total = isurus_metrics_counter(
        &td->prom_reg, "telemetryd_queries_total",
        "Total time-range and rollup queries served.", NULL, 0);
    td->m_snapshots_total = isurus_metrics_counter(
        &td->prom_reg, "telemetryd_snapshots_exported_total",
        "Total Gzip-compressed snapshots exported.", NULL, 0);
    td->m_active_series = isurus_metrics_gauge(
        &td->prom_reg, "telemetryd_active_series",
        "Number of active Gorilla TSDB series.", NULL, 0);
    td->m_raw_bytes = isurus_metrics_gauge(
        &td->prom_reg, "telemetryd_tsdb_raw_bytes",
        "Total uncompressed sample bytes stored across all series.", NULL, 0);
    td->m_compressed_bytes = isurus_metrics_gauge(
        &td->prom_reg, "telemetryd_tsdb_compressed_bytes",
        "Total Gorilla-compressed bytes stored across all series.", NULL, 0);
    td->m_unique_tenants = isurus_metrics_gauge(
        &td->prom_reg, "telemetryd_unique_tenants_estimate",
        "HyperLogLog (1KB) estimate of unique tenants.", NULL, 0);
    td->m_unique_services = isurus_metrics_gauge(
        &td->prom_reg, "telemetryd_unique_services_estimate",
        "HyperLogLog (1KB) estimate of unique services.", NULL, 0);
    td->m_latency_ms = isurus_metrics_histogram(
        &td->prom_reg, "telemetryd_ingest_latency_ms",
        "Observed ingest/operation latency in milliseconds.", NULL, 0,
        latency_buckets, sizeof(latency_buckets) / sizeof(latency_buckets[0]));

    if (!td->m_ingested_total || !td->m_rejected_total || !td->m_queries_total ||
        !td->m_snapshots_total || !td->m_active_series || !td->m_raw_bytes ||
        !td->m_compressed_bytes || !td->m_unique_tenants || !td->m_unique_services ||
        !td->m_latency_ms) {
        isurus_metrics_destroy(&td->prom_reg);
        isurus_quantiles_destroy(&td->latency_q);
        isurus_bloom_destroy(&td->entity_bloom);
        return TELEMETRYD_ERR_NOMEM;
    }

    td->initialized = 1;
    return TELEMETRYD_OK;
}

static inline void telemetryd_destroy(telemetryd_t* td) {
    size_t i;
    if (!td || !td->initialized) {
        return;
    }
    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        if (td->series[i].in_use) {
            isurus_tsdb_series_destroy(&td->series[i].tsdb);
            isurus_quantiles_destroy(&td->series[i].quantiles);
            td->series[i].in_use = 0;
        }
    }
    isurus_bloom_destroy(&td->entity_bloom);
    isurus_quantiles_destroy(&td->latency_q);
    isurus_metrics_destroy(&td->prom_reg);
    memset(td, 0, sizeof(*td));
}

/* ---- Internal series lookup ---- */

static inline telemetryd_series_entry_t* telemetryd_find_series_(
    telemetryd_t* td,
    const char* metric,
    const char* tenant,
    const char* service) {
    size_t i;
    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        telemetryd_series_entry_t* e = &td->series[i];
        if (e->in_use &&
            strcmp(e->metric, metric) == 0 &&
            strcmp(e->tenant, tenant) == 0 &&
            strcmp(e->service, service) == 0) {
            return e;
        }
    }
    return NULL;
}

static inline telemetryd_series_entry_t* telemetryd_get_or_create_series_(
    telemetryd_t* td,
    const char* metric,
    const char* tenant,
    const char* service,
    int* err_out) {
    telemetryd_series_entry_t* e = telemetryd_find_series_(td, metric, tenant, service);
    size_t i;
    if (e) {
        if (err_out) *err_out = TELEMETRYD_OK;
        return e;
    }
    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        if (!td->series[i].in_use) {
            e = &td->series[i];
            if (telemetryd_copy_str_(e->metric, sizeof(e->metric), metric) != TELEMETRYD_OK ||
                telemetryd_copy_str_(e->tenant, sizeof(e->tenant), tenant) != TELEMETRYD_OK ||
                telemetryd_copy_str_(e->service, sizeof(e->service), service) != TELEMETRYD_OK) {
                if (err_out) *err_out = TELEMETRYD_ERR_ARG;
                return NULL;
            }
            if (isurus_tsdb_series_init(&e->tsdb, td->chunk_capacity) != ISURUS_TSDB_OK) {
                if (err_out) *err_out = TELEMETRYD_ERR_NOMEM;
                return NULL;
            }
            if (isurus_quantiles_init(&e->quantiles, 512u) != ISURUS_SKETCH_OK) {
                isurus_tsdb_series_destroy(&e->tsdb);
                if (err_out) *err_out = TELEMETRYD_ERR_NOMEM;
                return NULL;
            }
            e->in_use = 1;
            td->series_count++;
            if (err_out) *err_out = TELEMETRYD_OK;
            return e;
        }
    }
    if (err_out) *err_out = TELEMETRYD_ERR_FULL;
    return NULL;
}

static inline void telemetryd_refresh_prom_gauges_(telemetryd_t* td) {
    size_t i;
    size_t raw_bytes = 0;
    size_t comp_bytes = 0;
    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        if (td->series[i].in_use) {
            raw_bytes += isurus_tsdb_series_raw_bytes(&td->series[i].tsdb);
            comp_bytes += isurus_tsdb_series_compressed_bytes(&td->series[i].tsdb);
        }
    }
    (void)isurus_gauge_set(td->m_active_series, (double)td->series_count);
    (void)isurus_gauge_set(td->m_raw_bytes, (double)raw_bytes);
    (void)isurus_gauge_set(td->m_compressed_bytes, (double)comp_bytes);
    (void)isurus_gauge_set(td->m_unique_tenants, isurus_hll_count(&td->tenant_hll));
    (void)isurus_gauge_set(td->m_unique_services, isurus_hll_count(&td->service_hll));
}

/* ---- Metric Ingest Pipeline ---- */

static inline int telemetryd_ingest(telemetryd_t* td,
                                    const char* metric,
                                    const char* tenant,
                                    const char* service,
                                    int64_t ts,
                                    double value,
                                    double latency_ms) {
    telemetryd_series_entry_t* e;
    char entity_key[TELEMETRYD_MAX_LABEL_LEN * 2u + 2u];
    int err = TELEMETRYD_OK;
    int rc;

    if (!td || !td->initialized || !metric || !tenant || !service ||
        metric[0] == '\0' || tenant[0] == '\0' || service[0] == '\0') {
        return TELEMETRYD_ERR_ARG;
    }

    e = telemetryd_get_or_create_series_(td, metric, tenant, service, &err);
    if (!e) {
        td->samples_rejected++;
        (void)isurus_counter_inc(td->m_rejected_total);
        return err;
    }

    rc = isurus_tsdb_series_append(&e->tsdb, ts, value);
    if (rc != ISURUS_TSDB_OK) {
        td->samples_rejected++;
        (void)isurus_counter_inc(td->m_rejected_total);
        return (rc == ISURUS_TSDB_ERR_OOO) ? TELEMETRYD_ERR_OOO : TELEMETRYD_ERR_NOMEM;
    }

    (void)isurus_hll_add_str(&td->tenant_hll, tenant);
    (void)isurus_hll_add_str(&td->service_hll, service);
    if (telemetryd_make_entity_key_(entity_key, sizeof(entity_key), tenant, service) == TELEMETRYD_OK) {
        (void)isurus_bloom_add_str(&td->entity_bloom, entity_key);
    }

    if (latency_ms >= 0.0) {
        (void)isurus_quantiles_record(&td->latency_q, latency_ms);
        (void)isurus_quantiles_record(&e->quantiles, latency_ms);
        (void)isurus_histogram_observe(td->m_latency_ms, latency_ms);
    }

    td->samples_ingested++;
    (void)isurus_counter_inc(td->m_ingested_total);
    return TELEMETRYD_OK;
}

static inline int telemetryd_ingest_json(telemetryd_t* td,
                                         const char* json,
                                         size_t json_len) {
    char metric[TELEMETRYD_MAX_NAME_LEN];
    char tenant[TELEMETRYD_MAX_LABEL_LEN];
    char service[TELEMETRYD_MAX_LABEL_LEN];
    int64_t ts = 0;
    double value = 0.0;
    double latency_ms = -1.0;

    if (!td || !td->initialized || !json || json_len == 0) {
        return TELEMETRYD_ERR_ARG;
    }
    if (telemetryd_json_get_str_(json, json_len, "metric", metric, sizeof(metric)) != TELEMETRYD_OK) {
        return TELEMETRYD_ERR_PARSE;
    }
    if (telemetryd_json_get_str_(json, json_len, "tenant", tenant, sizeof(tenant)) != TELEMETRYD_OK) {
        (void)telemetryd_copy_str_(tenant, sizeof(tenant), "default");
    }
    if (telemetryd_json_get_str_(json, json_len, "service", service, sizeof(service)) != TELEMETRYD_OK) {
        (void)telemetryd_copy_str_(service, sizeof(service), "default");
    }
    if (telemetryd_json_get_i64_(json, json_len, "ts", &ts) != TELEMETRYD_OK) {
        return TELEMETRYD_ERR_PARSE;
    }
    if (telemetryd_json_get_double_(json, json_len, "value", &value) != TELEMETRYD_OK) {
        return TELEMETRYD_ERR_PARSE;
    }
    if (telemetryd_json_get_double_(json, json_len, "latency_ms", &latency_ms) != TELEMETRYD_OK) {
        latency_ms = -1.0;
    }
    return telemetryd_ingest(td, metric, tenant, service, ts, value, latency_ms);
}

/* ---- Query & Sketch Inspection ---- */

static inline int telemetryd_has_entity(const telemetryd_t* td,
                                        const char* tenant,
                                        const char* service) {
    char key[TELEMETRYD_MAX_LABEL_LEN * 2u + 2u];
    if (!td || !td->initialized || !tenant || !service) {
        return 0;
    }
    if (telemetryd_make_entity_key_(key, sizeof(key), tenant, service) != TELEMETRYD_OK) {
        return 0;
    }
    return isurus_bloom_might_contain_str(&td->entity_bloom, key);
}

static inline int telemetryd_query_raw(telemetryd_t* td,
                                       const char* metric,
                                       const char* tenant,
                                       const char* service,
                                       int64_t start_ts,
                                       int64_t end_ts,
                                       isurus_tsdb_sample_t* out_samples,
                                       size_t max_out,
                                       size_t* out_count) {
    telemetryd_series_entry_t* e;
    int rc;
    if (!td || !td->initialized || !metric || !tenant || !service || !out_count) {
        return TELEMETRYD_ERR_ARG;
    }
    e = telemetryd_find_series_(td, metric, tenant, service);
    if (!e) {
        *out_count = 0;
        return TELEMETRYD_ERR_NOT_FOUND;
    }
    td->queries_served++;
    (void)isurus_counter_inc(td->m_queries_total);
    rc = isurus_tsdb_series_query(&e->tsdb, start_ts, end_ts, out_samples, max_out, out_count);
    if (rc == ISURUS_TSDB_OK) return TELEMETRYD_OK;
    if (rc == ISURUS_TSDB_ERR_FULL) return TELEMETRYD_ERR_FULL;
    return TELEMETRYD_ERR_ARG;
}

static inline int telemetryd_query_rollup(telemetryd_t* td,
                                          const char* metric,
                                          const char* tenant,
                                          const char* service,
                                          int64_t start_ts,
                                          int64_t end_ts,
                                          int64_t bucket_width,
                                          isurus_tsdb_agg_t agg,
                                          isurus_tsdb_bucket_t* out_buckets,
                                          size_t max_buckets,
                                          size_t* out_count) {
    telemetryd_series_entry_t* e;
    int rc;
    if (!td || !td->initialized || !metric || !tenant || !service || !out_count) {
        return TELEMETRYD_ERR_ARG;
    }
    e = telemetryd_find_series_(td, metric, tenant, service);
    if (!e) {
        *out_count = 0;
        return TELEMETRYD_ERR_NOT_FOUND;
    }
    td->queries_served++;
    (void)isurus_counter_inc(td->m_queries_total);
    rc = isurus_tsdb_series_rollup(&e->tsdb, start_ts, end_ts, bucket_width, agg,
                                   out_buckets, max_buckets, out_count);
    if (rc == ISURUS_TSDB_OK) return TELEMETRYD_OK;
    if (rc == ISURUS_TSDB_ERR_FULL) return TELEMETRYD_ERR_FULL;
    return TELEMETRYD_ERR_ARG;
}

static inline int telemetryd_get_stats(telemetryd_t* td, telemetryd_stats_t* out) {
    size_t i;
    if (!td || !td->initialized || !out) {
        return TELEMETRYD_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->active_series = td->series_count;
    out->samples_ingested = td->samples_ingested;
    out->samples_rejected = td->samples_rejected;
    out->queries_served = td->queries_served;
    out->snapshots_exported = td->snapshots_exported;
    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        if (td->series[i].in_use) {
            out->tsdb_raw_bytes += isurus_tsdb_series_raw_bytes(&td->series[i].tsdb);
            out->tsdb_compressed_bytes += isurus_tsdb_series_compressed_bytes(&td->series[i].tsdb);
        }
    }
    if (out->tsdb_raw_bytes > 0) {
        out->compression_ratio = (double)out->tsdb_compressed_bytes / (double)out->tsdb_raw_bytes;
    }
    out->unique_tenants_est = isurus_hll_count(&td->tenant_hll);
    out->unique_services_est = isurus_hll_count(&td->service_hll);
    out->bloom_inserts = td->entity_bloom.count;
    (void)isurus_quantiles_snapshot(&td->latency_q, &out->latency);
    return TELEMETRYD_OK;
}

/* ---- Rendering & Export Endpoints ---- */

static inline size_t telemetryd_render_metrics(telemetryd_t* td, char* buf, size_t cap) {
    if (!td || !td->initialized) {
        if (buf && cap > 0) buf[0] = '\0';
        return 0;
    }
    telemetryd_refresh_prom_gauges_(td);
    return isurus_metrics_render(&td->prom_reg, buf, cap);
}

static inline char* telemetryd_render_metrics_alloc(telemetryd_t* td, size_t* out_len) {
    if (!td || !td->initialized) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    telemetryd_refresh_prom_gauges_(td);
    return isurus_metrics_render_alloc(&td->prom_reg, out_len);
}

static inline int telemetryd_render_stats_json(telemetryd_t* td, char* buf, size_t cap) {
    telemetryd_stats_t st;
    int n;
    if (!td || !td->initialized || !buf || cap == 0) {
        return TELEMETRYD_ERR_ARG;
    }
    (void)telemetryd_get_stats(td, &st);
    n = snprintf(buf, cap,
        "{\"active_series\":%lu,\"samples_ingested\":%llu,\"samples_rejected\":%llu,"
        "\"queries_served\":%llu,\"snapshots_exported\":%llu,"
        "\"tsdb_raw_bytes\":%lu,\"tsdb_compressed_bytes\":%lu,\"compression_ratio\":%.4f,"
        "\"unique_tenants_est\":%.2f,\"unique_services_est\":%.2f,\"bloom_inserts\":%llu,"
        "\"latency_ms\":{\"p50\":%.3f,\"p90\":%.3f,\"p95\":%.3f,\"p99\":%.3f,\"p99_9\":%.3f,"
        "\"min\":%.3f,\"max\":%.3f,\"mean\":%.3f,\"count\":%llu}}\n",
        (unsigned long)st.active_series,
        (unsigned long long)st.samples_ingested,
        (unsigned long long)st.samples_rejected,
        (unsigned long long)st.queries_served,
        (unsigned long long)st.snapshots_exported,
        (unsigned long)st.tsdb_raw_bytes,
        (unsigned long)st.tsdb_compressed_bytes,
        st.compression_ratio,
        st.unique_tenants_est,
        st.unique_services_est,
        (unsigned long long)st.bloom_inserts,
        st.latency.p50,
        st.latency.p90,
        st.latency.p95,
        st.latency.p99,
        st.latency.p99_9,
        st.latency.min,
        st.latency.max,
        st.latency.mean,
        (unsigned long long)st.latency.total_count);
    if (n < 0 || (size_t)n >= cap) {
        return TELEMETRYD_ERR_FULL;
    }
    return n;
}

static inline int telemetryd_render_rollup_json(const char* metric,
                                                const char* tenant,
                                                const char* service,
                                                isurus_tsdb_agg_t agg,
                                                const isurus_tsdb_bucket_t* buckets,
                                                size_t count,
                                                char* buf,
                                                size_t cap) {
    telemetryd_strbuf_t sb;
    char tmp[256];
    size_t i;

    if (!metric || !tenant || !service || !buf || cap == 0) {
        return TELEMETRYD_ERR_ARG;
    }
    if (telemetryd_sb_init_(&sb, 512u) != TELEMETRYD_OK) {
        return TELEMETRYD_ERR_NOMEM;
    }
    if (telemetryd_sb_append_(&sb, "{\"metric\":") != TELEMETRYD_OK ||
        telemetryd_sb_append_json_str_(&sb, metric) != TELEMETRYD_OK ||
        telemetryd_sb_append_(&sb, ",\"tenant\":") != TELEMETRYD_OK ||
        telemetryd_sb_append_json_str_(&sb, tenant) != TELEMETRYD_OK ||
        telemetryd_sb_append_(&sb, ",\"service\":") != TELEMETRYD_OK ||
        telemetryd_sb_append_json_str_(&sb, service) != TELEMETRYD_OK ||
        telemetryd_sb_append_(&sb, ",\"agg\":\"") != TELEMETRYD_OK ||
        telemetryd_sb_append_(&sb, telemetryd_agg_name(agg)) != TELEMETRYD_OK ||
        telemetryd_sb_append_(&sb, "\",\"buckets\":[") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return TELEMETRYD_ERR_NOMEM;
    }
    for (i = 0; i < count; i++) {
        int n = snprintf(tmp, sizeof(tmp),
            "%s{\"start\":%lld,\"end\":%lld,\"count\":%lu,\"value\":%.6f}",
            (i > 0) ? "," : "",
            (long long)buckets[i].bucket_start,
            (long long)buckets[i].bucket_end,
            (unsigned long)buckets[i].count,
            buckets[i].value);
        if (n < 0 || telemetryd_sb_append_len_(&sb, tmp, (size_t)n) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return TELEMETRYD_ERR_NOMEM;
        }
    }
    if (telemetryd_sb_append_(&sb, "]}\n") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return TELEMETRYD_ERR_NOMEM;
    }
    if (sb.len >= cap) {
        telemetryd_sb_destroy_(&sb);
        return TELEMETRYD_ERR_FULL;
    }
    memcpy(buf, sb.buf, sb.len + 1u);
    {
        int out_len = (int)sb.len;
        telemetryd_sb_destroy_(&sb);
        return out_len;
    }
}

static inline int telemetryd_export_snapshot_json(telemetryd_t* td,
                                                  char** out_json,
                                                  size_t* out_len) {
    telemetryd_strbuf_t sb;
    telemetryd_stats_t st;
    char tmp[512];
    size_t i;
    int first_series = 1;

    if (!td || !td->initialized || !out_json || !out_len) {
        return TELEMETRYD_ERR_ARG;
    }
    *out_json = NULL;
    *out_len = 0;

    if (telemetryd_sb_init_(&sb, 1024u) != TELEMETRYD_OK) {
        return TELEMETRYD_ERR_NOMEM;
    }
    (void)telemetryd_get_stats(td, &st);
    {
        int n = snprintf(tmp, sizeof(tmp),
            "{\"format\":\"isurus-telemetryd-snapshot-v1\",\"samples_ingested\":%llu,"
            "\"active_series\":%lu,\"unique_tenants_est\":%.2f,\"unique_services_est\":%.2f,"
            "\"latency_p50_ms\":%.3f,\"latency_p95_ms\":%.3f,\"latency_p99_ms\":%.3f,\"series\":[",
            (unsigned long long)st.samples_ingested,
            (unsigned long)st.active_series,
            st.unique_tenants_est,
            st.unique_services_est,
            st.latency.p50,
            st.latency.p95,
            st.latency.p99);
        if (n < 0 || telemetryd_sb_append_len_(&sb, tmp, (size_t)n) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return TELEMETRYD_ERR_NOMEM;
        }
    }

    for (i = 0; i < TELEMETRYD_MAX_SERIES; i++) {
        const telemetryd_series_entry_t* e = &td->series[i];
        size_t c_idx;
        int first_sample = 1;
        if (!e->in_use) continue;

        if (!first_series && telemetryd_sb_append_len_(&sb, ",", 1u) != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return TELEMETRYD_ERR_NOMEM;
        }
        first_series = 0;

        if (telemetryd_sb_append_(&sb, "{\"metric\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, e->metric) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, ",\"tenant\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, e->tenant) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, ",\"service\":") != TELEMETRYD_OK ||
            telemetryd_sb_append_json_str_(&sb, e->service) != TELEMETRYD_OK ||
            telemetryd_sb_append_(&sb, ",\"samples\":[") != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return TELEMETRYD_ERR_NOMEM;
        }

        for (c_idx = 0; c_idx < e->tsdb.num_chunks; c_idx++) {
            isurus_tsdb_decoder_t dec;
            int64_t ts = 0;
            double val = 0.0;
            int rc = isurus_tsdb_decoder_init(&dec, &e->tsdb.chunks[c_idx]);
            if (rc != ISURUS_TSDB_OK) continue;
            while (isurus_tsdb_decoder_next(&dec, &ts, &val) == ISURUS_TSDB_OK) {
                int n = snprintf(tmp, sizeof(tmp), "%s[%lld,%.6f]",
                                 first_sample ? "" : ",", (long long)ts, val);
                first_sample = 0;
                if (n < 0 || telemetryd_sb_append_len_(&sb, tmp, (size_t)n) != TELEMETRYD_OK) {
                    telemetryd_sb_destroy_(&sb);
                    return TELEMETRYD_ERR_NOMEM;
                }
            }
        }
        if (telemetryd_sb_append_(&sb, "]}") != TELEMETRYD_OK) {
            telemetryd_sb_destroy_(&sb);
            return TELEMETRYD_ERR_NOMEM;
        }
    }

    if (telemetryd_sb_append_(&sb, "]}\n") != TELEMETRYD_OK) {
        telemetryd_sb_destroy_(&sb);
        return TELEMETRYD_ERR_NOMEM;
    }

    *out_json = sb.buf;
    *out_len = sb.len;
    return TELEMETRYD_OK;
}

static inline int telemetryd_export_snapshot_gzip(telemetryd_t* td,
                                                  uint8_t** out_gz,
                                                  size_t* out_gz_len,
                                                  size_t* out_raw_len) {
    char* raw_json = NULL;
    size_t raw_len = 0;
    size_t gz_cap;
    uint8_t* gz_buf;
    size_t gz_len = 0;
    int rc;

    if (!td || !td->initialized || !out_gz || !out_gz_len) {
        return TELEMETRYD_ERR_ARG;
    }
    *out_gz = NULL;
    *out_gz_len = 0;
    if (out_raw_len) *out_raw_len = 0;

    rc = telemetryd_export_snapshot_json(td, &raw_json, &raw_len);
    if (rc != TELEMETRYD_OK) {
        return rc;
    }

    gz_cap = isurus_cmp_gzip_compress_bound(raw_len);
    gz_buf = (uint8_t*)malloc(gz_cap);
    if (!gz_buf) {
        free(raw_json);
        return TELEMETRYD_ERR_NOMEM;
    }

    rc = isurus_cmp_gzip_compress((const uint8_t*)raw_json, raw_len,
                                  gz_buf, gz_cap, &gz_len);
    free(raw_json);
    if (rc != ISURUS_CMP_OK) {
        free(gz_buf);
        return TELEMETRYD_ERR_COMPRESS;
    }

    td->snapshots_exported++;
    (void)isurus_counter_inc(td->m_snapshots_total);

    *out_gz = gz_buf;
    *out_gz_len = gz_len;
    if (out_raw_len) *out_raw_len = raw_len;
    return TELEMETRYD_OK;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_TELEMETRYD_CORE_H */
