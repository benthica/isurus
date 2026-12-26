/* Comprehensive unit & integration test suite for isurus-telemetryd (strict ISO C99).
 *
 * Build & run:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime -I products/isurus-telemetryd \
 *      products/isurus-telemetryd/test_telemetryd.c -o /tmp/test_telemetryd
 *   /tmp/test_telemetryd
 */

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "telemetryd_core.h"
#include "promql_alert.h"

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            g_tests_failed++;                                                  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

#define ASSERT_NEAR(actual, expected, eps, msg)                                \
    do {                                                                       \
        double _diff = (actual) - (expected);                                  \
        if (_diff < 0.0) _diff = -_diff;                                       \
        if (_diff > (eps)) {                                                   \
            fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, want %.6f)\n",        \
                    __FILE__, __LINE__, (msg), (actual), (expected));          \
            g_tests_failed++;                                                  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_gorilla_ingest_and_compression(void) {
    telemetryd_t td;
    telemetryd_stats_t st;
    isurus_tsdb_sample_t samples[512];
    size_t count = 0;
    int i;

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td) == TELEMETRYD_OK, "init");

    for (i = 0; i < 500; i++) {
        int64_t ts = 1700000000LL + (int64_t)i * 15LL;
        double val = 50.0 + (double)(i % 4) * 0.5;
        ASSERT_TRUE(telemetryd_ingest(&td, "cpu_usage", "acme", "api", ts, val, 1.0 + (double)(i % 10)) == TELEMETRYD_OK,
                    "ingest regular sample");
    }

    /* Out-of-order rejection */
    ASSERT_TRUE(telemetryd_ingest(&td, "cpu_usage", "acme", "api", 1700000000LL, 1.0, 1.0) == TELEMETRYD_ERR_OOO,
                "reject OOO sample");

    ASSERT_TRUE(telemetryd_get_stats(&td, &st) == TELEMETRYD_OK, "get_stats");
    ASSERT_TRUE(st.active_series == 1u, "active_series == 1");
    ASSERT_TRUE(st.samples_ingested == 500ULL, "ingested == 500");
    ASSERT_TRUE(st.samples_rejected == 1ULL, "rejected == 1");
    ASSERT_TRUE(st.tsdb_raw_bytes == 500u * 16u, "raw bytes == 8000");
    ASSERT_TRUE(st.tsdb_compressed_bytes < st.tsdb_raw_bytes / 2u,
                "gorilla achieves >2x compression on regular series");

    /* Exact raw roundtrip check */
    ASSERT_TRUE(telemetryd_query_raw(&td, "cpu_usage", "acme", "api",
                                     1700000000LL, 1700000000LL + 149LL * 15LL,
                                     samples, 512u, &count) == TELEMETRYD_OK,
                "query_raw");
    ASSERT_TRUE(count == 150u, "raw count == 150");
    for (i = 0; i < 150; i++) {
        ASSERT_TRUE(samples[i].ts == 1700000000LL + (int64_t)i * 15LL, "exact ts");
        ASSERT_NEAR(samples[i].value, 50.0 + (double)(i % 4) * 0.5, 1e-12, "exact val");
    }

    telemetryd_destroy(&td);
    return 0;
}

static int test_hll_bloom_and_quantiles(void) {
    telemetryd_t td;
    telemetryd_stats_t st;
    int i;

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td) == TELEMETRYD_OK, "init");

    /* 20 tenants x 3 services across 300 samples */
    for (i = 0; i < 300; i++) {
        char tenant[32];
        char svc[32];
        double lat = (double)((i % 100) + 1); /* uniform 1..100 ms */
        snprintf(tenant, sizeof(tenant), "t-%02d", i % 20);
        snprintf(svc, sizeof(svc), "s-%d", i % 3);
        ASSERT_TRUE(telemetryd_ingest(&td, "lat", tenant, svc,
                                      1700000000LL + (int64_t)i, lat, lat) == TELEMETRYD_OK,
                    "ingest sketch sample");
    }

    /* Bloom guarantees 0% false negatives */
    for (i = 0; i < 20; i++) {
        char tenant[32];
        snprintf(tenant, sizeof(tenant), "t-%02d", i);
        ASSERT_TRUE(telemetryd_has_entity(&td, tenant, "s-0") ||
                    telemetryd_has_entity(&td, tenant, "s-1") ||
                    telemetryd_has_entity(&td, tenant, "s-2"),
                    "bloom contains inserted tenant/service");
    }

    ASSERT_TRUE(telemetryd_get_stats(&td, &st) == TELEMETRYD_OK, "stats");
    ASSERT_TRUE(st.unique_tenants_est >= 15.0 && st.unique_tenants_est <= 25.0,
                "HLL tenant estimate within reasonable bound of 20");
    ASSERT_TRUE(st.unique_services_est >= 2.0 && st.unique_services_est <= 4.5,
                "HLL service estimate within reasonable bound of 3");
    ASSERT_NEAR(st.latency.min, 1.0, 1e-9, "latency min == 1");
    ASSERT_NEAR(st.latency.max, 100.0, 1e-9, "latency max == 100");
    ASSERT_NEAR(st.latency.p50, 50.5, 2.0, "latency p50 ~= 50.5");
    ASSERT_NEAR(st.latency.p95, 95.0, 2.5, "latency p95 ~= 95");
    ASSERT_NEAR(st.latency.p99, 99.0, 2.0, "latency p99 ~= 99");
    ASSERT_TRUE(st.latency.p50 <= st.latency.p95 && st.latency.p95 <= st.latency.p99,
                "quantile monotonicity");

    telemetryd_destroy(&td);
    return 0;
}

static int test_rollup_aggregations(void) {
    telemetryd_t td;
    isurus_tsdb_bucket_t buckets[8];
    size_t bcount = 0;
    char json_buf[2048];
    int i;

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td) == TELEMETRYD_OK, "init");

    /* Two buckets of 10s each:
     * Bucket 0 [1000..1009]: ts=1000->10, 1002->20, 1004->30, 1006->40, 1008->50
     * Bucket 1 [1010..1019]: ts=1010->60, 1012->70, 1014->80, 1016->90, 1018->100
     */
    for (i = 0; i < 10; i++) {
        ASSERT_TRUE(telemetryd_ingest(&td, "bytes_tx", "corp", "edge",
                                      1000LL + (int64_t)i * 2LL,
                                      (double)((i + 1) * 10), 1.5) == TELEMETRYD_OK,
                    "ingest rollup sample");
    }

    ASSERT_TRUE(telemetryd_query_rollup(&td, "bytes_tx", "corp", "edge",
                                        1000LL, 1019LL, 10LL,
                                        ISURUS_TSDB_AGG_MIN, buckets, 8u, &bcount) == TELEMETRYD_OK, "MIN");
    ASSERT_TRUE(bcount == 2u, "2 buckets");
    ASSERT_NEAR(buckets[0].value, 10.0, 1e-9, "MIN b0");
    ASSERT_NEAR(buckets[1].value, 60.0, 1e-9, "MIN b1");

    ASSERT_TRUE(telemetryd_query_rollup(&td, "bytes_tx", "corp", "edge",
                                        1000LL, 1019LL, 10LL,
                                        ISURUS_TSDB_AGG_MAX, buckets, 8u, &bcount) == TELEMETRYD_OK, "MAX");
    ASSERT_NEAR(buckets[0].value, 50.0, 1e-9, "MAX b0");
    ASSERT_NEAR(buckets[1].value, 100.0, 1e-9, "MAX b1");

    ASSERT_TRUE(telemetryd_query_rollup(&td, "bytes_tx", "corp", "edge",
                                        1000LL, 1019LL, 10LL,
                                        ISURUS_TSDB_AGG_AVG, buckets, 8u, &bcount) == TELEMETRYD_OK, "AVG");
    ASSERT_NEAR(buckets[0].value, 30.0, 1e-9, "AVG b0");
    ASSERT_NEAR(buckets[1].value, 80.0, 1e-9, "AVG b1");

    ASSERT_TRUE(telemetryd_query_rollup(&td, "bytes_tx", "corp", "edge",
                                        1000LL, 1019LL, 10LL,
                                        ISURUS_TSDB_AGG_SUM, buckets, 8u, &bcount) == TELEMETRYD_OK, "SUM");
    ASSERT_NEAR(buckets[0].value, 150.0, 1e-9, "SUM b0");
    ASSERT_NEAR(buckets[1].value, 400.0, 1e-9, "SUM b1");

    ASSERT_TRUE(telemetryd_query_rollup(&td, "bytes_tx", "corp", "edge",
                                        1000LL, 1019LL, 10LL,
                                        ISURUS_TSDB_AGG_RATE, buckets, 8u, &bcount) == TELEMETRYD_OK, "RATE");
    /* (50 - 10) / (1008 - 1000) = 40 / 8 = 5.0 */
    ASSERT_NEAR(buckets[0].value, 5.0, 1e-9, "RATE b0");
    ASSERT_NEAR(buckets[1].value, 5.0, 1e-9, "RATE b1");

    /* JSON rollup rendering */
    ASSERT_TRUE(telemetryd_render_rollup_json("bytes_tx", "corp", "edge",
                                              ISURUS_TSDB_AGG_RATE, buckets, bcount,
                                              json_buf, sizeof(json_buf)) > 0, "render rollup json");
    ASSERT_TRUE(strstr(json_buf, "\"agg\":\"RATE\"") != NULL, "agg field present");
    ASSERT_TRUE(strstr(json_buf, "\"bytes_tx\"") != NULL, "metric field present");

    /* Not-found series */
    ASSERT_TRUE(telemetryd_query_rollup(&td, "missing", "corp", "edge",
                                        1000LL, 1019LL, 10LL,
                                        ISURUS_TSDB_AGG_SUM, buckets, 8u, &bcount) == TELEMETRYD_ERR_NOT_FOUND,
                "not found returns error");

    /* agg parser */
    {
        isurus_tsdb_agg_t agg;
        ASSERT_TRUE(telemetryd_parse_agg("rate", &agg) == TELEMETRYD_OK && agg == ISURUS_TSDB_AGG_RATE, "parse rate");
        ASSERT_TRUE(telemetryd_parse_agg("MAX", &agg) == TELEMETRYD_OK && agg == ISURUS_TSDB_AGG_MAX, "parse MAX");
        ASSERT_TRUE(telemetryd_parse_agg("NOPE", &agg) == TELEMETRYD_ERR_ARG, "reject invalid agg");
    }

    telemetryd_destroy(&td);
    return 0;
}

static int test_gzip_snapshot_and_prom_metrics(void) {
    telemetryd_t td;
    uint8_t* gz = NULL;
    size_t gz_len = 0, raw_len = 0;
    uint8_t* decoded = NULL;
    size_t dec_len = 0;
    char* prom = NULL;
    size_t prom_len = 0;
    char stats_json[1024];
    int i;

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td) == TELEMETRYD_OK, "init");

    for (i = 0; i < 40; i++) {
        char j[256];
        snprintf(j, sizeof(j),
                 "{\"metric\":\"req_lat\",\"tenant\":\"acme\",\"service\":\"billing\","
                 "\"ts\":%lld,\"value\":%.2f,\"latency_ms\":%.2f}",
                 (long long)(1700001000LL + i * 5),
                 10.0 + (double)i * 0.25,
                 2.0 + (double)(i % 8));
        ASSERT_TRUE(telemetryd_ingest_json(&td, j, strlen(j)) == TELEMETRYD_OK, "json ingest");
    }

    /* Gzip snapshot roundtrip */
    ASSERT_TRUE(telemetryd_export_snapshot_gzip(&td, &gz, &gz_len, &raw_len) == TELEMETRYD_OK, "gzip export");
    ASSERT_TRUE(gz_len > 18u && gz[0] == 0x1Fu && gz[1] == 0x8Bu && gz[2] == 0x08u, "gzip magic");

    decoded = (uint8_t*)malloc(raw_len + 1u);
    ASSERT_TRUE(decoded != NULL, "alloc decoded");
    ASSERT_TRUE(isurus_cmp_gzip_decompress(gz, gz_len, decoded, raw_len + 1u, &dec_len) == ISURUS_CMP_OK,
                "gzip decompress");
    ASSERT_TRUE(dec_len == raw_len, "decoded length matches raw length");
    decoded[dec_len] = '\0';
    ASSERT_TRUE(strstr((const char*)decoded, "isurus-telemetryd-snapshot-v1") != NULL, "snapshot format");
    ASSERT_TRUE(strstr((const char*)decoded, "billing") != NULL, "snapshot contains service");

    free(decoded);
    free(gz);

    /* Prometheus metrics exposition */
    prom = telemetryd_render_metrics_alloc(&td, &prom_len);
    ASSERT_TRUE(prom != NULL && prom_len > 0, "prom render");
    ASSERT_TRUE(strstr(prom, "# TYPE telemetryd_samples_ingested_total counter") != NULL, "counter type");
    ASSERT_TRUE(strstr(prom, "telemetryd_samples_ingested_total 40") != NULL, "counter value");
    ASSERT_TRUE(strstr(prom, "telemetryd_snapshots_exported_total 1") != NULL, "snapshot counter");
    ASSERT_TRUE(strstr(prom, "telemetryd_active_series 1") != NULL, "active_series gauge");
    ASSERT_TRUE(strstr(prom, "telemetryd_ingest_latency_ms_count 40") != NULL, "histogram count");
    free(prom);

    /* Stats JSON rendering */
    ASSERT_TRUE(telemetryd_render_stats_json(&td, stats_json, sizeof(stats_json)) > 0, "stats json");
    ASSERT_TRUE(strstr(stats_json, "\"samples_ingested\":40") != NULL, "stats json count");

    /* Invalid JSON rejection */
    ASSERT_TRUE(telemetryd_ingest_json(&td, "{\"foo\":\"bar\"}", 13u) == TELEMETRYD_ERR_PARSE,
                "invalid json rejected");

    telemetryd_destroy(&td);
    return 0;
}

static int test_promql_engine(void) {
    telemetryd_t td;
    promql_result_t res;
    char json_buf[2048];
    int i;
    double api_sum = 0.0, web_sum = 0.0;

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td) == TELEMETRYD_OK, "init");

    /* Two services x two tenants */
    for (i = 0; i < 7; i++) {
        int64_t ts = 1000LL + (int64_t)i * 10LL; /* 1000..1060 (60s window) */
        ASSERT_TRUE(telemetryd_ingest(&td, "req_total", "acme", "api", ts, (double)(i * 20), 2.0) == TELEMETRYD_OK, "api acme");
        ASSERT_TRUE(telemetryd_ingest(&td, "req_total", "beta", "api", ts, (double)(i * 10), 2.0) == TELEMETRYD_OK, "api beta");
        ASSERT_TRUE(telemetryd_ingest(&td, "req_total", "acme", "web", ts, (double)(i * 5),  1.0) == TELEMETRYD_OK, "web acme");
    }
    /* Latest values at ts=1060: acme/api=120, beta/api=60, acme/web=30 */

    /* rate() over [60s]: acme/api = 120/60 = 2.0, beta/api = 60/60 = 1.0, acme/web = 30/60 = 0.5 */
    ASSERT_TRUE(promql_eval(&td, "rate(req_total{tenant=\"acme\",service=\"api\"}[60s])", 1060LL, &res) == PROMQL_OK, "rate eq");
    ASSERT_TRUE(res.count == 1u, "rate count == 1");
    ASSERT_NEAR(res.items[0].value, 2.0, 1e-9, "rate acme/api == 2.0");

    /* increase() over [60s] */
    ASSERT_TRUE(promql_eval(&td, "increase(req_total{tenant=\"beta\",service=\"api\"}[60s])", 1060LL, &res) == PROMQL_OK, "increase");
    ASSERT_TRUE(res.count == 1u, "increase count == 1");
    ASSERT_NEAR(res.items[0].value, 60.0, 1e-9, "increase beta/api == 60.0");

    /* sum() by (service) — both leading and trailing syntax */
    ASSERT_TRUE(promql_eval(&td, "sum by (service) (req_total)", 1060LL, &res) == PROMQL_OK, "sum by service");
    ASSERT_TRUE(res.count == 2u, "2 services");
    for (i = 0; i < (int)res.count; i++) {
        if (strcmp(res.items[i].service, "api") == 0) api_sum = res.items[i].value;
        if (strcmp(res.items[i].service, "web") == 0) web_sum = res.items[i].value;
    }
    ASSERT_NEAR(api_sum, 180.0, 1e-9, "sum api == 180");
    ASSERT_NEAR(web_sum, 30.0, 1e-9, "sum web == 30");

    ASSERT_TRUE(promql_eval(&td, "sum(req_total) by (service)", 1060LL, &res) == PROMQL_OK, "trailing sum by service");
    ASSERT_TRUE(res.count == 2u, "trailing 2 services");

    /* avg(), min(), max(), count() */
    ASSERT_TRUE(promql_eval(&td, "avg(req_total)", 1060LL, &res) == PROMQL_OK, "avg");
    ASSERT_TRUE(res.count == 1u, "avg scalar");
    ASSERT_NEAR(res.items[0].value, 70.0, 1e-9, "avg == (120+60+30)/3 = 70");

    ASSERT_TRUE(promql_eval(&td, "min(req_total)", 1060LL, &res) == PROMQL_OK, "min");
    ASSERT_NEAR(res.items[0].value, 30.0, 1e-9, "min == 30");

    ASSERT_TRUE(promql_eval(&td, "max(req_total)", 1060LL, &res) == PROMQL_OK, "max");
    ASSERT_NEAR(res.items[0].value, 120.0, 1e-9, "max == 120");

    ASSERT_TRUE(promql_eval(&td, "count(req_total)", 1060LL, &res) == PROMQL_OK, "count");
    ASSERT_NEAR(res.items[0].value, 3.0, 1e-9, "count == 3");

    /* !=, prefix (=~ "^..."), substring (=~) matchers + [5m] range */
    ASSERT_TRUE(promql_eval(&td, "sum(req_total{tenant!=\"beta\"})", 1060LL, &res) == PROMQL_OK, "neq matcher");
    ASSERT_NEAR(res.items[0].value, 150.0, 1e-9, "neq sum == 120+30");

    ASSERT_TRUE(promql_eval(&td, "sum(req_total{tenant=~\"^ac.*\"})", 1060LL, &res) == PROMQL_OK, "prefix matcher");
    ASSERT_NEAR(res.items[0].value, 150.0, 1e-9, "prefix sum == 150");

    ASSERT_TRUE(promql_eval(&td, "sum(rate(req_total{service=~\"eb\"}[5m]))", 1060LL, &res) == PROMQL_OK, "substr + 5m");
    ASSERT_NEAR(res.items[0].value, 0.5, 1e-9, "substr rate == 0.5");

    /* JSON render check */
    ASSERT_TRUE(promql_render_json(&res, json_buf, sizeof(json_buf)) > 0, "render promql json");
    ASSERT_TRUE(strstr(json_buf, "\"status\":\"success\"") != NULL, "json status success");
    ASSERT_TRUE(strstr(json_buf, "\"resultType\":\"vector\"") != NULL, "json resultType vector");

    /* Parse error rejection */
    ASSERT_TRUE(promql_eval(&td, "bogus(x", 1060LL, &res) == PROMQL_ERR_PARSE, "invalid promql rejected");

    telemetryd_destroy(&td);
    return 0;
}

static int test_alert_state_machine(void) {
    telemetryd_t td;
    alert_engine_t eng;
    char json_buf[2048];

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td) == TELEMETRYD_OK, "init");
    ASSERT_TRUE(alert_engine_init(&eng) == PROMQL_OK, "alert init");
    ASSERT_TRUE(alert_engine_add_rule(&eng, "HighCPU", "avg(cpu_pct)",
                                      ALERT_OP_GT, 80.0, 60LL,
                                      "critical", "CPU above 80%") == PROMQL_OK, "add rule");

    /* Initial state: INACTIVE */
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_INACTIVE, "starts inactive");

    /* Below threshold -> stays INACTIVE */
    ASSERT_TRUE(telemetryd_ingest(&td, "cpu_pct", "acme", "api", 1000LL, 50.0, 1.0) == TELEMETRYD_OK, "ingest low");
    ASSERT_TRUE(alert_engine_eval_all(&eng, &td, 1000LL) == PROMQL_OK, "eval 1");
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_INACTIVE, "remains inactive");

    /* Above threshold -> INACTIVE -> PENDING */
    ASSERT_TRUE(telemetryd_ingest(&td, "cpu_pct", "acme", "api", 1020LL, 92.0, 1.0) == TELEMETRYD_OK, "ingest high 1");
    ASSERT_TRUE(alert_engine_eval_all(&eng, &td, 1020LL) == PROMQL_OK, "eval 2");
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_PENDING, "transitions to pending");
    ASSERT_TRUE(eng.rules[0].pending_since == 1020LL, "pending_since recorded");

    /* Still above threshold, elapsed=30s < for=60s -> stays PENDING */
    ASSERT_TRUE(telemetryd_ingest(&td, "cpu_pct", "acme", "api", 1050LL, 95.0, 1.0) == TELEMETRYD_OK, "ingest high 2");
    ASSERT_TRUE(alert_engine_eval_all(&eng, &td, 1050LL) == PROMQL_OK, "eval 3");
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_PENDING, "remains pending before for duration");

    /* Still above threshold, elapsed=60s >= for=60s -> PENDING -> FIRING */
    ASSERT_TRUE(telemetryd_ingest(&td, "cpu_pct", "acme", "api", 1080LL, 96.0, 1.0) == TELEMETRYD_OK, "ingest high 3");
    ASSERT_TRUE(alert_engine_eval_all(&eng, &td, 1080LL) == PROMQL_OK, "eval 4");
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_FIRING, "transitions to firing");
    ASSERT_TRUE(eng.rules[0].fire_count == 1ULL, "fire_count == 1");

    /* Render JSON while firing */
    ASSERT_TRUE(alert_engine_render_json(&eng, json_buf, sizeof(json_buf)) > 0, "render alerts json");
    ASSERT_TRUE(strstr(json_buf, "\"state\":\"firing\"") != NULL, "firing in json");
    ASSERT_TRUE(strstr(json_buf, "\"HighCPU\"") != NULL, "rule name in json");

    /* Drops below threshold -> FIRING -> RESOLVED */
    ASSERT_TRUE(telemetryd_ingest(&td, "cpu_pct", "acme", "api", 1110LL, 40.0, 1.0) == TELEMETRYD_OK, "ingest normal");
    ASSERT_TRUE(alert_engine_eval_all(&eng, &td, 1110LL) == PROMQL_OK, "eval 5");
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_RESOLVED, "transitions to resolved");
    ASSERT_TRUE(eng.rules[0].resolved_at == 1110LL, "resolved_at recorded");

    /* Remains below threshold -> RESOLVED -> INACTIVE */
    ASSERT_TRUE(alert_engine_eval_all(&eng, &td, 1140LL) == PROMQL_OK, "eval 6");
    ASSERT_TRUE(eng.rules[0].state == ALERT_STATE_INACTIVE, "returns to inactive");

    telemetryd_destroy(&td);
    return 0;
}

static int test_tsdb_disk_persistence_and_retention(void) {
    telemetryd_t td_old, td_new, td_loaded;
    const char* dir = "/tmp/isurus_telemetryd_test_blocks";
    char old_path[512], new_path[512];
    isurus_tsdb_sample_t samples[32];
    size_t count = 0, loaded = 0, pruned = 0;
    int i;

    g_tests_run++;
    ASSERT_TRUE(telemetryd_init(&td_old) == TELEMETRYD_OK, "init old");
    ASSERT_TRUE(telemetryd_init(&td_new) == TELEMETRYD_OK, "init new");
    ASSERT_TRUE(telemetryd_init(&td_loaded) == TELEMETRYD_OK, "init loaded");

    /* Old block: ts 1000..1040 */
    for (i = 0; i < 5; i++) {
        ASSERT_TRUE(telemetryd_ingest(&td_old, "disk_io", "acme", "db",
                                      1000LL + (int64_t)i * 10LL,
                                      10.0 + (double)i * 2.5, 1.0) == TELEMETRYD_OK, "ingest old");
    }
    /* Fresh block: ts 2000..2040 */
    for (i = 0; i < 5; i++) {
        ASSERT_TRUE(telemetryd_ingest(&td_new, "disk_io", "acme", "db",
                                      2000LL + (int64_t)i * 10LL,
                                      50.0 + (double)i * 1.5, 1.0) == TELEMETRYD_OK, "ingest new");
    }

    ASSERT_TRUE(telemetryd_tsdb_save_block(&td_old, dir, 1ULL, old_path, sizeof(old_path)) == PROMQL_OK, "save old block");
    ASSERT_TRUE(telemetryd_tsdb_save_block(&td_new, dir, 2ULL, new_path, sizeof(new_path)) == PROMQL_OK, "save new block");

    /* Verify CRC32 detects corruption */
    {
        FILE* fp = fopen(old_path, "r+b");
        int byte;
        telemetryd_t td_corrupt;
        ASSERT_TRUE(fp != NULL, "open block for tamper");
        ASSERT_TRUE(fseek(fp, (long)TSDB_BLOCK_HEADER_SIZE + 2L, SEEK_SET) == 0, "seek");
        byte = fgetc(fp);
        ASSERT_TRUE(byte >= 0, "read byte");
        ASSERT_TRUE(fseek(fp, (long)TSDB_BLOCK_HEADER_SIZE + 2L, SEEK_SET) == 0, "seek back");
        ASSERT_TRUE(fputc(byte ^ 0xFF, fp) != EOF, "flip byte");
        fclose(fp);

        ASSERT_TRUE(telemetryd_init(&td_corrupt) == TELEMETRYD_OK, "init corrupt");
        ASSERT_TRUE(telemetryd_tsdb_load_block(&td_corrupt, old_path) == PROMQL_ERR_CRC, "CRC mismatch detected");
        telemetryd_destroy(&td_corrupt);
    }

    /* Re-save clean old block, then test retention pruning (now=2100, retention=500 -> cutoff=1600) */
    ASSERT_TRUE(telemetryd_tsdb_save_block(&td_old, dir, 1ULL, old_path, sizeof(old_path)) == PROMQL_OK, "resave old");
    ASSERT_TRUE(telemetryd_tsdb_prune_blocks(dir, 2100LL, 500LL, &pruned) == PROMQL_OK, "prune");
    ASSERT_TRUE(pruned == 1u, "only old block pruned");

    /* Load remaining fresh block and verify exact Gorilla roundtrip */
    ASSERT_TRUE(telemetryd_tsdb_load_dir(&td_loaded, dir, &loaded) == PROMQL_OK, "load dir");
    ASSERT_TRUE(loaded == 1u, "1 fresh block loaded");
    ASSERT_TRUE(telemetryd_query_raw(&td_loaded, "disk_io", "acme", "db",
                                     0LL, 5000LL, samples, 32u, &count) == TELEMETRYD_OK, "query loaded");
    ASSERT_TRUE(count == 5u, "5 samples loaded");
    ASSERT_TRUE(samples[0].ts == 2000LL && samples[4].ts == 2040LL, "exact timestamps");
    ASSERT_NEAR(samples[0].value, 50.0, 1e-12, "exact val 0");
    ASSERT_NEAR(samples[4].value, 56.0, 1e-12, "exact val 4");

    /* Cleanup temp block files and directory */
    (void)remove(new_path);
    (void)remove(old_path);
    (void)remove(dir);

    telemetryd_destroy(&td_old);
    telemetryd_destroy(&td_new);
    telemetryd_destroy(&td_loaded);
    return 0;
}

int main(void) {
    if (test_gorilla_ingest_and_compression() != 0) return 1;
    if (test_hll_bloom_and_quantiles() != 0) return 1;
    if (test_rollup_aggregations() != 0) return 1;
    if (test_gzip_snapshot_and_prom_metrics() != 0) return 1;
    if (test_promql_engine() != 0) return 1;
    if (test_alert_state_machine() != 0) return 1;
    if (test_tsdb_disk_persistence_and_retention() != 0) return 1;

    printf("test_telemetryd: %d/%d tests PASSED\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return g_tests_failed == 0 ? 0 : 1;
}
