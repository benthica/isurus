/* isurus-telemetryd: Turnkey Gorilla Time-Series & Observability Collector CLI/HTTP Server.
 *
 * Usage:
 *   isurus-telemetryd --self-test
 *   isurus-telemetryd --port 9095
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "telemetryd_core.h"
#include "promql_alert.h"

static volatile sig_atomic_t g_stop = 0;

static void handle_sig_(int sig) {
    (void)sig;
    g_stop = 1;
}

static int run_self_test(void) {
    telemetryd_t td;
    telemetryd_stats_t st;
    isurus_tsdb_bucket_t buckets[16];
    size_t bcount = 0;
    uint8_t* gz = NULL;
    size_t gz_len = 0;
    size_t raw_json_len = 0;
    uint8_t* roundtrip = NULL;
    size_t rt_len = 0;
    char* prom = NULL;
    size_t prom_len = 0;
    int i, rc;

    if (telemetryd_init(&td) != TELEMETRYD_OK) {
        fprintf(stderr, "[self-test] FAIL: telemetryd_init\n");
        return 1;
    }

    /* 1. Ingest 200 samples across 5 tenants & 4 services */
    for (i = 0; i < 200; i++) {
        char tenant[32];
        char service[32];
        int64_t ts = 1700000000LL + (int64_t)i * 10LL;
        double val = 100.0 + (double)(i % 20) * 1.5;
        double lat = 1.0 + (double)(i % 100);
        snprintf(tenant, sizeof(tenant), "tenant-%d", i % 5);
        snprintf(service, sizeof(service), "svc-%d", i % 4);
        rc = telemetryd_ingest(&td, "http_requests", tenant, service, ts, val, lat);
        if (rc != TELEMETRYD_OK) {
            fprintf(stderr, "[self-test] FAIL: ingest i=%d rc=%d\n", i, rc);
            telemetryd_destroy(&td);
            return 1;
        }
    }

    /* 2. Ingest monotonic counter series for rollup testing */
    for (i = 0; i < 60; i++) {
        int64_t ts = 1700000000LL + (int64_t)i * 10LL;
        double val = (double)(i * 10);
        rc = telemetryd_ingest(&td, "req_counter", "acme", "gateway", ts, val, 2.5);
        if (rc != TELEMETRYD_OK) {
            fprintf(stderr, "[self-test] FAIL: counter ingest rc=%d\n", rc);
            telemetryd_destroy(&td);
            return 1;
        }
    }

    /* 3. Out-of-order rejection check */
    rc = telemetryd_ingest(&td, "req_counter", "acme", "gateway", 1700000000LL, 999.0, 1.0);
    if (rc != TELEMETRYD_ERR_OOO) {
        fprintf(stderr, "[self-test] FAIL: expected OOO error, got %d\n", rc);
        telemetryd_destroy(&td);
        return 1;
    }

    /* 4. JSON ingest check */
    {
        const char* j = "{\"metric\":\"cpu_pct\",\"tenant\":\"acme\",\"service\":\"api\","
                        "\"ts\":1700000100,\"value\":42.25,\"latency_ms\":4.5}";
        rc = telemetryd_ingest_json(&td, j, strlen(j));
        if (rc != TELEMETRYD_OK) {
            fprintf(stderr, "[self-test] FAIL: ingest_json rc=%d\n", rc);
            telemetryd_destroy(&td);
            return 1;
        }
    }

    /* 5. Rollup checks: MIN, MAX, AVG, SUM, RATE */
    {
        isurus_tsdb_agg_t aggs[5] = {
            ISURUS_TSDB_AGG_MIN, ISURUS_TSDB_AGG_MAX, ISURUS_TSDB_AGG_AVG,
            ISURUS_TSDB_AGG_SUM, ISURUS_TSDB_AGG_RATE
        };
        int a;
        for (a = 0; a < 5; a++) {
            rc = telemetryd_query_rollup(&td, "req_counter", "acme", "gateway",
                                         1700000000LL, 1700000590LL, 100LL,
                                         aggs[a], buckets, 16u, &bcount);
            if (rc != TELEMETRYD_OK || bcount != 6u) {
                fprintf(stderr, "[self-test] FAIL: rollup agg=%s rc=%d bcount=%lu\n",
                        telemetryd_agg_name(aggs[a]), rc, (unsigned long)bcount);
                telemetryd_destroy(&td);
                return 1;
            }
        }
        /* First bucket [0..90]: values 0,10,...,90 -> rate = 90/90 = 1.0 */
        if (buckets[0].value < 0.99 || buckets[0].value > 1.01) {
            fprintf(stderr, "[self-test] FAIL: rate bucket[0]=%f\n", buckets[0].value);
            telemetryd_destroy(&td);
            return 1;
        }
    }

    /* 6. Bloom filter check */
    if (!telemetryd_has_entity(&td, "acme", "gateway") ||
        !telemetryd_has_entity(&td, "tenant-0", "svc-0")) {
        fprintf(stderr, "[self-test] FAIL: bloom false negative\n");
        telemetryd_destroy(&td);
        return 1;
    }

    /* 7. Stats, HLL & quantiles check */
    (void)telemetryd_get_stats(&td, &st);
    if (st.samples_ingested != 261ULL || st.samples_rejected != 1ULL) {
        fprintf(stderr, "[self-test] FAIL: bad sample counts %llu/%llu\n",
                (unsigned long long)st.samples_ingested,
                (unsigned long long)st.samples_rejected);
        telemetryd_destroy(&td);
        return 1;
    }
    if (st.latency.p50 > st.latency.p95 || st.latency.p95 > st.latency.p99) {
        fprintf(stderr, "[self-test] FAIL: quantile monotonicity\n");
        telemetryd_destroy(&td);
        return 1;
    }

    /* 8. Gzip snapshot export + RFC 1952 roundtrip verify */
    rc = telemetryd_export_snapshot_gzip(&td, &gz, &gz_len, &raw_json_len);
    if (rc != TELEMETRYD_OK || !gz || gz_len < 18u || gz[0] != 0x1Fu || gz[1] != 0x8Bu) {
        fprintf(stderr, "[self-test] FAIL: gzip export rc=%d len=%lu\n",
                rc, (unsigned long)gz_len);
        free(gz);
        telemetryd_destroy(&td);
        return 1;
    }
    roundtrip = (uint8_t*)malloc(raw_json_len + 1u);
    if (!roundtrip ||
        isurus_cmp_gzip_decompress(gz, gz_len, roundtrip, raw_json_len + 1u, &rt_len) != ISURUS_CMP_OK ||
        rt_len != raw_json_len) {
        fprintf(stderr, "[self-test] FAIL: gzip roundtrip mismatch\n");
        free(roundtrip);
        free(gz);
        telemetryd_destroy(&td);
        return 1;
    }
    roundtrip[rt_len] = '\0';
    if (!strstr((const char*)roundtrip, "isurus-telemetryd-snapshot-v1") ||
        !strstr((const char*)roundtrip, "req_counter")) {
        fprintf(stderr, "[self-test] FAIL: gzip snapshot content missing\n");
        free(roundtrip);
        free(gz);
        telemetryd_destroy(&td);
        return 1;
    }
    free(roundtrip);
    free(gz);

    /* 9. Prometheus /metrics exposition check */
    prom = telemetryd_render_metrics_alloc(&td, &prom_len);
    if (!prom || prom_len == 0 ||
        !strstr(prom, "telemetryd_samples_ingested_total 261") ||
        !strstr(prom, "telemetryd_ingest_latency_ms_bucket{le=\"+Inf\"}")) {
        fprintf(stderr, "[self-test] FAIL: prom metrics missing expected lines\n");
        free(prom);
        telemetryd_destroy(&td);
        return 1;
    }
    free(prom);

    /* 10. PromQL subset, Alert state machine & TSDB disk block check */
    {
        promql_result_t pq;
        alert_engine_t eng;
        char bdir[] = "/tmp/isurus_telemetryd_st_blocks";
        char bpath[512];
        size_t loaded = 0, pruned = 0;
        telemetryd_t td2;

        if (promql_eval(&td, "rate(req_counter[60s])", 1700000590LL, &pq) != PROMQL_OK ||
            pq.count != 1u || pq.items[0].value < 0.99 || pq.items[0].value > 1.01) {
            fprintf(stderr, "[self-test] FAIL: PromQL rate() mismatch\n");
            telemetryd_destroy(&td);
            return 1;
        }
        if (promql_eval(&td, "sum by (service) (http_requests)", 1700002000LL, &pq) != PROMQL_OK ||
            pq.count != 4u) {
            fprintf(stderr, "[self-test] FAIL: PromQL sum by (service) count=%lu\n",
                    (unsigned long)pq.count);
            telemetryd_destroy(&td);
            return 1;
        }
        if (alert_engine_init(&eng) != PROMQL_OK ||
            alert_engine_add_rule(&eng, "HighRate", "rate(req_counter[60s])",
                                  ALERT_OP_GT, 0.5, 30LL, "critical", "High req rate") != PROMQL_OK ||
            alert_engine_eval_all(&eng, &td, 1700000590LL) != PROMQL_OK ||
            eng.rules[0].state != ALERT_STATE_PENDING ||
            alert_engine_eval_all(&eng, &td, 1700000620LL) != PROMQL_OK ||
            eng.rules[0].state != ALERT_STATE_FIRING) {
            fprintf(stderr, "[self-test] FAIL: alert state transition\n");
            telemetryd_destroy(&td);
            return 1;
        }
        if (telemetryd_tsdb_save_block(&td, bdir, 1ULL, bpath, sizeof(bpath)) != PROMQL_OK) {
            fprintf(stderr, "[self-test] FAIL: save TSDB block\n");
            telemetryd_destroy(&td);
            return 1;
        }
        if (telemetryd_init(&td2) != TELEMETRYD_OK ||
            telemetryd_tsdb_load_dir(&td2, bdir, &loaded) != PROMQL_OK ||
            loaded != 1u || td2.samples_ingested != td.samples_ingested) {
            fprintf(stderr, "[self-test] FAIL: load TSDB block loaded=%lu\n",
                    (unsigned long)loaded);
            telemetryd_destroy(&td2);
            telemetryd_destroy(&td);
            return 1;
        }
        telemetryd_destroy(&td2);
        (void)telemetryd_tsdb_prune_blocks(bdir, 1800000000LL, 60LL, &pruned);
        (void)remove(bpath);
        (void)remove(bdir);
        if (pruned != 1u) {
            fprintf(stderr, "[self-test] FAIL: prune TSDB block pruned=%lu\n",
                    (unsigned long)pruned);
            telemetryd_destroy(&td);
            return 1;
        }
    }

    printf("isurus-telemetryd self-test: PASS "
           "(series=%lu, ingested=%llu, rejected=%llu, raw=%luB, gorilla=%luB, ratio=%.3f, "
           "tenants_est=%.1f, services_est=%.1f, p50=%.2fms, p95=%.2fms, p99=%.2fms, "
           "gz_snapshot=%luB/%luB)\n",
           (unsigned long)st.active_series,
           (unsigned long long)st.samples_ingested,
           (unsigned long long)st.samples_rejected,
           (unsigned long)st.tsdb_raw_bytes,
           (unsigned long)st.tsdb_compressed_bytes,
           st.compression_ratio,
           st.unique_tenants_est,
           st.unique_services_est,
           st.latency.p50,
           st.latency.p95,
           st.latency.p99,
           (unsigned long)gz_len,
           (unsigned long)raw_json_len);

    telemetryd_destroy(&td);
    return 0;
}

/* ---- Minimal HTTP/1.1 Helpers ---- */

static int send_all_(int fd, const void* buf, size_t len) {
    const unsigned char* p = (const unsigned char*)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static void send_http_resp_(int fd, int status, const char* status_text,
                            const char* content_type,
                            const char* extra_hdr,
                            const void* body, size_t body_len) {
    char hdr[512];
    int n = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "%s"
        "Content-Length: %lu\r\n"
        "Connection: close\r\n\r\n",
        status, status_text, content_type,
        extra_hdr ? extra_hdr : "",
        (unsigned long)body_len);
    if (n > 0) {
        (void)send_all_(fd, hdr, (size_t)n);
        if (body && body_len > 0) {
            (void)send_all_(fd, body, body_len);
        }
    }
}

static int query_param_(const char* query, const char* key, char* out, size_t out_cap) {
    size_t klen = strlen(key);
    const char* p = query;
    if (!query || !key || !out || out_cap == 0) return -1;
    while (*p) {
        const char* eq = strchr(p, '=');
        const char* amp = strchr(p, '&');
        if (!amp) amp = p + strlen(p);
        if (eq && eq < amp && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
            size_t vlen = (size_t)(amp - (eq + 1));
            if (vlen >= out_cap) vlen = out_cap - 1u;
            memcpy(out, eq + 1, vlen);
            out[vlen] = '\0';
            return 0;
        }
        p = (*amp == '&') ? (amp + 1) : amp;
    }
    return -1;
}

static int hex_val_(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode_(const char* src, size_t src_len, char* out, size_t out_cap) {
    size_t i = 0, w = 0;
    while (i < src_len && w + 1u < out_cap) {
        if (src[i] == '%' && i + 2u < src_len) {
            int hi = hex_val_(src[i + 1u]);
            int lo = hex_val_(src[i + 2u]);
            if (hi >= 0 && lo >= 0) {
                out[w++] = (char)((hi << 4) | lo);
                i += 3u;
                continue;
            }
        } else if (src[i] == '+') {
            out[w++] = ' ';
            i++;
            continue;
        }
        out[w++] = src[i++];
    }
    out[w] = '\0';
}

static void handle_client_(int cfd, telemetryd_t* td, alert_engine_t* alerts) {
    char req[8192];
    ssize_t nread = recv(cfd, req, sizeof(req) - 1u, 0);
    char method[16];
    char target[1024];
    char* qmark;
    char* body;
    const char* path;
    const char* query = "";

    if (nread <= 0) {
        close(cfd);
        return;
    }
    req[nread] = '\0';

    if (sscanf(req, "%15s %1023s", method, target) != 2) {
        const char* msg = "{\"error\":\"bad request\"}\n";
        send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, msg, strlen(msg));
        close(cfd);
        return;
    }

    qmark = strchr(target, '?');
    if (qmark) {
        *qmark = '\0';
        query = qmark + 1;
    }
    path = target;

    body = strstr(req, "\r\n\r\n");
    if (body) body += 4;

    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        const char* ok = "{\"status\":\"ok\",\"service\":\"isurus-telemetryd\"}\n";
        send_http_resp_(cfd, 200, "OK", "application/json", NULL, ok, strlen(ok));
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/ingest") == 0) {
        int rc;
        if (!body || body[0] == '\0') {
            const char* err = "{\"error\":\"missing json body\"}\n";
            send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, err, strlen(err));
        } else {
            rc = telemetryd_ingest_json(td, body, strlen(body));
            if (rc == TELEMETRYD_OK) {
                const char* ok = "{\"status\":\"ingested\"}\n";
                send_http_resp_(cfd, 200, "OK", "application/json", NULL, ok, strlen(ok));
            } else if (rc == TELEMETRYD_ERR_OOO) {
                const char* err = "{\"error\":\"out_of_order_timestamp\"}\n";
                send_http_resp_(cfd, 409, "Conflict", "application/json", NULL, err, strlen(err));
            } else {
                const char* err = "{\"error\":\"ingest_failed\"}\n";
                send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, err, strlen(err));
            }
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/query") == 0) {
        char metric[TELEMETRYD_MAX_NAME_LEN];
        char tenant[TELEMETRYD_MAX_LABEL_LEN];
        char service[TELEMETRYD_MAX_LABEL_LEN];
        char agg_str[16];
        char tmp[64];
        int64_t start_ts = 0, end_ts = 0, step = 60;
        isurus_tsdb_agg_t agg = ISURUS_TSDB_AGG_AVG;
        isurus_tsdb_bucket_t buckets[256];
        size_t bcount = 0;
        char out[8192];
        int rc;

        if (query_param_(query, "metric", metric, sizeof(metric)) != 0 ||
            query_param_(query, "start", tmp, sizeof(tmp)) != 0) {
            const char* err = "{\"error\":\"metric and start params required\"}\n";
            send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, err, strlen(err));
            close(cfd);
            return;
        }
        start_ts = (int64_t)strtoll(tmp, NULL, 10);
        if (query_param_(query, "end", tmp, sizeof(tmp)) == 0) {
            end_ts = (int64_t)strtoll(tmp, NULL, 10);
        } else {
            end_ts = start_ts + 3600;
        }
        if (query_param_(query, "step", tmp, sizeof(tmp)) == 0) {
            step = (int64_t)strtoll(tmp, NULL, 10);
            if (step <= 0) step = 60;
        }
        if (query_param_(query, "tenant", tenant, sizeof(tenant)) != 0) {
            strcpy(tenant, "default");
        }
        if (query_param_(query, "service", service, sizeof(service)) != 0) {
            strcpy(service, "default");
        }
        if (query_param_(query, "agg", agg_str, sizeof(agg_str)) == 0) {
            (void)telemetryd_parse_agg(agg_str, &agg);
        }

        rc = telemetryd_query_rollup(td, metric, tenant, service,
                                     start_ts, end_ts, step, agg,
                                     buckets, 256u, &bcount);
        if (rc == TELEMETRYD_ERR_NOT_FOUND) {
            const char* err = "{\"error\":\"series_not_found\"}\n";
            send_http_resp_(cfd, 404, "Not Found", "application/json", NULL, err, strlen(err));
        } else if (rc != TELEMETRYD_OK) {
            const char* err = "{\"error\":\"query_failed\"}\n";
            send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, err, strlen(err));
        } else {
            int n = telemetryd_render_rollup_json(metric, tenant, service, agg,
                                                  buckets, bcount, out, sizeof(out));
            if (n >= 0) {
                send_http_resp_(cfd, 200, "OK", "application/json", NULL, out, (size_t)n);
            } else {
                const char* err = "{\"error\":\"response_too_large\"}\n";
                send_http_resp_(cfd, 500, "Internal Server Error", "application/json", NULL, err, strlen(err));
            }
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/stats") == 0) {
        char out[2048];
        int n = telemetryd_render_stats_json(td, out, sizeof(out));
        if (n >= 0) {
            send_http_resp_(cfd, 200, "OK", "application/json", NULL, out, (size_t)n);
        } else {
            const char* err = "{\"error\":\"stats_failed\"}\n";
            send_http_resp_(cfd, 500, "Internal Server Error", "application/json", NULL, err, strlen(err));
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/snapshot.gz") == 0) {
        uint8_t* gz = NULL;
        size_t gz_len = 0;
        int rc = telemetryd_export_snapshot_gzip(td, &gz, &gz_len, NULL);
        if (rc == TELEMETRYD_OK && gz) {
            send_http_resp_(cfd, 200, "OK", "application/gzip",
                            "Content-Encoding: gzip\r\n", gz, gz_len);
            free(gz);
        } else {
            const char* err = "{\"error\":\"snapshot_failed\"}\n";
            send_http_resp_(cfd, 500, "Internal Server Error", "application/json", NULL, err, strlen(err));
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/v1/query") == 0) {
        char raw_expr[PROMQL_MAX_EXPR_LEN];
        char expr[PROMQL_MAX_EXPR_LEN];
        char tbuf[64];
        int64_t eval_ts = (int64_t)time(NULL);
        promql_result_t res;
        char out[8192];
        int rc;

        if (query_param_(query, "query", raw_expr, sizeof(raw_expr)) != 0) {
            const char* err = "{\"status\":\"error\",\"error\":\"missing query param\"}\n";
            send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, err, strlen(err));
            close(cfd);
            return;
        }
        url_decode_(raw_expr, strlen(raw_expr), expr, sizeof(expr));
        if (query_param_(query, "time", tbuf, sizeof(tbuf)) == 0) {
            eval_ts = (int64_t)strtoll(tbuf, NULL, 10);
        }
        rc = promql_eval(td, expr, eval_ts, &res);
        if (rc != PROMQL_OK) {
            const char* err = "{\"status\":\"error\",\"error\":\"promql_eval_failed\"}\n";
            send_http_resp_(cfd, 400, "Bad Request", "application/json", NULL, err, strlen(err));
        } else {
            int n = promql_render_json(&res, out, sizeof(out));
            if (n >= 0) {
                send_http_resp_(cfd, 200, "OK", "application/json", NULL, out, (size_t)n);
            } else {
                const char* err = "{\"status\":\"error\",\"error\":\"response_too_large\"}\n";
                send_http_resp_(cfd, 500, "Internal Server Error", "application/json", NULL, err, strlen(err));
            }
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/v1/alerts") == 0) {
        char out[8192];
        int n;
        (void)alert_engine_eval_all(alerts, td, (int64_t)time(NULL));
        n = alert_engine_render_json(alerts, out, sizeof(out));
        if (n >= 0) {
            send_http_resp_(cfd, 200, "OK", "application/json", NULL, out, (size_t)n);
        } else {
            const char* err = "{\"status\":\"error\",\"error\":\"alerts_render_failed\"}\n";
            send_http_resp_(cfd, 500, "Internal Server Error", "application/json", NULL, err, strlen(err));
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/metrics") == 0) {
        size_t plen = 0;
        char* pbuf = telemetryd_render_metrics_alloc(td, &plen);
        if (pbuf) {
            send_http_resp_(cfd, 200, "OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            NULL, pbuf, plen);
            free(pbuf);
        } else {
            const char* err = "metrics render failed\n";
            send_http_resp_(cfd, 500, "Internal Server Error", "text/plain", NULL, err, strlen(err));
        }
    } else {
        const char* err = "{\"error\":\"not_found\"}\n";
        send_http_resp_(cfd, 404, "Not Found", "application/json", NULL, err, strlen(err));
    }

    close(cfd);
}

static int run_server(int port, const char* data_dir, int64_t retention_seconds) {
    telemetryd_t td;
    alert_engine_t alerts;
    int sfd, opt = 1;
    struct sockaddr_in addr;
    struct sigaction sa;
    size_t loaded = 0, pruned = 0;

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port: %d\n", port);
        return 1;
    }
    if (telemetryd_init(&td) != TELEMETRYD_OK) {
        fprintf(stderr, "Failed to initialize telemetryd\n");
        return 1;
    }
    (void)alert_engine_init(&alerts);

    if (data_dir && data_dir[0] != '\0') {
        (void)telemetryd_tsdb_prune_blocks(data_dir, (int64_t)time(NULL), retention_seconds, &pruned);
        (void)telemetryd_tsdb_load_dir(&td, data_dir, &loaded);
        if (loaded > 0 || pruned > 0) {
            printf("TSDB recovery: loaded=%lu blocks, pruned=%lu expired blocks\n",
                   (unsigned long)loaded, (unsigned long)pruned);
        }
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig_;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        telemetryd_destroy(&td);
        return 1;
    }
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sfd);
        telemetryd_destroy(&td);
        return 1;
    }
    if (listen(sfd, 16) < 0) {
        perror("listen");
        close(sfd);
        telemetryd_destroy(&td);
        return 1;
    }

    printf("isurus-telemetryd listening on http://127.0.0.1:%d\n", port);
    fflush(stdout);

    while (!g_stop) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }
        handle_client_(cfd, &td, &alerts);
    }

    if (data_dir && data_dir[0] != '\0' && td.samples_ingested > 0) {
        char bpath[512];
        if (telemetryd_tsdb_save_block(&td, data_dir, (uint64_t)time(NULL),
                                       bpath, sizeof(bpath)) == PROMQL_OK) {
            printf("TSDB saved block: %s\n", bpath);
        }
    }

    close(sfd);
    telemetryd_destroy(&td);
    return 0;
}

int main(int argc, char** argv) {
    int i;
    int port = 9095;
    int self_test = 0;
    const char* data_dir = NULL;
    int64_t retention_seconds = TSDB_DEFAULT_RETENTION;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--retention") == 0 && i + 1 < argc) {
            retention_seconds = (int64_t)strtoll(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--self-test] [--port <N>] [--data-dir <dir>] [--retention <sec>]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    if (self_test) {
        return run_self_test();
    }
    return run_server(port, data_dir, retention_seconds);
}
