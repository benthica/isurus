/*
 * test_conn_pool_and_https_c99.c
 *
 * Wave 13 Track 2 verification suite for:
 *   - runtime/isurus_conn_pool.h
 *   - runtime/isurus_https_client.h
 *
 * Compile & run:
 *   (a) Zero-dep:
 *       cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -Iruntime \
 *          tests/test_conn_pool_and_https_c99.c -o /tmp/test_w13_t2_nodep && /tmp/test_w13_t2_nodep
 *   (b) ASan + UBSan:
 *       cc -std=c99 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -pthread -Iruntime \
 *          tests/test_conn_pool_and_https_c99.c -o /tmp/test_w13_t2_asan && /tmp/test_w13_t2_asan
 *   (c) OpenSSL TLS 1.3:
 *       cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -DISURUS_TLS_OPENSSL -Iruntime \
 *          tests/test_conn_pool_and_https_c99.c -lssl -lcrypto -o /tmp/test_w13_t2_tls && /tmp/test_w13_t2_tls
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

static void test_sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

#include "isurus_conn_pool.h"
#include "isurus_https_client.h"

#ifdef ISURUS_TLS_OPENSSL
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

/* ============================================================================
 * 1. URL Parser, SSRF & CRLF Guard Tests
 * ============================================================================ */

static void test_url_ssrf_and_crlf(void) {
    isurus_https_url_t u;
    isurus_https_client_t cl;
    isurus_https_config_t cfg;
    isurus_https_resp_t resp;
    int rc;

    rc = isurus_https_parse_url("https://api.example.com/v1/items?limit=10", &u);
    CHECK(rc == ISURUS_HTTPS_OK, "parse valid https URL");
    CHECK(u.is_tls == 1 && u.port == 443, "https default port 443");
    CHECK(strcmp(u.host, "api.example.com") == 0, "https host parsed");
    CHECK(strcmp(u.path, "/v1/items?limit=10") == 0, "https path+query parsed");

    rc = isurus_https_parse_url("http://[::1]:8080/health", &u);
    CHECK(rc == ISURUS_HTTPS_OK, "parse IPv6 http URL");
    CHECK(u.is_tls == 0 && u.port == 8080, "http IPv6 port 8080");
    CHECK(strcmp(u.host, "::1") == 0, "IPv6 host parsed");
    CHECK(strcmp(u.path, "/health") == 0, "IPv6 path parsed");

    rc = isurus_https_parse_url("http://example.com?foo=bar", &u);
    CHECK(rc == ISURUS_HTTPS_OK && strcmp(u.path, "/?foo=bar") == 0, "query without slash gets leading /");

    CHECK(isurus_https_parse_url("ftp://example.com/x", &u) == ISURUS_HTTPS_ERR_URL, "reject ftp scheme");
    CHECK(isurus_https_parse_url("https://example.com/a\r\nX-Evil: 1", &u) == ISURUS_HTTPS_ERR_CRLF, "reject CRLF in URL");

    /* SSRF blocking (allow_loopback = 0) */
    CHECK(isurus_https_validate_url("http://127.0.0.1:8080/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block 127.0.0.1");
    CHECK(isurus_https_validate_url("http://localhost:8080/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block localhost");
    CHECK(isurus_https_validate_url("http://10.0.0.5/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block 10.0.0.0/8");
    CHECK(isurus_https_validate_url("http://192.168.1.1/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block 192.168.0.0/16");
    CHECK(isurus_https_validate_url("http://172.16.4.2/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block 172.16.0.0/12");
    CHECK(isurus_https_validate_url("http://169.254.169.254/latest/meta-data/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block link-local metadata IP");
    CHECK(isurus_https_validate_url("http://[::1]:8080/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block IPv6 ::1");
    CHECK(isurus_https_validate_url("http://[::ffff:127.0.0.1]/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block IPv4-mapped loopback");
    CHECK(isurus_https_validate_url("http://[fc00::1]/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block IPv6 ULA");
    CHECK(isurus_https_validate_url("http://[fe80::1]/", 0, &u) == ISURUS_HTTPS_ERR_SSRF, "block IPv6 link-local");

    /* allow_loopback = 1 allows loopback ONLY, still blocks RFC1918/link-local */
    CHECK(isurus_https_validate_url("http://127.0.0.1:8080/", 1, &u) == ISURUS_HTTPS_OK, "allow 127.0.0.1 with opt-in");
    CHECK(isurus_https_validate_url("http://[::1]:8080/", 1, &u) == ISURUS_HTTPS_OK, "allow ::1 with opt-in");
    CHECK(isurus_https_validate_url("http://localhost:8080/", 1, &u) == ISURUS_HTTPS_OK, "allow localhost with opt-in");
    CHECK(isurus_https_validate_url("http://10.0.0.1/", 1, &u) == ISURUS_HTTPS_ERR_SSRF, "still block 10.0.0.1 with allow_loopback");
    CHECK(isurus_https_validate_url("http://169.254.169.254/", 1, &u) == ISURUS_HTTPS_ERR_SSRF, "still block metadata IP with allow_loopback");

    /* Client init rejects loopback by default */
    cfg = isurus_https_default_config();
    rc = isurus_https_client_init(&cl, "127.0.0.1", 8080, 0, &cfg);
    CHECK(rc == ISURUS_HTTPS_ERR_SSRF, "client_init blocks loopback by default");

    /* CRLF header injection rejection on live client */
    cfg.allow_loopback = 1;
    rc = isurus_https_client_init(&cl, "127.0.0.1", 8080, 0, &cfg);
    CHECK(rc == ISURUS_HTTPS_OK, "client_init allows loopback with flag");
    if (rc == ISURUS_HTTPS_OK) {
        isurus_https_header_t bad_name[1] = { { "X-Bad\r\nName", "val" } };
        isurus_https_header_t bad_val[1]  = { { "X-Good", "val\r\nInjected: 1" } };
        CHECK(isurus_https_client_request(&cl, "GET\r\n", "/", NULL, 0, NULL, 0, &resp) == ISURUS_HTTPS_ERR_CRLF,
              "reject CRLF in method");
        CHECK(isurus_https_client_request(&cl, "GET", "/ok\nX: 1", NULL, 0, NULL, 0, &resp) == ISURUS_HTTPS_ERR_CRLF,
              "reject CRLF in path");
        CHECK(isurus_https_client_request(&cl, "GET", "/", bad_name, 1, NULL, 0, &resp) == ISURUS_HTTPS_ERR_CRLF,
              "reject CRLF in header name");
        CHECK(isurus_https_client_request(&cl, "GET", "/", bad_val, 1, NULL, 0, &resp) == ISURUS_HTTPS_ERR_CRLF,
              "reject CRLF in header value");
        isurus_https_client_destroy(&cl);
    }

#ifndef ISURUS_TLS_OPENSSL
    cfg = isurus_https_default_config();
    cfg.allow_loopback = 1;
    rc = isurus_https_client_init(&cl, "127.0.0.1", 8443, 1, &cfg);
    CHECK(rc == ISURUS_HTTPS_ERR_TLS_DISABLED, "zero-dep mode returns TLS_DISABLED for is_tls=1");
#endif
}

/* ============================================================================
 * 2. Connection Pool Exhaustion, Backpressure & Reaping Tests
 * ============================================================================ */

typedef struct {
    int next_id;
    int close_count;
    int healthy_flag;
    pthread_mutex_t mu;
} mock_pool_ctx_t;

static int mock_connect(void *uctx, void **out_conn, int *out_fd) {
    mock_pool_ctx_t *m = (mock_pool_ctx_t *)uctx;
    int *p = (int *)malloc(sizeof(int));
    if (!p) return -1;
    pthread_mutex_lock(&m->mu);
    *p = ++m->next_id;
    pthread_mutex_unlock(&m->mu);
    *out_conn = p;
    *out_fd = -1;
    return 0;
}

static void mock_close(void *uctx, void *conn) {
    mock_pool_ctx_t *m = (mock_pool_ctx_t *)uctx;
    pthread_mutex_lock(&m->mu);
    m->close_count++;
    pthread_mutex_unlock(&m->mu);
    free(conn);
}

static int mock_health(void *uctx, void *conn, int fd) {
    mock_pool_ctx_t *m = (mock_pool_ctx_t *)uctx;
    (void)conn;
    (void)fd;
    pthread_mutex_lock(&m->mu);
    int h = m->healthy_flag;
    pthread_mutex_unlock(&m->mu);
    return h;
}

static void test_pool_exhaustion_and_reap(void) {
    mock_pool_ctx_t m;
    isurus_conn_pool_config_t cfg;
    isurus_conn_pool_t pool;
    isurus_conn_pool_stats_t st;
    void *c1 = NULL, *c2 = NULL, *c3 = NULL;
    int rc;

    memset(&m, 0, sizeof(m));
    m.healthy_flag = 1;
    pthread_mutex_init(&m.mu, NULL);

    memset(&cfg, 0, sizeof(cfg));
    cfg.max_conns = 2;
    cfg.min_idle = 0;
    cfg.idle_timeout_ms = 80;
    cfg.acquire_timeout_ms = 120;
    cfg.max_lifetime_ms = 0;
    cfg.connect_fn = mock_connect;
    cfg.close_fn = mock_close;
    cfg.health_check_fn = mock_health;
    cfg.user_ctx = &m;

    CHECK(isurus_conn_pool_init(&pool, &cfg) == ISURUS_CP_OK, "mock pool init");
    CHECK(isurus_conn_pool_acquire(&pool, &c1) == ISURUS_CP_OK, "acquire c1");
    CHECK(isurus_conn_pool_acquire(&pool, &c2) == ISURUS_CP_OK, "acquire c2");

    /* Exhaustion triggers bounded timeout backpressure */
    rc = isurus_conn_pool_acquire(&pool, &c3);
    CHECK(rc == ISURUS_CP_ERR_TIMEOUT, "acquire c3 times out cleanly when pool full");
    isurus_conn_pool_get_stats(&pool, &st);
    CHECK(st.wait_timeouts == 1, "wait_timeouts counter incremented");
    CHECK(st.active_conns == 2, "active_conns == 2");

    /* Automatic recovery after release */
    isurus_conn_pool_release(&pool, c1, 0);
    rc = isurus_conn_pool_acquire(&pool, &c3);
    CHECK(rc == ISURUS_CP_OK && c3 == c1, "reacquire released conn c1");
    isurus_conn_pool_get_stats(&pool, &st);
    CHECK(st.total_reused == 1, "total_reused == 1");

    isurus_conn_pool_release(&pool, c2, 0);
    isurus_conn_pool_release(&pool, c3, 0);

    /* Wait past idle_timeout_ms and reap */
    test_sleep_ms(130);
    size_t reaped = isurus_conn_pool_reap(&pool);
    CHECK(reaped == 2, "reap evicted 2 idle connections");
    isurus_conn_pool_get_stats(&pool, &st);
    CHECK(st.idle_conns == 0 && st.total_evicted == 2, "idle_conns == 0 after reap");

    isurus_conn_pool_destroy(&pool);
    CHECK(m.close_count == 2, "mock close_count == 2");
    pthread_mutex_destroy(&m.mu);
}

/* ============================================================================
 * 3. Live Loopback HTTP/1.1 Keep-Alive Server + Reuse + Dead-Socket Eviction
 * ============================================================================ */

typedef struct {
    int listen_fd;
    uint16_t port;
    volatile int stop;
    int close_after_first;
    int accepted_conns;
    int handled_reqs;
    pthread_mutex_t mu;
} http_srv_t;

static int parse_content_length_simple(const char *hdrs) {
    const char *p = strstr(hdrs, "Content-Length:");
    if (!p) p = strstr(hdrs, "content-length:");
    if (!p) return 0;
    return (int)strtol(p + 15, NULL, 10);
}

static void *http_srv_conn_thread(void *arg) {
    int *packed = (int *)arg;
    (void)packed;
    return NULL;
}

typedef struct {
    http_srv_t *srv;
    int fd;
} http_conn_arg_t;

static void *http_handle_client(void *arg) {
    http_conn_arg_t *ca = (http_conn_arg_t *)arg;
    http_srv_t *srv = ca->srv;
    int fd = ca->fd;
    free(ca);

    for (;;) {
        char buf[8192];
        size_t got = 0;
        char *sep = NULL;
        while (got + 1 < sizeof(buf)) {
            ssize_t n = recv(fd, buf + got, sizeof(buf) - 1 - got, 0);
            if (n <= 0) goto done;
            got += (size_t)n;
            buf[got] = '\0';
            sep = strstr(buf, "\r\n\r\n");
            if (sep) break;
        }
        if (!sep) break;
        size_t hdr_bytes = (size_t)(sep - buf) + 4;
        int clen = parse_content_length_simple(buf);
        size_t total_need = hdr_bytes + (size_t)(clen > 0 ? clen : 0);
        while (got < total_need && got + 1 < sizeof(buf)) {
            ssize_t n = recv(fd, buf + got, total_need - got, 0);
            if (n <= 0) goto done;
            got += (size_t)n;
            buf[got] = '\0';
        }

        pthread_mutex_lock(&srv->mu);
        srv->handled_reqs++;
        int close_now = srv->close_after_first;
        pthread_mutex_unlock(&srv->mu);

        const char *resp;
        char resp_buf[1024];
        if (strncmp(buf, "GET /chunked ", 13) == 0) {
            resp = "HTTP/1.1 200 OK\r\n"
                   "Content-Type: text/plain\r\n"
                   "Transfer-Encoding: chunked\r\n"
                   "Connection: keep-alive\r\n\r\n"
                   "5\r\nhello\r\n"
                   "6\r\n world\r\n"
                   "0\r\n\r\n";
        } else if (strncmp(buf, "POST /echo ", 11) == 0) {
            const char *req_body = buf + hdr_bytes;
            snprintf(resp_buf, sizeof(resp_buf),
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %d\r\n"
                     "Connection: keep-alive\r\n\r\n%.*s",
                     clen, clen, req_body);
            resp = resp_buf;
        } else {
            const char *conn_hdr = close_now ? "close" : "keep-alive";
            snprintf(resp_buf, sizeof(resp_buf),
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: text/plain\r\n"
                     "Content-Length: 2\r\n"
                     "Connection: %s\r\n\r\nok",
                     conn_hdr);
            resp = resp_buf;
        }

        size_t rlen = strlen(resp);
        size_t sent = 0;
        while (sent < rlen) {
            ssize_t n = send(fd, resp + sent, rlen - sent, 0);
            if (n <= 0) goto done;
            sent += (size_t)n;
        }

        if (close_now) {
            break;
        }
    }

done:
    close(fd);
    return NULL;
}

static void *http_srv_accept_loop(void *arg) {
    http_srv_t *srv = (http_srv_t *)arg;
    (void)http_srv_conn_thread;
    while (!srv->stop) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(srv->listen_fd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_mutex_lock(&srv->mu);
        srv->accepted_conns++;
        pthread_mutex_unlock(&srv->mu);

        http_conn_arg_t *ca = (http_conn_arg_t *)malloc(sizeof(*ca));
        if (!ca) {
            close(cfd);
            continue;
        }
        ca->srv = srv;
        ca->fd = cfd;
        pthread_t th;
        if (pthread_create(&th, NULL, http_handle_client, ca) == 0) {
            pthread_detach(th);
        } else {
            close(cfd);
            free(ca);
        }
    }
    return NULL;
}

static int start_loopback_http_server(http_srv_t *srv, pthread_t *th, int close_after_first) {
    memset(srv, 0, sizeof(*srv));
    srv->close_after_first = close_after_first;
    pthread_mutex_init(&srv->mu, NULL);

    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return -1;
    if (listen(srv->listen_fd, 32) != 0) return -1;
    socklen_t alen = sizeof(addr);
    if (getsockname(srv->listen_fd, (struct sockaddr *)&addr, &alen) != 0) return -1;
    srv->port = ntohs(addr.sin_port);

    return pthread_create(th, NULL, http_srv_accept_loop, srv);
}

static void stop_loopback_http_server(http_srv_t *srv, pthread_t th) {
    srv->stop = 1;
    shutdown(srv->listen_fd, SHUT_RDWR);
    close(srv->listen_fd);
    pthread_join(th, NULL);
    pthread_mutex_destroy(&srv->mu);
}

typedef struct {
    isurus_https_client_t *cl;
    int reqs;
    int ok_count;
} worker_arg_t;

static void *concurrent_http_worker(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    for (int i = 0; i < w->reqs; i++) {
        isurus_https_resp_t resp;
        int rc = isurus_https_client_request(
            w->cl, "GET", (i % 2 == 0) ? "/ok" : "/chunked", NULL, 0, NULL, 0, &resp
        );
        if (rc == ISURUS_HTTPS_OK && resp.status_code == 200) {
            if (i % 2 == 0 && strcmp(resp.body, "ok") == 0) w->ok_count++;
            else if (i % 2 == 1 && resp.was_chunked && strcmp(resp.body, "hello world") == 0) w->ok_count++;
        }
    }
    return NULL;
}

static void test_http_keepalive_reuse_and_dead_socket(void) {
    http_srv_t srv;
    pthread_t sth;
    isurus_https_client_t cl;
    isurus_https_config_t cfg;
    isurus_conn_pool_stats_t st;
    isurus_https_resp_t resp;
    int rc;

    CHECK(start_loopback_http_server(&srv, &sth, 0) == 0, "start loopback HTTP server");

    cfg = isurus_https_default_config();
    cfg.allow_loopback = 1;
    cfg.max_conns = 4;
    cfg.acquire_timeout_ms = 2000;
    CHECK(isurus_https_client_init(&cl, "127.0.0.1", srv.port, 0, &cfg) == ISURUS_HTTPS_OK,
          "init HTTP keep-alive client");

    /* 15 sequential requests should reuse the exact same TCP connection */
    for (int i = 0; i < 15; i++) {
        if (i == 5) {
            const char *payload = "{\"msg\":\"hello\"}";
            isurus_https_header_t hdrs[1] = { { "Content-Type", "application/json" } };
            rc = isurus_https_client_request(
                &cl, "POST", "/echo", hdrs, 1, payload, strlen(payload), &resp
            );
            CHECK(rc == ISURUS_HTTPS_OK && resp.status_code == 200 &&
                  strcmp(resp.body, payload) == 0, "HTTP POST echo over keep-alive");
        } else if (i == 10) {
            rc = isurus_https_client_request(&cl, "GET", "/chunked", NULL, 0, NULL, 0, &resp);
            CHECK(rc == ISURUS_HTTPS_OK && resp.was_chunked &&
                  strcmp(resp.body, "hello world") == 0, "HTTP chunked decode over keep-alive");
        } else {
            rc = isurus_https_client_request(&cl, "GET", "/ok", NULL, 0, NULL, 0, &resp);
            CHECK(rc == ISURUS_HTTPS_OK && resp.status_code == 200 &&
                  strcmp(resp.body, "ok") == 0, "HTTP GET ok over keep-alive");
        }
    }

    isurus_https_client_get_stats(&cl, &st);
    CHECK(st.total_created == 1, "15 sequential requests created only 1 TCP connection");
    CHECK(st.total_reused == 14, "15 sequential requests reused connection 14 times");

    /* Concurrent burst: 4 threads x 5 requests = 20 more requests */
    {
        pthread_t threads[4];
        worker_arg_t args[4];
        for (int i = 0; i < 4; i++) {
            args[i].cl = &cl;
            args[i].reqs = 5;
            args[i].ok_count = 0;
            pthread_create(&threads[i], NULL, concurrent_http_worker, &args[i]);
        }
        int total_ok = 0;
        for (int i = 0; i < 4; i++) {
            pthread_join(threads[i], NULL);
            total_ok += args[i].ok_count;
        }
        CHECK(total_ok == 20, "all 20 concurrent keep-alive requests succeeded");
    }

    isurus_https_client_get_stats(&cl, &st);
    CHECK(st.total_created <= cfg.max_conns, "total_created <= max_conns under concurrency");
    CHECK(st.total_reused >= 10, "total_reused >= 10 across sequential+concurrent");
    printf("[INFO] HTTP keep-alive stats: created=%llu reused=%llu evicted=%llu timeouts=%llu\n",
           (unsigned long long)st.total_created,
           (unsigned long long)st.total_reused,
           (unsigned long long)st.total_evicted,
           (unsigned long long)st.wait_timeouts);

    isurus_https_client_destroy(&cl);
    stop_loopback_http_server(&srv, sth);

    /* Dead-socket eviction test using raw pool + server that closes idle socket */
    {
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair for dead-socket test");
        CHECK(isurus_cp_default_health_check(NULL, NULL, sv[0]) == 1, "live socket passes health check");
        close(sv[1]); /* peer closes */
        test_sleep_ms(10);
        CHECK(isurus_cp_default_health_check(NULL, NULL, sv[0]) == 0, "closed peer socket fails health check");
        close(sv[0]);
    }
}

typedef struct {
    int sock_fds[8];
    int created;
    int closed;
    uint16_t port;
    pthread_mutex_t mu;
} dead_sock_ctx_t;

static int ds_connect(void *uctx, void **out_conn, int *out_fd) {
    dead_sock_ctx_t *d = (dead_sock_ctx_t *)uctx;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(d->port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    int *p = (int *)malloc(sizeof(int));
    if (!p) { close(fd); return -1; }
    *p = fd;
    pthread_mutex_lock(&d->mu);
    d->created++;
    pthread_mutex_unlock(&d->mu);
    *out_conn = p;
    *out_fd = fd;
    return 0;
}

static void ds_close(void *uctx, void *conn) {
    dead_sock_ctx_t *d = (dead_sock_ctx_t *)uctx;
    int *p = (int *)conn;
    close(*p);
    free(p);
    pthread_mutex_lock(&d->mu);
    d->closed++;
    pthread_mutex_unlock(&d->mu);
}

static void test_pool_dead_socket_eviction(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "dead-socket bind");
    CHECK(listen(lfd, 8) == 0, "dead-socket listen");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);

    dead_sock_ctx_t d;
    memset(&d, 0, sizeof(d));
    d.port = ntohs(addr.sin_port);
    pthread_mutex_init(&d.mu, NULL);

    isurus_conn_pool_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_conns = 2;
    cfg.acquire_timeout_ms = 1000;
    cfg.connect_fn = ds_connect;
    cfg.close_fn = ds_close;
    cfg.health_check_fn = NULL; /* use default MSG_PEEK | MSG_DONTWAIT */
    cfg.user_ctx = &d;

    isurus_conn_pool_t pool;
    CHECK(isurus_conn_pool_init(&pool, &cfg) == ISURUS_CP_OK, "dead-socket pool init");

    void *c1 = NULL, *c2 = NULL;
    CHECK(isurus_conn_pool_acquire(&pool, &c1) == ISURUS_CP_OK, "ds acquire c1");
    int s1 = accept(lfd, NULL, NULL);
    CHECK(s1 >= 0, "ds server accept s1");
    isurus_conn_pool_release(&pool, c1, 0);

    /* Server abruptly closes the idle connection */
    close(s1);
    test_sleep_ms(20);

    /* Next acquire should detect dead socket, evict it, and transparently reconnect */
    CHECK(isurus_conn_pool_acquire(&pool, &c2) == ISURUS_CP_OK, "ds acquire c2 reconnects transparently");
    int s2 = accept(lfd, NULL, NULL);
    CHECK(s2 >= 0, "ds server accepted replacement s2");

    isurus_conn_pool_stats_t st;
    isurus_conn_pool_get_stats(&pool, &st);
    CHECK(st.total_evicted == 1, "dead idle socket was evicted");
    CHECK(st.total_created == 2, "replacement socket was created");

    isurus_conn_pool_release(&pool, c2, 0);
    close(s2);
    isurus_conn_pool_destroy(&pool);
    close(lfd);
    pthread_mutex_destroy(&d.mu);
}

/* ============================================================================
 * 4. OpenSSL TLS 1.3 Live Loopback Server Test (-DISURUS_TLS_OPENSSL)
 * ============================================================================ */

#ifdef ISURUS_TLS_OPENSSL

static int generate_self_signed_cert(const char *cert_path, const char *key_path) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *kctx = NULL;
    X509 *x509 = NULL;
    X509_NAME *name = NULL;
    X509_EXTENSION *ext = NULL;
    X509V3_CTX v3ctx;
    FILE *fp = NULL;
    int rc = -1;

    kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        goto out;
    }

    x509 = X509_new();
    if (!x509) goto out;
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_get_notBefore(x509), -60);
    X509_gmtime_adj(X509_get_notAfter(x509), 3600);
    X509_set_pubkey(x509, pkey);

    name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"localhost", -1, -1, 0);
    X509_set_issuer_name(x509, name);

    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, x509, x509, NULL, NULL, 0);
    ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
    if (!ext || X509_add_ext(x509, ext, -1) != 1) goto out;
    X509_EXTENSION_free(ext);
    ext = NULL;

    ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints, "critical,CA:TRUE");
    if (!ext || X509_add_ext(x509, ext, -1) != 1) goto out;
    X509_EXTENSION_free(ext);
    ext = NULL;

    if (X509_sign(x509, pkey, EVP_sha256()) == 0) goto out;

    fp = fopen(cert_path, "wb");
    if (!fp || PEM_write_X509(fp, x509) != 1) goto out;
    fclose(fp);
    fp = NULL;

    fp = fopen(key_path, "wb");
    if (!fp || PEM_write_PrivateKey(fp, pkey, NULL, NULL, 0, NULL, NULL) != 1) goto out;
    fclose(fp);
    fp = NULL;

    rc = 0;

out:
    if (fp) fclose(fp);
    if (ext) X509_EXTENSION_free(ext);
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    if (kctx) EVP_PKEY_CTX_free(kctx);
    return rc;
}

static int tls_srv_alpn_cb(
    SSL *ssl,
    const unsigned char **out,
    unsigned char *outlen,
    const unsigned char *in,
    unsigned int inlen,
    void *arg
) {
    static const unsigned char h11[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    (void)ssl;
    (void)arg;
    unsigned char *sel = NULL;
    if (SSL_select_next_proto(&sel, outlen, h11, (unsigned int)sizeof(h11), in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = sel;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

typedef struct {
    int listen_fd;
    uint16_t port;
    volatile int stop;
    SSL_CTX *ctx;
    int accepted;
    pthread_mutex_t mu;
} tls_srv_t;

typedef struct {
    tls_srv_t *srv;
    int fd;
} tls_conn_arg_t;

static void *tls_handle_client(void *arg) {
    tls_conn_arg_t *ca = (tls_conn_arg_t *)arg;
    tls_srv_t *srv = ca->srv;
    int fd = ca->fd;
    free(ca);

    SSL *ssl = SSL_new(srv->ctx);
    if (!ssl) { close(fd); return NULL; }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    for (;;) {
        char buf[8192];
        size_t got = 0;
        char *sep = NULL;
        while (got + 1 < sizeof(buf)) {
            int n = SSL_read(ssl, buf + got, (int)(sizeof(buf) - 1 - got));
            if (n <= 0) goto done;
            got += (size_t)n;
            buf[got] = '\0';
            sep = strstr(buf, "\r\n\r\n");
            if (sep) break;
        }
        if (!sep) break;
        size_t hdr_bytes = (size_t)(sep - buf) + 4;
        int clen = parse_content_length_simple(buf);
        size_t total_need = hdr_bytes + (size_t)(clen > 0 ? clen : 0);
        while (got < total_need && got + 1 < sizeof(buf)) {
            int n = SSL_read(ssl, buf + got, (int)(total_need - got));
            if (n <= 0) goto done;
            got += (size_t)n;
            buf[got] = '\0';
        }

        char resp_buf[1024];
        const char *resp;
        if (strncmp(buf, "POST /echo ", 11) == 0) {
            snprintf(resp_buf, sizeof(resp_buf),
                     "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                     "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n%.*s",
                     clen, clen, buf + hdr_bytes);
            resp = resp_buf;
        } else if (strncmp(buf, "GET /chunked ", 13) == 0) {
            resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                   "Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                   "6\r\ntls13-\r\n2\r\nok\r\n0\r\n\r\n";
        } else {
            resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                   "Content-Length: 5\r\nConnection: keep-alive\r\n\r\ntls13";
        }

        int rlen = (int)strlen(resp);
        if (SSL_write(ssl, resp, rlen) <= 0) goto done;
    }

done:
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return NULL;
}

static void *tls_srv_accept_loop(void *arg) {
    tls_srv_t *srv = (tls_srv_t *)arg;
    while (!srv->stop) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_mutex_lock(&srv->mu);
        srv->accepted++;
        pthread_mutex_unlock(&srv->mu);

        tls_conn_arg_t *ca = (tls_conn_arg_t *)malloc(sizeof(*ca));
        if (!ca) { close(cfd); continue; }
        ca->srv = srv;
        ca->fd = cfd;
        pthread_t th;
        if (pthread_create(&th, NULL, tls_handle_client, ca) == 0) {
            pthread_detach(th);
        } else {
            close(cfd);
            free(ca);
        }
    }
    return NULL;
}

static void test_openssl_tls13_https(void) {
    const char *cert_path = "/tmp/isurus_w13_t2_cert.pem";
    const char *key_path = "/tmp/isurus_w13_t2_key.pem";
    tls_srv_t srv;
    pthread_t sth;
    isurus_https_client_t cl;
    isurus_https_config_t cfg;
    isurus_https_resp_t resp;
    isurus_conn_pool_stats_t st;
    int rc;

    CHECK(generate_self_signed_cert(cert_path, key_path) == 0, "generate temp self-signed TLS cert");

    memset(&srv, 0, sizeof(srv));
    pthread_mutex_init(&srv.mu, NULL);
    srv.ctx = SSL_CTX_new(TLS_server_method());
    CHECK(srv.ctx != NULL, "SSL_CTX_new server");
    CHECK(SSL_CTX_set_min_proto_version(srv.ctx, TLS1_3_VERSION) == 1, "server min TLS 1.3");
    CHECK(SSL_CTX_set_max_proto_version(srv.ctx, TLS1_3_VERSION) == 1, "server max TLS 1.3");
    CHECK(SSL_CTX_use_certificate_file(srv.ctx, cert_path, SSL_FILETYPE_PEM) == 1, "server load cert");
    CHECK(SSL_CTX_use_PrivateKey_file(srv.ctx, key_path, SSL_FILETYPE_PEM) == 1, "server load key");
    SSL_CTX_set_alpn_select_cb(srv.ctx, tls_srv_alpn_cb, NULL);

    srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv.listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv.listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "TLS server bind");
    CHECK(listen(srv.listen_fd, 16) == 0, "TLS server listen");
    socklen_t alen = sizeof(addr);
    getsockname(srv.listen_fd, (struct sockaddr *)&addr, &alen);
    srv.port = ntohs(addr.sin_port);
    CHECK(pthread_create(&sth, NULL, tls_srv_accept_loop, &srv) == 0, "TLS server thread start");

    /* 1. Valid CA + matching hostname/IP -> TLS 1.3 GET/POST/chunked + keep-alive reuse */
    cfg = isurus_https_default_config();
    cfg.allow_loopback = 1;
    cfg.max_conns = 4;
    cfg.ca_bundle_path = cert_path;
    cfg.verify_hostname = "localhost";
    CHECK(isurus_https_client_init(&cl, "127.0.0.1", srv.port, 1, &cfg) == ISURUS_HTTPS_OK,
          "init HTTPS TLS 1.3 client with custom CA");

    for (int i = 0; i < 12; i++) {
        if (i == 3) {
            const char *body = "{\"tls\":\"1.3\"}";
            isurus_https_header_t hdrs[1] = { { "Content-Type", "application/json" } };
            rc = isurus_https_client_request(&cl, "POST", "/echo", hdrs, 1, body, strlen(body), &resp);
            CHECK(rc == ISURUS_HTTPS_OK && strcmp(resp.body, body) == 0, "TLS 1.3 POST echo");
        } else if (i == 7) {
            rc = isurus_https_client_request(&cl, "GET", "/chunked", NULL, 0, NULL, 0, &resp);
            CHECK(rc == ISURUS_HTTPS_OK && resp.was_chunked && strcmp(resp.body, "tls13-ok") == 0,
                  "TLS 1.3 chunked GET");
        } else {
            rc = isurus_https_client_request(&cl, "GET", "/ok", NULL, 0, NULL, 0, &resp);
            CHECK(rc == ISURUS_HTTPS_OK && strcmp(resp.body, "tls13") == 0, "TLS 1.3 GET");
        }
        CHECK(resp.tls_version == TLS1_3_VERSION, "negotiated protocol is TLS 1.3");
        CHECK(strcmp(resp.alpn, "http/1.1") == 0, "ALPN negotiated http/1.1");
    }

    isurus_https_client_get_stats(&cl, &st);
    CHECK(st.total_created == 1, "12 HTTPS requests reused 1 TLS 1.3 connection");
    CHECK(st.total_reused == 11, "12 HTTPS requests had total_reused == 11");
    printf("[INFO] HTTPS TLS 1.3 stats: created=%llu reused=%llu evicted=%llu\n",
           (unsigned long long)st.total_created,
           (unsigned long long)st.total_reused,
           (unsigned long long)st.total_evicted);
    isurus_https_client_destroy(&cl);

    /* 2. Hostname mismatch MUST be rejected */
    cfg = isurus_https_default_config();
    cfg.allow_loopback = 1;
    cfg.ca_bundle_path = cert_path;
    cfg.verify_hostname = "wrong.example.test";
    CHECK(isurus_https_client_init(&cl, "127.0.0.1", srv.port, 1, &cfg) == ISURUS_HTTPS_OK,
          "init HTTPS client with wrong hostname");
    rc = isurus_https_client_request(&cl, "GET", "/ok", NULL, 0, NULL, 0, &resp);
    CHECK(rc != ISURUS_HTTPS_OK, "HTTPS rejects cert on hostname mismatch");
    isurus_https_client_destroy(&cl);

    /* 3. Untrusted self-signed cert (no custom CA) MUST be rejected */
    cfg = isurus_https_default_config();
    cfg.allow_loopback = 1;
    cfg.ca_bundle_path = NULL;
    cfg.verify_hostname = "localhost";
    CHECK(isurus_https_client_init(&cl, "127.0.0.1", srv.port, 1, &cfg) == ISURUS_HTTPS_OK,
          "init HTTPS client without custom CA");
    rc = isurus_https_client_request(&cl, "GET", "/ok", NULL, 0, NULL, 0, &resp);
    CHECK(rc != ISURUS_HTTPS_OK, "HTTPS rejects untrusted self-signed cert without CA");
    isurus_https_client_destroy(&cl);

    srv.stop = 1;
    shutdown(srv.listen_fd, SHUT_RDWR);
    close(srv.listen_fd);
    pthread_join(sth, NULL);
    SSL_CTX_free(srv.ctx);
    pthread_mutex_destroy(&srv.mu);
    unlink(cert_path);
    unlink(key_path);
}

#endif /* ISURUS_TLS_OPENSSL */

int main(void) {
    test_url_ssrf_and_crlf();
    test_pool_exhaustion_and_reap();
    test_http_keepalive_reuse_and_dead_socket();
    test_pool_dead_socket_eviction();
#ifdef ISURUS_TLS_OPENSSL
    test_openssl_tls13_https();
#endif
    printf("SUMMARY: passed=%d failed=%d mode=%s\n",
           g_pass, g_fail,
#ifdef ISURUS_TLS_OPENSSL
           "OpenSSL-TLS1.3"
#else
           "zero-dep"
#endif
    );
    return g_fail == 0 ? 0 : 1;
}
