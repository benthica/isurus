#ifndef ISURUS_GATEWAY_PROXY_POOL_H
#define ISURUS_GATEWAY_PROXY_POOL_H

/*
 * Isurus API Gateway - Real Upstream Reverse Proxy & Connection Pool
 *
 * Strict ISO C99, header-only, all static inline, zero external deps, NO -lm.
 * Features:
 *   - Real HTTP/1.1 reverse proxy forwarding over POSIX/Win32 TCP sockets
 *   - Persistent keep-alive upstream connection pool (per-upstream reuse)
 *   - Configurable upstream list (host:port,host:port,...)
 *   - Round-robin and least-errors load balancing
 *   - Passive & active /healthz health checks
 *   - Per-upstream 3-state circuit breaker (via runtime/isurus_ratelimit_cb.h)
 *   - Automatic retry/failover to healthy peers on connection/IO failure
 *   - X-Forwarded-For and W3C traceparent header injection
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int isurus_gw_sock_t;
#define ISURUS_GW_INVALID_SOCK (-1)
#define isurus_gw_close_sock(s) close(s)
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET isurus_gw_sock_t;
#define ISURUS_GW_INVALID_SOCK INVALID_SOCKET
#define isurus_gw_close_sock(s) closesocket(s)
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gateway_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_GW_MAX_UPSTREAMS              16u
#define ISURUS_GW_CONN_POOL_PER_UPSTREAM      8u
#define ISURUS_GW_PROXY_IO_BUF            32768u
#define ISURUS_GW_DEFAULT_CONNECT_TIMEOUT_MS 1000
#define ISURUS_GW_DEFAULT_IO_TIMEOUT_MS      2000

typedef enum {
    ISURUS_GW_LB_ROUND_ROBIN  = 0,
    ISURUS_GW_LB_LEAST_ERRORS = 1
} isurus_gw_lb_policy_t;

typedef struct {
    isurus_gw_sock_t fd;
    int              in_use;
    int64_t          last_used_ms;
} isurus_gw_pooled_conn_t;

typedef struct {
    char                    host[128];
    int                     port;
    int                     healthy;
    uint64_t                total_requests;
    uint64_t                total_errors;
    uint64_t                consecutive_errors;
    uint64_t                active_health_ok;
    uint64_t                active_health_fail;
    isurus_circuit_breaker *cb;
    isurus_gw_pooled_conn_t pool[ISURUS_GW_CONN_POOL_PER_UPSTREAM];
    size_t                  pool_cap;
} isurus_gw_upstream_t;

typedef struct {
    isurus_gw_lb_policy_t lb_policy;
    int                   connect_timeout_ms;
    int                   io_timeout_ms;
    int                   max_retries;
    int                   max_idle_conns;
    int                   passive_fail_threshold;
    isurus_cb_config      cb_cfg;
} isurus_gw_proxy_cfg_t;

typedef struct {
    isurus_gw_upstream_t  upstreams[ISURUS_GW_MAX_UPSTREAMS];
    size_t                upstream_count;
    size_t                rr_cursor;
    isurus_gw_proxy_cfg_t cfg;
    uint64_t              total_proxied;
    uint64_t              total_retries;
    uint64_t              total_failovers;
    uint64_t              total_pool_hits;
    uint64_t              total_pool_misses;
    int                   last_upstream_idx;
} isurus_gw_proxy_pool_t;

/* ---- Low-level socket helpers ---- */

static inline int isurus_gw_sock_set_nonblock(isurus_gw_sock_t fd, int nonblock) {
#ifdef _WIN32
    u_long mode = nonblock ? 1UL : 0UL;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nonblock) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    return fcntl(fd, F_SETFL, flags) == 0 ? 0 : -1;
#endif
}

static inline int isurus_gw_sock_wait(isurus_gw_sock_t fd, short events, int timeout_ms) {
#ifdef _WIN32
    WSAPOLLFD pfd;
    int rc;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    rc = WSAPoll(&pfd, 1, timeout_ms);
    if (rc <= 0) return -1;
    return (pfd.revents & (events | POLLERR | POLLHUP)) ? 0 : -1;
#else
    struct pollfd pfd;
    int rc;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    do {
        rc = poll(&pfd, 1u, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0) return -1;
    return (pfd.revents & (events | POLLERR | POLLHUP | POLLNVAL)) ? 0 : -1;
#endif
}

static inline int isurus_gw_sock_would_block(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
#else
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS);
#endif
}

static inline isurus_gw_sock_t isurus_gw_tcp_connect(const char *host,
                                                     int port,
                                                     int timeout_ms) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    char port_str[16];
    isurus_gw_sock_t fd = ISURUS_GW_INVALID_SOCK;

    if (!host || host[0] == '\0' || port <= 0 || port > 65535) {
        return ISURUS_GW_INVALID_SOCK;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port_str, sizeof(port_str), "%d", port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return ISURUS_GW_INVALID_SOCK;
    }

    for (ai = res; ai != NULL; ai = ai->ai_next) {
        int rc;
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == ISURUS_GW_INVALID_SOCK) continue;

        (void)isurus_gw_sock_set_nonblock(fd, 1);
        rc = connect(fd, ai->ai_addr, (socklen_t)ai->ai_addrlen);
        if (rc == 0) {
            break;
        }
        if (isurus_gw_sock_would_block()) {
            if (isurus_gw_sock_wait(fd, POLLOUT, timeout_ms > 0 ? timeout_ms : 1000) == 0) {
                int so_err = 0;
                socklen_t so_len = (socklen_t)sizeof(so_err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len) == 0 &&
                    so_err == 0) {
                    break;
                }
            }
        }
        isurus_gw_close_sock(fd);
        fd = ISURUS_GW_INVALID_SOCK;
    }

    freeaddrinfo(res);
    return fd;
}

static inline int isurus_gw_send_all(isurus_gw_sock_t fd,
                                     const char *buf,
                                     size_t len,
                                     int timeout_ms) {
    size_t sent = 0u;
    while (sent < len) {
#ifdef _WIN32
        int n = send(fd, buf + sent, (int)(len - sent), MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
#endif
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && isurus_gw_sock_would_block()) {
            if (isurus_gw_sock_wait(fd, POLLOUT, timeout_ms > 0 ? timeout_ms : 1000) != 0) {
                return -1;
            }
            continue;
        }
#ifndef _WIN32
        if (n < 0 && errno == EINTR) continue;
#endif
        return -1;
    }
    return 0;
}

static inline int isurus_gw_recv_http_response(isurus_gw_sock_t fd,
                                               char *buf,
                                               size_t cap,
                                               size_t *out_len,
                                               int timeout_ms) {
    size_t total = 0u;
    size_t hdr_len = 0u;
    long content_len = -1;
    int have_hdrs = 0;

    if (!buf || cap < 2u || !out_len) return -1;
    *out_len = 0u;

    while (total < cap - 1u) {
        if (isurus_gw_sock_wait(fd, POLLIN, timeout_ms > 0 ? timeout_ms : 1000) != 0) {
            if (have_hdrs && content_len < 0 && total > hdr_len) break;
            return -1;
        }
        {
#ifdef _WIN32
            int n = recv(fd, buf + total, (int)(cap - 1u - total), 0);
#else
            ssize_t n = recv(fd, buf + total, cap - 1u - total, 0);
#endif
            if (n > 0) {
                total += (size_t)n;
                buf[total] = '\0';
                if (!have_hdrs) {
                    const char *end = strstr(buf, "\r\n\r\n");
                    if (end) {
                        const char *cur = buf;
                        have_hdrs = 1;
                        hdr_len = (size_t)((end + 4) - buf);
                        while (cur < end) {
                            const char *nl = strstr(cur, "\r\n");
                            if (!nl || nl > end) break;
                            if ((size_t)(nl - cur) > 15u &&
                                isurus_gw_ieq_n(cur, "content-length:", 15u)) {
                                const char *v = cur + 15u;
                                while (v < nl && (*v == ' ' || *v == '\t')) v++;
                                content_len = strtol(v, NULL, 10);
                                if (content_len < 0) content_len = 0;
                            }
                            cur = nl + 2;
                        }
                        if (content_len >= 0 && total >= hdr_len + (size_t)content_len) {
                            break;
                        }
                    }
                } else if (content_len >= 0 && total >= hdr_len + (size_t)content_len) {
                    break;
                }
                continue;
            }
            if (n == 0) {
                break;
            }
            if (isurus_gw_sock_would_block()) {
                continue;
            }
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return -1;
        }
    }

    if (!have_hdrs) return -1;
    *out_len = total;
    return 0;
}

/* ---- HTTP response parsing helper ---- */

static inline int isurus_gw_parse_http_response(const char *raw,
                                                size_t raw_len,
                                                isurus_gw_response_t *resp,
                                                int *out_conn_close) {
    const char *line_end;
    const char *sp1;
    const char *sp2;
    const char *hdr_cur;
    const char *hdr_end;
    int status = 0;
    int conn_close = 0;

    if (!raw || raw_len == 0u || !resp) return -1;
    memset(resp, 0, sizeof(*resp));
    resp->rate_limit_remaining = -1;

    line_end = strstr(raw, "\r\n");
    if (!line_end) return -1;
    sp1 = (const char *)memchr(raw, ' ', (size_t)(line_end - raw));
    if (!sp1) return -1;
    status = atoi(sp1 + 1);
    if (status < 100 || status > 599) return -1;
    resp->status = status;

    sp2 = (const char *)memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
    if (sp2 && sp2 + 1 < line_end) {
        size_t rlen = (size_t)(line_end - (sp2 + 1));
        if (rlen >= sizeof(resp->reason)) rlen = sizeof(resp->reason) - 1u;
        memcpy(resp->reason, sp2 + 1, rlen);
        resp->reason[rlen] = '\0';
    } else {
        isurus_gw_copy_str(resp->reason, sizeof(resp->reason), "OK");
    }

    hdr_cur = line_end + 2;
    hdr_end = strstr(hdr_cur, "\r\n\r\n");
    if (!hdr_end) return -1;

    isurus_gw_copy_str(resp->content_type, sizeof(resp->content_type), "application/octet-stream");
    while (hdr_cur < hdr_end) {
        const char *next = strstr(hdr_cur, "\r\n");
        const char *colon;
        if (!next || next > hdr_end) break;
        colon = (const char *)memchr(hdr_cur, ':', (size_t)(next - hdr_cur));
        if (colon) {
            size_t klen = (size_t)(colon - hdr_cur);
            const char *val = colon + 1;
            size_t vlen;
            while (val < next && (*val == ' ' || *val == '\t')) val++;
            vlen = (size_t)(next - val);
            if (klen == 12u && isurus_gw_ieq_n(hdr_cur, "content-type", 12u)) {
                if (vlen >= sizeof(resp->content_type)) vlen = sizeof(resp->content_type) - 1u;
                memcpy(resp->content_type, val, vlen);
                resp->content_type[vlen] = '\0';
            } else if (klen == 11u && isurus_gw_ieq_n(hdr_cur, "traceparent", 11u)) {
                if (vlen >= sizeof(resp->traceparent)) vlen = sizeof(resp->traceparent) - 1u;
                memcpy(resp->traceparent, val, vlen);
                resp->traceparent[vlen] = '\0';
            } else if (klen == 10u && isurus_gw_ieq_n(hdr_cur, "connection", 10u)) {
                if (vlen >= 5u && isurus_gw_ieq_n(val, "close", 5u)) {
                    conn_close = 1;
                }
            }
        }
        hdr_cur = next + 2;
    }

    {
        const char *body = hdr_end + 4;
        size_t blen = (size_t)((raw + raw_len) - body);
        if (blen >= ISURUS_GW_RESP_BODY_CAP) blen = ISURUS_GW_RESP_BODY_CAP - 1u;
        if (blen > 0u) memcpy(resp->body, body, blen);
        resp->body[blen] = '\0';
        resp->body_len = blen;
    }
    if (out_conn_close) *out_conn_close = conn_close;
    return 0;
}

/* ---- Proxy pool lifecycle ---- */

static inline void isurus_gw_proxy_default_cfg(isurus_gw_proxy_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->lb_policy = ISURUS_GW_LB_ROUND_ROBIN;
    cfg->connect_timeout_ms = ISURUS_GW_DEFAULT_CONNECT_TIMEOUT_MS;
    cfg->io_timeout_ms = ISURUS_GW_DEFAULT_IO_TIMEOUT_MS;
    cfg->max_retries = 2;
    cfg->max_idle_conns = (int)ISURUS_GW_CONN_POOL_PER_UPSTREAM;
    cfg->passive_fail_threshold = 1;
    cfg->cb_cfg.failure_threshold = 2u;
    cfg->cb_cfg.failure_rate_threshold = 0.0;
    cfg->cb_cfg.min_requests = 2u;
    cfg->cb_cfg.window_ms = 10000;
    cfg->cb_cfg.cooldown_ms = 5000;
    cfg->cb_cfg.half_open_max_probes = 1u;
    cfg->cb_cfg.half_open_success_threshold = 1u;
}

static inline int isurus_gw_proxy_init(isurus_gw_proxy_pool_t *pool,
                                       const isurus_gw_proxy_cfg_t *cfg) {
    size_t i, j;
    if (!pool) return -1;
    memset(pool, 0, sizeof(*pool));
    if (cfg) {
        pool->cfg = *cfg;
    } else {
        isurus_gw_proxy_default_cfg(&pool->cfg);
    }
    if (pool->cfg.max_idle_conns <= 0 ||
        pool->cfg.max_idle_conns > (int)ISURUS_GW_CONN_POOL_PER_UPSTREAM) {
        pool->cfg.max_idle_conns = (int)ISURUS_GW_CONN_POOL_PER_UPSTREAM;
    }
    if (pool->cfg.passive_fail_threshold <= 0) {
        pool->cfg.passive_fail_threshold = 1;
    }
    for (i = 0u; i < ISURUS_GW_MAX_UPSTREAMS; i++) {
        for (j = 0u; j < ISURUS_GW_CONN_POOL_PER_UPSTREAM; j++) {
            pool->upstreams[i].pool[j].fd = ISURUS_GW_INVALID_SOCK;
        }
    }
    pool->last_upstream_idx = -1;
    return 0;
}

static inline void isurus_gw_proxy_clear_pool_conns(isurus_gw_proxy_pool_t *pool) {
    size_t i, j;
    if (!pool) return;
    for (i = 0u; i < pool->upstream_count; i++) {
        for (j = 0u; j < pool->upstreams[i].pool_cap; j++) {
            if (pool->upstreams[i].pool[j].fd != ISURUS_GW_INVALID_SOCK) {
                isurus_gw_close_sock(pool->upstreams[i].pool[j].fd);
                pool->upstreams[i].pool[j].fd = ISURUS_GW_INVALID_SOCK;
            }
            pool->upstreams[i].pool[j].in_use = 0;
        }
    }
}

static inline void isurus_gw_proxy_destroy(isurus_gw_proxy_pool_t *pool) {
    size_t i;
    if (!pool) return;
    isurus_gw_proxy_clear_pool_conns(pool);
    for (i = 0u; i < pool->upstream_count; i++) {
        if (pool->upstreams[i].cb) {
            isurus_cb_destroy(pool->upstreams[i].cb);
            pool->upstreams[i].cb = NULL;
        }
    }
    pool->upstream_count = 0u;
    pool->last_upstream_idx = -1;
}

static inline int isurus_gw_proxy_add_upstream(isurus_gw_proxy_pool_t *pool,
                                               const char *host,
                                               int port) {
    isurus_gw_upstream_t *u;
    size_t j;
    if (!pool || !host || host[0] == '\0' || port <= 0 || port > 65535) return -1;
    if (pool->upstream_count >= ISURUS_GW_MAX_UPSTREAMS) return -1;

    u = &pool->upstreams[pool->upstream_count];
    memset(u, 0, sizeof(*u));
    isurus_gw_copy_str(u->host, sizeof(u->host), host);
    u->port = port;
    u->healthy = 1;
    u->pool_cap = (size_t)pool->cfg.max_idle_conns;
    for (j = 0u; j < ISURUS_GW_CONN_POOL_PER_UPSTREAM; j++) {
        u->pool[j].fd = ISURUS_GW_INVALID_SOCK;
    }
    u->cb = isurus_cb_create(&pool->cfg.cb_cfg);
    if (!u->cb) return -1;

    pool->upstream_count++;
    return 0;
}

static inline int isurus_gw_proxy_parse_upstreams(isurus_gw_proxy_pool_t *pool,
                                                  const char *csv) {
    const char *p;
    int added = 0;
    if (!pool || !csv) return -1;

    p = csv;
    while (*p != '\0') {
        const char *comma;
        const char *colon;
        char host[128];
        size_t hlen;
        int port;

        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;
        comma = strchr(p, ',');
        if (!comma) comma = p + strlen(p);

        colon = (const char *)memchr(p, ':', (size_t)(comma - p));
        if (!colon || colon == p || colon + 1 >= comma) return -1;

        hlen = (size_t)(colon - p);
        if (hlen >= sizeof(host)) return -1;
        memcpy(host, p, hlen);
        host[hlen] = '\0';
        port = atoi(colon + 1);
        if (port <= 0 || port > 65535) return -1;

        if (isurus_gw_proxy_add_upstream(pool, host, port) != 0) return -1;
        added++;
        p = (*comma == ',') ? (comma + 1) : comma;
    }
    return added > 0 ? added : -1;
}

static inline size_t isurus_gw_proxy_healthy_count(const isurus_gw_proxy_pool_t *pool) {
    size_t i, n = 0u;
    if (!pool) return 0u;
    for (i = 0u; i < pool->upstream_count; i++) {
        if (pool->upstreams[i].healthy) n++;
    }
    return n;
}

/* ---- Connection pool acquire / release ---- */

static inline isurus_gw_sock_t isurus_gw_proxy_acquire_conn(isurus_gw_proxy_pool_t *pool,
                                                            isurus_gw_upstream_t *u,
                                                            int force_fresh,
                                                            int *out_reused) {
    size_t i;
    isurus_gw_sock_t fd;
    if (out_reused) *out_reused = 0;

    if (!force_fresh) {
        for (i = 0u; i < u->pool_cap; i++) {
            if (!u->pool[i].in_use && u->pool[i].fd != ISURUS_GW_INVALID_SOCK) {
                fd = u->pool[i].fd;
                u->pool[i].fd = ISURUS_GW_INVALID_SOCK;
                u->pool[i].in_use = 0;
                pool->total_pool_hits++;
                if (out_reused) *out_reused = 1;
                return fd;
            }
        }
    }

    pool->total_pool_misses++;
    return isurus_gw_tcp_connect(u->host, u->port, pool->cfg.connect_timeout_ms);
}

static inline void isurus_gw_proxy_release_conn(isurus_gw_upstream_t *u,
                                                isurus_gw_sock_t fd,
                                                int keep_alive,
                                                int64_t now_ms) {
    size_t i;
    if (fd == ISURUS_GW_INVALID_SOCK) return;
    if (keep_alive) {
        for (i = 0u; i < u->pool_cap; i++) {
            if (!u->pool[i].in_use && u->pool[i].fd == ISURUS_GW_INVALID_SOCK) {
                u->pool[i].fd = fd;
                u->pool[i].in_use = 0;
                u->pool[i].last_used_ms = now_ms;
                return;
            }
        }
    }
    isurus_gw_close_sock(fd);
}

/* ---- Load balancer & circuit-breaker selection ---- */

static inline int isurus_gw_proxy_pick_upstream(isurus_gw_proxy_pool_t *pool,
                                                const unsigned char *tried,
                                                int64_t now_ms) {
    size_t i;
    if (!pool || pool->upstream_count == 0u) return -1;

    if (pool->cfg.lb_policy == ISURUS_GW_LB_LEAST_ERRORS) {
        int best = -1;
        uint64_t best_err = 0u;
        for (i = 0u; i < pool->upstream_count; i++) {
            isurus_gw_upstream_t *u = &pool->upstreams[i];
            if (tried && tried[i]) continue;
            if (!u->healthy) continue;
            if (u->cb && !isurus_cb_allow(u->cb, now_ms)) continue;
            if (best < 0 || u->total_errors < best_err) {
                best = (int)i;
                best_err = u->total_errors;
            }
        }
        return best;
    }

    for (i = 0u; i < pool->upstream_count; i++) {
        size_t idx = (pool->rr_cursor + i) % pool->upstream_count;
        isurus_gw_upstream_t *u = &pool->upstreams[idx];
        if (tried && tried[idx]) continue;
        if (!u->healthy) continue;
        if (u->cb && !isurus_cb_allow(u->cb, now_ms)) continue;
        pool->rr_cursor = (idx + 1u) % pool->upstream_count;
        return (int)idx;
    }

    /* Fallback pass: allow HALF_OPEN recovery probes even if passive healthy==0 */
    for (i = 0u; i < pool->upstream_count; i++) {
        size_t idx = (pool->rr_cursor + i) % pool->upstream_count;
        isurus_gw_upstream_t *u = &pool->upstreams[idx];
        if (tried && tried[idx]) continue;
        if (u->cb && isurus_cb_state(u->cb, now_ms) == ISURUS_CB_HALF_OPEN &&
            isurus_cb_allow(u->cb, now_ms)) {
            pool->rr_cursor = (idx + 1u) % pool->upstream_count;
            return (int)idx;
        }
    }
    return -1;
}

/* ---- Active /healthz probe ---- */

static inline int isurus_gw_proxy_health_check_one(isurus_gw_proxy_pool_t *pool,
                                                   size_t idx,
                                                   int64_t now_ms) {
    isurus_gw_upstream_t *u;
    isurus_gw_sock_t fd;
    char req_buf[256];
    char resp_buf[4096];
    size_t rlen = 0u;
    int n;
    isurus_gw_response_t resp;
    int conn_close = 1;

    if (!pool || idx >= pool->upstream_count) return 0;
    u = &pool->upstreams[idx];
    if (now_ms <= 0) now_ms = isurus_rlcb_now_ms();

    fd = isurus_gw_tcp_connect(u->host, u->port, pool->cfg.connect_timeout_ms);
    if (fd == ISURUS_GW_INVALID_SOCK) {
        u->active_health_fail++;
        u->healthy = 0;
        if (u->cb) isurus_cb_record_failure(u->cb, now_ms);
        return 0;
    }

    n = snprintf(req_buf, sizeof(req_buf),
                 "GET /healthz HTTP/1.1\r\n"
                 "Host: %s:%d\r\n"
                 "Connection: close\r\n\r\n",
                 u->host, u->port);
    if (n <= 0 || (size_t)n >= sizeof(req_buf) ||
        isurus_gw_send_all(fd, req_buf, (size_t)n, pool->cfg.io_timeout_ms) != 0 ||
        isurus_gw_recv_http_response(fd, resp_buf, sizeof(resp_buf), &rlen,
                                     pool->cfg.io_timeout_ms) != 0 ||
        isurus_gw_parse_http_response(resp_buf, rlen, &resp, &conn_close) != 0) {
        isurus_gw_close_sock(fd);
        u->active_health_fail++;
        u->healthy = 0;
        if (u->cb) isurus_cb_record_failure(u->cb, now_ms);
        return 0;
    }
    isurus_gw_close_sock(fd);

    if (resp.status >= 200 && resp.status < 300) {
        u->active_health_ok++;
        u->consecutive_errors = 0u;
        u->healthy = 1;
        if (u->cb) isurus_cb_record_success(u->cb, now_ms);
        return 1;
    }
    u->active_health_fail++;
    u->healthy = 0;
    if (u->cb) isurus_cb_record_failure(u->cb, now_ms);
    return 0;
}

static inline size_t isurus_gw_proxy_health_check_all(isurus_gw_proxy_pool_t *pool,
                                                      int64_t now_ms) {
    size_t i, ok = 0u;
    if (!pool) return 0u;
    for (i = 0u; i < pool->upstream_count; i++) {
        if (isurus_gw_proxy_health_check_one(pool, i, now_ms)) ok++;
    }
    return ok;
}

/* ---- Core reverse-proxy forwarder ---- */

static inline int isurus_gw_proxy_build_request(const isurus_gw_upstream_t *u,
                                                const isurus_gw_request_t *req,
                                                const char *traceparent,
                                                char *out,
                                                size_t out_cap,
                                                size_t *out_len) {
    int n;
    size_t hdr_len;
    const char *method = req->method[0] ? req->method : "GET";
    const char *path = req->path[0] ? req->path : "/";
    const char *xff = req->client_ip[0] ? req->client_ip : "127.0.0.1";
    const char *ctype = req->content_type[0] ? req->content_type : "application/json";

    if (req->authorization[0] != '\0') {
        n = snprintf(out, out_cap,
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "Connection: keep-alive\r\n"
                     "X-Forwarded-For: %s\r\n"
                     "Traceparent: %s\r\n"
                     "Authorization: %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %lu\r\n\r\n",
                     method, path, u->host, u->port, xff, traceparent,
                     req->authorization, ctype, (unsigned long)req->body_len);
    } else {
        n = snprintf(out, out_cap,
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "Connection: keep-alive\r\n"
                     "X-Forwarded-For: %s\r\n"
                     "Traceparent: %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %lu\r\n\r\n",
                     method, path, u->host, u->port, xff, traceparent,
                     ctype, (unsigned long)req->body_len);
    }
    if (n <= 0 || (size_t)n >= out_cap) return -1;
    hdr_len = (size_t)n;
    if (hdr_len + req->body_len >= out_cap) return -1;
    if (req->body && req->body_len > 0u) {
        memcpy(out + hdr_len, req->body, req->body_len);
    }
    out[hdr_len + req->body_len] = '\0';
    if (out_len) *out_len = hdr_len + req->body_len;
    return 0;
}

static inline int isurus_gw_proxy_forward(isurus_gw_proxy_pool_t *pool,
                                          const isurus_gw_request_t *req,
                                          isurus_gw_response_t *resp) {
    unsigned char tried[ISURUS_GW_MAX_UPSTREAMS];
    char req_buf[ISURUS_GW_PROXY_IO_BUF];
    char resp_buf[ISURUS_GW_PROXY_IO_BUF];
    char traceparent[ISURUS_TRACEPARENT_BUF_LEN];
    isurus_trace_ctx_t trace;
    int64_t now_ms;
    int max_attempts;
    int attempt;

    if (!pool || !req || !resp) return -1;
    memset(tried, 0, sizeof(tried));
    memset(resp, 0, sizeof(*resp));
    resp->rate_limit_remaining = -1;

    now_ms = (req->now_ms > 0) ? req->now_ms : isurus_rlcb_now_ms();
    if (req->traceparent[0] != '\0' && isurus_trace_parse(req->traceparent, &trace) == ISURUS_LOG_OK) {
        isurus_gw_copy_str(traceparent, sizeof(traceparent), req->traceparent);
    } else {
        (void)isurus_trace_new(&trace, 0x01u);
        (void)isurus_trace_format(&trace, traceparent);
    }

    if (pool->upstream_count == 0u) {
        isurus_gw_set_problem(resp, 503, "Service Unavailable",
                              "https://isurus.local/problems/no-upstreams",
                              "Service Unavailable",
                              "No upstreams configured",
                              req->path, NULL);
        isurus_gw_copy_str(resp->traceparent, sizeof(resp->traceparent), traceparent);
        return -1;
    }

    max_attempts = pool->cfg.max_retries + 1;
    if (max_attempts > (int)pool->upstream_count) {
        max_attempts = (int)pool->upstream_count;
    }

    for (attempt = 0; attempt < max_attempts; attempt++) {
        int idx = isurus_gw_proxy_pick_upstream(pool, tried, now_ms);
        isurus_gw_upstream_t *u;
        size_t req_len = 0u;
        size_t resp_len = 0u;
        int reused = 0;
        int fresh_retry;
        int ok = 0;
        int conn_close = 0;

        if (idx < 0) break;
        tried[idx] = 1u;
        u = &pool->upstreams[idx];
        u->total_requests++;

        if (attempt > 0) {
            pool->total_retries++;
            pool->total_failovers++;
        }

        if (isurus_gw_proxy_build_request(u, req, traceparent, req_buf, sizeof(req_buf), &req_len) != 0) {
            isurus_gw_set_problem(resp, 413, "Payload Too Large",
                                  "https://isurus.local/problems/payload-too-large",
                                  "Payload Too Large",
                                  "Proxied request exceeds buffer capacity",
                                  req->path, NULL);
            isurus_gw_copy_str(resp->traceparent, sizeof(resp->traceparent), traceparent);
            return -1;
        }

        /* Try pooled connection once; if stale, retry once on a fresh socket */
        for (fresh_retry = 0; fresh_retry < 2; fresh_retry++) {
            isurus_gw_sock_t fd = isurus_gw_proxy_acquire_conn(pool, u, fresh_retry, &reused);
            if (fd == ISURUS_GW_INVALID_SOCK) {
                ok = 0;
                break;
            }
            if (isurus_gw_send_all(fd, req_buf, req_len, pool->cfg.io_timeout_ms) == 0 &&
                isurus_gw_recv_http_response(fd, resp_buf, sizeof(resp_buf), &resp_len,
                                             pool->cfg.io_timeout_ms) == 0 &&
                isurus_gw_parse_http_response(resp_buf, resp_len, resp, &conn_close) == 0) {
                isurus_gw_proxy_release_conn(u, fd, !conn_close, now_ms);
                ok = 1;
                break;
            }
            isurus_gw_close_sock(fd);
            if (!reused) {
                ok = 0;
                break;
            }
        }

        if (ok) {
            if (resp->traceparent[0] == '\0') {
                isurus_gw_copy_str(resp->traceparent, sizeof(resp->traceparent), traceparent);
            }
            if (resp->status >= 500) {
                u->total_errors++;
                u->consecutive_errors++;
                if (u->cb) isurus_cb_record_failure(u->cb, now_ms);
                if (u->consecutive_errors >= (uint64_t)pool->cfg.passive_fail_threshold) {
                    u->healthy = 0;
                }
                continue;
            }
            u->consecutive_errors = 0u;
            u->healthy = 1;
            if (u->cb) isurus_cb_record_success(u->cb, now_ms);
            pool->total_proxied++;
            pool->last_upstream_idx = idx;
            return 0;
        }

        u->total_errors++;
        u->consecutive_errors++;
        if (u->cb) isurus_cb_record_failure(u->cb, now_ms);
        if (u->consecutive_errors >= (uint64_t)pool->cfg.passive_fail_threshold) {
            u->healthy = 0;
        }
    }

    isurus_gw_set_problem(resp, 502, "Bad Gateway",
                          "https://isurus.local/problems/bad-gateway",
                          "Bad Gateway",
                          "All upstream servers failed or circuit breakers are open",
                          req->path, NULL);
    isurus_gw_copy_str(resp->traceparent, sizeof(resp->traceparent), traceparent);
    return -1;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_GATEWAY_PROXY_POOL_H */
