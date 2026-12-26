/*
 * Isurus API Gateway & Edge Proxy - CLI / HTTP Server
 *
 * Flags:
 *   --port <N>               Listen on 127.0.0.1:<N> (default: $ISURUS_GW_PORT or 8080)
 *   --upstream <h:p,h:p,...> Enable reverse proxy forwarding to upstream pool
 *   --tls-cert <pem>         Optional TLS certificate PEM file (validated at startup)
 *   --tls-key <pem>          Optional TLS private key PEM file (validated at startup)
 *   --openapi                Print OpenAPI 3.1.0 JSON specification and exit 0
 *   --self-test              Exercise full HTTP pipeline in-process and exit 0
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int gw_sock_t;
#define GW_INVALID_SOCK (-1)
#define gw_close_sock(s) close(s)
#else
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET gw_sock_t;
#define GW_INVALID_SOCK INVALID_SOCKET
#define gw_close_sock(s) closesocket(s)
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proxy_pool.h"
#include "ws_sse_ext.h"

#define GW_MAX_CLIENTS 64u
#define GW_CLIENT_BUF_CAP 16384u

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload_count = 0;

#ifndef _WIN32
static void gw_sig_handler(int sig) {
    (void)sig;
    g_stop = 1;
}

static void gw_hup_handler(int sig) {
    (void)sig;
    g_reload_count++;
}
#endif

typedef struct {
    gw_sock_t       fd;
    char            in_buf[GW_CLIENT_BUF_CAP];
    size_t          in_len;
    char            client_ip[64];
    int             is_ws;
    isurus_wsf_conn ws_conn;
} gw_client_slot_t;

static int gw_expect(int cond, const char *label) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", label);
        return 1;
    }
    printf("[PASS] %s\n", label);
    return 0;
}

static int run_self_test(void) {
    isurus_gw_state_t gw;
    isurus_gw_request_t req;
    isurus_gw_response_t resp;
    char tok_hs[1024];
    char tok_ed[1024];
    char auth_hs[1100];
    char auth_ed[1100];
    int64_t now_ms = 1766700000LL * 1000LL;
    int fails = 0;

    if (isurus_gw_init(&gw, 1.0, 2.0, 0) != 0) {
        fprintf(stderr, "[FAIL] isurus_gw_init\n");
        return 1;
    }

    if (isurus_gw_mint_hs256_token(&gw, "alice", now_ms / 1000, 300, tok_hs, sizeof(tok_hs)) != ISURUS_JWT_OK) {
        fprintf(stderr, "[FAIL] mint HS256 token\n");
        isurus_gw_destroy(&gw);
        return 1;
    }
    if (isurus_gw_mint_ed25519_token(&gw, "bob", now_ms / 1000, 300, tok_ed, sizeof(tok_ed)) != ISURUS_JWT_OK) {
        fprintf(stderr, "[FAIL] mint Ed25519 token\n");
        isurus_gw_destroy(&gw);
        return 1;
    }
    snprintf(auth_hs, sizeof(auth_hs), "Bearer %s", tok_hs);
    snprintf(auth_ed, sizeof(auth_ed), "Bearer %s", tok_ed);

    /* 1. GET /healthz */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/healthz");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 200 && strstr(resp.body, "\"ok\"") != NULL, "GET /healthz -> 200");

    /* 2. GET /readyz */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/readyz");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 200 && strstr(resp.body, "\"ready\"") != NULL, "GET /readyz -> 200");

    /* 3. Unauthenticated GET /v1/orders/ord-100 -> 401 RFC 9457 */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-100");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 401 &&
                       strcmp(resp.content_type, "application/problem+json") == 0,
                       "unauthenticated GET /v1/orders/ord-100 -> 401 problem+json");

    /* 4. Cross-tenant GET /v1/orders/ord-200 by tenant-a -> 403 RFC 9457 */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-200");
    isurus_gw_copy_str(req.authorization, sizeof(req.authorization), auth_hs);
    isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-a");
    isurus_gw_copy_str(req.role, sizeof(req.role), "reader");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 403 &&
                       strcmp(resp.content_type, "application/problem+json") == 0,
                       "cross-tenant GET /v1/orders/ord-200 -> 403 problem+json");

    /* 5. Invalid schema POST /v1/orders -> 400 RFC 9457 */
    {
        const char *bad_json = "{\"id\":\"ord-bad\",\"amount_cents\":-5,\"currency\":\"US\"}";
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "POST");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders");
        isurus_gw_copy_str(req.authorization, sizeof(req.authorization), auth_hs);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-a");
        isurus_gw_copy_str(req.role, sizeof(req.role), "writer");
        req.body = bad_json;
        req.body_len = strlen(bad_json);
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        fails += gw_expect(resp.status == 400 &&
                           strcmp(resp.content_type, "application/problem+json") == 0 &&
                           strstr(resp.body, "\"errors\"") != NULL,
                           "invalid schema POST /v1/orders -> 400 problem+json with errors");
    }

    /* 6. Rate limit 429 on 3rd tenant-a request within burst=2 */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-100");
    isurus_gw_copy_str(req.authorization, sizeof(req.authorization), auth_hs);
    isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-a");
    isurus_gw_copy_str(req.role, sizeof(req.role), "reader");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 429 && resp.retry_after_sec >= 1 &&
                       strcmp(resp.content_type, "application/problem+json") == 0,
                       "rate-limit exceeded -> 429 problem+json with Retry-After");

    /* 7. Valid 200 GET /v1/orders/ord-200 with Ed25519 JWT for tenant-b */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-200");
    isurus_gw_copy_str(req.authorization, sizeof(req.authorization), auth_ed);
    isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-b");
    isurus_gw_copy_str(req.role, sizeof(req.role), "reader");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 200 && strstr(resp.body, "\"ord-200\"") != NULL,
                       "valid Ed25519 GET /v1/orders/ord-200 -> 200");

    /* 8. Valid 200 POST /v1/orders for tenant-b */
    {
        const char *good_json = "{\"id\":\"ord-201\",\"item\":\"edge-sensor\",\"amount_cents\":15000,\"currency\":\"USD\"}";
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "POST");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders");
        isurus_gw_copy_str(req.authorization, sizeof(req.authorization), auth_ed);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-b");
        isurus_gw_copy_str(req.role, sizeof(req.role), "writer");
        req.body = good_json;
        req.body_len = strlen(good_json);
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        fails += gw_expect(resp.status == 200 && strstr(resp.body, "\"ord-201\"") != NULL,
                           "valid schema POST /v1/orders -> 200");
    }

    /* 9. GET /metrics */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/metrics");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 200 &&
                       strstr(resp.body, "gateway_requests_total") != NULL &&
                       strstr(resp.body, "gateway_errors_total") != NULL,
                       "GET /metrics -> Prometheus exposition");

    /* 10. GET /openapi.json */
    memset(&req, 0, sizeof(req));
    isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
    isurus_gw_copy_str(req.path, sizeof(req.path), "/openapi.json");
    req.now_ms = now_ms;
    isurus_gw_handle_request(&gw, &req, &resp);
    fails += gw_expect(resp.status == 200 &&
                       strstr(resp.body, "\"openapi\":\"3.1.0\"") != NULL &&
                       strstr(resp.body, "/v1/orders") != NULL,
                       "GET /openapi.json -> OpenAPI 3.1.0");

    /* 11. Verify PII/Bearer redaction in structured JSON log ring */
    {
        char log_line[1024];
        size_t log_len = 0u;
        int saw_redacted = 0;
        int saw_raw_tok = 0;
        while (isurus_log_ring_pop(&gw.logger, log_line, sizeof(log_line), &log_len) == ISURUS_LOG_OK) {
            if (strstr(log_line, "[REDACTED]") != NULL) saw_redacted = 1;
            if (strstr(log_line, tok_hs) != NULL || strstr(log_line, tok_ed) != NULL) saw_raw_tok = 1;
        }
        fails += gw_expect(saw_redacted && !saw_raw_tok,
                           "structured JSON access logs redact Authorization/JWT tokens");
    }

    isurus_gw_destroy(&gw);
    if (fails != 0) {
        fprintf(stderr, "isurus-gateway self-test FAILED (%d checks)\n", fails);
        return 1;
    }
    printf("isurus-gateway self-test PASSED (11/11 checks)\n");
    return 0;
}

static int gw_is_local_route(const char *path) {
    if (!path) return 0;
    return (strcmp(path, "/healthz") == 0 ||
            strcmp(path, "/readyz") == 0 ||
            strcmp(path, "/metrics") == 0 ||
            strcmp(path, "/openapi.json") == 0 ||
            strcmp(path, "/ws") == 0 ||
            strcmp(path, "/v1/events") == 0 ||
            strncmp(path, "/v1/orders", 10u) == 0);
}

static void gw_close_client_slot(gw_client_slot_t *slot) {
    if (slot->is_ws) {
        isurus_wsf_conn_free(&slot->ws_conn);
        slot->is_ws = 0;
    }
    if (slot->fd != GW_INVALID_SOCK) {
        gw_close_sock(slot->fd);
        slot->fd = GW_INVALID_SOCK;
    }
    slot->in_len = 0u;
}

/* Returns 1 if connection should remain open (upgraded WebSocket), 0 to close */
static int gw_process_client_request(isurus_gw_state_t *gw,
                                     isurus_gw_proxy_pool_t *proxy,
                                     isurus_gw_sse_hub_t *sse_hub,
                                     gw_client_slot_t *slot) {
    char resp_buf[ISURUS_GW_RESP_BODY_CAP + 1024u];
    isurus_gw_request_t req;
    isurus_gw_response_t resp;
    size_t rlen;

    if (isurus_gw_ws_is_upgrade_request(slot->in_buf, slot->in_len)) {
        size_t ws_len = 0u;
        if (isurus_gw_ws_build_upgrade_response(slot->in_buf, slot->in_len,
                                                resp_buf, sizeof(resp_buf),
                                                &ws_len) == ISURUS_WSF_OK) {
            (void)isurus_gw_send_all(slot->fd, resp_buf, ws_len, 2000);
            isurus_wsf_conn_init(&slot->ws_conn, ISURUS_WSF_ROLE_SERVER, ISURUS_GW_WS_MAX_FRAME);
            slot->is_ws = 1;
            slot->in_len = 0u;
            return 1;
        }
    }

    if (sse_hub && sse_hub->initialized &&
        isurus_gw_sse_is_events_request(slot->in_buf, slot->in_len)) {
        size_t sse_len = 0u;
        if (isurus_gw_sse_handle_raw_request(sse_hub, slot->in_buf, slot->in_len,
                                             3000, resp_buf, sizeof(resp_buf),
                                             &sse_len) == ISURUS_SSE_OK) {
            (void)isurus_gw_send_all(slot->fd, resp_buf, sse_len, 2000);
            return 0;
        }
    }

    if (isurus_gw_parse_http_request(slot->in_buf, slot->in_len, &req) == 0) {
        if (slot->client_ip[0] != '\0') {
            isurus_gw_copy_str(req.client_ip, sizeof(req.client_ip), slot->client_ip);
        }
        if (proxy && proxy->upstream_count > 0u && !gw_is_local_route(req.path)) {
            (void)isurus_gw_proxy_forward(proxy, &req, &resp);
        } else {
            isurus_gw_handle_request(gw, &req, &resp);
        }
    } else {
        memset(&resp, 0, sizeof(resp));
        isurus_gw_set_problem(&resp, 400, "Bad Request",
                              "https://isurus.local/problems/bad-http",
                              "Bad Request", "Malformed HTTP/1.1 request", "/", NULL);
    }
    rlen = isurus_gw_format_http_response(&resp, resp_buf, sizeof(resp_buf));
    if (rlen > 0u) {
        (void)isurus_gw_send_all(slot->fd, resp_buf, rlen, 2000);
    }
    return 0;
}

static int run_server(int port,
                      const char *upstream_csv,
                      const isurus_gw_tls_config_t *tls_cfg) {
    isurus_gw_state_t gw;
    isurus_gw_proxy_pool_t proxy;
    isurus_gw_sse_hub_t sse_hub;
    gw_sock_t lfd = GW_INVALID_SOCK;
    struct sockaddr_in addr;
    gw_client_slot_t clients[GW_MAX_CLIENTS];
    struct pollfd pfds[GW_MAX_CLIENTS + 1u];
    int opt = 1;
    size_t i;
    sig_atomic_t last_reload = 0;

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#else
    signal(SIGINT, gw_sig_handler);
    signal(SIGTERM, gw_sig_handler);
    signal(SIGHUP, gw_hup_handler);
    signal(SIGPIPE, SIG_IGN);
#endif

    if (isurus_gw_init(&gw, 20.0, 40.0, 1) != 0) {
        fprintf(stderr, "failed to initialize gateway\n");
        return 1;
    }
    if (port > 0) gw.port = port;

    if (isurus_gw_sse_hub_init(&sse_hub, ISURUS_GW_SSE_HISTORY_CAP, ISURUS_GW_SSE_SUB_QUEUE_CAP) != ISURUS_SSE_OK) {
        fprintf(stderr, "failed to initialize SSE event hub\n");
        isurus_gw_destroy(&gw);
        return 1;
    }
    {
        const char *boot_payload = "{\"status\":\"started\"}";
        (void)isurus_gw_sse_hub_publish(&sse_hub, "1", "gateway",
                                        boot_payload, strlen(boot_payload),
                                        NULL, 0u);
    }

    if (isurus_gw_proxy_init(&proxy, NULL) != 0) {
        fprintf(stderr, "failed to initialize proxy pool\n");
        isurus_gw_sse_hub_destroy(&sse_hub);
        isurus_gw_destroy(&gw);
        return 1;
    }
    if (upstream_csv && upstream_csv[0] != '\0') {
        int added = isurus_gw_proxy_parse_upstreams(&proxy, upstream_csv);
        if (added <= 0) {
            fprintf(stderr, "invalid --upstream list: %s\n", upstream_csv);
            isurus_gw_proxy_destroy(&proxy);
            isurus_gw_sse_hub_destroy(&sse_hub);
            isurus_gw_destroy(&gw);
            return 2;
        }
        printf("isurus-gateway configured %d upstream(s): %s\n", added, upstream_csv);
    }

    if (tls_cfg && tls_cfg->enabled) {
        printf("isurus-gateway TLS PEM config validated (cert=%s key=%s; plaintext listener until TLS termination layer attached)\n",
               tls_cfg->cert_path, tls_cfg->key_path);
    }

    for (i = 0u; i < GW_MAX_CLIENTS; i++) {
        clients[i].fd = GW_INVALID_SOCK;
        clients[i].in_len = 0u;
        clients[i].client_ip[0] = '\0';
        clients[i].is_ws = 0;
    }

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == GW_INVALID_SOCK) {
        fprintf(stderr, "socket() failed\n");
        isurus_gw_proxy_destroy(&proxy);
        isurus_gw_sse_hub_destroy(&sse_hub);
        isurus_gw_destroy(&gw);
        return 1;
    }
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    (void)isurus_gw_sock_set_nonblock(lfd, 1);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)gw.port);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 64) != 0) {
        fprintf(stderr, "bind/listen on 127.0.0.1:%d failed\n", gw.port);
        gw_close_sock(lfd);
        isurus_gw_proxy_destroy(&proxy);
        isurus_gw_sse_hub_destroy(&sse_hub);
        isurus_gw_destroy(&gw);
        return 1;
    }

    printf("isurus-gateway listening on http://127.0.0.1:%d (non-blocking poll)\n", gw.port);
    fflush(stdout);

    while (!g_stop) {
        int nfds = 0;
        int rc;

        if (g_reload_count != last_reload) {
            last_reload = g_reload_count;
            fprintf(stderr, "isurus-gateway received SIGHUP (reload #%ld), refreshing pool\n",
                    (long)last_reload);
            isurus_gw_proxy_clear_pool_conns(&proxy);
            for (i = 0u; i < proxy.upstream_count; i++) {
                proxy.upstreams[i].healthy = 1;
                proxy.upstreams[i].consecutive_errors = 0u;
                if (proxy.upstreams[i].cb) isurus_cb_reset(proxy.upstreams[i].cb);
            }
        }

        pfds[nfds].fd = lfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        for (i = 0u; i < GW_MAX_CLIENTS; i++) {
            if (clients[i].fd != GW_INVALID_SOCK) {
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

#ifdef _WIN32
        rc = WSAPoll(pfds, (ULONG)nfds, 250);
#else
        rc = poll(pfds, (nfds_t)nfds, 250);
#endif
        if (rc < 0) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            break;
        }
        if (rc == 0) continue;

        /* Accept new connections */
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                struct sockaddr_in caddr;
                socklen_t clen = (socklen_t)sizeof(caddr);
                gw_sock_t cfd = accept(lfd, (struct sockaddr *)&caddr, &clen);
                int placed = 0;
                if (cfd == GW_INVALID_SOCK) break;
                (void)isurus_gw_sock_set_nonblock(cfd, 1);
                for (i = 0u; i < GW_MAX_CLIENTS; i++) {
                    if (clients[i].fd == GW_INVALID_SOCK) {
                        clients[i].fd = cfd;
                        clients[i].in_len = 0u;
                        isurus_gw_copy_str(clients[i].client_ip, sizeof(clients[i].client_ip),
                                           inet_ntoa(caddr.sin_addr));
                        placed = 1;
                        break;
                    }
                }
                if (!placed) {
                    gw_close_sock(cfd);
                }
            }
        }

        /* Service ready clients */
        for (i = 0u; i < GW_MAX_CLIENTS; i++) {
            int p_idx;
            short revents = 0;
            if (clients[i].fd == GW_INVALID_SOCK) continue;
            for (p_idx = 1; p_idx < nfds; p_idx++) {
                if (pfds[p_idx].fd == clients[i].fd) {
                    revents = pfds[p_idx].revents;
                    break;
                }
            }
            if (!(revents & (POLLIN | POLLERR | POLLHUP))) continue;

            if (clients[i].in_len < GW_CLIENT_BUF_CAP - 1u) {
                int nread = (int)recv(clients[i].fd,
                                      clients[i].in_buf + clients[i].in_len,
                                      GW_CLIENT_BUF_CAP - 1u - clients[i].in_len, 0);
                if (nread > 0) {
                    clients[i].in_len += (size_t)nread;
                    if (clients[i].is_ws) {
                        uint8_t ws_out[GW_CLIENT_BUF_CAP];
                        size_t ws_out_len = 0u;
                        size_t consumed = 0u;
                        isurus_wsf_event_type ev_type = ISURUS_WSF_EVENT_NONE;
                        int wrc = isurus_gw_ws_echo_frame(&clients[i].ws_conn,
                                                          (const uint8_t *)clients[i].in_buf,
                                                          clients[i].in_len,
                                                          ws_out, sizeof(ws_out),
                                                          &ws_out_len, &consumed, &ev_type);
                        if (wrc == ISURUS_WSF_OK) {
                            if (ws_out_len > 0u) {
                                (void)isurus_gw_send_all(clients[i].fd, (const char *)ws_out,
                                                         ws_out_len, 2000);
                            }
                            if (consumed > 0u && consumed < clients[i].in_len) {
                                memmove(clients[i].in_buf, clients[i].in_buf + consumed,
                                        clients[i].in_len - consumed);
                                clients[i].in_len -= consumed;
                            } else if (consumed >= clients[i].in_len) {
                                clients[i].in_len = 0u;
                            }
                            if (ev_type == ISURUS_WSF_EVENT_CLOSE) {
                                gw_close_client_slot(&clients[i]);
                            }
                        } else if (wrc != ISURUS_WSF_ERR_INCOMPLETE) {
                            gw_close_client_slot(&clients[i]);
                        }
                    } else {
                        clients[i].in_buf[clients[i].in_len] = '\0';
                        if (strstr(clients[i].in_buf, "\r\n\r\n") != NULL) {
                            if (!gw_process_client_request(&gw, &proxy, &sse_hub, &clients[i])) {
                                gw_close_client_slot(&clients[i]);
                            }
                        }
                    }
                } else if (nread == 0 || !isurus_gw_sock_would_block()) {
                    gw_close_client_slot(&clients[i]);
                }
            } else {
                gw_close_client_slot(&clients[i]);
            }
        }
    }

    for (i = 0u; i < GW_MAX_CLIENTS; i++) {
        gw_close_client_slot(&clients[i]);
    }
    gw_close_sock(lfd);
    isurus_gw_proxy_destroy(&proxy);
    isurus_gw_sse_hub_destroy(&sse_hub);
    isurus_gw_destroy(&gw);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

int main(int argc, char **argv) {
    int i;
    int port = 0;
    const char *upstream_csv = NULL;
    const char *tls_cert = NULL;
    const char *tls_key = NULL;
    isurus_gw_tls_config_t tls_cfg;
    char tls_err[256];

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--openapi") == 0) {
            puts(isurus_gw_openapi_spec());
            return 0;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--upstream") == 0 && i + 1 < argc) {
            upstream_csv = argv[++i];
        } else if (strcmp(argv[i], "--tls-cert") == 0 && i + 1 < argc) {
            tls_cert = argv[++i];
        } else if (strcmp(argv[i], "--tls-key") == 0 && i + 1 < argc) {
            tls_key = argv[++i];
        } else {
            fprintf(stderr,
                    "Usage: %s [--port <N>] [--upstream <host:port,...>] [--tls-cert <pem> --tls-key <pem>] [--self-test] [--openapi]\n",
                    argv[0]);
            return 2;
        }
    }

    if (isurus_gw_tls_config_validate(&tls_cfg, tls_cert, tls_key,
                                      tls_err, sizeof(tls_err)) != 0) {
        fprintf(stderr, "invalid TLS configuration: %s\n", tls_err);
        return 2;
    }
    return run_server(port, upstream_csv, &tls_cfg);
}
