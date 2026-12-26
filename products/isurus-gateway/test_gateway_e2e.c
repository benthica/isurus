/*
 * End-to-End Tests for Isurus API Gateway & Edge Proxy (products/isurus-gateway)
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proxy_pool.h"
#include "ws_sse_ext.h"

static int g_failures = 0;

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", msg);
        g_failures++;
    } else {
        printf("[PASS] %s\n", msg);
    }
}

#ifndef _WIN32
typedef struct {
    int            listen_fd;
    int            port;
    const char    *name;
    volatile int   stop;
    int            reqs_served;
    pthread_t      thread;
} mock_upstream_t;

static void mock_extract_header(const char *raw, const char *hdr_name, char *out, size_t cap) {
    size_t nlen = strlen(hdr_name);
    const char *cur = strstr(raw, "\r\n");
    const char *end = strstr(raw, "\r\n\r\n");
    out[0] = '\0';
    if (!cur || !end) return;
    cur += 2;
    while (cur < end) {
        const char *nl = strstr(cur, "\r\n");
        const char *colon;
        if (!nl || nl > end) break;
        colon = (const char *)memchr(cur, ':', (size_t)(nl - cur));
        if (colon && (size_t)(colon - cur) == nlen && isurus_gw_ieq_n(cur, hdr_name, nlen)) {
            const char *v = colon + 1;
            size_t vlen;
            while (v < nl && (*v == ' ' || *v == '\t')) v++;
            vlen = (size_t)(nl - v);
            if (vlen >= cap) vlen = cap - 1u;
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return;
        }
        cur = nl + 2;
    }
}

static void *mock_upstream_loop(void *arg) {
    mock_upstream_t *u = (mock_upstream_t *)arg;
    int cfds[16];
    int i;
    for (i = 0; i < 16; i++) cfds[i] = -1;

    while (!u->stop) {
        struct pollfd pfds[17];
        int nfds = 0;
        int map[17];
        int rc;

        pfds[nfds].fd = u->listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        map[nfds] = -1;
        nfds++;

        for (i = 0; i < 16; i++) {
            if (cfds[i] >= 0) {
                pfds[nfds].fd = cfds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map[nfds] = i;
                nfds++;
            }
        }

        rc = poll(pfds, (nfds_t)nfds, 50);
        if (rc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            int cfd = accept(u->listen_fd, NULL, NULL);
            if (cfd >= 0) {
                int placed = 0;
                for (i = 0; i < 16; i++) {
                    if (cfds[i] < 0) {
                        cfds[i] = cfd;
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }

        for (i = 1; i < nfds; i++) {
            int slot = map[i];
            char req_buf[4096];
            char resp_buf[4096];
            char body[512];
            char xff[128];
            char tp[128];
            ssize_t n;
            int rlen;
            int blen;
            int is_close = 0;

            if (!(pfds[i].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            n = recv(cfds[slot], req_buf, sizeof(req_buf) - 1u, 0);
            if (n <= 0) {
                close(cfds[slot]);
                cfds[slot] = -1;
                continue;
            }
            req_buf[n] = '\0';

            if (strstr(req_buf, "Connection: close") != NULL ||
                strstr(req_buf, "connection: close") != NULL) {
                is_close = 1;
            }
            mock_extract_header(req_buf, "x-forwarded-for", xff, sizeof(xff));
            mock_extract_header(req_buf, "traceparent", tp, sizeof(tp));

            if (strncmp(req_buf, "GET /healthz ", 13u) == 0) {
                blen = snprintf(body, sizeof(body), "{\"status\":\"ok\",\"upstream\":\"%s\"}", u->name);
            } else {
                u->reqs_served++;
                blen = snprintf(body, sizeof(body),
                                "{\"upstream\":\"%s\",\"xff\":\"%s\",\"traceparent\":\"%s\"}",
                                u->name, xff, tp);
            }
            rlen = snprintf(resp_buf, sizeof(resp_buf),
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            "Content-Length: %d\r\n"
                            "Traceparent: %s\r\n"
                            "Connection: %s\r\n\r\n%s",
                            blen, tp, is_close ? "close" : "keep-alive", body);
            if (rlen > 0) {
                (void)isurus_gw_send_all(cfds[slot], resp_buf, (size_t)rlen, 1000);
            }
            if (is_close) {
                close(cfds[slot]);
                cfds[slot] = -1;
            }
        }
    }

    for (i = 0; i < 16; i++) {
        if (cfds[i] >= 0) close(cfds[i]);
    }
    return NULL;
}

static int mock_upstream_start(mock_upstream_t *u, const char *name) {
    struct sockaddr_in addr;
    socklen_t alen = (socklen_t)sizeof(addr);
    int opt = 1;

    memset(u, 0, sizeof(*u));
    u->name = name;
    u->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (u->listen_fd < 0) return -1;
    (void)setsockopt(u->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(u->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(u->listen_fd, 16) != 0 ||
        getsockname(u->listen_fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(u->listen_fd);
        u->listen_fd = -1;
        return -1;
    }
    u->port = (int)ntohs(addr.sin_port);
    if (pthread_create(&u->thread, NULL, mock_upstream_loop, u) != 0) {
        close(u->listen_fd);
        u->listen_fd = -1;
        return -1;
    }
    return 0;
}

static void mock_upstream_stop(mock_upstream_t *u) {
    if (u->listen_fd >= 0) {
        u->stop = 1;
        close(u->listen_fd);
        u->listen_fd = -1;
        (void)pthread_join(u->thread, NULL);
    }
}

static void test_live_reverse_proxy_failover(void) {
    mock_upstream_t u1, u2;
    isurus_gw_proxy_pool_t pool;
    isurus_gw_proxy_cfg_t cfg;
    char csv[128];
    const char *tp = "00-11223344556677889900aabbccddeeff-0102030405060708-01";
    int saw_u1 = 0;
    int saw_u2 = 0;
    int fail_count = 0;
    int i;

    check(mock_upstream_start(&u1, "u1") == 0, "start mock upstream #1 on ephemeral port");
    check(mock_upstream_start(&u2, "u2") == 0, "start mock upstream #2 on ephemeral port");

    isurus_gw_proxy_default_cfg(&cfg);
    cfg.lb_policy = ISURUS_GW_LB_ROUND_ROBIN;
    cfg.passive_fail_threshold = 1;
    cfg.cb_cfg.failure_threshold = 1u;
    cfg.cb_cfg.cooldown_ms = 60000;
    check(isurus_gw_proxy_init(&pool, &cfg) == 0, "init reverse proxy pool");

    snprintf(csv, sizeof(csv), "127.0.0.1:%d,127.0.0.1:%d", u1.port, u2.port);
    check(isurus_gw_proxy_parse_upstreams(&pool, csv) == 2,
          "parse 2 upstreams from host:port CSV");

    check(isurus_gw_proxy_health_check_all(&pool, 0) == 2u,
          "active /healthz confirms both upstreams healthy");

    /* Send 6 requests across both upstreams -> round-robin + keep-alive pool reuse */
    for (i = 0; i < 6; i++) {
        isurus_gw_request_t req;
        isurus_gw_response_t resp;
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/api/echo");
        isurus_gw_copy_str(req.client_ip, sizeof(req.client_ip), "203.0.113.42");
        isurus_gw_copy_str(req.traceparent, sizeof(req.traceparent), tp);
        if (isurus_gw_proxy_forward(&pool, &req, &resp) != 0 || resp.status != 200) {
            fail_count++;
        } else {
            if (strstr(resp.body, "\"u1\"") != NULL) saw_u1++;
            if (strstr(resp.body, "\"u2\"") != NULL) saw_u2++;
            if (i == 0) {
                check(strstr(resp.body, "203.0.113.42") != NULL,
                      "X-Forwarded-For header injected to upstream");
                check(strstr(resp.body, tp) != NULL,
                      "W3C traceparent header injected to upstream");
            }
        }
    }
    check(fail_count == 0 && saw_u1 >= 2 && saw_u2 >= 2,
          "round-robin balances across both live upstreams with 0 failures");
    check(pool.total_pool_hits > 0u,
          "persistent keep-alive connection pool reused sockets");

    /* Shut down upstream #1 mid-flight */
    mock_upstream_stop(&u1);

    /* Send 6 more requests -> must failover transparently to upstream #2 with 0 failures */
    fail_count = 0;
    for (i = 0; i < 6; i++) {
        isurus_gw_request_t req;
        isurus_gw_response_t resp;
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/api/echo");
        isurus_gw_copy_str(req.client_ip, sizeof(req.client_ip), "198.51.100.7");
        isurus_gw_copy_str(req.traceparent, sizeof(req.traceparent), tp);
        if (isurus_gw_proxy_forward(&pool, &req, &resp) != 0 ||
            resp.status != 200 ||
            strstr(resp.body, "\"u2\"") == NULL) {
            fail_count++;
        }
    }
    check(fail_count == 0, "automatic failover to upstream #2 with 0 failed requests");
    check(pool.total_failovers >= 1u, "proxy recorded failover event after upstream #1 shutdown");
    check(isurus_cb_state(pool.upstreams[0].cb, -1) == ISURUS_CB_OPEN,
          "upstream #1 circuit breaker tripped to OPEN");
    check(pool.upstreams[0].healthy == 0 && pool.upstreams[1].healthy == 1,
          "passive health marks upstream #1 unhealthy and keeps #2 healthy");
    check(isurus_gw_proxy_health_check_all(&pool, 0) == 1u,
          "active /healthz confirms 1 remaining healthy upstream");

    isurus_gw_proxy_destroy(&pool);
    mock_upstream_stop(&u2);
}
#endif

static void test_ws_sse_tls_ext(void) {
    /* 1. RFC 6455 Section 1.3 known Sec-WebSocket-Accept test vector */
    {
        const char *ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        const char *expected_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        char accept[29];
        char ws_req[512];
        char ws_resp[512];
        size_t ws_resp_len = 0u;

        check(isurus_gw_ws_compute_accept(ws_key, accept) == ISURUS_WSF_OK &&
              strcmp(accept, expected_accept) == 0,
              "RFC 6455 Sec-WebSocket-Accept known test vector");

        snprintf(ws_req, sizeof(ws_req),
                 "GET /ws HTTP/1.1\r\n"
                 "Host: 127.0.0.1:8080\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 "Sec-WebSocket-Key: %s\r\n"
                 "Sec-WebSocket-Version: 13\r\n\r\n",
                 ws_key);
        check(isurus_gw_ws_is_upgrade_request(ws_req, strlen(ws_req)) == 1,
              "GET /ws recognized as WebSocket upgrade request");
        check(isurus_gw_ws_build_upgrade_response(ws_req, strlen(ws_req),
                                                  ws_resp, sizeof(ws_resp),
                                                  &ws_resp_len) == ISURUS_WSF_OK &&
              strstr(ws_resp, "HTTP/1.1 101 Switching Protocols\r\n") == ws_resp &&
              strstr(ws_resp, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != NULL,
              "GET /ws -> 101 Switching Protocols with RFC 6455 Sec-WebSocket-Accept");
    }

    /* 2. Masked frame echo (TEXT, PING->PONG, PONG, CLOSE) */
    {
        isurus_wsf_conn conn;
        const uint8_t mask[4] = { 0x37u, 0xFAu, 0x21u, 0x3Du };
        const char *hello = "hello-isurus-ws";
        uint8_t in_frame[256];
        uint8_t out_frame[256];
        size_t in_len = 0u, out_len = 0u, consumed = 0u;
        isurus_wsf_event_type ev_type = ISURUS_WSF_EVENT_NONE;
        isurus_wsf_frame_header hdr;

        isurus_wsf_conn_init(&conn, ISURUS_WSF_ROLE_SERVER, ISURUS_GW_WS_MAX_FRAME);

        /* Masked TEXT frame -> unmasked TEXT echo */
        check(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, true, mask,
                                      (const uint8_t *)hello, strlen(hello),
                                      in_frame, sizeof(in_frame), &in_len) == ISURUS_WSF_OK,
              "encode masked client TEXT frame");
        check(isurus_gw_ws_echo_frame(&conn, in_frame, in_len,
                                      out_frame, sizeof(out_frame),
                                      &out_len, &consumed, &ev_type) == ISURUS_WSF_OK &&
              ev_type == ISURUS_WSF_EVENT_MESSAGE &&
              consumed == in_len &&
              isurus_wsf_parse_frame_header(out_frame, out_len, ISURUS_WSF_ROLE_CLIENT,
                                            ISURUS_GW_WS_MAX_FRAME, &hdr) == ISURUS_WSF_OK &&
              !hdr.masked && hdr.opcode == ISURUS_WSF_OP_TEXT &&
              hdr.payload_len == strlen(hello) &&
              memcmp(out_frame + hdr.header_len, hello, strlen(hello)) == 0,
              "masked TEXT frame echoed back unmasked");

        /* Masked PING frame -> unmasked PONG with identical payload */
        check(isurus_wsf_encode_frame(ISURUS_WSF_OP_PING, true, true, mask,
                                      (const uint8_t *)"ping!", 5u,
                                      in_frame, sizeof(in_frame), &in_len) == ISURUS_WSF_OK,
              "encode masked client PING frame");
        check(isurus_gw_ws_echo_frame(&conn, in_frame, in_len,
                                      out_frame, sizeof(out_frame),
                                      &out_len, &consumed, &ev_type) == ISURUS_WSF_OK &&
              ev_type == ISURUS_WSF_EVENT_PING &&
              isurus_wsf_parse_frame_header(out_frame, out_len, ISURUS_WSF_ROLE_CLIENT,
                                            ISURUS_GW_WS_MAX_FRAME, &hdr) == ISURUS_WSF_OK &&
              !hdr.masked && hdr.opcode == ISURUS_WSF_OP_PONG &&
              hdr.payload_len == 5u &&
              memcmp(out_frame + hdr.header_len, "ping!", 5u) == 0,
              "masked PING frame answered with unmasked PONG");

        /* Masked PONG frame -> consumed silently */
        check(isurus_wsf_encode_frame(ISURUS_WSF_OP_PONG, true, true, mask,
                                      (const uint8_t *)"pong", 4u,
                                      in_frame, sizeof(in_frame), &in_len) == ISURUS_WSF_OK,
              "encode masked client PONG frame");
        check(isurus_gw_ws_echo_frame(&conn, in_frame, in_len,
                                      out_frame, sizeof(out_frame),
                                      &out_len, &consumed, &ev_type) == ISURUS_WSF_OK &&
              ev_type == ISURUS_WSF_EVENT_PONG && out_len == 0u,
              "masked PONG frame consumed silently");

        /* Masked CLOSE frame -> unmasked CLOSE echo (1000) */
        check(isurus_wsf_encode_close(true, mask, ISURUS_WSF_CLOSE_NORMAL, "bye",
                                      in_frame, sizeof(in_frame), &in_len) == ISURUS_WSF_OK,
              "encode masked client CLOSE frame");
        check(isurus_gw_ws_echo_frame(&conn, in_frame, in_len,
                                      out_frame, sizeof(out_frame),
                                      &out_len, &consumed, &ev_type) == ISURUS_WSF_OK &&
              ev_type == ISURUS_WSF_EVENT_CLOSE &&
              conn.state == ISURUS_WSF_STATE_CLOSED &&
              isurus_wsf_parse_frame_header(out_frame, out_len, ISURUS_WSF_ROLE_CLIENT,
                                            ISURUS_GW_WS_MAX_FRAME, &hdr) == ISURUS_WSF_OK &&
              !hdr.masked && hdr.opcode == ISURUS_WSF_OP_CLOSE &&
              hdr.payload_len >= 2u &&
              (((uint16_t)out_frame[hdr.header_len] << 8u) |
               (uint16_t)out_frame[hdr.header_len + 1u]) == ISURUS_WSF_CLOSE_NORMAL,
              "masked CLOSE frame answered with CLOSE 1000 echo");

        isurus_wsf_conn_free(&conn);
    }

    /* 3. SSE GET /v1/events + Last-Event-ID replay */
    {
        isurus_gw_sse_hub_t hub;
        char req_plain[] = "GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        char req_replay[] =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: 127.0.0.1:8080\r\n"
            "Last-Event-ID: 1\r\n\r\n";
        char sse_out[4096];
        size_t sse_len = 0u;

        check(isurus_gw_sse_hub_init(&hub, 16u, 16u) == ISURUS_SSE_OK,
              "init SSE event hub");
        check(isurus_gw_sse_hub_publish(&hub, "1", "order", "{\"id\":\"ord-1\"}", 14u, NULL, 0u) == ISURUS_SSE_OK &&
              isurus_gw_sse_hub_publish(&hub, "2", "order", "{\"id\":\"ord-2\"}", 14u, NULL, 0u) == ISURUS_SSE_OK &&
              isurus_gw_sse_hub_publish(&hub, "3", "alert", "{\"ok\":true}", 11u, NULL, 0u) == ISURUS_SSE_OK,
              "publish 3 events to SSE hub");

        check(isurus_gw_sse_is_events_request(req_plain, strlen(req_plain)) == 1,
              "GET /v1/events recognized as SSE request");
        check(isurus_gw_sse_handle_raw_request(&hub, req_plain, strlen(req_plain),
                                               3000, sse_out, sizeof(sse_out),
                                               &sse_len) == ISURUS_SSE_OK &&
              strstr(sse_out, "Content-Type: text/event-stream\r\n") != NULL &&
              strstr(sse_out, ": keepalive\n\n") != NULL,
              "GET /v1/events returns text/event-stream with keepalive");

        check(isurus_gw_sse_handle_raw_request(&hub, req_replay, strlen(req_replay),
                                               3000, sse_out, sizeof(sse_out),
                                               &sse_len) == ISURUS_SSE_OK &&
              strstr(sse_out, "Content-Type: text/event-stream\r\n") != NULL &&
              strstr(sse_out, "id: 1\n") == NULL &&
              strstr(sse_out, "id: 2\n") != NULL &&
              strstr(sse_out, "{\"id\":\"ord-2\"}") != NULL &&
              strstr(sse_out, "id: 3\n") != NULL &&
              strstr(sse_out, "event: alert\n") != NULL,
              "GET /v1/events with Last-Event-ID: 1 replays events 2 and 3 only");

        isurus_gw_sse_hub_destroy(&hub);
    }

    /* 4. Optional TLS CLI config validation */
    {
        isurus_gw_tls_config_t tls;
        char err[128];
        check(isurus_gw_tls_config_validate(&tls, NULL, NULL, err, sizeof(err)) == 0 &&
              tls.enabled == 0,
              "TLS config disabled when both flags omitted");
        check(isurus_gw_tls_config_validate(&tls, "/tmp/only_cert.pem", NULL, err, sizeof(err)) != 0,
              "TLS config rejects cert without key");
        check(isurus_gw_tls_config_validate(&tls, "/tmp/nonexistent_cert.pem",
                                            "/tmp/nonexistent_key.pem", err, sizeof(err)) != 0,
              "TLS config rejects missing PEM files");
    }
}

int main(void) {
    isurus_gw_state_t gw;
    isurus_gw_request_t req;
    isurus_gw_response_t resp;
    char tok_hs[480];
    char tok_ed[480];
    char tok_exp[480];
    char wire_in[4096];
    char wire_out[ISURUS_GW_RESP_BODY_CAP + 1024u];
    int64_t now_sec = 1766700000LL;
    int64_t now_ms = now_sec * 1000LL;

    check(isurus_gw_init(&gw, 1.0, 2.0, 0) == 0, "gateway init");

    check(isurus_gw_mint_hs256_token(&gw, "alice", now_sec, 600, tok_hs, sizeof(tok_hs)) == ISURUS_JWT_OK,
          "mint valid HS256 JWT");
    check(isurus_gw_mint_ed25519_token(&gw, "bob", now_sec, 600, tok_ed, sizeof(tok_ed)) == ISURUS_JWT_OK,
          "mint valid Ed25519 JWT");
    check(isurus_gw_mint_hs256_token(&gw, "eve", now_sec - 600, 60, tok_exp, sizeof(tok_exp)) == ISURUS_JWT_OK,
          "mint expired HS256 JWT");

    /* Wire-level HTTP/1.1 parse + format round-trip with W3C traceparent */
    {
        const char *tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        size_t wlen;
        snprintf(wire_in, sizeof(wire_in),
                 "GET /v1/orders/ord-100 HTTP/1.1\r\n"
                 "Host: 127.0.0.1:8080\r\n"
                 "Authorization: Bearer %s\r\n"
                 "X-Tenant-Id: tenant-a\r\n"
                 "X-Role: reader\r\n"
                 "Traceparent: %s\r\n\r\n",
                 tok_hs, tp);
        check(isurus_gw_parse_http_request(wire_in, strlen(wire_in), &req) == 0,
              "parse HTTP/1.1 GET request");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 200, "HS256 GET /v1/orders/ord-100 -> 200");
        check(strcmp(resp.traceparent, tp) == 0, "W3C traceparent propagated unchanged");
        wlen = isurus_gw_format_http_response(&resp, wire_out, sizeof(wire_out));
        check(wlen > 0u && strstr(wire_out, "HTTP/1.1 200 OK\r\n") == wire_out &&
              strstr(wire_out, tp) != NULL,
              "format HTTP/1.1 response with Traceparent header");
    }

    /* Expired token rejected with 401 RFC 9457 */
    {
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-100");
        snprintf(req.authorization, sizeof(req.authorization), "Bearer %s", tok_exp);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-a");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 401 && strcmp(resp.content_type, "application/problem+json") == 0,
              "expired JWT -> 401 application/problem+json");
    }

    /* Cross-tenant access denied with 403 */
    {
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-200");
        snprintf(req.authorization, sizeof(req.authorization), "Bearer %s", tok_hs);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-a");
        isurus_gw_copy_str(req.role, sizeof(req.role), "reader");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 403 && strcmp(resp.content_type, "application/problem+json") == 0,
              "cross-tenant access -> 403 application/problem+json");
    }

    /* Rate-limit refill: 3rd request immediately -> 429; after 2s -> allowed */
    {
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-100");
        snprintf(req.authorization, sizeof(req.authorization), "Bearer %s", tok_hs);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-a");
        isurus_gw_copy_str(req.role, sizeof(req.role), "reader");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 429 && resp.retry_after_sec >= 1, "token bucket enforces 429");

        req.now_ms = now_ms + 2000LL;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 200, "token bucket refills and permits after 2s");
    }

    /* Unknown route -> 404 RFC 9457 */
    {
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/missing");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 404 && strcmp(resp.content_type, "application/problem+json") == 0,
              "unknown route -> 404 application/problem+json");
    }

    /* Invalid JSON Schema on POST /v1/orders -> 400 Problem Details */
    {
        const char *bad_body = "{\"id\":\"\",\"item\":\"x\",\"amount_cents\":0,\"currency\":\"USDX\"}";
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "POST");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders");
        snprintf(req.authorization, sizeof(req.authorization), "Bearer %s", tok_ed);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-b");
        isurus_gw_copy_str(req.role, sizeof(req.role), "writer");
        req.body = bad_body;
        req.body_len = strlen(bad_body);
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 400 && strstr(resp.body, "\"errors\"") != NULL,
              "invalid JSON Schema -> 400 with validation errors");
    }

    /* Valid POST /v1/orders -> 200, then GET newly created order -> 200 */
    {
        const char *ok_body = "{\"id\":\"ord-999\",\"item\":\"router-pro\",\"amount_cents\":25000,\"currency\":\"USD\"}";
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "POST");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders");
        snprintf(req.authorization, sizeof(req.authorization), "Bearer %s", tok_ed);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-b");
        isurus_gw_copy_str(req.role, sizeof(req.role), "writer");
        req.body = ok_body;
        req.body_len = strlen(ok_body);
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 200 && strstr(resp.body, "\"ord-999\"") != NULL,
              "valid POST /v1/orders -> 200");

        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/v1/orders/ord-999");
        snprintf(req.authorization, sizeof(req.authorization), "Bearer %s", tok_ed);
        isurus_gw_copy_str(req.tenant_id, sizeof(req.tenant_id), "tenant-b");
        isurus_gw_copy_str(req.role, sizeof(req.role), "reader");
        req.now_ms = now_ms + 2000LL;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 200 && strstr(resp.body, "router-pro") != NULL,
              "GET newly created order ord-999 -> 200");
    }

    /* Prometheus metrics & OpenAPI */
    {
        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/metrics");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 200 &&
              strstr(resp.body, "gateway_requests_total") != NULL &&
              strstr(resp.body, "gateway_auth_failures_total") != NULL &&
              strstr(resp.body, "gateway_ratelimited_total") != NULL,
              "Prometheus /metrics includes gateway counters");

        memset(&req, 0, sizeof(req));
        isurus_gw_copy_str(req.method, sizeof(req.method), "GET");
        isurus_gw_copy_str(req.path, sizeof(req.path), "/openapi.json");
        req.now_ms = now_ms;
        isurus_gw_handle_request(&gw, &req, &resp);
        check(resp.status == 200 && strstr(resp.body, "\"openapi\":\"3.1.0\"") != NULL,
              "OpenAPI 3.1.0 spec served");
    }

    /* Verify log ring redaction */
    {
        char line[1024];
        size_t len = 0u;
        int leaked = 0;
        int count = 0;
        while (isurus_log_ring_pop(&gw.logger, line, sizeof(line), &len) == ISURUS_LOG_OK) {
            count++;
            if (strstr(line, tok_hs) || strstr(line, tok_ed) || strstr(line, tok_exp)) {
                leaked = 1;
            }
        }
        check(count > 0 && !leaked, "zero JWT leakage in structured JSON log ring");
    }

    isurus_gw_destroy(&gw);

#ifndef _WIN32
    test_live_reverse_proxy_failover();
#endif

    test_ws_sse_tls_ext();

    if (g_failures > 0) {
        fprintf(stderr, "test_gateway_e2e FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("test_gateway_e2e PASSED\n");
    return 0;
}
