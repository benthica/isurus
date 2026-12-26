/*
 * Isurus API Gateway & Edge Proxy - CLI / HTTP Server
 *
 * Flags:
 *   --port <N>    Listen on 127.0.0.1:<N> (default: $ISURUS_GW_PORT or 8080)
 *   --openapi     Print OpenAPI 3.1.0 JSON specification and exit 0
 *   --self-test   Exercise full HTTP pipeline in-process and exit 0
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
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

#include "gateway_core.h"

static volatile int g_stop = 0;

#ifndef _WIN32
static void gw_sig_handler(int sig) {
    (void)sig;
    g_stop = 1;
}
#endif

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

static int run_server(int port) {
    isurus_gw_state_t gw;
    gw_sock_t lfd = GW_INVALID_SOCK;
    struct sockaddr_in addr;
    int opt = 1;

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#else
    signal(SIGINT, gw_sig_handler);
    signal(SIGTERM, gw_sig_handler);
#endif

    if (isurus_gw_init(&gw, 20.0, 40.0, 1) != 0) {
        fprintf(stderr, "failed to initialize gateway\n");
        return 1;
    }
    if (port > 0) gw.port = port;

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == GW_INVALID_SOCK) {
        fprintf(stderr, "socket() failed\n");
        isurus_gw_destroy(&gw);
        return 1;
    }
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)gw.port);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 16) != 0) {
        fprintf(stderr, "bind/listen on 127.0.0.1:%d failed\n", gw.port);
        gw_close_sock(lfd);
        isurus_gw_destroy(&gw);
        return 1;
    }

    printf("isurus-gateway listening on http://127.0.0.1:%d\n", gw.port);
    fflush(stdout);

    while (!g_stop) {
        gw_sock_t cfd = accept(lfd, NULL, NULL);
        char req_buf[16384];
        char resp_buf[ISURUS_GW_RESP_BODY_CAP + 1024u];
        int nread;
        isurus_gw_request_t req;
        isurus_gw_response_t resp;
        size_t rlen;

        if (cfd == GW_INVALID_SOCK) continue;
        nread = (int)recv(cfd, req_buf, sizeof(req_buf) - 1u, 0);
        if (nread > 0) {
            req_buf[nread] = '\0';
            if (isurus_gw_parse_http_request(req_buf, (size_t)nread, &req) == 0) {
                isurus_gw_handle_request(&gw, &req, &resp);
            } else {
                memset(&resp, 0, sizeof(resp));
                isurus_gw_set_problem(&resp, 400, "Bad Request",
                                      "https://isurus.local/problems/bad-http",
                                      "Bad Request", "Malformed HTTP/1.1 request", "/", NULL);
            }
            rlen = isurus_gw_format_http_response(&resp, resp_buf, sizeof(resp_buf));
            if (rlen > 0u) {
                (void)send(cfd, resp_buf, (size_t)rlen, 0);
            }
        }
        gw_close_sock(cfd);
    }

    gw_close_sock(lfd);
    isurus_gw_destroy(&gw);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

int main(int argc, char **argv) {
    int i;
    int port = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--openapi") == 0) {
            puts(isurus_gw_openapi_spec());
            return 0;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else {
            fprintf(stderr, "Usage: %s [--port <N>] [--self-test] [--openapi]\n", argv[0]);
            return 2;
        }
    }
    return run_server(port);
}
