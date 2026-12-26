/*
 * End-to-End Tests for Isurus API Gateway & Edge Proxy (products/isurus-gateway)
 */

#include <stdio.h>
#include <string.h>

#include "gateway_core.h"

static int g_failures = 0;

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", msg);
        g_failures++;
    } else {
        printf("[PASS] %s\n", msg);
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
    if (g_failures > 0) {
        fprintf(stderr, "test_gateway_e2e FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("test_gateway_e2e PASSED\n");
    return 0;
}
