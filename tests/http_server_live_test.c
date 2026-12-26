#ifndef _WIN32
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
#endif

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../runtime/isurus_http_server_live.h"
#include "../runtime/isurus_http_client_live.h"

typedef struct {
    uint16_t port;
    int ok;
    char ws_echo[128];
} client_ctx_t;

static isurus_hs_sock_t test_tcp_connect(uint16_t port) {
    struct sockaddr_in addr;
    isurus_hs_sock_t fd;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    assert(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd != ISURUS_HS_INVALID_SOCK);
    isurus_hs_set_sock_timeout(fd, 5000);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    return fd;
}

static void *client_thread_fn(void *arg) {
    client_ctx_t *ctx = (client_ctx_t *)arg;
    isurus_http_resp_t resp;

    /* 1. GET /hello?name=isurus -> 200 OK */
    assert(isurus_http_request("127.0.0.1", ctx->port, "GET", "/hello?name=isurus", NULL, NULL, 0, 5000, &resp) == 0);
    assert(resp.status_code == 200);
    assert(strcmp(resp.body, "hello isurus") == 0);
    assert(strstr(resp.content_type, "text/plain") != NULL);

    /* 2. POST /api/items JSON -> 201 Created */
    {
        const char *json = "{\"item\":\"isurus\",\"qty\":7}";
        assert(isurus_http_request(
            "127.0.0.1",
            ctx->port,
            "POST",
            "/api/items",
            "Content-Type: application/json\r\n",
            json,
            0,
            5000,
            &resp
        ) == 0);
        assert(resp.status_code == 201);
        assert(strcmp(resp.body, json) == 0);
        assert(strstr(resp.content_type, "application/json") != NULL);
    }

    /* 3. GET /missing -> 404 Not Found */
    assert(isurus_http_request("127.0.0.1", ctx->port, "GET", "/missing", NULL, NULL, 0, 5000, &resp) == 0);
    assert(resp.status_code == 404);
    assert(strcmp(resp.body, "not found") == 0);

    /* 4. WebSocket RFC 6455 upgrade handshake + text frame echo */
    {
        const uint8_t nonce[16] = {
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
        };
        const uint8_t mask[4] = { 0x37, 0xFA, 0x21, 0x3D };
        const char *msg = "ping-isurus-ws";
        char key[25];
        char hs_req[512];
        size_t hs_req_len = 0U;
        char hs_resp[512];
        size_t got = 0U;
        uint8_t tx_frame[128];
        size_t tx_len = 0U;
        uint8_t rx_buf[256];
        size_t rx_got = 0U;
        isurus_wsf_frame_header hdr;
        isurus_hs_sock_t fd;

        assert(isurus_wsf_generate_key(nonce, key) == ISURUS_WSF_OK);
        assert(isurus_wsf_build_client_handshake("127.0.0.1", "/ws", key, hs_req, sizeof(hs_req), &hs_req_len) == ISURUS_WSF_OK);

        fd = test_tcp_connect(ctx->port);
        assert(isurus_hs_send_all(fd, hs_req, hs_req_len) == 0);

        while (got + 1U < sizeof(hs_resp)) {
            ssize_t r = recv(fd, hs_resp + got, sizeof(hs_resp) - 1U - got, 0);
            assert(r > 0);
            got += (size_t)r;
            hs_resp[got] = '\0';
            if (strstr(hs_resp, "\r\n\r\n")) break;
        }
        assert(isurus_wsf_verify_server_handshake(hs_resp, got, key) == ISURUS_WSF_OK);

        /* Send masked client text frame */
        assert(isurus_wsf_encode_frame(
            ISURUS_WSF_OP_TEXT,
            true,
            true,
            mask,
            (const uint8_t *)msg,
            strlen(msg),
            tx_frame,
            sizeof(tx_frame),
            &tx_len
        ) == ISURUS_WSF_OK);
        assert(isurus_hs_send_all(fd, tx_frame, tx_len) == 0);

        /* Read unmasked server echo frame */
        for (;;) {
            ssize_t r = recv(fd, rx_buf + rx_got, sizeof(rx_buf) - rx_got, 0);
            assert(r > 0);
            rx_got += (size_t)r;
            if (isurus_wsf_parse_frame_header(rx_buf, rx_got, ISURUS_WSF_ROLE_CLIENT, sizeof(rx_buf), &hdr) == ISURUS_WSF_OK) {
                break;
            }
        }
        assert(hdr.opcode == ISURUS_WSF_OP_TEXT);
        assert(!hdr.masked);
        assert(hdr.payload_len == strlen(msg));
        assert(hdr.payload_len < sizeof(ctx->ws_echo));
        memcpy(ctx->ws_echo, rx_buf + hdr.header_len, (size_t)hdr.payload_len);
        ctx->ws_echo[hdr.payload_len] = '\0';
        assert(strcmp(ctx->ws_echo, msg) == 0);

        isurus_hs_close_sock(fd);
    }

    ctx->ok = 1;
    return NULL;
}

int main(void) {
    int64_t srv = isurus_http_srv_bind("127.0.0.1", 0);
    int64_t port;
    client_ctx_t ctx;
    pthread_t th;
    int i;

    assert(srv >= 0);
    port = isurus_http_srv_port(srv);
    assert(port > 0 && port <= 65535);

    /* Timeout test before any client connects */
    {
        char *empty = isurus_http_srv_accept_str(srv, 50);
        assert(empty != NULL);
        assert(strcmp(empty, "") == 0);
        free(empty);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.port = (uint16_t)port;
    assert(pthread_create(&th, NULL, client_thread_fn, &ctx) == 0);

    for (i = 0; i < 4; i++) {
        int conn_id = isurus_http_srv_accept_conn(srv, 5000);
        isurus_http_req_t req;
        assert(conn_id >= 0);
        assert(isurus_http_srv_read_req((int64_t)conn_id, &req, 5000) == 0);

        if (req.is_ws_upgrade && strcmp(req.path, "/ws") == 0) {
            assert(isurus_http_srv_ws_accept((int64_t)conn_id, req.ws_key) == 1);
            assert(isurus_http_srv_ws_echo_once((int64_t)conn_id, 5000) == 1);
            isurus_http_srv_conn_close((int64_t)conn_id);
        } else if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/hello") == 0) {
            assert(strcmp(req.query, "name=isurus") == 0);
            assert(isurus_http_srv_respond((int64_t)conn_id, 200, "text/plain", "hello isurus") == 1);
        } else if (strcmp(req.method, "POST") == 0 && strcmp(req.path, "/api/items") == 0) {
            const char *ct = isurus_http_req_header(&req, "content-type");
            assert(ct != NULL && strstr(ct, "application/json") != NULL);
            assert(isurus_http_srv_respond((int64_t)conn_id, 201, "application/json", req.body) == 1);
        } else {
            assert(isurus_http_srv_respond((int64_t)conn_id, 404, "text/plain", "not found") == 1);
        }
        isurus_http_req_free(&req);
    }

    assert(pthread_join(th, NULL) == 0);
    assert(ctx.ok == 1);
    assert(isurus_http_srv_close(srv) == 1);
    assert(isurus_http_srv_close(srv) == 0);
    assert(isurus_http_srv_port(srv) == -1);

    printf("http_server_live_test: PASS (port=%lld, ws_echo=%s)\n", (long long)port, ctx.ws_echo);
    return 0;
}
