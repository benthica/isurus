#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_ws_full.h"

static void test_sha1_and_base64(void) {
    /* FIPS 180-4 SHA-1("abc") */
    uint8_t digest[20];
    static const uint8_t expected[20] = {
        0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A, 0xBA, 0x3E,
        0x25, 0x71, 0x78, 0x50, 0xC2, 0x6C, 0x9C, 0xD0, 0xD8, 0x9D
    };
    isurus_wsf_sha1((const uint8_t*)"abc", 3U, digest);
    assert(memcmp(digest, expected, 20U) == 0);

    /* Base64 round-trip */
    const uint8_t nonce[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
    };
    char key[25];
    assert(isurus_wsf_generate_key(nonce, key) == ISURUS_WSF_OK);
    assert(strlen(key) == 24U);

    uint8_t dec[16];
    size_t dec_len = 0U;
    assert(isurus_wsf_b64_decode(key, 24U, dec, sizeof(dec), &dec_len) == ISURUS_WSF_OK);
    assert(dec_len == 16U);
    assert(memcmp(dec, nonce, 16U) == 0);

    /* Invalid base64 */
    assert(isurus_wsf_b64_decode("abc", 3U, dec, sizeof(dec), &dec_len) == ISURUS_WSF_ERR_PROTOCOL);
    assert(isurus_wsf_b64_decode("a=bc", 4U, dec, sizeof(dec), &dec_len) == ISURUS_WSF_ERR_PROTOCOL);
    assert(isurus_wsf_b64_decode("****", 4U, dec, sizeof(dec), &dec_len) == ISURUS_WSF_ERR_PROTOCOL);
}

static void test_handshake_rfc6455(void) {
    /* RFC 6455 section 1.3 & 4.2.2 vector */
    const char* rfc_key = "dGhlIHNhbXBsZSBub25jZQ==";
    const char* rfc_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    char accept[29];
    assert(isurus_wsf_compute_accept(rfc_key, accept) == ISURUS_WSF_OK);
    assert(strcmp(accept, rfc_accept) == 0);
    assert(isurus_wsf_verify_accept(rfc_key, rfc_accept));
    assert(!isurus_wsf_verify_accept(rfc_key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOp="));
    assert(!isurus_wsf_verify_accept("", rfc_accept));
    assert(!isurus_wsf_verify_accept("bad\r\nkey", rfc_accept));

    /* Client -> Server -> Client full handshake */
    char req[512];
    size_t req_len = 0U;
    assert(isurus_wsf_build_client_handshake("example.com", "/chat", rfc_key,
                                             req, sizeof(req), &req_len) == ISURUS_WSF_OK);

    /* CRLF injection blocked */
    assert(isurus_wsf_build_client_handshake("example.com\r\nEvil: 1", "/chat", rfc_key,
                                             req, sizeof(req), &req_len) == ISURUS_WSF_ERR_HANDSHAKE);
    assert(isurus_wsf_build_client_handshake("example.com", "/chat\r\nEvil: 1", rfc_key,
                                             req, sizeof(req), &req_len) == ISURUS_WSF_ERR_HANDSHAKE);

    char parsed_key[64];
    assert(isurus_wsf_parse_client_handshake(req, req_len, parsed_key) == ISURUS_WSF_OK);
    assert(strcmp(parsed_key, rfc_key) == 0);

    /* Case-insensitive multi-token Connection header */
    const char* req_ci =
        "GET /ws HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "upgrade: WebSocket\r\n"
        "connection: keep-alive, Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    assert(isurus_wsf_parse_client_handshake(req_ci, strlen(req_ci), parsed_key) == ISURUS_WSF_OK);

    /* Wrong version rejected */
    const char* req_v12 =
        "GET /ws HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 12\r\n\r\n";
    assert(isurus_wsf_parse_client_handshake(req_v12, strlen(req_v12), parsed_key) == ISURUS_WSF_ERR_HANDSHAKE);

    /* Non-16-byte key rejected */
    const char* req_badkey =
        "GET /ws HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: YWJj\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    assert(isurus_wsf_parse_client_handshake(req_badkey, strlen(req_badkey), parsed_key) == ISURUS_WSF_ERR_HANDSHAKE);

    char resp[512];
    size_t resp_len = 0U;
    assert(isurus_wsf_build_server_handshake(parsed_key, resp, sizeof(resp), &resp_len) == ISURUS_WSF_OK);
    assert(isurus_wsf_verify_server_handshake(resp, resp_len, rfc_key) == ISURUS_WSF_OK);
    assert(isurus_wsf_verify_server_handshake(resp, resp_len, "AAAAAAAAAAAAAAAAAAAAAA==") == ISURUS_WSF_ERR_HANDSHAKE);

    /* Small buffer guard */
    char tiny[16];
    assert(isurus_wsf_build_server_handshake(rfc_key, tiny, sizeof(tiny), &resp_len) == ISURUS_WSF_ERR_BUF_TOO_SMALL);
}

static void test_text_binary_and_extended_lengths(void) {
    const uint8_t cmask[4] = { 0x37, 0xFA, 0x21, 0x3D };

    /* 7-bit masked text frame (client -> server) */
    uint8_t wire[256];
    size_t wlen = 0U;
    const char* msg = "Hello, Isurus WS!";
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, true, cmask,
                                   (const uint8_t*)msg, strlen(msg),
                                   wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(wlen == 2U + 4U + strlen(msg));

    /* Server accepts masked frame */
    isurus_wsf_conn srv;
    isurus_wsf_conn_init(&srv, ISURUS_WSF_ROLE_SERVER, 0U);
    isurus_wsf_event ev;
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, NULL, 0U, &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_MESSAGE);
    assert(ev.opcode == ISURUS_WSF_OP_TEXT);
    assert(ev.data_len == strlen(msg));
    assert(memcmp(ev.data, msg, ev.data_len) == 0);
    assert(ev.bytes_consumed == wlen);
    free(ev.data);

    /* Incomplete streaming decode */
    assert(isurus_wsf_conn_feed(&srv, wire, wlen - 1U, NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_INCOMPLETE);

    /* Server rejects unmasked frame */
    uint8_t unmasked[64];
    size_t ulen = 0U;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, false, NULL,
                                   (const uint8_t*)"hi", 2U,
                                   unmasked, sizeof(unmasked), &ulen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, unmasked, ulen, NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_MASKING);

    /* Client rejects masked frame */
    isurus_wsf_conn cli;
    isurus_wsf_conn_init(&cli, ISURUS_WSF_ROLE_CLIENT, 0U);
    assert(isurus_wsf_conn_feed(&cli, wire, wlen, cmask, NULL, 0U, &ev) == ISURUS_WSF_ERR_MASKING);

    /* 16-bit binary frame (300 bytes with embedded NULs) */
    uint8_t bin300[300];
    for (size_t i = 0U; i < sizeof(bin300); i++) bin300[i] = (uint8_t)(i & 0xFFU);
    uint8_t wire16[400];
    size_t wlen16 = 0U;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_BINARY, true, false, NULL,
                                   bin300, sizeof(bin300),
                                   wire16, sizeof(wire16), &wlen16) == ISURUS_WSF_OK);
    assert(wlen16 == 4U + 300U);
    assert(isurus_wsf_conn_feed(&cli, wire16, wlen16, cmask, NULL, 0U, &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_MESSAGE);
    assert(ev.opcode == ISURUS_WSF_OP_BINARY);
    assert(ev.data_len == 300U);
    assert(memcmp(ev.data, bin300, 300U) == 0);
    free(ev.data);

    /* 64-bit extended length binary frame (70000 bytes) */
    size_t len64 = 70000U;
    uint8_t* bin64 = (uint8_t*)malloc(len64);
    assert(bin64 != NULL);
    for (size_t i = 0U; i < len64; i++) bin64[i] = (uint8_t)((i * 7U + 3U) & 0xFFU);
    uint8_t* wire64 = (uint8_t*)malloc(len64 + 16U);
    assert(wire64 != NULL);
    size_t wlen64 = 0U;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_BINARY, true, true, cmask,
                                   bin64, len64, wire64, len64 + 16U, &wlen64) == ISURUS_WSF_OK);
    assert(wlen64 == 10U + 4U + len64);
    assert(isurus_wsf_conn_feed(&srv, wire64, wlen64, NULL, NULL, 0U, &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_MESSAGE);
    assert(ev.data_len == len64);
    assert(memcmp(ev.data, bin64, len64) == 0);
    free(ev.data);
    free(bin64);
    free(wire64);

    /* Buffer too small guard */
    uint8_t small[4];
    size_t slen = 0U;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, false, NULL,
                                   (const uint8_t*)"abcdef", 6U,
                                   small, sizeof(small), &slen) == ISURUS_WSF_ERR_BUF_TOO_SMALL);

    isurus_wsf_conn_free(&srv);
    isurus_wsf_conn_free(&cli);
}

static void test_protocol_violations_and_utf8(void) {
    isurus_wsf_conn cli;
    isurus_wsf_conn_init(&cli, ISURUS_WSF_ROLE_CLIENT, 1024U);
    isurus_wsf_event ev;

    /* RSV1 bit set */
    uint8_t rsv_frame[4] = { 0xC1, 0x02, 'h', 'i' };
    assert(isurus_wsf_conn_feed(&cli, rsv_frame, sizeof(rsv_frame), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* Reserved opcode 0x3 */
    uint8_t bad_op[2] = { 0x83, 0x00 };
    assert(isurus_wsf_conn_feed(&cli, bad_op, sizeof(bad_op), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* Fragmented PING control frame */
    uint8_t frag_ping[2] = { 0x09, 0x00 };
    assert(isurus_wsf_conn_feed(&cli, frag_ping, sizeof(frag_ping), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* Non-minimal 16-bit length encoding for payload=10 */
    uint8_t nonmin16[14] = { 0x82, 126, 0x00, 0x0A, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    assert(isurus_wsf_conn_feed(&cli, nonmin16, sizeof(nonmin16), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* 64-bit length MSB set */
    uint8_t msb64[10] = { 0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0 };
    assert(isurus_wsf_conn_feed(&cli, msb64, sizeof(msb64), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* Payload exceeds max_payload */
    uint8_t too_big[4] = { 0x82, 126, 0x08, 0x00 }; /* 2048 > 1024 */
    assert(isurus_wsf_conn_feed(&cli, too_big, sizeof(too_big), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_TOO_BIG);

    /* Invalid UTF-8 in TEXT frame (overlong / surrogate / lone continuation) */
    uint8_t bad_utf8[4] = { 0x81, 0x02, 0xC0, 0xAF };
    assert(isurus_wsf_conn_feed(&cli, bad_utf8, sizeof(bad_utf8), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_INVALID_UTF8);
    uint8_t surrogate[5] = { 0x81, 0x03, 0xED, 0xA0, 0x80 };
    assert(isurus_wsf_conn_feed(&cli, surrogate, sizeof(surrogate), NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_INVALID_UTF8);

    /* Valid multi-byte UTF-8 (Thai + emoji) */
    const char* utf8_ok = "ok-\xE0\xB8\xAA\xE0\xB8\xA7-\xF0\x9F\x9A\x80";
    uint8_t wire[64];
    size_t wlen = 0U;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, false, NULL,
                                   (const uint8_t*)utf8_ok, strlen(utf8_ok),
                                   wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&cli, wire, wlen, NULL, NULL, 0U, &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_MESSAGE);
    assert(strcmp((const char*)ev.data, utf8_ok) == 0);
    free(ev.data);

    isurus_wsf_conn_free(&cli);
}

static void test_fragmentation_and_interleaved_ping_pong(void) {
    const uint8_t mask[4] = { 0x11, 0x22, 0x33, 0x44 };
    isurus_wsf_conn srv;
    isurus_wsf_conn_init(&srv, ISURUS_WSF_ROLE_SERVER, 0U);
    isurus_wsf_event ev;
    uint8_t wire[128], reply[128];
    size_t wlen = 0U;

    /* Unexpected continuation before start frame */
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_CONT, true, true, mask,
                                   (const uint8_t*)"x", 1U, wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, reply, sizeof(reply), &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* Fragment 1: TEXT, FIN=0 */
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, false, true, mask,
                                   (const uint8_t*)"Hel", 3U, wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, reply, sizeof(reply), &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_NONE);

    /* Interleaved PING during fragmentation -> auto PONG reply */
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_PING, true, true, mask,
                                   (const uint8_t*)"ping!", 5U, wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, reply, sizeof(reply), &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_PING);
    assert(ev.reply_len == 7U);
    /* Verify reply is unmasked PONG with identical payload */
    assert(reply[0] == 0x8A && reply[1] == 0x05);
    assert(memcmp(reply + 2U, "ping!", 5U) == 0);

    /* Starting a new data frame while fragmented must fail */
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_TEXT, true, true, mask,
                                   (const uint8_t*)"oops", 4U, wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, reply, sizeof(reply), &ev) == ISURUS_WSF_ERR_PROTOCOL);

    /* Fragment 2: CONT, FIN=0 */
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_CONT, false, true, mask,
                                   (const uint8_t*)"lo ", 3U, wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, reply, sizeof(reply), &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_NONE);

    /* Fragment 3: CONT, FIN=1 */
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_CONT, true, true, mask,
                                   (const uint8_t*)"World", 5U, wire, sizeof(wire), &wlen) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv, wire, wlen, NULL, reply, sizeof(reply), &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_MESSAGE);
    assert(ev.opcode == ISURUS_WSF_OP_TEXT);
    assert(ev.data_len == 11U);
    assert(strcmp((const char*)ev.data, "Hello World") == 0);
    free(ev.data);

    isurus_wsf_conn_free(&srv);
}

static void test_close_handshake_1001(void) {
    const uint8_t cmask[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    isurus_wsf_conn cli, srv;
    isurus_wsf_conn_init(&cli, ISURUS_WSF_ROLE_CLIENT, 0U);
    isurus_wsf_conn_init(&srv, ISURUS_WSF_ROLE_SERVER, 0U);

    uint8_t c2s[256], s2c[256];
    size_t c2s_len = 0U;
    isurus_wsf_event ev;

    /* Invalid close codes rejected */
    assert(isurus_wsf_encode_close(true, cmask, 1005, "", c2s, sizeof(c2s), &c2s_len) == ISURUS_WSF_ERR_BAD_CLOSE);
    assert(isurus_wsf_encode_close(true, cmask, 1006, "", c2s, sizeof(c2s), &c2s_len) == ISURUS_WSF_ERR_BAD_CLOSE);
    assert(isurus_wsf_encode_close(true, cmask, 999, "", c2s, sizeof(c2s), &c2s_len) == ISURUS_WSF_ERR_BAD_CLOSE);

    /* Client initiates 1001 Going Away */
    assert(isurus_wsf_conn_initiate_close(&cli, ISURUS_WSF_CLOSE_GOING_AWAY,
                                          "shutting down", cmask,
                                          c2s, sizeof(c2s), &c2s_len) == ISURUS_WSF_OK);
    assert(cli.state == ISURUS_WSF_STATE_CLOSING_SENT);

    /* Server receives 1001 and emits echo Close */
    assert(isurus_wsf_conn_feed(&srv, c2s, c2s_len, NULL, s2c, sizeof(s2c), &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_CLOSE);
    assert(ev.close_code == ISURUS_WSF_CLOSE_GOING_AWAY);
    assert(strcmp(ev.close_reason, "shutting down") == 0);
    assert(ev.reply_len > 0U);
    assert(srv.state == ISURUS_WSF_STATE_CLOSED);

    /* Client receives server's echo Close -> CLOSED */
    assert(isurus_wsf_conn_feed(&cli, s2c, ev.reply_len, cmask, NULL, 0U, &ev) == ISURUS_WSF_OK);
    assert(ev.type == ISURUS_WSF_EVENT_CLOSE);
    assert(ev.close_code == ISURUS_WSF_CLOSE_GOING_AWAY);
    assert(cli.state == ISURUS_WSF_STATE_CLOSED);

    /* Feeding after CLOSED returns ISURUS_WSF_ERR_CLOSED */
    assert(isurus_wsf_conn_feed(&cli, s2c, 2U, cmask, NULL, 0U, &ev) == ISURUS_WSF_ERR_CLOSED);

    /* 1-byte close payload rejected */
    isurus_wsf_conn srv2;
    isurus_wsf_conn_init(&srv2, ISURUS_WSF_ROLE_SERVER, 0U);
    uint8_t bad_close[16];
    size_t bc_len = 0U;
    assert(isurus_wsf_encode_frame(ISURUS_WSF_OP_CLOSE, true, true, cmask,
                                   (const uint8_t*)"x", 1U, bad_close, sizeof(bad_close), &bc_len) == ISURUS_WSF_OK);
    assert(isurus_wsf_conn_feed(&srv2, bad_close, bc_len, NULL, NULL, 0U, &ev) == ISURUS_WSF_ERR_BAD_CLOSE);

    isurus_wsf_conn_free(&cli);
    isurus_wsf_conn_free(&srv);
    isurus_wsf_conn_free(&srv2);
}

int main(void) {
    test_sha1_and_base64();
    test_handshake_rfc6455();
    test_text_binary_and_extended_lengths();
    test_protocol_violations_and_utf8();
    test_fragmentation_and_interleaved_ping_pong();
    test_close_handshake_1001();
    printf("ALL ws_full RFC 6455 tests PASSED\n");
    return 0;
}
