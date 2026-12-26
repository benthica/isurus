#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Verify clean coexistence when included after isurus_rt.h */
#include "isurus_rt.h"
#include "isurus_mysql_wire.h"

static int tests_passed = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        tests_passed++;                                 \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

typedef struct {
    uint8_t* data;
    size_t   cap;
    size_t   len;
} test_buf_t;

static void tb_append(test_buf_t* b, const void* src, size_t n) {
    assert(n <= b->cap - b->len);
    if (n > 0u) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
}

static void tb_u8(test_buf_t* b, uint8_t v) {
    tb_append(b, &v, 1u);
}

static void tb_u16_le(test_buf_t* b, uint16_t v) {
    uint8_t tmp[2];
    isurus_mysql_write_u16_le(tmp, v);
    tb_append(b, tmp, 2u);
}

static void tb_u32_le(test_buf_t* b, uint32_t v) {
    uint8_t tmp[4];
    isurus_mysql_write_u32_le(tmp, v);
    tb_append(b, tmp, 4u);
}

static void tb_zeros(test_buf_t* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        tb_u8(b, 0u);
    }
}

static void tb_cstr(test_buf_t* b, const char* s) {
    tb_append(b, s, strlen(s) + 1u);
}

static void tb_lenenc_str(test_buf_t* b, const char* s) {
    size_t slen = strlen(s);
    isurus_mysql_writer_t w = { b->data + b->len, b->cap - b->len, 0u };
    assert(isurus_mysql_write_lenenc_str(&w, (const uint8_t*)s, slen, false) == ISURUS_MYSQL_OK);
    b->len += w.pos;
}

static void test_rt_coexistence(void) {
    uint8_t buf[32];
    size_t len = 0;
    assert(isurus_mysql_encode_com_ping(buf, sizeof(buf), &len, 0u) == ISURUS_MYSQL_OK);
    assert(len == 5u);
    assert(isurus_ct_eq_mem(buf, buf, len));
}

static void test_packet_framing(void) {
    const uint8_t payload[] = { 'h', 'e', 'l', 'l', 'o' };
    uint8_t wire[32];
    size_t wire_len = 0;

    assert(isurus_mysql_encode_packet(wire, sizeof(wire), &wire_len, 7u,
                                      payload, sizeof(payload), 1024u) == ISURUS_MYSQL_OK);
    assert(wire_len == 9u);
    assert(wire[0] == 5u && wire[1] == 0u && wire[2] == 0u && wire[3] == 7u);
    assert(memcmp(wire + 4u, payload, 5u) == 0);

    /* Streaming NEED_MORE for partial header and partial body */
    isurus_mysql_frame_t frame;
    for (size_t partial = 0u; partial < wire_len; partial++) {
        assert(isurus_mysql_decode_frame(wire, partial, 1024u, &frame) == ISURUS_MYSQL_NEED_MORE);
    }

    assert(isurus_mysql_decode_frame(wire, wire_len, 1024u, &frame) == ISURUS_MYSQL_OK);
    assert(frame.payload_len == 5u);
    assert(frame.seq_id == 7u);
    assert(frame.total_len == 9u);
    assert(memcmp(frame.payload, payload, 5u) == 0);

    /* Max packet size enforcement */
    assert(isurus_mysql_decode_frame(wire, wire_len, 4u, &frame) == ISURUS_MYSQL_ERR_INVALID_LEN);
    assert(isurus_mysql_encode_packet(wire, sizeof(wire), &wire_len, 0u,
                                      payload, sizeof(payload), 4u) == ISURUS_MYSQL_ERR_INVALID_LEN);

    /* Exceeding 3-byte protocol limit */
    uint8_t hdr[4];
    assert(isurus_mysql_write_header(hdr, ISURUS_MYSQL_MAX_PACKET_PAYLOAD, 255u) == ISURUS_MYSQL_OK);
    assert(hdr[0] == 0xFFu && hdr[1] == 0xFFu && hdr[2] == 0xFFu && hdr[3] == 0xFFu);
    assert(isurus_mysql_write_header(hdr, ISURUS_MYSQL_MAX_PACKET_PAYLOAD + 1u, 0u) == ISURUS_MYSQL_ERR_INVALID_LEN);

    /* Undersized output buffer */
    assert(isurus_mysql_encode_packet(wire, 8u, &wire_len, 0u,
                                      payload, sizeof(payload), 0u) == ISURUS_MYSQL_ERR_BUF_SMALL);
}

static void test_lenenc_int_edge_cases(void) {
    const uint64_t vals[] = {
        0ULL,
        1ULL,
        250ULL,
        251ULL,
        65535ULL,
        65536ULL,
        16777215ULL,
        16777216ULL,
        0x123456789ABCDEF0ULL,
        0xFFFFFFFFFFFFFFFFULL
    };
    const size_t expected_sizes[] = { 1u, 1u, 1u, 3u, 3u, 4u, 4u, 9u, 9u, 9u };

    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        uint8_t buf[16];
        size_t len = 0;
        assert(isurus_mysql_lenenc_int_size(vals[i]) == expected_sizes[i]);
        assert(isurus_mysql_encode_lenenc_int(buf, sizeof(buf), &len, vals[i]) == ISURUS_MYSQL_OK);
        assert(len == expected_sizes[i]);

        const uint8_t* cur = buf;
        size_t rem = len;
        uint64_t decoded = 0;
        assert(isurus_mysql_read_lenenc_int(&cur, &rem, &decoded) == ISURUS_MYSQL_OK);
        assert(decoded == vals[i]);
        assert(rem == 0u);

        /* Truncated read must fail */
        if (len > 1u) {
            cur = buf;
            rem = len - 1u;
            assert(isurus_mysql_read_lenenc_int(&cur, &rem, &decoded) == ISURUS_MYSQL_ERR_MALFORMED);
        }
        /* Undersized encode buffer must fail */
        assert(isurus_mysql_encode_lenenc_int(buf, len - 1u, &len, vals[i]) == ISURUS_MYSQL_ERR_BUF_SMALL);
    }

    /* Invalid marker bytes 0xFB (NULL) and 0xFF (ERR) */
    uint8_t bad_null[1] = { 0xFBu };
    uint8_t bad_err[1]  = { 0xFFu };
    const uint8_t* cur = bad_null;
    size_t rem = 1u;
    uint64_t v = 0;
    assert(isurus_mysql_read_lenenc_int(&cur, &rem, &v) == ISURUS_MYSQL_ERR_MALFORMED);
    cur = bad_err;
    rem = 1u;
    assert(isurus_mysql_read_lenenc_int(&cur, &rem, &v) == ISURUS_MYSQL_ERR_MALFORMED);
}

static void test_lenenc_str_edge_cases(void) {
    uint8_t buf[64];
    isurus_mysql_writer_t w = { buf, sizeof(buf), 0u };

    assert(isurus_mysql_write_lenenc_str(&w, NULL, 0u, true) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_write_lenenc_str(&w, (const uint8_t*)"", 0u, false) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_write_lenenc_str(&w, (const uint8_t*)"isurus", 6u, false) == ISURUS_MYSQL_OK);

    const uint8_t* cur = buf;
    size_t rem = w.pos;
    isurus_mysql_bytes_t s;

    /* NULL */
    assert(isurus_mysql_read_lenenc_str(&cur, &rem, &s) == ISURUS_MYSQL_OK);
    assert(s.is_null && s.data == NULL && s.len == 0u);

    /* Empty string */
    assert(isurus_mysql_read_lenenc_str(&cur, &rem, &s) == ISURUS_MYSQL_OK);
    assert(!s.is_null && s.len == 0u);

    /* Regular string */
    assert(isurus_mysql_read_lenenc_str(&cur, &rem, &s) == ISURUS_MYSQL_OK);
    assert(!s.is_null && s.len == 6u && memcmp(s.data, "isurus", 6u) == 0);
    assert(rem == 0u);

    /* Truncated string payload */
    uint8_t trunc[] = { 0x05u, 'a', 'b' };
    cur = trunc;
    rem = sizeof(trunc);
    assert(isurus_mysql_read_lenenc_str(&cur, &rem, &s) == ISURUS_MYSQL_ERR_MALFORMED);

    /* Invalid 0xFF marker */
    uint8_t bad[] = { 0xFFu, 0x00u };
    cur = bad;
    rem = sizeof(bad);
    assert(isurus_mysql_read_lenenc_str(&cur, &rem, &s) == ISURUS_MYSQL_ERR_MALFORMED);
}

static void test_handshake_v10_and_response41(void) {
    uint8_t raw[256];
    test_buf_t tb = { raw, sizeof(raw), 0u };
    const uint8_t part1[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    const uint8_t part2[13] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0x00 };
    uint32_t caps = ISURUS_MYSQL_CLIENT_LONG_PASSWORD |
                    ISURUS_MYSQL_CLIENT_CONNECT_WITH_DB |
                    ISURUS_MYSQL_CLIENT_PROTOCOL_41 |
                    ISURUS_MYSQL_CLIENT_TRANSACTIONS |
                    ISURUS_MYSQL_CLIENT_SECURE_CONNECTION |
                    ISURUS_MYSQL_CLIENT_PLUGIN_AUTH |
                    ISURUS_MYSQL_CLIENT_DEPRECATE_EOF;

    tb_u8(&tb, 10u);
    tb_cstr(&tb, "8.0.36-isurus");
    tb_u32_le(&tb, 4242u);
    tb_append(&tb, part1, 8u);
    tb_u8(&tb, 0u); /* filler */
    tb_u16_le(&tb, (uint16_t)(caps & 0xFFFFu));
    tb_u8(&tb, (uint8_t)ISURUS_MYSQL_CHARSET_UTF8MB4_0900);
    tb_u16_le(&tb, 0x0002u); /* SERVER_STATUS_AUTOCOMMIT */
    tb_u16_le(&tb, (uint16_t)(caps >> 16));
    tb_u8(&tb, 21u); /* auth_plugin_data_len = 8 + 13 */
    tb_zeros(&tb, 10u);
    tb_append(&tb, part2, 13u);
    tb_cstr(&tb, "caching_sha2_password");

    isurus_mysql_handshake_v10_t hs;
    assert(isurus_mysql_decode_handshake_v10(tb.data, tb.len, &hs) == ISURUS_MYSQL_OK);
    assert(hs.protocol_version == 10u);
    assert(hs.server_version_len == strlen("8.0.36-isurus"));
    assert(memcmp(hs.server_version, "8.0.36-isurus", hs.server_version_len) == 0);
    assert(hs.connection_id == 4242u);
    assert(hs.scramble_len == 20u);
    assert(memcmp(hs.scramble, part1, 8u) == 0);
    assert(memcmp(hs.scramble + 8u, part2, 12u) == 0);
    assert(hs.capability_flags == caps);
    assert(hs.charset == ISURUS_MYSQL_CHARSET_UTF8MB4_0900);
    assert(hs.status_flags == 0x0002u);
    assert(hs.auth_plugin_data_len == 21u);
    assert(hs.auth_plugin_name_len == strlen("caching_sha2_password"));
    assert(memcmp(hs.auth_plugin_name, "caching_sha2_password", hs.auth_plugin_name_len) == 0);

    /* Reject wrong protocol version & truncated handshake */
    uint8_t bad_ver[16] = { 9u, '5', '.', '0', 0u };
    assert(isurus_mysql_decode_handshake_v10(bad_ver, sizeof(bad_ver), &hs) == ISURUS_MYSQL_ERR_WRONG_TYPE);
    assert(isurus_mysql_decode_handshake_v10(tb.data, 10u, &hs) == ISURUS_MYSQL_ERR_MALFORMED);
    assert(isurus_mysql_decode_handshake_v10(tb.data, tb.len - 25u, &hs) == ISURUS_MYSQL_ERR_MALFORMED);

    /* Build HandshakeResponse41 (secure connection + db + plugin) */
    uint8_t auth_tok[20];
    for (size_t i = 0; i < sizeof(auth_tok); i++) {
        auth_tok[i] = (uint8_t)(0xB0u + i);
    }
    isurus_mysql_handshake_resp41_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.client_flags = ISURUS_MYSQL_CLIENT_PROTOCOL_41 |
                        ISURUS_MYSQL_CLIENT_SECURE_CONNECTION |
                        ISURUS_MYSQL_CLIENT_TRANSACTIONS;
    resp.max_packet_size = 16777215u;
    resp.charset = (uint8_t)ISURUS_MYSQL_CHARSET_UTF8MB4;
    resp.username = "app_user";
    resp.auth_response = auth_tok;
    resp.auth_response_len = sizeof(auth_tok);
    resp.database = "prod_db";
    resp.auth_plugin_name = "mysql_native_password";

    uint8_t out[256];
    size_t out_len = 0;
    assert(isurus_mysql_encode_handshake_resp41(out, sizeof(out), &out_len, 1u, &resp) == ISURUS_MYSQL_OK);

    isurus_mysql_frame_t frame;
    assert(isurus_mysql_decode_frame(out, out_len, 0u, &frame) == ISURUS_MYSQL_OK);
    assert(frame.seq_id == 1u);
    assert(frame.payload_len == out_len - 4u);

    const uint8_t* p = frame.payload;
    uint32_t encoded_flags = isurus_mysql_read_u32_le(p);
    assert((encoded_flags & ISURUS_MYSQL_CLIENT_PROTOCOL_41) != 0u);
    assert((encoded_flags & ISURUS_MYSQL_CLIENT_CONNECT_WITH_DB) != 0u);
    assert((encoded_flags & ISURUS_MYSQL_CLIENT_PLUGIN_AUTH) != 0u);
    assert(isurus_mysql_read_u32_le(p + 4u) == 16777215u);
    assert(p[8] == ISURUS_MYSQL_CHARSET_UTF8MB4);
    for (size_t i = 0; i < 23u; i++) {
        assert(p[9u + i] == 0u);
    }
    const uint8_t* cur = p + 32u;
    size_t rem = frame.payload_len - 32u;
    const char* s = NULL;
    size_t slen = 0;
    assert(isurus_mysql_r_cstr(&cur, &rem, &s, &slen) == ISURUS_MYSQL_OK && strcmp(s, "app_user") == 0);
    assert(rem >= 21u && cur[0] == 20u);
    assert(memcmp(cur + 1u, auth_tok, 20u) == 0);
    cur += 21u;
    rem -= 21u;
    assert(isurus_mysql_r_cstr(&cur, &rem, &s, &slen) == ISURUS_MYSQL_OK && strcmp(s, "prod_db") == 0);
    assert(isurus_mysql_r_cstr(&cur, &rem, &s, &slen) == ISURUS_MYSQL_OK && strcmp(s, "mysql_native_password") == 0);
    assert(rem == 0u);

    /* Reject missing username and undersized buffer */
    resp.username = NULL;
    assert(isurus_mysql_encode_handshake_resp41(out, sizeof(out), &out_len, 1u, &resp) == ISURUS_MYSQL_ERR_INVALID_ARG);
    resp.username = "u";
    assert(isurus_mysql_encode_handshake_resp41(out, 16u, &out_len, 1u, &resp) == ISURUS_MYSQL_ERR_BUF_SMALL);
}

static void test_commands(void) {
    uint8_t buf[128];
    size_t len = 0;
    isurus_mysql_frame_t frame;

    /* COM_QUERY */
    const char* sql = "SELECT id, name FROM users";
    assert(isurus_mysql_encode_com_query(buf, sizeof(buf), &len, 0u, sql, strlen(sql)) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_decode_frame(buf, len, 0u, &frame) == ISURUS_MYSQL_OK);
    assert(frame.seq_id == 0u);
    assert(frame.payload[0] == ISURUS_MYSQL_COM_QUERY);
    assert(frame.payload_len == 1u + strlen(sql));
    assert(memcmp(frame.payload + 1u, sql, strlen(sql)) == 0);

    /* COM_PING */
    assert(isurus_mysql_encode_com_ping(buf, sizeof(buf), &len, 0u) == ISURUS_MYSQL_OK);
    assert(len == 5u && buf[0] == 1u && buf[3] == 0u && buf[4] == ISURUS_MYSQL_COM_PING);

    /* COM_QUIT */
    assert(isurus_mysql_encode_com_quit(buf, sizeof(buf), &len, 0u) == ISURUS_MYSQL_OK);
    assert(len == 5u && buf[0] == 1u && buf[3] == 0u && buf[4] == ISURUS_MYSQL_COM_QUIT);

    /* COM_STMT_PREPARE */
    const char* psql = "SELECT * FROM items WHERE id = ?";
    assert(isurus_mysql_encode_com_stmt_prepare(buf, sizeof(buf), &len, 0u, psql, strlen(psql)) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_decode_frame(buf, len, 0u, &frame) == ISURUS_MYSQL_OK);
    assert(frame.payload[0] == ISURUS_MYSQL_COM_STMT_PREPARE);
    assert(memcmp(frame.payload + 1u, psql, strlen(psql)) == 0);

    /* COM_STMT_CLOSE */
    assert(isurus_mysql_encode_com_stmt_close(buf, sizeof(buf), &len, 0u, 0x01020304u) == ISURUS_MYSQL_OK);
    assert(len == 9u && buf[0] == 5u && buf[4] == ISURUS_MYSQL_COM_STMT_CLOSE);
    assert(isurus_mysql_read_u32_le(buf + 5u) == 0x01020304u);

    /* Undersized buffers */
    assert(isurus_mysql_encode_com_ping(buf, 4u, &len, 0u) == ISURUS_MYSQL_ERR_BUF_SMALL);
    assert(isurus_mysql_encode_com_quit(buf, 4u, &len, 0u) == ISURUS_MYSQL_ERR_BUF_SMALL);
    assert(isurus_mysql_encode_com_stmt_close(buf, 8u, &len, 0u, 1u) == ISURUS_MYSQL_ERR_BUF_SMALL);
}

static void test_ok_err_eof_packets(void) {
    /* OK_Packet */
    uint8_t ok_raw[64];
    test_buf_t tb = { ok_raw, sizeof(ok_raw), 0u };
    tb_u8(&tb, ISURUS_MYSQL_HDR_OK);
    tb_u8(&tb, 3u);       /* affected_rows = 3 */
    tb_u8(&tb, 0xFCu);    /* last_insert_id = 300 */
    tb_u16_le(&tb, 300u);
    tb_u16_le(&tb, 0x0002u); /* status_flags */
    tb_u16_le(&tb, 1u);      /* warnings */
    tb_append(&tb, "Records: 3", 10u);

    isurus_mysql_ok_t ok;
    assert(isurus_mysql_decode_ok(tb.data, tb.len, ISURUS_MYSQL_CLIENT_PROTOCOL_41, &ok) == ISURUS_MYSQL_OK);
    assert(ok.header == 0x00u);
    assert(ok.affected_rows == 3u);
    assert(ok.last_insert_id == 300u);
    assert(ok.status_flags == 0x0002u);
    assert(ok.warnings == 1u);
    assert(ok.info_len == 10u && memcmp(ok.info, "Records: 3", 10u) == 0);

    /* OK_Packet with 0xFE header when CLIENT_DEPRECATE_EOF is set */
    ok_raw[0] = ISURUS_MYSQL_HDR_EOF;
    assert(isurus_mysql_decode_ok(tb.data, tb.len,
                                  ISURUS_MYSQL_CLIENT_PROTOCOL_41 | ISURUS_MYSQL_CLIENT_DEPRECATE_EOF,
                                  &ok) == ISURUS_MYSQL_OK);
    assert(ok.header == ISURUS_MYSQL_HDR_EOF);
    assert(isurus_mysql_decode_ok(tb.data, tb.len, ISURUS_MYSQL_CLIENT_PROTOCOL_41, &ok) == ISURUS_MYSQL_ERR_WRONG_TYPE);
    assert(isurus_mysql_decode_ok(tb.data, 4u, ISURUS_MYSQL_CLIENT_PROTOCOL_41, &ok) == ISURUS_MYSQL_ERR_MALFORMED);

    /* ERR_Packet with SQLSTATE */
    uint8_t err_raw[64];
    test_buf_t eb = { err_raw, sizeof(err_raw), 0u };
    tb_u8(&eb, ISURUS_MYSQL_HDR_ERR);
    tb_u16_le(&eb, 1064u);
    tb_u8(&eb, '#');
    tb_append(&eb, "42000", 5u);
    tb_append(&eb, "syntax error", 12u);

    isurus_mysql_err_t err;
    assert(isurus_mysql_decode_err(eb.data, eb.len, ISURUS_MYSQL_CLIENT_PROTOCOL_41, &err) == ISURUS_MYSQL_OK);
    assert(err.error_code == 1064u);
    assert(err.has_sql_state && strcmp(err.sql_state, "42000") == 0);
    assert(err.error_message_len == 12u && memcmp(err.error_message, "syntax error", 12u) == 0);
    assert(isurus_mysql_decode_err(eb.data, 2u, ISURUS_MYSQL_CLIENT_PROTOCOL_41, &err) == ISURUS_MYSQL_ERR_MALFORMED);
    assert(isurus_mysql_decode_err(ok_raw, 5u, ISURUS_MYSQL_CLIENT_PROTOCOL_41, &err) == ISURUS_MYSQL_ERR_WRONG_TYPE);

    /* EOF_Packet */
    uint8_t eof_raw[5] = { ISURUS_MYSQL_HDR_EOF, 0x02u, 0x00u, 0x22u, 0x00u };
    isurus_mysql_eof_t eof;
    assert(isurus_mysql_decode_eof(eof_raw, sizeof(eof_raw), &eof) == ISURUS_MYSQL_OK);
    assert(eof.warnings == 2u);
    assert(eof.status_flags == 0x0022u);

    uint8_t eof_too_long[9] = { ISURUS_MYSQL_HDR_EOF, 0, 0, 0, 0, 0, 0, 0, 0 };
    assert(isurus_mysql_decode_eof(eof_too_long, sizeof(eof_too_long), &eof) == ISURUS_MYSQL_ERR_MALFORMED);
    assert(isurus_mysql_decode_eof(eof_raw, 3u, &eof) == ISURUS_MYSQL_ERR_MALFORMED);
}

static void test_col_def41_and_text_row(void) {
    uint8_t col_raw[128];
    test_buf_t cb = { col_raw, sizeof(col_raw), 0u };
    tb_lenenc_str(&cb, "def");
    tb_lenenc_str(&cb, "appdb");
    tb_lenenc_str(&cb, "users");
    tb_lenenc_str(&cb, "users");
    tb_lenenc_str(&cb, "email");
    tb_lenenc_str(&cb, "email_addr");
    tb_u8(&cb, 0x0Cu); /* length of fixed fields */
    tb_u16_le(&cb, (uint16_t)ISURUS_MYSQL_CHARSET_UTF8MB4);
    tb_u32_le(&cb, 1020u);
    tb_u8(&cb, 0xFDu); /* MYSQL_TYPE_VAR_STRING */
    tb_u16_le(&cb, 0x0001u); /* NOT_NULL_FLAG */
    tb_u8(&cb, 0u);    /* decimals */
    tb_zeros(&cb, 2u); /* filler */

    isurus_mysql_col_def41_t col;
    assert(isurus_mysql_decode_col_def41(cb.data, cb.len, &col) == ISURUS_MYSQL_OK);
    assert(col.catalog.len == 3u && memcmp(col.catalog.data, "def", 3u) == 0);
    assert(col.schema.len == 5u && memcmp(col.schema.data, "appdb", 5u) == 0);
    assert(col.table.len == 5u && memcmp(col.table.data, "users", 5u) == 0);
    assert(col.name.len == 5u && memcmp(col.name.data, "email", 5u) == 0);
    assert(col.org_name.len == 10u && memcmp(col.org_name.data, "email_addr", 10u) == 0);
    assert(col.charset == ISURUS_MYSQL_CHARSET_UTF8MB4);
    assert(col.column_length == 1020u);
    assert(col.column_type == 0xFDu);
    assert(col.flags == 0x0001u);
    assert(col.decimals == 0u);

    /* Truncated ColumnDefinition41 rejected */
    assert(isurus_mysql_decode_col_def41(cb.data, cb.len - 4u, &col) == ISURUS_MYSQL_ERR_MALFORMED);

    /* Text Resultset Row: NULL (0xFB), empty string (0x00), value ("alice@example.com") */
    uint8_t row_raw[64];
    isurus_mysql_writer_t rw = { row_raw, sizeof(row_raw), 0u };
    assert(isurus_mysql_write_lenenc_str(&rw, NULL, 0u, true) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_write_lenenc_str(&rw, (const uint8_t*)"", 0u, false) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_write_lenenc_str(&rw, (const uint8_t*)"alice@example.com", 17u, false) == ISURUS_MYSQL_OK);

    isurus_mysql_row_iter_t it;
    isurus_mysql_row_init(&it, row_raw, rw.pos, 3u);
    isurus_mysql_bytes_t cell;

    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_OK);
    assert(cell.is_null && cell.data == NULL && cell.len == 0u);

    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_OK);
    assert(!cell.is_null && cell.len == 0u);

    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_OK);
    assert(!cell.is_null && cell.len == 17u && memcmp(cell.data, "alice@example.com", 17u) == 0);

    assert(isurus_mysql_row_done(&it));
    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_ERR_MALFORMED);

    /* Truncated row rejected */
    isurus_mysql_row_init(&it, row_raw, rw.pos - 5u, 3u);
    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_OK);
    assert(isurus_mysql_row_next(&it, &cell) == ISURUS_MYSQL_ERR_MALFORMED);
}

int main(void) {
    RUN_TEST(test_rt_coexistence);
    RUN_TEST(test_packet_framing);
    RUN_TEST(test_lenenc_int_edge_cases);
    RUN_TEST(test_lenenc_str_edge_cases);
    RUN_TEST(test_handshake_v10_and_response41);
    RUN_TEST(test_commands);
    RUN_TEST(test_ok_err_eof_packets);
    RUN_TEST(test_col_def41_and_text_row);
    printf("All %d MySQL wire codec tests passed.\n", tests_passed);
    return 0;
}
