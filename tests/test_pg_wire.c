#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Verify clean coexistence when included after isurus_rt.h */
#include "isurus_rt.h"
#include "isurus_pg_wire.h"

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
    if (n > 0) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
}

static void tb_u8(test_buf_t* b, uint8_t v) {
    tb_append(b, &v, 1u);
}

static void tb_u16(test_buf_t* b, uint16_t v) {
    uint8_t tmp[2];
    isurus_pg_write_u16_be(tmp, v);
    tb_append(b, tmp, 2u);
}

static void tb_i16(test_buf_t* b, int16_t v) {
    tb_u16(b, (uint16_t)v);
}

static void tb_u32(test_buf_t* b, uint32_t v) {
    uint8_t tmp[4];
    isurus_pg_write_u32_be(tmp, v);
    tb_append(b, tmp, 4u);
}

static void tb_i32(test_buf_t* b, int32_t v) {
    tb_u32(b, (uint32_t)v);
}

static void tb_cstr(test_buf_t* b, const char* s) {
    tb_append(b, s, strlen(s) + 1u);
}

static void tb_wrap_be(test_buf_t* out, uint8_t type, const uint8_t* payload, size_t payload_len) {
    tb_u8(out, type);
    tb_u32(out, (uint32_t)(4u + payload_len));
    tb_append(out, payload, payload_len);
}

static void test_rt_coexistence(void) {
    /* Confirm runtime symbols remain usable alongside isurus_pg_wire.h */
    uint8_t buf[64];
    size_t len = 0;
    assert(isurus_pg_encode_sync(buf, sizeof(buf), &len) == ISURUS_PG_OK);
    assert(len == 5u);
    assert(isurus_ct_eq_mem(buf, buf, len));
}

static void test_encode_startup(void) {
    uint8_t buf[256];
    size_t len = 0;
    isurus_pg_param_kv_t extra[1] = { { "client_encoding", "UTF8" } };

    assert(isurus_pg_encode_startup(buf, sizeof(buf), &len,
                                    "postgres", "appdb", "isurus-cli",
                                    extra, 1u) == ISURUS_PG_OK);
    assert(len >= 9u);
    assert(isurus_pg_read_u32_be(buf) == (uint32_t)len);
    assert(isurus_pg_read_u32_be(buf + 4u) == 0x00030000u);

    const uint8_t* cur = buf + 8u;
    size_t rem = len - 8u;
    const char* s = NULL;
    size_t slen = 0;
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "user") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "postgres") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "database") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "appdb") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "application_name") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "isurus-cli") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "client_encoding") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, &slen) == ISURUS_PG_OK && strcmp(s, "UTF8") == 0);
    assert(rem == 1u && cur[0] == 0u);

    /* Reject missing user or undersized buffer */
    assert(isurus_pg_encode_startup(buf, sizeof(buf), &len, NULL, "db", NULL, NULL, 0u) == ISURUS_PG_ERR_INVALID_ARG);
    assert(isurus_pg_encode_startup(buf, 8u, &len, "postgres", NULL, NULL, NULL, 0u) == ISURUS_PG_ERR_BUF_SMALL);
}

static void test_encode_password_and_query(void) {
    uint8_t buf[128];
    size_t len = 0;

    assert(isurus_pg_encode_password(buf, sizeof(buf), &len, "s3cr3t") == ISURUS_PG_OK);
    assert(buf[0] == 'p');
    assert(isurus_pg_read_u32_be(buf + 1u) == 4u + 7u);
    assert(memcmp(buf + 5u, "s3cr3t\0", 7u) == 0);
    assert(len == 12u);

    const uint8_t sasl_bytes[] = { 'r', '=', 'n', 'o', 'n', 'c', 'e' };
    assert(isurus_pg_encode_password_bytes(buf, sizeof(buf), &len, sasl_bytes, sizeof(sasl_bytes)) == ISURUS_PG_OK);
    assert(buf[0] == 'p');
    assert(isurus_pg_read_u32_be(buf + 1u) == 4u + sizeof(sasl_bytes));
    assert(memcmp(buf + 5u, sasl_bytes, sizeof(sasl_bytes)) == 0);

    assert(isurus_pg_encode_query(buf, sizeof(buf), &len, "SELECT 1;") == ISURUS_PG_OK);
    assert(buf[0] == 'Q');
    assert(isurus_pg_read_u32_be(buf + 1u) == 4u + 10u);
    assert(memcmp(buf + 5u, "SELECT 1;\0", 10u) == 0);
    assert(len == 15u);
}

static void test_encode_extended_and_terminate(void) {
    uint8_t buf[256];
    size_t len = 0;

    /* Parse ('P') */
    uint32_t oids[2] = { 23u, 25u }; /* int4, text */
    assert(isurus_pg_encode_parse(buf, sizeof(buf), &len, "stmt1", "SELECT $1, $2", oids, 2u) == ISURUS_PG_OK);
    assert(buf[0] == 'P');
    assert(isurus_pg_read_u32_be(buf + 1u) == (uint32_t)(len - 1u));
    const uint8_t* cur = buf + 5u;
    size_t rem = len - 5u;
    const char* s = NULL;
    assert(isurus_pg_read_cstr(&cur, &rem, &s, NULL) == ISURUS_PG_OK && strcmp(s, "stmt1") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, NULL) == ISURUS_PG_OK && strcmp(s, "SELECT $1, $2") == 0);
    assert(rem == 2u + 8u);
    assert(isurus_pg_read_u16_be(cur) == 2u);
    assert(isurus_pg_read_u32_be(cur + 2u) == 23u);
    assert(isurus_pg_read_u32_be(cur + 6u) == 25u);

    /* Bind ('B') with SQL NULL, empty string, and value */
    int16_t pfmts[1] = { ISURUS_PG_FMT_TEXT };
    int16_t rfmts[2] = { ISURUS_PG_FMT_TEXT, ISURUS_PG_FMT_BINARY };
    const uint8_t val_hi[] = { 'h', 'i' };
    const uint8_t val_empty[1] = { 0 };
    isurus_pg_bind_param_t params[3] = {
        { NULL, 0u },          /* SQL NULL -> -1 */
        { val_empty, 0u },     /* empty string -> 0 */
        { val_hi, 2u }         /* "hi" -> 2 */
    };
    assert(isurus_pg_encode_bind(buf, sizeof(buf), &len, "p1", "stmt1",
                                 pfmts, 1u, params, 3u, rfmts, 2u) == ISURUS_PG_OK);
    assert(buf[0] == 'B');
    assert(isurus_pg_read_u32_be(buf + 1u) == (uint32_t)(len - 1u));
    cur = buf + 5u;
    rem = len - 5u;
    assert(isurus_pg_read_cstr(&cur, &rem, &s, NULL) == ISURUS_PG_OK && strcmp(s, "p1") == 0);
    assert(isurus_pg_read_cstr(&cur, &rem, &s, NULL) == ISURUS_PG_OK && strcmp(s, "stmt1") == 0);
    assert(isurus_pg_read_u16_be(cur) == 1u);
    assert(isurus_pg_read_i16_be(cur + 2u) == ISURUS_PG_FMT_TEXT);
    assert(isurus_pg_read_u16_be(cur + 4u) == 3u);
    assert(isurus_pg_read_i32_be(cur + 6u) == -1);
    assert(isurus_pg_read_i32_be(cur + 10u) == 0);
    assert(isurus_pg_read_i32_be(cur + 14u) == 2);
    assert(memcmp(cur + 18u, "hi", 2u) == 0);
    assert(isurus_pg_read_u16_be(cur + 20u) == 2u);
    assert(isurus_pg_read_i16_be(cur + 22u) == ISURUS_PG_FMT_TEXT);
    assert(isurus_pg_read_i16_be(cur + 24u) == ISURUS_PG_FMT_BINARY);
    assert(rem == 26u);

    /* Describe ('D') */
    assert(isurus_pg_encode_describe(buf, sizeof(buf), &len, 'S', "stmt1") == ISURUS_PG_OK);
    assert(buf[0] == 'D' && buf[5] == 'S' && strcmp((const char*)(buf + 6u), "stmt1") == 0);
    assert(isurus_pg_encode_describe(buf, sizeof(buf), &len, 'P', "p1") == ISURUS_PG_OK);
    assert(buf[0] == 'D' && buf[5] == 'P' && strcmp((const char*)(buf + 6u), "p1") == 0);
    assert(isurus_pg_encode_describe(buf, sizeof(buf), &len, 'X', "bad") == ISURUS_PG_ERR_INVALID_ARG);

    /* Execute ('E') */
    assert(isurus_pg_encode_execute(buf, sizeof(buf), &len, "p1", 100u) == ISURUS_PG_OK);
    assert(buf[0] == 'E' && isurus_pg_read_u32_be(buf + 1u) == 4u + 3u + 4u);
    assert(strcmp((const char*)(buf + 5u), "p1") == 0);
    assert(isurus_pg_read_u32_be(buf + 8u) == 100u);

    /* Sync ('S') */
    assert(isurus_pg_encode_sync(buf, sizeof(buf), &len) == ISURUS_PG_OK);
    assert(len == 5u && buf[0] == 'S' && isurus_pg_read_u32_be(buf + 1u) == 4u);

    /* Terminate ('X') */
    assert(isurus_pg_encode_terminate(buf, sizeof(buf), &len) == ISURUS_PG_OK);
    assert(len == 5u && buf[0] == 'X' && isurus_pg_read_u32_be(buf + 1u) == 4u);
}

static void test_frame_header_validation(void) {
    isurus_pg_frame_t frame;
    uint8_t buf[32] = {0};

    /* Truncated header */
    assert(isurus_pg_parse_frame(buf, 0u, 1024u, &frame) == ISURUS_PG_NEED_MORE);
    assert(isurus_pg_parse_frame(buf, 4u, 1024u, &frame) == ISURUS_PG_NEED_MORE);

    /* Invalid length < 4 */
    buf[0] = 'Z';
    isurus_pg_write_u32_be(buf + 1u, 3u);
    assert(isurus_pg_parse_frame(buf, 10u, 1024u, &frame) == ISURUS_PG_ERR_INVALID_LEN);
    isurus_pg_write_u32_be(buf + 1u, 0u);
    assert(isurus_pg_parse_frame(buf, 10u, 1024u, &frame) == ISURUS_PG_ERR_INVALID_LEN);

    /* Oversized length > max_msg_size */
    isurus_pg_write_u32_be(buf + 1u, 1025u);
    assert(isurus_pg_parse_frame(buf, 10u, 1024u, &frame) == ISURUS_PG_ERR_INVALID_LEN);

    /* Truncated payload */
    isurus_pg_write_u32_be(buf + 1u, 10u);
    assert(isurus_pg_parse_frame(buf, 10u, 1024u, &frame) == ISURUS_PG_NEED_MORE);
    assert(isurus_pg_parse_frame(buf, 11u, 1024u, &frame) == ISURUS_PG_OK);
    assert(frame.type == 'Z' && frame.msg_len == 10u && frame.payload_len == 6u && frame.total_len == 11u);
}

static void test_decode_auth_variants(void) {
    uint8_t pmem[128], fmem[256];
    isurus_pg_frame_t frame;
    isurus_pg_auth_t auth;

    /* AuthOk (0) */
    test_buf_t p = { pmem, sizeof(pmem), 0 };
    test_buf_t f = { fmem, sizeof(fmem), 0 };
    tb_u32(&p, ISURUS_PG_AUTH_OK);
    tb_wrap_be(&f, 'R', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK);
    assert(auth.auth_code == ISURUS_PG_AUTH_OK);

    /* AuthCleartextPassword (3) */
    p.len = 0; f.len = 0;
    tb_u32(&p, ISURUS_PG_AUTH_CLEARTEXT);
    tb_wrap_be(&f, 'R', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK);
    assert(auth.auth_code == ISURUS_PG_AUTH_CLEARTEXT);

    /* AuthMD5Password (5) */
    p.len = 0; f.len = 0;
    const uint8_t salt[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    tb_u32(&p, ISURUS_PG_AUTH_MD5);
    tb_append(&p, salt, 4u);
    tb_wrap_be(&f, 'R', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK);
    assert(auth.auth_code == ISURUS_PG_AUTH_MD5);
    assert(memcmp(auth.md5_salt, salt, 4u) == 0);

    /* AuthSASL (10) */
    p.len = 0; f.len = 0;
    tb_u32(&p, ISURUS_PG_AUTH_SASL);
    tb_cstr(&p, "SCRAM-SHA-256");
    tb_cstr(&p, "SCRAM-SHA-256-PLUS");
    tb_u8(&p, 0u);
    tb_wrap_be(&f, 'R', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK);
    assert(auth.auth_code == ISURUS_PG_AUTH_SASL);
    isurus_pg_sasl_iter_t it;
    const char* mech = NULL;
    assert(isurus_pg_sasl_iter_init(&auth, &it) == ISURUS_PG_OK);
    assert(isurus_pg_sasl_iter_next(&it, &mech, NULL) == ISURUS_PG_OK && strcmp(mech, "SCRAM-SHA-256") == 0);
    assert(isurus_pg_sasl_iter_next(&it, &mech, NULL) == ISURUS_PG_OK && strcmp(mech, "SCRAM-SHA-256-PLUS") == 0);
    assert(isurus_pg_sasl_iter_next(&it, &mech, NULL) == ISURUS_PG_NEED_MORE);

    /* AuthSASLContinue (11) */
    p.len = 0; f.len = 0;
    const char* cont = "r=abc,s=xyz,i=4096";
    tb_u32(&p, ISURUS_PG_AUTH_SASL_CONTINUE);
    tb_append(&p, cont, strlen(cont));
    tb_wrap_be(&f, 'R', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK);
    assert(auth.auth_code == ISURUS_PG_AUTH_SASL_CONTINUE);
    assert(auth.data_len == strlen(cont) && memcmp(auth.data, cont, auth.data_len) == 0);

    /* AuthSASLFinal (12) */
    p.len = 0; f.len = 0;
    const char* fin = "v=sig";
    tb_u32(&p, ISURUS_PG_AUTH_SASL_FINAL);
    tb_append(&p, fin, strlen(fin));
    tb_wrap_be(&f, 'R', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_auth(&frame, &auth) == ISURUS_PG_OK);
    assert(auth.auth_code == ISURUS_PG_AUTH_SASL_FINAL);
    assert(auth.data_len == strlen(fin) && memcmp(auth.data, fin, auth.data_len) == 0);
}

static void test_decode_session_messages(void) {
    uint8_t pmem[128], fmem[256];
    isurus_pg_frame_t frame;

    /* ParameterStatus ('S') */
    test_buf_t p = { pmem, sizeof(pmem), 0 };
    test_buf_t f = { fmem, sizeof(fmem), 0 };
    tb_cstr(&p, "server_version");
    tb_cstr(&p, "16.4");
    tb_wrap_be(&f, 'S', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    isurus_pg_param_status_t ps;
    assert(isurus_pg_decode_param_status(&frame, &ps) == ISURUS_PG_OK);
    assert(strcmp(ps.name, "server_version") == 0 && strcmp(ps.value, "16.4") == 0);

    /* BackendKeyData ('K') */
    p.len = 0; f.len = 0;
    tb_u32(&p, 4242u);
    tb_u32(&p, 0xCAFEBABEu);
    tb_wrap_be(&f, 'K', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    isurus_pg_backend_key_t bk;
    assert(isurus_pg_decode_backend_key_data(&frame, &bk) == ISURUS_PG_OK);
    assert(bk.pid == 4242u && bk.secret_key == 0xCAFEBABEu);

    /* ReadyForQuery ('Z') */
    const char statuses[3] = { 'I', 'T', 'E' };
    for (int i = 0; i < 3; i++) {
        p.len = 0; f.len = 0;
        tb_u8(&p, (uint8_t)statuses[i]);
        tb_wrap_be(&f, 'Z', p.data, p.len);
        assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
        isurus_pg_ready_t rdy;
        assert(isurus_pg_decode_ready_for_query(&frame, &rdy) == ISURUS_PG_OK);
        assert(rdy.tx_status == statuses[i]);
    }
    p.len = 0; f.len = 0;
    tb_u8(&p, 'X');
    tb_wrap_be(&f, 'Z', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    isurus_pg_ready_t bad_rdy;
    assert(isurus_pg_decode_ready_for_query(&frame, &bad_rdy) == ISURUS_PG_ERR_MALFORMED);

    /* CommandComplete ('C') */
    p.len = 0; f.len = 0;
    tb_cstr(&p, "SELECT 2");
    tb_wrap_be(&f, 'C', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    isurus_pg_cmd_complete_t cc;
    assert(isurus_pg_decode_cmd_complete(&frame, &cc) == ISURUS_PG_OK);
    assert(strcmp(cc.tag, "SELECT 2") == 0);
}

static void test_decode_row_description_and_data_row(void) {
    uint8_t pmem[256], fmem[256];
    isurus_pg_frame_t frame;

    /* RowDescription ('T') with 2 columns */
    test_buf_t p = { pmem, sizeof(pmem), 0 };
    test_buf_t f = { fmem, sizeof(fmem), 0 };
    tb_u16(&p, 2u);
    tb_cstr(&p, "id");
    tb_u32(&p, 16384u); tb_i16(&p, 1); tb_u32(&p, 23u); tb_i16(&p, 4); tb_i32(&p, -1); tb_i16(&p, 1);
    tb_cstr(&p, "note");
    tb_u32(&p, 16384u); tb_i16(&p, 2); tb_u32(&p, 25u); tb_i16(&p, -1); tb_i32(&p, -1); tb_i16(&p, 0);
    tb_wrap_be(&f, 'T', p.data, p.len);

    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    isurus_pg_row_desc_iter_t rit;
    isurus_pg_field_desc_t fd;
    assert(isurus_pg_row_desc_init(&frame, &rit) == ISURUS_PG_OK);
    assert(rit.num_fields == 2u);
    assert(isurus_pg_row_desc_next(&rit, &fd) == ISURUS_PG_OK);
    assert(strcmp(fd.name, "id") == 0 && fd.table_oid == 16384u && fd.attr_num == 1 &&
           fd.type_oid == 23u && fd.type_size == 4 && fd.type_mod == -1 && fd.format_code == 1);
    assert(isurus_pg_row_desc_next(&rit, &fd) == ISURUS_PG_OK);
    assert(strcmp(fd.name, "note") == 0 && fd.type_oid == 25u && fd.type_size == -1 && fd.format_code == 0);
    assert(isurus_pg_row_desc_next(&rit, &fd) == ISURUS_PG_NEED_MORE);

    /* DataRow ('D'): NULL (-1) vs empty string (0) vs byte slice */
    p.len = 0; f.len = 0;
    tb_u16(&p, 3u);
    tb_i32(&p, -1);                       /* col 0: SQL NULL */
    tb_i32(&p, 0);                        /* col 1: empty non-NULL string */
    tb_i32(&p, 5);                        /* col 2: "hello" */
    tb_append(&p, "hello", 5u);
    tb_wrap_be(&f, 'D', p.data, p.len);

    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    isurus_pg_data_row_iter_t dit;
    isurus_pg_bytes_t col;
    assert(isurus_pg_data_row_init(&frame, &dit) == ISURUS_PG_OK);
    assert(dit.num_cols == 3u);

    assert(isurus_pg_data_row_next(&dit, &col) == ISURUS_PG_OK);
    assert(col.is_null == true && col.data == NULL && col.len == 0u);

    assert(isurus_pg_data_row_next(&dit, &col) == ISURUS_PG_OK);
    assert(col.is_null == false && col.data != NULL && col.len == 0u);

    assert(isurus_pg_data_row_next(&dit, &col) == ISURUS_PG_OK);
    assert(col.is_null == false && col.len == 5u && memcmp(col.data, "hello", 5u) == 0);

    assert(isurus_pg_data_row_next(&dit, &col) == ISURUS_PG_NEED_MORE);

    /* Malformed DataRow: invalid negative length -2 */
    p.len = 0; f.len = 0;
    tb_u16(&p, 1u);
    tb_i32(&p, -2);
    tb_wrap_be(&f, 'D', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_data_row_init(&frame, &dit) == ISURUS_PG_OK);
    assert(isurus_pg_data_row_next(&dit, &col) == ISURUS_PG_ERR_MALFORMED);

    /* Malformed DataRow: declared length exceeds remaining payload */
    p.len = 0; f.len = 0;
    tb_u16(&p, 1u);
    tb_i32(&p, 10);
    tb_append(&p, "abc", 3u);
    tb_wrap_be(&f, 'D', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_data_row_init(&frame, &dit) == ISURUS_PG_OK);
    assert(isurus_pg_data_row_next(&dit, &col) == ISURUS_PG_ERR_MALFORMED);
}

static void test_decode_error_and_notice(void) {
    uint8_t pmem[256], fmem[256];
    isurus_pg_frame_t frame;
    isurus_pg_error_t err;

    test_buf_t p = { pmem, sizeof(pmem), 0 };
    test_buf_t f = { fmem, sizeof(fmem), 0 };
    tb_u8(&p, 'S'); tb_cstr(&p, "ERROR");
    tb_u8(&p, 'V'); tb_cstr(&p, "ERROR");
    tb_u8(&p, 'C'); tb_cstr(&p, "42P01");
    tb_u8(&p, 'M'); tb_cstr(&p, "relation \"nope\" does not exist");
    tb_u8(&p, 'D'); tb_cstr(&p, "missing table");
    tb_u8(&p, 'H'); tb_cstr(&p, "check schema");
    tb_u8(&p, 'P'); tb_cstr(&p, "15");
    tb_u8(&p, 'F'); tb_cstr(&p, "parse_relation.c"); /* ignored unknown field */
    tb_u8(&p, 0u);
    tb_wrap_be(&f, 'E', p.data, p.len);

    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_error_or_notice(&frame, &err) == ISURUS_PG_OK);
    assert(err.is_error == true);
    assert(strcmp(err.severity, "ERROR") == 0);
    assert(strcmp(err.severity_nonloc, "ERROR") == 0);
    assert(strcmp(err.code, "42P01") == 0);
    assert(strcmp(err.message, "relation \"nope\" does not exist") == 0);
    assert(strcmp(err.detail, "missing table") == 0);
    assert(strcmp(err.hint, "check schema") == 0);
    assert(strcmp(err.position, "15") == 0);

    /* NoticeResponse ('N') */
    p.len = 0; f.len = 0;
    tb_u8(&p, 'S'); tb_cstr(&p, "NOTICE");
    tb_u8(&p, 'M'); tb_cstr(&p, "table already exists");
    tb_u8(&p, 0u);
    tb_wrap_be(&f, 'N', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_error_or_notice(&frame, &err) == ISURUS_PG_OK);
    assert(err.is_error == false);
    assert(strcmp(err.severity, "NOTICE") == 0);
    assert(strcmp(err.message, "table already exists") == 0);

    /* Unterminated ErrorResponse rejected */
    p.len = 0; f.len = 0;
    tb_u8(&p, 'S'); tb_cstr(&p, "ERROR");
    tb_wrap_be(&f, 'E', p.data, p.len);
    assert(isurus_pg_parse_frame(f.data, f.len, 0u, &frame) == ISURUS_PG_OK);
    assert(isurus_pg_decode_error_or_notice(&frame, &err) == ISURUS_PG_ERR_MALFORMED);
}

int main(void) {
    RUN_TEST(test_rt_coexistence);
    RUN_TEST(test_encode_startup);
    RUN_TEST(test_encode_password_and_query);
    RUN_TEST(test_encode_extended_and_terminate);
    RUN_TEST(test_frame_header_validation);
    RUN_TEST(test_decode_auth_variants);
    RUN_TEST(test_decode_session_messages);
    RUN_TEST(test_decode_row_description_and_data_row);
    RUN_TEST(test_decode_error_and_notice);
    printf("All %d tests passed.\n", tests_passed);
    return 0;
}
