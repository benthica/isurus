#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_h2_proto.h"

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
} while (0)

static void test_static_table(void) {
    const char* name = NULL;
    const char* val = NULL;
    size_t nl = 0U, vl = 0U;

    /* Index 0 is invalid */
    assert(isurus_hpack_lookup(NULL, 0U, &name, &nl, &val, &vl) == ISURUS_HPACK_ERR_INVALID_IDX);

    /* Spot-check start, middle, end of all 61 entries */
    assert(isurus_hpack_lookup(NULL, 1U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 10U && memcmp(name, ":authority", 10U) == 0 && vl == 0U);

    assert(isurus_hpack_lookup(NULL, 2U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 7U && memcmp(name, ":method", 7U) == 0 && vl == 3U && memcmp(val, "GET", 3U) == 0);

    assert(isurus_hpack_lookup(NULL, 8U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 7U && memcmp(name, ":status", 7U) == 0 && vl == 3U && memcmp(val, "200", 3U) == 0);

    assert(isurus_hpack_lookup(NULL, 16U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 15U && memcmp(name, "accept-encoding", 15U) == 0);
    assert(vl == 13U && memcmp(val, "gzip, deflate", 13U) == 0);

    assert(isurus_hpack_lookup(NULL, 61U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 16U && memcmp(name, "www-authenticate", 16U) == 0 && vl == 0U);

    /* Index 62 with no dynamic table is invalid */
    assert(isurus_hpack_lookup(NULL, 62U, &name, &nl, &val, &vl) == ISURUS_HPACK_ERR_INVALID_IDX);
}

static void test_integer_prefix_rfc7541_c1(void) {
    uint8_t buf[16];
    size_t out_len = 0U, consumed = 0U;
    uint64_t val = 0U;

    /* C.1.1: 10 using a 5-bit prefix -> 0x0A */
    assert(isurus_hpack_encode_int(10U, 5U, 0x00U, buf, sizeof(buf), &out_len) == ISURUS_HPACK_OK);
    assert(out_len == 1U && buf[0] == 0x0AU);
    assert(isurus_hpack_decode_int(buf, out_len, 5U, &val, &consumed) == ISURUS_HPACK_OK);
    assert(val == 10U && consumed == 1U);

    /* C.1.2: 1337 using a 5-bit prefix -> 0x1F 0x9A 0x0A */
    assert(isurus_hpack_encode_int(1337U, 5U, 0x00U, buf, sizeof(buf), &out_len) == ISURUS_HPACK_OK);
    assert(out_len == 3U && buf[0] == 0x1FU && buf[1] == 0x9AU && buf[2] == 0x0AU);
    assert(isurus_hpack_decode_int(buf, out_len, 5U, &val, &consumed) == ISURUS_HPACK_OK);
    assert(val == 1337U && consumed == 3U);

    /* C.1.3: 42 starting at an octet boundary (8-bit prefix) -> 0x2A */
    assert(isurus_hpack_encode_int(42U, 8U, 0x00U, buf, sizeof(buf), &out_len) == ISURUS_HPACK_OK);
    assert(out_len == 1U && buf[0] == 0x2AU);
    assert(isurus_hpack_decode_int(buf, out_len, 8U, &val, &consumed) == ISURUS_HPACK_OK);
    assert(val == 42U && consumed == 1U);

    /* UINT64_MAX round-trip */
    assert(isurus_hpack_encode_int(UINT64_MAX, 5U, 0x20U, buf, sizeof(buf), &out_len) == ISURUS_HPACK_OK);
    assert((buf[0] & 0xE0U) == 0x20U);
    assert(isurus_hpack_decode_int(buf, out_len, 5U, &val, &consumed) == ISURUS_HPACK_OK);
    assert(val == UINT64_MAX && consumed == out_len);

    /* Truncated multi-byte integer rejected */
    assert(isurus_hpack_decode_int(buf, out_len - 1U, 5U, &val, &consumed) == ISURUS_HPACK_ERR_TRUNCATED);

    /* Overflow (UINT64_MAX + 1) rejected */
    static const uint8_t ovf_bytes[] = {
        0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02
    };
    assert(isurus_hpack_decode_int(ovf_bytes, sizeof(ovf_bytes), 5U, &val, &consumed) == ISURUS_HPACK_ERR_OVERFLOW);

    /* Invalid prefix bits */
    assert(isurus_hpack_encode_int(1U, 0U, 0x00U, buf, sizeof(buf), &out_len) == ISURUS_HPACK_ERR_ARG);
    assert(isurus_hpack_decode_int(buf, 1U, 9U, &val, &consumed) == ISURUS_HPACK_ERR_ARG);
}

static void test_literal_headers_rfc7541_c2(void) {
    isurus_hpack_table enc, dec;
    isurus_hpack_table_init(&enc, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);
    isurus_hpack_table_init(&dec, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);

    uint8_t wire[128];
    size_t wire_len = 0U, consumed = 0U;
    char nbuf[64], vbuf[64];
    isurus_hpack_decoded hdr;

    /* C.2.1: Literal Header Field with Indexing */
    static const uint8_t c2_1[] = {
        0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79,
        0x0d, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x68, 0x65, 0x61, 0x64,
        0x65, 0x72
    };
    assert(isurus_hpack_encode_literal_indexed(&enc, "custom-key", 10U, "custom-header", 13U,
                                               wire, sizeof(wire), &wire_len) == ISURUS_HPACK_OK);
    assert(wire_len == sizeof(c2_1) && memcmp(wire, c2_1, sizeof(c2_1)) == 0);
    assert(enc.count == 1U && enc.size == (10U + 13U + 32U));

    assert(isurus_hpack_decode_one(&dec, c2_1, sizeof(c2_1), nbuf, sizeof(nbuf),
                                   vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
    assert(consumed == sizeof(c2_1) && !hdr.never_indexed && !hdr.is_table_size_update);
    assert(hdr.name_len == 10U && memcmp(nbuf, "custom-key", 10U) == 0);
    assert(hdr.value_len == 13U && memcmp(vbuf, "custom-header", 13U) == 0);
    assert(dec.count == 1U && dec.size == 55U);

    /* C.2.2: Literal Header Field without Indexing (:path: /sample/path) */
    static const uint8_t c2_2[] = {
        0x04, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2f, 0x70, 0x61,
        0x74, 0x68
    };
    assert(isurus_hpack_encode_literal_without_indexing(&enc, ":path", 5U, "/sample/path", 12U,
                                                        wire, sizeof(wire), &wire_len) == ISURUS_HPACK_OK);
    assert(wire_len == sizeof(c2_2) && memcmp(wire, c2_2, sizeof(c2_2)) == 0);
    assert(enc.count == 1U); /* must NOT insert into dynamic table */

    assert(isurus_hpack_decode_one(&dec, c2_2, sizeof(c2_2), nbuf, sizeof(nbuf),
                                   vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
    assert(consumed == sizeof(c2_2) && !hdr.never_indexed);
    assert(hdr.name_len == 5U && memcmp(nbuf, ":path", 5U) == 0);
    assert(hdr.value_len == 12U && memcmp(vbuf, "/sample/path", 12U) == 0);
    assert(dec.count == 1U);

    /* C.2.3: Literal Header Field Never Indexed (password: secret) */
    static const uint8_t c2_3[] = {
        0x10, 0x08, 0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64,
        0x06, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74
    };
    assert(isurus_hpack_encode_literal_never_indexed(&enc, "password", 8U, "secret", 6U,
                                                     wire, sizeof(wire), &wire_len) == ISURUS_HPACK_OK);
    assert(wire_len == sizeof(c2_3) && memcmp(wire, c2_3, sizeof(c2_3)) == 0);
    assert(enc.count == 1U);

    assert(isurus_hpack_decode_one(&dec, c2_3, sizeof(c2_3), nbuf, sizeof(nbuf),
                                   vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
    assert(consumed == sizeof(c2_3) && hdr.never_indexed);
    assert(hdr.name_len == 8U && memcmp(nbuf, "password", 8U) == 0);
    assert(hdr.value_len == 6U && memcmp(vbuf, "secret", 6U) == 0);
    assert(dec.count == 1U);

    /* C.2.4: Indexed Header Field (:method: GET -> 0x82) */
    static const uint8_t c2_4[] = { 0x82 };
    assert(isurus_hpack_encode_indexed(2U, wire, sizeof(wire), &wire_len) == ISURUS_HPACK_OK);
    assert(wire_len == 1U && wire[0] == 0x82U);
    assert(isurus_hpack_decode_one(&dec, c2_4, sizeof(c2_4), nbuf, sizeof(nbuf),
                                   vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
    assert(consumed == 1U && hdr.name_len == 7U && memcmp(nbuf, ":method", 7U) == 0);
    assert(hdr.value_len == 3U && memcmp(vbuf, "GET", 3U) == 0);

    /* Huffman string (H=1) rejected cleanly */
    static const uint8_t huff_lit[] = { 0x40, 0x81, 0x00, 0x00 };
    assert(isurus_hpack_decode_one(&dec, huff_lit, sizeof(huff_lit), nbuf, sizeof(nbuf),
                                   vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_ERR_HUFFMAN);

    isurus_hpack_table_free(&enc);
    isurus_hpack_table_free(&dec);
}

static void decode_block_assert(
    isurus_hpack_table* dec,
    const uint8_t*      wire,
    size_t              wire_len,
    const char* const*  exp_names,
    const char* const*  exp_vals,
    size_t              exp_count
) {
    size_t pos = 0U;
    char nbuf[128], vbuf[128];
    for (size_t i = 0U; i < exp_count; i++) {
        isurus_hpack_decoded hdr;
        size_t consumed = 0U;
        assert(isurus_hpack_decode_one(dec, wire + pos, wire_len - pos, nbuf, sizeof(nbuf),
                                       vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
        pos += consumed;
        assert(hdr.name_len == strlen(exp_names[i]));
        assert(memcmp(nbuf, exp_names[i], hdr.name_len) == 0);
        assert(hdr.value_len == strlen(exp_vals[i]));
        assert(memcmp(vbuf, exp_vals[i], hdr.value_len) == 0);
    }
    assert(pos == wire_len);
}

static void test_requests_rfc7541_c3(void) {
    isurus_hpack_table enc, dec;
    isurus_hpack_table_init(&enc, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);
    isurus_hpack_table_init(&dec, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);

    uint8_t wire[128];
    size_t pos = 0U, n = 0U;

    /* C.3.1: First Request */
    static const uint8_t c3_1[] = {
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d
    };
    assert(isurus_hpack_encode_literal_indexed(&enc, ":method", 7U, "GET", 3U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":scheme", 7U, "http", 4U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":path", 5U, "/", 1U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":authority", 10U, "www.example.com", 15U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(pos == sizeof(c3_1) && memcmp(wire, c3_1, sizeof(c3_1)) == 0);
    assert(enc.size == 57U);

    static const char* const n1[] = { ":method", ":scheme", ":path", ":authority" };
    static const char* const v1[] = { "GET", "http", "/", "www.example.com" };
    decode_block_assert(&dec, c3_1, sizeof(c3_1), n1, v1, 4U);
    assert(dec.size == 57U);

    /* C.3.2: Second Request */
    static const uint8_t c3_2[] = {
        0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63, 0x61, 0x63, 0x68, 0x65
    };
    pos = 0U;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":method", 7U, "GET", 3U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":scheme", 7U, "http", 4U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":path", 5U, "/", 1U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":authority", 10U, "www.example.com", 15U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, "cache-control", 13U, "no-cache", 8U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(pos == sizeof(c3_2) && memcmp(wire, c3_2, sizeof(c3_2)) == 0);
    assert(enc.size == 110U);

    static const char* const n2[] = { ":method", ":scheme", ":path", ":authority", "cache-control" };
    static const char* const v2[] = { "GET", "http", "/", "www.example.com", "no-cache" };
    decode_block_assert(&dec, c3_2, sizeof(c3_2), n2, v2, 5U);
    assert(dec.size == 110U);

    /* C.3.3: Third Request */
    static const uint8_t c3_3[] = {
        0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b,
        0x65, 0x79, 0x0c, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x76, 0x61, 0x6c, 0x75,
        0x65
    };
    pos = 0U;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":method", 7U, "GET", 3U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":scheme", 7U, "https", 5U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":path", 5U, "/index.html", 11U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, ":authority", 10U, "www.example.com", 15U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(isurus_hpack_encode_literal_indexed(&enc, "custom-key", 10U, "custom-value", 12U, wire + pos, sizeof(wire) - pos, &n) == ISURUS_HPACK_OK); pos += n;
    assert(pos == sizeof(c3_3) && memcmp(wire, c3_3, sizeof(c3_3)) == 0);
    assert(enc.size == 164U);

    static const char* const n3[] = { ":method", ":scheme", ":path", ":authority", "custom-key" };
    static const char* const v3[] = { "GET", "https", "/index.html", "www.example.com", "custom-value" };
    decode_block_assert(&dec, c3_3, sizeof(c3_3), n3, v3, 5U);
    assert(dec.size == 164U);

    isurus_hpack_table_free(&enc);
    isurus_hpack_table_free(&dec);
}

static void test_dynamic_table_eviction_and_settings(void) {
    isurus_hpack_table tbl;
    /* Each entry "kX:vX" has size 2 + 2 + 32 = 36 bytes. Cap=80 fits at most 2 entries (72 bytes). */
    isurus_hpack_table_init(&tbl, 80U);
    assert(isurus_hpack_table_add(&tbl, "k1", 2U, "v1", 2U) == ISURUS_HPACK_OK);
    assert(isurus_hpack_table_add(&tbl, "k2", 2U, "v2", 2U) == ISURUS_HPACK_OK);
    assert(tbl.count == 2U && tbl.size == 72U);

    /* Adding k3 must evict oldest (k1) via FIFO; k3 is index 62, k2 is index 63 */
    assert(isurus_hpack_table_add(&tbl, "k3", 2U, "v3", 2U) == ISURUS_HPACK_OK);
    assert(tbl.count == 2U && tbl.size == 72U);

    const char* name = NULL;
    const char* val = NULL;
    size_t nl = 0U, vl = 0U;
    assert(isurus_hpack_lookup(&tbl, 62U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 2U && memcmp(name, "k3", 2U) == 0 && memcmp(val, "v3", 2U) == 0);
    assert(isurus_hpack_lookup(&tbl, 63U, &name, &nl, &val, &vl) == ISURUS_HPACK_OK);
    assert(nl == 2U && memcmp(name, "k2", 2U) == 0 && memcmp(val, "v2", 2U) == 0);
    assert(isurus_hpack_lookup(&tbl, 64U, &name, &nl, &val, &vl) == ISURUS_HPACK_ERR_INVALID_IDX);

    /* Dynamic table size update via wire format: lower to 36 (evicts k2, keeps k3) */
    uint8_t upd[8];
    size_t upd_len = 0U, consumed = 0U;
    assert(isurus_hpack_encode_table_size_update(36U, upd, sizeof(upd), &upd_len) == ISURUS_HPACK_OK);
    char nb[16], vb[16];
    isurus_hpack_decoded dec_res;
    assert(isurus_hpack_decode_one(&tbl, upd, upd_len, nb, sizeof(nb), vb, sizeof(vb),
                                   &dec_res, &consumed) == ISURUS_HPACK_OK);
    assert(dec_res.is_table_size_update && dec_res.new_table_size == 36U);
    assert(tbl.count == 1U && tbl.size == 36U);

    /* Size update above SETTINGS_HEADER_TABLE_SIZE (80) must be rejected */
    assert(isurus_hpack_encode_table_size_update(100U, upd, sizeof(upd), &upd_len) == ISURUS_HPACK_OK);
    assert(isurus_hpack_decode_one(&tbl, upd, upd_len, nb, sizeof(nb), vb, sizeof(vb),
                                   &dec_res, &consumed) == ISURUS_HPACK_ERR_TABLE_SIZE);

    /* Updating protocol SETTINGS_HEADER_TABLE_SIZE to 0 evicts everything */
    isurus_hpack_table_set_protocol_max_size(&tbl, 0U);
    assert(tbl.count == 0U && tbl.size == 0U && tbl.max_size == 0U);

    /* Oversized entry on non-empty table clears table without error (RFC 7541 §4.4) */
    isurus_hpack_table_set_protocol_max_size(&tbl, 80U);
    assert(isurus_hpack_table_set_max_size(&tbl, 80U) == ISURUS_HPACK_OK);
    assert(isurus_hpack_table_add(&tbl, "k1", 2U, "v1", 2U) == ISURUS_HPACK_OK);
    assert(tbl.count == 1U);
    char big[64];
    memset(big, 'x', sizeof(big));
    assert(isurus_hpack_table_add(&tbl, "big", 3U, big, sizeof(big)) == ISURUS_HPACK_OK);
    assert(tbl.count == 0U && tbl.size == 0U);

    isurus_hpack_table_free(&tbl);
}

static void test_stream_state_machine(void) {
    isurus_h2_conn conn;
    isurus_h2_stream st;
    isurus_h2_conn_init(&conn);

    /* Stream ID 0 rejected */
    isurus_h2_stream_init(&st, 0U, &conn);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_HEADERS, false) == ISURUS_H2_PROTOCOL_ERROR);

    /* IDLE invalid transitions: DATA / RST_STREAM -> PROTOCOL_ERROR */
    isurus_h2_stream_init(&st, 1U, &conn);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_DATA, false) == ISURUS_H2_PROTOCOL_ERROR);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_DATA, false) == ISURUS_H2_PROTOCOL_ERROR);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_RST_STREAM, false) == ISURUS_H2_PROTOCOL_ERROR);
    assert(st.state == ISURUS_H2_STATE_IDLE);

    /* IDLE -> OPEN -> HALF_CLOSED_LOCAL -> CLOSED */
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_HEADERS, false) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_OPEN);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_DATA, false) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_OPEN);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_DATA, true) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_HALF_CLOSED_LOCAL);

    /* Sending on HALF_CLOSED_LOCAL -> STREAM_CLOSED */
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_DATA, false) == ISURUS_H2_STREAM_CLOSED);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_HEADERS, false) == ISURUS_H2_STREAM_CLOSED);

    /* Receiving headers/data on HALF_CLOSED_LOCAL until END_STREAM -> CLOSED */
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_HEADERS, false) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_HALF_CLOSED_LOCAL);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_DATA, true) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_CLOSED);

    /* CLOSED rejects DATA/HEADERS with STREAM_CLOSED, tolerates RST_STREAM */
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_DATA, false) == ISURUS_H2_STREAM_CLOSED);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_HEADERS, false) == ISURUS_H2_STREAM_CLOSED);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_RST_STREAM, false) == ISURUS_H2_NO_ERROR);

    /* IDLE -> HALF_CLOSED_REMOTE -> CLOSED */
    isurus_h2_stream_init(&st, 3U, &conn);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_HEADERS, true) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_HALF_CLOSED_REMOTE);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_DATA, false) == ISURUS_H2_STREAM_CLOSED);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_HEADERS, true) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_CLOSED);

    /* OPEN -> RST_STREAM -> CLOSED */
    isurus_h2_stream_init(&st, 5U, &conn);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_RECV_HEADERS, false) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_stream_transition(&st, ISURUS_H2_EV_SEND_RST_STREAM, false) == ISURUS_H2_NO_ERROR);
    assert(st.state == ISURUS_H2_STATE_CLOSED);
}

static void test_control_frames_and_flow_control(void) {
    uint8_t frame[32];
    size_t flen = 0U;

    /* RST_STREAM round-trip & stream 0 rejection */
    assert(isurus_h2_encode_rst_stream(0U, ISURUS_H2_CANCEL, frame, sizeof(frame), &flen) == ISURUS_H2_PROTOCOL_ERROR);
    assert(isurus_h2_encode_rst_stream(7U, ISURUS_H2_FLOW_CONTROL_ERROR, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(flen == 13U && frame[3] == ISURUS_H2_FRAME_RST_STREAM);
    isurus_h2_error parsed_err = ISURUS_H2_NO_ERROR;
    assert(isurus_h2_parse_rst_stream(frame + ISURUS_H2_FRAME_HDR_LEN, 4U, &parsed_err) == ISURUS_H2_NO_ERROR);
    assert(parsed_err == ISURUS_H2_FLOW_CONTROL_ERROR);
    assert(isurus_h2_parse_rst_stream(frame + ISURUS_H2_FRAME_HDR_LEN, 3U, &parsed_err) == ISURUS_H2_FRAME_SIZE_ERROR);

    /* GOAWAY round-trip */
    const uint8_t dbg[] = "bye";
    assert(isurus_h2_encode_goaway(5U, ISURUS_H2_PROTOCOL_ERROR, dbg, 3U, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(flen == 20U && frame[3] == ISURUS_H2_FRAME_GOAWAY);
    uint32_t last_sid = 0U;
    assert(isurus_h2_parse_goaway(frame + ISURUS_H2_FRAME_HDR_LEN, 11U, &last_sid, &parsed_err) == ISURUS_H2_NO_ERROR);
    assert(last_sid == 5U && parsed_err == ISURUS_H2_PROTOCOL_ERROR);
    assert(isurus_h2_parse_goaway(frame + ISURUS_H2_FRAME_HDR_LEN, 7U, &last_sid, &parsed_err) == ISURUS_H2_FRAME_SIZE_ERROR);

    /* WINDOW_UPDATE frame encode/parse & zero-increment rejection */
    assert(isurus_h2_encode_window_update(0U, 0U, frame, sizeof(frame), &flen) == ISURUS_H2_PROTOCOL_ERROR);
    assert(isurus_h2_encode_window_update(0U, 1024U, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(flen == 13U && frame[3] == ISURUS_H2_FRAME_WINDOW_UPDATE);
    uint32_t inc = 0U;
    assert(isurus_h2_parse_window_update(frame + ISURUS_H2_FRAME_HDR_LEN, 4U, &inc) == ISURUS_H2_NO_ERROR);
    assert(inc == 1024U);
    uint8_t zero_wu[4] = { 0, 0, 0, 0 };
    assert(isurus_h2_parse_window_update(zero_wu, 4U, &inc) == ISURUS_H2_PROTOCOL_ERROR);

    /* Flow-control window accounting */
    isurus_h2_conn conn;
    isurus_h2_stream st;
    isurus_h2_conn_init(&conn);
    isurus_h2_stream_init(&st, 1U, &conn);
    assert(conn.send_window == 65535 && st.send_window == 65535);

    assert(isurus_h2_flow_consume_send(&conn, &st, 16384U) == ISURUS_H2_NO_ERROR);
    assert(conn.send_window == 49151 && st.send_window == 49151);

    /* Exhaustion rejected without mutation */
    assert(isurus_h2_flow_consume_send(&conn, &st, 50000U) == ISURUS_H2_FLOW_CONTROL_ERROR);
    assert(conn.send_window == 49151 && st.send_window == 49151);

    /* Recv consumption */
    assert(isurus_h2_flow_consume_recv(&conn, &st, 1000U) == ISURUS_H2_NO_ERROR);
    assert(conn.recv_window == 64535 && st.recv_window == 64535);

    /* WINDOW_UPDATE zero increment -> PROTOCOL_ERROR */
    assert(isurus_h2_flow_window_update_send(&conn, &st, 0U) == ISURUS_H2_PROTOCOL_ERROR);
    assert(isurus_h2_flow_window_update_recv(&conn, NULL, 0U) == ISURUS_H2_PROTOCOL_ERROR);

    /* WINDOW_UPDATE overflow past 2^31 - 1 -> FLOW_CONTROL_ERROR without mutation */
    assert(isurus_h2_flow_window_update_send(&conn, &st, (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) == ISURUS_H2_FLOW_CONTROL_ERROR);
    assert(st.send_window == 49151);
    assert(isurus_h2_flow_window_update_send(&conn, NULL, (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) == ISURUS_H2_FLOW_CONTROL_ERROR);
    assert(conn.send_window == 49151);

    /* Exact fit to 2^31 - 1 succeeds, then +1 overflows */
    uint32_t exact_fit = (uint32_t)(ISURUS_H2_MAX_WINDOW_SIZE - st.send_window);
    assert(isurus_h2_flow_window_update_send(&conn, &st, exact_fit) == ISURUS_H2_NO_ERROR);
    assert(st.send_window == (int64_t)ISURUS_H2_MAX_WINDOW_SIZE);
    assert(isurus_h2_flow_window_update_send(&conn, &st, 1U) == ISURUS_H2_FLOW_CONTROL_ERROR);

    /* SETTINGS_INITIAL_WINDOW_SIZE delta adjustment (can make window negative, RFC 9113 §6.9.2) */
    isurus_h2_stream st2;
    isurus_h2_stream_init(&st2, 3U, &conn);
    st2.send_window = 1000;
    assert(isurus_h2_flow_apply_initial_window_size(&st2, 65535U, 32768U) == ISURUS_H2_NO_ERROR);
    assert(st2.send_window == (1000 - (65535 - 32768)));
    assert(isurus_h2_flow_apply_initial_window_size(&st2, 32768U, (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE + 1U) == ISURUS_H2_FLOW_CONTROL_ERROR);
}

int main(void) {
    RUN_TEST(test_static_table);
    RUN_TEST(test_integer_prefix_rfc7541_c1);
    RUN_TEST(test_literal_headers_rfc7541_c2);
    RUN_TEST(test_requests_rfc7541_c3);
    RUN_TEST(test_dynamic_table_eviction_and_settings);
    RUN_TEST(test_stream_state_machine);
    RUN_TEST(test_control_frames_and_flow_control);
    printf("PASS: %d/7 HTTP/2 HPACK & Stream State Machine test groups\n", g_tests_passed);
    return 0;
}
