#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_h2_mux.h"

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
} while (0)

static void assert_huff_vec(const char* plain, const uint8_t* expected, size_t expected_len) {
    uint8_t enc[256];
    uint8_t dec[256];
    size_t enc_len = 0U, dec_len = 0U;
    size_t plain_len = strlen(plain);

    assert(isurus_hpack_huffman_encoded_len((const uint8_t*)plain, plain_len) == expected_len);
    assert(isurus_hpack_huffman_encode((const uint8_t*)plain, plain_len, enc, sizeof(enc), &enc_len) == ISURUS_HPACK_OK);
    assert(enc_len == expected_len);
    assert(memcmp(enc, expected, expected_len) == 0);

    assert(isurus_hpack_huffman_decode(expected, expected_len, dec, sizeof(dec), &dec_len) == ISURUS_HPACK_OK);
    assert(dec_len == plain_len);
    assert(memcmp(dec, plain, plain_len) == 0);
}

static void test_huffman_rfc7541_c4_c6(void) {
    /* RFC 7541 Appendix C.4 Request examples */
    static const uint8_t vec_www[] = {
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    static const uint8_t vec_nocache[] = {
        0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf
    };
    static const uint8_t vec_custom_key[] = {
        0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f
    };
    static const uint8_t vec_custom_val[] = {
        0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
    };

    assert_huff_vec("www.example.com", vec_www, sizeof(vec_www));
    assert_huff_vec("no-cache", vec_nocache, sizeof(vec_nocache));
    assert_huff_vec("custom-key", vec_custom_key, sizeof(vec_custom_key));
    assert_huff_vec("custom-value", vec_custom_val, sizeof(vec_custom_val));

    /* RFC 7541 Appendix C.6 Response examples */
    static const uint8_t vec_302[] = { 0x64, 0x02 };
    static const uint8_t vec_307[] = { 0x64, 0x0e, 0xff };
    static const uint8_t vec_private[] = { 0xae, 0xc3, 0x77, 0x1a, 0x4b };
    static const uint8_t vec_date[] = {
        0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05,
        0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff
    };
    static const uint8_t vec_loc[] = {
        0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b,
        0x97, 0xc8, 0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3
    };
    static const uint8_t vec_gzip[] = { 0x9b, 0xd9, 0xab };
    static const uint8_t vec_cookie[] = {
        0x94, 0xe7, 0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7, 0xb3, 0x35, 0xdf, 0xdf,
        0xcd, 0x5b, 0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08, 0x7f, 0x36, 0x72, 0xc1,
        0xab, 0x27, 0x0f, 0xb5, 0x29, 0x1f, 0x95, 0x87, 0x31, 0x60, 0x65, 0xc0,
        0x03, 0xed, 0x4e, 0xe5, 0xb1, 0x06, 0x3d, 0x50, 0x07
    };

    assert_huff_vec("302", vec_302, sizeof(vec_302));
    assert_huff_vec("307", vec_307, sizeof(vec_307));
    assert_huff_vec("private", vec_private, sizeof(vec_private));
    assert_huff_vec("Mon, 21 Oct 2013 20:13:21 GMT", vec_date, sizeof(vec_date));
    assert_huff_vec("https://www.example.com", vec_loc, sizeof(vec_loc));
    assert_huff_vec("gzip", vec_gzip, sizeof(vec_gzip));
    assert_huff_vec("foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", vec_cookie, sizeof(vec_cookie));
}

static void test_huffman_all_bytes_and_empty(void) {
    uint8_t all[256];
    uint8_t enc[1024];
    uint8_t dec[256];
    size_t enc_len = 0U, dec_len = 0U;

    for (size_t i = 0U; i < 256U; i++) all[i] = (uint8_t)i;

    /* Empty string */
    assert(isurus_hpack_huffman_encode(all, 0U, enc, sizeof(enc), &enc_len) == ISURUS_HPACK_OK);
    assert(enc_len == 0U);
    assert(isurus_hpack_huffman_decode(enc, 0U, dec, sizeof(dec), &dec_len) == ISURUS_HPACK_OK);
    assert(dec_len == 0U);

    /* Every single byte 0..255 individually */
    for (unsigned int b = 0U; b < 256U; b++) {
        uint8_t in = (uint8_t)b;
        assert(isurus_hpack_huffman_encode(&in, 1U, enc, sizeof(enc), &enc_len) == ISURUS_HPACK_OK);
        assert(isurus_hpack_huffman_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == ISURUS_HPACK_OK);
        assert(dec_len == 1U && dec[0] == in);
    }

    /* All 256 bytes concatenated */
    for (size_t i = 0U; i < 256U; i++) all[i] = (uint8_t)i;
    assert(isurus_hpack_huffman_encode(all, sizeof(all), enc, sizeof(enc), &enc_len) == ISURUS_HPACK_OK);
    assert(isurus_hpack_huffman_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == ISURUS_HPACK_OK);
    assert(dec_len == sizeof(all) && memcmp(dec, all, sizeof(all)) == 0);
}

static void test_huffman_strict_rejections(void) {
    uint8_t dec[64];
    size_t dec_len = 0U;

    /* >7-bit padding: 8 bits of 1s */
    static const uint8_t pad8[] = { 0xFF };
    assert(isurus_hpack_huffman_decode(pad8, sizeof(pad8), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* >7-bit padding: 16 bits of 1s */
    static const uint8_t pad16[] = { 0xFF, 0xFF };
    assert(isurus_hpack_huffman_decode(pad16, sizeof(pad16), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* Valid 'a' (00011, 5 bits) + 11 bits of 1s (0x1F, 0xFF -> >7-bit padding) */
    static const uint8_t a_plus_11pad[] = { 0x1F, 0xFF };
    assert(isurus_hpack_huffman_decode(a_plus_11pad, sizeof(a_plus_11pad), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* Valid '0' (00000, 5 bits) + 3 bits of valid padding (111 -> 0x07) MUST succeed */
    static const uint8_t zero_good_pad[] = { 0x07 };
    assert(isurus_hpack_huffman_decode(zero_good_pad, sizeof(zero_good_pad), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_OK);
    assert(dec_len == 1U && dec[0] == '0');

    /* Valid '0' (00000, 5 bits) + non-1 padding (110 -> 0x06) MUST fail */
    static const uint8_t zero_bad_pad[] = { 0x06 };
    assert(isurus_hpack_huffman_decode(zero_bad_pad, sizeof(zero_bad_pad), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* Non-1 padding on "www.example.com" (last byte 0xFF -> 0xFE) */
    static const uint8_t www_bad_pad[] = {
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xfe
    };
    assert(isurus_hpack_huffman_decode(www_bad_pad, sizeof(www_bad_pad), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* Non-1 padding on "no-cache" (last byte 0xBF -> 0xBE) */
    static const uint8_t nc_bad_pad[] = { 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbe };
    assert(isurus_hpack_huffman_decode(nc_bad_pad, sizeof(nc_bad_pad), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* Literal 30-bit EOS symbol (0x3FFFFFFF) + 2 padding 1s = 0xFF 0xFF 0xFF 0xFF */
    static const uint8_t eos_only[] = { 0xFF, 0xFF, 0xFF, 0xFF };
    assert(isurus_hpack_huffman_decode(eos_only, sizeof(eos_only), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* 'a' (00011) + EOS (30 ones) + 5 padding 1s = 40 bits = 0x1F 0xFF 0xFF 0xFF 0xFF */
    static const uint8_t a_plus_eos[] = { 0x1F, 0xFF, 0xFF, 0xFF, 0xFF };
    assert(isurus_hpack_huffman_decode(a_plus_eos, sizeof(a_plus_eos), dec, sizeof(dec), &dec_len) == ISURUS_HPACK_ERR_HUFFMAN);

    /* Buffer too small */
    static const uint8_t vec_nocache[] = { 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf };
    assert(isurus_hpack_huffman_decode(vec_nocache, sizeof(vec_nocache), dec, 4U, &dec_len) == ISURUS_HPACK_ERR_BUFFER);
}

static void test_decode_str_huff_and_c4_blocks(void) {
    uint8_t buf[128];
    char out[128];
    size_t len = 0U, slen = 0U, consumed = 0U;

    /* H=0 raw string */
    assert(isurus_hpack_encode_str("hello-raw", 9U, buf, sizeof(buf), &len) == ISURUS_HPACK_OK);
    assert((buf[0] & 0x80U) == 0U);
    assert(isurus_hpack_decode_str_huff(buf, len, out, sizeof(out), &slen, &consumed) == ISURUS_HPACK_OK);
    assert(slen == 9U && consumed == len && memcmp(out, "hello-raw", 9U) == 0);

    /* H=1 Huffman string */
    assert(isurus_hpack_encode_str_huff("www.example.com", 15U, buf, sizeof(buf), &len) == ISURUS_HPACK_OK);
    assert(buf[0] == 0x8CU);
    assert(isurus_hpack_decode_str_huff(buf, len, out, sizeof(out), &slen, &consumed) == ISURUS_HPACK_OK);
    assert(slen == 15U && consumed == len && memcmp(out, "www.example.com", 15U) == 0);

    /* Full RFC 7541 C.4.1 -> C.4.2 -> C.4.3 header block sequence */
    isurus_hpack_table tbl;
    isurus_hpack_table_init(&tbl, ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE);
    char nbuf[64], vbuf[64];
    isurus_hpack_decoded hdr;

    static const uint8_t c4_1[] = {
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    size_t pos = 0U;
    int count = 0;
    while (pos < sizeof(c4_1)) {
        assert(isurus_hpack_decode_one_huff(&tbl, c4_1 + pos, sizeof(c4_1) - pos,
               nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
        if (count == 3) {
            assert(hdr.name_len == 10U && memcmp(nbuf, ":authority", 10U) == 0);
            assert(hdr.value_len == 15U && memcmp(vbuf, "www.example.com", 15U) == 0);
        }
        pos += consumed;
        count++;
    }
    assert(count == 4 && tbl.count == 1U && tbl.size == 57U);

    static const uint8_t c4_2[] = {
        0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf
    };
    pos = 0U;
    count = 0;
    while (pos < sizeof(c4_2)) {
        assert(isurus_hpack_decode_one_huff(&tbl, c4_2 + pos, sizeof(c4_2) - pos,
               nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
        if (count == 4) {
            assert(hdr.name_len == 13U && memcmp(nbuf, "cache-control", 13U) == 0);
            assert(hdr.value_len == 8U && memcmp(vbuf, "no-cache", 8U) == 0);
        }
        pos += consumed;
        count++;
    }
    assert(count == 5 && tbl.count == 2U && tbl.size == 110U);

    static const uint8_t c4_3[] = {
        0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f,
        0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
    };
    pos = 0U;
    count = 0;
    while (pos < sizeof(c4_3)) {
        assert(isurus_hpack_decode_one_huff(&tbl, c4_3 + pos, sizeof(c4_3) - pos,
               nbuf, sizeof(nbuf), vbuf, sizeof(vbuf), &hdr, &consumed) == ISURUS_HPACK_OK);
        if (count == 4) {
            assert(hdr.name_len == 10U && memcmp(nbuf, "custom-key", 10U) == 0);
            assert(hdr.value_len == 12U && memcmp(vbuf, "custom-value", 12U) == 0);
        }
        pos += consumed;
        count++;
    }
    assert(count == 5 && tbl.count == 3U && tbl.size == 164U);
    isurus_hpack_table_free(&tbl);
}

typedef struct {
    int             headers_count;
    int             data_count;
    size_t          data_bytes;
    int             rst_count;
    int             goaway_count;
    uint32_t        goaway_last_sid;
    isurus_h2_error goaway_err;
    int             ping_count;
    int             settings_count;
    int             wu_count;
} test_cb_state_t;

static void cb_headers(isurus_h2_conn_t* c, uint32_t sid, const uint8_t* h, size_t l, bool es, void* ctx) {
    (void)c; (void)sid; (void)h; (void)l; (void)es;
    ((test_cb_state_t*)ctx)->headers_count++;
}
static void cb_data(isurus_h2_conn_t* c, uint32_t sid, const uint8_t* d, size_t l, bool es, void* ctx) {
    (void)c; (void)sid; (void)d; (void)es;
    test_cb_state_t* s = (test_cb_state_t*)ctx;
    s->data_count++;
    s->data_bytes += l;
}
static void cb_rst(isurus_h2_conn_t* c, uint32_t sid, isurus_h2_error err, void* ctx) {
    (void)c; (void)sid; (void)err;
    ((test_cb_state_t*)ctx)->rst_count++;
}
static void cb_goaway(isurus_h2_conn_t* c, uint32_t last_sid, isurus_h2_error err,
                      const uint8_t* dbg, size_t dlen, void* ctx) {
    (void)c; (void)dbg; (void)dlen;
    test_cb_state_t* s = (test_cb_state_t*)ctx;
    s->goaway_count++;
    s->goaway_last_sid = last_sid;
    s->goaway_err = err;
}
static void cb_ping(isurus_h2_conn_t* c, const uint8_t opaque[8], bool is_ack, void* ctx) {
    (void)c; (void)opaque; (void)is_ack;
    ((test_cb_state_t*)ctx)->ping_count++;
}
static void cb_settings(isurus_h2_conn_t* c, bool is_ack, void* ctx) {
    (void)c; (void)is_ack;
    ((test_cb_state_t*)ctx)->settings_count++;
}
static void cb_wu(isurus_h2_conn_t* c, uint32_t sid, uint32_t inc, void* ctx) {
    (void)c; (void)sid; (void)inc;
    ((test_cb_state_t*)ctx)->wu_count++;
}

static isurus_h2_mux_callbacks_t make_cbs(test_cb_state_t* st) {
    isurus_h2_mux_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.on_headers = cb_headers;
    cb.on_data = cb_data;
    cb.on_rst_stream = cb_rst;
    cb.on_goaway = cb_goaway;
    cb.on_ping = cb_ping;
    cb.on_settings = cb_settings;
    cb.on_window_update = cb_wu;
    cb.ctx = st;
    return cb;
}

static void test_mux_settings_ping_and_unknown(void) {
    test_cb_state_t st;
    memset(&st, 0, sizeof(st));
    isurus_h2_mux_callbacks_t cb = make_cbs(&st);
    isurus_h2_conn_t srv;
    isurus_h2_mux_init(&srv, ISURUS_H2_ROLE_SERVER, 3U, &cb);

    /* SETTINGS: MAX_CONCURRENT_STREAMS=10, INITIAL_WINDOW_SIZE=32768, unknown=0x9999 */
    uint8_t spayload[18];
    spayload[0] = 0x00; spayload[1] = 0x03; isurus_h2_write_u32be(spayload + 2, 10U);
    spayload[6] = 0x00; spayload[7] = 0x04; isurus_h2_write_u32be(spayload + 8, 32768U);
    spayload[12] = 0x99; spayload[13] = 0x99; isurus_h2_write_u32be(spayload + 14, 12345U);

    uint8_t frame[128];
    size_t flen = 0U, consumed = 0U;
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_SETTINGS, 0U, 0U, spayload, sizeof(spayload),
                                      frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(consumed == flen && srv.settings_ack_pending);
    assert(srv.peer_max_concurrent_streams == 10U);
    assert(srv.peer_initial_window_size == 32768U);
    assert(st.settings_count == 1);

    /* SETTINGS ACK clears pending flag */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_SETTINGS, ISURUS_H2_FLAG_ACK, 0U, NULL, 0U,
                                      frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(!srv.settings_ack_pending && st.settings_count == 2);

    /* Invalid SETTINGS on non-zero stream */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_SETTINGS, 0U, 1U, NULL, 0U,
                                      frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_PROTOCOL_ERROR);

    /* PING */
    static const uint8_t opaque[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_PING, 0U, 0U, opaque, 8U,
                                      frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(srv.ping_ack_pending == 1U && memcmp(srv.last_ping_opaque, opaque, 8U) == 0);
    assert(st.ping_count == 1);

    /* Unknown frame type ignored */
    assert(isurus_h2_mux_encode_frame(0xFEU, 0U, 0U, opaque, 4U,
                                      frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);

    isurus_h2_mux_free(&srv);
}

static void test_mux_concurrent_streams_and_rst(void) {
    test_cb_state_t st;
    memset(&st, 0, sizeof(st));
    isurus_h2_mux_callbacks_t cb = make_cbs(&st);
    isurus_h2_conn_t srv;
    isurus_h2_mux_init(&srv, ISURUS_H2_ROLE_SERVER, 3U, &cb);

    uint8_t wire[512];
    size_t wpos = 0U, flen = 0U, consumed = 0U;
    static const uint8_t hdr_block[] = { 0x82, 0x86, 0x84 };
    static const uint8_t data_payload[] = "hello-h2";

    /* Open streams 1, 3, 5 concurrently */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 1U,
                                      hdr_block, sizeof(hdr_block), wire + wpos, sizeof(wire) - wpos, &flen) == ISURUS_H2_NO_ERROR);
    wpos += flen;
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 3U,
                                      hdr_block, sizeof(hdr_block), wire + wpos, sizeof(wire) - wpos, &flen) == ISURUS_H2_NO_ERROR);
    wpos += flen;
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 5U,
                                      hdr_block, sizeof(hdr_block), wire + wpos, sizeof(wire) - wpos, &flen) == ISURUS_H2_NO_ERROR);
    wpos += flen;

    /* Interleave DATA across streams 3, 1, 5 (end stream 1) */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_DATA, 0U, 3U,
                                      data_payload, sizeof(data_payload) - 1U, wire + wpos, sizeof(wire) - wpos, &flen) == ISURUS_H2_NO_ERROR);
    wpos += flen;
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_DATA, ISURUS_H2_FLAG_END_STREAM, 1U,
                                      data_payload, sizeof(data_payload) - 1U, wire + wpos, sizeof(wire) - wpos, &flen) == ISURUS_H2_NO_ERROR);
    wpos += flen;
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_DATA, 0U, 5U,
                                      data_payload, sizeof(data_payload) - 1U, wire + wpos, sizeof(wire) - wpos, &flen) == ISURUS_H2_NO_ERROR);
    wpos += flen;

    assert(isurus_h2_mux_dispatch_buffer(&srv, wire, wpos, &consumed) == ISURUS_H2_NO_ERROR);
    assert(consumed == wpos);
    assert(srv.active_stream_count == 3U);
    assert(st.headers_count == 3 && st.data_count == 3 && st.data_bytes == 24U);

    /* 4th concurrent stream exceeds local_max_concurrent_streams=3 -> REFUSED_STREAM */
    uint8_t f7[64];
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 7U,
                                      hdr_block, sizeof(hdr_block), f7, sizeof(f7), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, f7, flen, &consumed) == ISURUS_H2_REFUSED_STREAM);

    /* RST_STREAM on stream 3 frees a slot */
    uint8_t rst[32];
    assert(isurus_h2_encode_rst_stream(3U, ISURUS_H2_CANCEL, rst, sizeof(rst), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, rst, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(srv.active_stream_count == 2U && st.rst_count == 1);
    assert(isurus_h2_mux_find_stream(&srv, 3U)->stream.state == ISURUS_H2_STATE_CLOSED);
    assert(isurus_h2_mux_find_stream(&srv, 3U)->stream.rst_error == ISURUS_H2_CANCEL);

    /* Now stream 7 is accepted */
    assert(isurus_h2_mux_dispatch_frame(&srv, f7, sizeof(hdr_block) + ISURUS_H2_FRAME_HDR_LEN, &consumed) == ISURUS_H2_NO_ERROR);
    assert(srv.active_stream_count == 3U);

    isurus_h2_mux_free(&srv);
}

static void test_mux_goaway_last_stream_id(void) {
    test_cb_state_t st;
    memset(&st, 0, sizeof(st));
    isurus_h2_mux_callbacks_t cb = make_cbs(&st);
    isurus_h2_conn_t cli;
    isurus_h2_mux_init(&cli, ISURUS_H2_ROLE_CLIENT, 16U, &cb);

    uint32_t s1 = 0U, s3 = 0U, s5 = 0U, s7 = 0U;
    assert(isurus_h2_mux_open_stream(&cli, false, &s1) == ISURUS_H2_NO_ERROR && s1 == 1U);
    assert(isurus_h2_mux_open_stream(&cli, false, &s3) == ISURUS_H2_NO_ERROR && s3 == 3U);
    assert(isurus_h2_mux_open_stream(&cli, false, &s5) == ISURUS_H2_NO_ERROR && s5 == 5U);
    assert(cli.active_stream_count == 3U);

    /* Receive GOAWAY(last_stream_id=3, NO_ERROR): stream 5 closed, streams 1 & 3 remain open */
    uint8_t ga[64];
    size_t flen = 0U, consumed = 0U;
    assert(isurus_h2_encode_goaway(3U, ISURUS_H2_NO_ERROR, (const uint8_t*)"drain", 5U,
                                   ga, sizeof(ga), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&cli, ga, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(cli.goaway_received && cli.goaway_recv_last_stream_id == 3U);
    assert(st.goaway_count == 1 && st.goaway_last_sid == 3U && st.goaway_err == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_find_stream(&cli, 1U)->stream.state == ISURUS_H2_STATE_OPEN);
    assert(isurus_h2_mux_find_stream(&cli, 3U)->stream.state == ISURUS_H2_STATE_OPEN);
    assert(isurus_h2_mux_find_stream(&cli, 5U)->stream.state == ISURUS_H2_STATE_CLOSED);
    assert(cli.active_stream_count == 2U);

    /* Opening a new stream after GOAWAY is refused */
    assert(isurus_h2_mux_open_stream(&cli, false, &s7) == ISURUS_H2_REFUSED_STREAM);
    isurus_h2_mux_free(&cli);

    /* Server sending GOAWAY(last_stream_id=3) ignores new stream 5 cleanly */
    isurus_h2_conn_t srv;
    isurus_h2_mux_init(&srv, ISURUS_H2_ROLE_SERVER, 16U, NULL);
    assert(isurus_h2_mux_send_goaway(&srv, 3U, ISURUS_H2_NO_ERROR) == ISURUS_H2_NO_ERROR);
    /* Cannot raise last_stream_id */
    assert(isurus_h2_mux_send_goaway(&srv, 5U, ISURUS_H2_NO_ERROR) == ISURUS_H2_PROTOCOL_ERROR);

    uint8_t h5[32];
    static const uint8_t hdr[] = { 0x82 };
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 5U,
                                      hdr, sizeof(hdr), h5, sizeof(h5), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, h5, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_find_stream(&srv, 5U) == NULL);
    isurus_h2_mux_free(&srv);
}

static void test_mux_flow_control_enforcement(void) {
    test_cb_state_t st;
    memset(&st, 0, sizeof(st));
    isurus_h2_mux_callbacks_t cb = make_cbs(&st);
    isurus_h2_conn_t srv;
    isurus_h2_mux_init(&srv, ISURUS_H2_ROLE_SERVER, 16U, &cb);

    /* Shrink receive windows for testing */
    srv.proto.recv_window = 100;
    srv.local_initial_window_size = 60;

    uint8_t frame[256];
    uint8_t payload[128];
    memset(payload, 'A', sizeof(payload));
    size_t flen = 0U, consumed = 0U;

    /* Open stream 1 & 3 */
    static const uint8_t hdr[] = { 0x82 };
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 1U,
                                      hdr, sizeof(hdr), frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_HEADERS, ISURUS_H2_FLAG_END_HEADERS, 3U,
                                      hdr, sizeof(hdr), frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);

    /* Send 50 bytes on stream 1 -> OK (conn=50, s1=10, s3=60) */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_DATA, 0U, 1U,
                                      payload, 50U, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(srv.proto.recv_window == 50);
    assert(isurus_h2_mux_find_stream(&srv, 1U)->stream.recv_window == 10);

    /* Send 15 bytes on stream 1 -> exceeds stream 1 window (10) -> FLOW_CONTROL_ERROR */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_DATA, 0U, 1U,
                                      payload, 15U, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_FLOW_CONTROL_ERROR);

    /* Send 55 bytes on stream 3 -> fits stream 3 window (60) but exceeds conn window (50) -> FLOW_CONTROL_ERROR */
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_DATA, 0U, 3U,
                                      payload, 55U, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_FLOW_CONTROL_ERROR);

    /* Replenish connection recv window by 100 and send 55 on stream 3 -> OK */
    assert(isurus_h2_mux_send_window_update(&srv, 0U, 100U) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(srv.proto.recv_window == 95);
    assert(isurus_h2_mux_find_stream(&srv, 3U)->stream.recv_window == 5);

    /* Outgoing send flow control + WINDOW_UPDATE frame dispatch */
    srv.proto.send_window = 100;
    isurus_h2_mux_find_stream(&srv, 1U)->stream.send_window = 40;
    assert(isurus_h2_mux_send_data(&srv, 1U, 45U, false) == ISURUS_H2_FLOW_CONTROL_ERROR);
    assert(isurus_h2_mux_send_data(&srv, 1U, 40U, false) == ISURUS_H2_NO_ERROR);
    assert(srv.proto.send_window == 60);
    assert(isurus_h2_mux_find_stream(&srv, 1U)->stream.send_window == 0);

    uint8_t wu[32];
    assert(isurus_h2_encode_window_update(1U, 50U, wu, sizeof(wu), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, wu, flen, &consumed) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_find_stream(&srv, 1U)->stream.send_window == 50);
    assert(st.wu_count == 1);

    /* WINDOW_UPDATE with increment 0 -> PROTOCOL_ERROR */
    uint8_t zero_wu[4] = { 0, 0, 0, 0 };
    assert(isurus_h2_mux_encode_frame(ISURUS_H2_FRAME_WINDOW_UPDATE, 0U, 0U,
                                      zero_wu, 4U, frame, sizeof(frame), &flen) == ISURUS_H2_NO_ERROR);
    assert(isurus_h2_mux_dispatch_frame(&srv, frame, flen, &consumed) == ISURUS_H2_PROTOCOL_ERROR);

    isurus_h2_mux_free(&srv);
}

int main(void) {
    RUN_TEST(test_huffman_rfc7541_c4_c6);
    RUN_TEST(test_huffman_all_bytes_and_empty);
    RUN_TEST(test_huffman_strict_rejections);
    RUN_TEST(test_decode_str_huff_and_c4_blocks);
    RUN_TEST(test_mux_settings_ping_and_unknown);
    RUN_TEST(test_mux_concurrent_streams_and_rst);
    RUN_TEST(test_mux_goaway_last_stream_id);
    RUN_TEST(test_mux_flow_control_enforcement);

    printf("test_h2_mux: %d/%d tests passed\n", g_tests_passed, 8);
    return 0;
}
