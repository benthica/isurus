#include "isurus_rt.h"
#include "isurus_quic_h3.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
} while (0)

static void assert_varint_vec(uint64_t val, const uint8_t *expected, size_t expected_len) {
    uint8_t enc[16];
    size_t enc_len = 0U;
    uint64_t dec_val = 0U;
    size_t consumed = 0U;

    assert(isurus_quic_varint_len(val) == expected_len);
    assert(isurus_quic_varint_encode(val, enc, sizeof(enc), &enc_len) == ISURUS_QUIC_OK);
    assert(enc_len == expected_len);
    assert(memcmp(enc, expected, expected_len) == 0);

    assert(isurus_quic_varint_decode(expected, expected_len, &dec_val, &consumed) == ISURUS_QUIC_OK);
    assert(dec_val == val);
    assert(consumed == expected_len);

    /* Truncation checks for every shorter prefix */
    if (expected_len > 0U) {
        size_t t;
        for (t = 0U; t < expected_len; ++t) {
            assert(isurus_quic_varint_decode(expected, t, &dec_val, &consumed) == ISURUS_QUIC_ERR_TRUNCATED);
        }
    }
    /* Buffer-too-small check on encode */
    if (expected_len > 1U) {
        assert(isurus_quic_varint_encode(val, enc, expected_len - 1U, &enc_len) == ISURUS_QUIC_ERR_BUFFER);
    }
}

static void test_rfc9000_varint_vectors(void) {
    /* RFC 9000 Section 16 official examples */
    static const uint8_t v1[] = { 0x25U };
    static const uint8_t v2[] = { 0x7bU, 0xbdU };
    static const uint8_t v4[] = { 0x9dU, 0x7fU, 0x3eU, 0x7dU };
    static const uint8_t v8[] = { 0xc2U, 0x19U, 0x7cU, 0x5eU, 0xffU, 0x14U, 0xe8U, 0x8cU };

    /* Boundary values */
    static const uint8_t b0[]     = { 0x00U };
    static const uint8_t b63[]    = { 0x3fU };
    static const uint8_t b64[]    = { 0x40U, 0x40U };
    static const uint8_t b16383[] = { 0x7fU, 0xffU };
    static const uint8_t b16384[] = { 0x80U, 0x00U, 0x40U, 0x00U };
    static const uint8_t bmax[]   = { 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU };

    uint8_t buf[16];
    size_t out_len = 0U;

    assert_varint_vec(37ULL, v1, sizeof(v1));
    assert_varint_vec(15293ULL, v2, sizeof(v2));
    assert_varint_vec(494878333ULL, v4, sizeof(v4));
    assert_varint_vec(151288809941952652ULL, v8, sizeof(v8));

    assert_varint_vec(0ULL, b0, sizeof(b0));
    assert_varint_vec(63ULL, b63, sizeof(b63));
    assert_varint_vec(64ULL, b64, sizeof(b64));
    assert_varint_vec(16383ULL, b16383, sizeof(b16383));
    assert_varint_vec(16384ULL, b16384, sizeof(b16384));
    assert_varint_vec(ISURUS_QUIC_VARINT_MAX, bmax, sizeof(bmax));

    /* Non-minimal 2-byte encoding of 37 (0x40, 0x25) still decodes to 37 */
    {
        static const uint8_t nm37[] = { 0x40U, 0x25U };
        uint64_t val = 0U;
        size_t consumed = 0U;
        assert(isurus_quic_varint_decode(nm37, sizeof(nm37), &val, &consumed) == ISURUS_QUIC_OK);
        assert(val == 37ULL && consumed == 2U);
    }

    /* Overflow (> 2^62 - 1) */
    assert(isurus_quic_varint_len(ISURUS_QUIC_VARINT_MAX + 1ULL) == 0U);
    assert(isurus_quic_varint_encode(ISURUS_QUIC_VARINT_MAX + 1ULL, buf, sizeof(buf), &out_len)
           == ISURUS_QUIC_ERR_OVERFLOW);
    assert(isurus_quic_varint_encode(UINT64_MAX, buf, sizeof(buf), &out_len)
           == ISURUS_QUIC_ERR_OVERFLOW);
}

static void test_quic_headers(void) {
    isurus_quic_header hdr;

    /* Initial packet with DCID=4, SCID=3, Token="tok", Length=128 */
    static const uint8_t initial_pkt[] = {
        0xc3U,                         /* Long, fixed=1, type=Initial(00) */
        0x00U, 0x00U, 0x00U, 0x01U,    /* Version 1 */
        0x04U, 0xaaU, 0xbbU, 0xccU, 0xddU, /* DCID */
        0x03U, 0x11U, 0x22U, 0x33U,    /* SCID */
        0x03U, 't', 'o', 'k',          /* Token */
        0x40U, 0x80U,                  /* Length = 128 */
        0x01U, 0x02U                   /* Payload stub */
    };
    assert(isurus_quic_header_parse(initial_pkt, sizeof(initial_pkt), 0U, &hdr) == ISURUS_QUIC_OK);
    assert(hdr.is_long && hdr.fixed_bit);
    assert(hdr.type == ISURUS_QUIC_PKT_INITIAL);
    assert(hdr.version == ISURUS_QUIC_VERSION_1);
    assert(hdr.dcid_len == 4U && hdr.dcid[0] == 0xaaU && hdr.dcid[3] == 0xddU);
    assert(hdr.scid_len == 3U && hdr.scid[0] == 0x11U && hdr.scid[2] == 0x33U);
    assert(hdr.token_len == 3U && memcmp(hdr.token, "tok", 3U) == 0);
    assert(hdr.length == 128ULL);
    assert(hdr.header_len == 20U);

    /* 0-RTT packet */
    static const uint8_t zrtt_pkt[] = {
        0xd1U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x02U, 0x01U, 0x02U,
        0x00U,
        0x10U
    };
    assert(isurus_quic_header_parse(zrtt_pkt, sizeof(zrtt_pkt), 0U, &hdr) == ISURUS_QUIC_OK);
    assert(hdr.type == ISURUS_QUIC_PKT_0RTT && hdr.length == 16ULL);
    assert(hdr.dcid_len == 2U && hdr.scid_len == 0U && hdr.scid == NULL);

    /* Handshake packet */
    static const uint8_t hs_pkt[] = {
        0xe0U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x01U, 0xfeU,
        0x01U, 0xefU,
        0x20U
    };
    assert(isurus_quic_header_parse(hs_pkt, sizeof(hs_pkt), 0U, &hdr) == ISURUS_QUIC_OK);
    assert(hdr.type == ISURUS_QUIC_PKT_HANDSHAKE && hdr.length == 32ULL);
    assert(hdr.dcid_len == 1U && hdr.dcid[0] == 0xfeU);
    assert(hdr.scid_len == 1U && hdr.scid[0] == 0xefU);

    /* Retry packet: 4-byte token + 16-byte integrity tag */
    static const uint8_t retry_pkt[1U + 4U + 1U + 1U + 1U + 1U + 4U + 16U] = {
        0xf0U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x01U, 0x0aU,
        0x01U, 0x0bU,
        'R', 'T', 'O', 'K',
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };
    assert(isurus_quic_header_parse(retry_pkt, sizeof(retry_pkt), 0U, &hdr) == ISURUS_QUIC_OK);
    assert(hdr.type == ISURUS_QUIC_PKT_RETRY);
    assert(hdr.retry_token_len == 4U && memcmp(hdr.retry_token, "RTOK", 4U) == 0);
    assert(hdr.retry_tag[0] == 0U && hdr.retry_tag[15] == 15U);

    /* Short 1-RTT header with spin bit = 1 */
    static const uint8_t short_pkt[] = { 0x60U, 0xdeU, 0xadU, 0xbeU, 0xefU, 0x99U };
    assert(isurus_quic_header_parse(short_pkt, sizeof(short_pkt), 4U, &hdr) == ISURUS_QUIC_OK);
    assert(!hdr.is_long && hdr.fixed_bit && hdr.spin_bit);
    assert(hdr.type == ISURUS_QUIC_PKT_1RTT);
    assert(hdr.dcid_len == 4U && hdr.dcid[0] == 0xdeU && hdr.dcid[3] == 0xefU);
    assert(hdr.header_len == 5U);

    /* Version Negotiation (0x00000000) */
    static const uint8_t vn_pkt[] = { 0x80U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
    assert(isurus_quic_header_parse(vn_pkt, sizeof(vn_pkt), 0U, &hdr) == ISURUS_QUIC_OK);
    assert(hdr.type == ISURUS_QUIC_PKT_VERSION_NEG && hdr.version == 0U);

    /* Unknown version rejected */
    static const uint8_t bad_ver[] = { 0xc0U, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U };
    assert(isurus_quic_header_parse(bad_ver, sizeof(bad_ver), 0U, &hdr) == ISURUS_QUIC_ERR_VERSION);

    /* Fixed bit unset on QUIC v1 long header rejected */
    static const uint8_t bad_fixed[] = { 0x80U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U };
    assert(isurus_quic_header_parse(bad_fixed, sizeof(bad_fixed), 0U, &hdr) == ISURUS_QUIC_ERR_HEADER);

    /* Truncated short header */
    assert(isurus_quic_header_parse(short_pkt, 3U, 4U, &hdr) == ISURUS_QUIC_ERR_TRUNCATED);
}

static void test_quic_frames(void) {
    uint8_t buf[128];
    size_t enc_len = 0U;
    size_t consumed = 0U;
    isurus_quic_frame frame;

    /* PING */
    assert(isurus_quic_frame_ping_encode(buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
    assert(enc_len == 1U && buf[0] == 0x01U);
    assert(isurus_quic_frame_decode(buf, enc_len, &frame, &consumed) == ISURUS_QUIC_OK);
    assert(frame.kind == ISURUS_QUIC_FRAME_KIND_PING && consumed == 1U);

    /* ACK with ECN */
    {
        isurus_quic_frame_ack ack;
        memset(&ack, 0, sizeof(ack));
        ack.largest_acked = 42ULL;
        ack.ack_delay = 100ULL;
        ack.first_ack_range = 5ULL;
        ack.has_ecn = true;
        ack.ecn_ect0 = 10ULL;
        ack.ecn_ect1 = 2ULL;
        ack.ecn_ce = 1ULL;
        assert(isurus_quic_frame_ack_encode(&ack, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_quic_frame_decode(buf, enc_len, &frame, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && frame.kind == ISURUS_QUIC_FRAME_KIND_ACK);
        assert(frame.as.ack.largest_acked == 42ULL);
        assert(frame.as.ack.ack_delay == 100ULL);
        assert(frame.as.ack.first_ack_range == 5ULL);
        assert(frame.as.ack.has_ecn && frame.as.ack.ecn_ect0 == 10ULL &&
               frame.as.ack.ecn_ect1 == 2ULL && frame.as.ack.ecn_ce == 1ULL);
    }

    /* STREAM with offset, length, and FIN */
    {
        const char *msg = "hello-quic";
        isurus_quic_frame_stream s;
        memset(&s, 0, sizeof(s));
        s.stream_id = 4ULL;
        s.offset = 128ULL;
        s.has_offset = true;
        s.has_length = true;
        s.fin = true;
        s.data = (const uint8_t *)msg;
        s.data_len = strlen(msg);
        assert(isurus_quic_frame_stream_encode(&s, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_quic_frame_decode(buf, enc_len, &frame, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && frame.kind == ISURUS_QUIC_FRAME_KIND_STREAM);
        assert(frame.as.stream.stream_id == 4ULL);
        assert(frame.as.stream.has_offset && frame.as.stream.offset == 128ULL);
        assert(frame.as.stream.has_length && frame.as.stream.fin);
        assert(frame.as.stream.data_len == strlen(msg));
        assert(memcmp(frame.as.stream.data, msg, strlen(msg)) == 0);
    }

    /* MAX_DATA */
    assert(isurus_quic_frame_max_data_encode(1048576ULL, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
    assert(isurus_quic_frame_decode(buf, enc_len, &frame, &consumed) == ISURUS_QUIC_OK);
    assert(consumed == enc_len && frame.kind == ISURUS_QUIC_FRAME_KIND_MAX_DATA);
    assert(frame.as.max_data.max_data == 1048576ULL);

    /* CONNECTION_CLOSE (transport) */
    {
        const char *reason = "protocol violation";
        isurus_quic_frame_conn_close cc;
        memset(&cc, 0, sizeof(cc));
        cc.is_app = false;
        cc.error_code = 0x0aULL;
        cc.frame_type = ISURUS_QUIC_FRAME_STREAM_BASE;
        cc.reason = (const uint8_t *)reason;
        cc.reason_len = strlen(reason);
        assert(isurus_quic_frame_conn_close_encode(&cc, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_quic_frame_decode(buf, enc_len, &frame, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && frame.kind == ISURUS_QUIC_FRAME_KIND_CONNECTION_CLOSE);
        assert(!frame.as.conn_close.is_app);
        assert(frame.as.conn_close.error_code == 0x0aULL);
        assert(frame.as.conn_close.frame_type == ISURUS_QUIC_FRAME_STREAM_BASE);
        assert(frame.as.conn_close.reason_len == strlen(reason));
        assert(memcmp(frame.as.conn_close.reason, reason, strlen(reason)) == 0);
    }

    /* CONNECTION_CLOSE (application) */
    {
        const char *reason = "bye";
        isurus_quic_frame_conn_close cc;
        memset(&cc, 0, sizeof(cc));
        cc.is_app = true;
        cc.error_code = ISURUS_H3_NO_ERROR;
        cc.reason = (const uint8_t *)reason;
        cc.reason_len = strlen(reason);
        assert(isurus_quic_frame_conn_close_encode(&cc, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_quic_frame_decode(buf, enc_len, &frame, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && frame.kind == ISURUS_QUIC_FRAME_KIND_CONNECTION_CLOSE);
        assert(frame.as.conn_close.is_app && frame.as.conn_close.error_code == ISURUS_H3_NO_ERROR);
    }

    /* Unknown frame type rejected */
    {
        static const uint8_t unknown_frame[] = { 0x3fU };
        assert(isurus_quic_frame_decode(unknown_frame, sizeof(unknown_frame), &frame, &consumed)
               == ISURUS_QUIC_ERR_FRAME);
    }
}

static void test_h3_frames_and_reserved_rejection(void) {
    uint8_t buf[128];
    size_t enc_len = 0U;
    size_t consumed = 0U;
    isurus_h3_frame f;
    static const uint64_t reserved[] = { 0x02ULL, 0x06ULL, 0x08ULL, 0x09ULL };
    size_t i;

    /* DATA */
    {
        const char *body = "payload-bytes";
        assert(isurus_h3_frame_encode(ISURUS_H3_FRAME_DATA, (const uint8_t *)body, strlen(body),
                                      buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_h3_frame_decode(buf, enc_len, &f, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && f.type == ISURUS_H3_FRAME_DATA);
        assert(f.payload_len == strlen(body) && memcmp(f.payload, body, strlen(body)) == 0);
    }

    /* HEADERS */
    {
        static const uint8_t qpack_stub[] = { 0x00U, 0x00U, 0xd1U };
        assert(isurus_h3_frame_encode(ISURUS_H3_FRAME_HEADERS, qpack_stub, sizeof(qpack_stub),
                                      buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_h3_frame_decode(buf, enc_len, &f, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && f.type == ISURUS_H3_FRAME_HEADERS);
        assert(f.payload_len == sizeof(qpack_stub) && memcmp(f.payload, qpack_stub, sizeof(qpack_stub)) == 0);
    }

    /* CANCEL_PUSH */
    assert(isurus_h3_frame_cancel_push_encode(7ULL, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
    assert(isurus_h3_frame_decode(buf, enc_len, &f, &consumed) == ISURUS_QUIC_OK);
    assert(consumed == enc_len && f.type == ISURUS_H3_FRAME_CANCEL_PUSH);
    {
        uint64_t push_id = 0U;
        size_t c = 0U;
        assert(isurus_quic_varint_decode(f.payload, f.payload_len, &push_id, &c) == ISURUS_QUIC_OK);
        assert(push_id == 7ULL && c == f.payload_len);
    }

    /* SETTINGS */
    {
        static const isurus_h3_setting tx[] = {
            { 0x01ULL, 0ULL },     /* QPACK_MAX_TABLE_CAPACITY = 0 */
            { 0x06ULL, 16384ULL }, /* MAX_FIELD_SECTION_SIZE = 16384 */
            { 0x07ULL, 0ULL }      /* QPACK_BLOCKED_STREAMS = 0 */
        };
        isurus_h3_setting rx[4];
        size_t rx_count = 0U;
        assert(isurus_h3_frame_settings_encode(tx, 3U, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
        assert(isurus_h3_frame_decode(buf, enc_len, &f, &consumed) == ISURUS_QUIC_OK);
        assert(consumed == enc_len && f.type == ISURUS_H3_FRAME_SETTINGS);
        assert(isurus_h3_settings_decode(f.payload, f.payload_len, rx, 4U, &rx_count) == ISURUS_QUIC_OK);
        assert(rx_count == 3U);
        for (i = 0U; i < 3U; ++i) {
            assert(rx[i].id == tx[i].id && rx[i].value == tx[i].value);
        }
    }

    /* GOAWAY */
    assert(isurus_h3_frame_goaway_encode(12ULL, buf, sizeof(buf), &enc_len) == ISURUS_QUIC_OK);
    assert(isurus_h3_frame_decode(buf, enc_len, &f, &consumed) == ISURUS_QUIC_OK);
    assert(consumed == enc_len && f.type == ISURUS_H3_FRAME_GOAWAY);
    {
        uint64_t id = 0U;
        size_t c = 0U;
        assert(isurus_quic_varint_decode(f.payload, f.payload_len, &id, &c) == ISURUS_QUIC_OK);
        assert(id == 12ULL && c == f.payload_len);
    }

    /* Reserved HTTP/2 frame types (0x02, 0x06, 0x08, 0x09) MUST be rejected */
    for (i = 0U; i < sizeof(reserved) / sizeof(reserved[0]); ++i) {
        uint8_t bad[2];
        bad[0] = (uint8_t)reserved[i];
        bad[1] = 0x00U;
        assert(isurus_h3_is_reserved_h2_frame(reserved[i]));
        assert(isurus_h3_frame_encode(reserved[i], NULL, 0U, buf, sizeof(buf), &enc_len)
               == ISURUS_QUIC_ERR_FRAME_UNEXPECTED);
        assert(isurus_h3_frame_decode(bad, sizeof(bad), &f, &consumed)
               == ISURUS_QUIC_ERR_FRAME_UNEXPECTED);
    }
}

static void test_qpack_static_table_and_codec(void) {
    const isurus_qpack_static_entry *e;
    uint8_t enc[256];
    size_t enc_len = 0U;
    isurus_qpack_field dec[16];
    size_t dec_count = 0U;
    size_t i;

    /* Verify table count and key RFC 9204 Appendix A entries */
    for (i = 0U; i < ISURUS_QPACK_STATIC_COUNT; ++i) {
        e = isurus_qpack_static_get(i);
        assert(e != NULL && e->name != NULL && e->name_len > 0U && e->value != NULL);
    }
    assert(isurus_qpack_static_get(99U) == NULL);

    assert(strcmp(isurus_qpack_static_get(0U)->name, ":authority") == 0);
    assert(strcmp(isurus_qpack_static_get(1U)->name, ":path") == 0);
    assert(strcmp(isurus_qpack_static_get(1U)->value, "/") == 0);
    assert(strcmp(isurus_qpack_static_get(17U)->name, ":method") == 0);
    assert(strcmp(isurus_qpack_static_get(17U)->value, "GET") == 0);
    assert(strcmp(isurus_qpack_static_get(23U)->name, ":scheme") == 0);
    assert(strcmp(isurus_qpack_static_get(23U)->value, "https") == 0);
    assert(strcmp(isurus_qpack_static_get(25U)->name, ":status") == 0);
    assert(strcmp(isurus_qpack_static_get(25U)->value, "200") == 0);
    assert(strcmp(isurus_qpack_static_get(46U)->value, "application/json") == 0);
    assert(strcmp(isurus_qpack_static_get(63U)->name, ":status") == 0);
    assert(strcmp(isurus_qpack_static_get(63U)->value, "100") == 0);
    assert(strcmp(isurus_qpack_static_get(83U)->name, "alt-svc") == 0);
    assert(strcmp(isurus_qpack_static_get(83U)->value, "clear") == 0);
    assert(strcmp(isurus_qpack_static_get(85U)->name, "content-security-policy") == 0);
    assert(strcmp(isurus_qpack_static_get(97U)->name, "x-frame-options") == 0);
    assert(strcmp(isurus_qpack_static_get(97U)->value, "deny") == 0);
    assert(strcmp(isurus_qpack_static_get(98U)->name, "x-frame-options") == 0);
    assert(strcmp(isurus_qpack_static_get(98U)->value, "sameorigin") == 0);

    /* Static-only roundtrip: exact indexed + name-ref literal + literal-name literal */
    {
        static const isurus_qpack_field tx[] = {
            { (const uint8_t *)":method", 7U, (const uint8_t *)"GET", 3U },          /* indexed 17 */
            { (const uint8_t *)":scheme", 7U, (const uint8_t *)"https", 5U },        /* indexed 23 */
            { (const uint8_t *)":path", 5U, (const uint8_t *)"/", 1U },              /* indexed 1 */
            { (const uint8_t *)":authority", 10U, (const uint8_t *)"example.com", 11U }, /* name-ref 0 */
            { (const uint8_t *)"x-frame-options", 15U, (const uint8_t *)"sameorigin", 10U }, /* indexed 98 (>62 multi-byte) */
            { (const uint8_t *)"content-type", 12U, (const uint8_t *)"application/cbor", 16U }, /* name-ref 44 (>14 multi-byte) */
            { (const uint8_t *)"x-isurus-wave", 13U, (const uint8_t *)"w6-51", 5U }  /* literal name + value */
        };
        const size_t n_tx = sizeof(tx) / sizeof(tx[0]);

        assert(isurus_qpack_encode_static_section(tx, n_tx, enc, sizeof(enc), &enc_len) == ISURUS_QUIC_OK);
        assert(enc[0] == 0x00U && enc[1] == 0x00U); /* RIC=0, Delta Base=0 */

        assert(isurus_qpack_decode_static_section(enc, enc_len, dec, 16U, &dec_count) == ISURUS_QUIC_OK);
        assert(dec_count == n_tx);
        for (i = 0U; i < n_tx; ++i) {
            assert(dec[i].name_len == tx[i].name_len);
            assert(memcmp(dec[i].name, tx[i].name, tx[i].name_len) == 0);
            assert(dec[i].value_len == tx[i].value_len);
            assert(memcmp(dec[i].value, tx[i].value, tx[i].value_len) == 0);
        }
    }

    /* Reject dynamic table references and out-of-range static indices */
    {
        static const uint8_t dyn_ric[]   = { 0x01U, 0x00U };
        static const uint8_t dyn_idx[]   = { 0x00U, 0x00U, 0x80U }; /* 1 T=0 0 */
        static const uint8_t dyn_nref[]  = { 0x00U, 0x00U, 0x40U }; /* 01 0 T=0 0 */
        static const uint8_t post_base[] = { 0x00U, 0x00U, 0x10U };
        static const uint8_t bad_idx[]   = { 0x00U, 0x00U, 0xffU, 0x24U }; /* 63 + 36 = 99 */
        static const uint8_t huff_val[]  = { 0x00U, 0x00U, 0x50U, 0x81U, 0x00U }; /* name-ref 0, H=1 */

        assert(isurus_qpack_decode_static_section(dyn_ric, sizeof(dyn_ric), dec, 16U, &dec_count)
               == ISURUS_QUIC_ERR_DYNAMIC_UNSUPPORTED);
        assert(isurus_qpack_decode_static_section(dyn_idx, sizeof(dyn_idx), dec, 16U, &dec_count)
               == ISURUS_QUIC_ERR_DYNAMIC_UNSUPPORTED);
        assert(isurus_qpack_decode_static_section(dyn_nref, sizeof(dyn_nref), dec, 16U, &dec_count)
               == ISURUS_QUIC_ERR_DYNAMIC_UNSUPPORTED);
        assert(isurus_qpack_decode_static_section(post_base, sizeof(post_base), dec, 16U, &dec_count)
               == ISURUS_QUIC_ERR_DYNAMIC_UNSUPPORTED);
        assert(isurus_qpack_decode_static_section(bad_idx, sizeof(bad_idx), dec, 16U, &dec_count)
               == ISURUS_QUIC_ERR_INVALID_IDX);
        assert(isurus_qpack_decode_static_section(huff_val, sizeof(huff_val), dec, 16U, &dec_count)
               == ISURUS_QUIC_ERR_HUFFMAN_UNSUPPORTED);
    }
}

static void test_rt_co_inclusion(void) {
    /* Confirm runtime header co-includes and links cleanly */
    isurus_print("isurus_quic_h3_rt_ok");
}

int main(void) {
    RUN_TEST(test_rfc9000_varint_vectors);
    RUN_TEST(test_quic_headers);
    RUN_TEST(test_quic_frames);
    RUN_TEST(test_h3_frames_and_reserved_rejection);
    RUN_TEST(test_qpack_static_table_and_codec);
    RUN_TEST(test_rt_co_inclusion);
    printf("test_quic_h3: %d/%d tests passed\n", g_tests_passed, g_tests_passed);
    return 0;
}
