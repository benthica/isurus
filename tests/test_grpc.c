#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "isurus_grpc.h"

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
} while (0)

static void test_varint_roundtrip(void) {
    static const uint64_t values[] = {
        0ULL, 1ULL, 127ULL, 128ULL, 150ULL, 300ULL,
        16383ULL, 16384ULL, 0xFFFFFFFFULL,
        (uint64_t)INT64_MAX, (uint64_t)INT64_MAX + 1ULL, UINT64_MAX
    };
    uint8_t buf[16];
    size_t i;

    for (i = 0U; i < sizeof(values) / sizeof(values[0]); i++) {
        isurus_pb_writer w;
        isurus_pb_reader r;
        uint64_t out = 0U;

        isurus_pb_writer_init(&w, buf, sizeof(buf));
        assert(isurus_pb_write_varint(&w, values[i]) == ISURUS_GRPC_OK);
        assert(w.pos >= 1U && w.pos <= ISURUS_PB_MAX_VARINT_BYTES);

        isurus_pb_reader_init(&r, buf, w.pos);
        assert(isurus_pb_read_varint(&r, &out) == ISURUS_GRPC_OK);
        assert(out == values[i]);
        assert(r.pos == w.pos);
    }

    /* Check canonical encoding of 150 (0x96 0x01) */
    {
        isurus_pb_writer w;
        isurus_pb_writer_init(&w, buf, sizeof(buf));
        assert(isurus_pb_write_varint(&w, 150ULL) == ISURUS_GRPC_OK);
        assert(w.pos == 2U && buf[0] == 0x96U && buf[1] == 0x01U);
    }

    /* int64 signed round-trips including negative values */
    {
        static const int64_t svals[] = { 0, 1, -1, -1234567890123LL, INT64_MAX, INT64_MIN };
        for (i = 0U; i < sizeof(svals) / sizeof(svals[0]); i++) {
            isurus_pb_writer w;
            isurus_pb_reader r;
            int64_t out = 0;

            isurus_pb_writer_init(&w, buf, sizeof(buf));
            assert(isurus_pb_write_int64(&w, svals[i]) == ISURUS_GRPC_OK);

            isurus_pb_reader_init(&r, buf, w.pos);
            assert(isurus_pb_read_int64(&r, &out) == ISURUS_GRPC_OK);
            assert(out == svals[i]);
            assert(r.pos == w.pos);
        }
    }

    /* Buffer too small */
    {
        isurus_pb_writer w;
        isurus_pb_writer_init(&w, buf, 1U);
        assert(isurus_pb_write_varint(&w, 128ULL) == ISURUS_GRPC_ERR_BUFFER);
    }
}

static void test_malformed_varint(void) {
    isurus_pb_reader r;
    uint64_t out = 0U;

    /* Empty buffer */
    isurus_pb_reader_init(&r, (const uint8_t*)"", 0U);
    assert(isurus_pb_read_varint(&r, &out) == ISURUS_GRPC_ERR_TRUNCATED);

    /* Truncated continuation */
    {
        static const uint8_t trunc[] = { 0x80U, 0x80U };
        isurus_pb_reader_init(&r, trunc, sizeof(trunc));
        assert(isurus_pb_read_varint(&r, &out) == ISURUS_GRPC_ERR_TRUNCATED);
    }

    /* 10th byte > 0x01 (overflow) */
    {
        static const uint8_t ovf[] = {
            0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
            0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x02U
        };
        isurus_pb_reader_init(&r, ovf, sizeof(ovf));
        assert(isurus_pb_read_varint(&r, &out) == ISURUS_GRPC_ERR_OVERFLOW);
    }

    /* 11-byte varint (10th byte has continuation bit) */
    {
        static const uint8_t too_long[] = {
            0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
            0x80U, 0x80U, 0x80U, 0x80U, 0x81U, 0x00U
        };
        isurus_pb_reader_init(&r, too_long, sizeof(too_long));
        assert(isurus_pb_read_varint(&r, &out) == ISURUS_GRPC_ERR_OVERFLOW);
    }
}

static void test_zigzag_edge_cases(void) {
    uint8_t buf[16];
    isurus_pb_writer w;
    isurus_pb_reader r;
    size_t i;

    /* Known ZigZag mappings */
    assert(isurus_pb_zigzag_encode32(0) == 0U);
    assert(isurus_pb_zigzag_encode32(-1) == 1U);
    assert(isurus_pb_zigzag_encode32(1) == 2U);
    assert(isurus_pb_zigzag_encode32(-2) == 3U);
    assert(isurus_pb_zigzag_encode32(INT32_MAX) == 0xFFFFFFFEU);
    assert(isurus_pb_zigzag_encode32(INT32_MIN) == 0xFFFFFFFFU);

    assert(isurus_pb_zigzag_encode64(0) == 0ULL);
    assert(isurus_pb_zigzag_encode64(-1) == 1ULL);
    assert(isurus_pb_zigzag_encode64(1) == 2ULL);
    assert(isurus_pb_zigzag_encode64(-2) == 3ULL);
    assert(isurus_pb_zigzag_encode64(INT64_MAX) == 0xFFFFFFFFFFFFFFFEULL);
    assert(isurus_pb_zigzag_encode64(INT64_MIN) == 0xFFFFFFFFFFFFFFFFULL);

    /* sint32 wire round-trip */
    {
        static const int32_t vals32[] = { 0, -1, 1, -2, 2, -100000, INT32_MAX, INT32_MIN };
        for (i = 0U; i < sizeof(vals32) / sizeof(vals32[0]); i++) {
            int32_t out = 0;
            isurus_pb_writer_init(&w, buf, sizeof(buf));
            assert(isurus_pb_write_sint32(&w, vals32[i]) == ISURUS_GRPC_OK);
            isurus_pb_reader_init(&r, buf, w.pos);
            assert(isurus_pb_read_sint32(&r, &out) == ISURUS_GRPC_OK);
            assert(out == vals32[i]);
        }
    }

    /* sint32 overflow (> UINT32_MAX on wire) */
    {
        int32_t out = 0;
        isurus_pb_writer_init(&w, buf, sizeof(buf));
        assert(isurus_pb_write_varint(&w, (uint64_t)UINT32_MAX + 1ULL) == ISURUS_GRPC_OK);
        isurus_pb_reader_init(&r, buf, w.pos);
        assert(isurus_pb_read_sint32(&r, &out) == ISURUS_GRPC_ERR_OVERFLOW);
    }

    /* sint64 wire round-trip */
    {
        static const int64_t vals64[] = { 0, -1, 1, -2, 2, INT64_MAX, INT64_MIN };
        for (i = 0U; i < sizeof(vals64) / sizeof(vals64[0]); i++) {
            int64_t out = 0;
            isurus_pb_writer_init(&w, buf, sizeof(buf));
            assert(isurus_pb_write_sint64(&w, vals64[i]) == ISURUS_GRPC_OK);
            isurus_pb_reader_init(&r, buf, w.pos);
            assert(isurus_pb_read_sint64(&r, &out) == ISURUS_GRPC_OK);
            assert(out == vals64[i]);
        }
    }
}

static void test_fixed_and_double(void) {
    uint8_t buf[32];
    isurus_pb_writer w;
    isurus_pb_reader r;
    uint32_t f32 = 0U;
    uint64_t f64 = 0U;
    double dbl = 0.0;
    const double expected_dbl = 3.141592653589793;

    isurus_pb_writer_init(&w, buf, sizeof(buf));
    assert(isurus_pb_write_fixed32(&w, 0xDEADBEEFU) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_fixed64(&w, 0x0102030405060708ULL) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_double(&w, expected_dbl) == ISURUS_GRPC_OK);
    assert(w.pos == 20U);

    /* Verify little-endian encoding of fixed32 */
    assert(buf[0] == 0xEFU && buf[1] == 0xBEU && buf[2] == 0xADU && buf[3] == 0xDEU);

    isurus_pb_reader_init(&r, buf, w.pos);
    assert(isurus_pb_read_fixed32(&r, &f32) == ISURUS_GRPC_OK);
    assert(f32 == 0xDEADBEEFU);
    assert(isurus_pb_read_fixed64(&r, &f64) == ISURUS_GRPC_OK);
    assert(f64 == 0x0102030405060708ULL);
    assert(isurus_pb_read_double(&r, &dbl) == ISURUS_GRPC_OK);
    assert(memcmp(&dbl, &expected_dbl, sizeof(dbl)) == 0);

    /* Truncation checks */
    isurus_pb_reader_init(&r, buf, 3U);
    assert(isurus_pb_read_fixed32(&r, &f32) == ISURUS_GRPC_ERR_TRUNCATED);
    isurus_pb_reader_init(&r, buf, 7U);
    assert(isurus_pb_read_fixed64(&r, &f64) == ISURUS_GRPC_ERR_TRUNCATED);
    isurus_pb_reader_init(&r, buf, 7U);
    assert(isurus_pb_read_double(&r, &dbl) == ISURUS_GRPC_ERR_TRUNCATED);
}

static void test_tags_and_rejection(void) {
    uint8_t buf[16];
    isurus_pb_writer w;
    isurus_pb_reader r;
    uint32_t fn = 0U;
    uint8_t wt = 0U;

    /* Valid round-trip for field 1 and max field */
    isurus_pb_writer_init(&w, buf, sizeof(buf));
    assert(isurus_pb_write_tag(&w, 1U, ISURUS_PB_WIRE_VARINT) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&w, ISURUS_PB_MAX_FIELD_NUMBER, ISURUS_PB_WIRE_LEN) == ISURUS_GRPC_OK);

    isurus_pb_reader_init(&r, buf, w.pos);
    assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_OK);
    assert(fn == 1U && wt == ISURUS_PB_WIRE_VARINT);
    assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_OK);
    assert(fn == ISURUS_PB_MAX_FIELD_NUMBER && wt == ISURUS_PB_WIRE_LEN);

    /* Encode rejections */
    isurus_pb_writer_init(&w, buf, sizeof(buf));
    assert(isurus_pb_write_tag(&w, 0U, ISURUS_PB_WIRE_VARINT) == ISURUS_GRPC_ERR_INVALID_FIELD);
    assert(isurus_pb_write_tag(&w, ISURUS_PB_MAX_FIELD_NUMBER + 1U, ISURUS_PB_WIRE_VARINT) == ISURUS_GRPC_ERR_INVALID_FIELD);
    assert(isurus_pb_write_tag(&w, 1U, 6U) == ISURUS_GRPC_ERR_INVALID_WIRE);
    assert(isurus_pb_write_tag(&w, 1U, 7U) == ISURUS_GRPC_ERR_INVALID_WIRE);

    /* Decode field_number == 0 rejection */
    {
        static const uint8_t zero_field[] = { 0x00U };
        isurus_pb_reader_init(&r, zero_field, sizeof(zero_field));
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_ERR_INVALID_FIELD);
    }

    /* Decode reserved wire types 6 and 7 rejection */
    {
        static const uint8_t wt6[] = { (1U << 3U) | 6U };
        static const uint8_t wt7[] = { (1U << 3U) | 7U };
        isurus_pb_reader_init(&r, wt6, sizeof(wt6));
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_ERR_INVALID_WIRE);
        isurus_pb_reader_init(&r, wt7, sizeof(wt7));
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_ERR_INVALID_WIRE);
    }
}

static void test_length_delimited_and_submessage(void) {
    uint8_t sub_buf[32];
    uint8_t msg_buf[64];
    isurus_pb_writer sub_w, msg_w;
    isurus_pb_reader msg_r, sub_r;
    uint32_t fn = 0U;
    uint8_t wt = 0U;
    const char* s = NULL;
    size_t slen = 0U;
    uint64_t num = 0U;

    /* Build submessage: field 1 = 42, field 2 = "hi" */
    isurus_pb_writer_init(&sub_w, sub_buf, sizeof(sub_buf));
    assert(isurus_pb_write_field_varint(&sub_w, 1U, 42ULL) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&sub_w, 2U, ISURUS_PB_WIRE_LEN) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_string(&sub_w, "hi", 2U) == ISURUS_GRPC_OK);

    /* Build outer message: field 1 = submessage, field 2 = "" (empty) */
    isurus_pb_writer_init(&msg_w, msg_buf, sizeof(msg_buf));
    assert(isurus_pb_write_field_submessage(&msg_w, 1U, sub_buf, sub_w.pos) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_field_bytes(&msg_w, 2U, NULL, 0U) == ISURUS_GRPC_OK);

    /* Decode outer and inner */
    isurus_pb_reader_init(&msg_r, msg_buf, msg_w.pos);
    assert(isurus_pb_read_tag(&msg_r, &fn, &wt) == ISURUS_GRPC_OK);
    assert(fn == 1U && wt == ISURUS_PB_WIRE_LEN);
    assert(isurus_pb_read_submessage(&msg_r, &sub_r) == ISURUS_GRPC_OK);

    assert(isurus_pb_read_tag(&sub_r, &fn, &wt) == ISURUS_GRPC_OK);
    assert(fn == 1U && wt == ISURUS_PB_WIRE_VARINT);
    assert(isurus_pb_read_varint(&sub_r, &num) == ISURUS_GRPC_OK && num == 42ULL);

    assert(isurus_pb_read_tag(&sub_r, &fn, &wt) == ISURUS_GRPC_OK);
    assert(fn == 2U && wt == ISURUS_PB_WIRE_LEN);
    assert(isurus_pb_read_string(&sub_r, &s, &slen) == ISURUS_GRPC_OK);
    assert(slen == 2U && memcmp(s, "hi", 2U) == 0);
    assert(isurus_pb_reader_remaining(&sub_r) == 0U);

    assert(isurus_pb_read_tag(&msg_r, &fn, &wt) == ISURUS_GRPC_OK);
    assert(fn == 2U && wt == ISURUS_PB_WIRE_LEN);
    assert(isurus_pb_read_string(&msg_r, &s, &slen) == ISURUS_GRPC_OK);
    assert(slen == 0U);

    /* Truncated length-delimited payload rejected */
    {
        static const uint8_t trunc_len[] = { 0x05U, 'a', 'b' };
        const uint8_t* ptr = NULL;
        size_t plen = 0U;
        isurus_pb_reader_init(&msg_r, trunc_len, sizeof(trunc_len));
        assert(isurus_pb_read_bytes(&msg_r, &ptr, &plen) == ISURUS_GRPC_ERR_TRUNCATED);
    }
}

static void test_skip_unknown_and_depth_limit(void) {
    uint8_t buf[128];
    isurus_pb_writer w;
    isurus_pb_reader r;
    uint32_t fn = 0U;
    uint8_t wt = 0U;
    uint64_t final_val = 0U;

    /* Encode unknown fields of types varint, i64, len, i32, group, then known field 99 = 777 */
    isurus_pb_writer_init(&w, buf, sizeof(buf));
    assert(isurus_pb_write_field_varint(&w, 1U, 12345ULL) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&w, 2U, ISURUS_PB_WIRE_I64) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_fixed64(&w, 999ULL) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_field_bytes(&w, 3U, (const uint8_t*)"skipme", 6U) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&w, 4U, ISURUS_PB_WIRE_I32) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_fixed32(&w, 888U) == ISURUS_GRPC_OK);
    /* Group field 5 containing nested group field 6 */
    assert(isurus_pb_write_tag(&w, 5U, ISURUS_PB_WIRE_SGROUP) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&w, 6U, ISURUS_PB_WIRE_SGROUP) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_field_varint(&w, 7U, 1ULL) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&w, 6U, ISURUS_PB_WIRE_EGROUP) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_tag(&w, 5U, ISURUS_PB_WIRE_EGROUP) == ISURUS_GRPC_OK);
    assert(isurus_pb_write_field_varint(&w, 99U, 777ULL) == ISURUS_GRPC_OK);

    /* Skip all unknown fields with sufficient depth limit */
    isurus_pb_reader_init(&r, buf, w.pos);
    while (isurus_pb_reader_remaining(&r) > 0U) {
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_OK);
        if (fn == 99U) {
            assert(wt == ISURUS_PB_WIRE_VARINT);
            assert(isurus_pb_read_varint(&r, &final_val) == ISURUS_GRPC_OK);
            break;
        }
        assert(isurus_pb_skip_field(&r, fn, wt, 8U) == ISURUS_GRPC_OK);
    }
    assert(final_val == 777ULL);
    assert(isurus_pb_reader_remaining(&r) == 0U);

    /* Group recursion depth limit enforced */
    {
        isurus_pb_writer gw;
        uint8_t gbuf[64];
        int depth_i;
        isurus_pb_writer_init(&gw, gbuf, sizeof(gbuf));
        for (depth_i = 0; depth_i < 5; depth_i++) {
            assert(isurus_pb_write_tag(&gw, 1U, ISURUS_PB_WIRE_SGROUP) == ISURUS_GRPC_OK);
        }
        for (depth_i = 0; depth_i < 5; depth_i++) {
            assert(isurus_pb_write_tag(&gw, 1U, ISURUS_PB_WIRE_EGROUP) == ISURUS_GRPC_OK);
        }
        isurus_pb_reader_init(&r, gbuf, gw.pos);
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_OK);
        assert(isurus_pb_skip_field(&r, fn, wt, 3U) == ISURUS_GRPC_ERR_MAX_DEPTH);

        isurus_pb_reader_init(&r, gbuf, gw.pos);
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_OK);
        assert(isurus_pb_skip_field(&r, fn, wt, 5U) == ISURUS_GRPC_OK);
    }

    /* Unmatched EGROUP rejected */
    {
        static const uint8_t egrp[] = { (1U << 3U) | ISURUS_PB_WIRE_EGROUP };
        isurus_pb_reader_init(&r, egrp, sizeof(egrp));
        assert(isurus_pb_read_tag(&r, &fn, &wt) == ISURUS_GRPC_OK);
        assert(isurus_pb_skip_field(&r, fn, wt, ISURUS_PB_DEFAULT_MAX_DEPTH) == ISURUS_GRPC_ERR_INVALID_WIRE);
    }
}

static void test_grpc_framing(void) {
    static const uint8_t payload[] = { 0x08U, 0x96U, 0x01U };
    uint8_t frame_buf[32];
    size_t out_len = 0U;
    size_t consumed = 0U;
    isurus_grpc_frame f;

    /* Uncompressed frame round-trip */
    assert(isurus_grpc_encode_frame(0U, payload, (uint32_t)sizeof(payload), 1024U,
                                    frame_buf, sizeof(frame_buf), &out_len) == ISURUS_GRPC_OK);
    assert(out_len == 8U);
    assert(frame_buf[0] == 0U && frame_buf[1] == 0U && frame_buf[2] == 0U &&
           frame_buf[3] == 0U && frame_buf[4] == 3U);

    assert(isurus_grpc_decode_frame(frame_buf, out_len, 1024U, &f, &consumed) == ISURUS_GRPC_OK);
    assert(consumed == 8U && f.compressed == 0U && f.length == 3U);
    assert(memcmp(f.payload, payload, 3U) == 0);

    /* Compressed flag = 1 allowed */
    assert(isurus_grpc_encode_frame(1U, NULL, 0U, 1024U,
                                    frame_buf, sizeof(frame_buf), &out_len) == ISURUS_GRPC_OK);
    assert(out_len == 5U);
    assert(isurus_grpc_decode_frame(frame_buf, out_len, 1024U, &f, &consumed) == ISURUS_GRPC_OK);
    assert(consumed == 5U && f.compressed == 1U && f.length == 0U);

    /* Invalid compressed flag (> 1) rejected on encode and decode */
    assert(isurus_grpc_encode_frame(2U, payload, 3U, 1024U,
                                    frame_buf, sizeof(frame_buf), &out_len) == ISURUS_GRPC_ERR_INVALID_FLAG);
    frame_buf[0] = 2U;
    assert(isurus_grpc_decode_frame(frame_buf, 5U, 1024U, &f, &consumed) == ISURUS_GRPC_ERR_INVALID_FLAG);

    /* Max message size enforcement on encode and decode */
    assert(isurus_grpc_encode_frame(0U, payload, 3U, 2U,
                                    frame_buf, sizeof(frame_buf), &out_len) == ISURUS_GRPC_ERR_MSG_TOO_LARGE);
    assert(isurus_grpc_encode_frame(0U, payload, 3U, 3U,
                                    frame_buf, sizeof(frame_buf), &out_len) == ISURUS_GRPC_OK);
    assert(isurus_grpc_decode_frame(frame_buf, out_len, 2U, &f, &consumed) == ISURUS_GRPC_ERR_MSG_TOO_LARGE);

    /* Truncated header and payload */
    assert(isurus_grpc_decode_frame(frame_buf, 4U, 1024U, &f, &consumed) == ISURUS_GRPC_ERR_TRUNCATED);
    assert(isurus_grpc_decode_frame(frame_buf, out_len - 1U, 1024U, &f, &consumed) == ISURUS_GRPC_ERR_TRUNCATED);
}

static void test_grpc_status_codes(void) {
    static const char* const expected[17] = {
        "OK",
        "CANCELLED",
        "UNKNOWN",
        "INVALID_ARGUMENT",
        "DEADLINE_EXCEEDED",
        "NOT_FOUND",
        "ALREADY_EXISTS",
        "PERMISSION_DENIED",
        "RESOURCE_EXHAUSTED",
        "FAILED_PRECONDITION",
        "ABORTED",
        "OUT_OF_RANGE",
        "UNIMPLEMENTED",
        "INTERNAL",
        "UNAVAILABLE",
        "DATA_LOSS",
        "UNAUTHENTICATED"
    };
    int i;
    for (i = 0; i < 17; i++) {
        assert(isurus_grpc_status_valid(i));
        assert(strcmp(isurus_grpc_status_name(i), expected[i]) == 0);
    }
    assert(!isurus_grpc_status_valid(-1));
    assert(!isurus_grpc_status_valid(17));
    assert(isurus_grpc_status_name(-1) == NULL);
    assert(isurus_grpc_status_name(17) == NULL);
}

static void test_grpc_timeout_parser(void) {
    uint64_t ms = 0U;

    assert(isurus_grpc_parse_timeout("1H", 2U, &ms) == ISURUS_GRPC_OK && ms == 3600000ULL);
    assert(isurus_grpc_parse_timeout("2M", 2U, &ms) == ISURUS_GRPC_OK && ms == 120000ULL);
    assert(isurus_grpc_parse_timeout("5S", 2U, &ms) == ISURUS_GRPC_OK && ms == 5000ULL);
    assert(isurus_grpc_parse_timeout("250m", 4U, &ms) == ISURUS_GRPC_OK && ms == 250ULL);
    assert(isurus_grpc_parse_timeout("5000u", 5U, &ms) == ISURUS_GRPC_OK && ms == 5ULL);
    assert(isurus_grpc_parse_timeout("500u", 4U, &ms) == ISURUS_GRPC_OK && ms == 0ULL);
    assert(isurus_grpc_parse_timeout("3000000n", 8U, &ms) == ISURUS_GRPC_OK && ms == 3ULL);
    assert(isurus_grpc_parse_timeout("99999999H", 9U, &ms) == ISURUS_GRPC_OK &&
           ms == 99999999ULL * 3600000ULL);

    /* Reject invalid headers */
    assert(isurus_grpc_parse_timeout("", 0U, &ms) == ISURUS_GRPC_ERR_INVALID_TIMEOUT);
    assert(isurus_grpc_parse_timeout("S", 1U, &ms) == ISURUS_GRPC_ERR_INVALID_TIMEOUT);
    assert(isurus_grpc_parse_timeout("10s", 3U, &ms) == ISURUS_GRPC_ERR_INVALID_TIMEOUT);
    assert(isurus_grpc_parse_timeout("-5S", 3U, &ms) == ISURUS_GRPC_ERR_INVALID_TIMEOUT);
    assert(isurus_grpc_parse_timeout("12a3S", 5U, &ms) == ISURUS_GRPC_ERR_INVALID_TIMEOUT);
    assert(isurus_grpc_parse_timeout("100000000S", 10U, &ms) == ISURUS_GRPC_ERR_INVALID_TIMEOUT);
}

int main(void) {
    RUN_TEST(test_varint_roundtrip);
    RUN_TEST(test_malformed_varint);
    RUN_TEST(test_zigzag_edge_cases);
    RUN_TEST(test_fixed_and_double);
    RUN_TEST(test_tags_and_rejection);
    RUN_TEST(test_length_delimited_and_submessage);
    RUN_TEST(test_skip_unknown_and_depth_limit);
    RUN_TEST(test_grpc_framing);
    RUN_TEST(test_grpc_status_codes);
    RUN_TEST(test_grpc_timeout_parser);
    printf("PASS: test_grpc (%d/%d tests)\n", g_tests_passed, g_tests_passed);
    return 0;
}
