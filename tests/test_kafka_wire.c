#include "isurus_rt.h"
#include "isurus_kafka_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_crc32c(void) {
    const uint8_t vec[] = "123456789";
    uint32_t crc = isurus_kafka_crc32c(vec, 9U);
    uint32_t inc;
    assert(crc == 0xE3069283U);
    assert(isurus_kafka_crc32c(NULL, 0U) == 0U);
    assert(isurus_kafka_crc32c((const uint8_t*)"", 0U) == 0U);

    inc = isurus_kafka_crc32c_update(0U, vec, 4U);
    inc = isurus_kafka_crc32c_update(inc, vec + 4U, 5U);
    assert(inc == 0xE3069283U);
    printf("[PASS] crc32c standard vector (0x%08X)\n", crc);
}

static void test_primitives_and_varints(void) {
    uint8_t buf[256];
    isurus_kafka_writer_t w;
    isurus_kafka_reader_t r;
    int8_t i8 = 0;
    uint8_t u8 = 0;
    int16_t i16 = 0;
    uint16_t u16 = 0;
    int32_t i32 = 0;
    uint32_t u32 = 0;
    int64_t i64 = 0;
    uint64_t u64 = 0;
    bool b = false;
    isurus_kafka_str_t s;
    isurus_kafka_bytes_t by;
    int32_t arr_len = 0;

    isurus_kafka_writer_init(&w, buf, sizeof(buf));
    assert(isurus_kafka_write_i8(&w, -42) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_u8(&w, 250U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_bool(&w, true) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i16(&w, -12345) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_u16(&w, 0xABCDU) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, INT32_MIN) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_u32(&w, 0x12345678U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i64(&w, INT64_MIN) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_u64(&w, 0x0102030405060708ULL) == ISURUS_KAFKA_OK);

    /* Varints & zigzag */
    assert(isurus_kafka_write_uvarint32(&w, 0U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_uvarint32(&w, 300U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_uvarint64(&w, UINT64_MAX) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varint(&w, 0) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varint(&w, -1) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varint(&w, INT32_MAX) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varint(&w, INT32_MIN) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varlong(&w, -9876543210LL) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varlong(&w, INT64_MAX) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_varlong(&w, INT64_MIN) == ISURUS_KAFKA_OK);

    /* Strings, bytes, compact strings & compact array lengths */
    assert(isurus_kafka_write_nullable_string(&w, NULL, 0U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_string(&w, "kafka", 5U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_nullable_bytes(&w, NULL, 0U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_bytes(&w, (const uint8_t*)"\xDE\xAD", 2U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_compact_nullable_string(&w, NULL, 0U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_compact_string(&w, "compact", 7U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_compact_array_len(&w, -1) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_compact_array_len(&w, 3) == ISURUS_KAFKA_OK);

    isurus_kafka_reader_init(&r, buf, w.pos);
    assert(isurus_kafka_read_i8(&r, &i8) == ISURUS_KAFKA_OK && i8 == -42);
    assert(isurus_kafka_read_u8(&r, &u8) == ISURUS_KAFKA_OK && u8 == 250U);
    assert(isurus_kafka_read_bool(&r, &b) == ISURUS_KAFKA_OK && b == true);
    assert(isurus_kafka_read_i16(&r, &i16) == ISURUS_KAFKA_OK && i16 == -12345);
    assert(isurus_kafka_read_u16(&r, &u16) == ISURUS_KAFKA_OK && u16 == 0xABCDU);
    assert(isurus_kafka_read_i32(&r, &i32) == ISURUS_KAFKA_OK && i32 == INT32_MIN);
    assert(isurus_kafka_read_u32(&r, &u32) == ISURUS_KAFKA_OK && u32 == 0x12345678U);
    assert(isurus_kafka_read_i64(&r, &i64) == ISURUS_KAFKA_OK && i64 == INT64_MIN);
    assert(isurus_kafka_read_u64(&r, &u64) == ISURUS_KAFKA_OK && u64 == 0x0102030405060708ULL);

    assert(isurus_kafka_read_uvarint32(&r, &u32) == ISURUS_KAFKA_OK && u32 == 0U);
    assert(isurus_kafka_read_uvarint32(&r, &u32) == ISURUS_KAFKA_OK && u32 == 300U);
    assert(isurus_kafka_read_uvarint64(&r, &u64) == ISURUS_KAFKA_OK && u64 == UINT64_MAX);
    assert(isurus_kafka_read_varint(&r, &i32) == ISURUS_KAFKA_OK && i32 == 0);
    assert(isurus_kafka_read_varint(&r, &i32) == ISURUS_KAFKA_OK && i32 == -1);
    assert(isurus_kafka_read_varint(&r, &i32) == ISURUS_KAFKA_OK && i32 == INT32_MAX);
    assert(isurus_kafka_read_varint(&r, &i32) == ISURUS_KAFKA_OK && i32 == INT32_MIN);
    assert(isurus_kafka_read_varlong(&r, &i64) == ISURUS_KAFKA_OK && i64 == -9876543210LL);
    assert(isurus_kafka_read_varlong(&r, &i64) == ISURUS_KAFKA_OK && i64 == INT64_MAX);
    assert(isurus_kafka_read_varlong(&r, &i64) == ISURUS_KAFKA_OK && i64 == INT64_MIN);

    assert(isurus_kafka_read_nullable_string(&r, &s) == ISURUS_KAFKA_OK && s.is_null);
    assert(isurus_kafka_read_string(&r, &s) == ISURUS_KAFKA_OK && !s.is_null && s.len == 5U && memcmp(s.data, "kafka", 5U) == 0);
    assert(isurus_kafka_read_nullable_bytes(&r, &by) == ISURUS_KAFKA_OK && by.is_null);
    assert(isurus_kafka_read_nullable_bytes(&r, &by) == ISURUS_KAFKA_OK && !by.is_null && by.len == 2U && by.data[0] == 0xDEU && by.data[1] == 0xADU);
    assert(isurus_kafka_read_compact_nullable_string(&r, &s) == ISURUS_KAFKA_OK && s.is_null);
    assert(isurus_kafka_read_compact_string(&r, &s) == ISURUS_KAFKA_OK && !s.is_null && s.len == 7U && memcmp(s.data, "compact", 7U) == 0);
    assert(isurus_kafka_read_compact_array_len(&r, &arr_len) == ISURUS_KAFKA_OK && arr_len == -1);
    assert(isurus_kafka_read_compact_array_len(&r, &arr_len) == ISURUS_KAFKA_OK && arr_len == 3);
    assert(isurus_kafka_reader_remaining(&r) == 0U);

    /* Varint overflow check (10th byte > 0x01) */
    {
        const uint8_t bad_v64[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02};
        isurus_kafka_reader_init(&r, bad_v64, sizeof(bad_v64));
        assert(isurus_kafka_read_uvarint64(&r, &u64) == ISURUS_KAFKA_ERR_OVERFLOW);
    }
    /* Truncated varint check */
    {
        const uint8_t trunc_v[] = {0x80, 0x81};
        isurus_kafka_reader_init(&r, trunc_v, sizeof(trunc_v));
        assert(isurus_kafka_read_uvarint32(&r, &u32) == ISURUS_KAFKA_ERR_TRUNCATED);
    }
    printf("[PASS] primitives, varint/zigzag, strings/bytes, compact arrays\n");
}

static void test_framing_and_errors(void) {
    uint8_t buf[64] = {0};
    isurus_kafka_frame_t frame;
    size_t consumed = 0U;
    isurus_kafka_writer_t w;
    isurus_kafka_reader_t r;
    size_t size_pos = 0U;
    isurus_kafka_request_header_t rh;
    int32_t corr = 0;

    /* Too short for frame header */
    assert(isurus_kafka_decode_frame(buf, 3U, 1024U, &frame, &consumed) == ISURUS_KAFKA_ERR_TRUNCATED);

    /* Negative frame length */
    isurus_kafka_put_u32_be(buf, 0xFFFFFFFFU);
    assert(isurus_kafka_decode_frame(buf, 8U, 1024U, &frame, &consumed) == ISURUS_KAFKA_ERR_INVALID_LEN);

    /* Oversized frame */
    isurus_kafka_put_u32_be(buf, 2048U);
    assert(isurus_kafka_decode_frame(buf, 8U, 1024U, &frame, &consumed) == ISURUS_KAFKA_ERR_FRAME_TOO_LARGE);

    /* Truncated payload */
    isurus_kafka_put_u32_be(buf, 20U);
    assert(isurus_kafka_decode_frame(buf, 10U, 1024U, &frame, &consumed) == ISURUS_KAFKA_ERR_TRUNCATED);

    /* Valid RequestHeader v2 roundtrip */
    isurus_kafka_writer_init(&w, buf, sizeof(buf));
    assert(isurus_kafka_begin_frame(&w, &size_pos) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_request_header_v2(&w, ISURUS_KAFKA_API_API_VERSIONS, 3, 99, "isurus", 6U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_end_frame(&w, size_pos, 1024U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, w.pos, 1024U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(consumed == w.pos);
    isurus_kafka_reader_init(&r, frame.payload, frame.size);
    assert(isurus_kafka_read_request_header_v2(&r, &rh) == ISURUS_KAFKA_OK);
    assert(rh.api_key == 18 && rh.api_version == 3 && rh.correlation_id == 99);
    assert(rh.client_id.len == 6U && memcmp(rh.client_id.data, "isurus", 6U) == 0);
    assert(isurus_kafka_reader_remaining(&r) == 0U);

    /* ResponseHeader v1 with tagged field skip */
    isurus_kafka_writer_init(&w, buf, sizeof(buf));
    assert(isurus_kafka_write_i32(&w, 1234) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_uvarint32(&w, 1U) == ISURUS_KAFKA_OK); /* 1 tagged field */
    assert(isurus_kafka_write_uvarint32(&w, 7U) == ISURUS_KAFKA_OK); /* tag 7 */
    assert(isurus_kafka_write_uvarint32(&w, 2U) == ISURUS_KAFKA_OK); /* len 2 */
    assert(isurus_kafka_write_raw(&w, (const uint8_t*)"ok", 2U) == ISURUS_KAFKA_OK);
    isurus_kafka_reader_init(&r, buf, w.pos);
    assert(isurus_kafka_read_response_header_v1(&r, &corr) == ISURUS_KAFKA_OK && corr == 1234);
    assert(isurus_kafka_reader_remaining(&r) == 0U);

    printf("[PASS] framing, RequestHeader v1/v2, ResponseHeader v0/v1, truncation/oversize rejection\n");
}

static void test_api_versions(void) {
    uint8_t buf[256];
    size_t len = 0U;
    isurus_kafka_frame_t frame;
    size_t consumed = 0U;
    isurus_kafka_reader_t r;
    isurus_kafka_request_header_t rh;
    isurus_kafka_str_t s;
    const isurus_kafka_api_version_t apis[2] = {
        {ISURUS_KAFKA_API_PRODUCE, 3, 8},
        {ISURUS_KAFKA_API_FETCH, 4, 11}
    };
    isurus_kafka_api_versions_resp_t hdr;
    isurus_kafka_api_version_t parsed[4];

    /* Request v3 (flexible) */
    assert(isurus_kafka_encode_api_versions_req(buf, sizeof(buf), &len,
           3, 42, "isurus-client", 13U, "isurus", 6U, "3.2.0", 5U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, len, 4096U, &frame, &consumed) == ISURUS_KAFKA_OK);
    isurus_kafka_reader_init(&r, frame.payload, frame.size);
    assert(isurus_kafka_read_request_header_v2(&r, &rh) == ISURUS_KAFKA_OK);
    assert(rh.api_key == ISURUS_KAFKA_API_API_VERSIONS && rh.api_version == 3 && rh.correlation_id == 42);
    assert(isurus_kafka_read_compact_string(&r, &s) == ISURUS_KAFKA_OK && s.len == 6U && memcmp(s.data, "isurus", 6U) == 0);
    assert(isurus_kafka_read_compact_string(&r, &s) == ISURUS_KAFKA_OK && s.len == 5U && memcmp(s.data, "3.2.0", 5U) == 0);
    assert(isurus_kafka_skip_tagged_fields(&r) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_reader_remaining(&r) == 0U);

    /* Response v3 roundtrip */
    assert(isurus_kafka_encode_api_versions_resp(buf, sizeof(buf), &len,
           3, 42, 0, apis, 2U, 15) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, len, 4096U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_api_versions_resp(frame.payload, frame.size, 3, &hdr, parsed, 4U) == ISURUS_KAFKA_OK);
    assert(hdr.correlation_id == 42 && hdr.error_code == 0 && hdr.api_count == 2U && hdr.throttle_time_ms == 15);
    assert(parsed[0].api_key == 0 && parsed[0].min_version == 3 && parsed[0].max_version == 8);
    assert(parsed[1].api_key == 1 && parsed[1].min_version == 4 && parsed[1].max_version == 11);

    /* Response v2 roundtrip */
    assert(isurus_kafka_encode_api_versions_resp(buf, sizeof(buf), &len,
           2, 7, 0, apis, 2U, 0) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, len, 4096U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_api_versions_resp(frame.payload, frame.size, 2, &hdr, parsed, 4U) == ISURUS_KAFKA_OK);
    assert(hdr.correlation_id == 7 && hdr.api_count == 2U);

    printf("[PASS] ApiVersions (key 18) v2 & v3 request/response\n");
}

static void test_metadata(void) {
    uint8_t buf[512];
    size_t len = 0U;
    const char* topics[1] = {"orders"};
    isurus_kafka_frame_t frame;
    size_t consumed = 0U;
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    isurus_kafka_metadata_resp_t hdr;
    isurus_kafka_broker_t brokers[2];
    isurus_kafka_topic_meta_t tmeta[2];
    isurus_kafka_partition_meta_t pmeta[2];
    size_t total_parts = 0U;

    /* Encode Metadata v7 request */
    assert(isurus_kafka_encode_metadata_req(buf, sizeof(buf), &len,
           7, 101, "isurus", 6U, topics, 1U, true) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, len, 4096U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(consumed == len);

    /* Build synthetic Metadata v7 response */
    isurus_kafka_writer_init(&w, buf, sizeof(buf));
    assert(isurus_kafka_begin_frame(&w, &size_pos) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 101) == ISURUS_KAFKA_OK);              /* correlation_id */
    assert(isurus_kafka_write_i32(&w, 5) == ISURUS_KAFKA_OK);                /* throttle_time_ms */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* 1 broker */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* node_id */
    assert(isurus_kafka_write_string(&w, "broker1", 7U) == ISURUS_KAFKA_OK); /* host */
    assert(isurus_kafka_write_i32(&w, 9092) == ISURUS_KAFKA_OK);             /* port */
    assert(isurus_kafka_write_string(&w, "rack-a", 6U) == ISURUS_KAFKA_OK);  /* rack */
    assert(isurus_kafka_write_string(&w, "cluster-1", 9U) == ISURUS_KAFKA_OK); /* cluster_id */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* controller_id */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* 1 topic */
    assert(isurus_kafka_write_i16(&w, 0) == ISURUS_KAFKA_OK);                /* topic error_code */
    assert(isurus_kafka_write_string(&w, "orders", 6U) == ISURUS_KAFKA_OK);  /* topic name */
    assert(isurus_kafka_write_bool(&w, false) == ISURUS_KAFKA_OK);           /* is_internal */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* 1 partition */
    assert(isurus_kafka_write_i16(&w, 0) == ISURUS_KAFKA_OK);                /* part error_code */
    assert(isurus_kafka_write_i32(&w, 0) == ISURUS_KAFKA_OK);                /* partition_index */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* leader_id */
    assert(isurus_kafka_write_i32(&w, 3) == ISURUS_KAFKA_OK);                /* leader_epoch */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* replicas len */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* replica 1 */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* isr len */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);                /* isr 1 */
    assert(isurus_kafka_write_i32(&w, 0) == ISURUS_KAFKA_OK);                /* offline len */
    assert(isurus_kafka_end_frame(&w, size_pos, 4096U) == ISURUS_KAFKA_OK);

    assert(isurus_kafka_decode_frame(buf, w.pos, 4096U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_metadata_resp(frame.payload, frame.size, 7,
           &hdr, brokers, 2U, tmeta, 2U, pmeta, 2U, &total_parts) == ISURUS_KAFKA_OK);
    assert(hdr.correlation_id == 101 && hdr.throttle_time_ms == 5 && hdr.controller_id == 1);
    assert(hdr.broker_count == 1U && brokers[0].node_id == 1 && brokers[0].port == 9092);
    assert(brokers[0].host.len == 7U && memcmp(brokers[0].host.data, "broker1", 7U) == 0);
    assert(hdr.topic_count == 1U && total_parts == 1U);
    assert(tmeta[0].name.len == 6U && memcmp(tmeta[0].name.data, "orders", 6U) == 0);
    assert(pmeta[0].leader_id == 1 && pmeta[0].leader_epoch == 3 && pmeta[0].replica_count == 1U && pmeta[0].isr_count == 1U);

    printf("[PASS] Metadata (key 3) request/response (brokers + partitions)\n");
}

static size_t build_sample_batch(uint8_t* batch, size_t cap) {
    size_t blen = 0U;
    const isurus_kafka_record_header_t hdrs[1] = {
        {"trace-id", 8U, (const uint8_t*)"abc123", 6U, false}
    };
    const isurus_kafka_record_input_t recs[2] = {
        {0, 0, 0, (const uint8_t*)"k1", 2U, false, (const uint8_t*)"hello", 5U, false, hdrs, 1U},
        {0, 50, 1, NULL, 0U, true, (const uint8_t*)"world!", 6U, false, NULL, 0U}
    };
    assert(isurus_kafka_build_record_batch_v2(batch, cap, &blen,
           1000LL, 2, 0, 1700000000000LL, 55LL, 1, 10, recs, 2U) == ISURUS_KAFKA_OK);
    return blen;
}

static void test_record_batch_v2(void) {
    uint8_t batch[512];
    size_t blen = build_sample_batch(batch, sizeof(batch));
    isurus_kafka_record_batch_t parsed;
    size_t consumed = 0U;
    isurus_kafka_reader_t rr;
    isurus_kafka_record_view_t rv;
    isurus_kafka_reader_t hr;
    isurus_kafka_str_t hk;
    isurus_kafka_bytes_t hv;
    uint8_t tampered[512];

    assert(isurus_kafka_parse_record_batch_v2(batch, blen, &parsed, &consumed) == ISURUS_KAFKA_OK);
    assert(consumed == blen);
    assert(parsed.magic == 2);
    assert(parsed.base_offset == 1000LL);
    assert(parsed.partition_leader_epoch == 2);
    assert(parsed.last_offset_delta == 1);
    assert(parsed.base_timestamp == 1700000000000LL);
    assert(parsed.max_timestamp == 1700000000050LL);
    assert(parsed.producer_id == 55LL && parsed.producer_epoch == 1 && parsed.base_sequence == 10);
    assert(parsed.records_count == 2);

    isurus_kafka_reader_init(&rr, parsed.records_ptr, parsed.records_len);
    assert(isurus_kafka_next_record_v2(&rr, &rv) == ISURUS_KAFKA_OK);
    assert(rv.offset_delta == 0 && rv.timestamp_delta == 0);
    assert(!rv.key_is_null && rv.key_len == 2U && memcmp(rv.key, "k1", 2U) == 0);
    assert(!rv.value_is_null && rv.value_len == 5U && memcmp(rv.value, "hello", 5U) == 0);
    assert(rv.header_count == 1U);
    isurus_kafka_reader_init(&hr, rv.headers_ptr, rv.headers_len);
    assert(isurus_kafka_next_record_header_v2(&hr, &hk, &hv) == ISURUS_KAFKA_OK);
    assert(hk.len == 8U && memcmp(hk.data, "trace-id", 8U) == 0);
    assert(!hv.is_null && hv.len == 6U && memcmp(hv.data, "abc123", 6U) == 0);

    assert(isurus_kafka_next_record_v2(&rr, &rv) == ISURUS_KAFKA_OK);
    assert(rv.offset_delta == 1 && rv.timestamp_delta == 50 && rv.key_is_null);
    assert(!rv.value_is_null && rv.value_len == 6U && memcmp(rv.value, "world!", 6U) == 0);
    assert(isurus_kafka_reader_remaining(&rr) == 0U);

    /* Tamper payload byte -> must reject CRC32C */
    memcpy(tampered, batch, blen);
    tampered[blen - 1U] ^= 0x01U;
    assert(isurus_kafka_parse_record_batch_v2(tampered, blen, &parsed, &consumed) == ISURUS_KAFKA_ERR_BAD_CRC);

    /* Bad magic byte -> must reject */
    memcpy(tampered, batch, blen);
    tampered[16] = 1;
    assert(isurus_kafka_parse_record_batch_v2(tampered, blen, &parsed, &consumed) == ISURUS_KAFKA_ERR_BAD_MAGIC);

    /* Truncated batch -> must reject */
    assert(isurus_kafka_parse_record_batch_v2(batch, blen - 1U, &parsed, &consumed) == ISURUS_KAFKA_ERR_TRUNCATED);

    printf("[PASS] RecordBatch v2 build + CRC32C verify + tamper/magic/truncation reject\n");
}

static void test_produce_and_fetch(void) {
    uint8_t batch[512];
    size_t blen = build_sample_batch(batch, sizeof(batch));
    uint8_t buf[1024];
    size_t len = 0U;
    isurus_kafka_frame_t frame;
    size_t consumed = 0U;
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    isurus_kafka_produce_resp_t pr_hdr;
    isurus_kafka_produce_part_resp_t pr_parts[2];
    isurus_kafka_fetch_resp_t fr_hdr;
    isurus_kafka_fetch_part_resp_t fr_parts[2];
    isurus_kafka_record_batch_t rb;
    size_t rb_consumed = 0U;

    /* Produce v7 request */
    assert(isurus_kafka_encode_produce_req(buf, sizeof(buf), &len,
           7, 200, "isurus", 6U, NULL, 0U, -1, 5000, "events", 6U, 0, batch, blen) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, len, 8192U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(consumed == len);

    /* Synthetic Produce v7 response */
    isurus_kafka_writer_init(&w, buf, sizeof(buf));
    assert(isurus_kafka_begin_frame(&w, &size_pos) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 200) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_string(&w, "events", 6U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 0) == ISURUS_KAFKA_OK);       /* partition */
    assert(isurus_kafka_write_i16(&w, 0) == ISURUS_KAFKA_OK);       /* error_code */
    assert(isurus_kafka_write_i64(&w, 1000LL) == ISURUS_KAFKA_OK);  /* base_offset */
    assert(isurus_kafka_write_i64(&w, -1LL) == ISURUS_KAFKA_OK);    /* log_append_time_ms */
    assert(isurus_kafka_write_i64(&w, 0LL) == ISURUS_KAFKA_OK);     /* log_start_offset */
    assert(isurus_kafka_write_i32(&w, 12) == ISURUS_KAFKA_OK);      /* throttle_time_ms */
    assert(isurus_kafka_end_frame(&w, size_pos, 8192U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, w.pos, 8192U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_produce_resp(frame.payload, frame.size, 7, &pr_hdr, pr_parts, 2U) == ISURUS_KAFKA_OK);
    assert(pr_hdr.correlation_id == 200 && pr_hdr.partition_count == 1U && pr_hdr.throttle_time_ms == 12);
    assert(pr_parts[0].base_offset == 1000LL && pr_parts[0].error_code == 0);

    /* Fetch v11 request */
    assert(isurus_kafka_encode_fetch_req(buf, sizeof(buf), &len,
           11, 201, "isurus", 6U, 500, 1, 65536, 0, "events", 6U, 0, 1000LL, 65536) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_frame(buf, len, 8192U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(consumed == len);

    /* Synthetic Fetch v11 response containing our RecordBatch v2 */
    isurus_kafka_writer_init(&w, buf, sizeof(buf));
    assert(isurus_kafka_begin_frame(&w, &size_pos) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 201) == ISURUS_KAFKA_OK);    /* correlation_id */
    assert(isurus_kafka_write_i32(&w, 0) == ISURUS_KAFKA_OK);      /* throttle_time_ms */
    assert(isurus_kafka_write_i16(&w, 0) == ISURUS_KAFKA_OK);      /* error_code */
    assert(isurus_kafka_write_i32(&w, 0) == ISURUS_KAFKA_OK);      /* session_id */
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);      /* 1 topic */
    assert(isurus_kafka_write_string(&w, "events", 6U) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_write_i32(&w, 1) == ISURUS_KAFKA_OK);      /* 1 partition */
    assert(isurus_kafka_write_i32(&w, 0) == ISURUS_KAFKA_OK);      /* partition_index */
    assert(isurus_kafka_write_i16(&w, 0) == ISURUS_KAFKA_OK);      /* error_code */
    assert(isurus_kafka_write_i64(&w, 1002LL) == ISURUS_KAFKA_OK); /* high_watermark */
    assert(isurus_kafka_write_i64(&w, 1002LL) == ISURUS_KAFKA_OK); /* last_stable_offset */
    assert(isurus_kafka_write_i64(&w, 0LL) == ISURUS_KAFKA_OK);    /* log_start_offset */
    assert(isurus_kafka_write_i32(&w, -1) == ISURUS_KAFKA_OK);     /* aborted_transactions = null */
    assert(isurus_kafka_write_i32(&w, -1) == ISURUS_KAFKA_OK);     /* preferred_read_replica */
    assert(isurus_kafka_write_bytes(&w, batch, blen) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_end_frame(&w, size_pos, 8192U) == ISURUS_KAFKA_OK);

    assert(isurus_kafka_decode_frame(buf, w.pos, 8192U, &frame, &consumed) == ISURUS_KAFKA_OK);
    assert(isurus_kafka_decode_fetch_resp(frame.payload, frame.size, 11, &fr_hdr, fr_parts, 2U) == ISURUS_KAFKA_OK);
    assert(fr_hdr.correlation_id == 201 && fr_hdr.partition_count == 1U);
    assert(!fr_parts[0].records.is_null && fr_parts[0].records.len == blen);
    assert(isurus_kafka_parse_record_batch_v2(fr_parts[0].records.data, fr_parts[0].records.len, &rb, &rb_consumed) == ISURUS_KAFKA_OK);
    assert(rb.base_offset == 1000LL && rb.records_count == 2);

    printf("[PASS] Produce (key 0) & Fetch (key 1) framing + embedded RecordBatch v2\n");
}

int main(void) {
    test_crc32c();
    test_primitives_and_varints();
    test_framing_and_errors();
    test_api_versions();
    test_metadata();
    test_record_batch_v2();
    test_produce_and_fetch();
    printf("ALL KAFKA WIRE TESTS PASSED\n");
    return 0;
}
