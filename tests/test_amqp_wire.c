#include "isurus_rt.h"
#include "isurus_amqp_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int str_eq_cstr(isurus_amqp_str_t s, const char* cstr) {
    size_t n = strlen(cstr);
    if (s.len != n) return 0;
    if (n == 0U) return 1;
    return memcmp(s.data, cstr, n) == 0;
}

static void test_protocol_header(void) {
    uint8_t buf[16];
    isurus_amqp_writer_t w;
    isurus_amqp_reader_t r;

    isurus_amqp_writer_init(&w, buf, sizeof(buf));
    assert(isurus_amqp_write_protocol_header(&w) == ISURUS_AMQP_OK);
    assert(w.pos == 8U);
    assert(memcmp(buf, "AMQP\x00\x00\x09\x01", 8U) == 0);

    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_protocol_header(&r) == ISURUS_AMQP_OK);
    assert(isurus_amqp_reader_remaining(&r) == 0U);

    /* Bad version byte */
    buf[7] = 0x00U;
    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_protocol_header(&r) == ISURUS_AMQP_ERR_BAD_HEADER);

    /* Truncated header */
    isurus_amqp_reader_init(&r, buf, 7U);
    assert(isurus_amqp_read_protocol_header(&r) == ISURUS_AMQP_ERR_TRUNCATED);

    printf("[PASS] protocol header\n");
}

static void test_frames_and_errors(void) {
    uint8_t buf[256];
    uint8_t body[] = "hello-rabbitmq";
    isurus_amqp_writer_t w;
    isurus_amqp_reader_t r;
    isurus_amqp_frame_t f;

    isurus_amqp_writer_init(&w, buf, sizeof(buf));
    assert(isurus_amqp_write_frame(&w, ISURUS_AMQP_FRAME_METHOD, 1U, (const uint8_t*)"M", 1U, 0U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_write_frame(&w, ISURUS_AMQP_FRAME_HEADER, 2U, (const uint8_t*)"HH", 2U, 0U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_write_content_body_frame(&w, 3U, body, (uint32_t)(sizeof(body) - 1U), 0U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_write_heartbeat_frame(&w) == ISURUS_AMQP_OK);

    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(f.type == ISURUS_AMQP_FRAME_METHOD && f.channel == 1U && f.size == 1U && f.payload[0] == 'M');

    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(f.type == ISURUS_AMQP_FRAME_HEADER && f.channel == 2U && f.size == 2U && memcmp(f.payload, "HH", 2U) == 0);

    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(f.type == ISURUS_AMQP_FRAME_BODY && f.channel == 3U && f.size == sizeof(body) - 1U);
    assert(memcmp(f.payload, body, sizeof(body) - 1U) == 0);

    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(f.type == ISURUS_AMQP_FRAME_HEARTBEAT && f.channel == 0U && f.size == 0U);
    assert(isurus_amqp_reader_remaining(&r) == 0U);

    /* Bad 0xCE frame-end */
    buf[w.pos - 1U] = 0xCFU;
    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_ERR_BAD_FRAME_END);

    /* Bad frame type */
    isurus_amqp_writer_init(&w, buf, sizeof(buf));
    assert(isurus_amqp_write_frame(&w, 99U, 0U, NULL, 0U, 0U) == ISURUS_AMQP_ERR_BAD_FRAME_TYPE);
    buf[0] = 99U; buf[1] = 0U; buf[2] = 0U; buf[3] = 0U; buf[4] = 0U; buf[5] = 0U; buf[6] = 0U; buf[7] = 0xCEU;
    isurus_amqp_reader_init(&r, buf, 8U);
    assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_ERR_BAD_FRAME_TYPE);

    /* Oversized frame rejection */
    isurus_amqp_writer_init(&w, buf, sizeof(buf));
    assert(isurus_amqp_write_frame(&w, ISURUS_AMQP_FRAME_BODY, 1U, body, 10U, 8U) == ISURUS_AMQP_ERR_FRAME_TOO_LARGE);
    assert(isurus_amqp_write_frame(&w, ISURUS_AMQP_FRAME_BODY, 1U, body, 10U, 64U) == ISURUS_AMQP_OK);
    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_frame(&r, &f, 8U) == ISURUS_AMQP_ERR_FRAME_TOO_LARGE);

    /* Truncated frame rejection */
    isurus_amqp_reader_init(&r, buf, w.pos - 1U);
    assert(isurus_amqp_read_frame(&r, &f, 64U) == ISURUS_AMQP_ERR_TRUNCATED);
    isurus_amqp_reader_init(&r, buf, 4U);
    assert(isurus_amqp_read_frame(&r, &f, 64U) == ISURUS_AMQP_ERR_TRUNCATED);

    /* Invalid heartbeat channel / size */
    assert(isurus_amqp_write_frame(&w, ISURUS_AMQP_FRAME_HEARTBEAT, 1U, NULL, 0U, 0U) == ISURUS_AMQP_ERR_MALFORMED);
    assert(isurus_amqp_write_frame(&w, ISURUS_AMQP_FRAME_HEARTBEAT, 0U, body, 1U, 0U) == ISURUS_AMQP_ERR_MALFORMED);

    printf("[PASS] all 4 frame types & error handling\n");
}

static void test_strings_and_field_table(void) {
    uint8_t buf[512];
    uint8_t too_long[256];
    isurus_amqp_writer_t w;
    isurus_amqp_reader_t r;
    isurus_amqp_str_t s;
    isurus_amqp_field_t in_fields[5];
    isurus_amqp_field_t out_fields[5];
    size_t count = 0U;

    memset(too_long, 'x', sizeof(too_long));
    isurus_amqp_writer_init(&w, buf, sizeof(buf));
    assert(isurus_amqp_write_shortstr(&w, too_long, 256U) == ISURUS_AMQP_ERR_INVALID_LEN);
    assert(isurus_amqp_write_shortstr(&w, (const uint8_t*)"abc", 3U) == ISURUS_AMQP_OK);
    assert(isurus_amqp_write_longstr(&w, (const uint8_t*)"long-payload", 12U) == ISURUS_AMQP_OK);

    memset(in_fields, 0, sizeof(in_fields));
    in_fields[0].key = isurus_amqp_str_from_cstr("flag");
    in_fields[0].type = ISURUS_AMQP_FT_BOOL;
    in_fields[0].val.b = true;

    in_fields[1].key = isurus_amqp_str_from_cstr("i32");
    in_fields[1].type = ISURUS_AMQP_FT_I32;
    in_fields[1].val.i32 = INT32_MIN;

    in_fields[2].key = isurus_amqp_str_from_cstr("i64");
    in_fields[2].type = ISURUS_AMQP_FT_I64;
    in_fields[2].val.i64 = INT64_MIN;

    in_fields[3].key = isurus_amqp_str_from_cstr("product");
    in_fields[3].type = ISURUS_AMQP_FT_LONGSTR;
    in_fields[3].val.str = isurus_amqp_str_from_cstr("isurus-amqp");

    in_fields[4].key = isurus_amqp_str_from_cstr("empty");
    in_fields[4].type = ISURUS_AMQP_FT_VOID;

    assert(isurus_amqp_write_field_table(&w, in_fields, 5U) == ISURUS_AMQP_OK);

    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_shortstr(&r, &s) == ISURUS_AMQP_OK && str_eq_cstr(s, "abc"));
    assert(isurus_amqp_read_longstr(&r, &s) == ISURUS_AMQP_OK && str_eq_cstr(s, "long-payload"));
    assert(isurus_amqp_read_field_table(&r, out_fields, 5U, &count) == ISURUS_AMQP_OK);
    assert(count == 5U);
    assert(str_eq_cstr(out_fields[0].key, "flag") && out_fields[0].type == ISURUS_AMQP_FT_BOOL && out_fields[0].val.b == true);
    assert(str_eq_cstr(out_fields[1].key, "i32") && out_fields[1].type == ISURUS_AMQP_FT_I32 && out_fields[1].val.i32 == INT32_MIN);
    assert(str_eq_cstr(out_fields[2].key, "i64") && out_fields[2].type == ISURUS_AMQP_FT_I64 && out_fields[2].val.i64 == INT64_MIN);
    assert(str_eq_cstr(out_fields[3].key, "product") && out_fields[3].type == ISURUS_AMQP_FT_LONGSTR && str_eq_cstr(out_fields[3].val.str, "isurus-amqp"));
    assert(str_eq_cstr(out_fields[4].key, "empty") && out_fields[4].type == ISURUS_AMQP_FT_VOID);

    /* Overflow check */
    isurus_amqp_reader_init(&r, buf, w.pos);
    assert(isurus_amqp_read_shortstr(&r, &s) == ISURUS_AMQP_OK);
    assert(isurus_amqp_read_longstr(&r, &s) == ISURUS_AMQP_OK);
    assert(isurus_amqp_read_field_table(&r, out_fields, 4U, &count) == ISURUS_AMQP_ERR_OVERFLOW);

    /* Invalid type check */
    isurus_amqp_writer_init(&w, buf, sizeof(buf));
    in_fields[0].type = 'Z';
    assert(isurus_amqp_write_field_table(&w, in_fields, 1U) == ISURUS_AMQP_ERR_INVALID_TYPE);

    {
        const uint8_t bad_ft[] = { 1U, 'k', 'Z' };
        assert(isurus_amqp_decode_field_table(bad_ft, sizeof(bad_ft), out_fields, 5U, &count) == ISURUS_AMQP_ERR_INVALID_TYPE);
    }

    printf("[PASS] short/long strings & field-table roundtrip\n");
}

static void test_core_methods_and_content(void) {
    uint8_t buf[2048];
    isurus_amqp_writer_t w;
    isurus_amqp_reader_t r;
    isurus_amqp_frame_t f;
    isurus_amqp_field_t props[2];
    isurus_amqp_field_t dec_props[2];
    size_t prop_count = 0U;

    memset(props, 0, sizeof(props));
    props[0].key = isurus_amqp_str_from_cstr("product");
    props[0].type = ISURUS_AMQP_FT_LONGSTR;
    props[0].val.str = isurus_amqp_str_from_cstr("isurus");
    props[1].key = isurus_amqp_str_from_cstr("version");
    props[1].type = ISURUS_AMQP_FT_I32;
    props[1].val.i32 = 6;

    isurus_amqp_writer_init(&w, buf, sizeof(buf));

    /* 1. Connection.StartOk (10,11) */
    {
        isurus_amqp_conn_start_ok_t m;
        memset(&m, 0, sizeof(m));
        m.client_props = props;
        m.client_props_count = 2U;
        m.mechanism = isurus_amqp_str_from_cstr("PLAIN");
        m.response = isurus_amqp_str_from_cstr("\0guest\0guest");
        m.response.data = (const uint8_t*)"\0guest\0guest";
        m.response.len = 12U;
        m.locale = isurus_amqp_str_from_cstr("en_US");
        assert(isurus_amqp_encode_conn_start_ok(&w, &m) == ISURUS_AMQP_OK);
    }
    /* 2. Connection.TuneOk (10,31) */
    {
        isurus_amqp_conn_tune_ok_t m = { 2047U, 131072U, 60U };
        assert(isurus_amqp_encode_conn_tune_ok(&w, &m) == ISURUS_AMQP_OK);
    }
    /* 3. Connection.Open (10,40) */
    {
        isurus_amqp_conn_open_t m;
        m.virtual_host = isurus_amqp_str_from_cstr("/");
        m.capabilities = isurus_amqp_str_from_cstr("");
        m.insist = false;
        assert(isurus_amqp_encode_conn_open(&w, &m) == ISURUS_AMQP_OK);
    }
    /* 4. Channel.Open (20,10) */
    {
        isurus_amqp_chan_open_t m;
        m.out_of_band = isurus_amqp_str_from_cstr("");
        assert(isurus_amqp_encode_chan_open(&w, 1U, &m) == ISURUS_AMQP_OK);
    }
    /* 5. Exchange.Declare (40,10) */
    {
        isurus_amqp_exchange_declare_t m;
        memset(&m, 0, sizeof(m));
        m.exchange = isurus_amqp_str_from_cstr("events");
        m.type = isurus_amqp_str_from_cstr("topic");
        m.durable = true;
        m.arguments = props;
        m.arguments_count = 1U;
        assert(isurus_amqp_encode_exchange_declare(&w, 1U, &m) == ISURUS_AMQP_OK);
    }
    /* 6. Queue.Declare (50,10) */
    {
        isurus_amqp_queue_declare_t m;
        memset(&m, 0, sizeof(m));
        m.queue = isurus_amqp_str_from_cstr("jobs");
        m.durable = true;
        m.exclusive = false;
        m.auto_delete = false;
        assert(isurus_amqp_encode_queue_declare(&w, 1U, &m) == ISURUS_AMQP_OK);
    }
    /* 7. Basic.Publish (60,40) */
    {
        isurus_amqp_basic_publish_t m;
        memset(&m, 0, sizeof(m));
        m.exchange = isurus_amqp_str_from_cstr("events");
        m.routing_key = isurus_amqp_str_from_cstr("order.created");
        m.mandatory = true;
        assert(isurus_amqp_encode_basic_publish(&w, 1U, &m) == ISURUS_AMQP_OK);
    }
    /* 8. Content Header (class 60) + Content Body */
    {
        const uint8_t body[] = "{\"ok\":true}";
        isurus_amqp_content_header_t h;
        memset(&h, 0, sizeof(h));
        h.body_size = (uint64_t)(sizeof(body) - 1U);
        h.has_content_type = true;
        h.content_type = isurus_amqp_str_from_cstr("application/json");
        h.has_delivery_mode = true;
        h.delivery_mode = 2U;
        h.has_correlation_id = true;
        h.correlation_id = isurus_amqp_str_from_cstr("corr-123");
        h.has_message_id = true;
        h.message_id = isurus_amqp_str_from_cstr("msg-456");
        assert(isurus_amqp_encode_content_header_frame(&w, 1U, &h) == ISURUS_AMQP_OK);
        assert(isurus_amqp_write_content_body_frame(&w, 1U, body, (uint32_t)(sizeof(body) - 1U), 0U) == ISURUS_AMQP_OK);
    }
    /* 9. Basic.Deliver (60,60) */
    {
        isurus_amqp_basic_deliver_t m;
        memset(&m, 0, sizeof(m));
        m.consumer_tag = isurus_amqp_str_from_cstr("ctag-1");
        m.delivery_tag = 42ULL;
        m.redelivered = true;
        m.exchange = isurus_amqp_str_from_cstr("events");
        m.routing_key = isurus_amqp_str_from_cstr("order.created");
        assert(isurus_amqp_encode_basic_deliver(&w, 1U, &m) == ISURUS_AMQP_OK);
    }
    /* 10. Basic.Ack (60,80) */
    {
        isurus_amqp_basic_ack_t m = { 42ULL, true };
        assert(isurus_amqp_encode_basic_ack(&w, 1U, &m) == ISURUS_AMQP_OK);
    }
    /* 11. Basic.Nack (60,120) */
    {
        isurus_amqp_basic_nack_t m = { 43ULL, false, true };
        assert(isurus_amqp_encode_basic_nack(&w, 1U, &m) == ISURUS_AMQP_OK);
    }

    /* Decode all frames sequentially */
    isurus_amqp_reader_init(&r, buf, w.pos);

    {
        isurus_amqp_conn_start_ok_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK && f.type == ISURUS_AMQP_FRAME_METHOD && f.channel == 0U);
        assert(isurus_amqp_decode_conn_start_ok(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(str_eq_cstr(m.mechanism, "PLAIN") && str_eq_cstr(m.locale, "en_US"));
        assert(m.response.len == 12U && memcmp(m.response.data, "\0guest\0guest", 12U) == 0);
        assert(isurus_amqp_decode_field_table(m.client_props_raw.data, m.client_props_raw.len, dec_props, 2U, &prop_count) == ISURUS_AMQP_OK);
        assert(prop_count == 2U && str_eq_cstr(dec_props[0].val.str, "isurus") && dec_props[1].val.i32 == 6);
    }
    {
        isurus_amqp_conn_tune_ok_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_conn_tune_ok(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(m.channel_max == 2047U && m.frame_max == 131072U && m.heartbeat == 60U);
    }
    {
        isurus_amqp_conn_open_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_conn_open(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(str_eq_cstr(m.virtual_host, "/") && !m.insist);
    }
    {
        isurus_amqp_chan_open_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK && f.channel == 1U);
        assert(isurus_amqp_decode_chan_open(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(m.out_of_band.len == 0U);
    }
    {
        isurus_amqp_exchange_declare_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_exchange_declare(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(str_eq_cstr(m.exchange, "events") && str_eq_cstr(m.type, "topic") && m.durable && !m.passive && !m.nowait);
        assert(isurus_amqp_decode_field_table(m.arguments_raw.data, m.arguments_raw.len, dec_props, 2U, &prop_count) == ISURUS_AMQP_OK);
        assert(prop_count == 1U && str_eq_cstr(dec_props[0].val.str, "isurus"));
    }
    {
        isurus_amqp_queue_declare_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_queue_declare(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(str_eq_cstr(m.queue, "jobs") && m.durable && !m.exclusive && !m.auto_delete);
    }
    {
        isurus_amqp_basic_publish_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_basic_publish(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(str_eq_cstr(m.exchange, "events") && str_eq_cstr(m.routing_key, "order.created") && m.mandatory && !m.immediate);
    }
    {
        isurus_amqp_content_header_t h;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK && f.type == ISURUS_AMQP_FRAME_HEADER);
        assert(isurus_amqp_decode_content_header(f.payload, f.size, &h) == ISURUS_AMQP_OK);
        assert(h.body_size == 11ULL);
        assert(h.has_content_type && str_eq_cstr(h.content_type, "application/json"));
        assert(h.has_delivery_mode && h.delivery_mode == 2U);
        assert(h.has_correlation_id && str_eq_cstr(h.correlation_id, "corr-123"));
        assert(h.has_message_id && str_eq_cstr(h.message_id, "msg-456"));

        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK && f.type == ISURUS_AMQP_FRAME_BODY);
        assert(f.size == 11U && memcmp(f.payload, "{\"ok\":true}", 11U) == 0);
    }
    {
        isurus_amqp_basic_deliver_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_basic_deliver(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(str_eq_cstr(m.consumer_tag, "ctag-1") && m.delivery_tag == 42ULL && m.redelivered);
        assert(str_eq_cstr(m.exchange, "events") && str_eq_cstr(m.routing_key, "order.created"));
    }
    {
        isurus_amqp_basic_ack_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_basic_ack(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(m.delivery_tag == 42ULL && m.multiple);
    }
    {
        isurus_amqp_basic_nack_t m;
        assert(isurus_amqp_read_frame(&r, &f, 0U) == ISURUS_AMQP_OK);
        assert(isurus_amqp_decode_basic_nack(f.payload, f.size, &m) == ISURUS_AMQP_OK);
        assert(m.delivery_tag == 43ULL && !m.multiple && m.requeue);
    }
    assert(isurus_amqp_reader_remaining(&r) == 0U);

    /* Wrong method/class rejection + unsupported content flag */
    {
        const uint8_t bad_ack[] = { 0U, 60U, 0U, 120U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U, 0U };
        isurus_amqp_basic_ack_t ack;
        const uint8_t bad_hdr[] = { 0U, 60U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x00U, 0x01U };
        isurus_amqp_content_header_t hdr;
        assert(isurus_amqp_decode_basic_ack(bad_ack, sizeof(bad_ack), &ack) == ISURUS_AMQP_ERR_BAD_METHOD);
        assert(isurus_amqp_decode_content_header(bad_hdr, sizeof(bad_hdr), &hdr) == ISURUS_AMQP_ERR_UNSUPPORTED);
    }

    printf("[PASS] all 10 core methods + content header/body\n");
}

int main(void) {
    test_protocol_header();
    test_frames_and_errors();
    test_strings_and_field_table();
    test_core_methods_and_content();
    isurus_print("ok");
    printf("[PASS] test_amqp_wire complete\n");
    return 0;
}
