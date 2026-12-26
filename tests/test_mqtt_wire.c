/*
 * Standalone strict ISO C99 ASan+UBSan test suite for runtime/isurus_mqtt_wire.h.
 *
 * Build & run (from repo root):
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *       -I runtime tests/test_mqtt_wire.c -o /tmp/test_mqtt_wire \
 *       && /tmp/test_mqtt_wire && rm -f /tmp/test_mqtt_wire
 */
#include "isurus_rt.h"
#include "isurus_mqtt_wire.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_true(const char *name, int cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_pass++;
    } else {
        printf("[FAIL] %s\n", name);
        g_fail++;
    }
}

static void check_eq_i64(const char *name, int64_t got, int64_t expected) {
    if (got == expected) {
        printf("[PASS] %s (got=%lld)\n", name, (long long)got);
        g_pass++;
    } else {
        printf("[FAIL] %s (got=%lld, expected=%lld)\n",
               name, (long long)got, (long long)expected);
        g_fail++;
    }
}

/* ---- Test 1: Variable Byte Integer ---- */

static void test_varint(void) {
    static const struct {
        uint32_t val;
        size_t len;
        uint8_t bytes[4];
    } cases[] = {
        { 0U,         1U, { 0x00U, 0x00U, 0x00U, 0x00U } },
        { 127U,       1U, { 0x7FU, 0x00U, 0x00U, 0x00U } },
        { 128U,       2U, { 0x80U, 0x01U, 0x00U, 0x00U } },
        { 16383U,     2U, { 0xFFU, 0x7FU, 0x00U, 0x00U } },
        { 16384U,     3U, { 0x80U, 0x80U, 0x01U, 0x00U } },
        { 2097151U,   3U, { 0xFFU, 0xFFU, 0x7FU, 0x00U } },
        { 2097152U,   4U, { 0x80U, 0x80U, 0x80U, 0x01U } },
        { 268435455U, 4U, { 0xFFU, 0xFFU, 0xFFU, 0x7FU } }
    };
    size_t i;
    uint8_t buf[8];
    size_t out_len = 0, consumed = 0;
    uint32_t decoded = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char label[64];
        snprintf(label, sizeof(label), "varint len %u", cases[i].val);
        check_eq_i64(label, (int64_t)isurus_mqtt_varint_len(cases[i].val), (int64_t)cases[i].len);

        snprintf(label, sizeof(label), "varint encode %u", cases[i].val);
        check_eq_i64(label, isurus_mqtt_encode_varint(cases[i].val, buf, sizeof(buf), &out_len), ISURUS_MQTT_OK);
        check_true(label, out_len == cases[i].len && memcmp(buf, cases[i].bytes, cases[i].len) == 0);

        snprintf(label, sizeof(label), "varint decode %u", cases[i].val);
        check_eq_i64(label, isurus_mqtt_decode_varint(buf, out_len, &decoded, &consumed), ISURUS_MQTT_OK);
        check_true(label, decoded == cases[i].val && consumed == cases[i].len);
    }

    /* Overflow (> 268435455) */
    check_eq_i64("varint len overflow", (int64_t)isurus_mqtt_varint_len(268435456U), 0);
    check_eq_i64("varint encode overflow",
        isurus_mqtt_encode_varint(268435456U, buf, sizeof(buf), &out_len),
        ISURUS_MQTT_ERR_OVERFLOW);

    /* Buffer too small */
    check_eq_i64("varint encode buf too small",
        isurus_mqtt_encode_varint(128U, buf, 1U, &out_len),
        ISURUS_MQTT_ERR_BUF_SMALL);

    /* Malformed > 4 bytes */
    {
        const uint8_t bad5[5] = { 0x80U, 0x80U, 0x80U, 0x80U, 0x01U };
        check_eq_i64("varint reject >4 bytes",
            isurus_mqtt_decode_varint(bad5, sizeof(bad5), &decoded, &consumed),
            ISURUS_MQTT_ERR_MALFORMED);
    }

    /* Overlong encodings */
    {
        const uint8_t over2[2] = { 0x80U, 0x00U };
        const uint8_t over3[3] = { 0x81U, 0x80U, 0x00U };
        const uint8_t over4[4] = { 0x80U, 0x80U, 0x80U, 0x00U };
        check_eq_i64("varint reject overlong 2B",
            isurus_mqtt_decode_varint(over2, sizeof(over2), &decoded, &consumed),
            ISURUS_MQTT_ERR_MALFORMED);
        check_eq_i64("varint reject overlong 3B",
            isurus_mqtt_decode_varint(over3, sizeof(over3), &decoded, &consumed),
            ISURUS_MQTT_ERR_MALFORMED);
        check_eq_i64("varint reject overlong 4B",
            isurus_mqtt_decode_varint(over4, sizeof(over4), &decoded, &consumed),
            ISURUS_MQTT_ERR_MALFORMED);
    }

    /* Truncated */
    {
        const uint8_t trunc[2] = { 0x80U, 0x80U };
        check_eq_i64("varint truncated NEED_MORE",
            isurus_mqtt_decode_varint(trunc, sizeof(trunc), &decoded, &consumed),
            ISURUS_MQTT_NEED_MORE);
        check_eq_i64("varint empty NEED_MORE",
            isurus_mqtt_decode_varint(NULL, 0U, &decoded, &consumed),
            ISURUS_MQTT_NEED_MORE);
    }
}

/* ---- Test 2: CONNECT / CONNACK ---- */

static void test_connect_connack(void) {
    uint8_t buf[512];
    size_t len = 0, consumed = 0;
    const uint8_t pw[] = { 's', '3', 'c', 'r', '3', 't', 0x00U, 0xFFU };
    const uint8_t will_pay[] = "offline";
    const uint8_t props[] = { 0x11U, 0x00U, 0x00U, 0x00U, 0x3CU }; /* Session Expiry = 60 */
    const uint8_t will_props[] = { 0x18U, 0x00U, 0x00U, 0x00U, 0x0AU }; /* Will Delay = 10 */

    /* v3.1.1 full CONNECT */
    {
        isurus_mqtt_connect c, d;
        memset(&c, 0, sizeof(c));
        c.protocol_level = ISURUS_MQTT_PROTO_311;
        c.clean_start = 1U;
        c.keep_alive = 60U;
        c.client_id = "isurus-311";
        c.client_id_len = 10U;
        c.has_will = 1U;
        c.will_qos = 1U;
        c.will_retain = 1U;
        c.will_topic = "clients/isurus/status";
        c.will_topic_len = 21U;
        c.will_payload = will_pay;
        c.will_payload_len = 7U;
        c.has_username = 1U;
        c.username = "alice";
        c.username_len = 5U;
        c.has_password = 1U;
        c.password = pw;
        c.password_len = sizeof(pw);

        check_eq_i64("encode CONNECT v3.1.1", isurus_mqtt_encode_connect(&c, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("decode CONNECT v3.1.1", isurus_mqtt_decode_connect(buf, len, &d, &consumed), ISURUS_MQTT_OK);
        check_true("CONNECT v3.1.1 roundtrip fields",
            consumed == len &&
            d.protocol_level == ISURUS_MQTT_PROTO_311 &&
            d.clean_start == 1U &&
            d.keep_alive == 60U &&
            d.client_id_len == 10U && memcmp(d.client_id, "isurus-311", 10U) == 0 &&
            d.has_will == 1U && d.will_qos == 1U && d.will_retain == 1U &&
            d.will_topic_len == 21U && memcmp(d.will_topic, "clients/isurus/status", 21U) == 0 &&
            d.will_payload_len == 7U && memcmp(d.will_payload, will_pay, 7U) == 0 &&
            d.has_username == 1U && d.username_len == 5U && memcmp(d.username, "alice", 5U) == 0 &&
            d.has_password == 1U && d.password_len == sizeof(pw) && memcmp(d.password, pw, sizeof(pw)) == 0);

        /* Truncated CONNECT rejected */
        check_eq_i64("decode CONNECT truncated",
            isurus_mqtt_decode_connect(buf, len - 1U, &d, &consumed),
            ISURUS_MQTT_NEED_MORE);
    }

    /* v5.0 full CONNECT with properties */
    {
        isurus_mqtt_connect c, d;
        memset(&c, 0, sizeof(c));
        c.protocol_level = ISURUS_MQTT_PROTO_50;
        c.clean_start = 1U;
        c.keep_alive = 120U;
        c.client_id = "isurus-50";
        c.client_id_len = 9U;
        c.properties = props;
        c.properties_len = (uint32_t)sizeof(props);
        c.has_will = 1U;
        c.will_qos = 2U;
        c.will_retain = 0U;
        c.will_properties = will_props;
        c.will_properties_len = (uint32_t)sizeof(will_props);
        c.will_topic = "lwt/50";
        c.will_topic_len = 6U;
        c.will_payload = will_pay;
        c.will_payload_len = 7U;

        check_eq_i64("encode CONNECT v5.0", isurus_mqtt_encode_connect(&c, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("decode CONNECT v5.0", isurus_mqtt_decode_connect(buf, len, &d, &consumed), ISURUS_MQTT_OK);
        check_true("CONNECT v5.0 roundtrip fields",
            consumed == len &&
            d.protocol_level == ISURUS_MQTT_PROTO_50 &&
            d.keep_alive == 120U &&
            d.properties_len == sizeof(props) && memcmp(d.properties, props, sizeof(props)) == 0 &&
            d.will_properties_len == sizeof(will_props) && memcmp(d.will_properties, will_props, sizeof(will_props)) == 0 &&
            d.will_qos == 2U && d.will_retain == 0U &&
            d.has_username == 0U && d.has_password == 0U);

        /* Reserved connect flag bit 0 set -> error */
        buf[9] |= 0x01U; /* proto name len(2)+MQTT(4)+level(1)+flags(1) after 2B fixed hdr */
        check_eq_i64("CONNECT reject reserved bit 0",
            isurus_mqtt_decode_connect(buf, len, &d, &consumed),
            ISURUS_MQTT_ERR_FLAGS);
    }

    /* CONNACK v3.1.1 and v5.0 */
    {
        isurus_mqtt_connack a, b;
        memset(&a, 0, sizeof(a));
        a.protocol_level = ISURUS_MQTT_PROTO_311;
        a.session_present = 1U;
        a.reason_code = 0U;
        check_eq_i64("encode CONNACK v3.1.1", isurus_mqtt_encode_connack(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("CONNACK v3.1.1 len == 4", (int64_t)len, 4);
        check_eq_i64("decode CONNACK v3.1.1", isurus_mqtt_decode_connack(buf, len, ISURUS_MQTT_PROTO_311, &b, &consumed), ISURUS_MQTT_OK);
        check_true("CONNACK v3.1.1 fields", consumed == 4U && b.session_present == 1U && b.reason_code == 0U);

        a.protocol_level = ISURUS_MQTT_PROTO_50;
        a.reason_code = 0x87U; /* Not authorized */
        a.properties = props;
        a.properties_len = (uint32_t)sizeof(props);
        check_eq_i64("encode CONNACK v5.0", isurus_mqtt_encode_connack(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("decode CONNACK v5.0", isurus_mqtt_decode_connack(buf, len, ISURUS_MQTT_PROTO_50, &b, &consumed), ISURUS_MQTT_OK);
        check_true("CONNACK v5.0 fields",
            consumed == len && b.session_present == 1U && b.reason_code == 0x87U &&
            b.properties_len == sizeof(props) && memcmp(b.properties, props, sizeof(props)) == 0);

        /* Bad ack flags */
        buf[2] = 0x02U;
        check_eq_i64("CONNACK reject bad flags",
            isurus_mqtt_decode_connack(buf, len, ISURUS_MQTT_PROTO_50, &b, &consumed),
            ISURUS_MQTT_ERR_FLAGS);
    }
}

/* ---- Test 3: PUBLISH & QoS packet_id rules ---- */

static void test_publish(void) {
    uint8_t buf[256];
    size_t len = 0, consumed = 0;
    const uint8_t bin[] = { 'a', 0x00U, 'b', 0xFFU, 'c' };
    const uint8_t props[] = { 0x01U, 0x01U }; /* Payload Format Indicator = 1 */
    isurus_mqtt_publish p, d;

    /* QoS 0 (no packet_id) */
    memset(&p, 0, sizeof(p));
    p.protocol_level = ISURUS_MQTT_PROTO_311;
    p.qos = 0U;
    p.dup = 0U;
    p.retain = 1U;
    p.topic = "sensors/temp";
    p.topic_len = 12U;
    p.packet_id = 9999U; /* Must NOT be encoded for QoS 0 */
    p.payload = bin;
    p.payload_len = sizeof(bin);
    check_eq_i64("encode PUBLISH QoS0", isurus_mqtt_encode_publish(&p, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("PUBLISH QoS0 exact len", (int64_t)len, (int64_t)(2U + 2U + 12U + sizeof(bin)));
    check_eq_i64("decode PUBLISH QoS0", isurus_mqtt_decode_publish(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBLISH QoS0 roundtrip",
        consumed == len && d.qos == 0U && d.dup == 0U && d.retain == 1U &&
        d.packet_id == 0U && d.topic_len == 12U &&
        d.payload_len == sizeof(bin) && memcmp(d.payload, bin, sizeof(bin)) == 0);

    /* QoS 0 with DUP=1 must fail */
    p.dup = 1U;
    check_eq_i64("encode PUBLISH QoS0+DUP reject",
        isurus_mqtt_encode_publish(&p, buf, sizeof(buf), &len),
        ISURUS_MQTT_ERR_FLAGS);
    buf[0] |= 0x08U;
    check_eq_i64("decode PUBLISH QoS0+DUP reject",
        isurus_mqtt_decode_publish(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed),
        ISURUS_MQTT_ERR_FLAGS);

    /* QoS 1 with packet_id */
    memset(&p, 0, sizeof(p));
    p.protocol_level = ISURUS_MQTT_PROTO_311;
    p.qos = 1U;
    p.dup = 1U;
    p.retain = 0U;
    p.topic = "orders/new";
    p.topic_len = 10U;
    p.packet_id = 0x1234U;
    p.payload = (const uint8_t *)"ok";
    p.payload_len = 2U;
    check_eq_i64("encode PUBLISH QoS1", isurus_mqtt_encode_publish(&p, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("PUBLISH QoS1 exact len", (int64_t)len, (int64_t)(2U + 2U + 10U + 2U + 2U));
    check_eq_i64("decode PUBLISH QoS1", isurus_mqtt_decode_publish(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBLISH QoS1 roundtrip",
        consumed == len && d.qos == 1U && d.dup == 1U && d.packet_id == 0x1234U &&
        d.payload_len == 2U && memcmp(d.payload, "ok", 2U) == 0);

    /* QoS 2 v5.0 with properties & empty payload */
    memset(&p, 0, sizeof(p));
    p.protocol_level = ISURUS_MQTT_PROTO_50;
    p.qos = 2U;
    p.dup = 0U;
    p.retain = 1U;
    p.topic = "cmd/reboot";
    p.topic_len = 10U;
    p.packet_id = 0xBEEFU;
    p.properties = props;
    p.properties_len = (uint32_t)sizeof(props);
    p.payload = NULL;
    p.payload_len = 0U;
    check_eq_i64("encode PUBLISH QoS2 v5.0", isurus_mqtt_encode_publish(&p, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode PUBLISH QoS2 v5.0", isurus_mqtt_decode_publish(buf, len, ISURUS_MQTT_PROTO_50, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBLISH QoS2 v5.0 roundtrip",
        consumed == len && d.qos == 2U && d.retain == 1U && d.packet_id == 0xBEEFU &&
        d.properties_len == sizeof(props) && memcmp(d.properties, props, sizeof(props)) == 0 &&
        d.payload_len == 0U && d.payload == NULL);

    /* QoS 3 invalid */
    p.qos = 3U;
    check_eq_i64("encode PUBLISH QoS3 reject",
        isurus_mqtt_encode_publish(&p, buf, sizeof(buf), &len),
        ISURUS_MQTT_ERR_FLAGS);

    /* Wildcard in publish topic rejected */
    p.qos = 0U;
    p.topic = "sensors/+/temp";
    p.topic_len = 14U;
    check_eq_i64("encode PUBLISH wildcard topic reject",
        isurus_mqtt_encode_publish(&p, buf, sizeof(buf), &len),
        ISURUS_MQTT_ERR_TOPIC);
}

/* ---- Test 4: PUBACK / PUBREC / PUBREL / PUBCOMP ---- */

static void test_pub_controls(void) {
    uint8_t buf[64];
    size_t len = 0, consumed = 0;
    const uint8_t props[] = { 0x1FU, 0x00U, 0x02U, 'o', 'k' }; /* Reason String "ok" */
    isurus_mqtt_pub_ack a, d;

    /* v3.1.1 4-byte control packets */
    memset(&a, 0, sizeof(a));
    a.protocol_level = ISURUS_MQTT_PROTO_311;
    a.packet_id = 0x0042U;

    check_eq_i64("encode PUBACK 311", isurus_mqtt_encode_puback(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode PUBACK 311", isurus_mqtt_decode_puback(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBACK 311 ok", len == 4U && consumed == 4U && d.packet_id == 0x0042U);

    check_eq_i64("encode PUBREC 311", isurus_mqtt_encode_pubrec(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode PUBREC 311", isurus_mqtt_decode_pubrec(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBREC 311 ok", len == 4U && consumed == 4U && d.packet_id == 0x0042U);

    check_eq_i64("encode PUBREL 311", isurus_mqtt_encode_pubrel(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_true("PUBREL flags == 0x02", (buf[0] & 0x0FU) == 0x02U);
    check_eq_i64("decode PUBREL 311", isurus_mqtt_decode_pubrel(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBREL 311 ok", len == 4U && consumed == 4U && d.packet_id == 0x0042U);

    /* PUBREL wrong flags rejected */
    buf[0] = (uint8_t)(ISURUS_MQTT_PKT_PUBREL << 4U);
    check_eq_i64("decode PUBREL bad flags",
        isurus_mqtt_decode_pubrel(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed),
        ISURUS_MQTT_ERR_FLAGS);

    check_eq_i64("encode PUBCOMP 311", isurus_mqtt_encode_pubcomp(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode PUBCOMP 311", isurus_mqtt_decode_pubcomp(buf, len, ISURUS_MQTT_PROTO_311, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBCOMP 311 ok", len == 4U && consumed == 4U && d.packet_id == 0x0042U);

    /* v5.0 PUBACK with reason_code & properties */
    a.protocol_level = ISURUS_MQTT_PROTO_50;
    a.packet_id = 0x1001U;
    a.reason_code = 0x10U; /* No matching subscribers */
    a.properties = props;
    a.properties_len = (uint32_t)sizeof(props);
    check_eq_i64("encode PUBACK v5.0", isurus_mqtt_encode_puback(&a, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode PUBACK v5.0", isurus_mqtt_decode_puback(buf, len, ISURUS_MQTT_PROTO_50, &d, &consumed), ISURUS_MQTT_OK);
    check_true("PUBACK v5.0 ok",
        consumed == len && d.packet_id == 0x1001U && d.reason_code == 0x10U &&
        d.properties_len == sizeof(props) && memcmp(d.properties, props, sizeof(props)) == 0);
}

/* ---- Test 5: SUBSCRIBE / SUBACK / UNSUBSCRIBE / UNSUBACK ---- */

static void test_sub_unsub(void) {
    uint8_t buf[256];
    size_t len = 0, consumed = 0, topic_count = 0;
    uint16_t pid = 0;
    const uint8_t *out_props = NULL;
    uint32_t out_props_len = 0;
    isurus_mqtt_sub_topic topics[2];
    isurus_mqtt_sub_topic dec_topics[4];
    isurus_mqtt_subscribe sub;
    isurus_mqtt_suback sack, sack_d;
    const uint8_t sub_codes[2] = { 0x01U, 0x02U };
    const uint8_t sub_props[] = { 0x0BU, 0x05U }; /* Subscription ID = 5 */

    topics[0].filter = "home/+/temp";
    topics[0].filter_len = 11U;
    topics[0].options = 1U; /* QoS 1 */
    topics[1].filter = "$SYS/#";
    topics[1].filter_len = 6U;
    topics[1].options = 2U; /* QoS 2 */

    /* SUBSCRIBE / SUBACK v5.0 */
    memset(&sub, 0, sizeof(sub));
    sub.protocol_level = ISURUS_MQTT_PROTO_50;
    sub.packet_id = 77U;
    sub.properties = sub_props;
    sub.properties_len = (uint32_t)sizeof(sub_props);
    sub.topics = topics;
    sub.topic_count = 2U;
    check_eq_i64("encode SUBSCRIBE v5.0", isurus_mqtt_encode_subscribe(&sub, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode SUBSCRIBE v5.0",
        isurus_mqtt_decode_subscribe(buf, len, ISURUS_MQTT_PROTO_50,
            &pid, &out_props, &out_props_len, dec_topics, 4U, &topic_count, &consumed),
        ISURUS_MQTT_OK);
    check_true("SUBSCRIBE v5.0 roundtrip",
        consumed == len && pid == 77U && topic_count == 2U &&
        out_props_len == sizeof(sub_props) && memcmp(out_props, sub_props, sizeof(sub_props)) == 0 &&
        dec_topics[0].filter_len == 11U && memcmp(dec_topics[0].filter, "home/+/temp", 11U) == 0 &&
        dec_topics[0].options == 1U &&
        dec_topics[1].filter_len == 6U && memcmp(dec_topics[1].filter, "$SYS/#", 6U) == 0 &&
        dec_topics[1].options == 2U);

    memset(&sack, 0, sizeof(sack));
    sack.protocol_level = ISURUS_MQTT_PROTO_50;
    sack.packet_id = 77U;
    sack.reason_codes = sub_codes;
    sack.reason_code_count = 2U;
    check_eq_i64("encode SUBACK v5.0", isurus_mqtt_encode_suback(&sack, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode SUBACK v5.0", isurus_mqtt_decode_suback(buf, len, ISURUS_MQTT_PROTO_50, &sack_d, &consumed), ISURUS_MQTT_OK);
    check_true("SUBACK v5.0 roundtrip",
        consumed == len && sack_d.packet_id == 77U && sack_d.reason_code_count == 2U &&
        memcmp(sack_d.reason_codes, sub_codes, 2U) == 0);

    /* UNSUBSCRIBE / UNSUBACK v3.1.1 & v5.0 */
    {
        isurus_mqtt_topic_ref ut[2];
        isurus_mqtt_topic_ref udec[4];
        isurus_mqtt_unsubscribe unsub;
        isurus_mqtt_unsuback uack, uack_d;
        const uint8_t ucodes[2] = { 0x00U, 0x11U };

        ut[0].topic = "home/+/temp";
        ut[0].topic_len = 11U;
        ut[1].topic = "alerts/#";
        ut[1].topic_len = 8U;

        memset(&unsub, 0, sizeof(unsub));
        unsub.protocol_level = ISURUS_MQTT_PROTO_311;
        unsub.packet_id = 88U;
        unsub.topics = ut;
        unsub.topic_count = 2U;
        check_eq_i64("encode UNSUBSCRIBE v3.1.1", isurus_mqtt_encode_unsubscribe(&unsub, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("decode UNSUBSCRIBE v3.1.1",
            isurus_mqtt_decode_unsubscribe(buf, len, ISURUS_MQTT_PROTO_311,
                &pid, &out_props, &out_props_len, udec, 4U, &topic_count, &consumed),
            ISURUS_MQTT_OK);
        check_true("UNSUBSCRIBE v3.1.1 roundtrip",
            consumed == len && pid == 88U && topic_count == 2U &&
            udec[0].topic_len == 11U && memcmp(udec[0].topic, "home/+/temp", 11U) == 0 &&
            udec[1].topic_len == 8U && memcmp(udec[1].topic, "alerts/#", 8U) == 0);

        memset(&uack, 0, sizeof(uack));
        uack.protocol_level = ISURUS_MQTT_PROTO_311;
        uack.packet_id = 88U;
        check_eq_i64("encode UNSUBACK v3.1.1", isurus_mqtt_encode_unsuback(&uack, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("UNSUBACK v3.1.1 len == 4", (int64_t)len, 4);
        check_eq_i64("decode UNSUBACK v3.1.1", isurus_mqtt_decode_unsuback(buf, len, ISURUS_MQTT_PROTO_311, &uack_d, &consumed), ISURUS_MQTT_OK);
        check_true("UNSUBACK v3.1.1 ok", consumed == 4U && uack_d.packet_id == 88U && uack_d.reason_code_count == 0U);

        uack.protocol_level = ISURUS_MQTT_PROTO_50;
        uack.reason_codes = ucodes;
        uack.reason_code_count = 2U;
        check_eq_i64("encode UNSUBACK v5.0", isurus_mqtt_encode_unsuback(&uack, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
        check_eq_i64("decode UNSUBACK v5.0", isurus_mqtt_decode_unsuback(buf, len, ISURUS_MQTT_PROTO_50, &uack_d, &consumed), ISURUS_MQTT_OK);
        check_true("UNSUBACK v5.0 ok",
            consumed == len && uack_d.packet_id == 88U && uack_d.reason_code_count == 2U &&
            memcmp(uack_d.reason_codes, ucodes, 2U) == 0);
    }
}

/* ---- Test 6: PINGREQ / PINGRESP / DISCONNECT ---- */

static void test_ping_disconnect(void) {
    uint8_t buf[64];
    size_t len = 0, consumed = 0;
    isurus_mqtt_disconnect dc, dc_d;
    const uint8_t props[] = { 0x11U, 0x00U, 0x00U, 0x00U, 0x00U };

    check_eq_i64("encode PINGREQ", isurus_mqtt_encode_pingreq(buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_true("PINGREQ bytes", len == 2U && buf[0] == 0xC0U && buf[1] == 0x00U);
    check_eq_i64("decode PINGREQ", isurus_mqtt_decode_pingreq(buf, len, &consumed), ISURUS_MQTT_OK);
    check_eq_i64("PINGREQ consumed", (int64_t)consumed, 2);

    check_eq_i64("encode PINGRESP", isurus_mqtt_encode_pingresp(buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_true("PINGRESP bytes", len == 2U && buf[0] == 0xD0U && buf[1] == 0x00U);
    check_eq_i64("decode PINGRESP", isurus_mqtt_decode_pingresp(buf, len, &consumed), ISURUS_MQTT_OK);
    check_eq_i64("PINGRESP consumed", (int64_t)consumed, 2);

    /* Malformed PINGREQ with non-zero remaining len */
    {
        const uint8_t bad_ping[3] = { 0xC0U, 0x01U, 0x00U };
        check_eq_i64("PINGREQ reject non-zero rem",
            isurus_mqtt_decode_pingreq(bad_ping, sizeof(bad_ping), &consumed),
            ISURUS_MQTT_ERR_MALFORMED);
    }

    /* DISCONNECT v3.1.1 */
    memset(&dc, 0, sizeof(dc));
    dc.protocol_level = ISURUS_MQTT_PROTO_311;
    check_eq_i64("encode DISCONNECT 311", isurus_mqtt_encode_disconnect(&dc, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_true("DISCONNECT 311 bytes", len == 2U && buf[0] == 0xE0U && buf[1] == 0x00U);
    check_eq_i64("decode DISCONNECT 311", isurus_mqtt_decode_disconnect(buf, len, ISURUS_MQTT_PROTO_311, &dc_d, &consumed), ISURUS_MQTT_OK);

    /* DISCONNECT v5.0 with reason_code + properties */
    dc.protocol_level = ISURUS_MQTT_PROTO_50;
    dc.reason_code = 0x04U; /* Disconnect with Will Message */
    dc.properties = props;
    dc.properties_len = (uint32_t)sizeof(props);
    check_eq_i64("encode DISCONNECT v5.0", isurus_mqtt_encode_disconnect(&dc, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("decode DISCONNECT v5.0", isurus_mqtt_decode_disconnect(buf, len, ISURUS_MQTT_PROTO_50, &dc_d, &consumed), ISURUS_MQTT_OK);
    check_true("DISCONNECT v5.0 ok",
        consumed == len && dc_d.reason_code == 0x04U &&
        dc_d.properties_len == sizeof(props) && memcmp(dc_d.properties, props, sizeof(props)) == 0);

    /* DISCONNECT v5.0 3-byte (reason code, no properties) */
    dc.properties = NULL;
    dc.properties_len = 0U;
    check_eq_i64("encode DISCONNECT v5.0 3B", isurus_mqtt_encode_disconnect(&dc, buf, sizeof(buf), &len), ISURUS_MQTT_OK);
    check_eq_i64("DISCONNECT v5.0 3B len", (int64_t)len, 3);
    check_eq_i64("decode DISCONNECT v5.0 3B", isurus_mqtt_decode_disconnect(buf, len, ISURUS_MQTT_PROTO_50, &dc_d, &consumed), ISURUS_MQTT_OK);
    check_true("DISCONNECT v5.0 3B ok", consumed == 3U && dc_d.reason_code == 0x04U && dc_d.properties_len == 0U);
}

/* ---- Test 7: Topic Validator & Wildcard Matcher ---- */

static void test_topics(void) {
    /* Valid & invalid topic names */
    check_eq_i64("topic name valid", isurus_mqtt_validate_topic_name_cstr("sport/tennis/player1"), ISURUS_MQTT_OK);
    check_eq_i64("topic name empty reject", isurus_mqtt_validate_topic_name("", 0U), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("topic name '+' reject", isurus_mqtt_validate_topic_name_cstr("a/+/b"), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("topic name '#' reject", isurus_mqtt_validate_topic_name_cstr("a/#"), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("topic name NUL reject", isurus_mqtt_validate_topic_name("a\0b", 3U), ISURUS_MQTT_ERR_TOPIC);

    /* Valid & invalid topic filters */
    check_eq_i64("filter '+' valid", isurus_mqtt_validate_topic_filter_cstr("sport/+/player1"), ISURUS_MQTT_OK);
    check_eq_i64("filter '#' valid", isurus_mqtt_validate_topic_filter_cstr("#"), ISURUS_MQTT_OK);
    check_eq_i64("filter 'a/#' valid", isurus_mqtt_validate_topic_filter_cstr("a/#"), ISURUS_MQTT_OK);
    check_eq_i64("filter 'sport+' reject", isurus_mqtt_validate_topic_filter_cstr("sport+"), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("filter '+sport' reject", isurus_mqtt_validate_topic_filter_cstr("+sport"), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("filter 'a/#/b' reject", isurus_mqtt_validate_topic_filter_cstr("a/#/b"), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("filter 'a#' reject", isurus_mqtt_validate_topic_filter_cstr("a#"), ISURUS_MQTT_ERR_TOPIC);
    check_eq_i64("filter '#/a' reject", isurus_mqtt_validate_topic_filter_cstr("#/a"), ISURUS_MQTT_ERR_TOPIC);

    /* Exact and wildcard matching */
    check_eq_i64("match exact", isurus_mqtt_topic_matches_cstr("a/b/c", "a/b/c"), 1);
    check_eq_i64("mismatch exact", isurus_mqtt_topic_matches_cstr("a/b/c", "a/b/d"), 0);
    check_eq_i64("match '#'", isurus_mqtt_topic_matches_cstr("#", "a/b/c"), 1);
    check_eq_i64("match parent 'a/b/#' on 'a/b'", isurus_mqtt_topic_matches_cstr("a/b/#", "a/b"), 1);
    check_eq_i64("match 'a/b/#' on 'a/b/'", isurus_mqtt_topic_matches_cstr("a/b/#", "a/b/"), 1);
    check_eq_i64("match 'a/b/#' on 'a/b/c/d'", isurus_mqtt_topic_matches_cstr("a/b/#", "a/b/c/d"), 1);
    check_eq_i64("mismatch 'a/b/#' on 'a/bc'", isurus_mqtt_topic_matches_cstr("a/b/#", "a/bc"), 0);
    check_eq_i64("match '+' single", isurus_mqtt_topic_matches_cstr("a/+/c", "a/b/c"), 1);
    check_eq_i64("match '+' empty level", isurus_mqtt_topic_matches_cstr("a/+/c", "a//c"), 1);
    check_eq_i64("mismatch '+' multi level", isurus_mqtt_topic_matches_cstr("a/+/c", "a/b/x/c"), 0);
    check_eq_i64("match '+/+' on '/'", isurus_mqtt_topic_matches_cstr("+/+", "/"), 1);
    check_eq_i64("match '+/a' on '/a'", isurus_mqtt_topic_matches_cstr("+/a", "/a"), 1);
    check_eq_i64("mismatch '+' on '/a'", isurus_mqtt_topic_matches_cstr("+", "/a"), 0);

    /* $SYS system topic rule [MQTT-4.7.2-1] */
    check_eq_i64("$SYS rejected by '#'", isurus_mqtt_topic_matches_cstr("#", "$SYS/broker/clients/connected"), 0);
    check_eq_i64("$SYS rejected by '+/monitor/Clients'", isurus_mqtt_topic_matches_cstr("+/monitor/Clients", "$SYS/monitor/Clients"), 0);
    check_eq_i64("$SYS rejected by '+/#'", isurus_mqtt_topic_matches_cstr("+/#", "$SYS/a"), 0);
    check_eq_i64("$SYS matched by '$SYS/#'", isurus_mqtt_topic_matches_cstr("$SYS/#", "$SYS/broker/clients/connected"), 1);
    check_eq_i64("$SYS matched by '$SYS/+/clients/+'", isurus_mqtt_topic_matches_cstr("$SYS/+/clients/+", "$SYS/broker/clients/connected"), 1);
    check_eq_i64("$SYS matched by exact", isurus_mqtt_topic_matches_cstr("$SYS/uptime", "$SYS/uptime"), 1);
}

int main(void) {
    test_varint();
    test_connect_connack();
    test_publish();
    test_pub_controls();
    test_sub_unsub();
    test_ping_disconnect();
    test_topics();

    printf("\nSUMMARY: passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
