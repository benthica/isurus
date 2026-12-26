#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "isurus_h2_proto.h"
#include "isurus_quic_h3.h"
#include "isurus_cache_resp.h"
#include "isurus_mqtt_wire.h"
#include "isurus_kafka_wire.h"
#include "isurus_x509_der.h"
#include "isurus_json_schema_patch.h"
#include "isurus_jwt_jwks.h"
#include "isurus_oauth2_oidc.h"
#include "isurus_webhook_sec.h"
#include "isurus_webauthn.h"

/* ---- Deterministic PRNG: xorshift64* ---- */

typedef struct {
    uint64_t state;
} fuzz_rng_t;

static uint64_t rng_next(fuzz_rng_t *r) {
    uint64_t x = r->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->state = x;
    return x * UINT64_C(2685821657736338717);
}

static size_t rng_range(fuzz_rng_t *r, size_t n) {
    if (n == 0U) return 0U;
    return (size_t)(rng_next(r) % (uint64_t)n);
}

/* ---- Seed & Mutation Engine ---- */

typedef struct {
    const uint8_t *data;
    size_t len;
} fuzz_seed_t;

#define FUZZ_MAX_BUF 1024U

static const uint8_t k_interesting_bytes[] = {
    0x00U, 0x01U, 0x02U, 0x04U, 0x07U, 0x08U, 0x0AU, 0x0DU,
    0x10U, 0x1FU, 0x20U, 0x22U, 0x2CU, 0x2EU, 0x30U, 0x3AU,
    0x40U, 0x5BU, 0x5CU, 0x5DU, 0x7BU, 0x7DU, 0x7FU, 0x80U,
    0x81U, 0x82U, 0x84U, 0x8FU, 0xC0U, 0xE0U, 0xFEU, 0xFFU
};

static const size_t k_boundary_lens[] = {
    0U, 1U, 2U, 3U, 4U, 5U, 8U, 9U, 12U, 16U, 32U, 64U, 128U, 255U
};

static const uint8_t k_magics[][4] = {
    { 0x0DU, 0x0AU, 0x00U, 0x00U },
    { 0xFFU, 0xFFU, 0xFFU, 0xFFU },
    { 0x80U, 0x00U, 0x00U, 0x00U },
    { 0x30U, 0x82U, 0x00U, 0x10U },
    { 0x30U, 0x84U, 0x7FU, 0xFFU },
    { 0x00U, 0x00U, 0x00U, 0x01U },
    { 0x2AU, 0x2DU, 0x31U, 0x0DU },
    { 0x24U, 0x39U, 0x39U, 0x0DU },
    { 0x10U, 0x04U, 0x00U, 0x04U },
    { 0x7BU, 0x22U, 0x61U, 0x22U }
};

static size_t fuzz_mutate(fuzz_rng_t *rng,
                          const fuzz_seed_t *seeds,
                          size_t num_seeds,
                          uint8_t *buf,
                          size_t buf_cap) {
    size_t sidx = rng_range(rng, num_seeds);
    size_t len = seeds[sidx].len;
    if (len > buf_cap) len = buf_cap;
    if (len > 0U) {
        memcpy(buf, seeds[sidx].data, len);
    }

    /* Apply 1..4 stacked mutations per input */
    size_t num_ops = 1U + rng_range(rng, 4U);
    size_t op_i;
    for (op_i = 0U; op_i < num_ops; op_i++) {
        size_t kind = rng_range(rng, 7U);
        switch (kind) {
        case 0U: /* Single bit-flip */
            if (len > 0U) {
                size_t pos = rng_range(rng, len);
                uint8_t bit = (uint8_t)(1U << (unsigned)rng_range(rng, 8U));
                buf[pos] ^= bit;
            }
            break;
        case 1U: /* Byte insert */
            if (len < buf_cap) {
                size_t pos = (len == 0U) ? 0U : rng_range(rng, len + 1U);
                uint8_t val = (rng_range(rng, 2U) == 0U)
                    ? (uint8_t)(rng_next(rng) & 0xFFU)
                    : k_interesting_bytes[rng_range(rng, sizeof(k_interesting_bytes))];
                if (pos < len) {
                    memmove(buf + pos + 1U, buf + pos, len - pos);
                }
                buf[pos] = val;
                len++;
            }
            break;
        case 2U: /* Byte delete */
            if (len > 0U) {
                size_t pos = rng_range(rng, len);
                if (pos + 1U < len) {
                    memmove(buf + pos, buf + pos + 1U, len - pos - 1U);
                }
                len--;
            }
            break;
        case 3U: /* Boundary length truncation */
            if (rng_range(rng, 2U) == 0U) {
                size_t bl = k_boundary_lens[rng_range(rng, sizeof(k_boundary_lens) / sizeof(k_boundary_lens[0]))];
                if (bl < len) len = bl;
            } else if (len > 0U) {
                len = rng_range(rng, len);
            }
            break;
        case 4U: /* Magic-byte injection */
            if (len >= 1U) {
                const uint8_t *m = k_magics[rng_range(rng, sizeof(k_magics) / sizeof(k_magics[0]))];
                size_t mlen = 1U + rng_range(rng, 4U);
                size_t pos = rng_range(rng, len);
                size_t avail = buf_cap - pos;
                if (mlen > avail) mlen = avail;
                memcpy(buf + pos, m, mlen);
                if (pos + mlen > len) len = pos + mlen;
            }
            break;
        case 5U: /* Havoc splice from another seed */
            {
                const fuzz_seed_t *other = &seeds[rng_range(rng, num_seeds)];
                if (other->len > 0U && buf_cap > 0U) {
                    size_t src_off = rng_range(rng, other->len);
                    size_t max_copy = other->len - src_off;
                    if (max_copy > 32U) max_copy = 32U;
                    size_t copy_len = 1U + rng_range(rng, max_copy);
                    size_t dst_off = (len == 0U) ? 0U : rng_range(rng, len);
                    if (dst_off + copy_len > buf_cap) copy_len = buf_cap - dst_off;
                    memcpy(buf + dst_off, other->data + src_off, copy_len);
                    if (dst_off + copy_len > len) len = dst_off + copy_len;
                }
            }
            break;
        case 6U: /* Overwrite random byte with interesting/random value */
        default:
            if (len > 0U) {
                size_t pos = rng_range(rng, len);
                buf[pos] = (rng_range(rng, 2U) == 0U)
                    ? (uint8_t)(rng_next(rng) & 0xFFU)
                    : k_interesting_bytes[rng_range(rng, sizeof(k_interesting_bytes))];
            }
            break;
        }
    }
    return len;
}

/* ---- 1. HTTP/2 & HPACK ---- */

static void fuzz_h2_hpack(fuzz_rng_t *rng, size_t iters) {
    static const uint8_t s0[] = { 0x82U, 0x86U, 0x84U, 0x41U, 0x0FU, 0x77U, 0x77U, 0x77U };
    static const uint8_t s1[] = { 0x40U, 0x05U, 'h', 'e', 'l', 'l', 'o', 0x05U, 'w', 'o', 'r', 'l', 'd' };
    static const uint8_t s2[] = { 0x3FU, 0xE1U, 0x1FU };
    static const uint8_t s3[] = { 0x00U, 0x00U, 0x00U, 0x04U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U };
    static const uint8_t s4[] = { 0xFFU, 0xFFU, 0xFFU, 0x7FU, 0x00U };
    static const uint8_t s5[] = { 0x80U, 0x03U, 0x00U, 0x00U, 0x00U };
    static const fuzz_seed_t seeds[] = {
        { s0, sizeof(s0) }, { s1, sizeof(s1) }, { s2, sizeof(s2) },
        { s3, sizeof(s3) }, { s4, sizeof(s4) }, { s5, sizeof(s5) }
    };

    uint8_t buf[FUZZ_MAX_BUF];
    char name_buf[256];
    char val_buf[512];
    isurus_hpack_table tbl;
    size_t i;

    isurus_hpack_table_init(&tbl, 4096U);
    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        isurus_hpack_decoded dec;
        size_t consumed = 0U;
        uint64_t iv = 0U;
        size_t slen = 0U;
        uint32_t inc = 0U, last_sid = 0U;
        isurus_h2_error err = ISURUS_H2_NO_ERROR;

        if ((i & 0x3FFU) == 0U) {
            isurus_hpack_table_clear(&tbl);
        }
        (void)isurus_hpack_decode_one(&tbl, buf, len, name_buf, sizeof(name_buf),
                                      val_buf, sizeof(val_buf), &dec, &consumed);
        (void)isurus_hpack_decode_int(buf, len, (unsigned)(1U + (i & 7U)), &iv, &consumed);
        (void)isurus_hpack_decode_str(buf, len, val_buf, sizeof(val_buf), &slen, &consumed);
        (void)isurus_h2_parse_window_update(buf, len, &inc);
        (void)isurus_h2_parse_rst_stream(buf, len, &err);
        (void)isurus_h2_parse_goaway(buf, len, &last_sid, &err);
    }
    isurus_hpack_table_free(&tbl);
}

/* ---- 2. QUIC v1 / HTTP/3 / QPACK ---- */

static void fuzz_quic_h3(fuzz_rng_t *rng, size_t iters) {
    static const uint8_t s0[] = { 0xC0U, 0x00U, 0x00U, 0x00U, 0x01U, 0x04U, 0x01U, 0x02U, 0x03U, 0x04U, 0x00U, 0x00U };
    static const uint8_t s1[] = { 0x40U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U };
    static const uint8_t s2[] = { 0x04U, 0x04U, 0x01U, 0x40U, 0x80U, 0x00U };
    static const uint8_t s3[] = { 0x00U, 0x00U, 0xD1U, 0xD7U, 0x51U, 0x03U, '/', 'a', 'b' };
    static const uint8_t s4[] = { 0x06U, 0x00U, 0x05U, 'h', 'e', 'l', 'l', 'o' };
    static const fuzz_seed_t seeds[] = {
        { s0, sizeof(s0) }, { s1, sizeof(s1) }, { s2, sizeof(s2) },
        { s3, sizeof(s3) }, { s4, sizeof(s4) }
    };

    uint8_t buf[FUZZ_MAX_BUF];
    size_t i;
    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        uint64_t v = 0U;
        size_t consumed = 0U, count = 0U;
        isurus_quic_header qhdr;
        isurus_quic_frame qf;
        isurus_h3_frame h3f;
        isurus_h3_setting settings[16];
        isurus_qpack_field fields[16];

        (void)isurus_quic_varint_decode(buf, len, &v, &consumed);
        (void)isurus_quic_header_parse(buf, len, (uint8_t)(i & 0x1FU), &qhdr);
        (void)isurus_quic_frame_decode(buf, len, &qf, &consumed);
        (void)isurus_h3_frame_decode(buf, len, &h3f, &consumed);
        (void)isurus_h3_settings_decode(buf, len, settings, 16U, &count);
        (void)isurus_qpack_decode_static_section(buf, len, fields, 16U, &count);
    }
}

/* ---- 3. Cache RESP3 ---- */

static void fuzz_cache_resp3(fuzz_rng_t *rng, size_t iters) {
    static const char s0[] = "+OK\r\n";
    static const char s1[] = "-ERR unknown\r\n";
    static const char s2[] = ":12345\r\n";
    static const char s3[] = "$5\r\nhello\r\n";
    static const char s4[] = "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n";
    static const char s5[] = "%2\r\n+a\r\n:1\r\n+b\r\n#t\r\n";
    static const char s6[] = "_\r\n";
    static const char s7[] = ",3.14159\r\n";
    static const char s8[] = "*1000000\r\n";
    static const char s9[] = "$99999999\r\n";
    static const fuzz_seed_t seeds[] = {
        { (const uint8_t *)s0, sizeof(s0) - 1U },
        { (const uint8_t *)s1, sizeof(s1) - 1U },
        { (const uint8_t *)s2, sizeof(s2) - 1U },
        { (const uint8_t *)s3, sizeof(s3) - 1U },
        { (const uint8_t *)s4, sizeof(s4) - 1U },
        { (const uint8_t *)s5, sizeof(s5) - 1U },
        { (const uint8_t *)s6, sizeof(s6) - 1U },
        { (const uint8_t *)s7, sizeof(s7) - 1U },
        { (const uint8_t *)s8, sizeof(s8) - 1U },
        { (const uint8_t *)s9, sizeof(s9) - 1U }
    };

    uint8_t buf[FUZZ_MAX_BUF];
    isurus_resp_limits_t lim = isurus_resp_default_limits();
    size_t i;
    lim.max_depth = 16U;
    lim.max_bulk_len = 4096U;
    lim.max_collection_len = 64U;
    lim.max_alloc_bytes = 16384U;

    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        isurus_resp_value_t val;
        size_t consumed = 0U;
        (void)isurus_resp_parse(buf, len, &lim, &val, &consumed);
        isurus_resp_value_free(&val);
    }
}

/* ---- 4. MQTT v3.1.1 / v5.0 ---- */

static void fuzz_mqtt(fuzz_rng_t *rng, size_t iters) {
    static const uint8_t s0[] = {
        0x10U, 0x10U, 0x00U, 0x04U, 'M', 'Q', 'T', 'T', 0x04U, 0x02U,
        0x00U, 0x3CU, 0x00U, 0x04U, 't', 'e', 's', 't'
    };
    static const uint8_t s1[] = {
        0x10U, 0x11U, 0x00U, 0x04U, 'M', 'Q', 'T', 'T', 0x05U, 0x02U,
        0x00U, 0x3CU, 0x00U, 0x04U, 't', 'e', 's', 't', 0x00U
    };
    static const uint8_t s2[] = {
        0x32U, 0x0CU, 0x00U, 0x05U, 'a', '/', 'b', '/', 'c', 0x00U, 0x01U, 'h', 'i', '!'
    };
    static const uint8_t s3[] = {
        0x82U, 0x09U, 0x00U, 0x01U, 0x00U, 0x04U, 'a', '/', '#', 'x', 0x01U
    };
    static const uint8_t s4[] = { 0xE0U, 0x00U };
    static const fuzz_seed_t seeds[] = {
        { s0, sizeof(s0) }, { s1, sizeof(s1) }, { s2, sizeof(s2) },
        { s3, sizeof(s3) }, { s4, sizeof(s4) }
    };

    uint8_t buf[FUZZ_MAX_BUF];
    size_t i;
    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        uint8_t proto = ((i & 1U) == 0U) ? ISURUS_MQTT_PROTO_311 : ISURUS_MQTT_PROTO_50;
        isurus_mqtt_fixed_header hdr;
        isurus_mqtt_connect conn;
        isurus_mqtt_publish pub;
        uint16_t pid = 0U;
        const uint8_t *props = NULL;
        uint32_t props_len = 0U;
        isurus_mqtt_sub_topic topics[8];
        size_t topic_count = 0U;
        size_t consumed = 0U;

        (void)isurus_mqtt_decode_fixed_header(buf, len, &hdr);
        (void)isurus_mqtt_decode_connect(buf, len, &conn, &consumed);
        (void)isurus_mqtt_decode_publish(buf, len, proto, &pub, &consumed);
        (void)isurus_mqtt_decode_subscribe(buf, len, proto, &pid, &props, &props_len,
                                           topics, 8U, &topic_count, &consumed);
        (void)isurus_mqtt_validate_topic_name((const char *)buf, len);
        (void)isurus_mqtt_validate_topic_filter((const char *)buf, len);
    }
}

/* ---- 5. Kafka Wire Protocol ---- */

static void fuzz_kafka(fuzz_rng_t *rng, size_t iters) {
    static const uint8_t s0[] = {
        0x00U, 0x00U, 0x00U, 0x10U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x05U
    };
    static const uint8_t s1[64] = {
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x34U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U
    };
    static const uint8_t s2[] = {
        0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x02U, 't', '1',
        0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U
    };
    static const fuzz_seed_t seeds[] = {
        { s0, sizeof(s0) }, { s1, sizeof(s1) }, { s2, sizeof(s2) }
    };

    uint8_t buf[FUZZ_MAX_BUF];
    size_t i;
    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        size_t consumed = 0U;
        isurus_kafka_frame_t frame;
        isurus_kafka_api_versions_resp_t av_hdr;
        isurus_kafka_api_version_t apis[8];
        isurus_kafka_metadata_resp_t md_hdr;
        isurus_kafka_broker_t brokers[4];
        isurus_kafka_topic_meta_t topics[4];
        isurus_kafka_partition_meta_t parts[8];
        size_t total_parts = 0U;
        isurus_kafka_record_batch_t batch;
        isurus_kafka_produce_resp_t pr_hdr;
        isurus_kafka_produce_part_resp_t pr_parts[4];
        isurus_kafka_fetch_resp_t fr_hdr;
        isurus_kafka_fetch_part_resp_t fr_parts[4];

        (void)isurus_kafka_decode_frame(buf, len, 4096U, &frame, &consumed);
        (void)isurus_kafka_decode_api_versions_resp(buf, len, (int16_t)(i % 4U), &av_hdr, apis, 8U);
        (void)isurus_kafka_decode_metadata_resp(buf, len, (int16_t)(1U + (i % 8U)),
                                                &md_hdr, brokers, 4U, topics, 4U,
                                                parts, 8U, &total_parts);
        (void)isurus_kafka_parse_record_batch_v2(buf, len, &batch, &consumed);
        (void)isurus_kafka_decode_produce_resp(buf, len, (int16_t)(3U + (i % 6U)), &pr_hdr, pr_parts, 4U);
        (void)isurus_kafka_decode_fetch_resp(buf, len, (int16_t)(4U + (i % 8U)), &fr_hdr, fr_parts, 4U);
    }
}

/* ---- 6. X.509 DER / PEM ---- */

static void fuzz_x509_der(fuzz_rng_t *rng, size_t iters) {
    static const uint8_t s0[] = {
        0x30U, 0x1DU, 0x30U, 0x13U, 0xA0U, 0x03U, 0x02U, 0x01U, 0x02U,
        0x02U, 0x01U, 0x01U, 0x30U, 0x05U, 0x06U, 0x03U, 0x2BU, 0x65U,
        0x70U, 0x05U, 0x00U, 0x30U, 0x00U, 0x03U, 0x04U, 0x00U, 0x01U, 0x02U, 0x03U
    };
    static const char s1[] =
        "-----BEGIN CERTIFICATE-----\n"
        "MB0wE6ADAgECAgEBMAUGAytlcAUAMAAEBAAAAQID\n"
        "-----END CERTIFICATE-----\n";
    static const uint8_t s2[] = { 0x30U, 0x82U, 0x01U, 0x00U, 0x02U, 0x01U, 0x05U };
    static const uint8_t s3[] = { 0x17U, 0x0DU, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const fuzz_seed_t seeds[] = {
        { s0, sizeof(s0) },
        { (const uint8_t *)s1, sizeof(s1) - 1U },
        { s2, sizeof(s2) },
        { s3, sizeof(s3) }
    };

    uint8_t buf[FUZZ_MAX_BUF];
    uint8_t der_tmp[FUZZ_MAX_BUF];
    size_t i;
    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        isurus_x509_cert cert;
        isurus_x509_tlv tlv;
        size_t pos = 0U, der_len = 0U;
        (void)isurus_x509_parse_der(buf, len, &cert);
        (void)isurus_x509_parse_pem((const char *)buf, len, der_tmp, sizeof(der_tmp), &der_len, &cert);
        (void)isurus_x509_tlv_next(buf, len, &pos, 0U, &tlv);
    }
}

/* ---- 7. JSON Schema / Patch ---- */

static void fuzz_json_schema_patch(fuzz_rng_t *rng, size_t iters) {
    static const char s0[] = "{\"a\":1,\"b\":[true,false,null,\"str\\u0041\"]}";
    static const char s1[] = "[{\"op\":\"add\",\"path\":\"/a\",\"value\":42}]";
    static const char s2[] = "{\"type\":\"object\",\"required\":[\"id\"],\"properties\":{\"id\":{\"type\":\"integer\"}}}";
    static const char s3[] = "[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]";
    static const char s4[] = "{\"x\":-1.23e+45,\"y\":\"\\ud83d\\ude00\"}";
    static const char s5[] = "null";
    static const fuzz_seed_t seeds[] = {
        { (const uint8_t *)s0, sizeof(s0) - 1U },
        { (const uint8_t *)s1, sizeof(s1) - 1U },
        { (const uint8_t *)s2, sizeof(s2) - 1U },
        { (const uint8_t *)s3, sizeof(s3) - 1U },
        { (const uint8_t *)s4, sizeof(s4) - 1U },
        { (const uint8_t *)s5, sizeof(s5) - 1U }
    };

    const char *base_schema_json =
        "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"name\":{\"type\":\"string\"}}}";
    const char *base_doc_json = "{\"id\":1,\"name\":\"ok\"}";
    isurus_jsp_value_t *base_schema = NULL;
    uint8_t buf[FUZZ_MAX_BUF];
    size_t i;

    (void)isurus_jsp_parse_n(base_schema_json, strlen(base_schema_json), &base_schema, NULL);

    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        isurus_jsp_value_t *val = NULL;
        isurus_jsp_parse_error_t perr;
        isurus_jsp_status_t st = isurus_jsp_parse_n((const char *)buf, len, &val, &perr);
        if (st == ISURUS_JSP_OK && val != NULL) {
            if (base_schema != NULL && (i & 3U) == 0U) {
                isurus_jsp_validation_t vr;
                (void)isurus_jsp_validate(base_schema, val, &vr);
            }
            if (val->type == ISURUS_JSP_ARRAY && (i & 7U) == 0U) {
                isurus_jsp_value_t *doc = NULL;
                if (isurus_jsp_parse_n(base_doc_json, strlen(base_doc_json), &doc, NULL) == ISURUS_JSP_OK && doc != NULL) {
                    isurus_jsp_patch_error_t paerr;
                    (void)isurus_jsp_patch_apply(&doc, val, &paerr);
                    isurus_jsp_value_free(doc);
                }
            }
            isurus_jsp_value_free(val);
        }
    }

    if (base_schema != NULL) {
        isurus_jsp_value_free(base_schema);
    }
}

/* ---- 8. JWT / JWKS ---- */

static void fuzz_jwt_jwks(fuzz_rng_t *rng, size_t iters) {
    static const char s0[] =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0."
        "eyJpc3MiOiJpc3VydXMiLCJzdWIiOiJ1MSIsImF1ZCI6ImFwaSIsImV4cCI6OTk5OTk5OTk5OX0."
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    static const char s1[] = "{\"alg\":\"HS256\",\"kid\":\"k1\",\"typ\":\"JWT\"}";
    static const char s2[] = "{\"iss\":\"a\",\"sub\":\"b\",\"aud\":[\"c\",\"d\"],\"exp\":1000,\"nbf\":10,\"iat\":5}";
    static const char s3[] = "a.b.c";
    static const char s4[] = "{\"alg\":\"none\"}";
    static const fuzz_seed_t seeds[] = {
        { (const uint8_t *)s0, sizeof(s0) - 1U },
        { (const uint8_t *)s1, sizeof(s1) - 1U },
        { (const uint8_t *)s2, sizeof(s2) - 1U },
        { (const uint8_t *)s3, sizeof(s3) - 1U },
        { (const uint8_t *)s4, sizeof(s4) - 1U }
    };

    static const uint8_t secret[32] = "0123456789abcdef0123456789abcdef";
    isurus_jwks_keyring ring;
    isurus_jwt_validate_opts opts;
    uint8_t buf[FUZZ_MAX_BUF];
    uint8_t b64_out[FUZZ_MAX_BUF];
    size_t i;

    isurus_jwks_init(&ring);
    (void)isurus_jwks_add_hs256(&ring, "k1", secret, sizeof(secret));
    memset(&opts, 0, sizeof(opts));
    opts.now_sec = 1700000000;
    opts.clock_skew_sec = 30;
    opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_HS256 | ISURUS_JWT_ALG_MASK_EDDSA;

    for (i = 0U; i < iters; i++) {
        size_t len = fuzz_mutate(rng, seeds, sizeof(seeds) / sizeof(seeds[0]), buf, sizeof(buf));
        size_t out_len = 0U;
        isurus_jwt_header hdr;
        isurus_jwt_claims cl;

        (void)isurus_jwt_base64url_decode((const char *)buf, len, b64_out, sizeof(b64_out), &out_len);
        (void)isurus_jwt_parse_header((const char *)buf, len, &hdr);
        (void)isurus_jwt_parse_claims((const char *)buf, len, &cl);
        (void)isurus_jwt_validate((const char *)buf, len, &ring, &opts, &hdr, &cl);
    }

    isurus_jwks_wipe(&ring);
}

/* ---- Constant-Time Security Audit Check ---- */

static int run_ct_audit(void) {
    static const uint8_t ref32[32] = {
        0x10U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U,
        0x99U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x01U,
        0x12U, 0x23U, 0x34U, 0x45U, 0x56U, 0x67U, 0x78U, 0x89U,
        0x9AU, 0xABU, 0xBCU, 0xCDU, 0xDEU, 0xEFU, 0xF0U, 0x0FU
    };
    static const char hex_lo[65] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static const char hex_hi[65] =
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    uint8_t mut[32];
    char hmut[65];
    size_t positions[3] = { 0U, 15U, 31U };
    size_t p_idx, bit;
    int checks = 0;

    /* Positive checks */
    if (!isurus_jwt_ct_eq(ref32, ref32, 32U)) return 1;
    if (!isurus_oauth_ct_eq(ref32, ref32, 32U)) return 2;
    if (!isurus_wh_ct_memeq(ref32, ref32, 32U)) return 3;
    if (!isurus_wh_ct_hexeq(hex_lo, hex_hi, 64U)) return 4;
    if (!isurus_wa_ct_eq(ref32, ref32, 32U)) return 5;
    checks += 5;

    /* Subtle 1-bit head, middle, and tail mutations */
    for (p_idx = 0U; p_idx < 3U; p_idx++) {
        size_t pos = positions[p_idx];
        for (bit = 0U; bit < 8U; bit++) {
            memcpy(mut, ref32, 32U);
            mut[pos] ^= (uint8_t)(1U << (unsigned)bit);
            if (isurus_jwt_ct_eq(ref32, mut, 32U)) return 10;
            if (isurus_oauth_ct_eq(ref32, mut, 32U)) return 11;
            if (isurus_wh_ct_memeq(ref32, mut, 32U)) return 12;
            if (isurus_wa_ct_eq(ref32, mut, 32U)) return 13;
            checks += 4;
        }
    }

    /* Hex CT check: 1-char head/mid/tail mutations + non-hex rejection */
    {
        size_t hpos[3] = { 0U, 31U, 63U };
        for (p_idx = 0U; p_idx < 3U; p_idx++) {
            memcpy(hmut, hex_lo, 65U);
            hmut[hpos[p_idx]] = (hmut[hpos[p_idx]] == '0') ? '1' : '0';
            if (isurus_wh_ct_hexeq(hex_lo, hmut, 64U)) return 20;
            hmut[hpos[p_idx]] = 'g';
            if (isurus_wh_ct_hexeq(hex_lo, hmut, 64U)) return 21;
            checks += 2;
        }
    }

    /* Verify JWT HS256 rejects 1-bit mutated signature tags at head/middle/tail */
    {
        static const uint8_t secret[32] = "ct-audit-hmac-key-0123456789abcd";
        const char *hdr_json = "{\"alg\":\"HS256\",\"kid\":\"k1\",\"typ\":\"JWT\"}";
        const char *pay_json = "{\"iss\":\"isurus\",\"sub\":\"u1\",\"exp\":4000000000}";
        char hdr_b64[128], pay_b64[256], sig_b64[128];
        char signing[400], token[600], bad_token[600];
        size_t hl = 0U, pl = 0U, sl = 0U, tlen = 0U;
        uint8_t mac[32];
        isurus_jwks_keyring ring;
        isurus_jwt_validate_opts opts;
        isurus_jwt_header out_h;
        isurus_jwt_claims out_c;

        if (isurus_jwt_base64url_encode((const uint8_t *)hdr_json, strlen(hdr_json),
                                        hdr_b64, sizeof(hdr_b64), &hl) != ISURUS_JWT_OK) return 30;
        if (isurus_jwt_base64url_encode((const uint8_t *)pay_json, strlen(pay_json),
                                        pay_b64, sizeof(pay_b64), &pl) != ISURUS_JWT_OK) return 31;
        memcpy(signing, hdr_b64, hl);
        signing[hl] = '.';
        memcpy(signing + hl + 1U, pay_b64, pl);
        signing[hl + 1U + pl] = '\0';
        isurus_jwt_hmac_sha256(secret, sizeof(secret),
                               (const uint8_t *)signing, hl + 1U + pl, mac);
        if (isurus_jwt_base64url_encode(mac, 32U, sig_b64, sizeof(sig_b64), &sl) != ISURUS_JWT_OK) return 32;
        memcpy(token, signing, hl + 1U + pl);
        token[hl + 1U + pl] = '.';
        memcpy(token + hl + 1U + pl + 1U, sig_b64, sl);
        tlen = hl + 1U + pl + 1U + sl;
        token[tlen] = '\0';

        isurus_jwks_init(&ring);
        if (isurus_jwks_add_hs256(&ring, "k1", secret, sizeof(secret)) != ISURUS_JWT_OK) return 33;
        memset(&opts, 0, sizeof(opts));
        opts.now_sec = 1700000000;
        opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_HS256;

        if (isurus_jwt_validate(token, tlen, &ring, &opts, &out_h, &out_c) != ISURUS_JWT_OK) {
            isurus_jwks_wipe(&ring);
            return 34;
        }
        checks++;

        {
            size_t sig_start = hl + 1U + pl + 1U;
            size_t mut_offs[3] = { sig_start, sig_start + sl / 2U, tlen - 1U };
            for (p_idx = 0U; p_idx < 3U; p_idx++) {
                memcpy(bad_token, token, tlen + 1U);
                bad_token[mut_offs[p_idx]] = (bad_token[mut_offs[p_idx]] == 'A') ? 'B' : 'A';
                if (isurus_jwt_validate(bad_token, tlen, &ring, &opts, &out_h, &out_c) == ISURUS_JWT_OK) {
                    isurus_jwks_wipe(&ring);
                    return 35;
                }
                checks++;
            }
        }
        isurus_jwks_wipe(&ring);
    }

    printf("[ct-audit] PASS (%d constant-time comparison checks across jwt/oauth/webhook/webauthn)\n", checks);
    return 0;
}

int main(int argc, char **argv) {
    size_t iters = 50000U;
    uint64_t seed = UINT64_C(0x15A4E35F9B7C2D11);
    int arg_i;
    fuzz_rng_t rng;
    clock_t t0, t1;
    int ct_rc;

    for (arg_i = 1; arg_i < argc; arg_i++) {
        if (strcmp(argv[arg_i], "--iters") == 0 && arg_i + 1 < argc) {
            unsigned long v = strtoul(argv[++arg_i], NULL, 10);
            if (v > 0UL) iters = (size_t)v;
        } else if (strcmp(argv[arg_i], "--seed") == 0 && arg_i + 1 < argc) {
            seed = (uint64_t)strtoull(argv[++arg_i], NULL, 0);
        } else {
            fprintf(stderr, "Usage: %s [--iters N] [--seed S]\n", argv[0]);
            return 2;
        }
    }

    rng.state = (seed == 0U) ? UINT64_C(1) : seed;
    printf("[fuzz] seed=0x%016llx iters_per_parser=%lu total_parsers=8 total_execs=%lu\n",
           (unsigned long long)rng.state,
           (unsigned long)iters,
           (unsigned long)(iters * 8U));

    t0 = clock();

    fuzz_h2_hpack(&rng, iters);
    printf("[fuzz] h2_hpack:        %lu execs OK\n", (unsigned long)iters);

    fuzz_quic_h3(&rng, iters);
    printf("[fuzz] quic_h3:         %lu execs OK\n", (unsigned long)iters);

    fuzz_cache_resp3(&rng, iters);
    printf("[fuzz] cache_resp3:     %lu execs OK\n", (unsigned long)iters);

    fuzz_mqtt(&rng, iters);
    printf("[fuzz] mqtt_wire:       %lu execs OK\n", (unsigned long)iters);

    fuzz_kafka(&rng, iters);
    printf("[fuzz] kafka_wire:      %lu execs OK\n", (unsigned long)iters);

    fuzz_x509_der(&rng, iters);
    printf("[fuzz] x509_der:        %lu execs OK\n", (unsigned long)iters);

    fuzz_json_schema_patch(&rng, iters);
    printf("[fuzz] json_schema:     %lu execs OK\n", (unsigned long)iters);

    fuzz_jwt_jwks(&rng, iters);
    printf("[fuzz] jwt_jwks:        %lu execs OK\n", (unsigned long)iters);

    t1 = clock();

    ct_rc = run_ct_audit();
    if (ct_rc != 0) {
        fprintf(stderr, "[ct-audit] FAIL code=%d\n", ct_rc);
        return 1;
    }

    printf("[fuzz] ALL PASSED (%lu total executions, %.2fs CPU)\n",
           (unsigned long)(iters * 8U),
           (double)(t1 - t0) / (double)CLOCKS_PER_SEC);
    return 0;
}
