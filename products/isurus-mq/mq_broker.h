#ifndef ISURUS_MQ_BROKER_H
#define ISURUS_MQ_BROKER_H

/*
 * Isurus Turnkey Product 7: isurus-mq
 * Multi-Protocol Edge Message Broker (strict ISO C99, header-only, static inline).
 *
 * Bridges MQTT 5.0, NATS (PUB/HPUB), and AMQP 0-9-1 (Basic.Publish) over a
 * unified topic router, appends batches into CRC32C-verified Kafka RecordBatch v2
 * segments, tracks cluster-wide publish/deliver metrics via CRDT G-Counters + HLC,
 * and replicates topic metadata via Sans-I/O Raft consensus.
 *
 * Zero external dependencies; no -lm required.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_mqtt_wire.h"
#include "isurus_nats_wire.h"
#include "isurus_amqp_wire.h"
#include "isurus_kafka_wire.h"
#include "isurus_crdt.h"
#include "isurus_raft_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- Bounded compile-time capacities --- */
#ifndef ISURUS_MQ_MAX_SUBS
#define ISURUS_MQ_MAX_SUBS 64u
#endif

#ifndef ISURUS_MQ_MAX_TOPIC_LEN
#define ISURUS_MQ_MAX_TOPIC_LEN 128u
#endif

#ifndef ISURUS_MQ_MAX_CLIENT_ID
#define ISURUS_MQ_MAX_CLIENT_ID 64u
#endif

#ifndef ISURUS_MQ_MAX_PAYLOAD_LEN
#define ISURUS_MQ_MAX_PAYLOAD_LEN 4096u
#endif

#ifndef ISURUS_MQ_MAX_HEADERS_LEN
#define ISURUS_MQ_MAX_HEADERS_LEN 1024u
#endif

#ifndef ISURUS_MQ_MAX_DELIVER_BUF
#define ISURUS_MQ_MAX_DELIVER_BUF 8192u
#endif

#ifndef ISURUS_MQ_MAX_TOPICS
#define ISURUS_MQ_MAX_TOPICS 32u
#endif

#ifndef ISURUS_MQ_MAX_BATCH_RECS
#define ISURUS_MQ_MAX_BATCH_RECS 16u
#endif

#ifndef ISURUS_MQ_MAX_SEG_BYTES
#define ISURUS_MQ_MAX_SEG_BYTES 65536u
#endif

#ifndef ISURUS_MQ_MAX_SEGMENTS
#define ISURUS_MQ_MAX_SEGMENTS 16u
#endif

/* --- Status codes --- */
#define ISURUS_MQ_OK             0
#define ISURUS_MQ_ERR_ARG       (-1)
#define ISURUS_MQ_ERR_FULL      (-2)
#define ISURUS_MQ_ERR_WIRE      (-3)
#define ISURUS_MQ_ERR_TOPIC     (-4)
#define ISURUS_MQ_ERR_NOT_FOUND (-5)
#define ISURUS_MQ_ERR_NOT_LEADER (-6)
#define ISURUS_MQ_ERR_BUF_SMALL (-7)
#define ISURUS_MQ_ERR_CRC       (-8)
#define ISURUS_MQ_ERR_MALFORMED (-9)

/* --- Protocol identifiers --- */
typedef enum {
    ISURUS_MQ_PROTO_MQTT  = 1,
    ISURUS_MQ_PROTO_NATS  = 2,
    ISURUS_MQ_PROTO_AMQP  = 3,
    ISURUS_MQ_PROTO_KAFKA = 4
} isurus_mq_proto_t;

typedef struct {
    bool     active;
    char     name[ISURUS_MQ_MAX_TOPIC_LEN];
    size_t   name_len;
    uint32_t partitions;
    uint64_t retention_ms;
    uint64_t created_hlc_ms;
    uint32_t created_hlc_logical;
} isurus_mq_topic_meta_t;

typedef struct {
    bool              active;
    isurus_mq_proto_t proto;
    char              client_id[ISURUS_MQ_MAX_CLIENT_ID];
    char              filter[ISURUS_MQ_MAX_TOPIC_LEN];
    size_t            filter_len;
    uint8_t           qos;
    uint64_t          delivery_count;
    uint64_t          last_delivery_tag;
    uint8_t           last_frame[ISURUS_MQ_MAX_DELIVER_BUF];
    size_t            last_frame_len;
} isurus_mq_sub_t;

typedef struct {
    char     topic[ISURUS_MQ_MAX_TOPIC_LEN];
    size_t   topic_len;
    uint8_t  payload[ISURUS_MQ_MAX_PAYLOAD_LEN];
    size_t   payload_len;
    uint8_t  source_proto;
    uint64_t hlc_ms;
    uint32_t hlc_logical;
    int64_t  offset;
} isurus_mq_pending_rec_t;

typedef struct {
    int64_t  base_offset;
    int32_t  record_count;
    uint32_t crc;
    size_t   len;
    uint8_t  data[ISURUS_MQ_MAX_SEG_BYTES];
} isurus_mq_kafka_segment_t;

typedef struct {
    uint32_t node_id;
    uint32_t cluster_size;

    /* Distributed clocks & CRDT counters */
    isurus_hlc_t      hlc;
    isurus_gcounter_t published_cnt;
    isurus_gcounter_t delivered_cnt;
    isurus_gcounter_t kafka_records_cnt;

    /* Sans-I/O Raft consensus for topic metadata */
    isurus_raft_node_t     raft;
    isurus_mq_topic_meta_t topics[ISURUS_MQ_MAX_TOPICS];
    size_t                 topic_count;

    /* Unified subscription table across protocols */
    isurus_mq_sub_t subs[ISURUS_MQ_MAX_SUBS];
    size_t          sub_count;

    /* Kafka RecordBatch v2 append log */
    isurus_mq_pending_rec_t   pending[ISURUS_MQ_MAX_BATCH_RECS];
    size_t                    pending_count;
    int64_t                   next_kafka_offset;
    isurus_mq_kafka_segment_t segments[ISURUS_MQ_MAX_SEGMENTS];
    size_t                    segment_count;

    /* Per-protocol ingress stats */
    uint64_t mqtt_in;
    uint64_t nats_in;
    uint64_t amqp_in;
} isurus_mq_broker_t;

/* --- Internal helpers --- */
static inline const char *isurus_mq_proto_name(isurus_mq_proto_t p) {
    switch (p) {
        case ISURUS_MQ_PROTO_MQTT:  return "mqtt5";
        case ISURUS_MQ_PROTO_NATS:  return "nats";
        case ISURUS_MQ_PROTO_AMQP:  return "amqp091";
        case ISURUS_MQ_PROTO_KAFKA: return "kafka";
        default:                    return "unknown";
    }
}

static inline size_t isurus_mq_copy_cstr(char *dst, size_t cap, const char *src, size_t src_len) {
    size_t n;
    if (dst == NULL || cap == 0u) return 0u;
    n = (src_len < cap - 1u) ? src_len : (cap - 1u);
    if (n > 0u && src != NULL) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
    return n;
}

/* Convert MQTT slash-separated topic to NATS/AMQP dot-separated subject. */
static inline size_t isurus_mq_topic_to_dotted(
    const char *src, size_t src_len,
    char *dst, size_t dst_cap
) {
    size_t i;
    size_t n;
    if (src == NULL || dst == NULL || dst_cap == 0u) return 0u;
    n = (src_len < dst_cap - 1u) ? src_len : (dst_cap - 1u);
    for (i = 0u; i < n; i++) {
        dst[i] = (src[i] == '/') ? '.' : src[i];
    }
    dst[n] = '\0';
    return n;
}

/* Convert NATS/AMQP dot-separated subject to MQTT slash-separated topic. */
static inline size_t isurus_mq_topic_to_slashed(
    const char *src, size_t src_len,
    char *dst, size_t dst_cap
) {
    size_t i;
    size_t n;
    if (src == NULL || dst == NULL || dst_cap == 0u) return 0u;
    n = (src_len < dst_cap - 1u) ? src_len : (dst_cap - 1u);
    for (i = 0u; i < n; i++) {
        dst[i] = (src[i] == '.') ? '/' : src[i];
    }
    dst[n] = '\0';
    return n;
}

/*
 * AMQP topic exchange wildcard matching:
 * dot-separated tokens where '*' matches exactly 1 token and '#' matches 0+ tokens.
 */
static inline int isurus_mq_amqp_topic_match_impl(
    const char *pat, size_t pat_len,
    const char *key, size_t key_len
) {
    /* Iterative DP over token indices (bounded stack usage). */
    size_t p_starts[32], p_lens[32], p_cnt = 0u;
    size_t k_starts[32], k_lens[32], k_cnt = 0u;
    bool dp[33][33];
    size_t i, j;

    if (pat == NULL || key == NULL) return 0;

    i = 0u;
    while (i < pat_len && p_cnt < 32u) {
        size_t s = i;
        while (i < pat_len && pat[i] != '.') i++;
        p_starts[p_cnt] = s;
        p_lens[p_cnt] = i - s;
        p_cnt++;
        if (i < pat_len && pat[i] == '.') i++;
    }

    i = 0u;
    while (i < key_len && k_cnt < 32u) {
        size_t s = i;
        while (i < key_len && key[i] != '.') i++;
        k_starts[k_cnt] = s;
        k_lens[k_cnt] = i - s;
        k_cnt++;
        if (i < key_len && key[i] == '.') i++;
    }

    memset(dp, 0, sizeof(dp));
    dp[0][0] = true;
    for (i = 1u; i <= p_cnt; i++) {
        bool is_hash = (p_lens[i - 1u] == 1u && pat[p_starts[i - 1u]] == '#');
        if (is_hash) {
            dp[i][0] = dp[i - 1u][0];
        }
        for (j = 1u; j <= k_cnt; j++) {
            bool is_star = (p_lens[i - 1u] == 1u && pat[p_starts[i - 1u]] == '*');
            if (is_hash) {
                dp[i][j] = dp[i - 1u][j] || dp[i][j - 1u];
            } else if (is_star) {
                dp[i][j] = dp[i - 1u][j - 1u];
            } else if (p_lens[i - 1u] == k_lens[j - 1u] &&
                       memcmp(pat + p_starts[i - 1u], key + k_starts[j - 1u], p_lens[i - 1u]) == 0) {
                dp[i][j] = dp[i - 1u][j - 1u];
            }
        }
    }
    return dp[p_cnt][k_cnt] ? 1 : 0;
}

static inline int isurus_mq_match_sub(
    const isurus_mq_sub_t *sub,
    const char *topic, size_t topic_len
) {
    char norm[ISURUS_MQ_MAX_TOPIC_LEN];
    size_t norm_len;

    if (sub == NULL || !sub->active || topic == NULL || topic_len == 0u) {
        return 0;
    }

    switch (sub->proto) {
        case ISURUS_MQ_PROTO_MQTT:
            /* Preserve exact MQTT 5.0 semantics including [MQTT-4.7.2-1] ($SYS). */
            norm_len = isurus_mq_topic_to_slashed(topic, topic_len, norm, sizeof(norm));
            return isurus_mqtt_topic_matches(sub->filter, sub->filter_len, norm, norm_len);

        case ISURUS_MQ_PROTO_NATS:
            /* Skip $SYS topics for wildcard-only NATS subscribers too. */
            if (topic[0] == '$' && (sub->filter[0] == '*' || sub->filter[0] == '>')) {
                return 0;
            }
            norm_len = isurus_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            return isurus_nats_subject_matches(sub->filter, sub->filter_len, norm, norm_len);

        case ISURUS_MQ_PROTO_AMQP:
            norm_len = isurus_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            return isurus_mq_amqp_topic_match_impl(sub->filter, sub->filter_len, norm, norm_len);

        case ISURUS_MQ_PROTO_KAFKA:
            if (sub->filter_len == 1u && sub->filter[0] == '*') {
                return 1;
            }
            return (sub->filter_len == topic_len &&
                    memcmp(sub->filter, topic, topic_len) == 0) ? 1 : 0;

        default:
            return 0;
    }
}

/* --- Initialization --- */
static inline int isurus_mq_init(
    isurus_mq_broker_t *broker,
    uint32_t node_id,
    uint32_t cluster_size,
    uint64_t wall_ms
) {
    isurus_raft_config_t rcfg;
    if (broker == NULL || cluster_size == 0u ||
        cluster_size > ISURUS_CRDT_MAX_NODES ||
        cluster_size > ISURUS_RAFT_MAX_NODES ||
        node_id >= cluster_size) {
        return ISURUS_MQ_ERR_ARG;
    }

    memset(broker, 0, sizeof(*broker));
    broker->node_id = node_id;
    broker->cluster_size = cluster_size;

    (void)isurus_hlc_init(&broker->hlc, wall_ms, node_id);
    (void)isurus_gcounter_init(&broker->published_cnt);
    (void)isurus_gcounter_init(&broker->delivered_cnt);
    (void)isurus_gcounter_init(&broker->kafka_records_cnt);

    rcfg.node_id = node_id;
    rcfg.cluster_size = cluster_size;
    rcfg.election_timeout_ticks = 5u + (node_id * 2u);
    rcfg.heartbeat_interval_ticks = 2u;
    if (isurus_raft_init(&broker->raft, &rcfg) != ISURUS_RAFT_OK) {
        return ISURUS_MQ_ERR_ARG;
    }

    return ISURUS_MQ_OK;
}

/* --- Subscription Management --- */
static inline int isurus_mq_subscribe(
    isurus_mq_broker_t *broker,
    isurus_mq_proto_t proto,
    const char *client_id,
    const char *filter,
    uint8_t qos,
    size_t *out_sub_id
) {
    size_t i;
    size_t flen;
    if (broker == NULL || client_id == NULL || filter == NULL) {
        return ISURUS_MQ_ERR_ARG;
    }
    flen = strlen(filter);
    if (flen == 0u || flen >= ISURUS_MQ_MAX_TOPIC_LEN) {
        return ISURUS_MQ_ERR_TOPIC;
    }
    if (proto == ISURUS_MQ_PROTO_MQTT &&
        isurus_mqtt_validate_topic_filter(filter, flen) != ISURUS_MQTT_OK) {
        return ISURUS_MQ_ERR_TOPIC;
    }
    if (proto == ISURUS_MQ_PROTO_NATS &&
        isurus_nats_validate_subject(filter, flen, 1) != ISURUS_NATS_OK) {
        return ISURUS_MQ_ERR_TOPIC;
    }

    for (i = 0u; i < ISURUS_MQ_MAX_SUBS; i++) {
        if (!broker->subs[i].active) {
            isurus_mq_sub_t *s = &broker->subs[i];
            memset(s, 0, sizeof(*s));
            s->active = true;
            s->proto = proto;
            (void)isurus_mq_copy_cstr(s->client_id, sizeof(s->client_id), client_id, strlen(client_id));
            s->filter_len = isurus_mq_copy_cstr(s->filter, sizeof(s->filter), filter, flen);
            s->qos = (qos > 2u) ? 2u : qos;
            broker->sub_count++;
            if (out_sub_id != NULL) *out_sub_id = i;
            return ISURUS_MQ_OK;
        }
    }
    return ISURUS_MQ_ERR_FULL;
}

static inline int isurus_mq_unsubscribe(isurus_mq_broker_t *broker, size_t sub_id) {
    if (broker == NULL || sub_id >= ISURUS_MQ_MAX_SUBS) {
        return ISURUS_MQ_ERR_ARG;
    }
    if (!broker->subs[sub_id].active) {
        return ISURUS_MQ_ERR_NOT_FOUND;
    }
    broker->subs[sub_id].active = false;
    if (broker->sub_count > 0u) broker->sub_count--;
    return ISURUS_MQ_OK;
}

/* --- Kafka RecordBatch v2 Segment Append & Verify --- */
static inline int isurus_mq_verify_kafka_segment(
    const isurus_mq_kafka_segment_t *seg,
    isurus_kafka_record_batch_t *out_batch
) {
    size_t consumed = 0u;
    int rc;
    if (seg == NULL || out_batch == NULL || seg->len == 0u) {
        return ISURUS_MQ_ERR_ARG;
    }
    rc = isurus_kafka_parse_record_batch_v2(seg->data, seg->len, out_batch, &consumed);
    if (rc == ISURUS_KAFKA_ERR_BAD_CRC) {
        return ISURUS_MQ_ERR_CRC;
    }
    if (rc != ISURUS_KAFKA_OK) {
        return ISURUS_MQ_ERR_WIRE;
    }
    return ISURUS_MQ_OK;
}

static inline int isurus_mq_flush_kafka_batch(isurus_mq_broker_t *broker) {
    isurus_kafka_record_input_t inputs[ISURUS_MQ_MAX_BATCH_RECS];
    isurus_kafka_record_header_t hdrs[ISURUS_MQ_MAX_BATCH_RECS];
    const char *proto_tags[ISURUS_MQ_MAX_BATCH_RECS];
    isurus_mq_kafka_segment_t *seg;
    isurus_kafka_record_batch_t parsed;
    int64_t base_ts;
    size_t out_len = 0u;
    size_t i;
    int rc;

    if (broker == NULL) return ISURUS_MQ_ERR_ARG;
    if (broker->pending_count == 0u) return ISURUS_MQ_OK;
    if (broker->segment_count >= ISURUS_MQ_MAX_SEGMENTS) return ISURUS_MQ_ERR_FULL;

    base_ts = (int64_t)broker->pending[0].hlc_ms;
    for (i = 0u; i < broker->pending_count; i++) {
        const isurus_mq_pending_rec_t *p = &broker->pending[i];
        proto_tags[i] = isurus_mq_proto_name((isurus_mq_proto_t)p->source_proto);
        hdrs[i].key = "src_proto";
        hdrs[i].key_len = 9u;
        hdrs[i].value = (const uint8_t *)proto_tags[i];
        hdrs[i].value_len = strlen(proto_tags[i]);
        hdrs[i].value_is_null = false;

        memset(&inputs[i], 0, sizeof(inputs[i]));
        inputs[i].attributes = 0;
        inputs[i].timestamp_delta = (int64_t)p->hlc_ms - base_ts;
        inputs[i].offset_delta = (int32_t)i;
        inputs[i].key = (const uint8_t *)p->topic;
        inputs[i].key_len = p->topic_len;
        inputs[i].key_is_null = false;
        inputs[i].value = p->payload;
        inputs[i].value_len = p->payload_len;
        inputs[i].value_is_null = false;
        inputs[i].headers = &hdrs[i];
        inputs[i].header_count = 1u;
    }

    seg = &broker->segments[broker->segment_count];
    memset(seg, 0, sizeof(*seg));
    seg->base_offset = broker->pending[0].offset;

    rc = isurus_kafka_build_record_batch_v2(
        seg->data, sizeof(seg->data), &out_len,
        seg->base_offset,
        0,                  /* partition_leader_epoch */
        0,                  /* attributes (uncompressed) */
        base_ts,
        (int64_t)(broker->node_id + 1u),
        0,                  /* producer_epoch */
        0,                  /* base_sequence */
        inputs,
        broker->pending_count
    );
    if (rc != ISURUS_KAFKA_OK) {
        return ISURUS_MQ_ERR_WIRE;
    }
    seg->len = out_len;

    rc = isurus_mq_verify_kafka_segment(seg, &parsed);
    if (rc != ISURUS_MQ_OK) {
        return rc;
    }
    seg->record_count = parsed.records_count;
    seg->crc = parsed.crc;

    (void)isurus_gcounter_inc(&broker->kafka_records_cnt, broker->node_id, (uint64_t)broker->pending_count);
    broker->segment_count++;
    broker->pending_count = 0u;
    return ISURUS_MQ_OK;
}

/* --- Cross-Protocol Message Router --- */
static inline int isurus_mq_route_message(
    isurus_mq_broker_t *broker,
    isurus_mq_proto_t source_proto,
    const char *topic, size_t topic_len,
    const uint8_t *headers, size_t headers_len,
    const uint8_t *payload, size_t payload_len,
    uint64_t wall_ms,
    size_t *out_delivered
) {
    size_t i;
    size_t delivered = 0u;
    int rc;

    if (broker == NULL || topic == NULL || topic_len == 0u || topic_len >= ISURUS_MQ_MAX_TOPIC_LEN) {
        return ISURUS_MQ_ERR_ARG;
    }
    if (payload_len > ISURUS_MQ_MAX_PAYLOAD_LEN || (payload_len > 0u && payload == NULL)) {
        return ISURUS_MQ_ERR_ARG;
    }

    (void)isurus_hlc_tick(&broker->hlc, wall_ms);
    (void)isurus_gcounter_inc(&broker->published_cnt, broker->node_id, 1u);

    switch (source_proto) {
        case ISURUS_MQ_PROTO_MQTT: broker->mqtt_in++; break;
        case ISURUS_MQ_PROTO_NATS: broker->nats_in++; break;
        case ISURUS_MQ_PROTO_AMQP: broker->amqp_in++; break;
        default: break;
    }

    /* Stage message for Kafka RecordBatch v2 segment */
    if (broker->pending_count >= ISURUS_MQ_MAX_BATCH_RECS) {
        rc = isurus_mq_flush_kafka_batch(broker);
        if (rc != ISURUS_MQ_OK) return rc;
    }
    {
        isurus_mq_pending_rec_t *rec = &broker->pending[broker->pending_count++];
        memset(rec, 0, sizeof(*rec));
        rec->topic_len = isurus_mq_copy_cstr(rec->topic, sizeof(rec->topic), topic, topic_len);
        if (payload_len > 0u) {
            memcpy(rec->payload, payload, payload_len);
        }
        rec->payload_len = payload_len;
        rec->source_proto = (uint8_t)source_proto;
        rec->hlc_ms = broker->hlc.physical_ms;
        rec->hlc_logical = broker->hlc.logical;
        rec->offset = broker->next_kafka_offset++;
    }

    /* Fan out and bridge to all matching protocol subscribers */
    for (i = 0u; i < ISURUS_MQ_MAX_SUBS; i++) {
        isurus_mq_sub_t *sub = &broker->subs[i];
        char norm[ISURUS_MQ_MAX_TOPIC_LEN];
        size_t norm_len;
        size_t enc_len = 0u;

        if (!sub->active) continue;
        if (!isurus_mq_match_sub(sub, topic, topic_len)) continue;

        sub->last_delivery_tag++;
        sub->last_frame_len = 0u;

        if (sub->proto == ISURUS_MQ_PROTO_MQTT) {
            isurus_mqtt_publish pub;
            norm_len = isurus_mq_topic_to_slashed(topic, topic_len, norm, sizeof(norm));
            memset(&pub, 0, sizeof(pub));
            pub.protocol_level = ISURUS_MQTT_PROTO_50;
            pub.qos = sub->qos;
            pub.topic = norm;
            pub.topic_len = norm_len;
            pub.packet_id = (sub->qos > 0u) ? (uint16_t)((sub->last_delivery_tag & 0xFFFEu) | 1u) : 0u;
            pub.payload = payload;
            pub.payload_len = payload_len;
            rc = isurus_mqtt_encode_publish(&pub, sub->last_frame, sizeof(sub->last_frame), &enc_len);
            if (rc == ISURUS_MQTT_OK) {
                sub->last_frame_len = enc_len;
            }
        } else if (sub->proto == ISURUS_MQ_PROTO_NATS) {
            norm_len = isurus_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            if (headers != NULL && headers_len > 0u) {
                rc = isurus_nats_encode_hpub(
                    norm, norm_len, NULL, 0u,
                    headers, headers_len,
                    payload, payload_len,
                    sub->last_frame, sizeof(sub->last_frame), &enc_len
                );
            } else {
                rc = isurus_nats_encode_pub(
                    norm, norm_len, NULL, 0u,
                    payload, payload_len,
                    sub->last_frame, sizeof(sub->last_frame), &enc_len
                );
            }
            if (rc == ISURUS_NATS_OK) {
                sub->last_frame_len = enc_len;
            }
        } else if (sub->proto == ISURUS_MQ_PROTO_AMQP) {
            isurus_amqp_writer_t w;
            isurus_amqp_basic_deliver_t deliv;
            isurus_amqp_content_header_t chdr;
            norm_len = isurus_mq_topic_to_dotted(topic, topic_len, norm, sizeof(norm));
            isurus_amqp_writer_init(&w, sub->last_frame, sizeof(sub->last_frame));
            memset(&deliv, 0, sizeof(deliv));
            deliv.consumer_tag = isurus_amqp_str_from_cstr(sub->client_id);
            deliv.delivery_tag = sub->last_delivery_tag;
            deliv.redelivered = false;
            deliv.exchange = isurus_amqp_str_from_cstr("isurus.topic");
            deliv.routing_key.data = (const uint8_t *)norm;
            deliv.routing_key.len = norm_len;
            memset(&chdr, 0, sizeof(chdr));
            chdr.body_size = (uint64_t)payload_len;
            if (isurus_amqp_encode_basic_deliver(&w, 1u, &deliv) == ISURUS_AMQP_OK &&
                isurus_amqp_encode_content_header_frame(&w, 1u, &chdr) == ISURUS_AMQP_OK &&
                isurus_amqp_write_content_body_frame(&w, 1u, payload, (uint32_t)payload_len, 0u) == ISURUS_AMQP_OK) {
                sub->last_frame_len = w.pos;
            }
        } else if (sub->proto == ISURUS_MQ_PROTO_KAFKA) {
            size_t copy_n = (payload_len <= sizeof(sub->last_frame)) ? payload_len : sizeof(sub->last_frame);
            if (copy_n > 0u) memcpy(sub->last_frame, payload, copy_n);
            sub->last_frame_len = copy_n;
        }

        sub->delivery_count++;
        delivered++;
    }

    if (delivered > 0u) {
        (void)isurus_gcounter_inc(&broker->delivered_cnt, broker->node_id, (uint64_t)delivered);
    }
    if (out_delivered != NULL) {
        *out_delivered = delivered;
    }
    return ISURUS_MQ_OK;
}

/* --- Protocol Ingress: MQTT 5.0 PUBLISH --- */
static inline int isurus_mq_ingest_mqtt(
    isurus_mq_broker_t *broker,
    const uint8_t *wire, size_t wire_len,
    uint64_t wall_ms,
    size_t *out_consumed,
    size_t *out_delivered,
    uint8_t *out_puback, size_t out_puback_cap, size_t *out_puback_len
) {
    isurus_mqtt_publish pub;
    size_t consumed = 0u;
    int rc;

    if (out_puback_len != NULL) *out_puback_len = 0u;
    if (broker == NULL || wire == NULL || wire_len == 0u) {
        return ISURUS_MQ_ERR_ARG;
    }

    rc = isurus_mqtt_decode_publish(wire, wire_len, ISURUS_MQTT_PROTO_50, &pub, &consumed);
    if (rc != ISURUS_MQTT_OK) {
        return ISURUS_MQ_ERR_WIRE;
    }
    if (out_consumed != NULL) *out_consumed = consumed;

    if (pub.qos > 0u && out_puback != NULL && out_puback_len != NULL) {
        isurus_mqtt_pub_ack ack;
        memset(&ack, 0, sizeof(ack));
        ack.protocol_level = ISURUS_MQTT_PROTO_50;
        ack.packet_id = pub.packet_id;
        ack.reason_code = 0x00u;
        (void)isurus_mqtt_encode_puback(&ack, out_puback, out_puback_cap, out_puback_len);
    }

    return isurus_mq_route_message(
        broker, ISURUS_MQ_PROTO_MQTT,
        pub.topic, pub.topic_len,
        NULL, 0u,
        pub.payload, pub.payload_len,
        wall_ms, out_delivered
    );
}

/* --- Protocol Ingress: NATS PUB / HPUB --- */
static inline int isurus_mq_ingest_nats(
    isurus_mq_broker_t *broker,
    const uint8_t *wire, size_t wire_len,
    uint64_t wall_ms,
    size_t *out_consumed,
    size_t *out_delivered
) {
    const uint8_t *crlf = NULL;
    size_t line_len = 0u;
    size_t i;
    const char *toks[8];
    size_t tok_lens[8];
    size_t ntoks;
    const char *subject;
    size_t subj_len;
    uint64_t hdr_bytes = 0u;
    uint64_t total_bytes = 0u;
    size_t body_start;
    size_t total_frame;
    const uint8_t *headers_ptr = NULL;
    size_t headers_len = 0u;
    const uint8_t *payload_ptr = NULL;
    size_t payload_len = 0u;
    char line_buf[512];

    if (broker == NULL || wire == NULL || wire_len == 0u) {
        return ISURUS_MQ_ERR_ARG;
    }

    for (i = 0u; i + 1u < wire_len; i++) {
        if (wire[i] == '\r' && wire[i + 1u] == '\n') {
            crlf = wire + i;
            line_len = i;
            break;
        }
    }
    if (crlf == NULL || line_len == 0u || line_len >= sizeof(line_buf)) {
        return ISURUS_MQ_ERR_MALFORMED;
    }

    memcpy(line_buf, wire, line_len);
    line_buf[line_len] = '\0';
    ntoks = isurus_nats_split_tokens(line_buf, line_len, toks, tok_lens, 8u);
    if (ntoks < 3u) {
        return ISURUS_MQ_ERR_MALFORMED;
    }

    subject = toks[1];
    subj_len = tok_lens[1];
    if (isurus_nats_has_injection(subject, subj_len) ||
        isurus_nats_validate_subject(subject, subj_len, 0) != ISURUS_NATS_OK) {
        return ISURUS_MQ_ERR_TOPIC;
    }

    body_start = line_len + 2u;

    if (tok_lens[0] == 3u && memcmp(toks[0], "PUB", 3u) == 0) {
        if (ntoks == 3u) {
            if (isurus_nats_parse_u64(toks[2], tok_lens[2], &total_bytes) != ISURUS_NATS_OK) {
                return ISURUS_MQ_ERR_MALFORMED;
            }
        } else if (ntoks == 4u) {
            if (isurus_nats_parse_u64(toks[3], tok_lens[3], &total_bytes) != ISURUS_NATS_OK) {
                return ISURUS_MQ_ERR_MALFORMED;
            }
        } else {
            return ISURUS_MQ_ERR_MALFORMED;
        }
        payload_len = (size_t)total_bytes;
        total_frame = body_start + payload_len + 2u;
        if (total_frame > wire_len || wire[body_start + payload_len] != '\r' ||
            wire[body_start + payload_len + 1u] != '\n') {
            return ISURUS_MQ_ERR_MALFORMED;
        }
        payload_ptr = wire + body_start;
    } else if (tok_lens[0] == 4u && memcmp(toks[0], "HPUB", 4u) == 0) {
        if (ntoks == 4u) {
            if (isurus_nats_parse_u64(toks[2], tok_lens[2], &hdr_bytes) != ISURUS_NATS_OK ||
                isurus_nats_parse_u64(toks[3], tok_lens[3], &total_bytes) != ISURUS_NATS_OK) {
                return ISURUS_MQ_ERR_MALFORMED;
            }
        } else if (ntoks == 5u) {
            if (isurus_nats_parse_u64(toks[3], tok_lens[3], &hdr_bytes) != ISURUS_NATS_OK ||
                isurus_nats_parse_u64(toks[4], tok_lens[4], &total_bytes) != ISURUS_NATS_OK) {
                return ISURUS_MQ_ERR_MALFORMED;
            }
        } else {
            return ISURUS_MQ_ERR_MALFORMED;
        }
        if (hdr_bytes > total_bytes || hdr_bytes > ISURUS_MQ_MAX_HEADERS_LEN) {
            return ISURUS_MQ_ERR_MALFORMED;
        }
        total_frame = body_start + (size_t)total_bytes + 2u;
        if (total_frame > wire_len || wire[body_start + (size_t)total_bytes] != '\r' ||
            wire[body_start + (size_t)total_bytes + 1u] != '\n') {
            return ISURUS_MQ_ERR_MALFORMED;
        }
        headers_ptr = wire + body_start;
        headers_len = (size_t)hdr_bytes;
        if (headers_len > 0u &&
            isurus_nats_validate_header_block(headers_ptr, headers_len) != ISURUS_NATS_OK) {
            return ISURUS_MQ_ERR_WIRE;
        }
        payload_ptr = headers_ptr + headers_len;
        payload_len = (size_t)(total_bytes - hdr_bytes);
    } else {
        return ISURUS_MQ_ERR_WIRE;
    }

    if (out_consumed != NULL) *out_consumed = total_frame;
    return isurus_mq_route_message(
        broker, ISURUS_MQ_PROTO_NATS,
        subject, subj_len,
        headers_ptr, headers_len,
        payload_ptr, payload_len,
        wall_ms, out_delivered
    );
}

/* --- Protocol Ingress: AMQP 0-9-1 Basic.Publish (Method + Header + Body) --- */
static inline int isurus_mq_ingest_amqp(
    isurus_mq_broker_t *broker,
    const uint8_t *wire, size_t wire_len,
    uint64_t wall_ms,
    size_t *out_consumed,
    size_t *out_delivered
) {
    isurus_amqp_reader_t r;
    isurus_amqp_frame_t f_method, f_hdr, f_body;
    isurus_amqp_basic_publish_t pub;
    isurus_amqp_content_header_t chdr;
    uint8_t body_acc[ISURUS_MQ_MAX_PAYLOAD_LEN];
    size_t body_pos = 0u;
    int rc;

    if (broker == NULL || wire == NULL || wire_len == 0u) {
        return ISURUS_MQ_ERR_ARG;
    }

    isurus_amqp_reader_init(&r, wire, wire_len);

    rc = isurus_amqp_read_frame(&r, &f_method, 0u);
    if (rc != ISURUS_AMQP_OK || f_method.type != ISURUS_AMQP_FRAME_METHOD) {
        return ISURUS_MQ_ERR_WIRE;
    }
    rc = isurus_amqp_decode_basic_publish(f_method.payload, (size_t)f_method.size, &pub);
    if (rc != ISURUS_AMQP_OK) {
        return ISURUS_MQ_ERR_WIRE;
    }

    rc = isurus_amqp_read_frame(&r, &f_hdr, 0u);
    if (rc != ISURUS_AMQP_OK || f_hdr.type != ISURUS_AMQP_FRAME_HEADER) {
        return ISURUS_MQ_ERR_WIRE;
    }
    rc = isurus_amqp_decode_content_header(f_hdr.payload, (size_t)f_hdr.size, &chdr);
    if (rc != ISURUS_AMQP_OK) {
        return ISURUS_MQ_ERR_WIRE;
    }
    if (chdr.body_size > ISURUS_MQ_MAX_PAYLOAD_LEN) {
        return ISURUS_MQ_ERR_BUF_SMALL;
    }

    while (body_pos < (size_t)chdr.body_size) {
        rc = isurus_amqp_read_frame(&r, &f_body, 0u);
        if (rc != ISURUS_AMQP_OK || f_body.type != ISURUS_AMQP_FRAME_BODY) {
            return ISURUS_MQ_ERR_WIRE;
        }
        if (body_pos + (size_t)f_body.size > (size_t)chdr.body_size) {
            return ISURUS_MQ_ERR_MALFORMED;
        }
        if (f_body.size > 0u) {
            memcpy(body_acc + body_pos, f_body.payload, (size_t)f_body.size);
            body_pos += (size_t)f_body.size;
        }
    }

    if (out_consumed != NULL) *out_consumed = r.pos;
    return isurus_mq_route_message(
        broker, ISURUS_MQ_PROTO_AMQP,
        (const char *)pub.routing_key.data, pub.routing_key.len,
        NULL, 0u,
        body_acc, body_pos,
        wall_ms, out_delivered
    );
}

/* --- CRDT Counter Merge + HLC Synchronization --- */
static inline int isurus_mq_merge_counters(
    isurus_mq_broker_t *dst,
    const isurus_mq_broker_t *src,
    uint64_t wall_ms
) {
    if (dst == NULL || src == NULL) return ISURUS_MQ_ERR_ARG;
    (void)isurus_gcounter_merge(&dst->published_cnt, &src->published_cnt);
    (void)isurus_gcounter_merge(&dst->delivered_cnt, &src->delivered_cnt);
    (void)isurus_gcounter_merge(&dst->kafka_records_cnt, &src->kafka_records_cnt);
    (void)isurus_hlc_receive(&dst->hlc, &src->hlc, wall_ms);
    return ISURUS_MQ_OK;
}

/* --- Raft Topic Metadata Replication --- */
static inline int isurus_mq_propose_topic(
    isurus_mq_broker_t *broker,
    const char *topic_name,
    uint32_t partitions,
    uint64_t retention_ms,
    uint64_t *out_log_index
) {
    char cmd[ISURUS_RAFT_MAX_CMD_SIZE];
    int n;
    isurus_raft_status_t rrc;

    if (broker == NULL || topic_name == NULL || topic_name[0] == '\0') {
        return ISURUS_MQ_ERR_ARG;
    }
    if (broker->raft.role != ISURUS_RAFT_LEADER) {
        return ISURUS_MQ_ERR_NOT_LEADER;
    }

    n = snprintf(cmd, sizeof(cmd), "TOPIC|%s|%u|%llu",
                 topic_name,
                 (unsigned)partitions,
                 (unsigned long long)retention_ms);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return ISURUS_MQ_ERR_BUF_SMALL;
    }

    rrc = isurus_raft_propose(&broker->raft, (const uint8_t *)cmd, (uint32_t)n, out_log_index);
    return (rrc == ISURUS_RAFT_OK) ? ISURUS_MQ_OK : ISURUS_MQ_ERR_FULL;
}

static inline size_t isurus_mq_apply_committed_raft(isurus_mq_broker_t *broker) {
    isurus_raft_entry_t entry;
    size_t applied = 0u;

    if (broker == NULL) return 0u;

    while (isurus_raft_next_applied(&broker->raft, &entry)) {
        char buf[ISURUS_RAFT_MAX_CMD_SIZE + 1u];
        char *p1, *p2, *p3;
        char name[ISURUS_MQ_MAX_TOPIC_LEN];
        uint32_t parts = 1u;
        uint64_t ret = 0u;
        size_t i;
        bool updated = false;

        if (entry.cmd_len == 0u || entry.cmd_len > ISURUS_RAFT_MAX_CMD_SIZE) continue;
        memcpy(buf, entry.cmd_data, entry.cmd_len);
        buf[entry.cmd_len] = '\0';

        if (strncmp(buf, "TOPIC|", 6u) != 0) continue;
        p1 = buf + 6u;
        p2 = strchr(p1, '|');
        if (p2 == NULL) continue;
        *p2++ = '\0';
        p3 = strchr(p2, '|');
        if (p3 == NULL) continue;
        *p3++ = '\0';

        (void)isurus_mq_copy_cstr(name, sizeof(name), p1, strlen(p1));
        parts = (uint32_t)strtoul(p2, NULL, 10);
        ret = (uint64_t)strtoull(p3, NULL, 10);

        for (i = 0u; i < ISURUS_MQ_MAX_TOPICS; i++) {
            if (broker->topics[i].active && strcmp(broker->topics[i].name, name) == 0) {
                broker->topics[i].partitions = parts;
                broker->topics[i].retention_ms = ret;
                updated = true;
                break;
            }
        }
        if (!updated && broker->topic_count < ISURUS_MQ_MAX_TOPICS) {
            for (i = 0u; i < ISURUS_MQ_MAX_TOPICS; i++) {
                if (!broker->topics[i].active) {
                    isurus_mq_topic_meta_t *t = &broker->topics[i];
                    memset(t, 0, sizeof(*t));
                    t->active = true;
                    t->name_len = isurus_mq_copy_cstr(t->name, sizeof(t->name), name, strlen(name));
                    t->partitions = parts;
                    t->retention_ms = ret;
                    t->created_hlc_ms = broker->hlc.physical_ms;
                    t->created_hlc_logical = broker->hlc.logical;
                    broker->topic_count++;
                    break;
                }
            }
        }
        applied++;
    }
    return applied;
}

static inline size_t isurus_mq_raft_pump_cluster(isurus_mq_broker_t *brokers, size_t count) {
    size_t moved = 0u;
    size_t i;
    isurus_raft_msg_t msg;

    if (brokers == NULL || count == 0u) return 0u;

    for (i = 0u; i < count; i++) {
        while (isurus_raft_outbox_pop(&brokers[i].raft, &msg) == ISURUS_RAFT_OK) {
            if (msg.to_id < count) {
                (void)isurus_raft_step(&brokers[msg.to_id].raft, &msg);
                moved++;
            }
        }
    }
    for (i = 0u; i < count; i++) {
        (void)isurus_mq_apply_committed_raft(&brokers[i]);
    }
    return moved;
}

static inline const isurus_mq_topic_meta_t *isurus_mq_find_topic(
    const isurus_mq_broker_t *broker,
    const char *name
) {
    size_t i;
    if (broker == NULL || name == NULL) return NULL;
    for (i = 0u; i < ISURUS_MQ_MAX_TOPICS; i++) {
        if (broker->topics[i].active && strcmp(broker->topics[i].name, name) == 0) {
            return &broker->topics[i];
        }
    }
    return NULL;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_MQ_BROKER_H */
