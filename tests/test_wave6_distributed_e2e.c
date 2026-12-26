/*
 * Wave 6 Distributed Systems E2E Test (benthica/isurus Wave 7 #70).
 *
 * Exercises a realistic cloud / IoT / enterprise backend workflow in a single
 * strict ISO C99 binary across all 9 Wave 6 runtime headers:
 *   1. isurus_quic_h3.h     - QUIC v1 Initial header parse + HTTP/3 HEADERS w/ QPACK static table
 *   2. isurus_webauthn.h    - WebAuthn / FIDO2 Ed25519 passkey assertion verify + signCount rollback reject
 *   3. isurus_dlock_lease.h - Distributed lock lease, monotonic fencing tokens & stale-fence rejection
 *   4. isurus_saga_outbox.h - Multi-step Saga (rollback + success) & transactional Outbox append/relay/publish
 *   5. isurus_mqtt_wire.h   - MQTT 5.0 PUBLISH round-trip & '+' / '#' / '$SYS' topic wildcard match
 *   6. isurus_amqp_wire.h   - AMQP 0-9-1 Basic.Publish + Content Header + Content Body round-trip
 *   7. isurus_crdt.h        - HLC causal ordering + G-Counter, PN-Counter, LWW-Register & OR-Set merges
 *   8. isurus_sketches.h    - Bloom filter, HyperLogLog & bounded Reservoir Latency Quantiles
 *   9. isurus_bm25_search.h - Okapi BM25 full-text indexing & ranked query (pure C99, no -lm)
 *
 * Compile & run:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime tests/test_wave6_distributed_e2e.c -o /tmp/test_wave6_distributed_e2e \
 *      && /tmp/test_wave6_distributed_e2e && rm -f /tmp/test_wave6_distributed_e2e
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_quic_h3.h"
#include "isurus_webauthn.h"
#include "isurus_dlock_lease.h"
#include "isurus_saga_outbox.h"
#include "isurus_mqtt_wire.h"
#include "isurus_amqp_wire.h"
#include "isurus_crdt.h"
#include "isurus_sketches.h"
#include "isurus_bm25_search.h"

/* ---- Helpers ---- */

static void put_u32_be(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static int field_eq_cstr(const isurus_qpack_field *f, const char *name, const char *val) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(val);
    return f->name_len == nlen &&
           f->value_len == vlen &&
           (nlen == 0U || memcmp(f->name, name, nlen) == 0) &&
           (vlen == 0U || memcmp(f->value, val, vlen) == 0);
}

/* ---- Stage 1: QUIC v1 Initial Header + HTTP/3 HEADERS (QPACK Static Table) ---- */

static void test_stage1_quic_h3_qpack(void) {
    static const uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    static const uint8_t scid[4] = {0xaa, 0xbb, 0xcc, 0xdd};
    static const uint8_t tok[4]  = {0x11, 0x22, 0x33, 0x44};
    uint8_t pkt[64];
    size_t off = 0U;
    size_t vi_len = 0U;

    /* Long header: Initial (type=0x00), fixed_bit=1, PN len=2 (0x01) -> 0xC1 */
    pkt[off++] = 0xC1U;
    put_u32_be(pkt + off, ISURUS_QUIC_VERSION_1);
    off += 4U;
    pkt[off++] = (uint8_t)sizeof(dcid);
    memcpy(pkt + off, dcid, sizeof(dcid));
    off += sizeof(dcid);
    pkt[off++] = (uint8_t)sizeof(scid);
    memcpy(pkt + off, scid, sizeof(scid));
    off += sizeof(scid);
    assert(isurus_quic_varint_encode(sizeof(tok), pkt + off, sizeof(pkt) - off, &vi_len) == ISURUS_QUIC_OK);
    off += vi_len;
    memcpy(pkt + off, tok, sizeof(tok));
    off += sizeof(tok);
    assert(isurus_quic_varint_encode(18U, pkt + off, sizeof(pkt) - off, &vi_len) == ISURUS_QUIC_OK);
    off += vi_len;

    isurus_quic_header hdr;
    assert(isurus_quic_header_parse(pkt, off, 8U, &hdr) == ISURUS_QUIC_OK);
    assert(hdr.is_long && hdr.fixed_bit);
    assert(hdr.type == ISURUS_QUIC_PKT_INITIAL);
    assert(hdr.version == ISURUS_QUIC_VERSION_1);
    assert(hdr.dcid_len == sizeof(dcid) && memcmp(hdr.dcid, dcid, sizeof(dcid)) == 0);
    assert(hdr.scid_len == sizeof(scid) && memcmp(hdr.scid, scid, sizeof(scid)) == 0);
    assert(hdr.token_len == sizeof(tok) && memcmp(hdr.token, tok, sizeof(tok)) == 0);
    assert(hdr.length == 18U);
    assert(hdr.header_len == off);

    /* Encode HTTP/3 HEADERS frame with QPACK static table fields */
    isurus_qpack_field req_fields[4];
    req_fields[0].name = (const uint8_t *)":method";
    req_fields[0].name_len = 7U;
    req_fields[0].value = (const uint8_t *)"POST";
    req_fields[0].value_len = 4U;

    req_fields[1].name = (const uint8_t *)":scheme";
    req_fields[1].name_len = 7U;
    req_fields[1].value = (const uint8_t *)"https";
    req_fields[1].value_len = 5U;

    req_fields[2].name = (const uint8_t *)":path";
    req_fields[2].name_len = 5U;
    req_fields[2].value = (const uint8_t *)"/v1/orders";
    req_fields[2].value_len = 10U;

    req_fields[3].name = (const uint8_t *)"x-tenant-id";
    req_fields[3].name_len = 11U;
    req_fields[3].value = (const uint8_t *)"acme-cloud";
    req_fields[3].value_len = 10U;

    uint8_t qpack_buf[128];
    size_t qpack_len = 0U;
    assert(isurus_qpack_encode_static_section(req_fields, 4U, qpack_buf, sizeof(qpack_buf), &qpack_len)
           == ISURUS_QUIC_OK);

    uint8_t h3_buf[256];
    size_t h3_len = 0U;
    assert(isurus_h3_frame_encode(ISURUS_H3_FRAME_HEADERS, qpack_buf, qpack_len,
                                  h3_buf, sizeof(h3_buf), &h3_len) == ISURUS_QUIC_OK);
    assert(!isurus_h3_is_reserved_h2_frame(ISURUS_H3_FRAME_HEADERS));
    assert(isurus_h3_is_reserved_h2_frame(ISURUS_H3_RESERVED_H2_WINDOW_UPDATE));

    isurus_h3_frame h3_decoded;
    size_t h3_consumed = 0U;
    assert(isurus_h3_frame_decode(h3_buf, h3_len, &h3_decoded, &h3_consumed) == ISURUS_QUIC_OK);
    assert(h3_consumed == h3_len);
    assert(h3_decoded.type == ISURUS_H3_FRAME_HEADERS);

    isurus_qpack_field out_fields[8];
    size_t out_count = 0U;
    assert(isurus_qpack_decode_static_section(h3_decoded.payload, h3_decoded.payload_len,
                                              out_fields, 8U, &out_count) == ISURUS_QUIC_OK);
    assert(out_count == 4U);
    assert(field_eq_cstr(&out_fields[0], ":method", "POST"));
    assert(field_eq_cstr(&out_fields[1], ":scheme", "https"));
    assert(field_eq_cstr(&out_fields[2], ":path", "/v1/orders"));
    assert(field_eq_cstr(&out_fields[3], "x-tenant-id", "acme-cloud"));

    printf("[PASS] Stage 1: QUIC v1 Initial (hdr=%zuB) + HTTP/3 HEADERS/QPACK (%zuB, %zu fields)\n",
           hdr.header_len, h3_len, out_count);
}

/* ---- Stage 2: WebAuthn / FIDO2 Ed25519 Passkey Assertion Verification ---- */

static void test_stage2_webauthn_ed25519(void) {
    const char *rp_id = "cloud.acme.example";
    const char *origin = "https://cloud.acme.example";
    const uint8_t challenge[16] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
    };
    const uint8_t seed[32] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    };

    uint8_t pk[32];
    uint8_t sk_seed[32];
    isurus_wa_ed25519_keypair(pk, sk_seed, seed);

    isurus_wa_cose_key cose;
    memset(&cose, 0, sizeof(cose));
    cose.kty = ISURUS_WA_KTY_OKP;
    cose.alg = ISURUS_WA_ALG_EDDSA;
    cose.crv = ISURUS_WA_CRV_ED25519;
    memcpy(cose.x, pk, 32U);

    char b64_chal[64];
    size_t b64_chal_len = 0U;
    assert(isurus_wa_base64url_encode(challenge, sizeof(challenge),
                                      b64_chal, sizeof(b64_chal), &b64_chal_len) == ISURUS_WA_OK);

    char client_json[256];
    int cj_len = snprintf(client_json, sizeof(client_json),
                          "{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"%s\"}",
                          b64_chal, origin);
    assert(cj_len > 0 && (size_t)cj_len < sizeof(client_json));

    uint8_t auth_data[37];
    isurus_wa_sha256((const uint8_t *)rp_id, strlen(rp_id), auth_data);
    auth_data[32] = (uint8_t)(ISURUS_WA_FLAG_UP | ISURUS_WA_FLAG_UV);
    put_u32_be(auth_data + 33, 42U); /* signCount = 42 > stored 41 */

    uint8_t client_hash[32];
    isurus_wa_sha256((const uint8_t *)client_json, (size_t)cj_len, client_hash);

    uint8_t signed_data[sizeof(auth_data) + 32U];
    memcpy(signed_data, auth_data, sizeof(auth_data));
    memcpy(signed_data + sizeof(auth_data), client_hash, 32U);

    uint8_t sig[64];
    isurus_wa_ed25519_sign(sig, sk_seed, signed_data, sizeof(signed_data));

    isurus_wa_assertion_req req;
    memset(&req, 0, sizeof(req));
    req.rp_id = rp_id;
    req.expected_origin = origin;
    req.expected_challenge = challenge;
    req.expected_challenge_len = sizeof(challenge);
    req.authenticator_data = auth_data;
    req.authenticator_data_len = sizeof(auth_data);
    req.client_data_json = client_json;
    req.client_data_json_len = (size_t)cj_len;
    req.signature = sig;
    req.signature_len = sizeof(sig);
    req.cose_key = &cose;
    req.stored_sign_count = 41U;
    req.require_uv = 1;

    isurus_wa_auth_data parsed_auth;
    assert(isurus_wa_verify_assertion(&req, &parsed_auth) == ISURUS_WA_OK);
    assert(parsed_auth.sign_count == 42U);

    /* SignCount rollback must be rejected */
    req.stored_sign_count = 42U;
    assert(isurus_wa_verify_assertion(&req, NULL) == ISURUS_WA_ERR_SIGN_COUNT_ROLLBACK);

    /* Tampered signature must be rejected */
    req.stored_sign_count = 41U;
    sig[0] ^= 0x01U;
    assert(isurus_wa_verify_assertion(&req, NULL) == ISURUS_WA_ERR_SIG_INVALID);

    isurus_wa_wipe(sk_seed, sizeof(sk_seed));
    printf("[PASS] Stage 2: WebAuthn/FIDO2 Ed25519 passkey verified (signCount=%u, rollback & tamper rejected)\n",
           parsed_auth.sign_count);
}

/* ---- Stage 3: Distributed Lock & Monotonic Fencing-Token Guard ---- */

static void test_stage3_dlock_fencing(void) {
    isurus_dlock_mgr_t mgr;
    isurus_dlock_config_t cfg = isurus_dlock_default_config();
    cfg.max_keys = 16U;
    assert(isurus_dlock_mgr_init(&mgr, &cfg) == ISURUS_DLOCK_OK);

    const char *key = "order:acme:9001";
    isurus_dlock_lease_t lease_a, lease_b;
    uint64_t storage_fence = 0ULL;

    /* Node A acquires lock at t=1000ms with TTL=5000ms -> fence token 1 */
    assert(isurus_dlock_try_acquire(&mgr, key, "node-a", 5000, 1000, &lease_a) == ISURUS_DLOCK_OK);
    assert(lease_a.fencing_token == 1ULL);
    assert(isurus_fencing_guard_apply(&storage_fence, lease_a.fencing_token) == ISURUS_DLOCK_OK);
    assert(storage_fence == 1ULL);

    /* Node B contends before expiry -> HELD */
    assert(isurus_dlock_try_acquire(&mgr, key, "node-b", 5000, 3000, &lease_b) == ISURUS_DLOCK_HELD);

    /* Node A renews at t=4000ms */
    assert(isurus_dlock_renew(&mgr, key, "node-a", lease_a.fencing_token, 5000, 4000) == ISURUS_DLOCK_OK);

    /* Node A GC-pauses past t=9000ms; Node B takes over -> strictly higher token 2 */
    assert(isurus_dlock_try_acquire(&mgr, key, "node-b", 5000, 9500, &lease_b) == ISURUS_DLOCK_OK);
    assert(lease_b.fencing_token == 2ULL);
    assert(lease_b.fencing_token > lease_a.fencing_token);
    assert(isurus_fencing_guard_apply(&storage_fence, lease_b.fencing_token) == ISURUS_DLOCK_OK);
    assert(storage_fence == 2ULL);

    /* Stale Node A write with token 1 must be rejected by storage fence AND lock manager */
    assert(isurus_fencing_guard_apply(&storage_fence, lease_a.fencing_token) == ISURUS_DLOCK_STALE_TOKEN);
    assert(isurus_dlock_release(&mgr, key, "node-a", lease_a.fencing_token, 9600) == ISURUS_DLOCK_STALE_TOKEN);

    /* Current owner Node B releases cleanly */
    assert(isurus_dlock_release(&mgr, key, "node-b", lease_b.fencing_token, 9700) == ISURUS_DLOCK_OK);

    isurus_dlock_stats_t stats;
    assert(isurus_dlock_get_stats(&mgr, 9800, &stats) == ISURUS_DLOCK_OK);
    assert(stats.acquires == 2ULL && stats.takeovers == 1ULL && stats.contentions == 1ULL);
    assert(stats.releases == 1ULL && stats.release_rejected == 1ULL);

    isurus_dlock_mgr_destroy(&mgr);
    printf("[PASS] Stage 3: Distributed lock + fencing tokens (t1=%llu < t2=%llu, stale fence rejected)\n",
           (unsigned long long)lease_a.fencing_token, (unsigned long long)lease_b.fencing_token);
}

/* ---- Stage 4: Multi-Step Saga Orchestrator + Transactional Outbox ---- */

typedef struct {
    int reserved_inv;
    int charged_card;
    int fail_dispatch;
    int trace_len;
    char trace[16][32];
} order_saga_ctx_t;

static void saga_log(order_saga_ctx_t *c, const char *s) {
    assert(c->trace_len < 16);
    strncpy(c->trace[c->trace_len], s, 31U);
    c->trace[c->trace_len][31U] = '\0';
    c->trace_len++;
}

static int step_reserve(void *ctx) {
    order_saga_ctx_t *c = (order_saga_ctx_t *)ctx;
    c->reserved_inv = 1;
    saga_log(c, "reserve");
    return 0;
}

static int comp_reserve(void *ctx) {
    order_saga_ctx_t *c = (order_saga_ctx_t *)ctx;
    c->reserved_inv = 0;
    saga_log(c, "unreserve");
    return 0;
}

static int step_charge(void *ctx) {
    order_saga_ctx_t *c = (order_saga_ctx_t *)ctx;
    c->charged_card = 1;
    saga_log(c, "charge");
    return 0;
}

static int comp_charge(void *ctx) {
    order_saga_ctx_t *c = (order_saga_ctx_t *)ctx;
    c->charged_card = 0;
    saga_log(c, "refund");
    return 0;
}

static int step_dispatch(void *ctx) {
    order_saga_ctx_t *c = (order_saga_ctx_t *)ctx;
    if (c->fail_dispatch) {
        saga_log(c, "dispatch_fail");
        return -1;
    }
    saga_log(c, "dispatch");
    return 0;
}

typedef struct {
    int published_count;
    char last_topic[64];
} outbox_sink_t;

static int outbox_sink_publish(void *ctx, const isurus_outbox_claim_t *claim,
                               char *err_buf, size_t err_buf_len) {
    outbox_sink_t *sink = (outbox_sink_t *)ctx;
    (void)err_buf;
    (void)err_buf_len;
    sink->published_count++;
    strncpy(sink->last_topic, claim->topic, sizeof(sink->last_topic) - 1U);
    sink->last_topic[sizeof(sink->last_topic) - 1U] = '\0';
    return 0;
}

static void test_stage4_saga_outbox(void) {
    isurus_saga_t saga;
    isurus_saga_init(&saga);
    assert(isurus_saga_add_step(&saga, "reserve", step_reserve, comp_reserve) == ISURUS_SAGA_OK);
    assert(isurus_saga_add_step(&saga, "charge", step_charge, comp_charge) == ISURUS_SAGA_OK);
    assert(isurus_saga_add_step(&saga, "dispatch", step_dispatch, NULL) == ISURUS_SAGA_OK);

    /* Attempt 1: dispatch fails -> reverse compensation (refund -> unreserve) */
    order_saga_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fail_dispatch = 1;
    assert(isurus_saga_execute(&saga, &ctx) == ISURUS_SAGA_OUTCOME_ROLLED_BACK);
    assert(ctx.reserved_inv == 0 && ctx.charged_card == 0);
    assert(ctx.trace_len == 5);
    assert(strcmp(ctx.trace[3], "refund") == 0);
    assert(strcmp(ctx.trace[4], "unreserve") == 0);

    /* Attempt 2: retry succeeds */
    isurus_saga_reset(&saga);
    memset(&ctx, 0, sizeof(ctx));
    ctx.fail_dispatch = 0;
    assert(isurus_saga_execute(&saga, &ctx) == ISURUS_SAGA_OUTCOME_SUCCEEDED);
    assert(ctx.reserved_inv == 1 && ctx.charged_card == 1);

    /* Append domain event to transactional Outbox with idempotency dedup */
    isurus_outbox_t ob;
    isurus_outbox_config_t ob_cfg = isurus_outbox_default_config(8U);
    assert(isurus_outbox_init(&ob, &ob_cfg) == ISURUS_OUTBOX_OK);

    const char *ev_payload = "{\"order_id\":\"9001\",\"status\":\"dispatched\"}";
    uint64_t ev_id = 0ULL;
    assert(isurus_outbox_append_event(&ob, "idem-order-9001", "orders.dispatched",
                                      ev_payload, strlen(ev_payload), 10000, &ev_id)
           == ISURUS_OUTBOX_OK);
    /* Duplicate idempotency key must return DUP and same ev_id */
    uint64_t dup_id = 0ULL;
    assert(isurus_outbox_append_event(&ob, "idem-order-9001", "orders.dispatched",
                                      ev_payload, strlen(ev_payload), 10001, &dup_id)
           == ISURUS_OUTBOX_ERR_DUP);
    assert(dup_id == ev_id);

    outbox_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    assert(isurus_outbox_relay_step(&ob, 10010, 5000, outbox_sink_publish, &sink, 4U) == 1U);
    assert(sink.published_count == 1);
    assert(strcmp(sink.last_topic, "orders.dispatched") == 0);
    assert(isurus_outbox_count_by_state(&ob, ISURUS_OUTBOX_STATE_PUBLISHED) == 1U);

    isurus_outbox_destroy(&ob);
    printf("[PASS] Stage 4: Saga rollback+commit & Outbox dedup+relay (published=%d)\n",
           sink.published_count);
}

/* ---- Stage 5: MQTT 5.0 PUBLISH + Wildcard Match & AMQP 0-9-1 Basic.Publish ---- */

static void test_stage5_mqtt_amqp(void) {
    /* MQTT 5.0 PUBLISH encode/decode */
    const char *topic = "iot/region-ap/sensor-42/temp";
    const char *mqtt_payload = "{\"c\":24.5,\"ok\":true}";
    isurus_mqtt_publish pub;
    memset(&pub, 0, sizeof(pub));
    pub.protocol_level = ISURUS_MQTT_PROTO_50;
    pub.qos = 1U;
    pub.retain = 1U;
    pub.topic = topic;
    pub.topic_len = strlen(topic);
    pub.packet_id = 77U;
    pub.payload = (const uint8_t *)mqtt_payload;
    pub.payload_len = strlen(mqtt_payload);

    uint8_t mqtt_wire[256];
    size_t mqtt_len = 0U;
    assert(isurus_mqtt_encode_publish(&pub, mqtt_wire, sizeof(mqtt_wire), &mqtt_len) == ISURUS_MQTT_OK);

    isurus_mqtt_publish mqtt_dec;
    size_t mqtt_consumed = 0U;
    assert(isurus_mqtt_decode_publish(mqtt_wire, mqtt_len, ISURUS_MQTT_PROTO_50,
                                      &mqtt_dec, &mqtt_consumed) == ISURUS_MQTT_OK);
    assert(mqtt_consumed == mqtt_len);
    assert(mqtt_dec.qos == 1U && mqtt_dec.retain == 1U && mqtt_dec.packet_id == 77U);
    assert(mqtt_dec.topic_len == strlen(topic) && memcmp(mqtt_dec.topic, topic, mqtt_dec.topic_len) == 0);
    assert(mqtt_dec.payload_len == strlen(mqtt_payload) &&
           memcmp(mqtt_dec.payload, mqtt_payload, mqtt_dec.payload_len) == 0);

    /* Wildcard matching */
    assert(isurus_mqtt_topic_matches_cstr("iot/+/sensor-42/#", topic) == 1);
    assert(isurus_mqtt_topic_matches_cstr("iot/region-eu/#", topic) == 0);
    assert(isurus_mqtt_topic_matches_cstr("#", "$SYS/broker/load") == 0);

    /* AMQP 0-9-1 Basic.Publish + Content Header + Content Body */
    uint8_t amqp_buf[512];
    isurus_amqp_writer_t w;
    isurus_amqp_writer_init(&w, amqp_buf, sizeof(amqp_buf));

    assert(isurus_amqp_write_protocol_header(&w) == ISURUS_AMQP_OK);

    isurus_amqp_basic_publish_t bp;
    bp.ticket = 0U;
    bp.exchange = isurus_amqp_str_from_cstr("orders.events");
    bp.routing_key = isurus_amqp_str_from_cstr("order.dispatched");
    bp.mandatory = true;
    bp.immediate = false;
    assert(isurus_amqp_encode_basic_publish(&w, 1U, &bp) == ISURUS_AMQP_OK);

    isurus_amqp_content_header_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.body_size = strlen(mqtt_payload);
    ch.has_content_type = true;
    ch.content_type = isurus_amqp_str_from_cstr("application/json");
    ch.has_delivery_mode = true;
    ch.delivery_mode = 2U; /* persistent */
    ch.has_message_id = true;
    ch.message_id = isurus_amqp_str_from_cstr("msg-9001");
    assert(isurus_amqp_encode_content_header_frame(&w, 1U, &ch) == ISURUS_AMQP_OK);

    assert(isurus_amqp_write_content_body_frame(&w, 1U, (const uint8_t *)mqtt_payload,
                                                (uint32_t)strlen(mqtt_payload),
                                                ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ)
           == ISURUS_AMQP_OK);

    isurus_amqp_reader_t r;
    isurus_amqp_reader_init(&r, amqp_buf, w.pos);
    assert(isurus_amqp_read_protocol_header(&r) == ISURUS_AMQP_OK);

    isurus_amqp_frame_t frame;
    assert(isurus_amqp_read_frame(&r, &frame, ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ)
           == ISURUS_AMQP_OK);
    assert(frame.type == ISURUS_AMQP_FRAME_METHOD && frame.channel == 1U);

    isurus_amqp_basic_publish_t bp_dec;
    assert(isurus_amqp_decode_basic_publish(frame.payload, (size_t)frame.size, &bp_dec) == ISURUS_AMQP_OK);
    assert(bp_dec.mandatory && !bp_dec.immediate);
    assert(bp_dec.exchange.len == 13U && memcmp(bp_dec.exchange.data, "orders.events", 13U) == 0);
    assert(bp_dec.routing_key.len == 16U && memcmp(bp_dec.routing_key.data, "order.dispatched", 16U) == 0);

    assert(isurus_amqp_read_frame(&r, &frame, ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ)
           == ISURUS_AMQP_OK);
    assert(frame.type == ISURUS_AMQP_FRAME_HEADER);
    isurus_amqp_content_header_t ch_dec;
    assert(isurus_amqp_decode_content_header(frame.payload, (size_t)frame.size, &ch_dec) == ISURUS_AMQP_OK);
    assert(ch_dec.has_delivery_mode && ch_dec.delivery_mode == 2U);

    assert(isurus_amqp_read_frame(&r, &frame, ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ)
           == ISURUS_AMQP_OK);
    assert(frame.type == ISURUS_AMQP_FRAME_BODY);
    assert((size_t)frame.size == strlen(mqtt_payload) &&
           memcmp(frame.payload, mqtt_payload, (size_t)frame.size) == 0);

    printf("[PASS] Stage 5: MQTT 5.0 PUBLISH (%zuB) + wildcard & AMQP 0-9-1 Basic.Publish (%zuB)\n",
           mqtt_len, w.pos);
}

/* ---- Stage 6: CRDTs + HLC, Sketches & Okapi BM25 Search ---- */

static void test_stage6_crdt_sketches_bm25(void) {
    /* HLC causal ordering */
    isurus_hlc_t c0, c1;
    assert(isurus_hlc_init(&c0, 1000ULL, 0U) == ISURUS_CRDT_OK);
    assert(isurus_hlc_init(&c1, 950ULL, 1U) == ISURUS_CRDT_OK);
    assert(isurus_hlc_tick(&c0, 1000ULL) == ISURUS_CRDT_OK);
    assert(isurus_hlc_receive(&c1, &c0, 960ULL) == ISURUS_CRDT_OK);
    assert(isurus_hlc_compare(&c1, &c0) > 0);

    /* G-Counter & PN-Counter merge (commutative + idempotent) */
    isurus_gcounter_t gc0, gc1;
    assert(isurus_gcounter_init(&gc0) == ISURUS_CRDT_OK);
    assert(isurus_gcounter_init(&gc1) == ISURUS_CRDT_OK);
    assert(isurus_gcounter_inc(&gc0, 0U, 5ULL) == ISURUS_CRDT_OK);
    assert(isurus_gcounter_inc(&gc1, 1U, 7ULL) == ISURUS_CRDT_OK);
    assert(isurus_gcounter_merge(&gc0, &gc1) == ISURUS_CRDT_OK);
    assert(isurus_gcounter_value(&gc0) == 12ULL);

    isurus_pncounter_t pn0, pn1;
    assert(isurus_pncounter_init(&pn0) == ISURUS_CRDT_OK);
    assert(isurus_pncounter_init(&pn1) == ISURUS_CRDT_OK);
    assert(isurus_pncounter_inc(&pn0, 0U, 10ULL) == ISURUS_CRDT_OK);
    assert(isurus_pncounter_dec(&pn1, 1U, 3ULL) == ISURUS_CRDT_OK);
    assert(isurus_pncounter_merge(&pn0, &pn1) == ISURUS_CRDT_OK);
    assert(isurus_pncounter_value(&pn0) == 7);

    /* LWW-Register merge picks later HLC */
    isurus_lww_reg_t reg0, reg1;
    assert(isurus_lww_init(&reg0) == ISURUS_CRDT_OK);
    assert(isurus_lww_init(&reg1) == ISURUS_CRDT_OK);
    assert(isurus_lww_set(&reg0, (const uint8_t *)"v1", 2U, &c0) == ISURUS_CRDT_OK);
    assert(isurus_lww_set(&reg1, (const uint8_t *)"v2", 2U, &c1) == ISURUS_CRDT_OK);
    assert(isurus_lww_merge(&reg0, &reg1) == ISURUS_CRDT_OK);
    uint8_t rbuf[16];
    uint32_t rlen = 0U;
    assert(isurus_lww_get(&reg0, rbuf, sizeof(rbuf), &rlen) == ISURUS_CRDT_OK);
    assert(rlen == 2U && memcmp(rbuf, "v2", 2U) == 0);

    /* OR-Set concurrent add/remove merge (add-wins) */
    isurus_orset_t s0, s1;
    assert(isurus_orset_init(&s0) == ISURUS_CRDT_OK);
    assert(isurus_orset_init(&s1) == ISURUS_CRDT_OK);
    assert(isurus_orset_add(&s0, 0U, (const uint8_t *)"node-a", 6U, NULL) == ISURUS_CRDT_OK);
    assert(isurus_orset_merge(&s1, &s0) == ISURUS_CRDT_OK);
    assert(isurus_orset_remove(&s0, (const uint8_t *)"node-a", 6U) == ISURUS_CRDT_OK);
    assert(isurus_orset_add(&s1, 1U, (const uint8_t *)"node-a", 6U, NULL) == ISURUS_CRDT_OK);
    assert(isurus_orset_merge(&s0, &s1) == ISURUS_CRDT_OK);
    assert(isurus_orset_contains(&s0, (const uint8_t *)"node-a", 6U));

    /* Sketches: Bloom Filter, HyperLogLog, Reservoir Latency Quantiles */
    isurus_bloom_t bf;
    assert(isurus_bloom_init(&bf, 1024U, 4U) == ISURUS_SKETCH_OK);
    isurus_hll_t hll;
    isurus_hll_init(&hll);
    isurus_quantiles_t qs;
    assert(isurus_quantiles_init(&qs, 64U) == ISURUS_SKETCH_OK);

    for (int i = 0; i < 100; i++) {
        char ev[32];
        snprintf(ev, sizeof(ev), "evt-%d", i);
        assert(isurus_bloom_add_str(&bf, ev) == ISURUS_SKETCH_OK);
        assert(isurus_hll_add_str(&hll, ev) == ISURUS_SKETCH_OK);
        assert(isurus_quantiles_record(&qs, (double)(i + 1) * 0.5) == ISURUS_SKETCH_OK);
    }
    assert(isurus_bloom_might_contain_str(&bf, "evt-42") == 1);
    double hll_est = isurus_hll_count(&hll);
    assert(hll_est > 70.0 && hll_est < 130.0);

    isurus_quantile_summary_t qsum;
    assert(isurus_quantiles_snapshot(&qs, &qsum) == ISURUS_SKETCH_OK);
    assert(qsum.total_count == 100ULL);
    assert(qsum.p50 > 20.0 && qsum.p99 > qsum.p50);

    isurus_bloom_destroy(&bf);
    isurus_quantiles_destroy(&qs);

    /* Okapi BM25 Full-Text Ranking (no -lm) */
    isurus_bm25_index_t idx;
    assert(isurus_bm25_init(&idx) == ISURUS_BM25_OK);
    assert(isurus_bm25_add_doc(&idx, 1ULL, "QUIC HTTP3 distributed consensus protocol") == ISURUS_BM25_OK);
    assert(isurus_bm25_add_doc(&idx, 2ULL, "MQTT IoT sensor telemetry broker") == ISURUS_BM25_OK);
    assert(isurus_bm25_add_doc(&idx, 3ULL, "Distributed lock fencing token consensus lease consensus") == ISURUS_BM25_OK);

    isurus_bm25_result_t hits[4];
    int n_hits = isurus_bm25_search(&idx, "distributed consensus", ISURUS_BM25_MODE_AND, hits, 4U);
    assert(n_hits == 2);
    assert(hits[0].doc_id == 3ULL); /* Higher TF for "consensus" */
    assert(hits[1].doc_id == 1ULL);
    assert(hits[0].score > hits[1].score);

    isurus_bm25_free(&idx);
    printf("[PASS] Stage 6: CRDTs+HLC (gc=%llu, pn=%lld), Sketches (HLL=%.1f, p99=%.1fms) & BM25 (top=%llu)\n",
           (unsigned long long)isurus_gcounter_value(&gc0),
           (long long)isurus_pncounter_value(&pn0),
           hll_est, qsum.p99, (unsigned long long)hits[0].doc_id);
}

int main(void) {
    printf("=== Wave 6 Distributed Systems E2E Test (Wave 7 #70) ===\n");
    test_stage1_quic_h3_qpack();
    test_stage2_webauthn_ed25519();
    test_stage3_dlock_fencing();
    test_stage4_saga_outbox();
    test_stage5_mqtt_amqp();
    test_stage6_crdt_sketches_bm25();
    printf("=== ALL 6 DISTRIBUTED SYSTEMS STAGES PASSED (9/9 Wave 6 headers) ===\n");
    return 0;
}
