/*
 * Enterprise Distributed Mesh E2E Test (benthica/isurus Wave 6 #60).
 *
 * Exercises a realistic multi-service enterprise backend flow in a single
 * strict ISO C99 binary across all 10 Wave 5 runtime headers:
 *   1. isurus_raft_core.h    - 3-node Raft leader election & cluster config commit
 *   2. isurus_dns_wire.h     - DNS SRV query/response codec, priority sort & TTL cache
 *   3. isurus_oauth2_oidc.h  - OAuth2 PKCE S256, TOTP MFA (replay guard) & CSRF token
 *   4. isurus_rbac_abac.h    - Multi-tenant RBAC/ABAC allow vs cross-tenant deny
 *   5. isurus_pg_wire.h      - PostgreSQL v3 simple query framing & verification
 *   6. isurus_mysql_wire.h   - MySQL v10 COM_QUERY framing & verification
 *   7. isurus_nats_wire.h    - NATS HPUB encode & HMSG parse with headers/payload
 *   8. isurus_kafka_wire.h   - Kafka RecordBatch v2 build/parse & CRC32C tamper check
 *   9. isurus_webhook_sec.h  - Stripe-style webhook sign/verify + SSRF 169.254.169.254 block
 *  10. isurus_smtp_mime.h    - Dot-stuffed RFC 5322/MIME notification email & round-trip
 *
 * Compile & run:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime tests/test_enterprise_mesh_e2e.c -o /tmp/test_enterprise_mesh_e2e \
 *      && /tmp/test_enterprise_mesh_e2e && rm -f /tmp/test_enterprise_mesh_e2e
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

#include "isurus_raft_core.h"
#include "isurus_dns_wire.h"
#include "isurus_oauth2_oidc.h"
#include "isurus_rbac_abac.h"
#include "isurus_pg_wire.h"
#include "isurus_mysql_wire.h"
#include "isurus_nats_wire.h"
#include "isurus_kafka_wire.h"
#include "isurus_webhook_sec.h"
#include "isurus_smtp_mime.h"

/* ---- Helpers ---- */

static void put_u16_be(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)((v >> 8) & 0xFFu);
    dst[1] = (uint8_t)(v & 0xFFu);
}

static void put_u32_be(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFu);
    dst[1] = (uint8_t)((v >> 16) & 0xFFu);
    dst[2] = (uint8_t)((v >> 8) & 0xFFu);
    dst[3] = (uint8_t)(v & 0xFFu);
}

static int raft_pump_all(isurus_raft_node_t *nodes, uint32_t count) {
    int delivered = 0;
    int guard = 0;
    while (guard++ < 256) {
        int any = 0;
        for (uint32_t i = 0; i < count; i++) {
            isurus_raft_msg_t msg;
            while (isurus_raft_outbox_pop(&nodes[i], &msg) == ISURUS_RAFT_OK) {
                assert(msg.to_id < count);
                isurus_raft_status_t st = isurus_raft_step(&nodes[msg.to_id], &msg);
                assert(st == ISURUS_RAFT_OK);
                delivered++;
                any = 1;
            }
        }
        if (!any) {
            break;
        }
    }
    return delivered;
}

/* ---- Stage 1: 3-Node Raft Election & Cluster Config Commit ---- */

static void test_stage1_raft_cluster(void) {
    isurus_raft_node_t *nodes = (isurus_raft_node_t *)calloc(3u, sizeof(isurus_raft_node_t));
    assert(nodes != NULL);

    for (uint32_t i = 0; i < 3u; i++) {
        isurus_raft_config_t cfg;
        cfg.node_id = i;
        cfg.cluster_size = 3u;
        cfg.election_timeout_ticks = 5u + i * 3u;
        cfg.heartbeat_interval_ticks = 2u;
        assert(isurus_raft_init(&nodes[i], &cfg) == ISURUS_RAFT_OK);
    }

    assert(isurus_raft_start_election(&nodes[0]) == ISURUS_RAFT_OK);
    int msgs = raft_pump_all(nodes, 3u);
    assert(msgs >= 4);
    assert(nodes[0].role == ISURUS_RAFT_LEADER);
    assert(nodes[1].role == ISURUS_RAFT_FOLLOWER);
    assert(nodes[2].role == ISURUS_RAFT_FOLLOWER);

    /* Non-leader propose must be rejected */
    const char *cfg_cmd = "mesh.cfg:tenant=acme;pg=pg-0.mesh.internal:5432;mysql=3306;nats=4222;kafka=9092";
    uint64_t dummy_idx = 0;
    assert(isurus_raft_propose(&nodes[1], (const uint8_t *)cfg_cmd, (uint32_t)strlen(cfg_cmd), &dummy_idx)
           == ISURUS_RAFT_ERR_NOT_LEADER);

    /* Leader proposes cluster configuration entry */
    uint64_t committed_idx = 0;
    assert(isurus_raft_propose(&nodes[0], (const uint8_t *)cfg_cmd, (uint32_t)strlen(cfg_cmd), &committed_idx)
           == ISURUS_RAFT_OK);
    assert(committed_idx == 1u);
    raft_pump_all(nodes, 3u);

    /* Trigger one heartbeat round so followers receive updated leader_commit */
    for (uint32_t t = 0; t < 2u; t++) {
        assert(isurus_raft_tick(&nodes[0]) == ISURUS_RAFT_OK);
    }
    raft_pump_all(nodes, 3u);

    for (uint32_t i = 0; i < 3u; i++) {
        isurus_raft_entry_t applied;
        assert(nodes[i].commit_index >= committed_idx);
        assert(isurus_raft_next_applied(&nodes[i], &applied));
        assert(applied.index == committed_idx);
        assert(applied.cmd_len == (uint32_t)strlen(cfg_cmd));
        assert(memcmp(applied.cmd_data, cfg_cmd, applied.cmd_len) == 0);
    }

    free(nodes);
    printf("[PASS] Stage 1: Raft 3-node leader election & cluster config commit (msgs=%d)\n", msgs);
}

/* ---- Stage 2: DNS SRV Service Discovery & Cache ---- */

static void test_stage2_dns_srv_cache(void) {
    const char *svc_name = "_pg._tcp.mesh.internal";
    uint8_t qbuf[256];
    size_t qlen = 0;
    assert(isurus_dns_encode_query(0xBEEFu, svc_name, ISURUS_DNS_TYPE_SRV, ISURUS_DNS_CLASS_IN,
                                   true, qbuf, sizeof(qbuf), &qlen) == ISURUS_DNS_OK);
    assert(qlen > ISURUS_DNS_HEADER_SIZE);

    /* Build DNS SRV response with 2 unsorted SRV records (priority 10 then priority 5) */
    uint8_t rbuf[512];
    size_t pos = ISURUS_DNS_HEADER_SIZE;
    isurus_dns_header_t rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    rhdr.id = 0xBEEFu;
    rhdr.flags = (uint16_t)(ISURUS_DNS_FLAG_QR | ISURUS_DNS_FLAG_AA | ISURUS_DNS_FLAG_RD | ISURUS_DNS_FLAG_RA);
    rhdr.qdcount = 1u;
    rhdr.ancount = 2u;
    assert(isurus_dns_encode_header(&rhdr, rbuf, sizeof(rbuf)) == ISURUS_DNS_OK);

    /* Question section */
    size_t nlen = 0;
    assert(isurus_dns_encode_name(svc_name, rbuf + pos, sizeof(rbuf) - pos, &nlen) == ISURUS_DNS_OK);
    pos += nlen;
    put_u16_be(rbuf + pos, ISURUS_DNS_TYPE_SRV); pos += 2u;
    put_u16_be(rbuf + pos, ISURUS_DNS_CLASS_IN); pos += 2u;

    /* Answer 1: pg-1.mesh.internal (prio 10, weight 20, port 5432, ttl 60) */
    const char *targets[2] = { "pg-1.mesh.internal", "pg-0.mesh.internal" };
    const uint16_t prios[2] = { 10u, 5u };
    const uint16_t weights[2] = { 20u, 10u };
    for (int i = 0; i < 2; i++) {
        size_t tlen = 0;
        uint8_t tenc[128];
        assert(isurus_dns_encode_name(svc_name, rbuf + pos, sizeof(rbuf) - pos, &nlen) == ISURUS_DNS_OK);
        pos += nlen;
        put_u16_be(rbuf + pos, ISURUS_DNS_TYPE_SRV); pos += 2u;
        put_u16_be(rbuf + pos, ISURUS_DNS_CLASS_IN); pos += 2u;
        put_u32_be(rbuf + pos, 60u); pos += 4u;
        assert(isurus_dns_encode_name(targets[i], tenc, sizeof(tenc), &tlen) == ISURUS_DNS_OK);
        put_u16_be(rbuf + pos, (uint16_t)(6u + tlen)); pos += 2u;
        put_u16_be(rbuf + pos, prios[i]); pos += 2u;
        put_u16_be(rbuf + pos, weights[i]); pos += 2u;
        put_u16_be(rbuf + pos, 5432u); pos += 2u;
        memcpy(rbuf + pos, tenc, tlen);
        pos += tlen;
    }

    isurus_dns_response_t resp;
    assert(isurus_dns_parse_response(rbuf, pos, &resp) == ISURUS_DNS_OK);
    assert(resp.header.id == 0xBEEFu);
    assert(resp.rcode == ISURUS_DNS_RCODE_NOERROR);
    assert(resp.answer_count == 2u);

    isurus_dns_sort_srv_records(resp.answers, resp.answer_count);
    assert(resp.answers[0].srv.priority == 5u);
    assert(strcmp(resp.answers[0].srv.target, "pg-0.mesh.internal") == 0);
    assert(resp.answers[0].srv.port == 5432u);

    isurus_dns_cache_t *cache = (isurus_dns_cache_t *)malloc(sizeof(isurus_dns_cache_t));
    assert(cache != NULL);
    isurus_dns_cache_init(cache);
    uint64_t now = 1735200000ULL;
    assert(isurus_dns_cache_put(cache, svc_name, ISURUS_DNS_TYPE_SRV, ISURUS_DNS_CLASS_IN,
                                resp.answers, resp.answer_count, resp.min_ttl, now) == ISURUS_DNS_OK);

    isurus_dns_cache_entry_t hit;
    assert(isurus_dns_cache_get(cache, svc_name, ISURUS_DNS_TYPE_SRV, ISURUS_DNS_CLASS_IN, now + 30u, &hit));
    assert(hit.record_count == 2u);
    assert(strcmp(hit.records[0].srv.target, "pg-0.mesh.internal") == 0);
    assert(!isurus_dns_cache_get(cache, svc_name, ISURUS_DNS_TYPE_SRV, ISURUS_DNS_CLASS_IN, now + 61u, &hit));

    free(cache);
    printf("[PASS] Stage 2: DNS SRV discovery encode/decode, sort & TTL cache\n");
}

/* ---- Stage 3: OAuth2 PKCE S256 + TOTP MFA + CSRF ---- */

static void test_stage3_oauth2_mfa_csrf(void) {
    /* PKCE S256 */
    const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const char *wrong_ver = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXX";
    char challenge[ISURUS_OAUTH_PKCE_CHALLENGE_LEN + 1u];
    assert(isurus_oauth_pkce_s256_challenge(verifier, strlen(verifier),
                                            challenge, sizeof(challenge)) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_pkce_verify_s256(verifier, strlen(verifier),
                                         challenge, strlen(challenge)) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_pkce_verify_s256(wrong_ver, strlen(wrong_ver),
                                         challenge, strlen(challenge)) == ISURUS_OAUTH_ERR_SIG_MISMATCH);

    /* TOTP MFA + replay prevention */
    const uint8_t totp_secret[] = "12345678901234567890";
    const uint64_t now_ts = 1735200000ULL;
    char totp_code[8];
    assert(isurus_oauth_totp(ISURUS_OAUTH_HASH_SHA1, totp_secret, sizeof(totp_secret) - 1u,
                             now_ts, 30u, 6u, totp_code, sizeof(totp_code)) == ISURUS_OAUTH_OK);
    int64_t last_step = -1;
    assert(isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1, totp_secret, sizeof(totp_secret) - 1u,
                                    totp_code, 6u, now_ts, 30u, 6u, 1, &last_step) == ISURUS_OAUTH_OK);
    assert(last_step == (int64_t)(now_ts / 30u));
    /* Replay in the same step must be denied */
    assert(isurus_oauth_totp_verify(ISURUS_OAUTH_HASH_SHA1, totp_secret, sizeof(totp_secret) - 1u,
                                    totp_code, 6u, now_ts, 30u, 6u, 1, &last_step)
           == ISURUS_OAUTH_ERR_REPLAY_DETECTED);

    /* CSRF sign & verify */
    const uint8_t csrf_key[] = "enterprise-mesh-csrf-secret-key-0123";
    const uint8_t nonce[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const char *sess_id = "sess_acme_9942";
    char csrf_tok[256];
    size_t csrf_len = 0;
    assert(isurus_oauth_csrf_sign(csrf_key, sizeof(csrf_key) - 1u,
                                  sess_id, strlen(sess_id),
                                  now_ts + 300u, nonce, sizeof(nonce),
                                  csrf_tok, sizeof(csrf_tok), &csrf_len) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_csrf_verify(csrf_key, sizeof(csrf_key) - 1u,
                                    sess_id, strlen(sess_id),
                                    csrf_tok, csrf_len, now_ts + 10u) == ISURUS_OAUTH_OK);
    assert(isurus_oauth_csrf_verify(csrf_key, sizeof(csrf_key) - 1u,
                                    "sess_other_0001", strlen("sess_other_0001"),
                                    csrf_tok, csrf_len, now_ts + 10u) == ISURUS_OAUTH_ERR_SIG_MISMATCH);
    assert(isurus_oauth_csrf_verify(csrf_key, sizeof(csrf_key) - 1u,
                                    sess_id, strlen(sess_id),
                                    csrf_tok, csrf_len, now_ts + 301u) == ISURUS_OAUTH_ERR_TOKEN_EXPIRED);

    printf("[PASS] Stage 3: OAuth2 PKCE S256, TOTP MFA (replay-guarded) & CSRF\n");
}

/* ---- Stage 4: Multi-Tenant RBAC/ABAC ---- */

static void test_stage4_rbac_abac(void) {
    isurus_authz_store_t *store = (isurus_authz_store_t *)calloc(1u, sizeof(isurus_authz_store_t));
    assert(store != NULL);
    isurus_authz_store_init(store);

    assert(isurus_authz_add_role(store, "acme", "viewer") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_add_role(store, "acme", "operator") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_role_inherits(store, "acme", "operator", "viewer") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "acme", "viewer", "orders/*:read",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);

    size_t rule_idx = 0;
    assert(isurus_authz_add_abac_rule(store, "abac_mfa_prod_write", "acme",
                                      ISURUS_AUTHZ_EFFECT_ALLOW, "orders/*", "write",
                                      &rule_idx) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, rule_idx, ISURUS_ATTR_SRC_SUBJECT,
                                      ISURUS_ABAC_OP_EQ, "mfa", "true") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, rule_idx, ISURUS_ATTR_SRC_RESOURCE,
                                      ISURUS_ABAC_OP_EQ, "env", "prod") == ISURUS_AUTHZ_OK);

    isurus_authz_subject_t acme_op;
    isurus_authz_subject_init(&acme_op, "acme", "alice", false);
    assert(isurus_authz_subject_add_role(&acme_op, "operator") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_subject_set_attr(&acme_op, "mfa", "true") == ISURUS_AUTHZ_OK);

    isurus_authz_resource_t acme_order;
    isurus_authz_resource_init(&acme_order, "acme", "orders/1042", "alice");
    assert(isurus_authz_resource_set_attr(&acme_order, "env", "prod") == ISURUS_AUTHZ_OK);

    isurus_authz_env_t env;
    isurus_authz_env_init(&env);

    /* Same-tenant inherited RBAC allow */
    isurus_authz_decision_t d1 = isurus_authz_evaluate(store, &acme_op, &acme_order, "read", &env);
    assert(d1.allowed && d1.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);

    /* Same-tenant ABAC allow (MFA + prod) */
    isurus_authz_decision_t d2 = isurus_authz_evaluate(store, &acme_op, &acme_order, "write", &env);
    assert(d2.allowed && d2.reason_code == ISURUS_AUTHZ_ALLOW_ABAC);

    /* Cross-tenant deny */
    isurus_authz_subject_t evil_user;
    isurus_authz_subject_init(&evil_user, "evil-corp", "mallory", false);
    assert(isurus_authz_subject_add_role(&evil_user, "operator") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_subject_set_attr(&evil_user, "mfa", "true") == ISURUS_AUTHZ_OK);

    isurus_authz_decision_t d3 = isurus_authz_evaluate(store, &evil_user, &acme_order, "read", &env);
    assert(!d3.allowed && d3.reason_code == ISURUS_AUTHZ_DENY_TENANT_MISMATCH);

    free(store);
    printf("[PASS] Stage 4: Multi-tenant RBAC/ABAC allow vs cross-tenant deny\n");
}

/* ---- Stage 5: PostgreSQL v3 & MySQL v10 Query Framing ---- */

static void test_stage5_sql_wire_framing(void) {
    /* PostgreSQL v3 simple query */
    const char *pg_sql = "SELECT id, total FROM orders WHERE tenant_id = 'acme' LIMIT 10;";
    uint8_t pg_buf[256];
    size_t pg_len = 0;
    assert(isurus_pg_encode_query(pg_buf, sizeof(pg_buf), &pg_len, pg_sql) == ISURUS_PG_OK);
    isurus_pg_frame_t pg_frame;
    assert(isurus_pg_parse_frame(pg_buf, pg_len, ISURUS_PG_DEFAULT_MAX_MSG_SIZE, &pg_frame) == ISURUS_PG_OK);
    assert(pg_frame.type == ISURUS_PG_FE_QUERY);
    assert(pg_frame.total_len == pg_len);
    assert(pg_frame.payload_len == strlen(pg_sql) + 1u);
    assert(strcmp((const char *)pg_frame.payload, pg_sql) == 0);

    /* MySQL v10 COM_QUERY */
    const char *my_sql = "INSERT INTO audit_log (tenant_id, action) VALUES ('acme', 'order.write');";
    uint8_t my_buf[256];
    size_t my_len = 0;
    assert(isurus_mysql_encode_com_query(my_buf, sizeof(my_buf), &my_len, 1u, my_sql, strlen(my_sql))
           == ISURUS_MYSQL_OK);
    isurus_mysql_frame_t my_frame;
    assert(isurus_mysql_decode_frame(my_buf, my_len, ISURUS_MYSQL_DEFAULT_MAX_PACKET, &my_frame)
           == ISURUS_MYSQL_OK);
    assert(my_frame.seq_id == 1u);
    assert(my_frame.total_len == my_len);
    assert(my_frame.payload_len == 1u + strlen(my_sql));
    assert(my_frame.payload[0] == ISURUS_MYSQL_COM_QUERY);
    assert(memcmp(my_frame.payload + 1u, my_sql, strlen(my_sql)) == 0);

    printf("[PASS] Stage 5: PostgreSQL v3 (len=%zu) & MySQL v10 (len=%zu) query framing\n",
           pg_len, my_len);
}

/* ---- Stage 6: NATS HPUB/HMSG + Kafka RecordBatch v2 (CRC32C) ---- */

static void test_stage6_nats_kafka(void) {
    /* NATS HPUB encode */
    const char *subj = "orders.acme.created";
    const char *hdr = "NATS/1.0\r\nX-Tenant: acme\r\n\r\n";
    const char *payload = "{\"order_id\":1042,\"status\":\"committed\"}";
    uint8_t hpub_buf[512];
    size_t hpub_len = 0;
    assert(isurus_nats_encode_hpub(subj, strlen(subj), NULL, 0u,
                                   (const uint8_t *)hdr, strlen(hdr),
                                   (const uint8_t *)payload, strlen(payload),
                                   hpub_buf, sizeof(hpub_buf), &hpub_len) == ISURUS_NATS_OK);
    assert(hpub_len > 10u && memcmp(hpub_buf, "HPUB orders.acme.created ", 25u) == 0);

    /* Deliver equivalent HMSG to parser */
    uint8_t hmsg_buf[512];
    size_t hdr_len = strlen(hdr);
    size_t pay_len = strlen(payload);
    size_t total_len = hdr_len + pay_len;
    int hn = snprintf((char *)hmsg_buf, sizeof(hmsg_buf),
                      "HMSG %s sub1 %zu %zu\r\n%s%s\r\n",
                      subj, hdr_len, total_len, hdr, payload);
    assert(hn > 0 && (size_t)hn < sizeof(hmsg_buf));

    isurus_nats_parser_t parser;
    isurus_nats_parser_init(&parser, ISURUS_NATS_DEFAULT_MAX_PAYLOAD_BYTES,
                            ISURUS_NATS_DEFAULT_MAX_CONTROL_LINE);
    isurus_nats_frame_t frame;
    size_t consumed = 0;
    assert(isurus_nats_parser_feed(&parser, hmsg_buf, (size_t)hn, &consumed, &frame) == ISURUS_NATS_OK);
    assert(consumed == (size_t)hn);
    assert(frame.type == ISURUS_NATS_FRAME_HMSG);
    assert(frame.subject_len == strlen(subj) && memcmp(frame.subject, subj, frame.subject_len) == 0);
    assert(frame.headers_len == hdr_len && memcmp(frame.headers, hdr, hdr_len) == 0);
    assert(frame.payload_len == pay_len && memcmp(frame.payload, payload, pay_len) == 0);
    isurus_nats_frame_free(&frame);
    isurus_nats_parser_destroy(&parser);

    /* Kafka RecordBatch v2 build/parse + CRC32C tamper check */
    const char hk[] = "tenant";
    const uint8_t hv[] = "acme";
    isurus_kafka_record_header_t khdr;
    khdr.key = hk;
    khdr.key_len = sizeof(hk) - 1u;
    khdr.value = hv;
    khdr.value_len = sizeof(hv) - 1u;
    khdr.value_is_null = false;

    const uint8_t rec_key[] = "order-1042";
    isurus_kafka_record_input_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.timestamp_delta = 0;
    rec.offset_delta = 0;
    rec.key = rec_key;
    rec.key_len = sizeof(rec_key) - 1u;
    rec.value = (const uint8_t *)payload;
    rec.value_len = strlen(payload);
    rec.headers = &khdr;
    rec.header_count = 1u;

    uint8_t kbuf[512];
    size_t klen = 0;
    assert(isurus_kafka_build_record_batch_v2(kbuf, sizeof(kbuf), &klen,
                                              100, 3, 0, 1735200000000LL,
                                              42, 1, 7, &rec, 1u) == ISURUS_KAFKA_OK);
    isurus_kafka_record_batch_t batch;
    size_t kconsumed = 0;
    assert(isurus_kafka_parse_record_batch_v2(kbuf, klen, &batch, &kconsumed) == ISURUS_KAFKA_OK);
    assert(kconsumed == klen);
    assert(batch.magic == ISURUS_KAFKA_RECORD_BATCH_MAGIC_V2);
    assert(batch.base_offset == 100);
    assert(batch.records_count == 1);

    /* Flip last byte and verify CRC32C catches corruption */
    kbuf[klen - 1u] ^= 0xFFu;
    assert(isurus_kafka_parse_record_batch_v2(kbuf, klen, &batch, &kconsumed) == ISURUS_KAFKA_ERR_BAD_CRC);

    printf("[PASS] Stage 6: NATS HPUB/HMSG & Kafka RecordBatch v2 (CRC32C verified)\n");
}

/* ---- Stage 7: Stripe Webhook + SSRF Block + Dot-Stuffed MIME Email ---- */

static void test_stage7_webhook_ssrf_smtp(void) {
    /* SSRF protection */
    isurus_wh_ssrf_config_t ssrf_cfg = isurus_wh_ssrf_default_config();
    assert(isurus_wh_validate_url("https://hooks.acme.example/events", &ssrf_cfg) == ISURUS_WH_OK);
    assert(isurus_wh_validate_url("http://169.254.169.254/latest/meta-data/", &ssrf_cfg) != ISURUS_WH_OK);

    /* Stripe-style webhook sign/verify */
    const uint8_t wh_secret[] = "whsec_mesh_enterprise_2026";
    const uint8_t wh_payload[] = "{\"event\":\"order.committed\",\"id\":\"evt_1042\",\"tenant\":\"acme\"}";
    const int64_t wh_ts = 1735200000LL;
    char sig_hdr[256];
    assert(isurus_wh_stripe_sign(wh_secret, sizeof(wh_secret) - 1u, wh_ts,
                                 wh_payload, sizeof(wh_payload) - 1u,
                                 sig_hdr, sizeof(sig_hdr)) == ISURUS_WH_OK);
    int64_t out_ts = 0;
    assert(isurus_wh_stripe_verify(sig_hdr, wh_secret, sizeof(wh_secret) - 1u,
                                   wh_payload, sizeof(wh_payload) - 1u,
                                   wh_ts + 30LL, 300LL, &out_ts) == ISURUS_WH_OK);
    assert(out_ts == wh_ts);
    assert(isurus_wh_stripe_verify(sig_hdr, wh_secret, sizeof(wh_secret) - 1u,
                                   wh_payload, sizeof(wh_payload) - 1u,
                                   wh_ts + 900LL, 300LL, &out_ts) != ISURUS_WH_OK);

    /* Dot-stuffed MIME notification email */
    const char *to_list[1] = { "ops@acme.example" };
    isurus_smtp_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.from = "mesh-noreply@isurus.example";
    msg.from_name = "Isurus Mesh";
    msg.to = to_list;
    msg.to_count = 1u;
    msg.subject = "Order 1042 Committed";
    msg.date = "Sat, 26 Dec 2026 07:45:00 +0000";
    msg.message_id = "<1042.mesh@isurus.example>";
    msg.text_body = "Order 1042 replicated via Raft.\r\n.audit_marker=ok\r\nDone.\r\n";

    char mime_buf[2048];
    size_t mime_len = 0;
    assert(isurus_smtp_build_message(&msg, mime_buf, sizeof(mime_buf), &mime_len) == ISURUS_SMTP_OK);

    char wire_buf[2560];
    size_t wire_len = 0;
    assert(isurus_smtp_dot_stuff(mime_buf, mime_len, wire_buf, sizeof(wire_buf), &wire_len)
           == ISURUS_SMTP_OK);
    assert(strstr(wire_buf, "\r\n..audit_marker=ok\r\n") != NULL);
    assert(wire_len >= 5u && memcmp(wire_buf + wire_len - 5u, "\r\n.\r\n", 5u) == 0);

    char unstuffed[2048];
    size_t unstuffed_len = 0;
    assert(isurus_smtp_dot_unstuff(wire_buf, wire_len, unstuffed, sizeof(unstuffed), &unstuffed_len)
           == ISURUS_SMTP_OK);
    assert(unstuffed_len == mime_len);
    assert(memcmp(unstuffed, mime_buf, mime_len) == 0);

    printf("[PASS] Stage 7: Webhook sign/verify, SSRF block & dot-stuffed MIME (wire=%zu)\n", wire_len);
}

int main(void) {
    printf("=== Enterprise Distributed Mesh E2E Test (Wave 6 #60) ===\n");
    test_stage1_raft_cluster();
    test_stage2_dns_srv_cache();
    test_stage3_oauth2_mfa_csrf();
    test_stage4_rbac_abac();
    test_stage5_sql_wire_framing();
    test_stage6_nats_kafka();
    test_stage7_webhook_ssrf_smtp();
    printf("=== ALL 7 ENTERPRISE MESH STAGES PASSED (10/10 Wave 5 headers) ===\n");
    return 0;
}
