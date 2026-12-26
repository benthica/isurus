#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mq_broker.h"
#include "raft_net.h"

static void test_mqtt_wildcards_and_sys(void) {
    isurus_mq_broker_t *b = (isurus_mq_broker_t *)calloc(1u, sizeof(*b));
    size_t sub_plus, sub_hash, sub_sys;
    uint8_t wire[512], puback[64];
    size_t wire_len = 0u, consumed = 0u, delivered = 0u, puback_len = 0u;
    isurus_mqtt_publish pub, dec;
    isurus_mqtt_pub_ack ack;

    assert(b != NULL);
    assert(isurus_mq_init(b, 0u, 1u, 1000u) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_MQTT, "c-plus", "home/+/temp", 1u, &sub_plus) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_MQTT, "c-hash", "#", 0u, &sub_hash) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_MQTT, "c-sys", "$SYS/#", 0u, &sub_sys) == ISURUS_MQ_OK);

    /* Normal publish matches + and # but NOT $SYS/# */
    memset(&pub, 0, sizeof(pub));
    pub.protocol_level = ISURUS_MQTT_PROTO_50;
    pub.qos = 1u;
    pub.packet_id = 42u;
    pub.topic = "home/kitchen/temp";
    pub.topic_len = strlen(pub.topic);
    pub.payload = (const uint8_t *)"22.4";
    pub.payload_len = 4u;
    assert(isurus_mqtt_encode_publish(&pub, wire, sizeof(wire), &wire_len) == ISURUS_MQTT_OK);
    assert(isurus_mq_ingest_mqtt(b, wire, wire_len, 1001u, &consumed, &delivered,
                                 puback, sizeof(puback), &puback_len) == ISURUS_MQ_OK);
    assert(consumed == wire_len);
    assert(delivered == 2u);
    assert(b->subs[sub_plus].delivery_count == 1u);
    assert(b->subs[sub_hash].delivery_count == 1u);
    assert(b->subs[sub_sys].delivery_count == 0u);
    assert(isurus_mqtt_decode_puback(puback, puback_len, ISURUS_MQTT_PROTO_50, &ack, &consumed) == ISURUS_MQTT_OK);
    assert(ack.packet_id == 42u);

    /* Verify encoded MQTT 5.0 delivery frame decodes cleanly */
    assert(isurus_mqtt_decode_publish(b->subs[sub_plus].last_frame,
                                      b->subs[sub_plus].last_frame_len,
                                      ISURUS_MQTT_PROTO_50, &dec, &consumed) == ISURUS_MQTT_OK);
    assert(dec.topic_len == strlen("home/kitchen/temp"));
    assert(memcmp(dec.topic, "home/kitchen/temp", dec.topic_len) == 0);
    assert(dec.payload_len == 4u && memcmp(dec.payload, "22.4", 4u) == 0);

    /* $SYS publish MUST NOT match leading '+' or '#', MUST match '$SYS/#' */
    memset(&pub, 0, sizeof(pub));
    pub.protocol_level = ISURUS_MQTT_PROTO_50;
    pub.qos = 0u;
    pub.topic = "$SYS/broker/clients";
    pub.topic_len = strlen(pub.topic);
    pub.payload = (const uint8_t *)"3";
    pub.payload_len = 1u;
    assert(isurus_mqtt_encode_publish(&pub, wire, sizeof(wire), &wire_len) == ISURUS_MQTT_OK);
    assert(isurus_mq_ingest_mqtt(b, wire, wire_len, 1002u, &consumed, &delivered,
                                 NULL, 0u, NULL) == ISURUS_MQ_OK);
    assert(delivered == 1u);
    assert(b->subs[sub_sys].delivery_count == 1u);
    assert(b->subs[sub_plus].delivery_count == 1u);
    assert(b->subs[sub_hash].delivery_count == 1u);

    free(b);
    printf("PASS: test_mqtt_wildcards_and_sys\n");
}

static void test_nats_pub_hpub_and_injection(void) {
    isurus_mq_broker_t *b = (isurus_mq_broker_t *)calloc(1u, sizeof(*b));
    size_t sub_mqtt, sub_nats, sub_amqp;
    uint8_t wire[1024];
    size_t wire_len = 0u, consumed = 0u, delivered = 0u;
    const char *hdr = "NATS/1.0\r\nX-Sensor: s1\r\n\r\n";
    const char *bad_subj = "PUB telemetry.a\r\nSUB > 1 5\r\nhello\r\n";

    assert(b != NULL);
    assert(isurus_mq_init(b, 0u, 1u, 2000u) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_MQTT, "m1", "telemetry/+/cpu", 0u, &sub_mqtt) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_NATS, "n1", "telemetry.*", 0u, &sub_nats) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_AMQP, "a1", "telemetry.#", 0u, &sub_amqp) == ISURUS_MQ_OK);

    /* NATS PUB */
    assert(isurus_nats_encode_pub("telemetry.node1", 15u, NULL, 0u,
                                  (const uint8_t *)"ok", 2u,
                                  wire, sizeof(wire), &wire_len) == ISURUS_NATS_OK);
    assert(isurus_mq_ingest_nats(b, wire, wire_len, 2001u, &consumed, &delivered) == ISURUS_MQ_OK);
    assert(consumed == wire_len);
    assert(delivered == 2u); /* telemetry.* and telemetry.# */

    /* NATS HPUB bridges to MQTT, NATS (> not *, here telemetry.node1.cpu -> mqtt + amqp) */
    assert(isurus_nats_encode_hpub("telemetry.node1.cpu", 19u, NULL, 0u,
                                   (const uint8_t *)hdr, strlen(hdr),
                                   (const uint8_t *)"77%", 3u,
                                   wire, sizeof(wire), &wire_len) == ISURUS_NATS_OK);
    assert(isurus_mq_ingest_nats(b, wire, wire_len, 2002u, &consumed, &delivered) == ISURUS_MQ_OK);
    assert(consumed == wire_len);
    assert(delivered == 2u); /* MQTT telemetry/+/cpu + AMQP telemetry.# */
    assert(b->subs[sub_mqtt].delivery_count == 1u);
    assert(b->subs[sub_nats].delivery_count == 1u);
    assert(b->subs[sub_amqp].delivery_count == 2u);

    /* Reject malformed/injected control line */
    assert(isurus_mq_ingest_nats(b, (const uint8_t *)bad_subj, strlen(bad_subj),
                                 2003u, &consumed, &delivered) != ISURUS_MQ_OK);

    free(b);
    printf("PASS: test_nats_pub_hpub_and_injection\n");
}

static void test_amqp_bridge_and_kafka_crc32c(void) {
    isurus_mq_broker_t *b = (isurus_mq_broker_t *)calloc(1u, sizeof(*b));
    size_t sub_mqtt, sub_nats, sub_amqp;
    uint8_t wire[1024];
    isurus_amqp_writer_t w;
    isurus_amqp_basic_publish_t pub;
    isurus_amqp_content_header_t chdr;
    isurus_amqp_reader_t ar;
    isurus_amqp_frame_t af;
    isurus_amqp_basic_deliver_t deliv;
    isurus_kafka_record_batch_t batch;
    isurus_kafka_reader_t kr;
    isurus_kafka_record_view_t rv;
    size_t consumed = 0u, delivered = 0u;
    const char *payload = "order-99";

    assert(b != NULL);
    assert(isurus_mq_init(b, 0u, 1u, 3000u) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_MQTT, "m-ord", "orders/+/created", 0u, &sub_mqtt) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_NATS, "n-ord", "orders.>", 0u, &sub_nats) == ISURUS_MQ_OK);
    assert(isurus_mq_subscribe(b, ISURUS_MQ_PROTO_AMQP, "a-ord", "orders.*.created", 0u, &sub_amqp) == ISURUS_MQ_OK);

    isurus_amqp_writer_init(&w, wire, sizeof(wire));
    memset(&pub, 0, sizeof(pub));
    pub.exchange = isurus_amqp_str_from_cstr("isurus.topic");
    pub.routing_key = isurus_amqp_str_from_cstr("orders.eu.created");
    memset(&chdr, 0, sizeof(chdr));
    chdr.body_size = strlen(payload);
    assert(isurus_amqp_encode_basic_publish(&w, 1u, &pub) == ISURUS_AMQP_OK);
    assert(isurus_amqp_encode_content_header_frame(&w, 1u, &chdr) == ISURUS_AMQP_OK);
    assert(isurus_amqp_write_content_body_frame(&w, 1u, (const uint8_t *)payload,
                                                (uint32_t)strlen(payload), 0u) == ISURUS_AMQP_OK);

    assert(isurus_mq_ingest_amqp(b, wire, w.pos, 3001u, &consumed, &delivered) == ISURUS_MQ_OK);
    assert(consumed == w.pos);
    assert(delivered == 3u);

    /* Verify outbound AMQP Basic.Deliver frame */
    isurus_amqp_reader_init(&ar, b->subs[sub_amqp].last_frame, b->subs[sub_amqp].last_frame_len);
    assert(isurus_amqp_read_frame(&ar, &af, 0u) == ISURUS_AMQP_OK);
    assert(af.type == ISURUS_AMQP_FRAME_METHOD);
    assert(isurus_amqp_decode_basic_deliver(af.payload, af.size, &deliv) == ISURUS_AMQP_OK);
    assert(deliv.delivery_tag == 1u);
    assert(deliv.routing_key.len == strlen("orders.eu.created"));

    /* Flush Kafka RecordBatch v2 and verify CRC32C + record payload */
    assert(isurus_mq_flush_kafka_batch(b) == ISURUS_MQ_OK);
    assert(b->segment_count == 1u);
    assert(isurus_mq_verify_kafka_segment(&b->segments[0], &batch) == ISURUS_MQ_OK);
    assert(batch.magic == ISURUS_KAFKA_RECORD_BATCH_MAGIC_V2);
    assert(batch.records_count == 1);
    isurus_kafka_reader_init(&kr, batch.records_ptr, batch.records_len);
    assert(isurus_kafka_next_record_v2(&kr, &rv) == ISURUS_KAFKA_OK);
    assert(rv.value_len == strlen(payload));
    assert(memcmp(rv.value, payload, rv.value_len) == 0);

    /* Corrupt one byte -> CRC32C check must fail */
    b->segments[0].data[b->segments[0].len - 1u] ^= 0x01u;
    assert(isurus_mq_verify_kafka_segment(&b->segments[0], &batch) == ISURUS_MQ_ERR_CRC);

    free(b);
    printf("PASS: test_amqp_bridge_and_kafka_crc32c\n");
}

static void test_raft_and_crdt_cluster(void) {
    isurus_mq_broker_t *nodes = (isurus_mq_broker_t *)calloc(3u, sizeof(*nodes));
    int leader = -1, follower = -1;
    size_t i, round;
    uint64_t log_idx = 0u;

    assert(nodes != NULL);
    for (i = 0u; i < 3u; i++) {
        assert(isurus_mq_init(&nodes[i], (uint32_t)i, 3u, 5000u + i) == ISURUS_MQ_OK);
    }

    for (round = 0u; round < 20u && leader < 0; round++) {
        for (i = 0u; i < 3u; i++) {
            (void)isurus_raft_tick(&nodes[i].raft);
        }
        (void)isurus_mq_raft_pump_cluster(nodes, 3u);
        for (i = 0u; i < 3u; i++) {
            if (nodes[i].raft.role == ISURUS_RAFT_LEADER) leader = (int)i;
        }
    }
    assert(leader >= 0);
    follower = (leader + 1) % 3;

    /* Follower cannot propose metadata */
    assert(isurus_mq_propose_topic(&nodes[follower], "events/raw", 2u, 1000u, &log_idx) == ISURUS_MQ_ERR_NOT_LEADER);

    /* Leader proposes topic metadata; replicated to all 3 nodes */
    assert(isurus_mq_propose_topic(&nodes[leader], "events/raw", 6u, 3600000u, &log_idx) == ISURUS_MQ_OK);
    for (round = 0u; round < 6u; round++) {
        (void)isurus_raft_tick(&nodes[leader].raft);
        (void)isurus_mq_raft_pump_cluster(nodes, 3u);
    }
    for (i = 0u; i < 3u; i++) {
        const isurus_mq_topic_meta_t *tm = isurus_mq_find_topic(&nodes[i], "events/raw");
        assert(tm != NULL);
        assert(tm->partitions == 6u);
        assert(tm->retention_ms == 3600000u);
    }

    /* Local publishes on two nodes converge cleanly via CRDT G-Counter + HLC */
    assert(isurus_mq_route_message(&nodes[0], ISURUS_MQ_PROTO_MQTT, "a/b", 3u, NULL, 0u,
                                   (const uint8_t *)"1", 1u, 5010u, NULL) == ISURUS_MQ_OK);
    assert(isurus_mq_route_message(&nodes[1], ISURUS_MQ_PROTO_NATS, "c.d", 3u, NULL, 0u,
                                   (const uint8_t *)"2", 1u, 5020u, NULL) == ISURUS_MQ_OK);
    assert(isurus_mq_route_message(&nodes[2], ISURUS_MQ_PROTO_AMQP, "e.f", 3u, NULL, 0u,
                                   (const uint8_t *)"3", 1u, 5030u, NULL) == ISURUS_MQ_OK);

    assert(isurus_mq_merge_counters(&nodes[0], &nodes[1], 5040u) == ISURUS_MQ_OK);
    assert(isurus_mq_merge_counters(&nodes[0], &nodes[2], 5040u) == ISURUS_MQ_OK);
    assert(isurus_mq_merge_counters(&nodes[1], &nodes[0], 5040u) == ISURUS_MQ_OK);
    assert(isurus_mq_merge_counters(&nodes[2], &nodes[0], 5040u) == ISURUS_MQ_OK);
    /* Idempotence check */
    assert(isurus_mq_merge_counters(&nodes[0], &nodes[1], 5040u) == ISURUS_MQ_OK);

    for (i = 0u; i < 3u; i++) {
        assert(isurus_gcounter_value(&nodes[i].published_cnt) == 3u);
    }
    assert(nodes[0].hlc.physical_ms >= 5030u);

    free(nodes);
    printf("PASS: test_raft_and_crdt_cluster\n");
}

static void test_raft_tcp_framing_roundtrip(void) {
    isurus_raft_msg_t in, out;
    uint8_t buf[ISURUS_RAFT_NET_HEADER_LEN + ISURUS_RAFT_NET_MAX_FRAME_LEN];
    size_t enc_len = 0u, consumed = 0u;
    const char *cmd = "TOPIC|orders|4|60000";

    /* RequestVote */
    memset(&in, 0, sizeof(in));
    in.type = ISURUS_RAFT_MSG_REQUEST_VOTE;
    in.from_id = 1u;
    in.to_id = 2u;
    in.body.req_vote.term = 7u;
    in.body.req_vote.candidate_id = 1u;
    in.body.req_vote.last_log_index = 42u;
    in.body.req_vote.last_log_term = 6u;
    assert(isurus_raft_net_encode_msg(&in, buf, sizeof(buf), &enc_len) == ISURUS_RAFT_NET_OK);
    assert(isurus_raft_net_decode_msg(buf, enc_len - 1u, &out, &consumed) == ISURUS_RAFT_NET_NEED_MORE);
    assert(isurus_raft_net_decode_msg(buf, enc_len, &out, &consumed) == ISURUS_RAFT_NET_OK);
    assert(consumed == enc_len);
    assert(out.type == ISURUS_RAFT_MSG_REQUEST_VOTE);
    assert(out.from_id == 1u && out.to_id == 2u);
    assert(out.body.req_vote.term == 7u && out.body.req_vote.last_log_index == 42u);

    /* Corrupt magic rejected */
    buf[0] ^= 0xFFu;
    assert(isurus_raft_net_decode_msg(buf, enc_len, &out, &consumed) == ISURUS_RAFT_NET_ERR_MAGIC);

    /* AppendEntries with payload */
    memset(&in, 0, sizeof(in));
    in.type = ISURUS_RAFT_MSG_APPEND_ENTRIES;
    in.from_id = 0u;
    in.to_id = 2u;
    in.body.append_entries.term = 8u;
    in.body.append_entries.leader_id = 0u;
    in.body.append_entries.prev_log_index = 1u;
    in.body.append_entries.prev_log_term = 7u;
    in.body.append_entries.leader_commit = 1u;
    in.body.append_entries.entry_count = 1u;
    in.body.append_entries.entries[0].term = 8u;
    in.body.append_entries.entries[0].index = 2u;
    in.body.append_entries.entries[0].cmd_len = (uint32_t)strlen(cmd);
    memcpy(in.body.append_entries.entries[0].cmd_data, cmd, strlen(cmd));
    assert(isurus_raft_net_encode_msg(&in, buf, sizeof(buf), &enc_len) == ISURUS_RAFT_NET_OK);
    assert(isurus_raft_net_decode_msg(buf, enc_len, &out, &consumed) == ISURUS_RAFT_NET_OK);
    assert(consumed == enc_len);
    assert(out.body.append_entries.entry_count == 1u);
    assert(out.body.append_entries.entries[0].cmd_len == (uint32_t)strlen(cmd));
    assert(memcmp(out.body.append_entries.entries[0].cmd_data, cmd, strlen(cmd)) == 0);

    printf("PASS: test_raft_tcp_framing_roundtrip\n");
}

static void test_consumer_group_offset_persistence(void) {
    char dir[128];
    isurus_mq_offset_store_t *store = (isurus_mq_offset_store_t *)calloc(1u, sizeof(*store));
    int64_t off = -1;
    char resp[128];

    assert(store != NULL);
    (void)snprintf(dir, sizeof(dir), "/tmp/isurus_mq_off_test_%lu", (unsigned long)getpid());
    assert(isurus_mq_offset_store_init(store, dir) == ISURUS_RAFT_NET_OK);

    assert(isurus_mq_offset_commit(store, "cg-alpha", "orders", 0u, 100, 1000u) == ISURUS_RAFT_NET_OK);
    assert(isurus_mq_offset_commit(store, "cg-alpha", "orders", 1u, 250, 1001u) == ISURUS_RAFT_NET_OK);
    assert(isurus_mq_offset_commit(store, "cg-alpha", "orders", 0u, 142, 1002u) == ISURUS_RAFT_NET_OK);
    assert(isurus_mq_offset_handle_cmd(store, "COMMIT cg-beta telemetry 3 999\r\n", 1003u,
                                       resp, sizeof(resp)) == ISURUS_RAFT_NET_OK);
    assert(strcmp(resp, "+OK\r\n") == 0);

    /* Wipe in-memory state and reopen from disk */
    memset(store, 0, sizeof(*store));
    assert(isurus_mq_offset_store_init(store, dir) == ISURUS_RAFT_NET_OK);

    assert(isurus_mq_offset_fetch(store, "cg-alpha", "orders", 0u, &off) == ISURUS_RAFT_NET_OK);
    assert(off == 142);
    assert(isurus_mq_offset_fetch(store, "cg-alpha", "orders", 1u, &off) == ISURUS_RAFT_NET_OK);
    assert(off == 250);
    assert(isurus_mq_offset_handle_cmd(store, "FETCH_OFFSET cg-beta telemetry 3\r\n", 1004u,
                                       resp, sizeof(resp)) == ISURUS_RAFT_NET_OK);
    assert(strcmp(resp, "999\r\n") == 0);
    assert(isurus_mq_offset_fetch(store, "cg-alpha", "missing", 0u, &off) == ISURUS_RAFT_NET_ERR_NOT_FOUND);

    /* Cleanup test directory */
    (void)unlink(store->path);
    (void)rmdir(dir);
    free(store);
    printf("PASS: test_consumer_group_offset_persistence\n");
}

static void test_raft_tcp_3node_cluster_and_failover(void) {
    isurus_mq_broker_t *brokers = (isurus_mq_broker_t *)calloc(3u, sizeof(*brokers));
    isurus_raft_net_t *nets = (isurus_raft_net_t *)calloc(3u, sizeof(*nets));
    uint16_t ports[3];
    size_t i, j;
    int leader = -1, new_leader = -1;
    uint64_t old_term = 0u;
    uint64_t start_ms, now_ms;
    char tname[32];

    assert(brokers != NULL && nets != NULL);

    /* 1. Spin up 3 real TCP listeners on ephemeral loopback ports */
    for (i = 0u; i < 3u; i++) {
        assert(isurus_mq_init(&brokers[i], (uint32_t)i, 3u, 9000u + i) == ISURUS_MQ_OK);
        assert(isurus_raft_net_listen(&nets[i], &brokers[i].raft,
                                      "127.0.0.1", 0u,
                                      80u + (uint32_t)(i * 60u),
                                      140u + (uint32_t)(i * 80u),
                                      25u) == ISURUS_RAFT_NET_OK);
        ports[i] = isurus_raft_net_get_port(&nets[i]);
        assert(ports[i] > 0u);
    }
    for (i = 0u; i < 3u; i++) {
        for (j = 0u; j < 3u; j++) {
            if (i != j) {
                isurus_raft_net_set_peer(&nets[i], (uint32_t)j, "127.0.0.1", ports[j]);
            }
        }
    }

    /* 2. Elect a leader over real TCP */
    start_ms = isurus_rnet_now_ms();
    while (leader < 0 && (isurus_rnet_now_ms() - start_ms) < 5000u) {
        for (i = 0u; i < 3u; i++) {
            assert(isurus_raft_net_poll(&nets[i], 3) == ISURUS_RAFT_NET_OK);
            (void)isurus_mq_apply_committed_raft(&brokers[i]);
        }
        for (i = 0u; i < 3u; i++) {
            if (brokers[i].raft.role == ISURUS_RAFT_LEADER) {
                leader = (int)i;
                break;
            }
        }
    }
    assert(leader >= 0);
    old_term = brokers[leader].raft.current_term;

    /* 3. Propose and replicate 5 messages across the cluster over real TCP */
    for (i = 0u; i < 5u; i++) {
        uint64_t lidx = 0u;
        (void)snprintf(tname, sizeof(tname), "stream-%lu", (unsigned long)i);
        assert(isurus_mq_propose_topic(&brokers[leader], tname,
                                       (uint32_t)(i + 1u),
                                       (uint64_t)(i + 1u) * 1000u,
                                       &lidx) == ISURUS_MQ_OK);
        assert(lidx == (uint64_t)(i + 1u));
    }

    start_ms = isurus_rnet_now_ms();
    for (;;) {
        bool all_synced = true;
        for (i = 0u; i < 3u; i++) {
            assert(isurus_raft_net_poll(&nets[i], 3) == ISURUS_RAFT_NET_OK);
            (void)isurus_mq_apply_committed_raft(&brokers[i]);
            if (brokers[i].raft.commit_index < 5u || brokers[i].topic_count < 5u) {
                all_synced = false;
            }
        }
        if (all_synced) break;
        now_ms = isurus_rnet_now_ms();
        assert((now_ms - start_ms) < 5000u);
    }

    for (i = 0u; i < 3u; i++) {
        assert(nets[i].frames_sent > 0u && nets[i].frames_recv > 0u);
        for (j = 0u; j < 5u; j++) {
            const isurus_mq_topic_meta_t *tm;
            (void)snprintf(tname, sizeof(tname), "stream-%lu", (unsigned long)j);
            tm = isurus_mq_find_topic(&brokers[i], tname);
            assert(tm != NULL);
            assert(tm->partitions == (uint32_t)(j + 1u));
            assert(tm->retention_ms == (uint64_t)(j + 1u) * 1000u);
        }
    }

    /* 4. Shut down leader node and verify remaining 2 nodes elect a new leader */
    isurus_raft_net_close(&nets[leader]);
    start_ms = isurus_rnet_now_ms();
    while (new_leader < 0 && (isurus_rnet_now_ms() - start_ms) < 5000u) {
        for (i = 0u; i < 3u; i++) {
            if ((int)i == leader) continue;
            assert(isurus_raft_net_poll(&nets[i], 4) == ISURUS_RAFT_NET_OK);
            (void)isurus_mq_apply_committed_raft(&brokers[i]);
        }
        for (i = 0u; i < 3u; i++) {
            if ((int)i == leader) continue;
            if (brokers[i].raft.role == ISURUS_RAFT_LEADER &&
                brokers[i].raft.current_term > old_term) {
                new_leader = (int)i;
                break;
            }
        }
    }
    assert(new_leader >= 0 && new_leader != leader);

    /* 5. Verify both surviving nodes retain all 5 committed entries */
    for (i = 0u; i < 3u; i++) {
        if ((int)i == leader) continue;
        assert(brokers[i].raft.commit_index >= 5u);
        for (j = 0u; j < 5u; j++) {
            const isurus_mq_topic_meta_t *tm;
            (void)snprintf(tname, sizeof(tname), "stream-%lu", (unsigned long)j);
            tm = isurus_mq_find_topic(&brokers[i], tname);
            assert(tm != NULL);
            assert(tm->partitions == (uint32_t)(j + 1u));
        }
        isurus_raft_net_close(&nets[i]);
    }

    printf("PASS: test_raft_tcp_3node_cluster_and_failover (old_leader=%d term=%llu -> new_leader=%d term=%llu)\n",
           leader, (unsigned long long)old_term,
           new_leader, (unsigned long long)brokers[new_leader].raft.current_term);

    free(nets);
    free(brokers);
}

int main(void) {
    test_mqtt_wildcards_and_sys();
    test_nats_pub_hpub_and_injection();
    test_amqp_bridge_and_kafka_crc32c();
    test_raft_and_crdt_cluster();
    test_raft_tcp_framing_roundtrip();
    test_consumer_group_offset_persistence();
    test_raft_tcp_3node_cluster_and_failover();
    printf("ALL isurus-mq TESTS PASSED\n");
    return 0;
}
