#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "mq_broker.h"
#include "raft_net.h"

static volatile sig_atomic_t g_running = 1;

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return 1700000000000u;
}

static int run_self_test(void) {
    isurus_mq_broker_t *cluster;
    uint64_t t0 = 1766700000000u;
    int leader_idx = -1;
    uint64_t log_idx = 0u;
    size_t i, round;
    size_t sub_mqtt_wild, sub_mqtt_sys, sub_nats, sub_amqp;
    size_t consumed = 0u, delivered = 0u;
    uint8_t wire[1024];
    size_t wire_len = 0u;
    uint8_t puback[64];
    size_t puback_len = 0u;
    int rc;

    cluster = (isurus_mq_broker_t *)calloc(3u, sizeof(isurus_mq_broker_t));
    if (cluster == NULL) {
        fprintf(stderr, "self-test: out of memory\n");
        return 1;
    }

    for (i = 0u; i < 3u; i++) {
        rc = isurus_mq_init(&cluster[i], (uint32_t)i, 3u, t0 + i);
        if (rc != ISURUS_MQ_OK) {
            fprintf(stderr, "self-test: init failed for node %lu\n", (unsigned long)i);
            free(cluster);
            return 1;
        }
    }

    /* 1. Elect Raft leader across 3-node cluster */
    for (round = 0u; round < 20u && leader_idx < 0; round++) {
        for (i = 0u; i < 3u; i++) {
            (void)isurus_raft_tick(&cluster[i].raft);
        }
        (void)isurus_mq_raft_pump_cluster(cluster, 3u);
        for (i = 0u; i < 3u; i++) {
            if (cluster[i].raft.role == ISURUS_RAFT_LEADER) {
                leader_idx = (int)i;
                break;
            }
        }
    }
    if (leader_idx < 0) {
        fprintf(stderr, "self-test: Raft leader election failed\n");
        free(cluster);
        return 1;
    }

    /* 2. Replicate topic metadata via Raft */
    rc = isurus_mq_propose_topic(&cluster[leader_idx], "sensors/+/temp", 4u, 86400000u, &log_idx);
    if (rc != ISURUS_MQ_OK) {
        fprintf(stderr, "self-test: propose_topic failed (%d)\n", rc);
        free(cluster);
        return 1;
    }
    for (round = 0u; round < 6u; round++) {
        (void)isurus_raft_tick(&cluster[leader_idx].raft);
        (void)isurus_mq_raft_pump_cluster(cluster, 3u);
    }
    for (i = 0u; i < 3u; i++) {
        if (isurus_mq_find_topic(&cluster[i], "sensors/+/temp") == NULL) {
            fprintf(stderr, "self-test: topic metadata missing on node %lu\n", (unsigned long)i);
            free(cluster);
            return 1;
        }
    }

    /* 3. Register cross-protocol subscribers on leader */
    if (isurus_mq_subscribe(&cluster[leader_idx], ISURUS_MQ_PROTO_MQTT, "mqtt-all", "sensors/+/temp", 1u, &sub_mqtt_wild) != ISURUS_MQ_OK ||
        isurus_mq_subscribe(&cluster[leader_idx], ISURUS_MQ_PROTO_MQTT, "mqtt-sys", "$SYS/#", 0u, &sub_mqtt_sys) != ISURUS_MQ_OK ||
        isurus_mq_subscribe(&cluster[leader_idx], ISURUS_MQ_PROTO_NATS, "nats-sub", "sensors.>", 0u, &sub_nats) != ISURUS_MQ_OK ||
        isurus_mq_subscribe(&cluster[leader_idx], ISURUS_MQ_PROTO_AMQP, "amqp-sub", "sensors.#", 0u, &sub_amqp) != ISURUS_MQ_OK) {
        fprintf(stderr, "self-test: subscribe failed\n");
        free(cluster);
        return 1;
    }

    /* 4. Ingest MQTT 5.0 PUBLISH (sensors/lab1/temp, QoS 1) */
    {
        isurus_mqtt_publish pub;
        const char *topic = "sensors/lab1/temp";
        const char *payload = "{\"c\":24.5}";
        memset(&pub, 0, sizeof(pub));
        pub.protocol_level = ISURUS_MQTT_PROTO_50;
        pub.qos = 1u;
        pub.packet_id = 7u;
        pub.topic = topic;
        pub.topic_len = strlen(topic);
        pub.payload = (const uint8_t *)payload;
        pub.payload_len = strlen(payload);
        if (isurus_mqtt_encode_publish(&pub, wire, sizeof(wire), &wire_len) != ISURUS_MQTT_OK) {
            fprintf(stderr, "self-test: mqtt encode failed\n");
            free(cluster);
            return 1;
        }
        rc = isurus_mq_ingest_mqtt(&cluster[leader_idx], wire, wire_len, t0 + 100u,
                                   &consumed, &delivered, puback, sizeof(puback), &puback_len);
        if (rc != ISURUS_MQ_OK || delivered != 3u || puback_len == 0u) {
            fprintf(stderr, "self-test: mqtt ingest failed (rc=%d deliv=%lu ack=%lu)\n",
                    rc, (unsigned long)delivered, (unsigned long)puback_len);
            free(cluster);
            return 1;
        }
    }

    /* 5. Ingest MQTT 5.0 $SYS PUBLISH (only $SYS/# must receive it) */
    {
        isurus_mqtt_publish pub;
        const char *topic = "$SYS/broker/uptime";
        const char *payload = "42";
        memset(&pub, 0, sizeof(pub));
        pub.protocol_level = ISURUS_MQTT_PROTO_50;
        pub.qos = 0u;
        pub.topic = topic;
        pub.topic_len = strlen(topic);
        pub.payload = (const uint8_t *)payload;
        pub.payload_len = strlen(payload);
        if (isurus_mqtt_encode_publish(&pub, wire, sizeof(wire), &wire_len) != ISURUS_MQTT_OK) {
            free(cluster);
            return 1;
        }
        rc = isurus_mq_ingest_mqtt(&cluster[leader_idx], wire, wire_len, t0 + 110u,
                                   &consumed, &delivered, NULL, 0u, NULL);
        if (rc != ISURUS_MQ_OK || delivered != 1u) {
            fprintf(stderr, "self-test: $SYS routing failed (rc=%d deliv=%lu)\n",
                    rc, (unsigned long)delivered);
            free(cluster);
            return 1;
        }
    }

    /* 6. Ingest NATS HPUB */
    {
        const char *hdr = "NATS/1.0\r\nX-Origin: edge-7\r\n\r\n";
        const char *payload = "{\"c\":25.0}";
        if (isurus_nats_encode_hpub("sensors.lab2.temp", 17u, NULL, 0u,
                                    (const uint8_t *)hdr, strlen(hdr),
                                    (const uint8_t *)payload, strlen(payload),
                                    wire, sizeof(wire), &wire_len) != ISURUS_NATS_OK) {
            fprintf(stderr, "self-test: nats hpub encode failed\n");
            free(cluster);
            return 1;
        }
        rc = isurus_mq_ingest_nats(&cluster[leader_idx], wire, wire_len, t0 + 120u,
                                   &consumed, &delivered);
        if (rc != ISURUS_MQ_OK || delivered != 3u) {
            fprintf(stderr, "self-test: nats hpub ingest failed (rc=%d deliv=%lu)\n",
                    rc, (unsigned long)delivered);
            free(cluster);
            return 1;
        }
    }

    /* 7. Ingest AMQP 0-9-1 Basic.Publish */
    {
        isurus_amqp_writer_t w;
        isurus_amqp_basic_publish_t pub;
        isurus_amqp_content_header_t chdr;
        const char *payload = "{\"c\":23.8}";
        isurus_amqp_writer_init(&w, wire, sizeof(wire));
        memset(&pub, 0, sizeof(pub));
        pub.exchange = isurus_amqp_str_from_cstr("isurus.topic");
        pub.routing_key = isurus_amqp_str_from_cstr("sensors.lab3.temp");
        memset(&chdr, 0, sizeof(chdr));
        chdr.body_size = (uint64_t)strlen(payload);
        if (isurus_amqp_encode_basic_publish(&w, 1u, &pub) != ISURUS_AMQP_OK ||
            isurus_amqp_encode_content_header_frame(&w, 1u, &chdr) != ISURUS_AMQP_OK ||
            isurus_amqp_write_content_body_frame(&w, 1u, (const uint8_t *)payload,
                                                 (uint32_t)strlen(payload), 0u) != ISURUS_AMQP_OK) {
            fprintf(stderr, "self-test: amqp encode failed\n");
            free(cluster);
            return 1;
        }
        rc = isurus_mq_ingest_amqp(&cluster[leader_idx], wire, w.pos, t0 + 130u,
                                   &consumed, &delivered);
        if (rc != ISURUS_MQ_OK || delivered != 3u) {
            fprintf(stderr, "self-test: amqp ingest failed (rc=%d deliv=%lu)\n",
                    rc, (unsigned long)delivered);
            free(cluster);
            return 1;
        }
    }

    /* 8. Flush and CRC32C-verify Kafka RecordBatch v2 */
    rc = isurus_mq_flush_kafka_batch(&cluster[leader_idx]);
    if (rc != ISURUS_MQ_OK || cluster[leader_idx].segment_count != 1u ||
        cluster[leader_idx].segments[0].record_count != 4) {
        fprintf(stderr, "self-test: kafka flush failed (rc=%d segs=%lu recs=%d)\n",
                rc, (unsigned long)cluster[leader_idx].segment_count,
                cluster[leader_idx].segments[0].record_count);
        free(cluster);
        return 1;
    }

    /* 9. Sync CRDT counters + HLC across cluster */
    for (i = 0u; i < 3u; i++) {
        if ((int)i != leader_idx) {
            (void)isurus_mq_merge_counters(&cluster[i], &cluster[leader_idx], t0 + 200u);
        }
    }
    for (i = 0u; i < 3u; i++) {
        if (isurus_gcounter_value(&cluster[i].published_cnt) != 4u ||
            isurus_gcounter_value(&cluster[i].delivered_cnt) != 10u ||
            isurus_gcounter_value(&cluster[i].kafka_records_cnt) != 4u) {
            fprintf(stderr, "self-test: CRDT mismatch on node %lu\n", (unsigned long)i);
            free(cluster);
            return 1;
        }
    }

    (void)sub_mqtt_wild;
    (void)sub_mqtt_sys;
    (void)sub_nats;
    (void)sub_amqp;

    printf("isurus-mq self-test PASS: leader=%d raft_log=%llu published=%llu delivered=%llu kafka_recs=%llu kafka_crc=0x%08X\n",
           leader_idx,
           (unsigned long long)log_idx,
           (unsigned long long)isurus_gcounter_value(&cluster[leader_idx].published_cnt),
           (unsigned long long)isurus_gcounter_value(&cluster[leader_idx].delivered_cnt),
           (unsigned long long)isurus_gcounter_value(&cluster[leader_idx].kafka_records_cnt),
           (unsigned)cluster[leader_idx].segments[0].crc);

    free(cluster);
    return 0;
}

static void handle_client(isurus_mq_broker_t *broker, isurus_mq_offset_store_t *offsets, int cfd) {
    uint8_t buf[8192];
    ssize_t n;
    size_t consumed = 0u, delivered = 0u;
    uint8_t puback[64];
    size_t puback_len = 0u;

    n = recv(cfd, buf, sizeof(buf) - 1u, 0);
    if (n <= 0) return;
    buf[n] = '\0';

    if ((size_t)n >= 7u && memcmp(buf, "COMMIT ", 7u) == 0) {
        char resp[256];
        if (offsets != NULL && offsets->initialized) {
            (void)isurus_mq_offset_handle_cmd(offsets, (const char *)buf, now_ms(), resp, sizeof(resp));
            (void)send(cfd, resp, strlen(resp), 0);
        } else {
            (void)send(cfd, "-ERR 'offset store disabled (pass --data-dir)'\r\n", 48u, 0);
        }
        return;
    } else if ((size_t)n >= 13u && memcmp(buf, "FETCH_OFFSET ", 13u) == 0) {
        char resp[256];
        if (offsets != NULL && offsets->initialized) {
            (void)isurus_mq_offset_handle_cmd(offsets, (const char *)buf, now_ms(), resp, sizeof(resp));
            (void)send(cfd, resp, strlen(resp), 0);
        } else {
            (void)send(cfd, "-ERR 'offset store disabled (pass --data-dir)'\r\n", 48u, 0);
        }
        return;
    } else if ((size_t)n >= 4u && (memcmp(buf, "PUB ", 4u) == 0 || memcmp(buf, "HPUB ", 5u) == 0)) {
        if (isurus_mq_ingest_nats(broker, buf, (size_t)n, now_ms(), &consumed, &delivered) == ISURUS_MQ_OK) {
            (void)send(cfd, "+OK\r\n", 5u, 0);
        } else {
            (void)send(cfd, "-ERR 'invalid NATS frame'\r\n", 27u, 0);
        }
    } else if ((size_t)n >= 4u && memcmp(buf, "PING", 4u) == 0) {
        (void)send(cfd, "PONG\r\n", 6u, 0);
    } else if ((buf[0] & 0xF0u) == 0x30u) {
        if (isurus_mq_ingest_mqtt(broker, buf, (size_t)n, now_ms(),
                                  &consumed, &delivered,
                                  puback, sizeof(puback), &puback_len) == ISURUS_MQ_OK) {
            if (puback_len > 0u) {
                (void)send(cfd, puback, puback_len, 0);
            }
        }
    } else if ((size_t)n >= 8u && memcmp(buf, "AMQP", 4u) == 0) {
        if ((size_t)n > 8u) {
            (void)isurus_mq_ingest_amqp(broker, buf + 8u, (size_t)n - 8u, now_ms(), &consumed, &delivered);
        }
    } else {
        (void)isurus_mq_ingest_amqp(broker, buf, (size_t)n, now_ms(), &consumed, &delivered);
    }

    if (broker->pending_count > 0u) {
        (void)isurus_mq_flush_kafka_batch(broker);
    }
}

static int run_server(int port, uint32_t node_id, const char *peers_spec, const char *data_dir) {
    isurus_mq_broker_t *broker;
    isurus_mq_offset_store_t *offsets = NULL;
    isurus_raft_net_t *rnet = NULL;
    char peer_hosts[ISURUS_RAFT_MAX_NODES][ISURUS_RAFT_NET_MAX_HOST];
    uint16_t peer_ports[ISURUS_RAFT_MAX_NODES];
    size_t peer_count = 1u;
    bool cluster_mode = (peers_spec != NULL && peers_spec[0] != '\0');
    int sfd;
    int opt = 1;
    struct sockaddr_in addr;

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "isurus-mq: invalid port %d\n", port);
        return 1;
    }

    if (cluster_mode) {
        if (isurus_raft_net_parse_peers(peers_spec, peer_hosts, peer_ports,
                                        ISURUS_RAFT_MAX_NODES, &peer_count) != ISURUS_RAFT_NET_OK) {
            fprintf(stderr, "isurus-mq: invalid --peers list: %s\n", peers_spec);
            return 1;
        }
        if (node_id >= (uint32_t)peer_count) {
            fprintf(stderr, "isurus-mq: --node-id %u out of range for %lu peers\n",
                    (unsigned)node_id, (unsigned long)peer_count);
            return 1;
        }
    } else {
        node_id = 0u;
    }

    broker = (isurus_mq_broker_t *)calloc(1u, sizeof(isurus_mq_broker_t));
    if (broker == NULL) {
        fprintf(stderr, "isurus-mq: out of memory\n");
        return 1;
    }
    if (isurus_mq_init(broker, node_id, (uint32_t)peer_count, now_ms()) != ISURUS_MQ_OK) {
        free(broker);
        return 1;
    }

    if (data_dir != NULL && data_dir[0] != '\0') {
        offsets = (isurus_mq_offset_store_t *)calloc(1u, sizeof(isurus_mq_offset_store_t));
        if (offsets == NULL || isurus_mq_offset_store_init(offsets, data_dir) != ISURUS_RAFT_NET_OK) {
            fprintf(stderr, "isurus-mq: failed to init offset store in %s\n", data_dir);
            free(offsets);
            free(broker);
            return 1;
        }
    }

    if (cluster_mode) {
        size_t i;
        rnet = (isurus_raft_net_t *)calloc(1u, sizeof(isurus_raft_net_t));
        if (rnet == NULL) {
            free(offsets);
            free(broker);
            return 1;
        }
        if (isurus_raft_net_listen(rnet, &broker->raft,
                                   peer_hosts[node_id], peer_ports[node_id],
                                   150u, 300u, 40u) != ISURUS_RAFT_NET_OK) {
            fprintf(stderr, "isurus-mq: failed to bind Raft TCP listener on %s:%u\n",
                    peer_hosts[node_id], (unsigned)peer_ports[node_id]);
            free(rnet);
            free(offsets);
            free(broker);
            return 1;
        }
        for (i = 0u; i < peer_count; i++) {
            if ((uint32_t)i != node_id) {
                isurus_raft_net_set_peer(rnet, (uint32_t)i, peer_hosts[i], peer_ports[i]);
            }
        }
    } else {
        (void)isurus_raft_tick(&broker->raft);
    }

    (void)isurus_mq_subscribe(broker, ISURUS_MQ_PROTO_MQTT, "default-mqtt", "#", 0u, NULL);
    (void)isurus_mq_subscribe(broker, ISURUS_MQ_PROTO_NATS, "default-nats", ">", 0u, NULL);

    sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        if (rnet != NULL) { isurus_raft_net_close(rnet); free(rnet); }
        free(offsets);
        free(broker);
        return 1;
    }
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sfd);
        if (rnet != NULL) { isurus_raft_net_close(rnet); free(rnet); }
        free(offsets);
        free(broker);
        return 1;
    }
    if (listen(sfd, 16) < 0) {
        perror("listen");
        close(sfd);
        if (rnet != NULL) { isurus_raft_net_close(rnet); free(rnet); }
        free(offsets);
        free(broker);
        return 1;
    }

    (void)signal(SIGINT, handle_sig);
    (void)signal(SIGTERM, handle_sig);
    if (cluster_mode) {
        printf("isurus-mq node %u/%lu listening on 127.0.0.1:%d (raft=%s:%u, data_dir=%s)\n",
               (unsigned)node_id, (unsigned long)peer_count, port,
               peer_hosts[node_id], (unsigned)isurus_raft_net_get_port(rnet),
               (data_dir != NULL) ? data_dir : "disabled");
    } else {
        printf("isurus-mq listening on 127.0.0.1:%d (MQTT 5.0 / NATS / AMQP 0-9-1 -> Kafka v2)\n", port);
    }
    fflush(stdout);

    while (g_running) {
        struct pollfd pfd;
        int prc;
        if (rnet != NULL) {
            (void)isurus_raft_net_poll(rnet, 15);
            (void)isurus_mq_apply_committed_raft(broker);
        }
        pfd.fd = sfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        prc = poll(&pfd, 1u, (rnet != NULL) ? 10 : 100);
        if (prc < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (prc > 0 && (pfd.revents & POLLIN)) {
            int cfd = accept(sfd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR) continue;
                perror("accept");
                break;
            }
            handle_client(broker, offsets, cfd);
            close(cfd);
        }
    }

    close(sfd);
    if (rnet != NULL) {
        isurus_raft_net_close(rnet);
        free(rnet);
    }
    printf("isurus-mq shutdown: published=%llu delivered=%llu kafka_segs=%lu\n",
           (unsigned long long)isurus_gcounter_value(&broker->published_cnt),
           (unsigned long long)isurus_gcounter_value(&broker->delivered_cnt),
           (unsigned long)broker->segment_count);
    free(offsets);
    free(broker);
    return 0;
}

int main(int argc, char **argv) {
    int port = 1883;
    uint32_t node_id = 0u;
    const char *peers = NULL;
    const char *data_dir = NULL;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--node-id") == 0 && i + 1 < argc) {
            node_id = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--peers") == 0 && i + 1 < argc) {
            peers = argv[++i];
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--self-test] [--port <N>] [--node-id <N>] [--peers <host:port,...>] [--data-dir <dir>]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    return run_server(port, node_id, peers, data_dir);
}
