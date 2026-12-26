#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kv_server.h"

static void encode_cmd(const char* const* parts, size_t nparts, isurus_kv_outbuf_t* out) {
    size_t i;
    assert(isurus_kv_resp_array_hdr(out, nparts) == ISURUS_KV_OK);
    for (i = 0u; i < nparts; i++) {
        assert(isurus_kv_resp_bulk(out, parts[i], strlen(parts[i])) == ISURUS_KV_OK);
    }
}

static void exec_resp(isurus_kv_server_t* srv,
                      const char* const* parts,
                      size_t nparts,
                      isurus_kv_outbuf_t* resp) {
    isurus_kv_outbuf_t req;
    size_t consumed = 0u;
    int rc;

    isurus_kv_outbuf_init(&req);
    isurus_kv_outbuf_init(resp);
    encode_cmd(parts, nparts, &req);
    rc = isurus_kv_dispatch_resp(srv, (const uint8_t*)req.data, req.len, &consumed, resp);
    assert(rc == ISURUS_KV_OK);
    assert(consumed == req.len);
    isurus_kv_outbuf_free(&req);
}

static void test_resp3_framing_and_errors(void) {
    isurus_kv_server_t srv;
    isurus_kv_outbuf_t resp;
    size_t consumed = 0u;
    const char* ping_lower[1] = {"ping"};
    const char* ping_echo[2] = {"PING", "hello-kv"};
    const char* bad_set[2] = {"SET", "onlykey"};
    const char* bad_cmd[1] = {"FOOBAR"};
    const char* partial = "*1\r\n$4\r\nPI";
    const char* non_arr = "+PING\r\n";

    assert(isurus_kv_server_init(&srv, 128u, NULL, 0u) == ISURUS_KV_OK);

    /* Case-insensitive PING */
    exec_resp(&srv, ping_lower, 1u, &resp);
    assert(strcmp(resp.data, "+PONG\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    /* PING with echo */
    exec_resp(&srv, ping_echo, 2u, &resp);
    assert(strcmp(resp.data, "$8\r\nhello-kv\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    /* Incomplete frame */
    isurus_kv_outbuf_init(&resp);
    assert(isurus_kv_dispatch_resp(&srv, (const uint8_t*)partial, strlen(partial),
                                   &consumed, &resp) == ISURUS_RESP_INCOMPLETE);
    assert(consumed == 0u);
    isurus_kv_outbuf_free(&resp);

    /* Non-array frame */
    isurus_kv_outbuf_init(&resp);
    assert(isurus_kv_dispatch_resp(&srv, (const uint8_t*)non_arr, strlen(non_arr),
                                   &consumed, &resp) == ISURUS_KV_ERR_ARG);
    assert(strncmp(resp.data, "-ERR ", 5u) == 0);
    isurus_kv_outbuf_free(&resp);

    /* Wrong arity */
    exec_resp(&srv, bad_set, 2u, &resp);
    assert(strncmp(resp.data, "-ERR ", 5u) == 0);
    isurus_kv_outbuf_free(&resp);

    /* Unknown command */
    exec_resp(&srv, bad_cmd, 1u, &resp);
    assert(strncmp(resp.data, "-ERR ", 5u) == 0);
    isurus_kv_outbuf_free(&resp);

    isurus_kv_server_free(&srv);
    printf("[PASS] test_resp3_framing_and_errors\n");
}

static void test_lz4_transparent_compression(void) {
    isurus_kv_server_t srv;
    isurus_kv_outbuf_t resp;
    char big[4096];
    size_t i;
    int compressed = 0;
    uint8_t* got = NULL;
    size_t got_len = 0u;

    assert(isurus_kv_server_init(&srv, 64u, NULL, 0u) == ISURUS_KV_OK);

    /* Small value stays raw */
    assert(isurus_kv_put(&srv, (const uint8_t*)"tiny", 4u,
                         (const uint8_t*)"abc", 3u, &compressed) == ISURUS_KV_OK);
    assert(compressed == 0);

    /* Large compressible value uses LZ4 */
    for (i = 0u; i + 1u < sizeof(big); i++) {
        big[i] = (char)('0' + (i % 8u));
    }
    big[sizeof(big) - 1u] = '\0';
    assert(isurus_kv_put(&srv, (const uint8_t*)"big", 3u,
                         (const uint8_t*)big, strlen(big), &compressed) == ISURUS_KV_OK);
    assert(compressed == 1);
    assert(srv.compressed_puts == 1u);
    assert(srv.bytes_saved > 2000u);

    /* GET roundtrip */
    assert(isurus_kv_get(&srv, (const uint8_t*)"big", 3u, &got, &got_len) == ISURUS_KV_OK);
    assert(got_len == strlen(big));
    assert(memcmp(got, big, got_len) == 0);
    free(got);

    /* RESP3 GET roundtrip */
    {
        const char* get_cmd[2] = {"GET", "big"};
        exec_resp(&srv, get_cmd, 2u, &resp);
        assert(strstr(resp.data, "$4095\r\n") == resp.data);
        assert(strstr(resp.data, big) != NULL);
        isurus_kv_outbuf_free(&resp);
    }

    isurus_kv_server_free(&srv);
    printf("[PASS] test_lz4_transparent_compression\n");
}

static void test_wal_recovery_and_compaction(void) {
    isurus_kv_server_t src;
    isurus_kv_server_t dst;
    isurus_kv_outbuf_t resp;
    isurus_lsm_wal_replay_report_t rep;
    const char* s1[3] = {"SET", "k:01", "v1"};
    const char* s2[3] = {"SET", "k:02", "v2"};
    const char* s3[3] = {"SET", "k:03", "v3"};
    const char* d2[2] = {"DEL", "k:02"};
    const char* d2_again[2] = {"DEL", "k:02"};
    const char* compact[1] = {"COMPACT"};
    const char* s4[3] = {"SET", "k:04", "v4"};
    const char* scan_all[3] = {"SCAN", "k:01", "k:99"};
    uint8_t* got = NULL;
    size_t got_len = 0u;

    assert(isurus_kv_server_init(&src, 64u, NULL, 0u) == ISURUS_KV_OK);
    exec_resp(&src, s1, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&src, s2, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&src, s3, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&src, d2, 2u, &resp); assert(strcmp(resp.data, ":1\r\n") == 0); isurus_kv_outbuf_free(&resp);
    exec_resp(&src, d2_again, 2u, &resp); assert(strcmp(resp.data, ":0\r\n") == 0); isurus_kv_outbuf_free(&resp);

    /* Compact flushes MemTable and drops tombstone at bottom level */
    exec_resp(&src, compact, 1u, &resp); assert(strcmp(resp.data, "+OK\r\n") == 0); isurus_kv_outbuf_free(&resp);
    assert(src.db.memtable.len == 0u);
    assert(src.compactions_done == 1u);

    /* Insert k:04 into fresh MemTable so SCAN merges MemTable + SSTable */
    exec_resp(&src, s4, 3u, &resp); isurus_kv_outbuf_free(&resp);

    exec_resp(&src, scan_all, 3u, &resp);
    assert(strstr(resp.data, "*6\r\n") == resp.data); /* 3 live pairs: k:01, k:03, k:04 */
    assert(strstr(resp.data, "k:01") != NULL);
    assert(strstr(resp.data, "k:02") == NULL);
    assert(strstr(resp.data, "k:03") != NULL);
    assert(strstr(resp.data, "k:04") != NULL);
    isurus_kv_outbuf_free(&resp);

    /* Replay WAL into fresh instance */
    assert(isurus_kv_server_init(&dst, 64u, NULL, 0u) == ISURUS_KV_OK);
    assert(isurus_kv_recover_from_wal(&dst, src.db.wal.data, src.db.wal.len, &rep) == ISURUS_KV_OK);
    assert(rep.records_replayed == 6u);
    assert(rep.max_seq == 6u);
    assert(!rep.had_torn_tail);

    assert(isurus_kv_get(&dst, (const uint8_t*)"k:01", 4u, &got, &got_len) == ISURUS_KV_OK);
    assert(got_len == 2u && memcmp(got, "v1", 2u) == 0);
    free(got);
    assert(isurus_kv_get(&dst, (const uint8_t*)"k:02", 4u, &got, &got_len) == ISURUS_KV_NOT_FOUND);
    assert(isurus_kv_get(&dst, (const uint8_t*)"k:04", 4u, &got, &got_len) == ISURUS_KV_OK);
    assert(got_len == 2u && memcmp(got, "v4", 2u) == 0);
    free(got);

    isurus_kv_server_free(&dst);
    isurus_kv_server_free(&src);
    printf("[PASS] test_wal_recovery_and_compaction\n");
}

static void test_sharding_and_metrics(void) {
    static const char* const nodes[4] = {"kv-a", "kv-b", "kv-c", "kv-d"};
    isurus_kv_server_t srv;
    isurus_kv_outbuf_t resp1, resp2, info;
    const char* shard_cmd[2] = {"SHARD", "order:42"};
    const char* info_cmd[1] = {"INFO"};
    int hits[4] = {0, 0, 0, 0};
    int i;

    assert(isurus_kv_server_init(&srv, 128u, nodes, 4u) == ISURUS_KV_OK);

    /* Deterministic routing */
    exec_resp(&srv, shard_cmd, 2u, &resp1);
    exec_resp(&srv, shard_cmd, 2u, &resp2);
    assert(strcmp(resp1.data, resp2.data) == 0);
    assert(strstr(resp1.data, "kv-") != NULL);
    isurus_kv_outbuf_free(&resp1);
    isurus_kv_outbuf_free(&resp2);

    /* Distribution across all 4 shards */
    for (i = 0; i < 200; i++) {
        char kbuf[32];
        const char* node = NULL;
        int n = snprintf(kbuf, sizeof(kbuf), "tenant:%d:item:%d", i % 17, i);
        assert(n > 0);
        assert(isurus_kv_shard(&srv, (const uint8_t*)kbuf, (size_t)n, &node) == ISURUS_KV_OK);
        if (strcmp(node, "kv-a") == 0) hits[0]++;
        else if (strcmp(node, "kv-b") == 0) hits[1]++;
        else if (strcmp(node, "kv-c") == 0) hits[2]++;
        else if (strcmp(node, "kv-d") == 0) hits[3]++;
    }
    for (i = 0; i < 4; i++) {
        assert(hits[i] > 10);
    }

    /* INFO returns Prometheus exposition text */
    exec_resp(&srv, info_cmd, 1u, &info);
    assert(strstr(info.data, "# TYPE isurus_kv_commands_total counter") != NULL);
    assert(strstr(info.data, "isurus_kv_wal_bytes") != NULL);
    assert(strstr(info.data, "isurus_kv_sstable_count") != NULL);
    isurus_kv_outbuf_free(&info);

    isurus_kv_server_free(&srv);
    printf("[PASS] test_sharding_and_metrics (dist=%d/%d/%d/%d)\n",
           hits[0], hits[1], hits[2], hits[3]);
}

int main(void) {
    test_resp3_framing_and_errors();
    test_lz4_transparent_compression();
    test_wal_recovery_and_compaction();
    test_sharding_and_metrics();
    printf("ALL isurus-kv product tests PASSED\n");
    return 0;
}
