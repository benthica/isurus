#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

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

static void test_redis_ttl_and_structures(void) {
    isurus_kv_server_t srv;
    isurus_kv_outbuf_t resp;
    const char* s1[3] = {"SET", "session:1", "tok123"};
    const char* ttl_missing[2] = {"TTL", "nope"};
    const char* ttl_none[2] = {"TTL", "session:1"};
    const char* exp_set[3] = {"EXPIRE", "session:1", "60"};
    const char* exp_zero[3] = {"EXPIRE", "session:1", "0"};
    const char* get_s1[2] = {"GET", "session:1"};
    const char* exp_missing[3] = {"EXPIRE", "nope", "10"};
    const char* incr1[2] = {"INCR", "hits"};
    const char* decr1[2] = {"DECR", "hits"};
    const char* set_str[3] = {"SET", "notint", "hello"};
    const char* incr_bad[2] = {"INCR", "notint"};
    const char* hset1[4] = {"HSET", "user:7", "name", "ada"};
    const char* hset2[4] = {"HSET", "user:7", "role", "admin"};
    const char* hset1_upd[4] = {"HSET", "user:7", "name", "grace"};
    const char* hget1[3] = {"HGET", "user:7", "name"};
    const char* hget_miss[3] = {"HGET", "user:7", "missing"};
    const char* hgetall[2] = {"HGETALL", "user:7"};
    const char* lpush1[3] = {"LPUSH", "q:jobs", "job1"};
    const char* lpush2[3] = {"LPUSH", "q:jobs", "job2"};
    const char* rpop1[2] = {"RPOP", "q:jobs"};
    const char* scan_all[3] = {"SCAN", "a", "z"};

    assert(isurus_kv_server_init(&srv, 128u, NULL, 0u) == ISURUS_KV_OK);

    /* TTL & EXPIRE */
    exec_resp(&srv, ttl_missing, 2u, &resp);
    assert(strcmp(resp.data, ":-2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, exp_missing, 3u, &resp);
    assert(strcmp(resp.data, ":0\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, s1, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, ttl_none, 2u, &resp);
    assert(strcmp(resp.data, ":-1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, exp_set, 3u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, ttl_none, 2u, &resp);
    assert(resp.data[0] == ':');
    assert(atoi(resp.data + 1) > 0 && atoi(resp.data + 1) <= 60);
    isurus_kv_outbuf_free(&resp);

    /* SET clears existing TTL */
    exec_resp(&srv, s1, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, ttl_none, 2u, &resp);
    assert(strcmp(resp.data, ":-1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    /* EXPIRE 0 immediately evicts */
    exec_resp(&srv, exp_zero, 3u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, get_s1, 2u, &resp);
    assert(strcmp(resp.data, "_\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, ttl_none, 2u, &resp);
    assert(strcmp(resp.data, ":-2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    /* INCR / DECR */
    exec_resp(&srv, incr1, 2u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, incr1, 2u, &resp);
    assert(strcmp(resp.data, ":2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, decr1, 2u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, decr1, 2u, &resp);
    assert(strcmp(resp.data, ":0\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, decr1, 2u, &resp);
    assert(strcmp(resp.data, ":-1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, set_str, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, incr_bad, 2u, &resp);
    assert(strncmp(resp.data, "-ERR ", 5u) == 0);
    isurus_kv_outbuf_free(&resp);

    /* HSET / HGET / HGETALL */
    exec_resp(&srv, hset1, 4u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, hset2, 4u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, hset1_upd, 4u, &resp);
    assert(strcmp(resp.data, ":0\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, hget1, 3u, &resp);
    assert(strcmp(resp.data, "$5\r\ngrace\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, hget_miss, 3u, &resp);
    assert(strcmp(resp.data, "_\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, hgetall, 2u, &resp);
    assert(strstr(resp.data, "*4\r\n") == resp.data);
    assert(strstr(resp.data, "name") != NULL);
    assert(strstr(resp.data, "grace") != NULL);
    assert(strstr(resp.data, "role") != NULL);
    assert(strstr(resp.data, "admin") != NULL);
    isurus_kv_outbuf_free(&resp);

    /* LPUSH / RPOP (FIFO order) */
    exec_resp(&srv, lpush1, 3u, &resp);
    assert(strcmp(resp.data, ":1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, lpush2, 3u, &resp);
    assert(strcmp(resp.data, ":2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    exec_resp(&srv, rpop1, 2u, &resp);
    assert(strcmp(resp.data, "$4\r\njob1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, rpop1, 2u, &resp);
    assert(strcmp(resp.data, "$4\r\njob2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, rpop1, 2u, &resp);
    assert(strcmp(resp.data, "_\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    /* SCAN must not leak internal TTL/hash/list metadata keys */
    exec_resp(&srv, scan_all, 3u, &resp);
    assert(strstr(resp.data, "hits") != NULL);
    assert(strstr(resp.data, "notint") != NULL);
    assert(strstr(resp.data, "admin") == NULL);
    isurus_kv_outbuf_free(&resp);

    /* Sweep expiration test with already-past timestamp */
    {
        uint8_t* tkey;
        size_t tlen = 0u;
        const char* sk[3] = {"SET", "temp:sweep", "bye"};
        const char* gk[2] = {"GET", "temp:sweep"};
        exec_resp(&srv, sk, 3u, &resp); isurus_kv_outbuf_free(&resp);
        tkey = isurus_kv_make_ttl_key((const uint8_t*)"temp:sweep", 10u, &tlen);
        assert(tkey != NULL);
        assert(isurus_kv_put(&srv, tkey, tlen, (const uint8_t*)"1000", 4u, NULL) == ISURUS_KV_OK);
        free(tkey);
        assert(isurus_kv_sweep_expired(&srv, 16u) == 1u);
        exec_resp(&srv, gk, 2u, &resp);
        assert(strcmp(resp.data, "_\r\n") == 0);
        isurus_kv_outbuf_free(&resp);
    }

    isurus_kv_server_free(&srv);
    printf("[PASS] test_redis_ttl_and_structures\n");
}

#if !defined(_WIN32)
static void remove_dir_recursive(const char* dir_path) {
    DIR* d = opendir(dir_path);
    struct dirent* ent;
    if (!d) {
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        char path[768];
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        snprintf(path, sizeof(path), "%s/%s", dir_path, ent->d_name);
        (void)unlink(path);
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static void test_disk_crash_recovery_and_sstable(void) {
    char tmpl[] = "/tmp/kv_crash_test_XXXXXX";
    char* dir = mkdtemp(tmpl);
    isurus_kv_server_t srv;
    isurus_kv_server_t reopened;
    isurus_kv_outbuf_t resp;
    isurus_lsm_wal_replay_report_t rep;
    char wal_path[768];
    int fd;
    struct stat st_before, st_after;
    const uint8_t torn_garbage[19] = {
        0x4Cu, 0x57u, 0x53u, 0x49u, /* ISWL magic */
        0xDEu, 0xADu, 0xBEu, 0xEFu, /* bad CRC */
        0x01u, 0x02u, 0x03u, 0x04u,
        0x05u, 0x06u, 0x07u, 0x08u,
        0x01u, 0x01u, 0x05u         /* truncated header */
    };
    const char* s1[3] = {"SET", "acct:1", "alice"};
    const char* incr[2] = {"INCR", "visits"};
    const char* hset[4] = {"HSET", "profile:1", "tier", "pro"};
    const char* lpush[3] = {"LPUSH", "tasks", "t1"};
    const char* compact[1] = {"COMPACT"};
    const char* s2[3] = {"SET", "acct:2", "bob"};
    const char* g1[2] = {"GET", "acct:1"};
    const char* g2[2] = {"GET", "acct:2"};
    const char* gv[2] = {"GET", "visits"};
    const char* gh[3] = {"HGET", "profile:1", "tier"};
    const char* rp[2] = {"RPOP", "tasks"};

    assert(dir != NULL);
    memset(&rep, 0, sizeof(rep));

    /* 1. Write committed entries to disk WAL */
    assert(isurus_kv_server_init_disk(&srv, dir, 128u, NULL, 0u, &rep) == ISURUS_KV_OK);
    exec_resp(&srv, s1, 3u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, incr, 2u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, incr, 2u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, hset, 4u, &resp); isurus_kv_outbuf_free(&resp);
    exec_resp(&srv, lpush, 3u, &resp); isurus_kv_outbuf_free(&resp);
    assert(srv.disk.fsync_count >= 5u);
    isurus_kv_server_free(&srv);

    /* 2. Append torn/corrupted trailing frame to wal.log */
    snprintf(wal_path, sizeof(wal_path), "%s/wal.log", dir);
    assert(stat(wal_path, &st_before) == 0);
    fd = open(wal_path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, torn_garbage, sizeof(torn_garbage)) == (ssize_t)sizeof(torn_garbage));
    close(fd);

    /* 3. Reopen server: verify torn tail is cleanly truncated and all committed state survives */
    memset(&rep, 0, sizeof(rep));
    assert(isurus_kv_server_init_disk(&reopened, dir, 128u, NULL, 0u, &rep) == ISURUS_KV_OK);
    assert(reopened.disk.last_had_torn_tail == 1);
    assert(reopened.disk.last_truncated_bytes == sizeof(torn_garbage));
    assert(stat(wal_path, &st_after) == 0);
    assert(st_after.st_size == st_before.st_size);

    exec_resp(&reopened, g1, 2u, &resp);
    assert(strcmp(resp.data, "$5\r\nalice\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&reopened, gv, 2u, &resp);
    assert(strcmp(resp.data, "$1\r\n2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&reopened, gh, 3u, &resp);
    assert(strcmp(resp.data, "$3\r\npro\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&reopened, rp, 2u, &resp);
    assert(strcmp(resp.data, "$2\r\nt1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    /* 4. COMPACT writes atomic SSTable + MANIFEST and truncates WAL, then add new key */
    exec_resp(&reopened, compact, 1u, &resp);
    assert(strcmp(resp.data, "+OK\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    assert(reopened.disk.sst_meta_count >= 1u);
    assert(reopened.disk.wal_bytes == 0u);
    exec_resp(&reopened, s2, 3u, &resp); isurus_kv_outbuf_free(&resp);
    isurus_kv_server_free(&reopened);

    /* 5. Reopen again: verify SSTable + MANIFEST + new WAL entry all survive */
    memset(&rep, 0, sizeof(rep));
    assert(isurus_kv_server_init_disk(&reopened, dir, 128u, NULL, 0u, &rep) == ISURUS_KV_OK);
    assert(reopened.disk.sst_meta_count >= 1u);
    assert(rep.records_replayed == 1u);
    exec_resp(&reopened, g1, 2u, &resp);
    assert(strcmp(resp.data, "$5\r\nalice\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&reopened, g2, 2u, &resp);
    assert(strcmp(resp.data, "$3\r\nbob\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    isurus_kv_server_free(&reopened);

    remove_dir_recursive(dir);
    printf("[PASS] test_disk_crash_recovery_and_sstable (truncated=%lu bytes)\n",
           (unsigned long)sizeof(torn_garbage));
}

static void test_fork_sigkill_persistence(void) {
    char tmpl[] = "/tmp/kv_crash_test_XXXXXX";
    char* dir = mkdtemp(tmpl);
    int pfd[2];
    pid_t pid;
    char ready_byte = 0;
    int status = 0;
    isurus_kv_server_t recovered;
    isurus_kv_outbuf_t resp;
    isurus_lsm_wal_replay_report_t rep;
    const char* gk[2] = {"GET", "durable:key"};
    const char* gc[2] = {"GET", "durable:cnt"};
    const char* gh[3] = {"HGET", "durable:h", "f1"};

    assert(dir != NULL);
    assert(pipe(pfd) == 0);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        isurus_kv_server_t child_srv;
        isurus_kv_outbuf_t cresp;
        const char* sk[3] = {"SET", "durable:key", "survived-kill9"};
        const char* ic[2] = {"INCR", "durable:cnt"};
        const char* hs[4] = {"HSET", "durable:h", "f1", "v1"};
        char ok = 1;
        close(pfd[0]);
        if (isurus_kv_server_init_disk(&child_srv, dir, 128u, NULL, 0u, NULL) != ISURUS_KV_OK) {
            _exit(2);
        }
        exec_resp(&child_srv, sk, 3u, &cresp); isurus_kv_outbuf_free(&cresp);
        exec_resp(&child_srv, ic, 2u, &cresp); isurus_kv_outbuf_free(&cresp);
        exec_resp(&child_srv, ic, 2u, &cresp); isurus_kv_outbuf_free(&cresp);
        exec_resp(&child_srv, hs, 4u, &cresp); isurus_kv_outbuf_free(&cresp);
        /* Signal parent after fsync'd writes, then spin waiting for SIGKILL */
        if (write(pfd[1], &ok, 1u) != 1) {
            _exit(3);
        }
        close(pfd[1]);
        for (;;) {
            pause();
        }
    }

    close(pfd[1]);
    assert(read(pfd[0], &ready_byte, 1u) == 1 && ready_byte == 1);
    close(pfd[0]);

    /* Hard crash child with SIGKILL (kill -9) */
    assert(kill(pid, SIGKILL) == 0);
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

    /* Reopen in parent and verify 100% committed state survived */
    memset(&rep, 0, sizeof(rep));
    assert(isurus_kv_server_init_disk(&recovered, dir, 128u, NULL, 0u, &rep) == ISURUS_KV_OK);
    assert(rep.records_replayed == 4u);
    assert(!rep.had_torn_tail);

    exec_resp(&recovered, gk, 2u, &resp);
    assert(strcmp(resp.data, "$14\r\nsurvived-kill9\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&recovered, gc, 2u, &resp);
    assert(strcmp(resp.data, "$1\r\n2\r\n") == 0);
    isurus_kv_outbuf_free(&resp);
    exec_resp(&recovered, gh, 3u, &resp);
    assert(strcmp(resp.data, "$2\r\nv1\r\n") == 0);
    isurus_kv_outbuf_free(&resp);

    isurus_kv_server_free(&recovered);
    remove_dir_recursive(dir);
    printf("[PASS] test_fork_sigkill_persistence (SIGKILL recovery verified)\n");
}
#endif /* !_WIN32 */

int main(void) {
    test_resp3_framing_and_errors();
    test_lz4_transparent_compression();
    test_wal_recovery_and_compaction();
    test_sharding_and_metrics();
    test_redis_ttl_and_structures();
#if !defined(_WIN32)
    test_disk_crash_recovery_and_sstable();
    test_fork_sigkill_persistence();
#endif
    printf("ALL isurus-kv product tests PASSED\n");
    return 0;
}
