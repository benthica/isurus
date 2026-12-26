#include "isurus_rt.h"
#include "isurus_consistent_hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond, msg) do {                                         \
    g_checks++;                                                       \
    if (!(cond)) {                                                    \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        return 1;                                                     \
    }                                                                 \
} while (0)

static int test_jump_hash(void) {
    const int32_t n = 10;
    const uint64_t total_keys = 100000ULL;
    uint64_t counts[10];
    uint64_t moved = 0;
    uint64_t moved_to_new = 0;
    uint64_t k;
    int32_t i;

    memset(counts, 0, sizeof(counts));

    /* Invalid and trivial bucket counts */
    CHECK(isurus_chash_jump(42ULL, 0) == -1, "jump num_buckets=0 must return -1");
    CHECK(isurus_chash_jump(42ULL, -1) == -1, "jump num_buckets=-1 must return -1");
    CHECK(isurus_chash_jump(42ULL, -100) == -1, "jump num_buckets=-100 must return -1");
    CHECK(isurus_chash_jump(0ULL, 1) == 0, "jump num_buckets=1 must return 0");
    CHECK(isurus_chash_jump(0xDEADBEEFCAFEBABEULL, 1) == 0, "jump num_buckets=1 always 0");

    /* Determinism, uniformity, and minimal movement N -> N+1 */
    for (k = 0; k < total_keys; k++) {
        uint64_t key = isurus_chash_splitmix64(k);
        int32_t b1 = isurus_chash_jump(key, n);
        int32_t b2 = isurus_chash_jump(key, n);
        int32_t b_next = isurus_chash_jump(key, n + 1);

        CHECK(b1 == b2, "jump must be deterministic");
        CHECK(b1 >= 0 && b1 < n, "jump bucket out of range [0, N-1]");
        CHECK(b_next >= 0 && b_next < n + 1, "jump bucket out of range [0, N]");
        counts[b1]++;

        if (b_next != b1) {
            moved++;
            CHECK(b_next == n, "jump N->N+1 must only move keys to new bucket N");
            moved_to_new++;
        }
    }

    /* Expected per-bucket count: 10000; allow +/- 5% */
    for (i = 0; i < n; i++) {
        CHECK(counts[i] >= 9500ULL && counts[i] <= 10500ULL,
              "jump distribution uniformity within +/-5%");
    }

    /* Expected moved fraction: 1/(N+1) = 1/11 ~= 9091 keys; allow [8500, 9700] */
    CHECK(moved == moved_to_new, "all moved keys landed on bucket N");
    CHECK(moved >= 8500ULL && moved <= 9700ULL,
          "jump N->N+1 movement fraction close to 1/(N+1)");

    printf("  [PASS] jump_hash (moved=%llu/%llu, expected ~%llu)\n",
           (unsigned long long)moved,
           (unsigned long long)total_keys,
           (unsigned long long)(total_keys / (uint64_t)(n + 1)));
    return 0;
}

static int test_ketama_errors(void) {
    isurus_chash_ring_t ring;
    const char* out = NULL;
    const char* reps[4];
    size_t out_count = 99;

    CHECK(isurus_chash_ring_init(NULL, 160) == ISURUS_CHASH_ERR_ARG,
          "ring_init NULL must fail");
    CHECK(isurus_chash_ring_init(&ring, 0) == ISURUS_CHASH_OK,
          "ring_init default vnodes must succeed");
    CHECK(isurus_chash_ring_node_count(&ring) == 0, "empty ring node_count == 0");
    CHECK(isurus_chash_ring_vnode_count(&ring) == 0, "empty ring vnode_count == 0");

    CHECK(isurus_chash_ring_get_hash(&ring, 123ULL, &out) == ISURUS_CHASH_ERR_EMPTY,
          "empty ring get_hash returns ERR_EMPTY");
    CHECK(isurus_chash_ring_get_str(&ring, "k", &out) == ISURUS_CHASH_ERR_EMPTY,
          "empty ring get_str returns ERR_EMPTY");
    CHECK(isurus_chash_ring_get(&ring, "k", 1, &out) == ISURUS_CHASH_ERR_EMPTY,
          "empty ring get returns ERR_EMPTY");
    CHECK(isurus_chash_ring_get_replicas_str(&ring, "k", 3, reps, &out_count) == ISURUS_CHASH_ERR_EMPTY,
          "empty ring get_replicas returns ERR_EMPTY");
    CHECK(out_count == 0, "empty ring get_replicas sets out_count=0");

    /* k==0 succeeds with 0 replicas even on empty ring */
    CHECK(isurus_chash_ring_get_replicas_str(&ring, "k", 0, NULL, &out_count) == ISURUS_CHASH_OK,
          "get_replicas k==0 returns OK");
    CHECK(out_count == 0, "get_replicas k==0 sets out_count=0");

    /* Invalid add/remove args */
    CHECK(isurus_chash_ring_add(&ring, NULL, 1) == ISURUS_CHASH_ERR_ARG,
          "add NULL node_id fails");
    CHECK(isurus_chash_ring_add(&ring, "", 1) == ISURUS_CHASH_ERR_ARG,
          "add empty node_id fails");
    CHECK(isurus_chash_ring_add(&ring, "n1", 0) == ISURUS_CHASH_ERR_ARG,
          "add weight=0 fails");
    CHECK(isurus_chash_ring_add(&ring, "n1", 1) == ISURUS_CHASH_OK,
          "add valid node succeeds");
    CHECK(isurus_chash_ring_add(&ring, "n1", 2) == ISURUS_CHASH_ERR_EXISTS,
          "duplicate add returns ERR_EXISTS");
    CHECK(isurus_chash_ring_remove(&ring, "missing") == ISURUS_CHASH_ERR_NOT_FOUND,
          "remove missing node returns ERR_NOT_FOUND");
    CHECK(isurus_chash_ring_remove(&ring, "n1") == ISURUS_CHASH_OK,
          "remove existing node succeeds");
    CHECK(isurus_chash_ring_get_str(&ring, "k", &out) == ISURUS_CHASH_ERR_EMPTY,
          "ring empty again after removing sole node");

    isurus_chash_ring_free(&ring);
    printf("  [PASS] ketama_errors\n");
    return 0;
}

static int find_name_idx(const char* name, const char* const* names, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(name, names[i]) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int test_ketama_uniformity_and_replicas(void) {
    static const char* const nodes[5] = {
        "shard-alpha", "shard-beta", "shard-gamma", "shard-delta", "shard-epsilon"
    };
    const size_t n = 5;
    const size_t total_keys = 50000;
    uint64_t counts[5];
    isurus_chash_ring_t ring;
    size_t i;

    memset(counts, 0, sizeof(counts));
    CHECK(isurus_chash_ring_init(&ring, 160) == ISURUS_CHASH_OK, "ring init ok");
    for (i = 0; i < n; i++) {
        CHECK(isurus_chash_ring_add(&ring, nodes[i], 1) == ISURUS_CHASH_OK, "add equal node");
    }
    CHECK(isurus_chash_ring_node_count(&ring) == 5, "node_count == 5");
    CHECK(isurus_chash_ring_vnode_count(&ring) == 800, "vnode_count == 800");

    for (i = 0; i < total_keys; i++) {
        char keybuf[32];
        const char* owner = NULL;
        const char* reps[8];
        size_t rcount = 0;
        size_t a, b;
        int idx;

        snprintf(keybuf, sizeof(keybuf), "item:%lu", (unsigned long)i);
        CHECK(isurus_chash_ring_get_str(&ring, keybuf, &owner) == ISURUS_CHASH_OK,
              "ring get_str ok");
        idx = find_name_idx(owner, nodes, n);
        CHECK(idx >= 0, "owner must be known node");
        counts[idx]++;

        if (i < 1000) {
            /* Request k=3 replicas: must be distinct and start with owner */
            CHECK(isurus_chash_ring_get_replicas_str(&ring, keybuf, 3, reps, &rcount) == ISURUS_CHASH_OK,
                  "get_replicas k=3 ok");
            CHECK(rcount == 3, "get_replicas k=3 returns 3");
            CHECK(strcmp(reps[0], owner) == 0, "first replica matches get()");
            for (a = 0; a < rcount; a++) {
                for (b = a + 1; b < rcount; b++) {
                    CHECK(strcmp(reps[a], reps[b]) != 0,
                          "replicas must be distinct physical nodes");
                }
            }

            /* Request k=8 > n=5: capped at 5 distinct physical nodes */
            CHECK(isurus_chash_ring_get_replicas_str(&ring, keybuf, 8, reps, &rcount) == ISURUS_CHASH_OK,
                  "get_replicas k>N ok");
            CHECK(rcount == n, "get_replicas k>N capped at N");
            for (a = 0; a < rcount; a++) {
                for (b = a + 1; b < rcount; b++) {
                    CHECK(strcmp(reps[a], reps[b]) != 0,
                          "all N replicas must be distinct physical nodes");
                }
            }
        }
    }

    /* Expected per-node: 10000; with 160 vnodes allow [7500, 12500] */
    for (i = 0; i < n; i++) {
        CHECK(counts[i] >= 7500ULL && counts[i] <= 12500ULL,
              "ketama equal-weight distribution reasonable");
    }

    isurus_chash_ring_free(&ring);
    printf("  [PASS] ketama_uniformity_and_replicas (%llu, %llu, %llu, %llu, %llu)\n",
           (unsigned long long)counts[0],
           (unsigned long long)counts[1],
           (unsigned long long)counts[2],
           (unsigned long long)counts[3],
           (unsigned long long)counts[4]);
    return 0;
}

static int test_ketama_weights_and_churn(void) {
    static const char* const wnodes[3] = {"small", "medium", "large"};
    uint64_t wcounts[3] = {0, 0, 0};
    isurus_chash_ring_t ring;
    size_t i;
    const size_t total_keys = 70000;

    /* Weight proportionality: 1 : 2 : 4 */
    CHECK(isurus_chash_ring_init(&ring, 200) == ISURUS_CHASH_OK, "wring init");
    CHECK(isurus_chash_ring_add(&ring, wnodes[0], 1) == ISURUS_CHASH_OK, "add w=1");
    CHECK(isurus_chash_ring_add(&ring, wnodes[1], 2) == ISURUS_CHASH_OK, "add w=2");
    CHECK(isurus_chash_ring_add(&ring, wnodes[2], 4) == ISURUS_CHASH_OK, "add w=4");

    for (i = 0; i < total_keys; i++) {
        char keybuf[32];
        const char* owner = NULL;
        int idx;
        snprintf(keybuf, sizeof(keybuf), "wkey:%lu", (unsigned long)i);
        CHECK(isurus_chash_ring_get_str(&ring, keybuf, &owner) == ISURUS_CHASH_OK,
              "weighted get_str ok");
        idx = find_name_idx(owner, wnodes, 3);
        CHECK(idx >= 0, "weighted owner valid");
        wcounts[idx]++;
    }

    /* Expected: ~10000, ~20000, ~40000 */
    CHECK(wcounts[0] >= 7500ULL && wcounts[0] <= 12500ULL, "weight 1 share ~1/7");
    CHECK(wcounts[1] >= 16500ULL && wcounts[1] <= 23500ULL, "weight 2 share ~2/7");
    CHECK(wcounts[2] >= 35500ULL && wcounts[2] <= 44500ULL, "weight 4 share ~4/7");
    isurus_chash_ring_free(&ring);

    /* Removal churn: 10 equal nodes, remove 1 -> ~1/10 keys move */
    {
        char names[10][16];
        const size_t n = 10;
        const size_t churn_keys = 20000;
        char before[20000][16];
        size_t moved = 0;
        size_t moved_unexpected = 0;

        CHECK(isurus_chash_ring_init(&ring, 160) == ISURUS_CHASH_OK, "churn ring init");
        for (i = 0; i < n; i++) {
            snprintf(names[i], sizeof(names[i]), "node-%lu", (unsigned long)i);
            CHECK(isurus_chash_ring_add(&ring, names[i], 1) == ISURUS_CHASH_OK, "add churn node");
        }
        for (i = 0; i < churn_keys; i++) {
            char keybuf[32];
            const char* owner = NULL;
            snprintf(keybuf, sizeof(keybuf), "ck:%lu", (unsigned long)i);
            CHECK(isurus_chash_ring_get_str(&ring, keybuf, &owner) == ISURUS_CHASH_OK,
                  "churn before lookup");
            strncpy(before[i], owner, sizeof(before[i]) - 1);
            before[i][sizeof(before[i]) - 1] = '\0';
        }

        CHECK(isurus_chash_ring_remove(&ring, "node-3") == ISURUS_CHASH_OK,
              "remove node-3");
        CHECK(isurus_chash_ring_node_count(&ring) == 9, "node_count == 9 after removal");

        for (i = 0; i < churn_keys; i++) {
            char keybuf[32];
            const char* owner = NULL;
            snprintf(keybuf, sizeof(keybuf), "ck:%lu", (unsigned long)i);
            CHECK(isurus_chash_ring_get_str(&ring, keybuf, &owner) == ISURUS_CHASH_OK,
                  "churn after lookup");
            CHECK(strcmp(owner, "node-3") != 0, "removed node never returned");
            if (strcmp(owner, before[i]) != 0) {
                moved++;
                if (strcmp(before[i], "node-3") != 0) {
                    moved_unexpected++;
                }
            }
        }

        CHECK(moved_unexpected == 0,
              "removing node-3 must only move keys that belonged to node-3");
        /* Expected ~2000 (1/10); allow [1400, 2600] */
        CHECK(moved >= 1400 && moved <= 2600,
              "removal churn ~1/N");

        isurus_chash_ring_free(&ring);
        printf("  [PASS] ketama_weights_and_churn (w=%llu:%llu:%llu, churn=%lu/%lu)\n",
               (unsigned long long)wcounts[0],
               (unsigned long long)wcounts[1],
               (unsigned long long)wcounts[2],
               (unsigned long)moved,
               (unsigned long)churn_keys);
    }
    return 0;
}

static int test_hrw_rendezvous(void) {
    static const char* const nodes_a[6] = {
        "us-east-1a", "us-east-1b", "us-west-2a", "eu-west-1a", "ap-south-1a", "ap-se-1a"
    };
    static const char* const nodes_b[6] = {
        "ap-se-1a", "eu-west-1a", "us-west-2a", "ap-south-1a", "us-east-1b", "us-east-1a"
    };
    static const char* const nodes_minus[5] = {
        "us-east-1a", "us-east-1b", "eu-west-1a", "ap-south-1a", "ap-se-1a"
    };
    const char* pick_a = NULL;
    const char* pick_b = NULL;
    size_t idx_a = 0;
    const char* top_a[8];
    const char* top_b[8];
    size_t cnt_a = 0, cnt_b = 0;
    size_t i, j;
    size_t moved = 0, moved_unexpected = 0;
    const size_t total_keys = 12000;

    /* Empty & arg errors */
    CHECK(isurus_chash_hrw_pick("k", 1, NULL, 0, NULL, &pick_a) == ISURUS_CHASH_ERR_EMPTY,
          "hrw_pick empty returns ERR_EMPTY");
    CHECK(isurus_chash_hrw_top_k("k", 1, NULL, 0, 3, NULL, top_a, &cnt_a) == ISURUS_CHASH_ERR_EMPTY,
          "hrw_top_k empty returns ERR_EMPTY");
    CHECK(cnt_a == 0, "hrw_top_k empty sets out_count=0");
    CHECK(isurus_chash_hrw_top_k("k", 1, nodes_a, 6, 0, NULL, NULL, &cnt_a) == ISURUS_CHASH_OK,
          "hrw_top_k k=0 returns OK");
    CHECK(cnt_a == 0, "hrw_top_k k=0 sets out_count=0");

    /* Permutation invariance, top-k distinctness, minimal disruption */
    for (i = 0; i < total_keys; i++) {
        char keybuf[32];
        const char* pick_minus = NULL;
        size_t klen;

        snprintf(keybuf, sizeof(keybuf), "hrw:%lu", (unsigned long)i);
        klen = strlen(keybuf);

        CHECK(isurus_chash_hrw_pick(keybuf, klen, nodes_a, 6, &idx_a, &pick_a) == ISURUS_CHASH_OK,
              "hrw_pick a ok");
        CHECK(strcmp(nodes_a[idx_a], pick_a) == 0, "hrw_pick idx matches node");
        CHECK(isurus_chash_hrw_pick(keybuf, klen, nodes_b, 6, NULL, &pick_b) == ISURUS_CHASH_OK,
              "hrw_pick b ok");
        CHECK(strcmp(pick_a, pick_b) == 0, "hrw_pick must be permutation-invariant");

        if (i < 500) {
            CHECK(isurus_chash_hrw_top_k(keybuf, klen, nodes_a, 6, 4, NULL, top_a, &cnt_a) == ISURUS_CHASH_OK,
                  "hrw_top_k a ok");
            CHECK(isurus_chash_hrw_top_k(keybuf, klen, nodes_b, 6, 4, NULL, top_b, &cnt_b) == ISURUS_CHASH_OK,
                  "hrw_top_k b ok");
            CHECK(cnt_a == 4 && cnt_b == 4, "hrw_top_k returns k");
            CHECK(strcmp(top_a[0], pick_a) == 0, "top_k[0] matches pick");
            for (j = 0; j < cnt_a; j++) {
                size_t m;
                CHECK(strcmp(top_a[j], top_b[j]) == 0,
                      "hrw_top_k must be permutation-invariant");
                for (m = j + 1; m < cnt_a; m++) {
                    CHECK(strcmp(top_a[j], top_a[m]) != 0,
                          "hrw_top_k entries must be distinct");
                }
            }
        }

        CHECK(isurus_chash_hrw_pick(keybuf, klen, nodes_minus, 5, NULL, &pick_minus) == ISURUS_CHASH_OK,
              "hrw_pick minus ok");
        if (strcmp(pick_minus, pick_a) != 0) {
            moved++;
            if (strcmp(pick_a, "us-west-2a") != 0) {
                moved_unexpected++;
            }
        }
    }

    CHECK(moved_unexpected == 0,
          "removing us-west-2a must only move keys mapped to us-west-2a");
    /* Expected ~2000 (1/6); allow [1600, 2400] */
    CHECK(moved >= 1600 && moved <= 2400, "hrw removal churn ~1/6");

    /* Heap path test (k > 64) */
    {
        char big_names[80][16];
        const char* big_ptrs[80];
        const char* big_out[70];
        size_t big_idx[70];
        size_t big_count = 0;

        for (i = 0; i < 80; i++) {
            snprintf(big_names[i], sizeof(big_names[i]), "srv-%02lu", (unsigned long)i);
            big_ptrs[i] = big_names[i];
        }
        CHECK(isurus_chash_hrw_top_k("big-key", 7, big_ptrs, 80, 70, big_idx, big_out, &big_count) == ISURUS_CHASH_OK,
              "hrw_top_k k=70 heap path ok");
        CHECK(big_count == 70, "hrw_top_k k=70 returns 70");
        for (i = 0; i < big_count; i++) {
            CHECK(strcmp(big_ptrs[big_idx[i]], big_out[i]) == 0, "big_idx matches big_out");
            for (j = i + 1; j < big_count; j++) {
                CHECK(big_idx[i] != big_idx[j], "big_idx entries distinct");
            }
        }
    }

    printf("  [PASS] hrw_rendezvous (churn=%lu/%lu)\n",
           (unsigned long)moved,
           (unsigned long)total_keys);
    return 0;
}

int main(void) {
    printf("Running isurus_consistent_hash.h tests (co-included with isurus_rt.h)...\n");
    if (test_jump_hash() != 0) return 1;
    if (test_ketama_errors() != 0) return 1;
    if (test_ketama_uniformity_and_replicas() != 0) return 1;
    if (test_ketama_weights_and_churn() != 0) return 1;
    if (test_hrw_rendezvous() != 0) return 1;
    printf("ALL PASSED (%d assertions)\n", g_checks);
    return 0;
}
