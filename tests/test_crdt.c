#include "isurus_rt.h"
#include "isurus_crdt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CRDT_CHECK(cond, msg)                                                 \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

/* Deterministic xorshift64 PRNG for property tests */
static uint64_t rng_next(uint64_t* state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

/* --- Test 1: Hybrid Logical Clock (HLC) causality, skew, and total order --- */
static void test_hlc(void) {
    isurus_hlc_t a, b, c, prev;

    CRDT_CHECK(isurus_hlc_init(NULL, 0u, 0u) == ISURUS_CRDT_ERR_INVALID_ARG,
               "hlc_init null");
    CRDT_CHECK(isurus_hlc_init(&a, 1000u, 1u) == ISURUS_CRDT_OK, "hlc_init a");
    CRDT_CHECK(isurus_hlc_init(&b, 1000u, 2u) == ISURUS_CRDT_OK, "hlc_init b");
    CRDT_CHECK(isurus_hlc_init(&c, 500u, 3u) == ISURUS_CRDT_OK, "hlc_init c");

    /* Total order: (physical_ms, logical, node_id) */
    CRDT_CHECK(isurus_hlc_compare(&a, &a) == 0, "hlc reflexive");
    CRDT_CHECK(isurus_hlc_compare(&a, &b) < 0, "hlc node_id tie-break a < b");
    CRDT_CHECK(isurus_hlc_compare(&b, &a) > 0, "hlc antisymmetric b > a");
    CRDT_CHECK(isurus_hlc_compare(&c, &a) < 0, "hlc physical_ms order c < a");

    /* Tick with advancing wall clock resets logical to 0 */
    prev = a;
    CRDT_CHECK(isurus_hlc_tick(&a, 1050u) == ISURUS_CRDT_OK, "hlc tick advance");
    CRDT_CHECK(a.physical_ms == 1050u && a.logical == 0u && a.node_id == 1u,
               "hlc advance state");
    CRDT_CHECK(isurus_hlc_compare(&prev, &a) < 0, "hlc tick strictly increases");

    /* Tick with stalled wall clock increments logical */
    prev = a;
    CRDT_CHECK(isurus_hlc_tick(&a, 1050u) == ISURUS_CRDT_OK, "hlc tick same wall");
    CRDT_CHECK(a.physical_ms == 1050u && a.logical == 1u, "hlc same wall state");
    CRDT_CHECK(isurus_hlc_compare(&prev, &a) < 0, "hlc stalled tick increases");

    /* Tick with backward clock skew preserves monotonicity */
    prev = a;
    CRDT_CHECK(isurus_hlc_tick(&a, 900u) == ISURUS_CRDT_OK, "hlc tick skew");
    CRDT_CHECK(a.physical_ms == 1050u && a.logical == 2u, "hlc skew preserves l");
    CRDT_CHECK(isurus_hlc_compare(&prev, &a) < 0, "hlc skew tick increases");

    /* Receive from node far ahead (skew): c jumps to remote physical_ms + 0..logical+1 */
    prev = c;
    CRDT_CHECK(isurus_hlc_receive(&c, &a, 600u) == ISURUS_CRDT_OK, "hlc receive remote ahead");
    CRDT_CHECK(c.physical_ms == 1050u && c.logical == 3u && c.node_id == 3u,
               "hlc receive adopted remote physical_ms and logical+1");
    CRDT_CHECK(isurus_hlc_compare(&prev, &c) < 0, "hlc receive > prev local");
    CRDT_CHECK(isurus_hlc_compare(&a, &c) < 0, "hlc receive > remote");

    /* Receive with equal physical_ms takes max(local.logical, remote.logical) + 1 */
    b.physical_ms = 1050u;
    b.logical     = 10u;
    CRDT_CHECK(isurus_hlc_receive(&c, &b, 1000u) == ISURUS_CRDT_OK, "hlc receive eq physical");
    CRDT_CHECK(c.physical_ms == 1050u && c.logical == 11u, "hlc receive eq physical logical");

    /* Receive when local wall clock exceeds both local and remote */
    CRDT_CHECK(isurus_hlc_receive(&c, &a, 2000u) == ISURUS_CRDT_OK, "hlc receive wall ahead");
    CRDT_CHECK(c.physical_ms == 2000u && c.logical == 0u, "hlc receive wall resets logical");

    /* Receive when local physical_ms exceeds both remote and wall clock */
    prev = c;
    CRDT_CHECK(isurus_hlc_receive(&c, &a, 1500u) == ISURUS_CRDT_OK, "hlc receive local ahead");
    CRDT_CHECK(c.physical_ms == 2000u && c.logical == 1u, "hlc receive local ahead increments");
    CRDT_CHECK(isurus_hlc_compare(&prev, &c) < 0, "hlc receive local ahead monotone");

    /* Overflow check on logical counter */
    c.logical = UINT32_MAX;
    CRDT_CHECK(isurus_hlc_tick(&c, 2000u) == ISURUS_CRDT_ERR_OVERFLOW, "hlc tick overflow");
    CRDT_CHECK(isurus_hlc_receive(&c, &a, 2000u) == ISURUS_CRDT_ERR_OVERFLOW,
               "hlc receive overflow");

    printf("PASS test_hlc\n");
}

/* --- Test 2: G-Counter + semilattice laws --- */
static void test_gcounter(void) {
    isurus_gcounter_t a, b, c;
    isurus_gcounter_t ab, ba, aa, ab_c, a_bc, bc;
    uint64_t seed = 0x123456789ABCDEF0ULL;
    int iter;

    CRDT_CHECK(isurus_gcounter_init(&a) == ISURUS_CRDT_OK, "gc init a");
    CRDT_CHECK(isurus_gcounter_inc(&a, ISURUS_CRDT_MAX_NODES, 1u) == ISURUS_CRDT_ERR_NODE_ID,
               "gc invalid node_id");
    CRDT_CHECK(isurus_gcounter_inc(&a, 0u, 5u) == ISURUS_CRDT_OK, "gc inc 0");
    CRDT_CHECK(isurus_gcounter_inc(&a, 2u, 7u) == ISURUS_CRDT_OK, "gc inc 2");
    CRDT_CHECK(isurus_gcounter_value(&a) == 12u, "gc val 12");

    /* Overflow check */
    CRDT_CHECK(isurus_gcounter_inc(&a, 0u, UINT64_MAX) == ISURUS_CRDT_ERR_OVERFLOW,
               "gc overflow");

    for (iter = 0; iter < 50; iter++) {
        uint32_t i;
        CRDT_CHECK(isurus_gcounter_init(&a) == ISURUS_CRDT_OK, "gc init a");
        CRDT_CHECK(isurus_gcounter_init(&b) == ISURUS_CRDT_OK, "gc init b");
        CRDT_CHECK(isurus_gcounter_init(&c) == ISURUS_CRDT_OK, "gc init c");
        for (i = 0u; i < 6u; i++) {
            uint32_t n = (uint32_t)(rng_next(&seed) % ISURUS_CRDT_MAX_NODES);
            (void)isurus_gcounter_inc(&a, n, rng_next(&seed) % 100u);
            n = (uint32_t)(rng_next(&seed) % ISURUS_CRDT_MAX_NODES);
            (void)isurus_gcounter_inc(&b, n, rng_next(&seed) % 100u);
            n = (uint32_t)(rng_next(&seed) % ISURUS_CRDT_MAX_NODES);
            (void)isurus_gcounter_inc(&c, n, rng_next(&seed) % 100u);
        }

        /* Commutativity: merge(a, b) == merge(b, a) */
        ab = a;
        ba = b;
        CRDT_CHECK(isurus_gcounter_merge(&ab, &b) == ISURUS_CRDT_OK, "gc merge ab");
        CRDT_CHECK(isurus_gcounter_merge(&ba, &a) == ISURUS_CRDT_OK, "gc merge ba");
        CRDT_CHECK(isurus_gcounter_equal(&ab, &ba), "gc commutativity");

        /* Associativity: merge(merge(a, b), c) == merge(a, merge(b, c)) */
        ab_c = ab;
        CRDT_CHECK(isurus_gcounter_merge(&ab_c, &c) == ISURUS_CRDT_OK, "gc merge ab_c");
        bc = b;
        CRDT_CHECK(isurus_gcounter_merge(&bc, &c) == ISURUS_CRDT_OK, "gc merge bc");
        a_bc = a;
        CRDT_CHECK(isurus_gcounter_merge(&a_bc, &bc) == ISURUS_CRDT_OK, "gc merge a_bc");
        CRDT_CHECK(isurus_gcounter_equal(&ab_c, &a_bc), "gc associativity");

        /* Idempotency: merge(a, a) == a */
        aa = a;
        CRDT_CHECK(isurus_gcounter_merge(&aa, &a) == ISURUS_CRDT_OK, "gc merge aa");
        CRDT_CHECK(isurus_gcounter_equal(&aa, &a), "gc idempotency");
    }

    printf("PASS test_gcounter\n");
}

/* --- Test 3: PN-Counter + semilattice laws --- */
static void test_pncounter(void) {
    isurus_pncounter_t a, b, c;
    isurus_pncounter_t ab, ba, aa, ab_c, a_bc, bc;
    uint64_t seed = 0xCAFEBABE11223344ULL;
    int iter;

    CRDT_CHECK(isurus_pncounter_init(&a) == ISURUS_CRDT_OK, "pn init a");
    CRDT_CHECK(isurus_pncounter_init(&b) == ISURUS_CRDT_OK, "pn init b");
    CRDT_CHECK(isurus_pncounter_inc(&a, 0u, 10u) == ISURUS_CRDT_OK, "pn inc a");
    CRDT_CHECK(isurus_pncounter_dec(&a, 0u, 3u) == ISURUS_CRDT_OK, "pn dec a");
    CRDT_CHECK(isurus_pncounter_value(&a) == 7, "pn val a == 7");

    CRDT_CHECK(isurus_pncounter_dec(&b, 1u, 12u) == ISURUS_CRDT_OK, "pn dec b");
    CRDT_CHECK(isurus_pncounter_value(&b) == -12, "pn val b == -12");

    ab = a;
    CRDT_CHECK(isurus_pncounter_merge(&ab, &b) == ISURUS_CRDT_OK, "pn merge ab");
    CRDT_CHECK(isurus_pncounter_value(&ab) == -5, "pn merged val == -5");

    for (iter = 0; iter < 50; iter++) {
        uint32_t i;
        CRDT_CHECK(isurus_pncounter_init(&a) == ISURUS_CRDT_OK, "pn init a");
        CRDT_CHECK(isurus_pncounter_init(&b) == ISURUS_CRDT_OK, "pn init b");
        CRDT_CHECK(isurus_pncounter_init(&c) == ISURUS_CRDT_OK, "pn init c");
        for (i = 0u; i < 6u; i++) {
            uint32_t n = (uint32_t)(rng_next(&seed) % ISURUS_CRDT_MAX_NODES);
            if (rng_next(&seed) & 1u) {
                (void)isurus_pncounter_inc(&a, n, rng_next(&seed) % 50u);
            } else {
                (void)isurus_pncounter_dec(&a, n, rng_next(&seed) % 50u);
            }
            n = (uint32_t)(rng_next(&seed) % ISURUS_CRDT_MAX_NODES);
            if (rng_next(&seed) & 1u) {
                (void)isurus_pncounter_inc(&b, n, rng_next(&seed) % 50u);
            } else {
                (void)isurus_pncounter_dec(&b, n, rng_next(&seed) % 50u);
            }
            n = (uint32_t)(rng_next(&seed) % ISURUS_CRDT_MAX_NODES);
            if (rng_next(&seed) & 1u) {
                (void)isurus_pncounter_inc(&c, n, rng_next(&seed) % 50u);
            } else {
                (void)isurus_pncounter_dec(&c, n, rng_next(&seed) % 50u);
            }
        }

        /* Commutativity */
        ab = a;
        ba = b;
        CRDT_CHECK(isurus_pncounter_merge(&ab, &b) == ISURUS_CRDT_OK, "pn merge ab");
        CRDT_CHECK(isurus_pncounter_merge(&ba, &a) == ISURUS_CRDT_OK, "pn merge ba");
        CRDT_CHECK(isurus_pncounter_equal(&ab, &ba), "pn commutativity");

        /* Associativity */
        ab_c = ab;
        CRDT_CHECK(isurus_pncounter_merge(&ab_c, &c) == ISURUS_CRDT_OK, "pn merge ab_c");
        bc = b;
        CRDT_CHECK(isurus_pncounter_merge(&bc, &c) == ISURUS_CRDT_OK, "pn merge bc");
        a_bc = a;
        CRDT_CHECK(isurus_pncounter_merge(&a_bc, &bc) == ISURUS_CRDT_OK, "pn merge a_bc");
        CRDT_CHECK(isurus_pncounter_equal(&ab_c, &a_bc), "pn associativity");

        /* Idempotency */
        aa = a;
        CRDT_CHECK(isurus_pncounter_merge(&aa, &a) == ISURUS_CRDT_OK, "pn merge aa");
        CRDT_CHECK(isurus_pncounter_equal(&aa, &a), "pn idempotency");
    }

    printf("PASS test_pncounter\n");
}

/* --- Test 4: LWW-Register + HLC tie-break + semilattice laws --- */
static void test_lww_register(void) {
    isurus_lww_reg_t a, b, c;
    isurus_lww_reg_t ab, ba, aa, ab_c, a_bc, bc;
    isurus_hlc_t ts1, ts2, ts3;
    uint8_t buf[ISURUS_CRDT_MAX_VAL_SIZE];
    uint32_t out_len = 0u;
    uint64_t seed = 0xDEADBEEF55667788ULL;
    int iter;

    CRDT_CHECK(isurus_lww_init(&a) == ISURUS_CRDT_OK, "lww init a");
    CRDT_CHECK(isurus_lww_get(&a, buf, sizeof(buf), &out_len) == ISURUS_CRDT_ERR_EMPTY,
               "lww empty get");

    /* Concurrent writes with same physical_ms & logical: higher node_id wins */
    CRDT_CHECK(isurus_hlc_init(&ts1, 1000u, 1u) == ISURUS_CRDT_OK, "ts1 init");
    CRDT_CHECK(isurus_hlc_init(&ts2, 1000u, 2u) == ISURUS_CRDT_OK, "ts2 init");
    CRDT_CHECK(isurus_hlc_init(&ts3, 1001u, 0u) == ISURUS_CRDT_OK, "ts3 init");

    CRDT_CHECK(isurus_lww_init(&a) == ISURUS_CRDT_OK, "lww init a");
    CRDT_CHECK(isurus_lww_init(&b) == ISURUS_CRDT_OK, "lww init b");
    CRDT_CHECK(isurus_lww_init(&c) == ISURUS_CRDT_OK, "lww init c");

    CRDT_CHECK(isurus_lww_set(&a, (const uint8_t*)"alpha", 5u, &ts1) == ISURUS_CRDT_OK,
               "lww set a");
    CRDT_CHECK(isurus_lww_set(&b, (const uint8_t*)"bravo", 5u, &ts2) == ISURUS_CRDT_OK,
               "lww set b");
    CRDT_CHECK(isurus_lww_set(&c, (const uint8_t*)"charlie", 7u, &ts3) == ISURUS_CRDT_OK,
               "lww set c");

    /* Both merge orders pick node 2 ("bravo") */
    ab = a;
    ba = b;
    CRDT_CHECK(isurus_lww_merge(&ab, &b) == ISURUS_CRDT_OK, "lww merge ab");
    CRDT_CHECK(isurus_lww_merge(&ba, &a) == ISURUS_CRDT_OK, "lww merge ba");
    CRDT_CHECK(isurus_lww_equal(&ab, &ba), "lww concurrent merge equal");
    CRDT_CHECK(isurus_lww_get(&ab, buf, sizeof(buf), &out_len) == ISURUS_CRDT_OK, "lww get ab");
    CRDT_CHECK(out_len == 5u && memcmp(buf, "bravo", 5u) == 0, "lww higher node_id wins");

    /* Higher physical_ms wins even with lower node_id */
    CRDT_CHECK(isurus_lww_merge(&ab, &c) == ISURUS_CRDT_OK, "lww merge ab+c");
    CRDT_CHECK(isurus_lww_get(&ab, buf, sizeof(buf), &out_len) == ISURUS_CRDT_OK, "lww get abc");
    CRDT_CHECK(out_len == 7u && memcmp(buf, "charlie", 7u) == 0, "lww higher physical_ms wins");

    /* Identical HLC timestamp tie-break stays commutative */
    CRDT_CHECK(isurus_lww_init(&a) == ISURUS_CRDT_OK, "lww tie init a");
    CRDT_CHECK(isurus_lww_init(&b) == ISURUS_CRDT_OK, "lww tie init b");
    CRDT_CHECK(isurus_lww_set(&a, (const uint8_t*)"aaa", 3u, &ts1) == ISURUS_CRDT_OK, "lww tie a");
    CRDT_CHECK(isurus_lww_set(&b, (const uint8_t*)"zzz", 3u, &ts1) == ISURUS_CRDT_OK, "lww tie b");
    ab = a;
    ba = b;
    CRDT_CHECK(isurus_lww_merge(&ab, &b) == ISURUS_CRDT_OK, "lww tie ab");
    CRDT_CHECK(isurus_lww_merge(&ba, &a) == ISURUS_CRDT_OK, "lww tie ba");
    CRDT_CHECK(isurus_lww_equal(&ab, &ba), "lww identical ts commutativity");

    /* Randomized semilattice law checks */
    for (iter = 0; iter < 50; iter++) {
        isurus_hlc_t t;
        uint8_t va[8], vb[8], vc[8];
        uint32_t k;

        CRDT_CHECK(isurus_lww_init(&a) == ISURUS_CRDT_OK, "lww rand init a");
        CRDT_CHECK(isurus_lww_init(&b) == ISURUS_CRDT_OK, "lww rand init b");
        CRDT_CHECK(isurus_lww_init(&c) == ISURUS_CRDT_OK, "lww rand init c");

        if (rng_next(&seed) % 5u != 0u) {
            t.physical_ms = 1000u + (rng_next(&seed) % 5u);
            t.logical     = (uint32_t)(rng_next(&seed) % 3u);
            t.node_id     = (uint32_t)(rng_next(&seed) % 4u);
            for (k = 0u; k < 8u; k++) va[k] = (uint8_t)(rng_next(&seed) & 0xFFu);
            CRDT_CHECK(isurus_lww_set(&a, va, 8u, &t) == ISURUS_CRDT_OK, "lww rand set a");
        }
        if (rng_next(&seed) % 5u != 0u) {
            t.physical_ms = 1000u + (rng_next(&seed) % 5u);
            t.logical     = (uint32_t)(rng_next(&seed) % 3u);
            t.node_id     = (uint32_t)(rng_next(&seed) % 4u);
            for (k = 0u; k < 8u; k++) vb[k] = (uint8_t)(rng_next(&seed) & 0xFFu);
            CRDT_CHECK(isurus_lww_set(&b, vb, 8u, &t) == ISURUS_CRDT_OK, "lww rand set b");
        }
        if (rng_next(&seed) % 5u != 0u) {
            t.physical_ms = 1000u + (rng_next(&seed) % 5u);
            t.logical     = (uint32_t)(rng_next(&seed) % 3u);
            t.node_id     = (uint32_t)(rng_next(&seed) % 4u);
            for (k = 0u; k < 8u; k++) vc[k] = (uint8_t)(rng_next(&seed) & 0xFFu);
            CRDT_CHECK(isurus_lww_set(&c, vc, 8u, &t) == ISURUS_CRDT_OK, "lww rand set c");
        }

        /* Commutativity */
        ab = a;
        ba = b;
        CRDT_CHECK(isurus_lww_merge(&ab, &b) == ISURUS_CRDT_OK, "lww merge ab");
        CRDT_CHECK(isurus_lww_merge(&ba, &a) == ISURUS_CRDT_OK, "lww merge ba");
        CRDT_CHECK(isurus_lww_equal(&ab, &ba), "lww commutativity");

        /* Associativity */
        ab_c = ab;
        CRDT_CHECK(isurus_lww_merge(&ab_c, &c) == ISURUS_CRDT_OK, "lww merge ab_c");
        bc = b;
        CRDT_CHECK(isurus_lww_merge(&bc, &c) == ISURUS_CRDT_OK, "lww merge bc");
        a_bc = a;
        CRDT_CHECK(isurus_lww_merge(&a_bc, &bc) == ISURUS_CRDT_OK, "lww merge a_bc");
        CRDT_CHECK(isurus_lww_equal(&ab_c, &a_bc), "lww associativity");

        /* Idempotency */
        aa = a;
        CRDT_CHECK(isurus_lww_merge(&aa, &a) == ISURUS_CRDT_OK, "lww merge aa");
        CRDT_CHECK(isurus_lww_equal(&aa, &a), "lww idempotency");
    }

    printf("PASS test_lww_register\n");
}

/* --- Test 5: OR-Set add-wins semantics + semilattice laws --- */
static void test_orset(void) {
    isurus_orset_t a, b, c;
    isurus_orset_t ab, ba, aa, ab_c, a_bc, bc;
    isurus_crdt_tag_t t1, t2;
    const uint8_t* apple  = (const uint8_t*)"apple";
    const uint8_t* banana = (const uint8_t*)"banana";
    const uint8_t* cherry = (const uint8_t*)"cherry";
    const uint8_t* elems[4];
    uint32_t elens[4];
    uint64_t seed = 0x0F1E2D3C4B5A6978ULL;
    int iter;

    elems[0] = apple;  elens[0] = 5u;
    elems[1] = banana; elens[1] = 6u;
    elems[2] = cherry; elens[2] = 6u;
    elems[3] = (const uint8_t*)"date"; elens[3] = 4u;

    /* 5a. Add-wins over concurrent remove */
    CRDT_CHECK(isurus_orset_init(&a) == ISURUS_CRDT_OK, "orset init a");
    CRDT_CHECK(isurus_orset_init(&b) == ISURUS_CRDT_OK, "orset init b");
    CRDT_CHECK(isurus_orset_add(&a, 0u, apple, 5u, &t1) == ISURUS_CRDT_OK, "a add apple");
    CRDT_CHECK(t1.node_id == 0u && t1.seq == 1u, "first tag is (0,1)");
    CRDT_CHECK(isurus_orset_contains(&a, apple, 5u), "a contains apple");

    /* Replicate to b */
    CRDT_CHECK(isurus_orset_merge(&b, &a) == ISURUS_CRDT_OK, "b sync from a");
    CRDT_CHECK(isurus_orset_contains(&b, apple, 5u), "b contains apple");

    /* Concurrent partition: b removes apple (observes t1), while a adds apple again (creates t2) */
    CRDT_CHECK(isurus_orset_remove(&b, apple, 5u) == ISURUS_CRDT_OK, "b remove apple");
    CRDT_CHECK(!isurus_orset_contains(&b, apple, 5u), "b no longer contains apple");

    CRDT_CHECK(isurus_orset_add(&a, 0u, apple, 5u, &t2) == ISURUS_CRDT_OK, "a concurrent re-add");
    CRDT_CHECK(t2.node_id == 0u && t2.seq == 2u, "second tag is (0,2)");

    /* Merge both directions: concurrent add (t2) MUST win over remove (t1) */
    ab = a;
    ba = b;
    CRDT_CHECK(isurus_orset_merge(&ab, &b) == ISURUS_CRDT_OK, "orset merge ab");
    CRDT_CHECK(isurus_orset_merge(&ba, &a) == ISURUS_CRDT_OK, "orset merge ba");
    CRDT_CHECK(isurus_orset_equal(&ab, &ba), "orset add-wins merge equal");
    CRDT_CHECK(isurus_orset_contains(&ab, apple, 5u), "add-wins: apple survives in ab");
    CRDT_CHECK(isurus_orset_contains(&ba, apple, 5u), "add-wins: apple survives in ba");

    /* Now remove after observing BOTH t1 and t2: apple is gone */
    CRDT_CHECK(isurus_orset_remove(&ab, apple, 5u) == ISURUS_CRDT_OK, "ab remove observed apple");
    CRDT_CHECK(!isurus_orset_contains(&ab, apple, 5u), "apple absent after removing all tags");

    /* 5b. Concurrent adds from two different nodes: one removes its view, other tag remains */
    CRDT_CHECK(isurus_orset_init(&a) == ISURUS_CRDT_OK, "orset 5b init a");
    CRDT_CHECK(isurus_orset_init(&b) == ISURUS_CRDT_OK, "orset 5b init b");
    CRDT_CHECK(isurus_orset_add(&a, 1u, banana, 6u, NULL) == ISURUS_CRDT_OK, "a add banana");
    CRDT_CHECK(isurus_orset_add(&b, 2u, banana, 6u, NULL) == ISURUS_CRDT_OK, "b add banana");
    CRDT_CHECK(isurus_orset_remove(&a, banana, 6u) == ISURUS_CRDT_OK, "a remove its banana");
    CRDT_CHECK(!isurus_orset_contains(&a, banana, 6u), "a has no banana");
    CRDT_CHECK(isurus_orset_merge(&a, &b) == ISURUS_CRDT_OK, "merge b into a");
    CRDT_CHECK(isurus_orset_contains(&a, banana, 6u), "b's concurrent banana wins");

    /* 5c. Randomized semilattice law checks (Commutativity, Associativity, Idempotency) */
    for (iter = 0; iter < 40; iter++) {
        uint32_t op;
        CRDT_CHECK(isurus_orset_init(&a) == ISURUS_CRDT_OK, "orset rand init a");
        CRDT_CHECK(isurus_orset_init(&b) == ISURUS_CRDT_OK, "orset rand init b");
        CRDT_CHECK(isurus_orset_init(&c) == ISURUS_CRDT_OK, "orset rand init c");

        for (op = 0u; op < 6u; op++) {
            uint32_t idx = (uint32_t)(rng_next(&seed) % 4u);
            if (rng_next(&seed) % 3u != 0u) {
                (void)isurus_orset_add(&a, 0u, elems[idx], elens[idx], NULL);
            } else {
                (void)isurus_orset_remove(&a, elems[idx], elens[idx]);
            }
            idx = (uint32_t)(rng_next(&seed) % 4u);
            if (rng_next(&seed) % 3u != 0u) {
                (void)isurus_orset_add(&b, 1u, elems[idx], elens[idx], NULL);
            } else {
                (void)isurus_orset_remove(&b, elems[idx], elens[idx]);
            }
            idx = (uint32_t)(rng_next(&seed) % 4u);
            if (rng_next(&seed) % 3u != 0u) {
                (void)isurus_orset_add(&c, 2u, elems[idx], elens[idx], NULL);
            } else {
                (void)isurus_orset_remove(&c, elems[idx], elens[idx]);
            }
        }

        /* Commutativity */
        ab = a;
        ba = b;
        CRDT_CHECK(isurus_orset_merge(&ab, &b) == ISURUS_CRDT_OK, "orset merge ab");
        CRDT_CHECK(isurus_orset_merge(&ba, &a) == ISURUS_CRDT_OK, "orset merge ba");
        CRDT_CHECK(isurus_orset_equal(&ab, &ba), "orset commutativity");

        /* Associativity */
        ab_c = ab;
        CRDT_CHECK(isurus_orset_merge(&ab_c, &c) == ISURUS_CRDT_OK, "orset merge ab_c");
        bc = b;
        CRDT_CHECK(isurus_orset_merge(&bc, &c) == ISURUS_CRDT_OK, "orset merge bc");
        a_bc = a;
        CRDT_CHECK(isurus_orset_merge(&a_bc, &bc) == ISURUS_CRDT_OK, "orset merge a_bc");
        CRDT_CHECK(isurus_orset_equal(&ab_c, &a_bc), "orset associativity");

        /* Idempotency */
        aa = a;
        CRDT_CHECK(isurus_orset_merge(&aa, &a) == ISURUS_CRDT_OK, "orset merge aa");
        CRDT_CHECK(isurus_orset_equal(&aa, &a), "orset idempotency");
    }

    /* 5d. Error checks */
    CRDT_CHECK(isurus_orset_add(&a, ISURUS_CRDT_MAX_NODES, cherry, 6u, NULL) ==
                   ISURUS_CRDT_ERR_NODE_ID,
               "orset invalid node_id");
    CRDT_CHECK(isurus_orset_add(&a, 0u, cherry, ISURUS_CRDT_MAX_ELEM_SIZE + 1u, NULL) ==
                   ISURUS_CRDT_ERR_TOO_BIG,
               "orset elem too big");

    printf("PASS test_orset\n");
}

int main(void) {
    test_hlc();
    test_gcounter();
    test_pncounter();
    test_lww_register();
    test_orset();
    isurus_print("co-include isurus_rt.h ok");
    printf("ALL CRDT & HLC TESTS PASSED (%d checks)\n", g_checks);
    return 0;
}
