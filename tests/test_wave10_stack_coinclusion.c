#include "isurus_stack.h"

/*
 * Wave 10 #100: Unified 54-Header SDK Co-Inclusion Test
 * Strict ISO C99, zero -lm, passes -O2 -Wall -Wextra -Werror and ASan/UBSan.
 */

static int g_checks = 0;

#define CHECK(cond, msg) do {                                                \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__);    \
        return 1;                                                            \
    }                                                                        \
    g_checks++;                                                              \
} while (0)

static int test_stack_54_metadata(void) {
    char buf[512];
    int n;

    CHECK(ISURUS_STACK_HAS_NETWORK == 1, "network subsystem enabled");
    CHECK(ISURUS_STACK_HAS_STORAGE == 1, "storage subsystem enabled");
    CHECK(ISURUS_STACK_HAS_AUTH == 1, "auth subsystem enabled");
    CHECK(ISURUS_STACK_HAS_MESSAGING == 1, "messaging subsystem enabled");
    CHECK(ISURUS_STACK_HAS_OBSERVABILITY == 1, "observability subsystem enabled");
    CHECK(ISURUS_STACK_HAS_FINTECH == 1, "fintech subsystem enabled");

    CHECK(strcmp(isurus_stack_version(), "isurus-stack-1.1.0") == 0,
          "stack version is isurus-stack-1.1.0");
    CHECK(isurus_stack_module_count() == 54,
          "module count is 54 (isurus_rt.h + 53 standalone)");
    CHECK(ISURUS_STACK_MODULE_COUNT == 54,
          "ISURUS_STACK_MODULE_COUNT macro is 54");

    CHECK(isurus_stack_capabilities_json(NULL, 64) == -1,
          "capabilities_json rejects NULL buf");
    CHECK(isurus_stack_capabilities_json(buf, 0) == -1,
          "capabilities_json rejects zero cap");
    CHECK(isurus_stack_capabilities_json(buf, 16) == -1,
          "capabilities_json rejects truncated buf");

    n = isurus_stack_capabilities_json(buf, sizeof(buf));
    CHECK(n > 0 && (size_t)n < sizeof(buf), "capabilities_json succeeds");
    CHECK(strstr(buf, "\"version\":\"isurus-stack-1.1.0\"") != NULL,
          "capabilities_json contains version");
    CHECK(strstr(buf, "\"modules\":54") != NULL,
          "capabilities_json contains modules:54");
    CHECK(strstr(buf, "\"core\":true") != NULL,
          "capabilities_json core:true");
    CHECK(strstr(buf, "\"network\":true") != NULL,
          "capabilities_json network:true");
    CHECK(strstr(buf, "\"storage\":true") != NULL,
          "capabilities_json storage:true");
    CHECK(strstr(buf, "\"auth\":true") != NULL,
          "capabilities_json auth:true");
    CHECK(strstr(buf, "\"messaging\":true") != NULL,
          "capabilities_json messaging:true");
    CHECK(strstr(buf, "\"observability\":true") != NULL,
          "capabilities_json observability:true");
    CHECK(strstr(buf, "\"fintech\":true") != NULL,
          "capabilities_json fintech:true");

    printf("capabilities: %s\n", buf);
    return 0;
}

static int test_reactor_net_ring_buffer(void) {
    isurus_rnet_ring_t rb;
    isurus_rnet_config_t cfg;
    const char *req1 = "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const char *req2 = "POST /v1/events HTTP/1.1\r\nContent-Length: 4\r\n\r\ntest";
    const char *delim = "\r\n\r\n";
    char out[128];
    size_t len1 = strlen(req1);
    size_t len2 = strlen(req2);
    size_t pos;
    size_t w, r;

    cfg = isurus_rnet_config_default();
    CHECK(cfg.max_conns == ISURUS_RNET_DEFAULT_MAX_CONNS,
          "default max_conns matches");
    CHECK(cfg.backpressure_send_503,
          "default backpressure_send_503 is true");
    CHECK(isurus_rnet_now_ms() >= 0,
          "monotonic clock non-negative");

    CHECK(isurus_rnet_ring_init(&rb, 64) == 0, "ring init 64");
    CHECK(rb.cap == 64 && (rb.cap & (rb.cap - 1U)) == 0,
          "ring capacity is power of two");
    CHECK(isurus_rnet_ring_readable(&rb) == 0, "empty ring readable == 0");
    CHECK(isurus_rnet_ring_writable(&rb) == 64, "empty ring writable == 64");

    /* Write request 1 (40 bytes) and verify sequence search + peek */
    w = isurus_rnet_ring_write(&rb, req1, len1);
    CHECK(w == len1, "ring write req1");
    CHECK(isurus_rnet_ring_readable(&rb) == len1, "readable == len1");
    CHECK(isurus_rnet_ring_writable(&rb) == 64U - len1, "writable updated");

    pos = isurus_rnet_ring_find_seq(&rb, delim, 4);
    CHECK(pos == len1 - 4U, "find_seq finds CRLFCRLF in req1");

    memset(out, 0, sizeof(out));
    r = isurus_rnet_ring_peek(&rb, out, len1);
    CHECK(r == len1 && memcmp(out, req1, len1) == 0, "peek matches req1");
    CHECK(isurus_rnet_ring_readable(&rb) == len1, "peek does not consume");

    /* Consume partial bytes so next write wraps around the end of the buffer */
    CHECK(isurus_rnet_ring_consume(&rb, 30) == 30, "partial consume 30");
    CHECK(isurus_rnet_ring_readable(&rb) == len1 - 30U, "readable after partial consume");

    w = isurus_rnet_ring_write(&rb, req2, len2);
    CHECK(w == len2, "wrap-around write req2");
    CHECK(isurus_rnet_ring_readable(&rb) == (len1 - 30U) + len2,
          "readable after wrap-around write");

    /* Read remaining tail of req1 */
    memset(out, 0, sizeof(out));
    r = isurus_rnet_ring_read(&rb, out, len1 - 30U);
    CHECK(r == len1 - 30U && memcmp(out, req1 + 30, len1 - 30U) == 0,
          "read remaining req1 tail");

    /* Find CRLFCRLF across the wrapped req2 */
    pos = isurus_rnet_ring_find_seq(&rb, delim, 4);
    CHECK(pos == len2 - 8U, "find_seq finds CRLFCRLF across wrap boundary");

    memset(out, 0, sizeof(out));
    r = isurus_rnet_ring_read(&rb, out, len2);
    CHECK(r == len2 && memcmp(out, req2, len2) == 0,
          "read wrapped req2 intact");
    CHECK(isurus_rnet_ring_readable(&rb) == 0, "ring empty after full read");

    /* Write past capacity should truncate cleanly */
    w = isurus_rnet_ring_write(&rb, req1, len1);
    CHECK(w == len1, "write req1 before saturation");
    w = isurus_rnet_ring_write(&rb, req2, len2);
    CHECK(w == 64U - len1, "write saturates at ring capacity");
    CHECK(isurus_rnet_ring_writable(&rb) == 0, "saturated ring writable == 0");

    isurus_rnet_ring_reset(&rb);
    CHECK(isurus_rnet_ring_readable(&rb) == 0 && isurus_rnet_ring_writable(&rb) == 64,
          "ring reset restores empty state");

    isurus_rnet_ring_free(&rb);
    CHECK(rb.data == NULL && rb.cap == 0, "ring free clears state");
    return 0;
}

static int test_cross_subsystem_smoke(void) {
    /* Confirm zero symbol collisions between reactor_net and other headers */
    isurus_raft_node_t raft;
    isurus_raft_config_t rcfg;
    uint8_t quic_buf[16];
    size_t wlen = 0;

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.node_id = 1;
    rcfg.cluster_size = 3;
    rcfg.election_timeout_ticks = 10;
    rcfg.heartbeat_interval_ticks = 3;
    CHECK(isurus_raft_init(&raft, &rcfg) == ISURUS_RAFT_OK, "raft init ok");
    CHECK(isurus_quic_frame_ping_encode(quic_buf, sizeof(quic_buf), &wlen) == ISURUS_QUIC_OK,
          "quic ping encode ok");
    CHECK(isurus_http_route_match("/api/:ver/health", "/api/v1/health"),
          "http route match ok");
    CHECK(isurus_geo_distance_m(13.7563, 100.5018, 13.7563, 100.5018) == 0.0,
          "geo zero distance ok");
    return 0;
}

int main(void) {
    if (test_stack_54_metadata() != 0) return 1;
    if (test_reactor_net_ring_buffer() != 0) return 1;
    if (test_cross_subsystem_smoke() != 0) return 1;
    printf("PASS: %d checks in test_wave10_stack_coinclusion (54 headers, backend=%s)\n",
           g_checks, ISURUS_RNET_BACKEND_NAME);
    return 0;
}
