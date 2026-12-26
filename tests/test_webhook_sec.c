/*
 * test_webhook_sec.c — Strict ISO C99 tests for runtime/isurus_webhook_sec.h
 * including co-inclusion with runtime/isurus_rt.h.
 */

#include "isurus_rt.h"
#include "isurus_webhook_sec.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_passed = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#define RUN_TEST(fn)                                                         \
    do {                                                                     \
        int rc_ = fn();                                                      \
        if (rc_ != 0) {                                                      \
            fprintf(stderr, "Test failed: %s\n", #fn);                       \
            return 1;                                                        \
        }                                                                    \
        g_passed++;                                                          \
        printf("PASS %s\n", #fn);                                            \
    } while (0)

static int test_sha256_and_hmac_vectors(void) {
    uint8_t digest[ISURUS_WH_SHA256_LEN];
    char hex[ISURUS_WH_SHA256_HEX_LEN];

    /* FIPS 180-4 SHA-256("") */
    isurus_wh_sha256((const uint8_t *)"", 0, digest);
    CHECK(isurus_wh_to_hex(digest, sizeof(digest), hex, sizeof(hex)) == ISURUS_WH_OK);
    CHECK(strcmp(hex,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* FIPS 180-4 SHA-256("abc") */
    isurus_wh_sha256((const uint8_t *)"abc", 3, digest);
    CHECK(isurus_wh_to_hex(digest, sizeof(digest), hex, sizeof(hex)) == ISURUS_WH_OK);
    CHECK(strcmp(hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    isurus_wh_hmac_sha256(
        (const uint8_t *)"Jefe", 4,
        (const uint8_t *)"what do ya want for nothing?", 28,
        digest
    );
    CHECK(isurus_wh_to_hex(digest, sizeof(digest), hex, sizeof(hex)) == ISURUS_WH_OK);
    CHECK(strcmp(hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);

    /* Constant-time hex compare */
    CHECK(isurus_wh_ct_hexeq(hex,
        "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843", 64));
    CHECK(!isurus_wh_ct_hexeq(hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3844", 64));
    CHECK(!isurus_wh_ct_hexeq("zzzz", "zzzz", 4));

    return 0;
}

static int test_stripe_sign_verify_and_rotation(void) {
    const uint8_t old_secret[] = "whsec_old_rotation_key_123";
    const uint8_t new_secret[] = "whsec_new_rotation_key_456";
    const uint8_t bad_secret[] = "whsec_wrong_key_789";
    const uint8_t payload[] = "{\"id\":\"evt_1\",\"type\":\"payment_intent.succeeded\"}";
    const size_t payload_len = sizeof(payload) - 1;
    const int64_t ts = 1700000000;
    char hdr[256];
    int64_t out_ts = 0;

    /* Single sign & verify */
    CHECK(isurus_wh_stripe_sign(
        new_secret, sizeof(new_secret) - 1, ts, payload, payload_len,
        hdr, sizeof(hdr)) == ISURUS_WH_OK);
    CHECK(strncmp(hdr, "t=1700000000,v1=", 16) == 0);
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts + 10, 0, &out_ts) == ISURUS_WH_OK);
    CHECK(out_ts == ts);

    /* Tampered payload */
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1,
        (const uint8_t *)"{\"id\":\"evt_2\"}", 14,
        ts, 300, NULL) == ISURUS_WH_ERR_BAD_SIGNATURE);

    /* Wrong secret */
    CHECK(isurus_wh_stripe_verify(
        hdr, bad_secret, sizeof(bad_secret) - 1, payload, payload_len,
        ts, 300, NULL) == ISURUS_WH_ERR_BAD_SIGNATURE);

    /* Multi-signature key rotation */
    {
        const uint8_t *keys[2] = { old_secret, new_secret };
        const size_t lens[2] = { sizeof(old_secret) - 1, sizeof(new_secret) - 1 };
        CHECK(isurus_wh_stripe_sign_multi(
            keys, lens, 2, ts, payload, payload_len,
            hdr, sizeof(hdr)) == ISURUS_WH_OK);
        CHECK(isurus_wh_stripe_verify(
            hdr, old_secret, sizeof(old_secret) - 1, payload, payload_len,
            ts, 300, NULL) == ISURUS_WH_OK);
        CHECK(isurus_wh_stripe_verify(
            hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
            ts, 300, NULL) == ISURUS_WH_OK);
        CHECK(isurus_wh_stripe_verify(
            hdr, bad_secret, sizeof(bad_secret) - 1, payload, payload_len,
            ts, 300, NULL) == ISURUS_WH_ERR_BAD_SIGNATURE);
    }

    /* Expired and future timestamp rejection (default 300s) */
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts + 300, 0, NULL) == ISURUS_WH_OK);
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts + 301, 0, NULL) == ISURUS_WH_ERR_TIMESTAMP_EXPIRED);
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts - 300, 0, NULL) == ISURUS_WH_OK);
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts - 301, 0, NULL) == ISURUS_WH_ERR_TIMESTAMP_FUTURE);

    /* Custom tight tolerance window (60s) */
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts + 61, 60, NULL) == ISURUS_WH_ERR_TIMESTAMP_EXPIRED);
    CHECK(isurus_wh_stripe_verify(
        hdr, new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts - 61, 60, NULL) == ISURUS_WH_ERR_TIMESTAMP_FUTURE);

    /* Malformed headers */
    CHECK(isurus_wh_stripe_verify(
        "v1=deadbeef", new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts, 300, NULL) == ISURUS_WH_ERR_BAD_FORMAT);
    CHECK(isurus_wh_stripe_verify(
        "t=1700000000", new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts, 300, NULL) == ISURUS_WH_ERR_BAD_FORMAT);
    CHECK(isurus_wh_stripe_verify(
        "t=-5,v1=deadbeef", new_secret, sizeof(new_secret) - 1, payload, payload_len,
        ts, 300, NULL) == ISURUS_WH_ERR_BAD_FORMAT);

    return 0;
}

static int test_github_sign_verify(void) {
    const uint8_t secret[] = "It's a Secret to Everybody";
    const uint8_t payload[] = "Hello, World!";
    char hdr[128];

    CHECK(isurus_wh_github_sign(
        secret, sizeof(secret) - 1, payload, sizeof(payload) - 1,
        hdr, sizeof(hdr)) == ISURUS_WH_OK);
    /* Official GitHub docs HMAC-SHA256 test vector */
    CHECK(strcmp(hdr,
        "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17") == 0);
    CHECK(isurus_wh_github_verify(
        hdr, secret, sizeof(secret) - 1, payload, sizeof(payload) - 1) == ISURUS_WH_OK);

    CHECK(isurus_wh_github_verify(
        hdr, secret, sizeof(secret) - 1,
        (const uint8_t *)"Hello, world!", 13) == ISURUS_WH_ERR_BAD_SIGNATURE);
    CHECK(isurus_wh_github_verify(
        "sha1=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
        secret, sizeof(secret) - 1, payload, sizeof(payload) - 1) == ISURUS_WH_ERR_BAD_FORMAT);
    CHECK(isurus_wh_github_verify(
        "sha256=abcd",
        secret, sizeof(secret) - 1, payload, sizeof(payload) - 1) == ISURUS_WH_ERR_BAD_FORMAT);

    return 0;
}

static int test_replay_ring(void) {
    isurus_wh_replay_entry_t backing[4];
    isurus_wh_replay_ring_t ring;

    CHECK(isurus_wh_replay_init(&ring, backing, 4, 60) == ISURUS_WH_OK);

    /* First delivery accepted, duplicate rejected */
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_1", 1000, 0) == ISURUS_WH_OK);
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_1", 1010, 0) == ISURUS_WH_ERR_REPLAY);
    CHECK(isurus_wh_replay_active_count(&ring, 1010) == 1);

    /* Expired entry evicted and allowed again */
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_1", 1060, 0) == ISURUS_WH_OK);
    CHECK(isurus_wh_replay_active_count(&ring, 1060) == 1);

    /* Bounded capacity wrap-around */
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_2", 1061, 0) == ISURUS_WH_OK);
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_3", 1062, 0) == ISURUS_WH_OK);
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_4", 1063, 0) == ISURUS_WH_OK);
    CHECK(isurus_wh_replay_active_count(&ring, 1063) == 4);
    /* evt_5 overwrites oldest slot (evt_1) */
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_5", 1064, 0) == ISURUS_WH_OK);
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_2", 1065, 0) == ISURUS_WH_ERR_REPLAY);
    CHECK(isurus_wh_replay_check_and_add(&ring, "evt_1", 1065, 0) == ISURUS_WH_OK);

    /* Empty/oversize event ID rejected */
    CHECK(isurus_wh_replay_check_and_add(&ring, "", 1070, 0) == ISURUS_WH_ERR_INVALID_ARG);
    isurus_wh_replay_reset(&ring);
    CHECK(isurus_wh_replay_active_count(&ring, 1070) == 0);

    return 0;
}

static int test_ssrf_validator(void) {
    isurus_wh_ssrf_config_t cfg = isurus_wh_ssrf_default_config();
    static const char *const k_blocked_urls[] = {
        /* Loopback */
        "https://127.0.0.1/hook",
        "https://127.255.255.254:8443/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://api.localhost./hook",
        /* RFC1918 private */
        "https://10.0.0.1/hook",
        "https://172.16.0.1/hook",
        "https://172.31.255.255/hook",
        "https://192.168.1.100/hook",
        /* CGNAT */
        "https://100.64.0.1/hook",
        "https://100.127.255.255/hook",
        /* Link-local & cloud metadata */
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.0.1/hook",
        "https://[fe80::1]/hook",
        /* ULA */
        "https://[fc00::1]/hook",
        "https://[fd12:3456:789a::1]/hook",
        /* Unspecified & multicast/reserved */
        "https://0.0.0.0/hook",
        "https://0.1.2.3/hook",
        "https://[::]/hook",
        "https://224.0.0.1/hook",
        "https://255.255.255.255/hook",
        "https://[ff02::1]/hook",
        /* IPv4-mapped IPv6, NAT64, IPv4-compatible */
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:10.0.0.5]/hook",
        "https://[::ffff:192.168.1.1]/hook",
        "https://[::ffff:100.64.0.1]/hook",
        "https://[::ffff:0.0.0.0]/hook",
        "https://[64:ff9b::127.0.0.1]/hook",
        "https://[::127.0.0.1]/hook",
        /* Obfuscated IPv4 encodings */
        "https://2130706433/hook",
        "https://0x7f000001/hook",
        "https://0177.0.0.1/hook",
        "https://127.1/hook"
    };
    static const char *const k_allowed_urls[] = {
        "https://93.184.216.34/webhook",
        "https://1.1.1.1:8443/cb",
        "https://8.8.8.8/hook",
        "https://172.15.255.255/hook",
        "https://172.32.0.1/hook",
        "https://100.63.255.255/hook",
        "https://100.128.0.1/hook",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/hook",
        "https://[::ffff:93.184.216.34]/hook",
        "https://webhooks.example.com/v1/stripe"
    };
    size_t i;

    for (i = 0; i < sizeof(k_blocked_urls) / sizeof(k_blocked_urls[0]); i++) {
        CHECK(isurus_wh_validate_url(k_blocked_urls[i], &cfg) == ISURUS_WH_ERR_SSRF_BLOCKED_IP);
    }

    for (i = 0; i < sizeof(k_allowed_urls) / sizeof(k_allowed_urls[0]); i++) {
        CHECK(isurus_wh_validate_url(k_allowed_urls[i], &cfg) == ISURUS_WH_OK);
    }

    /* Non-HTTPS schemes rejected by default */
    CHECK(isurus_wh_validate_url("http://93.184.216.34/hook", &cfg) == ISURUS_WH_ERR_SSRF_SCHEME);
    CHECK(isurus_wh_validate_url("file:///etc/passwd", &cfg) == ISURUS_WH_ERR_SSRF_SCHEME);
    CHECK(isurus_wh_validate_url("gopher://127.0.0.1:6379/_INFO", &cfg) == ISURUS_WH_ERR_SSRF_SCHEME);

    /* Userinfo `@` bypass rejected */
    CHECK(isurus_wh_validate_url("https://example.com@127.0.0.1/hook", &cfg) == ISURUS_WH_ERR_SSRF_HOST);

    /* Direct IP validator */
    CHECK(isurus_wh_validate_ip("::ffff:169.254.169.254", &cfg) == ISURUS_WH_ERR_SSRF_BLOCKED_IP);
    CHECK(isurus_wh_validate_ip("::ffff:127.0.0.1", &cfg) == ISURUS_WH_ERR_SSRF_BLOCKED_IP);
    CHECK(isurus_wh_validate_ip("93.184.216.34", &cfg) == ISURUS_WH_OK);

    /* Configurable `allow_http` still blocks private/metadata IPs */
    cfg.allow_http = true;
    CHECK(isurus_wh_validate_url("http://93.184.216.34/hook", &cfg) == ISURUS_WH_OK);
    CHECK(isurus_wh_validate_url("http://169.254.169.254/latest/meta-data/", &cfg)
          == ISURUS_WH_ERR_SSRF_BLOCKED_IP);

    /* Verify co-inclusion with isurus_rt.h works cleanly */
    CHECK(isurus_ct_eq_mem("abc", "abc", 3));

    return 0;
}

int main(void) {
    RUN_TEST(test_sha256_and_hmac_vectors);
    RUN_TEST(test_stripe_sign_verify_and_rotation);
    RUN_TEST(test_github_sign_verify);
    RUN_TEST(test_replay_ring);
    RUN_TEST(test_ssrf_validator);
    printf("ALL %d webhook security tests passed.\n", g_passed);
    return 0;
}
