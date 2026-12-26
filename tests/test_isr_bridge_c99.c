#include "isurus_isr_bridge.h"

static int g_checks = 0;

#define CHECK(cond, msg) do {                                                \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__);    \
        return 1;                                                            \
    }                                                                        \
    g_checks++;                                                              \
} while (0)

static int test_bridge_sdk_capabilities(void) {
    char buf[512];
    int n;

    CHECK(isurus_bridge_sdk_capabilities_json(NULL, 64) == ISURUS_BRIDGE_ERR_ARG,
          "capabilities NULL buf rejected");
    CHECK(isurus_bridge_sdk_capabilities_json(buf, 0) == ISURUS_BRIDGE_ERR_ARG,
          "capabilities zero cap rejected");
    CHECK(isurus_bridge_sdk_capabilities_json(buf, 16) == ISURUS_BRIDGE_ERR_BUF,
          "capabilities small cap rejected");

    n = isurus_bridge_sdk_capabilities_json(buf, sizeof(buf));
    CHECK(n > 0 && (size_t)n < sizeof(buf), "capabilities json succeeded");
    CHECK(strstr(buf, "\"version\":\"isurus-stack-1.1.0\"") != NULL,
          "capabilities json contains version");
    CHECK(strstr(buf, "\"modules\":54") != NULL,
          "capabilities json reports 54 modules");
    CHECK(strstr(buf, "\"network\":true") != NULL &&
          strstr(buf, "\"storage\":true") != NULL &&
          strstr(buf, "\"auth\":true") != NULL &&
          strstr(buf, "\"messaging\":true") != NULL &&
          strstr(buf, "\"observability\":true") != NULL &&
          strstr(buf, "\"fintech\":true") != NULL,
          "capabilities json reports all subsystems enabled");
    printf("bridge sdk: %s\n", buf);
    return 0;
}

static int test_bridge_http_route_match(void) {
    CHECK(isurus_bridge_http_route_match(NULL, "/v1/items/1") == ISURUS_BRIDGE_ERR_ARG,
          "route NULL pattern rejected");
    CHECK(isurus_bridge_http_route_match("/v1/items/:id", NULL) == ISURUS_BRIDGE_ERR_ARG,
          "route NULL path rejected");
    CHECK(isurus_bridge_http_route_match("/v1/items/:id", "/v1/items/abc-123") == 1,
          "route matches param segment");
    CHECK(isurus_bridge_http_route_match("/v1/items/:id", "/v1/items") == 0,
          "route rejects missing segment");
    CHECK(isurus_bridge_http_route_match("/v1/items/:id", "/v1/items/../secret") == 0,
          "route rejects dot-dot traversal");
    CHECK(isurus_bridge_http_route_match("/v1/items/:id", "/v1/items/%2e%2e") == 0,
          "route rejects percent-encoded traversal");
    CHECK(isurus_bridge_http_route_match("/v1/items/:id", "/v1/items/a\r\nb") == 0,
          "route rejects CRLF injection");
    CHECK(isurus_bridge_http_route_match("v1/items/:id", "/v1/items/1") == 0,
          "route rejects relative pattern");
    return 0;
}

static int test_bridge_kv_resp3(void) {
    char buf[256];
    size_t len = 0u;

    CHECK(isurus_bridge_kv_resp3_encode_get(NULL, 64, &len, "k") == ISURUS_BRIDGE_ERR_ARG,
          "resp3 get NULL buf rejected");
    CHECK(isurus_bridge_kv_resp3_encode_get(buf, sizeof(buf), &len, "") == ISURUS_BRIDGE_ERR_UNSAFE,
          "resp3 get empty key rejected");
    CHECK(isurus_bridge_kv_resp3_encode_get(buf, sizeof(buf), &len, "bad\r\nkey") == ISURUS_BRIDGE_ERR_UNSAFE,
          "resp3 get CRLF key rejected");
    CHECK(isurus_bridge_kv_resp3_encode_get(buf, 4, &len, "acct:1") == ISURUS_BRIDGE_ERR_BUF,
          "resp3 get tiny buffer rejected");

    CHECK(isurus_bridge_kv_resp3_encode_get(buf, sizeof(buf), &len, "acct:1") == ISURUS_BRIDGE_OK,
          "resp3 get succeeded");
    CHECK(strcmp(buf, "*2\r\n$3\r\nGET\r\n$6\r\nacct:1\r\n") == 0 && len == strlen(buf),
          "resp3 get exact wire encoding");

    CHECK(isurus_bridge_kv_resp3_encode_set(buf, sizeof(buf), &len, "acct:1", "1000", 0u) == ISURUS_BRIDGE_OK,
          "resp3 set without ttl succeeded");
    CHECK(strcmp(buf, "*3\r\n$3\r\nSET\r\n$6\r\nacct:1\r\n$4\r\n1000\r\n") == 0 && len == strlen(buf),
          "resp3 set exact wire encoding");

    CHECK(isurus_bridge_kv_resp3_encode_set(buf, sizeof(buf), &len, "sess:9", "ok", 5000u) == ISURUS_BRIDGE_OK,
          "resp3 set with PX ttl succeeded");
    CHECK(strcmp(buf, "*5\r\n$3\r\nSET\r\n$6\r\nsess:9\r\n$2\r\nok\r\n$2\r\nPX\r\n$4\r\n5000\r\n") == 0 &&
          len == strlen(buf),
          "resp3 set PX exact wire encoding");

    CHECK(isurus_bridge_kv_resp3_encode_set(buf, sizeof(buf), &len, "k\n1", "v", 0u) == ISURUS_BRIDGE_ERR_UNSAFE,
          "resp3 set LF key rejected");
    CHECK(isurus_bridge_kv_resp3_encode_set(buf, sizeof(buf), &len, "k", NULL, 0u) == ISURUS_BRIDGE_ERR_ARG,
          "resp3 set NULL value rejected");
    return 0;
}

static int test_bridge_ledger_fee(void) {
    int64_t fee = -1;
    int64_t net = -1;

    CHECK(isurus_bridge_ledger_calc_fee_bps(1000, 250, NULL, &net) == ISURUS_BRIDGE_ERR_ARG,
          "ledger NULL out_fee rejected");
    CHECK(isurus_bridge_ledger_calc_fee_bps(-100, 250, &fee, &net) == ISURUS_BRIDGE_ERR_ARG,
          "ledger negative amount rejected");
    CHECK(isurus_bridge_ledger_calc_fee_bps(1000, -1, &fee, &net) == ISURUS_BRIDGE_ERR_ARG,
          "ledger negative bps rejected");
    CHECK(isurus_bridge_ledger_calc_fee_bps(1000, 10001, &fee, &net) == ISURUS_BRIDGE_ERR_ARG,
          "ledger bps > 10000 rejected");

    /* 250 bps (2.5%) of 1000 = 25, net = 975 */
    CHECK(isurus_bridge_ledger_calc_fee_bps(1000, 250, &fee, &net) == ISURUS_BRIDGE_OK,
          "ledger fee 250 bps of 1000 ok");
    CHECK(fee == 25 && net == 975 && fee + net == 1000,
          "ledger fee 25, net 975");

    /* Banker's rounding HALF_EVEN ties:
     * 100 * 50 / 10000 = 0.5 -> rounds to even 0
     * 300 * 50 / 10000 = 1.5 -> rounds to even 2
     * 500 * 50 / 10000 = 2.5 -> rounds to even 2
     * 700 * 50 / 10000 = 3.5 -> rounds to even 4
     */
    CHECK(isurus_bridge_ledger_calc_fee_bps(100, 50, &fee, &net) == ISURUS_BRIDGE_OK && fee == 0 && net == 100,
          "banker round 0.5 -> 0");
    CHECK(isurus_bridge_ledger_calc_fee_bps(300, 50, &fee, &net) == ISURUS_BRIDGE_OK && fee == 2 && net == 298,
          "banker round 1.5 -> 2");
    CHECK(isurus_bridge_ledger_calc_fee_bps(500, 50, &fee, &net) == ISURUS_BRIDGE_OK && fee == 2 && net == 498,
          "banker round 2.5 -> 2");
    CHECK(isurus_bridge_ledger_calc_fee_bps(700, 50, &fee, &net) == ISURUS_BRIDGE_OK && fee == 4 && net == 696,
          "banker round 3.5 -> 4");

    /* Zero fee and 100% fee edge cases */
    CHECK(isurus_bridge_ledger_calc_fee_bps(5000, 0, &fee, &net) == ISURUS_BRIDGE_OK && fee == 0 && net == 5000,
          "zero bps fee");
    CHECK(isurus_bridge_ledger_calc_fee_bps(5000, 10000, &fee, &net) == ISURUS_BRIDGE_OK && fee == 5000 && net == 0,
          "10000 bps fee");
    return 0;
}

static int test_bridge_tls_validate_pem_pair(void) {
    const char *good_cert =
        "-----BEGIN CERTIFICATE-----\n"
        "MIIB+DCCAWECAQEwDQYJKoZIhvcNAQELBQAw\n"
        "-----END CERTIFICATE-----\n";
    const char *good_pkcs8_key =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH\n"
        "-----END PRIVATE KEY-----\n";
    const char *good_ec_key =
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIExampleECKeyDataBlock012345\n"
        "-----END EC PRIVATE KEY-----\n";
    const char *bad_empty_cert =
        "-----BEGIN CERTIFICATE-----\n"
        "\n"
        "-----END CERTIFICATE-----\n";
    const char *bad_junk_key =
        "-----BEGIN PRIVATE KEY-----\n"
        "NOT@VALID!BASE64\n"
        "-----END PRIVATE KEY-----\n";

    CHECK(isurus_bridge_tls_validate_pem_pair(NULL, good_pkcs8_key) == ISURUS_BRIDGE_ERR_ARG,
          "tls NULL cert rejected");
    CHECK(isurus_bridge_tls_validate_pem_pair(good_cert, "") == ISURUS_BRIDGE_ERR_ARG,
          "tls empty key rejected");
    CHECK(isurus_bridge_tls_validate_pem_pair(bad_empty_cert, good_pkcs8_key) == ISURUS_BRIDGE_ERR_FORMAT,
          "tls empty cert body rejected");
    CHECK(isurus_bridge_tls_validate_pem_pair(good_cert, bad_junk_key) == ISURUS_BRIDGE_ERR_FORMAT,
          "tls invalid base64 key rejected");
    CHECK(isurus_bridge_tls_validate_pem_pair(good_cert, good_cert) == ISURUS_BRIDGE_ERR_FORMAT,
          "tls cert used as key rejected");
    CHECK(isurus_bridge_tls_validate_pem_pair(good_cert, good_pkcs8_key) == ISURUS_BRIDGE_OK,
          "tls valid cert + pkcs8 key accepted");
    CHECK(isurus_bridge_tls_validate_pem_pair(good_cert, good_ec_key) == ISURUS_BRIDGE_OK,
          "tls valid cert + ec key accepted");
    return 0;
}

int main(void) {
    if (test_bridge_sdk_capabilities() != 0) return 1;
    if (test_bridge_http_route_match() != 0) return 1;
    if (test_bridge_kv_resp3() != 0) return 1;
    if (test_bridge_ledger_fee() != 0) return 1;
    if (test_bridge_tls_validate_pem_pair() != 0) return 1;
    printf("PASS: %d checks in test_isr_bridge_c99\n", g_checks);
    return 0;
}
