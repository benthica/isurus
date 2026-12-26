/*
 * Wave 7 Storage, Security & FinTech E2E Test (benthica/isurus Wave 8 #80).
 *
 * Exercises a realistic multi-subsystem commerce/storage/security workflow in
 * ONE strict ISO C99 binary under ASan+UBSan (NO -lm) across all 9 Wave 7
 * runtime headers:
 *   1. isurus_x509_der.h          - X.509 v3 DER/PEM client cert + SAN wildcard match
 *   2. isurus_json_schema_patch.h - JSON Schema validate, RFC 6902 Patch & RFC 9457 Problem Details
 *   3. isurus_feature_flags.h     - Deterministic A/B fee tier evaluation & rollout
 *   4. isurus_consistent_hash.h   - Ketama ring & Jump consistent hashing shard routing
 *   5. isurus_geo.h               - Geohash encode & Haversine radius search for nearest hub
 *   6. isurus_ledger.h            - Multi-leg double-entry ledger, banker's rounding & trial balance
 *   7. isurus_compress.h          - LZ4 & Gzip receipt compression round-trip + integrity
 *   8. isurus_lsm_kv.h            - CRC32C WAL recovery, LSM-Tree SSTable flush & compaction
 *   9. isurus_tsdb.h              - Gorilla-compressed telemetry samples, query & rollups
 *
 * Compile & run:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime tests/test_wave7_storage_fintech_e2e.c -o /tmp/test_wave7_storage_fintech_e2e \
 *      && /tmp/test_wave7_storage_fintech_e2e && rm -f /tmp/test_wave7_storage_fintech_e2e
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

#include "isurus_x509_der.h"
#include "isurus_json_schema_patch.h"
#include "isurus_feature_flags.h"
#include "isurus_consistent_hash.h"
#include "isurus_geo.h"
#include "isurus_ledger.h"
#include "isurus_compress.h"
#include "isurus_lsm_kv.h"
#include "isurus_tsdb.h"

/* ---- Shared helpers ---- */

static double e2e_abs_diff(double a, double b) {
    return (a >= b) ? (a - b) : (b - a);
}

static isurus_money_t must_money(int64_t minor, const char *ccy, uint8_t scale) {
    isurus_money_t m;
    assert(isurus_ledger_money_make(minor, ccy, scale, &m) == ISURUS_LEDGER_OK);
    return m;
}

/* ---- Minimal DER & PEM builders for Stage 1 ---- */

typedef struct {
    uint8_t buf[2048];
    size_t len;
} e2e_der_t;

static void der_push(e2e_der_t *d, const uint8_t *data, size_t n) {
    assert(d->len + n <= sizeof(d->buf));
    if (n > 0U) {
        memcpy(d->buf + d->len, data, n);
        d->len += n;
    }
}

static void der_push_u8(e2e_der_t *d, uint8_t b) {
    der_push(d, &b, 1U);
}

static void der_push_len(e2e_der_t *d, size_t n) {
    if (n < 128U) {
        der_push_u8(d, (uint8_t)n);
    } else if (n < 256U) {
        der_push_u8(d, 0x81U);
        der_push_u8(d, (uint8_t)n);
    } else {
        der_push_u8(d, 0x82U);
        der_push_u8(d, (uint8_t)(n >> 8));
        der_push_u8(d, (uint8_t)(n & 0xFFU));
    }
}

static void der_tlv(e2e_der_t *d, uint8_t tag, const uint8_t *val, size_t val_len) {
    der_push_u8(d, tag);
    der_push_len(d, val_len);
    der_push(d, val, val_len);
}

static void der_wrap(e2e_der_t *dst, uint8_t tag, const e2e_der_t *inner) {
    der_tlv(dst, tag, inner->buf, inner->len);
}

static void der_name_cn(e2e_der_t *dst, const char *cn) {
    static const uint8_t oid_cn[3] = { 0x55U, 0x04U, 0x03U };
    e2e_der_t atv = { {0}, 0 };
    e2e_der_t rdn = { {0}, 0 };
    e2e_der_t set = { {0}, 0 };
    e2e_der_t name = { {0}, 0 };

    der_tlv(&atv, ISURUS_X509_TAG_OID, oid_cn, sizeof(oid_cn));
    der_tlv(&atv, ISURUS_X509_TAG_UTF8STRING, (const uint8_t *)cn, strlen(cn));
    der_wrap(&rdn, ISURUS_X509_TAG_SEQUENCE, &atv);
    der_wrap(&set, ISURUS_X509_TAG_SET, &rdn);
    der_wrap(&name, ISURUS_X509_TAG_SEQUENCE, &set);
    der_push(dst, name.buf, name.len);
}

static void der_alg_sha256_rsa(e2e_der_t *dst) {
    static const uint8_t oid_rsa[9] = {
        0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0BU
    };
    e2e_der_t seq = { {0}, 0 };
    der_tlv(&seq, ISURUS_X509_TAG_OID, oid_rsa, sizeof(oid_rsa));
    der_tlv(&seq, ISURUS_X509_TAG_NULL, NULL, 0U);
    der_wrap(dst, ISURUS_X509_TAG_SEQUENCE, &seq);
}

static void build_client_cert_der(e2e_der_t *out) {
    static const uint8_t serial[4] = { 0x01U, 0x23U, 0x45U, 0x67U };
    static const uint8_t oid_bc[3] = { 0x55U, 0x1DU, 0x13U };
    static const uint8_t oid_san[3] = { 0x55U, 0x1DU, 0x11U };
    static const uint8_t ipv4[4] = { 10U, 20U, 30U, 40U };
    static const char *dns_san[2] = { "*.commerce.isurus.dev", "api.commerce.isurus.dev" };
    e2e_der_t tbs = { {0}, 0 };
    e2e_der_t ver_int = { {0}, 0 };
    e2e_der_t validity = { {0}, 0 };
    e2e_der_t spki = { {0}, 0 };
    e2e_der_t exts_seq = { {0}, 0 };
    e2e_der_t exts_wrap = { {0}, 0 };
    e2e_der_t cert_seq = { {0}, 0 };
    uint8_t ver_v3 = 2U;
    uint8_t dummy_key[17];
    uint8_t sig[17];
    size_t i;

    /* [0] EXPLICIT Version v3 */
    der_tlv(&ver_int, ISURUS_X509_TAG_INTEGER, &ver_v3, 1U);
    der_wrap(&tbs, ISURUS_X509_TAG_CTX_0_EXP, &ver_int);
    /* serialNumber & signature AlgID */
    der_tlv(&tbs, ISURUS_X509_TAG_INTEGER, serial, sizeof(serial));
    der_alg_sha256_rsa(&tbs);
    /* issuer */
    der_name_cn(&tbs, "Isurus Root CA");
    /* validity: 2026-01-01 .. 2027-12-31 */
    der_tlv(&validity, ISURUS_X509_TAG_UTCTIME, (const uint8_t *)"260101000000Z", 13U);
    der_tlv(&validity, ISURUS_X509_TAG_UTCTIME, (const uint8_t *)"271231235959Z", 13U);
    der_wrap(&tbs, ISURUS_X509_TAG_SEQUENCE, &validity);
    /* subject */
    der_name_cn(&tbs, "orders-gateway.internal");
    /* subjectPublicKeyInfo */
    memset(dummy_key, 0xAB, sizeof(dummy_key));
    dummy_key[0] = 0x00U;
    der_alg_sha256_rsa(&spki);
    der_tlv(&spki, ISURUS_X509_TAG_BIT_STRING, dummy_key, sizeof(dummy_key));
    der_wrap(&tbs, ISURUS_X509_TAG_SEQUENCE, &spki);

    /* BasicConstraints: CA=FALSE (critical) */
    {
        e2e_der_t bc_seq = { {0}, 0 };
        e2e_der_t bc_val = { {0}, 0 };
        e2e_der_t ext = { {0}, 0 };
        uint8_t crit = 0xFFU;
        uint8_t is_ca = 0x00U;
        der_tlv(&bc_seq, ISURUS_X509_TAG_BOOLEAN, &is_ca, 1U);
        der_wrap(&bc_val, ISURUS_X509_TAG_SEQUENCE, &bc_seq);
        der_tlv(&ext, ISURUS_X509_TAG_OID, oid_bc, sizeof(oid_bc));
        der_tlv(&ext, ISURUS_X509_TAG_BOOLEAN, &crit, 1U);
        der_tlv(&ext, ISURUS_X509_TAG_OCTET_STRING, bc_val.buf, bc_val.len);
        der_wrap(&exts_seq, ISURUS_X509_TAG_SEQUENCE, &ext);
    }

    /* SubjectAlternativeName: wildcard DNS + exact DNS + IPv4 */
    {
        e2e_der_t gn_seq = { {0}, 0 };
        e2e_der_t san_val = { {0}, 0 };
        e2e_der_t ext = { {0}, 0 };
        for (i = 0U; i < 2U; i++) {
            der_tlv(&gn_seq, ISURUS_X509_TAG_CTX_2_IMP,
                    (const uint8_t *)dns_san[i], strlen(dns_san[i]));
        }
        der_tlv(&gn_seq, ISURUS_X509_TAG_CTX_7_IMP, ipv4, sizeof(ipv4));
        der_wrap(&san_val, ISURUS_X509_TAG_SEQUENCE, &gn_seq);
        der_tlv(&ext, ISURUS_X509_TAG_OID, oid_san, sizeof(oid_san));
        der_tlv(&ext, ISURUS_X509_TAG_OCTET_STRING, san_val.buf, san_val.len);
        der_wrap(&exts_seq, ISURUS_X509_TAG_SEQUENCE, &ext);
    }

    der_wrap(&exts_wrap, ISURUS_X509_TAG_SEQUENCE, &exts_seq);
    der_wrap(&tbs, ISURUS_X509_TAG_CTX_3_EXP, &exts_wrap);

    /* Outer Certificate */
    der_wrap(&cert_seq, ISURUS_X509_TAG_SEQUENCE, &tbs);
    der_alg_sha256_rsa(&cert_seq);
    memset(sig, 0x55, sizeof(sig));
    sig[0] = 0x00U;
    der_tlv(&cert_seq, ISURUS_X509_TAG_BIT_STRING, sig, sizeof(sig));

    memset(out, 0, sizeof(*out));
    der_wrap(out, ISURUS_X509_TAG_SEQUENCE, &cert_seq);
}

static size_t e2e_base64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0U;
    size_t o = 0U;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0U;
        uint32_t c = (i < len) ? in[i++] : 0U;
        uint32_t triple = (a << 16) | (b << 8) | c;
        assert(o + 4U < cap);
        out[o++] = tbl[(triple >> 18) & 0x3FU];
        out[o++] = tbl[(triple >> 12) & 0x3FU];
        out[o++] = tbl[(triple >> 6) & 0x3FU];
        out[o++] = tbl[triple & 0x3FU];
    }
    if (len % 3U == 1U) {
        out[o - 2U] = '=';
        out[o - 1U] = '=';
    } else if (len % 3U == 2U) {
        out[o - 1U] = '=';
    }
    out[o] = '\0';
    return o;
}

/* ---- Stage 1: X.509 v3 DER/PEM Client Cert + SAN Wildcard Match ---- */

static void stage1_x509_client_cert(void) {
    e2e_der_t der;
    char b64[4096];
    char pem[4608];
    uint8_t pem_decoded[2048];
    size_t pem_decoded_len = 0U;
    isurus_x509_cert cert_der;
    isurus_x509_cert cert_pem;
    int rc;
    int n;

    build_client_cert_der(&der);
    rc = isurus_x509_parse_der(der.buf, der.len, &cert_der);
    assert(rc == ISURUS_X509_OK);
    assert(cert_der.version == 3U);
    assert(cert_der.has_basic_constraints && cert_der.is_ca == 0U);
    assert(cert_der.has_san && cert_der.san_dns_count == 2U);

    /* Wrap DER into PEM and round-trip parse */
    e2e_base64_encode(der.buf, der.len, b64, sizeof(b64));
    n = snprintf(pem, sizeof(pem),
                 "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n",
                 b64);
    assert(n > 0 && (size_t)n < sizeof(pem));

    rc = isurus_x509_parse_pem(pem, (size_t)n, pem_decoded, sizeof(pem_decoded),
                               &pem_decoded_len, &cert_pem);
    assert(rc == ISURUS_X509_OK);
    assert(pem_decoded_len == der.len);
    assert(memcmp(pem_decoded, der.buf, der.len) == 0);
    assert(cert_pem.version == 3U);

    /* Validity window checks: 2026-12-26 (1798243200) is inside [2026-01-01, 2027-12-31] */
    assert(isurus_x509_check_validity(&cert_pem, 1798243200LL) == ISURUS_X509_OK);
    assert(isurus_x509_check_validity(&cert_pem, cert_pem.not_before - 1LL) == ISURUS_X509_ERR_NOT_YET_VALID);
    assert(isurus_x509_check_validity(&cert_pem, cert_pem.not_after + 1LL) == ISURUS_X509_ERR_EXPIRED);

    /* SAN wildcard DNS & IPv4 matching */
    assert(isurus_x509_match_hostname(&cert_pem, "edge-01.commerce.isurus.dev") == ISURUS_X509_OK);
    assert(isurus_x509_match_hostname(&cert_pem, "api.commerce.isurus.dev") == ISURUS_X509_OK);
    assert(isurus_x509_match_hostname(&cert_pem, "a.b.commerce.isurus.dev") == ISURUS_X509_ERR_HOST_MISMATCH);
    assert(isurus_x509_match_hostname(&cert_pem, "evil.example.com") == ISURUS_X509_ERR_HOST_MISMATCH);
    {
        static const uint8_t ip_ok[4] = { 10U, 20U, 30U, 40U };
        static const uint8_t ip_bad[4] = { 10U, 20U, 30U, 41U };
        assert(isurus_x509_match_san_ip(&cert_pem, ip_ok, sizeof(ip_ok)) == ISURUS_X509_OK);
        assert(isurus_x509_match_san_ip(&cert_pem, ip_bad, sizeof(ip_bad)) == ISURUS_X509_ERR_HOST_MISMATCH);
    }

    printf("  [PASS] stage1_x509_client_cert (der=%zuB, san_dns=%u, wildcard=OK)\n",
           der.len, (unsigned)cert_pem.san_dns_count);
}

/* ---- Stage 2: JSON Schema Validation, RFC 6902 Patch & RFC 9457 Problem Details ---- */

static void stage2_json_schema_patch_problem(char *patched_out, size_t patched_cap) {
    static const char *schema_json =
        "{"
        "  \"type\":\"object\","
        "  \"required\":[\"order_id\",\"tenant_id\",\"amount_minor\",\"currency\",\"items\",\"ver\"],"
        "  \"additionalProperties\":false,"
        "  \"properties\":{"
        "    \"order_id\":{\"type\":\"string\",\"minLength\":4,\"maxLength\":32},"
        "    \"tenant_id\":{\"type\":\"string\",\"minLength\":3,\"maxLength\":32},"
        "    \"amount_minor\":{\"type\":\"integer\",\"minimum\":100,\"maximum\":100000000},"
        "    \"currency\":{\"type\":\"string\",\"enum\":[\"USD\",\"THB\",\"EUR\"]},"
        "    \"items\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":50,\"items\":{\"type\":\"string\"}},"
        "    \"ver\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":10},"
        "    \"hub\":{\"type\":\"string\",\"minLength\":3,\"maxLength\":32},"
        "    \"fee_tier\":{\"type\":\"string\",\"enum\":[\"standard\",\"discounted\"]},"
        "    \"tags\":{\"type\":\"array\",\"minItems\":0,\"maxItems\":10,\"items\":{\"type\":\"string\"}}"
        "  }"
        "}";
    static const char *bad_order_json =
        "{\"order_id\":\"x\",\"tenant_id\":\"ac\",\"amount_minor\":50,\"currency\":\"XYZ\",\"items\":[],\"ver\":1,\"rogue\":true}";
    static const char *good_order_json =
        "{\"order_id\":\"ord-2026-0001\",\"tenant_id\":\"tenant-bkk-42\",\"amount_minor\":100000,"
        "\"currency\":\"USD\",\"items\":[\"sku-gpu-1\",\"sku-ssd-2\"],\"ver\":1,\"tags\":[\"web\"]}";
    static const char *ok_patch_json =
        "["
        "  {\"op\":\"test\",\"path\":\"/ver\",\"value\":1},"
        "  {\"op\":\"replace\",\"path\":\"/ver\",\"value\":2},"
        "  {\"op\":\"add\",\"path\":\"/fee_tier\",\"value\":\"discounted\"},"
        "  {\"op\":\"add\",\"path\":\"/hub\",\"value\":\"bkk-central\"},"
        "  {\"op\":\"add\",\"path\":\"/tags/-\",\"value\":\"verified\"}"
        "]";
    static const char *bad_patch_json =
        "["
        "  {\"op\":\"replace\",\"path\":\"/currency\",\"value\":\"EUR\"},"
        "  {\"op\":\"test\",\"path\":\"/ver\",\"value\":999}"
        "]";

    isurus_jsp_value_t *schema = NULL;
    isurus_jsp_value_t *bad_doc = NULL;
    isurus_jsp_value_t *good_doc = NULL;
    isurus_jsp_value_t *ok_patch = NULL;
    isurus_jsp_value_t *bad_patch = NULL;
    isurus_jsp_value_t *snapshot = NULL;
    isurus_jsp_value_t *problem_doc = NULL;
    isurus_jsp_parse_error_t perr;
    isurus_jsp_patch_error_t patch_err;
    isurus_jsp_validation_t vres;
    isurus_jsp_problem_t prob;
    char pbuf[2048];
    size_t plen = 0U;
    size_t out_len = 0U;
    const isurus_jsp_value_t *fld = NULL;

    assert(isurus_jsp_parse(schema_json, &schema, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(bad_order_json, &bad_doc, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(good_order_json, &good_doc, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(ok_patch_json, &ok_patch, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(bad_patch_json, &bad_patch, &perr) == ISURUS_JSP_OK);

    /* Reject bad input and verify RFC 9457 Problem Details */
    assert(isurus_jsp_validate(schema, bad_doc, &vres) == ISURUS_JSP_ERR_VALIDATION_FAILED);
    assert(!vres.valid && vres.error_count == 6U);

    prob.type = "https://api.isurus.dev/probs/order-invalid";
    prob.title = "Order validation failed";
    prob.status = 422;
    prob.detail = "Incoming order payload violated JSON Schema constraints";
    prob.instance = "/v1/orders";
    prob.validation = &vres;

    assert(strcmp(ISURUS_JSP_PROBLEM_MEDIA_TYPE, "application/problem+json") == 0);
    assert(isurus_jsp_problem_serialize(&prob, pbuf, sizeof(pbuf), &plen) == ISURUS_JSP_OK);
    assert(isurus_jsp_parse(pbuf, &problem_doc, &perr) == ISURUS_JSP_OK);
    assert(isurus_jsp_pointer_get(problem_doc, "/status", &fld) == ISURUS_JSP_OK &&
           fld->as.number.int_value == 422);
    assert(isurus_jsp_pointer_get(problem_doc, "/errors", &fld) == ISURUS_JSP_OK &&
           fld->type == ISURUS_JSP_ARRAY && fld->as.array.count == 6U);

    /* Validate good order */
    assert(isurus_jsp_validate(schema, good_doc, &vres) == ISURUS_JSP_OK && vres.valid);

    /* Atomic rollback on failing patch */
    snapshot = isurus_jsp_clone(good_doc);
    assert(isurus_jsp_patch_apply(&good_doc, bad_patch, &patch_err) == ISURUS_JSP_ERR_PATCH_TEST_FAILED);
    assert(patch_err.op_index == 1U);
    assert(isurus_jsp_equal(good_doc, snapshot));
    isurus_jsp_value_free(snapshot);

    /* Apply valid patch & re-validate */
    assert(isurus_jsp_patch_apply(&good_doc, ok_patch, &patch_err) == ISURUS_JSP_OK);
    assert(isurus_jsp_validate(schema, good_doc, &vres) == ISURUS_JSP_OK && vres.valid);
    assert(isurus_jsp_pointer_get(good_doc, "/ver", &fld) == ISURUS_JSP_OK &&
           fld->as.number.int_value == 2);
    assert(isurus_jsp_pointer_get(good_doc, "/hub", &fld) == ISURUS_JSP_OK &&
           strcmp(fld->as.string.data, "bkk-central") == 0);
    assert(isurus_jsp_serialize(good_doc, patched_out, patched_cap, &out_len) == ISURUS_JSP_OK);
    assert(out_len > 0U);

    isurus_jsp_value_free(problem_doc);
    isurus_jsp_value_free(bad_patch);
    isurus_jsp_value_free(ok_patch);
    isurus_jsp_value_free(good_doc);
    isurus_jsp_value_free(bad_doc);
    isurus_jsp_value_free(schema);

    printf("  [PASS] stage2_json_schema_patch_problem (rfc9457_errs=6, patched=%zuB)\n", out_len);
}

/* ---- Stage 3: Feature Flags + Consistent Hashing + Geo Fulfillment Hub ---- */

static void stage3_flags_chash_geo(const char *tenant_id,
                                   const char *order_id,
                                   int64_t *out_fee_bps,
                                   char *out_shard,
                                   size_t out_shard_cap,
                                   int32_t *out_jump_bucket,
                                   uint64_t *out_hub_id,
                                   char *out_geohash) {
    isurus_ff_store_t *store = (isurus_ff_store_t *)calloc(1U, sizeof(*store));
    isurus_ff_context_t ctx;
    isurus_ff_eval_t ev1;
    isurus_ff_eval_t ev2;
    isurus_chash_ring_t ring;
    const char *shard_ptr = NULL;
    const char *replicas[3];
    size_t rep_count = 0U;
    uint64_t order_hash;
    isurus_geo_index_t geo;
    isurus_geo_result_t hits[8];
    int n_hits;
    char hash_buf[ISURUS_GEO_HASH_BUF_SIZE];

    assert(store != NULL);
    isurus_ff_store_init(store);
    assert(isurus_ff_add_flag(store, "fee_tier_exp", "commerce-q4-2026", false, "standard") == ISURUS_FF_OK);
    assert(isurus_ff_add_variant(store, "fee_tier_exp", "discounted", 5000U, true, "{\"bps\":150}") == ISURUS_FF_OK);
    assert(isurus_ff_add_variant(store, "fee_tier_exp", "standard", 5000U, true, "{\"bps\":250}") == ISURUS_FF_OK);

    isurus_ff_context_init(&ctx, tenant_id);
    assert(isurus_ff_context_set_attr(&ctx, "region", "ap-southeast-1") == ISURUS_FF_OK);
    ev1 = isurus_ff_evaluate(store, "fee_tier_exp", &ctx);
    ev2 = isurus_ff_evaluate(store, "fee_tier_exp", &ctx);
    assert(ev1.enabled && ev2.enabled);
    assert(strcmp(ev1.variant, ev2.variant) == 0);
    *out_fee_bps = (strcmp(ev1.variant, "discounted") == 0) ? 150LL : 250LL;
    free(store);

    /* Ketama ring + Jump consistent hash shard routing */
    assert(isurus_chash_ring_init(&ring, 160U) == ISURUS_CHASH_OK);
    assert(isurus_chash_ring_add(&ring, "shard-a", 2U) == ISURUS_CHASH_OK);
    assert(isurus_chash_ring_add(&ring, "shard-b", 1U) == ISURUS_CHASH_OK);
    assert(isurus_chash_ring_add(&ring, "shard-c", 1U) == ISURUS_CHASH_OK);
    assert(isurus_chash_ring_get_str(&ring, order_id, &shard_ptr) == ISURUS_CHASH_OK);
    assert(isurus_chash_ring_get_replicas_str(&ring, order_id, 3U, replicas, &rep_count) == ISURUS_CHASH_OK);
    assert(rep_count == 3U);
    assert(strcmp(replicas[0], shard_ptr) == 0);
    assert(strcmp(replicas[0], replicas[1]) != 0 && strcmp(replicas[1], replicas[2]) != 0);
    assert(strlen(shard_ptr) + 1U <= out_shard_cap);
    memcpy(out_shard, shard_ptr, strlen(shard_ptr) + 1U);

    order_hash = isurus_chash_hash_str(order_id);
    *out_jump_bucket = isurus_chash_jump(order_hash, 16);
    assert(*out_jump_bucket >= 0 && *out_jump_bucket < 16);
    assert(isurus_chash_jump(order_hash, 16) == *out_jump_bucket);
    isurus_chash_ring_free(&ring);

    /* Geohash + Haversine nearest fulfillment hub search (Bangkok area) */
    assert(isurus_geo_hash_encode(13.7563, 100.5018, 7, hash_buf, sizeof(hash_buf)) == ISURUS_GEO_OK);
    assert(strncmp(hash_buf, "w4rq", 4) == 0);
    memcpy(out_geohash, hash_buf, 8U);

    assert(isurus_geo_index_init(&geo) == ISURUS_GEO_OK);
    assert(isurus_geo_index_add(&geo, 101ULL, 13.7563, 100.5018) == ISURUS_GEO_OK); /* bkk-central */
    assert(isurus_geo_index_add(&geo, 102ULL, 13.7462, 100.5347) == ISURUS_GEO_OK); /* siam-micro */
    assert(isurus_geo_index_add(&geo, 103ULL, 13.8500, 100.5600) == ISURUS_GEO_OK); /* bkk-north */
    assert(isurus_geo_index_add(&geo, 201ULL, 18.7883, 98.9853) == ISURUS_GEO_OK);  /* cnx-hub (~583km) */

    n_hits = isurus_geo_index_radius_search(&geo, 13.7540, 100.5060, 10000.0, hits, 8);
    assert(n_hits == 2); /* bkk-central and siam-micro within 10km */
    assert(hits[0].id == 101ULL);
    assert(hits[0].distance_m < hits[1].distance_m);
    *out_hub_id = hits[0].id;
    isurus_geo_index_free(&geo);

    printf("  [PASS] stage3_flags_chash_geo (fee_bps=%lld, shard=%s, jump=%d, geohash=%s, hub=%llu)\n",
           (long long)*out_fee_bps, out_shard, *out_jump_bucket, out_geohash,
           (unsigned long long)*out_hub_id);
}

/* ---- Stage 4: Double-Entry Ledger with Banker's Rounding & Trial Balance ---- */

static void stage4_double_entry_ledger(int64_t gross_minor,
                                       int64_t fee_bps,
                                       int64_t *out_fee_minor,
                                       int64_t *out_net_minor) {
    isurus_ledger_t ledger;
    isurus_money_t gross = must_money(gross_minor, "USD", 2U);
    isurus_money_t fee;
    isurus_money_t net;
    isurus_money_t bal;
    isurus_money_t br_out;
    isurus_ledger_trial_balance_t tb;
    uint64_t id1 = 0U;
    uint64_t id2 = 0U;
    uint64_t dup_id = 0U;

    /* Banker's rounding (half-to-even) invariants */
    assert(isurus_ledger_money_mul_bps(must_money(1, "USD", 2U), 5000, &br_out) == ISURUS_LEDGER_OK && br_out.amount_minor == 0);
    assert(isurus_ledger_money_mul_bps(must_money(3, "USD", 2U), 5000, &br_out) == ISURUS_LEDGER_OK && br_out.amount_minor == 2);
    assert(isurus_ledger_money_mul_bps(must_money(5, "USD", 2U), 5000, &br_out) == ISURUS_LEDGER_OK && br_out.amount_minor == 2);
    assert(isurus_ledger_money_mul_bps(must_money(7, "USD", 2U), 5000, &br_out) == ISURUS_LEDGER_OK && br_out.amount_minor == 4);

    assert(isurus_ledger_money_mul_bps(gross, fee_bps, &fee) == ISURUS_LEDGER_OK);
    assert(isurus_ledger_money_sub(gross, fee, &net) == ISURUS_LEDGER_OK);
    *out_fee_minor = fee.amount_minor;
    *out_net_minor = net.amount_minor;

    isurus_ledger_init(&ledger);
    assert(isurus_ledger_create_account(&ledger, "customer_cash", "Customer Cash", ISURUS_LEDGER_ASSET, "USD", 2U, false) == ISURUS_LEDGER_OK);
    assert(isurus_ledger_create_account(&ledger, "merchant_payable", "Merchant Payable", ISURUS_LEDGER_LIABILITY, "USD", 2U, false) == ISURUS_LEDGER_OK);
    assert(isurus_ledger_create_account(&ledger, "platform_fee_rev", "Platform Fee Rev", ISURUS_LEDGER_REVENUE, "USD", 2U, false) == ISURUS_LEDGER_OK);
    assert(isurus_ledger_create_account(&ledger, "clearing_equity", "Clearing Equity", ISURUS_LEDGER_EQUITY, "USD", 2U, false) == ISURUS_LEDGER_OK);

    /* 1. Fund customer wallet with $2,000.00 */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "customer_cash",   ISURUS_LEDGER_DEBIT,  must_money(200000, "USD", 2U) },
            { "clearing_equity", ISURUS_LEDGER_CREDIT, must_money(200000, "USD", 2U) }
        };
        assert(isurus_ledger_post_entry(&ledger, "fund-001", "Wallet funding", 1798243200LL, legs, 2U, &id1) == ISURUS_LEDGER_OK);
    }

    /* 2. Reject unbalanced settlement atomically */
    {
        isurus_ledger_leg_input_t bad_legs[2] = {
            { "customer_cash",    ISURUS_LEDGER_CREDIT, gross },
            { "merchant_payable", ISURUS_LEDGER_CREDIT, must_money(gross_minor - 1, "USD", 2U) }
        };
        assert(isurus_ledger_post_entry(&ledger, "bad-settle", "Unbalanced", 1798243201LL, bad_legs, 2U, &id2) == ISURUS_LEDGER_ERR_UNBALANCED);
    }

    /* 3. Post balanced 3-leg order settlement:
     *    CREDIT customer_cash (gross) / DEBIT? Wait:
     *    For ASSET credit decreases, so to keep balanced DEBIT == CREDIT:
     *      DEBIT  clearing_equity (gross)
     *      CREDIT merchant_payable (net)
     *      CREDIT platform_fee_rev (fee)
     */
    {
        isurus_ledger_leg_input_t settle_legs[3] = {
            { "clearing_equity",  ISURUS_LEDGER_DEBIT,  gross },
            { "merchant_payable", ISURUS_LEDGER_CREDIT, net   },
            { "platform_fee_rev", ISURUS_LEDGER_CREDIT, fee   }
        };
        assert(isurus_ledger_post_entry(&ledger, "ord-2026-0001-settle", "Order settlement", 1798243202LL, settle_legs, 3U, &id2) == ISURUS_LEDGER_OK);
        /* Idempotency duplicate rejected */
        assert(isurus_ledger_post_entry(&ledger, "ord-2026-0001-settle", "Retry", 1798243203LL, settle_legs, 3U, &dup_id) == ISURUS_LEDGER_ERR_DUPLICATE_KEY);
        assert(dup_id == id2);
    }

    assert(isurus_ledger_get_balance(&ledger, "platform_fee_rev", &bal) == ISURUS_LEDGER_OK &&
           bal.amount_minor == fee.amount_minor);
    assert(isurus_ledger_get_balance(&ledger, "merchant_payable", &bal) == ISURUS_LEDGER_OK &&
           bal.amount_minor == net.amount_minor);

    /* Global trial balance & tamper detection */
    assert(isurus_ledger_trial_balance_for_currency(&ledger, "USD", &tb) == ISURUS_LEDGER_OK);
    assert(tb.balanced);
    assert(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_OK);

    ledger.accounts[0].balance_minor += 1;
    assert(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_ERR_TRIAL_BALANCE);
    ledger.accounts[0].balance_minor -= 1;
    assert(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_OK);

    isurus_ledger_free(&ledger);
    printf("  [PASS] stage4_double_entry_ledger (gross=%lld, fee=%lld, net=%lld, trial_balance=OK)\n",
           (long long)gross_minor, (long long)*out_fee_minor, (long long)*out_net_minor);
}

/* ---- Stage 5: LZ4/Gzip Compression + CRC32C WAL/LSM-KV + Gorilla TSDB ---- */

static void stage5_compress_lsm_tsdb(const char *patched_order,
                                     const char *shard,
                                     int32_t jump_bucket,
                                     uint64_t hub_id,
                                     const char *geohash,
                                     int64_t fee_minor,
                                     int64_t net_minor) {
    char receipt[2048];
    int rlen_i;
    size_t rlen;
    uint8_t lz4_buf[4096];
    uint8_t lz4_rt[2048];
    size_t lz4_clen = 0U;
    size_t lz4_dlen = 0U;
    uint8_t gz_buf[4096];
    uint8_t gz_rt[2048];
    size_t gz_clen = 0U;
    size_t gz_dlen = 0U;

    isurus_lsm_buf_t wal;
    isurus_lsm_db_t db;
    isurus_lsm_wal_replay_report_t rep;
    isurus_lsm_sstable_t reopened;
    const uint8_t *got_val = NULL;
    size_t got_len = 0U;

    isurus_tsdb_series_t series;
    isurus_tsdb_sample_t q_out[64];
    isurus_tsdb_bucket_t buckets[16];
    size_t q_count = 0U;
    size_t b_count = 0U;
    size_t i;

    /* Build structured repetitive receipt payload */
    rlen_i = snprintf(receipt, sizeof(receipt),
                      "{\"receipt\":\"ord-2026-0001\",\"shard\":\"%s\",\"jump\":%d,"
                      "\"hub\":%llu,\"geohash\":\"%s\",\"fee_minor\":%lld,\"net_minor\":%lld,"
                      "\"order\":%s,\"line_items\":["
                      "\"item=sku-gpu-1;qty=1;status=settled;region=ap-southeast-1\","
                      "\"item=sku-ssd-2;qty=1;status=settled;region=ap-southeast-1\","
                      "\"item=sku-psu-3;qty=1;status=settled;region=ap-southeast-1\","
                      "\"item=sku-ram-4;qty=1;status=settled;region=ap-southeast-1\"],"
                      "\"audit\":\"verified-x509-rfc9457-ledger-settled\"}",
                      shard, jump_bucket, (unsigned long long)hub_id, geohash,
                      (long long)fee_minor, (long long)net_minor, patched_order);
    assert(rlen_i > 0 && (size_t)rlen_i < sizeof(receipt));
    rlen = (size_t)rlen_i;

    /* LZ4 round-trip */
    assert(isurus_cmp_lz4_compress((const uint8_t *)receipt, rlen, lz4_buf, sizeof(lz4_buf), &lz4_clen) == ISURUS_CMP_OK);
    assert(lz4_clen < rlen);
    assert(isurus_cmp_lz4_decompress(lz4_buf, lz4_clen, lz4_rt, sizeof(lz4_rt), &lz4_dlen) == ISURUS_CMP_OK);
    assert(lz4_dlen == rlen && memcmp(lz4_rt, receipt, rlen) == 0);

    /* Gzip round-trip + CRC32 tamper detection */
    assert(isurus_cmp_gzip_compress((const uint8_t *)receipt, rlen, gz_buf, sizeof(gz_buf), &gz_clen) == ISURUS_CMP_OK);
    assert(gz_clen < rlen);
    assert(isurus_cmp_gzip_decompress(gz_buf, gz_clen, gz_rt, sizeof(gz_rt), &gz_dlen) == ISURUS_CMP_OK);
    assert(gz_dlen == rlen && memcmp(gz_rt, receipt, rlen) == 0);
    gz_buf[gz_clen - 8U] ^= 0xFFU;
    assert(isurus_cmp_gzip_decompress(gz_buf, gz_clen, gz_rt, sizeof(gz_rt), &gz_dlen) == ISURUS_CMP_ERR_CRC);
    gz_buf[gz_clen - 8U] ^= 0xFFU;

    /* Persist LZ4 & Gzip receipts into CRC32C WAL -> recover -> flush SSTable -> compact */
    isurus_lsm_buf_init(&wal);
    isurus_lsm_db_init(&db);
    assert(isurus_lsm_wal_encode_record(&wal, ISURUS_LSM_OP_PUT, 1ULL,
                                        (const uint8_t *)"rcpt:lz4:ord-2026-0001", 22U,
                                        lz4_buf, lz4_clen) == ISURUS_LSM_OK);
    assert(isurus_lsm_wal_encode_record(&wal, ISURUS_LSM_OP_PUT, 2ULL,
                                        (const uint8_t *)"rcpt:gz:ord-2026-0001", 21U,
                                        gz_buf, gz_clen) == ISURUS_LSM_OK);

    assert(isurus_lsm_db_recover(&db, wal.data, wal.len, &rep) == ISURUS_LSM_OK);
    assert(!rep.had_torn_tail && rep.records_replayed == 2U && rep.max_seq == 2ULL);

    /* Flush to L0 SSTable, verify reopen + CRC32C integrity + lookup */
    assert(isurus_lsm_db_flush(&db) == ISURUS_LSM_OK);
    assert(db.level_counts[0] == 1U);
    isurus_lsm_sstable_init(&reopened);
    assert(isurus_lsm_sstable_open(&reopened, db.levels[0][0].buf.data,
                                   db.levels[0][0].buf.len) == ISURUS_LSM_OK);
    assert(isurus_lsm_sstable_get(&reopened, (const uint8_t *)"rcpt:gz:ord-2026-0001", 21U,
                                  &got_val, &got_len, NULL, NULL) == ISURUS_LSM_OK);
    assert(got_len == gz_clen && memcmp(got_val, gz_buf, gz_clen) == 0);
    isurus_lsm_sstable_free(&reopened);

    /* Verify compaction L0 -> L1 keeps persisted receipt readable */
    assert(isurus_lsm_db_compact_level(&db, 0U) == ISURUS_LSM_OK);
    assert(db.level_counts[0] == 0U && db.level_counts[1] == 1U);
    assert(isurus_lsm_db_get(&db, (const uint8_t *)"rcpt:lz4:ord-2026-0001", 22U,
                             &got_val, &got_len) == ISURUS_LSM_OK);
    assert(got_len == lz4_clen && memcmp(got_val, lz4_buf, lz4_clen) == 0);

    /* Verify torn-tail WAL tolerance */
    {
        isurus_lsm_db_t torn_db;
        isurus_lsm_wal_replay_report_t torn_rep;
        isurus_lsm_db_init(&torn_db);
        assert(isurus_lsm_db_recover(&torn_db, wal.data, wal.len - 3U, &torn_rep) == ISURUS_LSM_OK);
        assert(torn_rep.had_torn_tail && torn_rep.records_replayed == 1U);
        isurus_lsm_db_free(&torn_db);
    }

    isurus_lsm_db_free(&db);
    isurus_lsm_buf_free(&wal);

    /* Record Gorilla-compressed telemetry samples + rollup */
    assert(isurus_tsdb_series_init(&series, 16U) == ISURUS_TSDB_OK);
    for (i = 0U; i < 40U; i++) {
        int64_t ts = 1798243200LL + (int64_t)(i * 10U);
        double latency_ms = (i < 20U) ? 12.5 : 15.0;
        assert(isurus_tsdb_series_append(&series, ts, latency_ms) == ISURUS_TSDB_OK);
    }
    /* Out-of-order sample rejected */
    assert(isurus_tsdb_series_append(&series, 1798243205LL, 99.0) == ISURUS_TSDB_ERR_OOO);
    assert(series.total_samples == 40U);
    assert(isurus_tsdb_series_compressed_bytes(&series) < isurus_tsdb_series_raw_bytes(&series));

    assert(isurus_tsdb_series_query(&series, 1798243200LL, 1798243290LL,
                                    q_out, 64U, &q_count) == ISURUS_TSDB_OK);
    assert(q_count == 10U);

    assert(isurus_tsdb_series_rollup(&series, 1798243200LL, 1798243599LL, 200LL,
                                     ISURUS_TSDB_AGG_AVG, buckets, 16U, &b_count) == ISURUS_TSDB_OK);
    assert(b_count == 2U);
    assert(e2e_abs_diff(buckets[0].value, 12.5) < 1e-12);
    assert(e2e_abs_diff(buckets[1].value, 15.0) < 1e-12);
    assert(buckets[0].count == 20U && buckets[1].count == 20U);

    {
        size_t tsdb_comp = isurus_tsdb_series_compressed_bytes(&series);
        size_t tsdb_raw = isurus_tsdb_series_raw_bytes(&series);
        isurus_tsdb_series_destroy(&series);

        printf("  [PASS] stage5_compress_lsm_tsdb (raw=%zuB, lz4=%zuB, gz=%zuB, tsdb=%zu/%zuB)\n",
               rlen, lz4_clen, gz_clen, tsdb_comp, tsdb_raw);
    }
}

int main(void) {
    char patched_order[1024];
    char geohash[ISURUS_GEO_HASH_BUF_SIZE];
    int64_t fee_bps = 0LL;
    int64_t fee_minor = 0LL;
    int64_t net_minor = 0LL;
    char shard[64];
    int32_t jump_bucket = -1;
    uint64_t hub_id = 0ULL;

    printf("Running Wave 7 Storage/Security/FinTech E2E test...\n");
    stage1_x509_client_cert();
    stage2_json_schema_patch_problem(patched_order, sizeof(patched_order));
    stage3_flags_chash_geo("tenant-bkk-42", "ord-2026-0001",
                           &fee_bps, shard, sizeof(shard), &jump_bucket, &hub_id, geohash);
    stage4_double_entry_ledger(100000LL, fee_bps, &fee_minor, &net_minor);
    stage5_compress_lsm_tsdb(patched_order, shard, jump_bucket, hub_id, geohash,
                             fee_minor, net_minor);

    printf("ALL WAVE 7 STORAGE/FINTECH E2E STAGES PASSED\n");
    return 0;
}
