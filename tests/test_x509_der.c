/* Test suite for runtime/isurus_x509_der.h
 * (Native X.509 ASN.1 DER Certificate & PEM Parser + SAN Validator)
 */

#include "isurus_rt.h"
#include "isurus_x509_der.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define X509_CHECK(cond, msg) do {                                      \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fail++;                                                       \
    } else {                                                            \
        g_pass++;                                                       \
    }                                                                   \
} while (0)

/* ---- Minimal DER Builder Helpers for Synthetic Certs ---- */

typedef struct {
    uint8_t buf[4096];
    size_t len;
} der_buf_t;

static void db_push(der_buf_t *d, const uint8_t *data, size_t n) {
    if (d->len + n > sizeof(d->buf)) {
        fprintf(stderr, "der_buf overflow\n");
        abort();
    }
    memcpy(d->buf + d->len, data, n);
    d->len += n;
}

static void db_push_u8(der_buf_t *d, uint8_t b) {
    db_push(d, &b, 1u);
}

static void db_push_len(der_buf_t *d, size_t n) {
    if (n < 128u) {
        db_push_u8(d, (uint8_t)n);
    } else if (n < 256u) {
        db_push_u8(d, 0x81u);
        db_push_u8(d, (uint8_t)n);
    } else {
        db_push_u8(d, 0x82u);
        db_push_u8(d, (uint8_t)(n >> 8));
        db_push_u8(d, (uint8_t)(n & 0xFFu));
    }
}

static void db_tlv(der_buf_t *d, uint8_t tag, const uint8_t *val, size_t val_len) {
    db_push_u8(d, tag);
    db_push_len(d, val_len);
    if (val_len > 0u) {
        db_push(d, val, val_len);
    }
}

static void db_wrap(der_buf_t *dst, uint8_t tag, const der_buf_t *inner) {
    db_tlv(dst, tag, inner->buf, inner->len);
}

static void db_name_cn(der_buf_t *dst, const char *cn) {
    static const uint8_t oid_cn[3] = { 0x55u, 0x04u, 0x03u };
    der_buf_t atv = { {0}, 0 };
    der_buf_t rdn = { {0}, 0 };
    der_buf_t name = { {0}, 0 };

    db_tlv(&atv, ISURUS_X509_TAG_OID, oid_cn, sizeof(oid_cn));
    db_tlv(&atv, ISURUS_X509_TAG_UTF8STRING, (const uint8_t *)cn, strlen(cn));
    db_wrap(&rdn, ISURUS_X509_TAG_SEQUENCE, &atv);

    der_buf_t set = { {0}, 0 };
    db_wrap(&set, ISURUS_X509_TAG_SET, &rdn);
    db_wrap(&name, ISURUS_X509_TAG_SEQUENCE, &set);
    db_push(dst, name.buf, name.len);
}

static void db_alg_id_sha256_rsa(der_buf_t *dst) {
    /* 1.2.840.113549.1.1.11 */
    static const uint8_t oid_rsa[9] = {
        0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu
    };
    der_buf_t seq = { {0}, 0 };
    db_tlv(&seq, ISURUS_X509_TAG_OID, oid_rsa, sizeof(oid_rsa));
    db_tlv(&seq, ISURUS_X509_TAG_NULL, NULL, 0u);
    db_wrap(dst, ISURUS_X509_TAG_SEQUENCE, &seq);
}

static void build_synthetic_cert(
    der_buf_t *out,
    uint8_t ver_raw,        /* 2 = v3 */
    const uint8_t *serial, size_t serial_len,
    const char *issuer_cn,
    const char *subject_cn,
    uint8_t nb_tag, const char *nb_str,
    uint8_t na_tag, const char *na_str,
    int add_bc, uint8_t is_ca, int has_path_len, uint8_t path_len,
    int add_san,
    const char *const *dns_names, size_t dns_count,
    const uint8_t *ipv4,    /* optional 4-byte IPv4 */
    const uint8_t *ipv6     /* optional 16-byte IPv6 */
) {
    der_buf_t tbs = { {0}, 0 };
    der_buf_t ver_int = { {0}, 0 };
    der_buf_t validity = { {0}, 0 };
    der_buf_t spki = { {0}, 0 };
    der_buf_t exts_seq = { {0}, 0 };
    der_buf_t cert_seq = { {0}, 0 };

    /* [0] EXPLICIT Version */
    db_tlv(&ver_int, ISURUS_X509_TAG_INTEGER, &ver_raw, 1u);
    db_wrap(&tbs, ISURUS_X509_TAG_CTX_0_EXP, &ver_int);

    /* serialNumber */
    db_tlv(&tbs, ISURUS_X509_TAG_INTEGER, serial, serial_len);

    /* signature AlgorithmIdentifier */
    db_alg_id_sha256_rsa(&tbs);

    /* issuer */
    db_name_cn(&tbs, issuer_cn);

    /* validity */
    db_tlv(&validity, nb_tag, (const uint8_t *)nb_str, strlen(nb_str));
    db_tlv(&validity, na_tag, (const uint8_t *)na_str, strlen(na_str));
    db_wrap(&tbs, ISURUS_X509_TAG_SEQUENCE, &validity);

    /* subject */
    db_name_cn(&tbs, subject_cn);

    /* subjectPublicKeyInfo (dummy algorithm + 16-byte key bitstring) */
    {
        uint8_t dummy_key[17];
        memset(dummy_key, 0xAB, sizeof(dummy_key));
        dummy_key[0] = 0x00u; /* unused bits */
        db_alg_id_sha256_rsa(&spki);
        db_tlv(&spki, ISURUS_X509_TAG_BIT_STRING, dummy_key, sizeof(dummy_key));
        db_wrap(&tbs, ISURUS_X509_TAG_SEQUENCE, &spki);
    }

    /* extensions [3] EXPLICIT */
    if (add_bc) {
        static const uint8_t oid_bc[3] = { 0x55u, 0x1Du, 0x13u };
        der_buf_t bc_seq = { {0}, 0 };
        der_buf_t bc_val = { {0}, 0 };
        der_buf_t ext = { {0}, 0 };
        uint8_t crit = 0xFFu;
        uint8_t ca_b = is_ca ? 0xFFu : 0x00u;

        db_tlv(&bc_seq, ISURUS_X509_TAG_BOOLEAN, &ca_b, 1u);
        if (has_path_len) {
            db_tlv(&bc_seq, ISURUS_X509_TAG_INTEGER, &path_len, 1u);
        }
        db_wrap(&bc_val, ISURUS_X509_TAG_SEQUENCE, &bc_seq);

        db_tlv(&ext, ISURUS_X509_TAG_OID, oid_bc, sizeof(oid_bc));
        db_tlv(&ext, ISURUS_X509_TAG_BOOLEAN, &crit, 1u);
        db_tlv(&ext, ISURUS_X509_TAG_OCTET_STRING, bc_val.buf, bc_val.len);
        db_wrap(&exts_seq, ISURUS_X509_TAG_SEQUENCE, &ext);
    }

    if (add_san) {
        static const uint8_t oid_san[3] = { 0x55u, 0x1Du, 0x11u };
        der_buf_t gn_seq = { {0}, 0 };
        der_buf_t san_val = { {0}, 0 };
        der_buf_t ext = { {0}, 0 };
        size_t i;

        for (i = 0u; i < dns_count; i++) {
            db_tlv(&gn_seq, ISURUS_X509_TAG_CTX_2_IMP,
                   (const uint8_t *)dns_names[i], strlen(dns_names[i]));
        }
        if (ipv4) {
            db_tlv(&gn_seq, ISURUS_X509_TAG_CTX_7_IMP, ipv4, 4u);
        }
        if (ipv6) {
            db_tlv(&gn_seq, ISURUS_X509_TAG_CTX_7_IMP, ipv6, 16u);
        }
        db_wrap(&san_val, ISURUS_X509_TAG_SEQUENCE, &gn_seq);

        db_tlv(&ext, ISURUS_X509_TAG_OID, oid_san, sizeof(oid_san));
        db_tlv(&ext, ISURUS_X509_TAG_OCTET_STRING, san_val.buf, san_val.len);
        db_wrap(&exts_seq, ISURUS_X509_TAG_SEQUENCE, &ext);
    }

    if (exts_seq.len > 0u) {
        der_buf_t exts_wrap = { {0}, 0 };
        db_wrap(&exts_wrap, ISURUS_X509_TAG_SEQUENCE, &exts_seq);
        db_wrap(&tbs, ISURUS_X509_TAG_CTX_3_EXP, &exts_wrap);
    }

    /* Assemble outer Certificate */
    db_wrap(&cert_seq, ISURUS_X509_TAG_SEQUENCE, &tbs);
    db_alg_id_sha256_rsa(&cert_seq);
    {
        uint8_t sig[17];
        memset(sig, 0x55, sizeof(sig));
        sig[0] = 0x00u; /* unused bits */
        db_tlv(&cert_seq, ISURUS_X509_TAG_BIT_STRING, sig, sizeof(sig));
    }

    memset(out, 0, sizeof(*out));
    db_wrap(out, ISURUS_X509_TAG_SEQUENCE, &cert_seq);
}

static size_t base64_encode_test(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0u, o = 0u;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0u;
        uint32_t c = (i < len) ? in[i++] : 0u;
        uint32_t triple = (a << 16) | (b << 8) | c;
        size_t rem = len - (i - 3u);
        if (o + 4u >= cap) break;
        out[o++] = tbl[(triple >> 18) & 0x3Fu];
        out[o++] = tbl[(triple >> 12) & 0x3Fu];
        out[o++] = (rem > 1u || (i - len == 1u) || (len % 3u == 0u))
                   ? tbl[(triple >> 6) & 0x3Fu] : '=';
        out[o++] = (i <= len) ? tbl[triple & 0x3Fu] : '=';
    }
    /* Fix exact padding for last chunk */
    if (len % 3u == 1u) {
        out[o - 2u] = '=';
        out[o - 1u] = '=';
    } else if (len % 3u == 2u) {
        out[o - 1u] = '=';
    }
    out[o] = '\0';
    return o;
}

static void test_der_tlv_strictness(void) {
    isurus_x509_tlv tlv;
    size_t pos;

    /* Valid short-form */
    {
        const uint8_t d[] = { 0x04u, 0x03u, 0x11u, 0x22u, 0x33u };
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_OK,
                   "short-form TLV ok");
        X509_CHECK(tlv.tag == 0x04u && tlv.value_len == 3u && pos == sizeof(d),
                   "short-form TLV fields");
    }

    /* Valid long-form minimal (128 bytes) */
    {
        uint8_t d[131];
        d[0] = 0x04u; d[1] = 0x81u; d[2] = 0x80u;
        memset(d + 3, 0xAA, 128u);
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_OK,
                   "minimal long-form 128 ok");
        X509_CHECK(tlv.value_len == 128u && pos == sizeof(d), "minimal long-form len");
    }

    /* Reject indefinite length 0x80 */
    {
        const uint8_t d[] = { 0x30u, 0x80u, 0x00u, 0x00u };
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_ERR_INDEFINITE_LEN,
                   "reject indefinite length 0x80");
    }

    /* Reject non-minimal long-form length (< 128 encoded in long form) */
    {
        const uint8_t d[] = { 0x04u, 0x81u, 0x05u, 1, 2, 3, 4, 5 };
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_ERR_NON_MINIMAL_LEN,
                   "reject non-minimal 0x81 0x05");
    }

    /* Reject leading zero in long-form length */
    {
        uint8_t d[132];
        d[0] = 0x04u; d[1] = 0x82u; d[2] = 0x00u; d[3] = 0x80u;
        memset(d + 4, 0, 128u);
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_ERR_NON_MINIMAL_LEN,
                   "reject leading zero in long-form length");
    }

    /* Reject truncated value */
    {
        const uint8_t d[] = { 0x04u, 0x05u, 0x01u, 0x02u };
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_ERR_TRUNCATED,
                   "reject truncated value");
    }

    /* Reject length overflow (> 4 bytes) */
    {
        const uint8_t d[] = { 0x04u, 0x85u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u };
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 0u, &tlv) == ISURUS_X509_ERR_LEN_OVERFLOW,
                   "reject length overflow 0x85");
    }

    /* Reject max depth > 16 */
    {
        const uint8_t d[] = { 0x05u, 0x00u };
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 16u, &tlv) == ISURUS_X509_OK,
                   "depth 16 allowed");
        pos = 0u;
        X509_CHECK(isurus_x509_tlv_next(d, sizeof(d), &pos, 17u, &tlv) == ISURUS_X509_ERR_MAX_DEPTH,
                   "depth 17 rejected");
    }
}

static void test_pem_decode(void) {
    uint8_t out[256];
    size_t out_len = 0u;
    const char *good_pem =
        "Bag Attributes\n"
        "-----BEGIN CERTIFICATE-----\r\n"
        "MDEyMzQ1\r\n"
        "Njc4OQ==\r\n"
        "-----END CERTIFICATE-----\n";
    int rc = isurus_x509_pem_decode(good_pem, strlen(good_pem), out, sizeof(out), &out_len);
    X509_CHECK(rc == ISURUS_X509_OK && out_len == 10u && memcmp(out, "0123456789", 10u) == 0,
               "valid PEM decode with CRLF and preamble");

    /* Missing END marker */
    {
        const char *bad = "-----BEGIN CERTIFICATE-----\nMDEyMw==\n";
        X509_CHECK(isurus_x509_pem_decode(bad, strlen(bad), out, sizeof(out), &out_len)
                   == ISURUS_X509_ERR_BAD_PEM, "reject missing END marker");
    }

    /* Invalid base64 char */
    {
        const char *bad = "-----BEGIN CERTIFICATE-----\nMDE!Mw==\n-----END CERTIFICATE-----\n";
        X509_CHECK(isurus_x509_pem_decode(bad, strlen(bad), out, sizeof(out), &out_len)
                   == ISURUS_X509_ERR_BAD_BASE64, "reject invalid base64 char");
    }

    /* Buffer too small */
    {
        X509_CHECK(isurus_x509_pem_decode(good_pem, strlen(good_pem), out, 4u, &out_len)
                   == ISURUS_X509_ERR_BUF_TOO_SMALL, "reject output buffer too small");
    }
}

static void test_cert_parse_and_san_and_validity(void) {
    static const uint8_t serial[4] = { 0x01u, 0x23u, 0x45u, 0x67u };
    static const uint8_t ipv4[4] = { 127u, 0u, 0u, 1u };
    static const uint8_t ipv6[16] = {
        0x20u, 0x01u, 0x0Du, 0xB8u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u
    };
    static const char *sans[] = { "api.example.com", "*.svc.example.com" };
    static const uint8_t oid_rsa_sha256[9] = {
        0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu
    };
    der_buf_t cert_der;
    isurus_x509_cert cert;
    char pem[8192];
    char b64[6000];
    uint8_t der_roundtrip[4096];
    size_t der_rt_len = 0u;
    int rc;

    /* 2026-01-01T00:00:00Z = 1767225600, 2050-06-15T12:30:45Z = 2538909045 */
    build_synthetic_cert(
        &cert_der, 2u,
        serial, sizeof(serial),
        "Isurus Root CA",
        "fallback.example.org",
        ISURUS_X509_TAG_UTCTIME, "260101000000Z",
        ISURUS_X509_TAG_GENERALIZEDTIME, "20500615123045Z",
        1, 1u, 1, 2u,
        1, sans, 2u, ipv4, ipv6
    );

    rc = isurus_x509_parse_der(cert_der.buf, cert_der.len, &cert);
    X509_CHECK(rc == ISURUS_X509_OK, "parse synthetic v3 DER cert");
    X509_CHECK(cert.version == 3u, "version == 3");
    X509_CHECK(cert.serial.len == 4u && memcmp(cert.serial.ptr, serial, 4u) == 0,
               "serial matches");
    X509_CHECK(isurus_x509_oid_eq(&cert.sig_alg_oid, oid_rsa_sha256, sizeof(oid_rsa_sha256)),
               "sig_alg_oid matches SHA256withRSA");
    X509_CHECK(cert.issuer_cn.len == strlen("Isurus Root CA") &&
               memcmp(cert.issuer_cn.ptr, "Isurus Root CA", cert.issuer_cn.len) == 0,
               "issuer CN matches");
    X509_CHECK(cert.subject_cn.len == strlen("fallback.example.org") &&
               memcmp(cert.subject_cn.ptr, "fallback.example.org", cert.subject_cn.len) == 0,
               "subject CN matches");
    X509_CHECK(cert.not_before == 1767225600, "notBefore UTCTime epoch exact");
    X509_CHECK(cert.not_after == 2538909045, "notAfter GeneralizedTime epoch exact");
    X509_CHECK(cert.spki.len > 0u && cert.spki.ptr[0] == ISURUS_X509_TAG_SEQUENCE,
               "SPKI slice captured");
    X509_CHECK(cert.has_basic_constraints && cert.is_ca == 1u &&
               cert.has_path_len && cert.path_len == 2u,
               "BasicConstraints cA=true pathLen=2");
    X509_CHECK(cert.has_san && cert.san_dns_count == 2u && cert.san_ip_count == 2u,
               "SAN dns=2 ip=2");

    /* Validity window checks */
    X509_CHECK(isurus_x509_check_validity(&cert, 1767225599) == ISURUS_X509_ERR_NOT_YET_VALID,
               "notBefore - 1 is not yet valid");
    X509_CHECK(isurus_x509_check_validity(&cert, 1767225600) == ISURUS_X509_OK,
               "exact notBefore is valid");
    X509_CHECK(isurus_x509_check_validity(&cert, 1800000000) == ISURUS_X509_OK,
               "mid-window is valid");
    X509_CHECK(isurus_x509_check_validity(&cert, 2538909045) == ISURUS_X509_OK,
               "exact notAfter is valid");
    X509_CHECK(isurus_x509_check_validity(&cert, 2538909046) == ISURUS_X509_ERR_EXPIRED,
               "notAfter + 1 is expired");

    /* SAN DNS matching */
    X509_CHECK(isurus_x509_match_hostname(&cert, "api.example.com") == ISURUS_X509_OK,
               "exact SAN DNS match");
    X509_CHECK(isurus_x509_match_hostname(&cert, "API.EXAMPLE.COM.") == ISURUS_X509_OK,
               "case-insensitive FQDN trailing dot SAN DNS match");
    X509_CHECK(isurus_x509_match_hostname(&cert, "auth.svc.example.com") == ISURUS_X509_OK,
               "single-label left-most wildcard match");
    X509_CHECK(isurus_x509_match_hostname(&cert, "a.b.svc.example.com") == ISURUS_X509_ERR_HOST_MISMATCH,
               "reject multi-label against wildcard");
    X509_CHECK(isurus_x509_match_hostname(&cert, "svc.example.com") == ISURUS_X509_ERR_HOST_MISMATCH,
               "reject bare apex against wildcard");
    X509_CHECK(isurus_x509_match_hostname(&cert, "fallback.example.org") == ISURUS_X509_ERR_HOST_MISMATCH,
               "SAN present prevents fallback to Subject CN");

    /* SAN IP matching */
    X509_CHECK(isurus_x509_match_san_ip(&cert, ipv4, 4u) == ISURUS_X509_OK,
               "SAN IPv4 match");
    X509_CHECK(isurus_x509_match_san_ip(&cert, ipv6, 16u) == ISURUS_X509_OK,
               "SAN IPv6 match");
    {
        const uint8_t bad_ip[4] = { 10u, 0u, 0u, 1u };
        X509_CHECK(isurus_x509_match_san_ip(&cert, bad_ip, 4u) == ISURUS_X509_ERR_HOST_MISMATCH,
                   "SAN IPv4 mismatch");
    }

    /* PEM roundtrip */
    base64_encode_test(cert_der.buf, cert_der.len, b64, sizeof(b64));
    snprintf(pem, sizeof(pem),
             "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", b64);
    rc = isurus_x509_parse_pem(pem, strlen(pem), der_roundtrip, sizeof(der_roundtrip),
                               &der_rt_len, &cert);
    X509_CHECK(rc == ISURUS_X509_OK && der_rt_len == cert_der.len && cert.version == 3u,
               "PEM parse roundtrip succeeds");

    /* Reject trailing garbage */
    cert_der.buf[cert_der.len] = 0x00u;
    X509_CHECK(isurus_x509_parse_der(cert_der.buf, cert_der.len + 1u, &cert)
               == ISURUS_X509_ERR_TRAILING_DATA, "reject trailing garbage after cert");

    /* Fallback to Subject CN when no SAN extension is present */
    {
        der_buf_t no_san;
        build_synthetic_cert(
            &no_san, 2u, serial, sizeof(serial),
            "Root CA", "legacy.example.org",
            ISURUS_X509_TAG_UTCTIME, "260101000000Z",
            ISURUS_X509_TAG_UTCTIME, "270101000000Z",
            1, 0u, 0, 0u,
            0, NULL, 0u, NULL, NULL
        );
        rc = isurus_x509_parse_der(no_san.buf, no_san.len, &cert);
        X509_CHECK(rc == ISURUS_X509_OK && !cert.has_san && cert.is_ca == 0u,
                   "parse cert without SAN");
        X509_CHECK(isurus_x509_match_hostname(&cert, "legacy.example.org") == ISURUS_X509_OK,
                   "fallback to Subject CN when SAN absent");
    }

    /* Reject unsupported version (v4 -> raw 3) */
    {
        der_buf_t bad_ver;
        build_synthetic_cert(
            &bad_ver, 3u, serial, sizeof(serial),
            "Root", "host.example.com",
            ISURUS_X509_TAG_UTCTIME, "260101000000Z",
            ISURUS_X509_TAG_UTCTIME, "270101000000Z",
            0, 0u, 0, 0u,
            0, NULL, 0u, NULL, NULL
        );
        X509_CHECK(isurus_x509_parse_der(bad_ver.buf, bad_ver.len, &cert)
                   == ISURUS_X509_ERR_BAD_VERSION, "reject v4 certificate");
    }
}

static void test_rfc6125_wildcards(void) {
    X509_CHECK(isurus_x509_match_dns_pattern("*.example.com", 13u, "foo.example.com", 15u) == 1,
               "*.example.com matches foo.example.com");
    X509_CHECK(isurus_x509_match_dns_pattern("*.example.com", 13u, "a.b.example.com", 15u) == 0,
               "*.example.com rejects a.b.example.com");
    X509_CHECK(isurus_x509_match_dns_pattern("*", 1u, "example.com", 11u) == 0,
               "bare * rejected");
    X509_CHECK(isurus_x509_match_dns_pattern("*.com", 5u, "example.com", 11u) == 0,
               "TLD wildcard *.com rejected");
    X509_CHECK(isurus_x509_match_dns_pattern("f*.example.com", 14u, "foo.example.com", 15u) == 0,
               "partial wildcard f*.example.com rejected");
    X509_CHECK(isurus_x509_match_dns_pattern("*o.example.com", 14u, "foo.example.com", 15u) == 0,
               "partial wildcard *o.example.com rejected");
    X509_CHECK(isurus_x509_match_dns_pattern("foo.*.com", 9u, "foo.bar.com", 11u) == 0,
               "mid-label wildcard rejected");
    X509_CHECK(isurus_x509_match_dns_pattern("*.*.example.com", 15u, "a.b.example.com", 15u) == 0,
               "double wildcard rejected");
    X509_CHECK(isurus_x509_match_dns_pattern("*.example.com", 13u, ".example.com", 12u) == 0,
               "empty left label rejected");
}

int main(void) {
    /* Confirm co-inclusion with isurus_rt.h works cleanly */
    isurus_print("running x509_der tests...");

    test_der_tlv_strictness();
    test_pem_decode();
    test_cert_parse_and_san_and_validity();
    test_rfc6125_wildcards();

    printf("x509_der: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
