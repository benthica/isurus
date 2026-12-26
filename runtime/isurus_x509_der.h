/* Native X.509 ASN.1 DER Certificate & PEM Parser + SAN Validator for Isurus.
 *
 * Strict ISO C99, header-only, zero external dependencies, no -lm required,
 * co-includable with runtime/isurus_rt.h without symbol collisions
 * (all symbols namespaced with isurus_x509_* / ISURUS_X509_*).
 *
 * Components:
 *   - Strict ASN.1 DER TLV reader (rejects indefinite length 0x80, non-minimal
 *     long-form length, trailing garbage, length overflow, and depth > 16)
 *   - PEM block decoder (-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----)
 *   - X.509 v1/v2/v3 TBSCertificate parser (version, serial, signature OID,
 *     issuer/subject CN, UTCTime/GeneralizedTime validity as Unix epoch,
 *     SubjectPublicKeyInfo slice, BasicConstraints, SubjectAlternativeName
 *     dNSName tag 2 & iPAddress tag 7)
 *   - RFC 6125 hostname & SAN matcher (exact match, single-label left-most
 *     wildcard *.example.com; rejects bare *, partial, multi-label, and TLD
 *     wildcards) + validity time window checker
 */

#ifndef ISURUS_X509_DER_H
#define ISURUS_X509_DER_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Limits & Constants ---- */

#define ISURUS_X509_MAX_DEPTH       16u
#define ISURUS_X509_MAX_SAN_DNS     32u
#define ISURUS_X509_MAX_SAN_IPS     16u
#define ISURUS_X509_MAX_CN_LEN      256u
#define ISURUS_X509_MAX_OID_LEN     64u

/* Universal ASN.1 tag numbers */
#define ISURUS_X509_TAG_BOOLEAN         0x01u
#define ISURUS_X509_TAG_INTEGER         0x02u
#define ISURUS_X509_TAG_BIT_STRING      0x03u
#define ISURUS_X509_TAG_OCTET_STRING    0x04u
#define ISURUS_X509_TAG_NULL            0x05u
#define ISURUS_X509_TAG_OID             0x06u
#define ISURUS_X509_TAG_UTF8STRING      0x0Cu
#define ISURUS_X509_TAG_PRINTABLESTRING 0x13u
#define ISURUS_X509_TAG_T61STRING       0x14u
#define ISURUS_X509_TAG_IA5STRING       0x16u
#define ISURUS_X509_TAG_UTCTIME         0x17u
#define ISURUS_X509_TAG_GENERALIZEDTIME 0x18u
#define ISURUS_X509_TAG_BMPSTRING       0x1Eu
#define ISURUS_X509_TAG_SEQUENCE        0x30u
#define ISURUS_X509_TAG_SET             0x31u

/* Context-specific tags used in X.509 */
#define ISURUS_X509_TAG_CTX_0_EXP       0xA0u /* [0] EXPLICIT (version) */
#define ISURUS_X509_TAG_CTX_1_IMP       0x81u /* [1] IMPLICIT (issuerUniqueID) */
#define ISURUS_X509_TAG_CTX_2_IMP       0x82u /* [2] IMPLICIT (subjectUniqueID / dNSName) */
#define ISURUS_X509_TAG_CTX_3_EXP       0xA3u /* [3] EXPLICIT (extensions) */
#define ISURUS_X509_TAG_CTX_7_IMP       0x87u /* [7] IMPLICIT (iPAddress) */

/* ---- Error codes ---- */

typedef enum {
    ISURUS_X509_OK                  =   0,
    ISURUS_X509_ERR_NULL            =  -1,
    ISURUS_X509_ERR_BUF_TOO_SMALL   =  -2,
    ISURUS_X509_ERR_TRUNCATED       =  -3,
    ISURUS_X509_ERR_INDEFINITE_LEN  =  -4,
    ISURUS_X509_ERR_NON_MINIMAL_LEN =  -5,
    ISURUS_X509_ERR_LEN_OVERFLOW    =  -6,
    ISURUS_X509_ERR_MAX_DEPTH       =  -7,
    ISURUS_X509_ERR_TRAILING_DATA   =  -8,
    ISURUS_X509_ERR_BAD_TAG         =  -9,
    ISURUS_X509_ERR_BAD_PEM         = -10,
    ISURUS_X509_ERR_BAD_BASE64      = -11,
    ISURUS_X509_ERR_BAD_VERSION     = -12,
    ISURUS_X509_ERR_BAD_TIME        = -13,
    ISURUS_X509_ERR_BAD_EXTENSION   = -14,
    ISURUS_X509_ERR_BAD_BIT_STRING  = -15,
    ISURUS_X509_ERR_BAD_SAN         = -16,
    ISURUS_X509_ERR_BAD_CERT        = -17,
    ISURUS_X509_ERR_NOT_YET_VALID   = -18,
    ISURUS_X509_ERR_EXPIRED         = -19,
    ISURUS_X509_ERR_HOST_MISMATCH   = -20
} isurus_x509_err;

static inline const char *isurus_x509_strerror(int err) {
    switch (err) {
    case ISURUS_X509_OK:                  return "ok";
    case ISURUS_X509_ERR_NULL:            return "null argument";
    case ISURUS_X509_ERR_BUF_TOO_SMALL:   return "buffer too small";
    case ISURUS_X509_ERR_TRUNCATED:       return "truncated DER input";
    case ISURUS_X509_ERR_INDEFINITE_LEN:  return "indefinite ASN.1 length not permitted in DER";
    case ISURUS_X509_ERR_NON_MINIMAL_LEN: return "non-minimal DER length encoding";
    case ISURUS_X509_ERR_LEN_OVERFLOW:    return "DER length overflow";
    case ISURUS_X509_ERR_MAX_DEPTH:       return "ASN.1 nesting depth exceeded";
    case ISURUS_X509_ERR_TRAILING_DATA:   return "unexpected trailing data";
    case ISURUS_X509_ERR_BAD_TAG:         return "unexpected ASN.1 tag";
    case ISURUS_X509_ERR_BAD_PEM:         return "malformed PEM block";
    case ISURUS_X509_ERR_BAD_BASE64:      return "invalid base64 data in PEM";
    case ISURUS_X509_ERR_BAD_VERSION:     return "unsupported X.509 version";
    case ISURUS_X509_ERR_BAD_TIME:        return "malformed UTCTime/GeneralizedTime";
    case ISURUS_X509_ERR_BAD_EXTENSION:   return "malformed X.509 extension";
    case ISURUS_X509_ERR_BAD_BIT_STRING:  return "malformed ASN.1 BIT STRING";
    case ISURUS_X509_ERR_BAD_SAN:         return "malformed SubjectAlternativeName";
    case ISURUS_X509_ERR_BAD_CERT:        return "malformed X.509 certificate";
    case ISURUS_X509_ERR_NOT_YET_VALID:   return "certificate is not yet valid";
    case ISURUS_X509_ERR_EXPIRED:         return "certificate has expired";
    case ISURUS_X509_ERR_HOST_MISMATCH:   return "hostname does not match certificate";
    default:                              return "unknown x509 error";
    }
}

/* ---- Data Structures ---- */

typedef struct {
    uint8_t tag;            /* Full identifier octet */
    uint8_t tag_class;      /* 0=univ, 1=app, 2=ctx, 3=priv */
    uint8_t constructed;    /* 1 if constructed bit (0x20) is set */
    uint32_t depth;         /* Nesting depth of this element */
    const uint8_t *raw;     /* Start of tag byte */
    size_t raw_len;         /* Total TLV length (header + value) */
    const uint8_t *value;   /* Start of value bytes */
    size_t value_len;       /* Length of value bytes */
} isurus_x509_tlv;

typedef struct {
    const uint8_t *ptr;
    size_t len;
} isurus_x509_slice;

typedef struct {
    uint8_t bytes[16];
    uint8_t len; /* 4 (IPv4) or 16 (IPv6) */
} isurus_x509_ip;

typedef struct {
    uint8_t version;                          /* 1, 2, or 3 */
    isurus_x509_slice serial;                 /* DER INTEGER value bytes */
    isurus_x509_slice sig_alg_oid;            /* TBSCertificate signature OID value bytes */
    isurus_x509_slice cert_sig_alg_oid;       /* Outer Certificate signatureAlgorithm OID */
    isurus_x509_slice issuer_cn;              /* Issuer CommonName (2.5.4.3) */
    isurus_x509_slice subject_cn;             /* Subject CommonName (2.5.4.3) */
    int64_t not_before;                       /* Unix epoch seconds (UTC) */
    int64_t not_after;                        /* Unix epoch seconds (UTC) */
    isurus_x509_slice spki;                   /* Full SubjectPublicKeyInfo TLV slice */
    isurus_x509_slice signature_value;        /* Signature BIT STRING value (after unused-bits byte) */
    uint8_t signature_unused_bits;

    /* BasicConstraints (2.5.29.19) */
    uint8_t has_basic_constraints;
    uint8_t is_ca;
    uint8_t has_path_len;
    uint32_t path_len;

    /* SubjectAlternativeName (2.5.29.17) */
    uint8_t has_san;
    isurus_x509_slice san_dns[ISURUS_X509_MAX_SAN_DNS];
    size_t san_dns_count;
    uint8_t san_dns_truncated;
    isurus_x509_ip san_ips[ISURUS_X509_MAX_SAN_IPS];
    size_t san_ip_count;
    uint8_t san_ip_truncated;

    /* Extension count */
    size_t ext_count;
} isurus_x509_cert;

/* ---- Strict ASN.1 DER TLV Reader ---- */

static inline int isurus_x509_tlv_next(
    const uint8_t *buf,
    size_t buf_len,
    size_t *pos,
    uint32_t depth,
    isurus_x509_tlv *out
) {
    size_t p;
    uint8_t tag;
    uint8_t len_b;
    size_t val_len = 0u;

    if (!buf || !pos || !out) {
        return ISURUS_X509_ERR_NULL;
    }
    if (depth > ISURUS_X509_MAX_DEPTH) {
        return ISURUS_X509_ERR_MAX_DEPTH;
    }

    p = *pos;
    if (p >= buf_len) {
        return ISURUS_X509_ERR_TRUNCATED;
    }

    tag = buf[p];
    /* Reject high-tag-number form (0x1F) since X.509 DER core uses single-byte tags. */
    if ((tag & 0x1Fu) == 0x1Fu) {
        return ISURUS_X509_ERR_BAD_TAG;
    }

    if (p + 1u >= buf_len) {
        return ISURUS_X509_ERR_TRUNCATED;
    }

    len_b = buf[p + 1u];
    p += 2u;

    if (len_b == 0x80u) {
        /* Indefinite length is strictly forbidden in DER. */
        return ISURUS_X509_ERR_INDEFINITE_LEN;
    } else if ((len_b & 0x80u) == 0u) {
        /* Short form: length in 0..127. */
        val_len = (size_t)len_b;
    } else {
        /* Long form: lower 7 bits = number of length octets. */
        size_t nbytes = (size_t)(len_b & 0x7Fu);
        size_t i;

        if (nbytes == 0u || nbytes > 4u || nbytes > sizeof(size_t)) {
            return ISURUS_X509_ERR_LEN_OVERFLOW;
        }
        if (buf_len - p < nbytes) {
            return ISURUS_X509_ERR_TRUNCATED;
        }
        /* Reject leading zero octet in long-form length (non-minimal). */
        if (buf[p] == 0x00u) {
            return ISURUS_X509_ERR_NON_MINIMAL_LEN;
        }
        val_len = 0u;
        for (i = 0u; i < nbytes; i++) {
            val_len = (val_len << 8) | (size_t)buf[p + i];
        }
        /* Long form MUST be used only for lengths >= 128. */
        if (val_len < 128u) {
            return ISURUS_X509_ERR_NON_MINIMAL_LEN;
        }
        p += nbytes;
    }

    if (buf_len - p < val_len) {
        return ISURUS_X509_ERR_TRUNCATED;
    }

    out->tag = tag;
    out->tag_class = (uint8_t)((tag >> 6) & 0x03u);
    out->constructed = (uint8_t)((tag >> 5) & 0x01u);
    out->depth = depth;
    out->raw = buf + *pos;
    out->raw_len = (p - *pos) + val_len;
    out->value = buf + p;
    out->value_len = val_len;

    *pos = p + val_len;
    return ISURUS_X509_OK;
}

static inline int isurus_x509_tlv_expect(
    const uint8_t *buf,
    size_t buf_len,
    size_t *pos,
    uint32_t depth,
    uint8_t expected_tag,
    isurus_x509_tlv *out
) {
    int rc = isurus_x509_tlv_next(buf, buf_len, pos, depth, out);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (out->tag != expected_tag) {
        return ISURUS_X509_ERR_BAD_TAG;
    }
    return ISURUS_X509_OK;
}

/* ---- PEM Block Decoder ---- */

static inline int isurus_x509_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static inline int isurus_x509_pem_decode(
    const char *pem,
    size_t pem_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    static const char begin_hdr[] = "-----BEGIN CERTIFICATE-----";
    static const char end_hdr[]   = "-----END CERTIFICATE-----";
    const size_t begin_len = sizeof(begin_hdr) - 1u;
    const size_t end_len   = sizeof(end_hdr) - 1u;

    const char *start = NULL;
    const char *end = NULL;
    size_t i;
    size_t produced = 0u;
    uint32_t acc = 0u;
    int bits = 0;
    int pad_count = 0;
    int seen_pad = 0;

    if (!pem || !out || !out_len) {
        return ISURUS_X509_ERR_NULL;
    }
    *out_len = 0u;

    /* Locate BEGIN header */
    if (pem_len < begin_len + end_len) {
        return ISURUS_X509_ERR_BAD_PEM;
    }
    for (i = 0u; i + begin_len <= pem_len; i++) {
        if (memcmp(pem + i, begin_hdr, begin_len) == 0) {
            start = pem + i + begin_len;
            break;
        }
    }
    if (!start) {
        return ISURUS_X509_ERR_BAD_PEM;
    }

    /* Require end-of-line after BEGIN header */
    if ((size_t)(pem + pem_len - start) == 0u ||
        (*start != '\n' && *start != '\r')) {
        return ISURUS_X509_ERR_BAD_PEM;
    }

    /* Locate END header */
    for (i = (size_t)(start - pem); i + end_len <= pem_len; i++) {
        if (memcmp(pem + i, end_hdr, end_len) == 0) {
            end = pem + i;
            break;
        }
    }
    if (!end || end <= start) {
        return ISURUS_X509_ERR_BAD_PEM;
    }

    /* Decode base64 body ignoring ASCII whitespace */
    for (; start < end; start++) {
        unsigned char c = (unsigned char)*start;
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') {
            continue;
        }
        if (c == '=') {
            seen_pad = 1;
            pad_count++;
            if (pad_count > 2) {
                return ISURUS_X509_ERR_BAD_BASE64;
            }
            acc <<= 6;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                /* Padding bytes do not emit output */
            }
            continue;
        }
        if (seen_pad) {
            return ISURUS_X509_ERR_BAD_BASE64;
        }
        {
            int v = isurus_x509_b64_val(c);
            if (v < 0) {
                return ISURUS_X509_ERR_BAD_BASE64;
            }
            acc = (acc << 6) | (uint32_t)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (produced >= out_cap) {
                    return ISURUS_X509_ERR_BUF_TOO_SMALL;
                }
                out[produced++] = (uint8_t)((acc >> bits) & 0xFFu);
            }
        }
    }

    if (produced == 0u) {
        return ISURUS_X509_ERR_BAD_PEM;
    }
    /* Check base64 quartet alignment */
    if (bits != 0 && !(pad_count == 1 && bits == 2) && !(pad_count == 2 && bits == 4)) {
        /* When pad_count is 1 or 2, the padding loop decremented bits appropriately. */
        return ISURUS_X509_ERR_BAD_BASE64;
    }

    *out_len = produced;
    return ISURUS_X509_OK;
}

/* ---- OID Utilities ---- */

static inline int isurus_x509_oid_eq(
    const isurus_x509_slice *oid,
    const uint8_t *expected,
    size_t expected_len
) {
    if (!oid || !oid->ptr || !expected) {
        return 0;
    }
    if (oid->len != expected_len) {
        return 0;
    }
    return memcmp(oid->ptr, expected, expected_len) == 0;
}

/* ---- Time Parsing (UTCTime & GeneralizedTime -> Unix Epoch UTC) ---- */

static inline int isurus_x509_is_digit(uint8_t c) {
    return (c >= (uint8_t)'0' && c <= (uint8_t)'9');
}

static inline int isurus_x509_parse_2d(const uint8_t *p, int *out) {
    if (!isurus_x509_is_digit(p[0]) || !isurus_x509_is_digit(p[1])) {
        return -1;
    }
    *out = (int)(p[0] - (uint8_t)'0') * 10 + (int)(p[1] - (uint8_t)'0');
    return 0;
}

static inline int isurus_x509_parse_4d(const uint8_t *p, int *out) {
    int hi, lo;
    if (isurus_x509_parse_2d(p, &hi) != 0 || isurus_x509_parse_2d(p + 2, &lo) != 0) {
        return -1;
    }
    *out = hi * 100 + lo;
    return 0;
}

static inline int isurus_x509_is_leap(int year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

static inline int isurus_x509_days_in_month(int year, int month) {
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && isurus_x509_is_leap(year)) {
        return 29;
    }
    return mdays[month - 1];
}

/* Howard Hinnant's days_from_civil: returns days since 1970-01-01 (proleptic Gregorian). */
static inline int64_t isurus_x509_days_from_civil(int64_t y, unsigned m, unsigned d) {
    int64_t era;
    uint64_t yoe;
    uint64_t doy;
    uint64_t doe;
    y -= (m <= 2u) ? 1 : 0;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (uint64_t)(y - era * 400);
    doy = (uint64_t)((153u * (m + (m > 2u ? (unsigned)(-3) : 9u)) + 2u) / 5u + d - 1u);
    doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static inline int isurus_x509_parse_time(const isurus_x509_tlv *tlv, int64_t *out_epoch) {
    int year = 0, month = 0, day = 0, hour = 0, min = 0, sec = 0;
    const uint8_t *p;
    int64_t days;

    if (!tlv || !out_epoch || !tlv->value) {
        return ISURUS_X509_ERR_NULL;
    }
    p = tlv->value;

    if (tlv->tag == ISURUS_X509_TAG_UTCTIME) {
        /* RFC 5280: YYMMDDHHMMSSZ (13 bytes) */
        int yy = 0;
        if (tlv->value_len != 13u || p[12] != (uint8_t)'Z') {
            return ISURUS_X509_ERR_BAD_TIME;
        }
        if (isurus_x509_parse_2d(p, &yy) != 0 ||
            isurus_x509_parse_2d(p + 2, &month) != 0 ||
            isurus_x509_parse_2d(p + 4, &day) != 0 ||
            isurus_x509_parse_2d(p + 6, &hour) != 0 ||
            isurus_x509_parse_2d(p + 8, &min) != 0 ||
            isurus_x509_parse_2d(p + 10, &sec) != 0) {
            return ISURUS_X509_ERR_BAD_TIME;
        }
        year = (yy >= 50) ? (1900 + yy) : (2000 + yy);
    } else if (tlv->tag == ISURUS_X509_TAG_GENERALIZEDTIME) {
        /* RFC 5280: YYYYMMDDHHMMSSZ (15 bytes) */
        if (tlv->value_len != 15u || p[14] != (uint8_t)'Z') {
            return ISURUS_X509_ERR_BAD_TIME;
        }
        if (isurus_x509_parse_4d(p, &year) != 0 ||
            isurus_x509_parse_2d(p + 4, &month) != 0 ||
            isurus_x509_parse_2d(p + 6, &day) != 0 ||
            isurus_x509_parse_2d(p + 8, &hour) != 0 ||
            isurus_x509_parse_2d(p + 10, &min) != 0 ||
            isurus_x509_parse_2d(p + 12, &sec) != 0) {
            return ISURUS_X509_ERR_BAD_TIME;
        }
    } else {
        return ISURUS_X509_ERR_BAD_TAG;
    }

    if (month < 1 || month > 12) {
        return ISURUS_X509_ERR_BAD_TIME;
    }
    if (day < 1 || day > isurus_x509_days_in_month(year, month)) {
        return ISURUS_X509_ERR_BAD_TIME;
    }
    if (hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
        return ISURUS_X509_ERR_BAD_TIME;
    }

    days = isurus_x509_days_from_civil((int64_t)year, (unsigned)month, (unsigned)day);
    *out_epoch = days * 86400 + (int64_t)hour * 3600 + (int64_t)min * 60 + (int64_t)sec;
    return ISURUS_X509_OK;
}

/* ---- Internal X.509 Parsers ---- */

static inline int isurus_x509_parse_alg_id(
    const isurus_x509_tlv *seq,
    isurus_x509_slice *oid_out
) {
    size_t pos = 0u;
    isurus_x509_tlv oid_tlv;
    int rc;

    if (seq->tag != ISURUS_X509_TAG_SEQUENCE) {
        return ISURUS_X509_ERR_BAD_TAG;
    }
    rc = isurus_x509_tlv_expect(seq->value, seq->value_len, &pos, seq->depth + 1u,
                                ISURUS_X509_TAG_OID, &oid_tlv);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (oid_tlv.value_len == 0u || oid_tlv.value_len > ISURUS_X509_MAX_OID_LEN) {
        return ISURUS_X509_ERR_BAD_CERT;
    }
    if (oid_out) {
        oid_out->ptr = oid_tlv.value;
        oid_out->len = oid_tlv.value_len;
    }
    /* Optional parameters element (e.g., NULL) */
    if (pos < seq->value_len) {
        isurus_x509_tlv params;
        rc = isurus_x509_tlv_next(seq->value, seq->value_len, &pos, seq->depth + 1u, &params);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (pos != seq->value_len) {
            return ISURUS_X509_ERR_TRAILING_DATA;
        }
    }
    return ISURUS_X509_OK;
}

/* Extract CommonName (OID 2.5.4.3 = 55 04 03) from an X.509 Name SEQUENCE. */
static inline int isurus_x509_parse_name_cn(
    const isurus_x509_tlv *name_seq,
    isurus_x509_slice *cn_out
) {
    static const uint8_t oid_cn[3] = { 0x55u, 0x04u, 0x03u };
    size_t pos = 0u;

    if (name_seq->tag != ISURUS_X509_TAG_SEQUENCE) {
        return ISURUS_X509_ERR_BAD_TAG;
    }
    cn_out->ptr = NULL;
    cn_out->len = 0u;

    while (pos < name_seq->value_len) {
        isurus_x509_tlv rdn_set;
        size_t set_pos = 0u;
        int rc = isurus_x509_tlv_expect(name_seq->value, name_seq->value_len, &pos,
                                        name_seq->depth + 1u, ISURUS_X509_TAG_SET, &rdn_set);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        while (set_pos < rdn_set.value_len) {
            isurus_x509_tlv atv, oid_tlv, val_tlv;
            size_t atv_pos = 0u;
            rc = isurus_x509_tlv_expect(rdn_set.value, rdn_set.value_len, &set_pos,
                                        rdn_set.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &atv);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
            rc = isurus_x509_tlv_expect(atv.value, atv.value_len, &atv_pos,
                                        atv.depth + 1u, ISURUS_X509_TAG_OID, &oid_tlv);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
            rc = isurus_x509_tlv_next(atv.value, atv.value_len, &atv_pos,
                                      atv.depth + 1u, &val_tlv);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
            if (atv_pos != atv.value_len) {
                return ISURUS_X509_ERR_TRAILING_DATA;
            }
            if (oid_tlv.value_len == sizeof(oid_cn) &&
                memcmp(oid_tlv.value, oid_cn, sizeof(oid_cn)) == 0) {
                cn_out->ptr = val_tlv.value;
                cn_out->len = val_tlv.value_len;
            }
        }
    }
    return ISURUS_X509_OK;
}

static inline int isurus_x509_parse_uint32_der(const isurus_x509_tlv *tlv, uint32_t *out) {
    size_t i;
    uint32_t v = 0u;
    if (tlv->tag != ISURUS_X509_TAG_INTEGER || tlv->value_len == 0u) {
        return ISURUS_X509_ERR_BAD_CERT;
    }
    /* Reject negative INTEGER (MSB set) */
    if ((tlv->value[0] & 0x80u) != 0u) {
        return ISURUS_X509_ERR_BAD_CERT;
    }
    /* Skip optional leading 0x00 sign pad */
    i = 0u;
    if (tlv->value_len > 1u && tlv->value[0] == 0x00u) {
        if ((tlv->value[1] & 0x80u) == 0u) {
            /* Non-minimal DER integer encoding */
            return ISURUS_X509_ERR_NON_MINIMAL_LEN;
        }
        i = 1u;
    }
    if (tlv->value_len - i > 4u) {
        return ISURUS_X509_ERR_LEN_OVERFLOW;
    }
    for (; i < tlv->value_len; i++) {
        v = (v << 8) | (uint32_t)tlv->value[i];
    }
    *out = v;
    return ISURUS_X509_OK;
}

static inline int isurus_x509_parse_basic_constraints(
    const uint8_t *val,
    size_t val_len,
    uint32_t depth,
    isurus_x509_cert *cert
) {
    size_t pos = 0u;
    isurus_x509_tlv seq;
    size_t seq_pos = 0u;
    int rc;

    rc = isurus_x509_tlv_expect(val, val_len, &pos, depth, ISURUS_X509_TAG_SEQUENCE, &seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (pos != val_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }

    cert->has_basic_constraints = 1u;
    cert->is_ca = 0u;
    cert->has_path_len = 0u;
    cert->path_len = 0u;

    if (seq_pos < seq.value_len) {
        isurus_x509_tlv field;
        rc = isurus_x509_tlv_next(seq.value, seq.value_len, &seq_pos, seq.depth + 1u, &field);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (field.tag == ISURUS_X509_TAG_BOOLEAN) {
            if (field.value_len != 1u) {
                return ISURUS_X509_ERR_BAD_EXTENSION;
            }
            /* DER BOOLEAN must be 0x00 or 0xFF */
            if (field.value[0] != 0x00u && field.value[0] != 0xFFu) {
                return ISURUS_X509_ERR_BAD_EXTENSION;
            }
            cert->is_ca = (field.value[0] == 0xFFu) ? 1u : 0u;
            if (seq_pos < seq.value_len) {
                rc = isurus_x509_tlv_expect(seq.value, seq.value_len, &seq_pos, seq.depth + 1u,
                                            ISURUS_X509_TAG_INTEGER, &field);
                if (rc != ISURUS_X509_OK) {
                    return rc;
                }
                rc = isurus_x509_parse_uint32_der(&field, &cert->path_len);
                if (rc != ISURUS_X509_OK) {
                    return rc;
                }
                cert->has_path_len = 1u;
            }
        } else if (field.tag == ISURUS_X509_TAG_INTEGER) {
            rc = isurus_x509_parse_uint32_der(&field, &cert->path_len);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
            cert->has_path_len = 1u;
        } else {
            return ISURUS_X509_ERR_BAD_EXTENSION;
        }
    }

    if (seq_pos != seq.value_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }
    return ISURUS_X509_OK;
}

static inline int isurus_x509_parse_san(
    const uint8_t *val,
    size_t val_len,
    uint32_t depth,
    isurus_x509_cert *cert
) {
    size_t pos = 0u;
    isurus_x509_tlv seq;
    size_t seq_pos = 0u;
    int rc;

    rc = isurus_x509_tlv_expect(val, val_len, &pos, depth, ISURUS_X509_TAG_SEQUENCE, &seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (pos != val_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }

    cert->has_san = 1u;

    while (seq_pos < seq.value_len) {
        isurus_x509_tlv gn;
        rc = isurus_x509_tlv_next(seq.value, seq.value_len, &seq_pos, seq.depth + 1u, &gn);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (gn.tag == ISURUS_X509_TAG_CTX_2_IMP) {
            /* dNSName [2] IMPLICIT IA5String */
            if (cert->san_dns_count < ISURUS_X509_MAX_SAN_DNS) {
                cert->san_dns[cert->san_dns_count].ptr = gn.value;
                cert->san_dns[cert->san_dns_count].len = gn.value_len;
                cert->san_dns_count++;
            } else {
                cert->san_dns_truncated = 1u;
            }
        } else if (gn.tag == ISURUS_X509_TAG_CTX_7_IMP) {
            /* iPAddress [7] IMPLICIT OCTET STRING (4 or 16 bytes) */
            if (gn.value_len != 4u && gn.value_len != 16u) {
                return ISURUS_X509_ERR_BAD_SAN;
            }
            if (cert->san_ip_count < ISURUS_X509_MAX_SAN_IPS) {
                isurus_x509_ip *ip = &cert->san_ips[cert->san_ip_count++];
                ip->len = (uint8_t)gn.value_len;
                memset(ip->bytes, 0, sizeof(ip->bytes));
                memcpy(ip->bytes, gn.value, gn.value_len);
            } else {
                cert->san_ip_truncated = 1u;
            }
        }
        /* Other GeneralName types are safely skipped. */
    }
    return ISURUS_X509_OK;
}

static inline int isurus_x509_parse_extensions(
    const isurus_x509_tlv *ext_ctx,
    isurus_x509_cert *cert
) {
    static const uint8_t oid_bc[3]  = { 0x55u, 0x1Du, 0x13u }; /* 2.5.29.19 BasicConstraints */
    static const uint8_t oid_san[3] = { 0x55u, 0x1Du, 0x11u }; /* 2.5.29.17 SubjectAlternativeName */

    size_t pos = 0u;
    isurus_x509_tlv exts_seq;
    size_t exts_pos = 0u;
    int rc;

    rc = isurus_x509_tlv_expect(ext_ctx->value, ext_ctx->value_len, &pos,
                                ext_ctx->depth + 1u, ISURUS_X509_TAG_SEQUENCE, &exts_seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (pos != ext_ctx->value_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }

    while (exts_pos < exts_seq.value_len) {
        isurus_x509_tlv ext_seq, oid_tlv, next_tlv, oct_tlv;
        size_t ep = 0u;

        rc = isurus_x509_tlv_expect(exts_seq.value, exts_seq.value_len, &exts_pos,
                                    exts_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &ext_seq);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        rc = isurus_x509_tlv_expect(ext_seq.value, ext_seq.value_len, &ep,
                                    ext_seq.depth + 1u, ISURUS_X509_TAG_OID, &oid_tlv);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        rc = isurus_x509_tlv_next(ext_seq.value, ext_seq.value_len, &ep,
                                  ext_seq.depth + 1u, &next_tlv);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (next_tlv.tag == ISURUS_X509_TAG_BOOLEAN) {
            if (next_tlv.value_len != 1u ||
                (next_tlv.value[0] != 0x00u && next_tlv.value[0] != 0xFFu)) {
                return ISURUS_X509_ERR_BAD_EXTENSION;
            }
            rc = isurus_x509_tlv_expect(ext_seq.value, ext_seq.value_len, &ep,
                                        ext_seq.depth + 1u, ISURUS_X509_TAG_OCTET_STRING, &oct_tlv);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
        } else if (next_tlv.tag == ISURUS_X509_TAG_OCTET_STRING) {
            oct_tlv = next_tlv;
        } else {
            return ISURUS_X509_ERR_BAD_EXTENSION;
        }
        if (ep != ext_seq.value_len) {
            return ISURUS_X509_ERR_TRAILING_DATA;
        }

        cert->ext_count++;

        if (oid_tlv.value_len == sizeof(oid_bc) &&
            memcmp(oid_tlv.value, oid_bc, sizeof(oid_bc)) == 0) {
            rc = isurus_x509_parse_basic_constraints(oct_tlv.value, oct_tlv.value_len,
                                                     oct_tlv.depth + 1u, cert);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
        } else if (oid_tlv.value_len == sizeof(oid_san) &&
                   memcmp(oid_tlv.value, oid_san, sizeof(oid_san)) == 0) {
            rc = isurus_x509_parse_san(oct_tlv.value, oct_tlv.value_len,
                                       oct_tlv.depth + 1u, cert);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
        }
    }
    return ISURUS_X509_OK;
}

/* ---- Main X.509 Certificate Parser ---- */

static inline int isurus_x509_parse_der(
    const uint8_t *der,
    size_t der_len,
    isurus_x509_cert *out
) {
    size_t pos = 0u;
    size_t cert_pos = 0u;
    size_t tbs_pos = 0u;
    size_t val_pos = 0u;
    isurus_x509_tlv cert_seq, tbs_seq, field;
    isurus_x509_tlv validity_seq, nb_tlv, na_tlv;
    isurus_x509_tlv sig_alg_seq, sig_val_tlv;
    int rc;

    if (!der || !out) {
        return ISURUS_X509_ERR_NULL;
    }
    memset(out, 0, sizeof(*out));

    /* Outer Certificate ::= SEQUENCE */
    rc = isurus_x509_tlv_expect(der, der_len, &pos, 0u, ISURUS_X509_TAG_SEQUENCE, &cert_seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (pos != der_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }

    /* TBSCertificate ::= SEQUENCE */
    rc = isurus_x509_tlv_expect(cert_seq.value, cert_seq.value_len, &cert_pos,
                                cert_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &tbs_seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }

    /* Optional [0] EXPLICIT Version DEFAULT v1 */
    rc = isurus_x509_tlv_next(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                              tbs_seq.depth + 1u, &field);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (field.tag == ISURUS_X509_TAG_CTX_0_EXP) {
        size_t vp = 0u;
        isurus_x509_tlv ver_int;
        uint32_t ver_raw = 0u;
        rc = isurus_x509_tlv_expect(field.value, field.value_len, &vp,
                                    field.depth + 1u, ISURUS_X509_TAG_INTEGER, &ver_int);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (vp != field.value_len) {
            return ISURUS_X509_ERR_TRAILING_DATA;
        }
        rc = isurus_x509_parse_uint32_der(&ver_int, &ver_raw);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (ver_raw > 2u) {
            return ISURUS_X509_ERR_BAD_VERSION;
        }
        out->version = (uint8_t)(ver_raw + 1u);

        /* Advance to serialNumber */
        rc = isurus_x509_tlv_expect(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                    tbs_seq.depth + 1u, ISURUS_X509_TAG_INTEGER, &field);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
    } else {
        out->version = 1u;
        if (field.tag != ISURUS_X509_TAG_INTEGER) {
            return ISURUS_X509_ERR_BAD_TAG;
        }
    }
    out->serial.ptr = field.value;
    out->serial.len = field.value_len;

    /* signature AlgorithmIdentifier */
    rc = isurus_x509_tlv_expect(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                tbs_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &field);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_parse_alg_id(&field, &out->sig_alg_oid);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }

    /* issuer Name */
    rc = isurus_x509_tlv_expect(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                tbs_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &field);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_parse_name_cn(&field, &out->issuer_cn);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }

    /* validity ::= SEQUENCE { notBefore Time, notAfter Time } */
    rc = isurus_x509_tlv_expect(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                tbs_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &validity_seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_tlv_next(validity_seq.value, validity_seq.value_len, &val_pos,
                              validity_seq.depth + 1u, &nb_tlv);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_tlv_next(validity_seq.value, validity_seq.value_len, &val_pos,
                              validity_seq.depth + 1u, &na_tlv);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (val_pos != validity_seq.value_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }
    rc = isurus_x509_parse_time(&nb_tlv, &out->not_before);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_parse_time(&na_tlv, &out->not_after);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }

    /* subject Name */
    rc = isurus_x509_tlv_expect(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                tbs_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &field);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_parse_name_cn(&field, &out->subject_cn);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }

    /* subjectPublicKeyInfo SubjectPublicKeyInfo */
    rc = isurus_x509_tlv_expect(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                tbs_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &field);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    out->spki.ptr = field.raw;
    out->spki.len = field.raw_len;

    /* Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3] */
    while (tbs_pos < tbs_seq.value_len) {
        rc = isurus_x509_tlv_next(tbs_seq.value, tbs_seq.value_len, &tbs_pos,
                                  tbs_seq.depth + 1u, &field);
        if (rc != ISURUS_X509_OK) {
            return rc;
        }
        if (field.tag == ISURUS_X509_TAG_CTX_1_IMP || field.tag == ISURUS_X509_TAG_CTX_2_IMP) {
            continue;
        } else if (field.tag == ISURUS_X509_TAG_CTX_3_EXP) {
            rc = isurus_x509_parse_extensions(&field, out);
            if (rc != ISURUS_X509_OK) {
                return rc;
            }
            if (tbs_pos != tbs_seq.value_len) {
                return ISURUS_X509_ERR_TRAILING_DATA;
            }
        } else {
            return ISURUS_X509_ERR_BAD_TAG;
        }
    }

    /* Outer signatureAlgorithm SEQUENCE */
    rc = isurus_x509_tlv_expect(cert_seq.value, cert_seq.value_len, &cert_pos,
                                cert_seq.depth + 1u, ISURUS_X509_TAG_SEQUENCE, &sig_alg_seq);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    rc = isurus_x509_parse_alg_id(&sig_alg_seq, &out->cert_sig_alg_oid);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }

    /* Outer signatureValue BIT STRING */
    rc = isurus_x509_tlv_expect(cert_seq.value, cert_seq.value_len, &cert_pos,
                                cert_seq.depth + 1u, ISURUS_X509_TAG_BIT_STRING, &sig_val_tlv);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (sig_val_tlv.value_len < 1u || sig_val_tlv.value[0] > 7u) {
        return ISURUS_X509_ERR_BAD_BIT_STRING;
    }
    out->signature_unused_bits = sig_val_tlv.value[0];
    out->signature_value.ptr = sig_val_tlv.value + 1u;
    out->signature_value.len = sig_val_tlv.value_len - 1u;

    if (cert_pos != cert_seq.value_len) {
        return ISURUS_X509_ERR_TRAILING_DATA;
    }

    return ISURUS_X509_OK;
}

static inline int isurus_x509_parse_pem(
    const char *pem,
    size_t pem_len,
    uint8_t *der_buf,
    size_t der_cap,
    size_t *der_len_out,
    isurus_x509_cert *out
) {
    size_t dlen = 0u;
    int rc = isurus_x509_pem_decode(pem, pem_len, der_buf, der_cap, &dlen);
    if (rc != ISURUS_X509_OK) {
        return rc;
    }
    if (der_len_out) {
        *der_len_out = dlen;
    }
    return isurus_x509_parse_der(der_buf, dlen, out);
}

/* ---- Validity Time Window Checker ---- */

static inline int isurus_x509_check_validity(
    const isurus_x509_cert *cert,
    int64_t now_epoch
) {
    if (!cert) {
        return ISURUS_X509_ERR_NULL;
    }
    if (now_epoch < cert->not_before) {
        return ISURUS_X509_ERR_NOT_YET_VALID;
    }
    if (now_epoch > cert->not_after) {
        return ISURUS_X509_ERR_EXPIRED;
    }
    return ISURUS_X509_OK;
}

/* ---- RFC 6125 Hostname & SAN Matcher ---- */

static inline unsigned char isurus_x509_ascii_lower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static inline int isurus_x509_ascii_eq_ci(
    const char *a, size_t a_len,
    const char *b, size_t b_len
) {
    size_t i;
    if (a_len != b_len) {
        return 0;
    }
    for (i = 0u; i < a_len; i++) {
        if (isurus_x509_ascii_lower((unsigned char)a[i]) !=
            isurus_x509_ascii_lower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

/* Matches a DNS pattern against a hostname according to RFC 6125:
 *   - Exact case-insensitive match
 *   - Single-label left-most wildcard only: "*.example.com"
 *   - Rejects bare "*", partial wildcards ("f*.example.com"), multiple wildcards,
 *     single-label suffixes ("*.com"), and multi-label matches ("a.b.example.com").
 */
static inline int isurus_x509_match_dns_pattern(
    const char *pattern, size_t pat_len,
    const char *hostname, size_t host_len
) {
    size_t i;

    if (!pattern || !hostname || pat_len == 0u || host_len == 0u) {
        return 0;
    }

    /* Reject embedded NUL bytes */
    for (i = 0u; i < pat_len; i++) {
        if (pattern[i] == '\0') return 0;
    }
    for (i = 0u; i < host_len; i++) {
        if (hostname[i] == '\0') return 0;
    }

    /* Strip single trailing dot on hostname if present (FQDN form) */
    if (host_len > 1u && hostname[host_len - 1u] == '.') {
        host_len--;
    }

    /* Check for wildcard */
    if (pat_len >= 2u && pattern[0] == '*' && pattern[1] == '.') {
        const char *pat_suffix = pattern + 2u;
        size_t pat_suffix_len = pat_len - 2u;
        const char *dot = NULL;
        size_t label_len;

        /* Must have at least one '.' in suffix (rejects "*.com" and "*.") */
        if (pat_suffix_len == 0u) {
            return 0;
        }
        {
            int has_dot = 0;
            for (i = 0u; i < pat_suffix_len; i++) {
                if (pat_suffix[i] == '*') {
                    return 0; /* Reject additional wildcards */
                }
                if (pat_suffix[i] == '.') {
                    has_dot = 1;
                }
            }
            if (!has_dot) {
                return 0;
            }
        }

        /* Find first '.' in hostname */
        for (i = 0u; i < host_len; i++) {
            if (hostname[i] == '.') {
                dot = hostname + i;
                break;
            }
        }
        if (!dot) {
            return 0;
        }
        label_len = (size_t)(dot - hostname);
        if (label_len == 0u) {
            return 0;
        }

        /* Remaining suffix after the first label must match pat_suffix exactly */
        return isurus_x509_ascii_eq_ci(
            dot + 1u, host_len - label_len - 1u,
            pat_suffix, pat_suffix_len
        );
    }

    /* Reject bare "*" or any non-leading/partial wildcard in pattern */
    for (i = 0u; i < pat_len; i++) {
        if (pattern[i] == '*') {
            return 0;
        }
    }

    return isurus_x509_ascii_eq_ci(pattern, pat_len, hostname, host_len);
}

static inline int isurus_x509_match_san_dns(
    const isurus_x509_cert *cert,
    const char *hostname
) {
    size_t i;
    size_t host_len;
    if (!cert || !hostname) {
        return ISURUS_X509_ERR_NULL;
    }
    host_len = strlen(hostname);
    for (i = 0u; i < cert->san_dns_count; i++) {
        if (isurus_x509_match_dns_pattern(
                (const char *)cert->san_dns[i].ptr, cert->san_dns[i].len,
                hostname, host_len)) {
            return ISURUS_X509_OK;
        }
    }
    return ISURUS_X509_ERR_HOST_MISMATCH;
}

static inline int isurus_x509_match_san_ip(
    const isurus_x509_cert *cert,
    const uint8_t *ip,
    size_t ip_len
) {
    size_t i;
    if (!cert || !ip) {
        return ISURUS_X509_ERR_NULL;
    }
    if (ip_len != 4u && ip_len != 16u) {
        return ISURUS_X509_ERR_HOST_MISMATCH;
    }
    for (i = 0u; i < cert->san_ip_count; i++) {
        if (cert->san_ips[i].len == ip_len &&
            memcmp(cert->san_ips[i].bytes, ip, ip_len) == 0) {
            return ISURUS_X509_OK;
        }
    }
    return ISURUS_X509_ERR_HOST_MISMATCH;
}

/* Full RFC 6125 hostname check:
 * If the certificate has a SAN extension, match ONLY against SAN dNSName entries
 * (do not fall back to Subject CN). Otherwise fall back to Subject CN.
 */
static inline int isurus_x509_match_hostname(
    const isurus_x509_cert *cert,
    const char *hostname
) {
    if (!cert || !hostname) {
        return ISURUS_X509_ERR_NULL;
    }
    if (cert->has_san) {
        return isurus_x509_match_san_dns(cert, hostname);
    }
    if (cert->subject_cn.ptr && cert->subject_cn.len > 0u) {
        if (isurus_x509_match_dns_pattern(
                (const char *)cert->subject_cn.ptr, cert->subject_cn.len,
                hostname, strlen(hostname))) {
            return ISURUS_X509_OK;
        }
    }
    return ISURUS_X509_ERR_HOST_MISMATCH;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_X509_DER_H */
