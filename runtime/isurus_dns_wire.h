#ifndef ISURUS_DNS_WIRE_H
#define ISURUS_DNS_WIRE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

/* --- RFC 1035 / RFC 2782 Constants --- */
#define ISURUS_DNS_HEADER_SIZE       12u
#define ISURUS_DNS_MAX_LABEL_LEN     63u
#define ISURUS_DNS_MAX_NAME_LEN      253u
#define ISURUS_DNS_MAX_WIRE_NAME_LEN 255u
#define ISURUS_DNS_NAME_BUF_LEN      256u
#define ISURUS_DNS_MAX_PTR_JUMPS     16u

/* Record types */
#define ISURUS_DNS_TYPE_A            1u
#define ISURUS_DNS_TYPE_CNAME        5u
#define ISURUS_DNS_TYPE_TXT          16u
#define ISURUS_DNS_TYPE_AAAA         28u
#define ISURUS_DNS_TYPE_SRV          33u

/* Record classes */
#define ISURUS_DNS_CLASS_IN          1u

/* Header flag masks */
#define ISURUS_DNS_FLAG_QR           0x8000u
#define ISURUS_DNS_FLAG_AA           0x0400u
#define ISURUS_DNS_FLAG_TC           0x0200u
#define ISURUS_DNS_FLAG_RD           0x0100u
#define ISURUS_DNS_FLAG_RA           0x0080u
#define ISURUS_DNS_FLAG_RCODE_MASK   0x000Fu

/* Response codes (RCODE) */
#define ISURUS_DNS_RCODE_NOERROR     0u
#define ISURUS_DNS_RCODE_FORMERR     1u
#define ISURUS_DNS_RCODE_SERVFAIL    2u
#define ISURUS_DNS_RCODE_NXDOMAIN    3u
#define ISURUS_DNS_RCODE_NOTIMP      4u
#define ISURUS_DNS_RCODE_REFUSED     5u

/* Configurable limits */
#ifndef ISURUS_DNS_MAX_TXT_LEN
#define ISURUS_DNS_MAX_TXT_LEN       512u
#endif
#ifndef ISURUS_DNS_MAX_QUESTIONS
#define ISURUS_DNS_MAX_QUESTIONS     4u
#endif
#ifndef ISURUS_DNS_MAX_RECORDS
#define ISURUS_DNS_MAX_RECORDS       16u
#endif
#ifndef ISURUS_DNS_CACHE_CAP
#define ISURUS_DNS_CACHE_CAP         64u
#endif
#ifndef ISURUS_DNS_CACHE_MAX_RECORDS
#define ISURUS_DNS_CACHE_MAX_RECORDS 16u
#endif

/* --- Status codes --- */
typedef enum {
    ISURUS_DNS_OK                 = 0,
    ISURUS_DNS_ERR_INVALID_ARG    = -1,
    ISURUS_DNS_ERR_BUF_SMALL      = -2,
    ISURUS_DNS_ERR_TRUNCATED      = -3,
    ISURUS_DNS_ERR_LABEL_TOO_LONG = -4,
    ISURUS_DNS_ERR_NAME_TOO_LONG  = -5,
    ISURUS_DNS_ERR_PTR_LOOP       = -6,
    ISURUS_DNS_ERR_PTR_LIMIT      = -7,
    ISURUS_DNS_ERR_PTR_OOB        = -8,
    ISURUS_DNS_ERR_MALFORMED      = -9,
    ISURUS_DNS_ERR_UNSUPPORTED    = -10
} isurus_dns_status_t;

/* --- Structures --- */
typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} isurus_dns_header_t;

typedef struct {
    char     name[ISURUS_DNS_NAME_BUF_LEN];
    uint16_t qtype;
    uint16_t qclass;
} isurus_dns_question_t;

typedef struct {
    uint16_t priority;
    uint16_t weight;
    uint16_t port;
    char     target[ISURUS_DNS_NAME_BUF_LEN];
} isurus_dns_srv_t;

typedef struct {
    char     name[ISURUS_DNS_NAME_BUF_LEN];
    uint16_t type;
    uint16_t rclass;
    uint32_t ttl;
    uint16_t rdlength;
    uint8_t  ipv4[4];
    uint8_t  ipv6[16];
    char     cname[ISURUS_DNS_NAME_BUF_LEN];
    char     txt[ISURUS_DNS_MAX_TXT_LEN];
    size_t   txt_len;
    isurus_dns_srv_t srv;
} isurus_dns_record_t;

typedef struct {
    isurus_dns_header_t   header;
    uint8_t               rcode;
    bool                  truncated;
    uint32_t              min_ttl;
    isurus_dns_question_t questions[ISURUS_DNS_MAX_QUESTIONS];
    size_t                question_count;
    isurus_dns_record_t   answers[ISURUS_DNS_MAX_RECORDS];
    size_t                answer_count;
    size_t                authority_count;
    size_t                additional_count;
} isurus_dns_response_t;

typedef struct {
    bool                valid;
    bool                negative;
    uint16_t            qtype;
    uint16_t            qclass;
    uint8_t             rcode;
    char                name[ISURUS_DNS_NAME_BUF_LEN];
    uint64_t            inserted_at;
    uint64_t            expires_at;
    uint64_t            last_used_seq;
    isurus_dns_record_t records[ISURUS_DNS_CACHE_MAX_RECORDS];
    size_t              record_count;
} isurus_dns_cache_entry_t;

typedef struct {
    isurus_dns_cache_entry_t entries[ISURUS_DNS_CACHE_CAP];
    uint64_t                 access_seq;
    size_t                   count;
} isurus_dns_cache_t;

/* --- Internal byte-order helpers --- */
static inline void isurus_dns__put_u16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)((v >> 8) & 0xFFu);
    dst[1] = (uint8_t)(v & 0xFFu);
}

static inline uint16_t isurus_dns__get_u16(const uint8_t *src) {
    return (uint16_t)(((uint16_t)src[0] << 8) | (uint16_t)src[1]);
}

static inline uint32_t isurus_dns__get_u32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) |
           ((uint32_t)src[3]);
}

static inline char isurus_dns__tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static inline isurus_dns_status_t isurus_dns__normalize_name(const char *src, char *dst, size_t dst_cap) {
    size_t len;
    size_t i;
    if (!src || !dst || dst_cap == 0u) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    len = strlen(src);
    while (len > 0u && src[len - 1u] == '.') {
        len--;
    }
    if (len > ISURUS_DNS_MAX_NAME_LEN) {
        return ISURUS_DNS_ERR_NAME_TOO_LONG;
    }
    if (len + 1u > dst_cap) {
        return ISURUS_DNS_ERR_BUF_SMALL;
    }
    for (i = 0u; i < len; i++) {
        dst[i] = isurus_dns__tolower(src[i]);
    }
    dst[len] = '\0';
    return ISURUS_DNS_OK;
}

static inline int isurus_dns__name_casecmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = isurus_dns__tolower(*a);
        char cb = isurus_dns__tolower(*b);
        if (ca != cb) {
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)isurus_dns__tolower(*a) -
           (int)(unsigned char)isurus_dns__tolower(*b);
}

/* --- Header Encoder / Decoder --- */
static inline isurus_dns_status_t isurus_dns_encode_header(
    const isurus_dns_header_t *hdr,
    uint8_t *out,
    size_t out_cap
) {
    if (!hdr || !out) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    if (out_cap < ISURUS_DNS_HEADER_SIZE) {
        return ISURUS_DNS_ERR_BUF_SMALL;
    }
    isurus_dns__put_u16(out + 0, hdr->id);
    isurus_dns__put_u16(out + 2, hdr->flags);
    isurus_dns__put_u16(out + 4, hdr->qdcount);
    isurus_dns__put_u16(out + 6, hdr->ancount);
    isurus_dns__put_u16(out + 8, hdr->nscount);
    isurus_dns__put_u16(out + 10, hdr->arcount);
    return ISURUS_DNS_OK;
}

static inline isurus_dns_status_t isurus_dns_decode_header(
    const uint8_t *pkt,
    size_t pkt_len,
    isurus_dns_header_t *hdr
) {
    if (!pkt || !hdr) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    if (pkt_len < ISURUS_DNS_HEADER_SIZE) {
        return ISURUS_DNS_ERR_TRUNCATED;
    }
    hdr->id      = isurus_dns__get_u16(pkt + 0);
    hdr->flags   = isurus_dns__get_u16(pkt + 2);
    hdr->qdcount = isurus_dns__get_u16(pkt + 4);
    hdr->ancount = isurus_dns__get_u16(pkt + 6);
    hdr->nscount = isurus_dns__get_u16(pkt + 8);
    hdr->arcount = isurus_dns__get_u16(pkt + 10);
    return ISURUS_DNS_OK;
}

/* --- RFC 1035 Name Encoder --- */
static inline isurus_dns_status_t isurus_dns_encode_name(
    const char *name,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t len;
    size_t pos = 0u;
    size_t i = 0u;

    if (!name || !out || !out_len) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }

    len = strlen(name);
    /* Root domain "." or "" encodes as a single zero byte. */
    if (len == 0u || (len == 1u && name[0] == '.')) {
        if (out_cap < 1u) {
            return ISURUS_DNS_ERR_BUF_SMALL;
        }
        out[0] = 0u;
        *out_len = 1u;
        return ISURUS_DNS_OK;
    }

    /* Strip one optional trailing dot. */
    if (name[len - 1u] == '.') {
        len--;
    }
    if (len > ISURUS_DNS_MAX_NAME_LEN) {
        return ISURUS_DNS_ERR_NAME_TOO_LONG;
    }

    while (i < len) {
        size_t label_start = i;
        size_t label_len;
        while (i < len && name[i] != '.') {
            i++;
        }
        label_len = i - label_start;
        if (label_len == 0u) {
            return ISURUS_DNS_ERR_MALFORMED;
        }
        if (label_len > ISURUS_DNS_MAX_LABEL_LEN) {
            return ISURUS_DNS_ERR_LABEL_TOO_LONG;
        }
        if (pos + 1u + label_len + 1u > out_cap) {
            return ISURUS_DNS_ERR_BUF_SMALL;
        }
        out[pos++] = (uint8_t)label_len;
        memcpy(out + pos, name + label_start, label_len);
        pos += label_len;

        if (i < len && name[i] == '.') {
            i++;
            /* Reject trailing dot that was doubled (e.g. "a.."). */
            if (i == len) {
                return ISURUS_DNS_ERR_MALFORMED;
            }
        }
    }

    if (pos + 1u > out_cap) {
        return ISURUS_DNS_ERR_BUF_SMALL;
    }
    out[pos++] = 0u;
    *out_len = pos;
    return ISURUS_DNS_OK;
}

/* --- Query Encoder --- */
static inline isurus_dns_status_t isurus_dns_encode_query(
    uint16_t id,
    const char *qname,
    uint16_t qtype,
    uint16_t qclass,
    bool rd,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    isurus_dns_header_t hdr;
    isurus_dns_status_t st;
    size_t name_len = 0u;
    size_t total;

    if (!qname || !out || !out_len) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    if (out_cap < ISURUS_DNS_HEADER_SIZE) {
        return ISURUS_DNS_ERR_BUF_SMALL;
    }

    hdr.id = id;
    hdr.flags = rd ? ISURUS_DNS_FLAG_RD : 0u;
    hdr.qdcount = 1u;
    hdr.ancount = 0u;
    hdr.nscount = 0u;
    hdr.arcount = 0u;

    st = isurus_dns_encode_header(&hdr, out, out_cap);
    if (st != ISURUS_DNS_OK) {
        return st;
    }

    st = isurus_dns_encode_name(
        qname,
        out + ISURUS_DNS_HEADER_SIZE,
        out_cap - ISURUS_DNS_HEADER_SIZE,
        &name_len
    );
    if (st != ISURUS_DNS_OK) {
        return st;
    }

    total = ISURUS_DNS_HEADER_SIZE + name_len + 4u;
    if (total > out_cap) {
        return ISURUS_DNS_ERR_BUF_SMALL;
    }

    if (qclass == 0u) {
        qclass = ISURUS_DNS_CLASS_IN;
    }
    isurus_dns__put_u16(out + ISURUS_DNS_HEADER_SIZE + name_len, qtype);
    isurus_dns__put_u16(out + ISURUS_DNS_HEADER_SIZE + name_len + 2u, qclass);
    *out_len = total;
    return ISURUS_DNS_OK;
}

/* --- Safe RFC 1035 Name Decoder --- */
static inline isurus_dns_status_t isurus_dns_decode_name_ex(
    const uint8_t *pkt,
    size_t pkt_len,
    size_t offset,
    char *out,
    size_t out_cap,
    size_t max_jumps,
    size_t *next_offset,
    size_t *out_len
) {
    size_t pos = offset;
    size_t written = 0u;
    size_t jumps = 0u;
    bool jumped = false;
    size_t after_name = 0u;

    if (!pkt || !out || out_cap == 0u || !next_offset) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    if (offset >= pkt_len) {
        return ISURUS_DNS_ERR_TRUNCATED;
    }

    for (;;) {
        uint8_t len;
        if (pos >= pkt_len) {
            return ISURUS_DNS_ERR_TRUNCATED;
        }
        len = pkt[pos];

        if (len == 0u) {
            if (!jumped) {
                after_name = pos + 1u;
            }
            break;
        }

        if ((len & 0xC0u) == 0xC0u) {
            size_t target;
            if (pos + 1u >= pkt_len) {
                return ISURUS_DNS_ERR_TRUNCATED;
            }
            target = (((size_t)(len & 0x3Fu)) << 8) | (size_t)pkt[pos + 1u];

            /* Reject out-of-bounds, self-referential, and forward pointers.
             * RFC 1035 §4.1.4 compression pointers must point to a prior
             * occurrence; enforcing target < pos prevents loops and pointer bombs. */
            if (target >= pkt_len) {
                return ISURUS_DNS_ERR_PTR_OOB;
            }
            if (target >= pos) {
                return ISURUS_DNS_ERR_PTR_LOOP;
            }
            jumps++;
            if (jumps > max_jumps) {
                return ISURUS_DNS_ERR_PTR_LIMIT;
            }
            if (!jumped) {
                after_name = pos + 2u;
                jumped = true;
            }
            pos = target;
            continue;
        }

        /* Reserved label type bits (01 or 10). */
        if ((len & 0xC0u) != 0u) {
            return ISURUS_DNS_ERR_MALFORMED;
        }

        if (len > ISURUS_DNS_MAX_LABEL_LEN) {
            return ISURUS_DNS_ERR_LABEL_TOO_LONG;
        }
        if (pos + 1u + (size_t)len > pkt_len) {
            return ISURUS_DNS_ERR_TRUNCATED;
        }

        if (written > 0u) {
            if (written + 1u > ISURUS_DNS_MAX_NAME_LEN) {
                return ISURUS_DNS_ERR_NAME_TOO_LONG;
            }
            if (written + 1u >= out_cap) {
                return ISURUS_DNS_ERR_BUF_SMALL;
            }
            out[written++] = '.';
        }

        if (written + (size_t)len > ISURUS_DNS_MAX_NAME_LEN) {
            return ISURUS_DNS_ERR_NAME_TOO_LONG;
        }
        if (written + (size_t)len >= out_cap) {
            return ISURUS_DNS_ERR_BUF_SMALL;
        }

        memcpy(out + written, pkt + pos + 1u, (size_t)len);
        written += (size_t)len;
        pos += 1u + (size_t)len;
    }

    out[written] = '\0';
    *next_offset = after_name;
    if (out_len) {
        *out_len = written;
    }
    return ISURUS_DNS_OK;
}

static inline isurus_dns_status_t isurus_dns_decode_name(
    const uint8_t *pkt,
    size_t pkt_len,
    size_t offset,
    char *out,
    size_t out_cap,
    size_t *next_offset,
    size_t *out_len
) {
    return isurus_dns_decode_name_ex(
        pkt, pkt_len, offset, out, out_cap,
        ISURUS_DNS_MAX_PTR_JUMPS, next_offset, out_len
    );
}

/* --- Resource Record Parser --- */
static inline isurus_dns_status_t isurus_dns_parse_rr(
    const uint8_t *pkt,
    size_t pkt_len,
    size_t offset,
    isurus_dns_record_t *rr,
    size_t *next_offset
) {
    isurus_dns_status_t st;
    size_t pos = offset;
    size_t rdata_start;
    size_t rdata_end;

    if (!pkt || !rr || !next_offset) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    memset(rr, 0, sizeof(*rr));

    st = isurus_dns_decode_name(
        pkt, pkt_len, pos,
        rr->name, sizeof(rr->name),
        &pos, NULL
    );
    if (st != ISURUS_DNS_OK) {
        return st;
    }

    /* Fixed 10-byte RR trailer: TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) */
    if (pos + 10u > pkt_len) {
        return ISURUS_DNS_ERR_TRUNCATED;
    }
    rr->type     = isurus_dns__get_u16(pkt + pos);
    rr->rclass   = isurus_dns__get_u16(pkt + pos + 2u);
    rr->ttl      = isurus_dns__get_u32(pkt + pos + 4u);
    rr->rdlength = isurus_dns__get_u16(pkt + pos + 8u);
    pos += 10u;

    rdata_start = pos;
    if (rdata_start + (size_t)rr->rdlength > pkt_len) {
        return ISURUS_DNS_ERR_TRUNCATED;
    }
    rdata_end = rdata_start + (size_t)rr->rdlength;

    switch (rr->type) {
    case ISURUS_DNS_TYPE_A:
        if (rr->rdlength != 4u) {
            return ISURUS_DNS_ERR_MALFORMED;
        }
        memcpy(rr->ipv4, pkt + rdata_start, 4u);
        break;

    case ISURUS_DNS_TYPE_AAAA:
        if (rr->rdlength != 16u) {
            return ISURUS_DNS_ERR_MALFORMED;
        }
        memcpy(rr->ipv6, pkt + rdata_start, 16u);
        break;

    case ISURUS_DNS_TYPE_CNAME: {
        size_t name_end = 0u;
        st = isurus_dns_decode_name(
            pkt, pkt_len, rdata_start,
            rr->cname, sizeof(rr->cname),
            &name_end, NULL
        );
        if (st != ISURUS_DNS_OK) {
            return st;
        }
        if (name_end != rdata_end) {
            return ISURUS_DNS_ERR_MALFORMED;
        }
        break;
    }

    case ISURUS_DNS_TYPE_TXT: {
        size_t p = rdata_start;
        size_t out_pos = 0u;
        while (p < rdata_end) {
            uint8_t chunk_len = pkt[p++];
            if (p + (size_t)chunk_len > rdata_end) {
                return ISURUS_DNS_ERR_TRUNCATED;
            }
            if (out_pos + (size_t)chunk_len >= sizeof(rr->txt)) {
                return ISURUS_DNS_ERR_BUF_SMALL;
            }
            memcpy(rr->txt + out_pos, pkt + p, (size_t)chunk_len);
            out_pos += (size_t)chunk_len;
            p += (size_t)chunk_len;
        }
        rr->txt[out_pos] = '\0';
        rr->txt_len = out_pos;
        break;
    }

    case ISURUS_DNS_TYPE_SRV: {
        size_t name_end = 0u;
        if (rr->rdlength < 7u) { /* 6-byte fixed header + at least 1 byte root name */
            return ISURUS_DNS_ERR_MALFORMED;
        }
        rr->srv.priority = isurus_dns__get_u16(pkt + rdata_start);
        rr->srv.weight   = isurus_dns__get_u16(pkt + rdata_start + 2u);
        rr->srv.port     = isurus_dns__get_u16(pkt + rdata_start + 4u);
        st = isurus_dns_decode_name(
            pkt, pkt_len, rdata_start + 6u,
            rr->srv.target, sizeof(rr->srv.target),
            &name_end, NULL
        );
        if (st != ISURUS_DNS_OK) {
            return st;
        }
        if (name_end != rdata_end) {
            return ISURUS_DNS_ERR_MALFORMED;
        }
        break;
    }

    default:
        /* Unknown RR types are safely skipped. */
        break;
    }

    *next_offset = rdata_end;
    return ISURUS_DNS_OK;
}

/* --- Full Response Parser --- */
static inline isurus_dns_status_t isurus_dns_parse_response(
    const uint8_t *pkt,
    size_t pkt_len,
    isurus_dns_response_t *resp
) {
    isurus_dns_status_t st;
    size_t pos = ISURUS_DNS_HEADER_SIZE;
    uint16_t i;
    bool have_ttl = false;

    if (!pkt || !resp) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    memset(resp, 0, sizeof(*resp));

    st = isurus_dns_decode_header(pkt, pkt_len, &resp->header);
    if (st != ISURUS_DNS_OK) {
        return st;
    }

    resp->rcode     = (uint8_t)(resp->header.flags & ISURUS_DNS_FLAG_RCODE_MASK);
    resp->truncated = (resp->header.flags & ISURUS_DNS_FLAG_TC) != 0u;

    /* Questions */
    for (i = 0u; i < resp->header.qdcount; i++) {
        isurus_dns_question_t q;
        memset(&q, 0, sizeof(q));
        st = isurus_dns_decode_name(
            pkt, pkt_len, pos,
            q.name, sizeof(q.name),
            &pos, NULL
        );
        if (st != ISURUS_DNS_OK) {
            return st;
        }
        if (pos + 4u > pkt_len) {
            return ISURUS_DNS_ERR_TRUNCATED;
        }
        q.qtype  = isurus_dns__get_u16(pkt + pos);
        q.qclass = isurus_dns__get_u16(pkt + pos + 2u);
        pos += 4u;

        if (resp->question_count < ISURUS_DNS_MAX_QUESTIONS) {
            resp->questions[resp->question_count++] = q;
        }
    }

    /* Answers */
    for (i = 0u; i < resp->header.ancount; i++) {
        isurus_dns_record_t rr;
        st = isurus_dns_parse_rr(pkt, pkt_len, pos, &rr, &pos);
        if (st != ISURUS_DNS_OK) {
            return st;
        }
        if (!have_ttl || rr.ttl < resp->min_ttl) {
            resp->min_ttl = rr.ttl;
            have_ttl = true;
        }
        if (resp->answer_count < ISURUS_DNS_MAX_RECORDS) {
            resp->answers[resp->answer_count++] = rr;
        }
    }

    /* Authority records (validate framing) */
    for (i = 0u; i < resp->header.nscount; i++) {
        isurus_dns_record_t rr;
        st = isurus_dns_parse_rr(pkt, pkt_len, pos, &rr, &pos);
        if (st != ISURUS_DNS_OK) {
            return st;
        }
        resp->authority_count++;
    }

    /* Additional records (validate framing) */
    for (i = 0u; i < resp->header.arcount; i++) {
        isurus_dns_record_t rr;
        st = isurus_dns_parse_rr(pkt, pkt_len, pos, &rr, &pos);
        if (st != ISURUS_DNS_OK) {
            return st;
        }
        resp->additional_count++;
    }

    return ISURUS_DNS_OK;
}

/* --- RFC 2782 SRV Priority / Weight Sorting --- */
static inline int isurus_dns__cmp_srv(const isurus_dns_srv_t *a, const isurus_dns_srv_t *b) {
    if (a->priority != b->priority) {
        return (a->priority < b->priority) ? -1 : 1;
    }
    if (a->weight != b->weight) {
        return (a->weight > b->weight) ? -1 : 1;
    }
    {
        int c = isurus_dns__name_casecmp(a->target, b->target);
        if (c != 0) {
            return c;
        }
    }
    if (a->port != b->port) {
        return (a->port < b->port) ? -1 : 1;
    }
    return 0;
}

static inline void isurus_dns_sort_srv(isurus_dns_srv_t *entries, size_t count) {
    size_t i;
    if (!entries || count < 2u) {
        return;
    }
    for (i = 1u; i < count; i++) {
        isurus_dns_srv_t key = entries[i];
        size_t j = i;
        while (j > 0u && isurus_dns__cmp_srv(&entries[j - 1u], &key) > 0) {
            entries[j] = entries[j - 1u];
            j--;
        }
        entries[j] = key;
    }
}

static inline void isurus_dns_sort_srv_records(isurus_dns_record_t *records, size_t count) {
    size_t i;
    if (!records || count < 2u) {
        return;
    }
    for (i = 1u; i < count; i++) {
        isurus_dns_record_t key = records[i];
        size_t j = i;
        while (j > 0u && isurus_dns__cmp_srv(&records[j - 1u].srv, &key.srv) > 0) {
            records[j] = records[j - 1u];
            j--;
        }
        records[j] = key;
    }
}

/* --- Bounded TTL-Aware DNS Response Cache (LRU + Negative TTL) --- */
static inline void isurus_dns_cache_init(isurus_dns_cache_t *cache) {
    if (!cache) {
        return;
    }
    memset(cache, 0, sizeof(*cache));
}

static inline size_t isurus_dns_cache_evict_expired(isurus_dns_cache_t *cache, uint64_t now_sec) {
    size_t i;
    size_t evicted = 0u;
    if (!cache) {
        return 0u;
    }
    for (i = 0u; i < ISURUS_DNS_CACHE_CAP; i++) {
        if (cache->entries[i].valid && now_sec >= cache->entries[i].expires_at) {
            memset(&cache->entries[i], 0, sizeof(cache->entries[i]));
            if (cache->count > 0u) {
                cache->count--;
            }
            evicted++;
        }
    }
    return evicted;
}

static inline isurus_dns_cache_entry_t *isurus_dns_cache__select_slot(
    isurus_dns_cache_t *cache,
    const char *norm_name,
    uint16_t qtype,
    uint16_t qclass,
    uint64_t now_sec
) {
    size_t i;
    size_t free_idx = ISURUS_DNS_CACHE_CAP;
    size_t lru_idx = 0u;
    uint64_t lru_seq = UINT64_MAX;

    for (i = 0u; i < ISURUS_DNS_CACHE_CAP; i++) {
        isurus_dns_cache_entry_t *e = &cache->entries[i];
        if (e->valid && e->qtype == qtype && e->qclass == qclass &&
            strcmp(e->name, norm_name) == 0) {
            return e;
        }
        if (!e->valid || now_sec >= e->expires_at) {
            if (free_idx == ISURUS_DNS_CACHE_CAP) {
                free_idx = i;
            }
        } else if (e->last_used_seq < lru_seq) {
            lru_seq = e->last_used_seq;
            lru_idx = i;
        }
    }

    if (free_idx < ISURUS_DNS_CACHE_CAP) {
        return &cache->entries[free_idx];
    }
    return &cache->entries[lru_idx];
}

static inline isurus_dns_status_t isurus_dns_cache_put_ex(
    isurus_dns_cache_t *cache,
    const char *name,
    uint16_t qtype,
    uint16_t qclass,
    bool negative,
    uint8_t rcode,
    const isurus_dns_record_t *records,
    size_t record_count,
    uint32_t ttl_sec,
    uint64_t now_sec
) {
    char norm[ISURUS_DNS_NAME_BUF_LEN];
    isurus_dns_status_t st;
    isurus_dns_cache_entry_t *slot;
    bool was_valid;
    size_t to_copy;

    if (!cache || !name) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    if (record_count > 0u && !records) {
        return ISURUS_DNS_ERR_INVALID_ARG;
    }
    if (qclass == 0u) {
        qclass = ISURUS_DNS_CLASS_IN;
    }

    st = isurus_dns__normalize_name(name, norm, sizeof(norm));
    if (st != ISURUS_DNS_OK) {
        return st;
    }

    /* Zero TTL means do not retain in cache. */
    if (ttl_sec == 0u) {
        size_t i;
        for (i = 0u; i < ISURUS_DNS_CACHE_CAP; i++) {
            isurus_dns_cache_entry_t *e = &cache->entries[i];
            if (e->valid && e->qtype == qtype && e->qclass == qclass &&
                strcmp(e->name, norm) == 0) {
                memset(e, 0, sizeof(*e));
                if (cache->count > 0u) {
                    cache->count--;
                }
                break;
            }
        }
        return ISURUS_DNS_OK;
    }

    slot = isurus_dns_cache__select_slot(cache, norm, qtype, qclass, now_sec);
    was_valid = slot->valid && (now_sec < slot->expires_at);
    memset(slot, 0, sizeof(*slot));

    slot->valid = true;
    slot->negative = negative;
    slot->qtype = qtype;
    slot->qclass = qclass;
    slot->rcode = rcode;
    memcpy(slot->name, norm, strlen(norm) + 1u);
    slot->inserted_at = now_sec;
    slot->expires_at = (UINT64_MAX - now_sec < (uint64_t)ttl_sec)
                           ? UINT64_MAX
                           : (now_sec + (uint64_t)ttl_sec);
    slot->last_used_seq = ++cache->access_seq;

    if (!negative && record_count > 0u) {
        to_copy = (record_count > ISURUS_DNS_CACHE_MAX_RECORDS)
                      ? ISURUS_DNS_CACHE_MAX_RECORDS
                      : record_count;
        memcpy(slot->records, records, to_copy * sizeof(isurus_dns_record_t));
        slot->record_count = to_copy;
    }

    if (!was_valid) {
        cache->count++;
    }
    return ISURUS_DNS_OK;
}

static inline isurus_dns_status_t isurus_dns_cache_put(
    isurus_dns_cache_t *cache,
    const char *name,
    uint16_t qtype,
    uint16_t qclass,
    const isurus_dns_record_t *records,
    size_t record_count,
    uint32_t ttl_sec,
    uint64_t now_sec
) {
    return isurus_dns_cache_put_ex(
        cache, name, qtype, qclass,
        false, ISURUS_DNS_RCODE_NOERROR,
        records, record_count, ttl_sec, now_sec
    );
}

static inline isurus_dns_status_t isurus_dns_cache_put_negative(
    isurus_dns_cache_t *cache,
    const char *name,
    uint16_t qtype,
    uint16_t qclass,
    uint8_t rcode,
    uint32_t neg_ttl_sec,
    uint64_t now_sec
) {
    return isurus_dns_cache_put_ex(
        cache, name, qtype, qclass,
        true, rcode,
        NULL, 0u, neg_ttl_sec, now_sec
    );
}

static inline bool isurus_dns_cache_get(
    isurus_dns_cache_t *cache,
    const char *name,
    uint16_t qtype,
    uint16_t qclass,
    uint64_t now_sec,
    isurus_dns_cache_entry_t *out
) {
    char norm[ISURUS_DNS_NAME_BUF_LEN];
    size_t i;

    if (!cache || !name) {
        return false;
    }
    if (qclass == 0u) {
        qclass = ISURUS_DNS_CLASS_IN;
    }
    if (isurus_dns__normalize_name(name, norm, sizeof(norm)) != ISURUS_DNS_OK) {
        return false;
    }

    for (i = 0u; i < ISURUS_DNS_CACHE_CAP; i++) {
        isurus_dns_cache_entry_t *e = &cache->entries[i];
        if (!e->valid) {
            continue;
        }
        if (e->qtype == qtype && e->qclass == qclass && strcmp(e->name, norm) == 0) {
            if (now_sec >= e->expires_at) {
                memset(e, 0, sizeof(*e));
                if (cache->count > 0u) {
                    cache->count--;
                }
                return false;
            }
            e->last_used_seq = ++cache->access_seq;
            if (out) {
                *out = *e;
            }
            return true;
        }
    }
    return false;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_DNS_WIRE_H */
