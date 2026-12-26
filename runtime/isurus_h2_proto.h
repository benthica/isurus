#ifndef ISURUS_H2_PROTO_H
#define ISURUS_H2_PROTO_H

/*
 * isurus_h2_proto.h - Self-contained HTTP/2 HPACK (RFC 7541), Stream State
 * Machine & Flow-Control Window Accounting (RFC 9113) in strict ISO C99.
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Constants (RFC 9113 & RFC 7541) === */
#ifndef ISURUS_H2_PREFACE
#define ISURUS_H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define ISURUS_H2_PREFACE_LEN 24U
#endif
#ifndef ISURUS_H2_FRAME_HDR_LEN
#define ISURUS_H2_FRAME_HDR_LEN 9U
#endif
#ifndef ISURUS_H2_DEFAULT_MAX_FRAME_SIZE
#define ISURUS_H2_DEFAULT_MAX_FRAME_SIZE 16384U
#endif
#ifndef ISURUS_H2_MAX_FRAME_SIZE_LIMIT
#define ISURUS_H2_MAX_FRAME_SIZE_LIMIT 16777215U
#endif

#ifndef ISURUS_H2_FRAME_DATA
#define ISURUS_H2_FRAME_DATA          0x00U
#define ISURUS_H2_FRAME_HEADERS       0x01U
#define ISURUS_H2_FRAME_PRIORITY      0x02U
#define ISURUS_H2_FRAME_RST_STREAM    0x03U
#define ISURUS_H2_FRAME_SETTINGS      0x04U
#define ISURUS_H2_FRAME_PUSH_PROMISE  0x05U
#define ISURUS_H2_FRAME_PING          0x06U
#define ISURUS_H2_FRAME_GOAWAY        0x07U
#define ISURUS_H2_FRAME_WINDOW_UPDATE 0x08U
#define ISURUS_H2_FRAME_CONTINUATION  0x09U
#endif

#ifndef ISURUS_H2_FLAG_ACK
#define ISURUS_H2_FLAG_ACK         0x01U
#define ISURUS_H2_FLAG_END_STREAM  0x01U
#define ISURUS_H2_FLAG_END_HEADERS 0x04U
#define ISURUS_H2_FLAG_PADDED      0x08U
#define ISURUS_H2_FLAG_PRIORITY    0x20U
#endif

#define ISURUS_H2_SETTINGS_HEADER_TABLE_SIZE      0x01U
#define ISURUS_H2_SETTINGS_ENABLE_PUSH            0x02U
#define ISURUS_H2_SETTINGS_MAX_CONCURRENT_STREAMS 0x03U
#define ISURUS_H2_SETTINGS_INITIAL_WINDOW_SIZE    0x04U
#define ISURUS_H2_SETTINGS_MAX_FRAME_SIZE         0x05U
#define ISURUS_H2_SETTINGS_MAX_HEADER_LIST_SIZE   0x06U

#define ISURUS_H2_DEFAULT_HEADER_TABLE_SIZE   4096U
#define ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE 65535
#define ISURUS_H2_MAX_WINDOW_SIZE             2147483647 /* 2^31 - 1 */

#define ISURUS_HPACK_STATIC_COUNT     61U
#define ISURUS_HPACK_ENTRY_OVERHEAD   32U

/* RFC 9113 Section 7 Error Codes */
typedef enum {
    ISURUS_H2_NO_ERROR            = 0x00,
    ISURUS_H2_PROTOCOL_ERROR      = 0x01,
    ISURUS_H2_INTERNAL_ERROR      = 0x02,
    ISURUS_H2_FLOW_CONTROL_ERROR  = 0x03,
    ISURUS_H2_SETTINGS_TIMEOUT    = 0x04,
    ISURUS_H2_STREAM_CLOSED       = 0x05,
    ISURUS_H2_FRAME_SIZE_ERROR    = 0x06,
    ISURUS_H2_REFUSED_STREAM      = 0x07,
    ISURUS_H2_CANCEL              = 0x08,
    ISURUS_H2_COMPRESSION_ERROR   = 0x09,
    ISURUS_H2_CONNECT_ERROR       = 0x0A,
    ISURUS_H2_ENHANCE_YOUR_CALM   = 0x0B,
    ISURUS_H2_INADEQUATE_SECURITY = 0x0C,
    ISURUS_H2_HTTP_1_1_REQUIRED   = 0x0D
} isurus_h2_error;

/* Internal HPACK status codes (distinct from wire error codes where helpful) */
#define ISURUS_HPACK_OK               0
#define ISURUS_HPACK_ERR_BUFFER       (-1)
#define ISURUS_HPACK_ERR_TRUNCATED    (-2)
#define ISURUS_HPACK_ERR_OVERFLOW     (-3)
#define ISURUS_HPACK_ERR_INVALID_IDX  (-4)
#define ISURUS_HPACK_ERR_HUFFMAN      (-5)
#define ISURUS_HPACK_ERR_TABLE_SIZE   (-6)
#define ISURUS_HPACK_ERR_ARG          (-7)
#define ISURUS_HPACK_ERR_OOM          (-8)

/* === RFC 7541 Appendix A: Static Table (all 61 entries, 1-indexed) === */
typedef struct {
    const char* name;
    size_t      name_len;
    const char* value;
    size_t      value_len;
} isurus_hpack_static_entry;

static const isurus_hpack_static_entry ISURUS_HPACK_STATIC_TABLE[ISURUS_HPACK_STATIC_COUNT] = {
    { ":authority",                  10U, "",              0U }, /* 1 */
    { ":method",                      7U, "GET",           3U }, /* 2 */
    { ":method",                      7U, "POST",          4U }, /* 3 */
    { ":path",                        5U, "/",             1U }, /* 4 */
    { ":path",                        5U, "/index.html",  11U }, /* 5 */
    { ":scheme",                      7U, "http",          4U }, /* 6 */
    { ":scheme",                      7U, "https",         5U }, /* 7 */
    { ":status",                      7U, "200",           3U }, /* 8 */
    { ":status",                      7U, "204",           3U }, /* 9 */
    { ":status",                      7U, "206",           3U }, /* 10 */
    { ":status",                      7U, "304",           3U }, /* 11 */
    { ":status",                      7U, "400",           3U }, /* 12 */
    { ":status",                      7U, "404",           3U }, /* 13 */
    { ":status",                      7U, "500",           3U }, /* 14 */
    { "accept-charset",              14U, "",              0U }, /* 15 */
    { "accept-encoding",             15U, "gzip, deflate",13U }, /* 16 */
    { "accept-language",             15U, "",              0U }, /* 17 */
    { "accept-ranges",               13U, "",              0U }, /* 18 */
    { "accept",                       6U, "",              0U }, /* 19 */
    { "access-control-allow-origin", 27U, "",              0U }, /* 20 */
    { "age",                          3U, "",              0U }, /* 21 */
    { "allow",                        5U, "",              0U }, /* 22 */
    { "authorization",               13U, "",              0U }, /* 23 */
    { "cache-control",               13U, "",              0U }, /* 24 */
    { "content-disposition",         19U, "",              0U }, /* 25 */
    { "content-encoding",            16U, "",              0U }, /* 26 */
    { "content-language",            16U, "",              0U }, /* 27 */
    { "content-length",              14U, "",              0U }, /* 28 */
    { "content-location",            16U, "",              0U }, /* 29 */
    { "content-range",               13U, "",              0U }, /* 30 */
    { "content-type",                12U, "",              0U }, /* 31 */
    { "cookie",                       6U, "",              0U }, /* 32 */
    { "date",                         4U, "",              0U }, /* 33 */
    { "etag",                         4U, "",              0U }, /* 34 */
    { "expect",                       6U, "",              0U }, /* 35 */
    { "expires",                      7U, "",              0U }, /* 36 */
    { "from",                         4U, "",              0U }, /* 37 */
    { "host",                         4U, "",              0U }, /* 38 */
    { "if-match",                     8U, "",              0U }, /* 39 */
    { "if-modified-since",           17U, "",              0U }, /* 40 */
    { "if-none-match",               13U, "",              0U }, /* 41 */
    { "if-range",                     8U, "",              0U }, /* 42 */
    { "if-unmodified-since",         19U, "",              0U }, /* 43 */
    { "last-modified",               13U, "",              0U }, /* 44 */
    { "link",                         4U, "",              0U }, /* 45 */
    { "location",                     8U, "",              0U }, /* 46 */
    { "max-forwards",                12U, "",              0U }, /* 47 */
    { "proxy-authenticate",          18U, "",              0U }, /* 48 */
    { "proxy-authorization",         19U, "",              0U }, /* 49 */
    { "range",                        5U, "",              0U }, /* 50 */
    { "referer",                      7U, "",              0U }, /* 51 */
    { "refresh",                      7U, "",              0U }, /* 52 */
    { "retry-after",                 11U, "",              0U }, /* 53 */
    { "server",                       6U, "",              0U }, /* 54 */
    { "set-cookie",                  10U, "",              0U }, /* 55 */
    { "strict-transport-security",   25U, "",              0U }, /* 56 */
    { "transfer-encoding",           17U, "",              0U }, /* 57 */
    { "user-agent",                  10U, "",              0U }, /* 58 */
    { "vary",                         4U, "",              0U }, /* 59 */
    { "via",                          3U, "",              0U }, /* 60 */
    { "www-authenticate",            16U, "",              0U }  /* 61 */
};

/* === RFC 7541 Section 5.1: Integer Prefix Encode / Decode === */
static inline int isurus_hpack_encode_int(
    uint64_t value,
    uint8_t  prefix_bits,
    uint8_t  prefix_mask,
    uint8_t* dst,
    size_t   dst_cap,
    size_t*  out_len
) {
    if (!dst || !out_len || prefix_bits < 1U || prefix_bits > 8U) {
        return ISURUS_HPACK_ERR_ARG;
    }
    if (dst_cap < 1U) {
        return ISURUS_HPACK_ERR_BUFFER;
    }
    uint64_t max_prefix = (prefix_bits == 8U) ? 255ULL : ((1ULL << prefix_bits) - 1ULL);
    uint8_t clear_mask = (uint8_t)(prefix_mask & (uint8_t)(~max_prefix));

    if (value < max_prefix) {
        dst[0] = (uint8_t)(clear_mask | (uint8_t)value);
        *out_len = 1U;
        return ISURUS_HPACK_OK;
    }

    dst[0] = (uint8_t)(clear_mask | (uint8_t)max_prefix);
    size_t pos = 1U;
    uint64_t rem = value - max_prefix;
    while (rem >= 128ULL) {
        if (pos >= dst_cap) return ISURUS_HPACK_ERR_BUFFER;
        dst[pos++] = (uint8_t)((rem & 0x7FULL) | 0x80ULL);
        rem >>= 7;
    }
    if (pos >= dst_cap) return ISURUS_HPACK_ERR_BUFFER;
    dst[pos++] = (uint8_t)rem;
    *out_len = pos;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_decode_int(
    const uint8_t* src,
    size_t         src_len,
    uint8_t        prefix_bits,
    uint64_t*      out_val,
    size_t*        out_consumed
) {
    if (!src || !out_val || !out_consumed || prefix_bits < 1U || prefix_bits > 8U) {
        return ISURUS_HPACK_ERR_ARG;
    }
    if (src_len < 1U) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }

    uint64_t max_prefix = (prefix_bits == 8U) ? 255ULL : ((1ULL << prefix_bits) - 1ULL);
    uint64_t val = (uint64_t)(src[0] & (uint8_t)max_prefix);
    if (val < max_prefix) {
        *out_val = val;
        *out_consumed = 1U;
        return ISURUS_HPACK_OK;
    }

    size_t pos = 1U;
    unsigned int shift = 0U;
    for (;;) {
        if (pos >= src_len) {
            return ISURUS_HPACK_ERR_TRUNCATED;
        }
        uint8_t b = src[pos++];
        uint64_t chunk = (uint64_t)(b & 0x7FU);
        if (shift >= 64U) {
            return ISURUS_HPACK_ERR_OVERFLOW;
        }
        /* Guard chunk << shift against uint64_t overflow */
        if (chunk > (UINT64_MAX >> shift)) {
            return ISURUS_HPACK_ERR_OVERFLOW;
        }
        uint64_t add = chunk << shift;
        if (add > UINT64_MAX - val) {
            return ISURUS_HPACK_ERR_OVERFLOW;
        }
        val += add;
        if ((b & 0x80U) == 0U) {
            break;
        }
        shift += 7U;
    }

    *out_val = val;
    *out_consumed = pos;
    return ISURUS_HPACK_OK;
}

/* === RFC 7541 Section 5.2: String Literal Encode / Decode (Raw, H=0) === */
static inline int isurus_hpack_encode_str(
    const char* str,
    size_t      str_len,
    uint8_t*    dst,
    size_t      dst_cap,
    size_t*     out_len
) {
    if ((!str && str_len > 0U) || !dst || !out_len) {
        return ISURUS_HPACK_ERR_ARG;
    }
    size_t int_len = 0U;
    int rc = isurus_hpack_encode_int((uint64_t)str_len, 7U, 0x00U, dst, dst_cap, &int_len);
    if (rc != ISURUS_HPACK_OK) return rc;
    if (str_len > dst_cap - int_len) {
        return ISURUS_HPACK_ERR_BUFFER;
    }
    if (str_len > 0U) {
        memcpy(dst + int_len, str, str_len);
    }
    *out_len = int_len + str_len;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_decode_str(
    const uint8_t* src,
    size_t         src_len,
    char*          dst,
    size_t         dst_cap,
    size_t*        out_str_len,
    size_t*        out_consumed
) {
    if (!src || !out_str_len || !out_consumed || (!dst && dst_cap > 0U)) {
        return ISURUS_HPACK_ERR_ARG;
    }
    if (src_len < 1U) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }
    if ((src[0] & 0x80U) != 0U) {
        /* Huffman-encoded string (H=1) is not implemented in this core header. */
        return ISURUS_HPACK_ERR_HUFFMAN;
    }
    uint64_t slen = 0U;
    size_t int_consumed = 0U;
    int rc = isurus_hpack_decode_int(src, src_len, 7U, &slen, &int_consumed);
    if (rc != ISURUS_HPACK_OK) return rc;
    if (slen > (uint64_t)(src_len - int_consumed)) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }
    if (slen > (uint64_t)dst_cap) {
        return ISURUS_HPACK_ERR_BUFFER;
    }
    size_t copy_len = (size_t)slen;
    if (copy_len > 0U) {
        memcpy(dst, src + int_consumed, copy_len);
    }
    *out_str_len = copy_len;
    *out_consumed = int_consumed + copy_len;
    return ISURUS_HPACK_OK;
}

/* === RFC 7541 Section 4: Bounded Dynamic Table with FIFO Eviction === */
typedef struct {
    char*  name;
    size_t name_len;
    char*  value;
    size_t value_len;
} isurus_hpack_dyn_entry;

typedef struct {
    isurus_hpack_dyn_entry* entries;   /* entries[0] is oldest, entries[count-1] is newest */
    size_t                  count;
    size_t                  cap;
    size_t                  size;      /* sum of (name_len + value_len + 32) */
    size_t                  max_size;  /* active max dynamic table size */
    size_t                  protocol_max_size; /* SETTINGS_HEADER_TABLE_SIZE ceiling */
} isurus_hpack_table;

static inline void isurus_hpack_table_init(isurus_hpack_table* tbl, size_t max_size) {
    if (!tbl) return;
    tbl->entries = NULL;
    tbl->count = 0U;
    tbl->cap = 0U;
    tbl->size = 0U;
    tbl->max_size = max_size;
    tbl->protocol_max_size = max_size;
}

static inline void isurus_hpack_table_clear(isurus_hpack_table* tbl) {
    if (!tbl) return;
    for (size_t i = 0U; i < tbl->count; i++) {
        free(tbl->entries[i].name);
        free(tbl->entries[i].value);
    }
    tbl->count = 0U;
    tbl->size = 0U;
}

static inline void isurus_hpack_table_free(isurus_hpack_table* tbl) {
    if (!tbl) return;
    isurus_hpack_table_clear(tbl);
    free(tbl->entries);
    tbl->entries = NULL;
    tbl->cap = 0U;
    tbl->max_size = 0U;
    tbl->protocol_max_size = 0U;
}

static inline size_t isurus_hpack_entry_size(size_t name_len, size_t value_len, bool* overflow) {
    if (name_len > SIZE_MAX - value_len) {
        if (overflow) *overflow = true;
        return 0U;
    }
    size_t s = name_len + value_len;
    if (s > SIZE_MAX - ISURUS_HPACK_ENTRY_OVERHEAD) {
        if (overflow) *overflow = true;
        return 0U;
    }
    if (overflow) *overflow = false;
    return s + ISURUS_HPACK_ENTRY_OVERHEAD;
}

/* Evict oldest entries (FIFO: index 0) until tbl->size <= target_size. */
static inline void isurus_hpack_table_evict_to(isurus_hpack_table* tbl, size_t target_size) {
    if (!tbl || tbl->size <= target_size) return;
    size_t drop = 0U;
    while (drop < tbl->count && tbl->size > target_size) {
        size_t esz = tbl->entries[drop].name_len + tbl->entries[drop].value_len + ISURUS_HPACK_ENTRY_OVERHEAD;
        free(tbl->entries[drop].name);
        free(tbl->entries[drop].value);
        tbl->size -= esz;
        drop++;
    }
    if (drop > 0U) {
        size_t remain = tbl->count - drop;
        if (remain > 0U) {
            memmove(tbl->entries, tbl->entries + drop, remain * sizeof(isurus_hpack_dyn_entry));
        }
        tbl->count = remain;
    }
}

static inline int isurus_hpack_table_set_max_size(isurus_hpack_table* tbl, size_t new_max_size) {
    if (!tbl) return ISURUS_HPACK_ERR_ARG;
    if (new_max_size > tbl->protocol_max_size) {
        return ISURUS_HPACK_ERR_TABLE_SIZE;
    }
    tbl->max_size = new_max_size;
    isurus_hpack_table_evict_to(tbl, tbl->max_size);
    return ISURUS_HPACK_OK;
}

static inline void isurus_hpack_table_set_protocol_max_size(isurus_hpack_table* tbl, size_t settings_max_size) {
    if (!tbl) return;
    tbl->protocol_max_size = settings_max_size;
    if (tbl->max_size > settings_max_size) {
        tbl->max_size = settings_max_size;
        isurus_hpack_table_evict_to(tbl, tbl->max_size);
    }
}

static inline int isurus_hpack_table_add(
    isurus_hpack_table* tbl,
    const char*         name,
    size_t              name_len,
    const char*         value,
    size_t              value_len
) {
    if (!tbl || (!name && name_len > 0U) || (!value && value_len > 0U)) {
        return ISURUS_HPACK_ERR_ARG;
    }
    bool ovf = false;
    size_t esz = isurus_hpack_entry_size(name_len, value_len, &ovf);
    if (ovf) {
        return ISURUS_HPACK_ERR_OVERFLOW;
    }
    /* RFC 7541 Section 4.4: entry larger than max_size empties table, no error. */
    if (esz > tbl->max_size) {
        isurus_hpack_table_clear(tbl);
        return ISURUS_HPACK_OK;
    }
    isurus_hpack_table_evict_to(tbl, tbl->max_size - esz);

    if (tbl->count == tbl->cap) {
        size_t new_cap = tbl->cap == 0U ? 16U : tbl->cap * 2U;
        if (new_cap < tbl->cap || new_cap > SIZE_MAX / sizeof(isurus_hpack_dyn_entry)) {
            return ISURUS_HPACK_ERR_OVERFLOW;
        }
        isurus_hpack_dyn_entry* next = (isurus_hpack_dyn_entry*)realloc(
            tbl->entries, new_cap * sizeof(isurus_hpack_dyn_entry));
        if (!next) return ISURUS_HPACK_ERR_OOM;
        tbl->entries = next;
        tbl->cap = new_cap;
    }

    char* name_copy = (char*)malloc(name_len + 1U);
    if (!name_copy) return ISURUS_HPACK_ERR_OOM;
    if (name_len > 0U) memcpy(name_copy, name, name_len);
    name_copy[name_len] = '\0';

    char* val_copy = (char*)malloc(value_len + 1U);
    if (!val_copy) {
        free(name_copy);
        return ISURUS_HPACK_ERR_OOM;
    }
    if (value_len > 0U) memcpy(val_copy, value, value_len);
    val_copy[value_len] = '\0';

    tbl->entries[tbl->count].name = name_copy;
    tbl->entries[tbl->count].name_len = name_len;
    tbl->entries[tbl->count].value = val_copy;
    tbl->entries[tbl->count].value_len = value_len;
    tbl->count++;
    tbl->size += esz;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_lookup(
    const isurus_hpack_table* tbl,
    uint64_t                  index,
    const char**              out_name,
    size_t*                   out_name_len,
    const char**              out_value,
    size_t*                   out_value_len
) {
    if (!out_name || !out_name_len || !out_value || !out_value_len || index == 0U) {
        return ISURUS_HPACK_ERR_INVALID_IDX;
    }
    if (index <= ISURUS_HPACK_STATIC_COUNT) {
        const isurus_hpack_static_entry* e = &ISURUS_HPACK_STATIC_TABLE[index - 1U];
        *out_name = e->name;
        *out_name_len = e->name_len;
        *out_value = e->value;
        *out_value_len = e->value_len;
        return ISURUS_HPACK_OK;
    }
    if (!tbl) return ISURUS_HPACK_ERR_INVALID_IDX;
    uint64_t dyn_off = index - (uint64_t)ISURUS_HPACK_STATIC_COUNT - 1ULL;
    if (dyn_off >= (uint64_t)tbl->count) {
        return ISURUS_HPACK_ERR_INVALID_IDX;
    }
    /* Index 62 (dyn_off == 0) is the most recently inserted entry: entries[count - 1]. */
    const isurus_hpack_dyn_entry* e = &tbl->entries[tbl->count - 1U - (size_t)dyn_off];
    *out_name = e->name;
    *out_name_len = e->name_len;
    *out_value = e->value;
    *out_value_len = e->value_len;
    return ISURUS_HPACK_OK;
}

static inline bool isurus_hpack_find(
    const isurus_hpack_table* tbl,
    const char*               name,
    size_t                    name_len,
    const char*               value,
    size_t                    value_len,
    uint64_t*                 out_index,
    bool*                     out_exact
) {
    uint64_t name_match = 0U;
    for (size_t i = 0U; i < ISURUS_HPACK_STATIC_COUNT; i++) {
        const isurus_hpack_static_entry* e = &ISURUS_HPACK_STATIC_TABLE[i];
        if (e->name_len == name_len && (name_len == 0U || memcmp(e->name, name, name_len) == 0)) {
            if (e->value_len == value_len && (value_len == 0U || memcmp(e->value, value, value_len) == 0)) {
                if (out_index) *out_index = (uint64_t)(i + 1U);
                if (out_exact) *out_exact = true;
                return true;
            }
            if (name_match == 0U) name_match = (uint64_t)(i + 1U);
        }
    }
    if (tbl) {
        for (size_t d = 0U; d < tbl->count; d++) {
            const isurus_hpack_dyn_entry* e = &tbl->entries[tbl->count - 1U - d];
            if (e->name_len == name_len && (name_len == 0U || memcmp(e->name, name, name_len) == 0)) {
                uint64_t idx = (uint64_t)ISURUS_HPACK_STATIC_COUNT + 1ULL + (uint64_t)d;
                if (e->value_len == value_len && (value_len == 0U || memcmp(e->value, value, value_len) == 0)) {
                    if (out_index) *out_index = idx;
                    if (out_exact) *out_exact = true;
                    return true;
                }
                if (name_match == 0U) name_match = idx;
            }
        }
    }
    if (name_match != 0U) {
        if (out_index) *out_index = name_match;
        if (out_exact) *out_exact = false;
        return true;
    }
    if (out_index) *out_index = 0U;
    if (out_exact) *out_exact = false;
    return false;
}

/* === RFC 7541 Section 6: Header Field Encoding === */
static inline int isurus_hpack_encode_indexed(
    uint64_t index,
    uint8_t* dst,
    size_t   dst_cap,
    size_t*  out_len
) {
    if (index == 0U) return ISURUS_HPACK_ERR_INVALID_IDX;
    return isurus_hpack_encode_int(index, 7U, 0x80U, dst, dst_cap, out_len);
}

static inline int isurus_hpack_encode_table_size_update(
    size_t   max_size,
    uint8_t* dst,
    size_t   dst_cap,
    size_t*  out_len
) {
    return isurus_hpack_encode_int((uint64_t)max_size, 5U, 0x20U, dst, dst_cap, out_len);
}

static inline int isurus_hpack_encode_literal_raw(
    uint8_t     prefix_bits,
    uint8_t     prefix_mask,
    uint64_t    name_idx,
    const char* name,
    size_t      name_len,
    const char* value,
    size_t      value_len,
    uint8_t*    dst,
    size_t      dst_cap,
    size_t*     out_len
) {
    if (!dst || !out_len) return ISURUS_HPACK_ERR_ARG;
    size_t pos = 0U;
    size_t n = 0U;
    int rc = isurus_hpack_encode_int(name_idx, prefix_bits, prefix_mask, dst, dst_cap, &n);
    if (rc != ISURUS_HPACK_OK) return rc;
    pos += n;
    if (name_idx == 0U) {
        rc = isurus_hpack_encode_str(name, name_len, dst + pos, dst_cap - pos, &n);
        if (rc != ISURUS_HPACK_OK) return rc;
        pos += n;
    }
    rc = isurus_hpack_encode_str(value, value_len, dst + pos, dst_cap - pos, &n);
    if (rc != ISURUS_HPACK_OK) return rc;
    pos += n;
    *out_len = pos;
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_encode_literal_indexed_by_name(
    isurus_hpack_table* tbl,
    uint64_t            name_idx,
    const char*         name,
    size_t              name_len,
    const char*         value,
    size_t              value_len,
    uint8_t*            dst,
    size_t              dst_cap,
    size_t*             out_len
) {
    const char* resolved_name = name;
    size_t resolved_name_len = name_len;
    if (name_idx != 0U) {
        const char* dummy_v = NULL;
        size_t dummy_vl = 0U;
        int lrc = isurus_hpack_lookup(tbl, name_idx, &resolved_name, &resolved_name_len, &dummy_v, &dummy_vl);
        if (lrc != ISURUS_HPACK_OK) return lrc;
    }
    int rc = isurus_hpack_encode_literal_raw(
        6U, 0x40U, name_idx, name, name_len, value, value_len, dst, dst_cap, out_len);
    if (rc != ISURUS_HPACK_OK) return rc;
    if (tbl) {
        rc = isurus_hpack_table_add(tbl, resolved_name, resolved_name_len, value, value_len);
        if (rc != ISURUS_HPACK_OK) return rc;
    }
    return ISURUS_HPACK_OK;
}

static inline int isurus_hpack_encode_literal_indexed(
    isurus_hpack_table* tbl,
    const char*         name,
    size_t              name_len,
    const char*         value,
    size_t              value_len,
    uint8_t*            dst,
    size_t              dst_cap,
    size_t*             out_len
) {
    uint64_t idx = 0U;
    bool exact = false;
    isurus_hpack_find(tbl, name, name_len, value, value_len, &idx, &exact);
    if (exact) {
        return isurus_hpack_encode_indexed(idx, dst, dst_cap, out_len);
    }
    return isurus_hpack_encode_literal_indexed_by_name(
        tbl, idx, name, name_len, value, value_len, dst, dst_cap, out_len);
}

static inline int isurus_hpack_encode_literal_without_indexing(
    const isurus_hpack_table* tbl,
    const char*               name,
    size_t                    name_len,
    const char*               value,
    size_t                    value_len,
    uint8_t*                  dst,
    size_t                    dst_cap,
    size_t*                   out_len
) {
    uint64_t idx = 0U;
    bool exact = false;
    isurus_hpack_find(tbl, name, name_len, value, value_len, &idx, &exact);
    return isurus_hpack_encode_literal_raw(
        4U, 0x00U, idx, name, name_len, value, value_len, dst, dst_cap, out_len);
}

static inline int isurus_hpack_encode_literal_never_indexed(
    const isurus_hpack_table* tbl,
    const char*               name,
    size_t                    name_len,
    const char*               value,
    size_t                    value_len,
    uint8_t*                  dst,
    size_t                    dst_cap,
    size_t*                   out_len
) {
    uint64_t idx = 0U;
    bool exact = false;
    isurus_hpack_find(tbl, name, name_len, value, value_len, &idx, &exact);
    return isurus_hpack_encode_literal_raw(
        4U, 0x10U, idx, name, name_len, value, value_len, dst, dst_cap, out_len);
}

/* === RFC 7541 Section 6: Header Field Decoding === */
typedef struct {
    size_t name_len;
    size_t value_len;
    bool   never_indexed;
    bool   is_table_size_update;
    size_t new_table_size;
} isurus_hpack_decoded;

static inline int isurus_hpack_decode_one(
    isurus_hpack_table*  tbl,
    const uint8_t*       src,
    size_t               src_len,
    char*                name_buf,
    size_t               name_cap,
    char*                val_buf,
    size_t               val_cap,
    isurus_hpack_decoded* out,
    size_t*              out_consumed
) {
    if (!src || !out || !out_consumed || src_len < 1U) {
        return ISURUS_HPACK_ERR_TRUNCATED;
    }
    memset(out, 0, sizeof(*out));
    uint8_t b0 = src[0];

    /* 6.1 Indexed Header Field: 1xxxxxxx */
    if ((b0 & 0x80U) != 0U) {
        uint64_t idx = 0U;
        size_t consumed = 0U;
        int rc = isurus_hpack_decode_int(src, src_len, 7U, &idx, &consumed);
        if (rc != ISURUS_HPACK_OK) return rc;
        const char* nm = NULL;
        const char* vl = NULL;
        size_t nl = 0U, vlen = 0U;
        rc = isurus_hpack_lookup(tbl, idx, &nm, &nl, &vl, &vlen);
        if (rc != ISURUS_HPACK_OK) return rc;
        if (nl > name_cap || vlen > val_cap) return ISURUS_HPACK_ERR_BUFFER;
        if (nl > 0U) memcpy(name_buf, nm, nl);
        if (vlen > 0U) memcpy(val_buf, vl, vlen);
        out->name_len = nl;
        out->value_len = vlen;
        *out_consumed = consumed;
        return ISURUS_HPACK_OK;
    }

    /* 6.3 Dynamic Table Size Update: 001xxxxx */
    if ((b0 & 0xE0U) == 0x20U) {
        uint64_t new_sz = 0U;
        size_t consumed = 0U;
        int rc = isurus_hpack_decode_int(src, src_len, 5U, &new_sz, &consumed);
        if (rc != ISURUS_HPACK_OK) return rc;
        if (new_sz > (uint64_t)SIZE_MAX) return ISURUS_HPACK_ERR_OVERFLOW;
        if (tbl) {
            rc = isurus_hpack_table_set_max_size(tbl, (size_t)new_sz);
            if (rc != ISURUS_HPACK_OK) return rc;
        }
        out->is_table_size_update = true;
        out->new_table_size = (size_t)new_sz;
        *out_consumed = consumed;
        return ISURUS_HPACK_OK;
    }

    /* 6.2.1 Incremental Indexing (01xxxxxx), 6.2.2 Without (0000xxxx), 6.2.3 Never (0001xxxx) */
    bool add_to_table = false;
    uint8_t prefix_bits = 4U;
    if ((b0 & 0xC0U) == 0x40U) {
        add_to_table = true;
        prefix_bits = 6U;
    } else if ((b0 & 0xF0U) == 0x10U) {
        out->never_indexed = true;
        prefix_bits = 4U;
    } else {
        prefix_bits = 4U;
    }

    uint64_t name_idx = 0U;
    size_t pos = 0U;
    size_t n = 0U;
    int rc = isurus_hpack_decode_int(src, src_len, prefix_bits, &name_idx, &n);
    if (rc != ISURUS_HPACK_OK) return rc;
    pos += n;

    size_t nl = 0U;
    if (name_idx != 0U) {
        const char* nm = NULL;
        const char* dummy_v = NULL;
        size_t dummy_vl = 0U;
        rc = isurus_hpack_lookup(tbl, name_idx, &nm, &nl, &dummy_v, &dummy_vl);
        if (rc != ISURUS_HPACK_OK) return rc;
        if (nl > name_cap) return ISURUS_HPACK_ERR_BUFFER;
        if (nl > 0U) memcpy(name_buf, nm, nl);
    } else {
        rc = isurus_hpack_decode_str(src + pos, src_len - pos, name_buf, name_cap, &nl, &n);
        if (rc != ISURUS_HPACK_OK) return rc;
        pos += n;
    }

    size_t vlen = 0U;
    rc = isurus_hpack_decode_str(src + pos, src_len - pos, val_buf, val_cap, &vlen, &n);
    if (rc != ISURUS_HPACK_OK) return rc;
    pos += n;

    if (add_to_table && tbl) {
        rc = isurus_hpack_table_add(tbl, name_buf, nl, val_buf, vlen);
        if (rc != ISURUS_HPACK_OK) return rc;
    }

    out->name_len = nl;
    out->value_len = vlen;
    *out_consumed = pos;
    return ISURUS_HPACK_OK;
}

/* === RFC 9113 Section 5.1: Stream State Machine === */
typedef enum {
    ISURUS_H2_STATE_IDLE               = 0,
    ISURUS_H2_STATE_OPEN               = 1,
    ISURUS_H2_STATE_HALF_CLOSED_LOCAL  = 2,
    ISURUS_H2_STATE_HALF_CLOSED_REMOTE = 3,
    ISURUS_H2_STATE_CLOSED             = 4
} isurus_h2_stream_state;

typedef enum {
    ISURUS_H2_EV_SEND_HEADERS    = 0,
    ISURUS_H2_EV_RECV_HEADERS    = 1,
    ISURUS_H2_EV_SEND_DATA       = 2,
    ISURUS_H2_EV_RECV_DATA       = 3,
    ISURUS_H2_EV_SEND_RST_STREAM = 4,
    ISURUS_H2_EV_RECV_RST_STREAM = 5
} isurus_h2_stream_event;

typedef struct {
    uint32_t               id;
    isurus_h2_stream_state state;
    int64_t                send_window;
    int64_t                recv_window;
    isurus_h2_error        rst_error;
} isurus_h2_stream;

typedef struct {
    int64_t         send_window;
    int64_t         recv_window;
    uint32_t        initial_window_size;
    uint32_t        last_stream_id;
    bool            goaway_sent;
    isurus_h2_error goaway_error;
} isurus_h2_conn;

static inline void isurus_h2_conn_init(isurus_h2_conn* conn) {
    if (!conn) return;
    conn->send_window = (int64_t)ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE;
    conn->recv_window = (int64_t)ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE;
    conn->initial_window_size = (uint32_t)ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE;
    conn->last_stream_id = 0U;
    conn->goaway_sent = false;
    conn->goaway_error = ISURUS_H2_NO_ERROR;
}

static inline void isurus_h2_stream_init(
    isurus_h2_stream*     st,
    uint32_t              stream_id,
    const isurus_h2_conn* conn
) {
    if (!st) return;
    int64_t init_w = conn ? (int64_t)conn->initial_window_size : (int64_t)ISURUS_H2_DEFAULT_INITIAL_WINDOW_SIZE;
    st->id = stream_id;
    st->state = ISURUS_H2_STATE_IDLE;
    st->send_window = init_w;
    st->recv_window = init_w;
    st->rst_error = ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_stream_transition(
    isurus_h2_stream*      st,
    isurus_h2_stream_event ev,
    bool                   end_stream
) {
    if (!st || st->id == 0U) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }

    switch (st->state) {
    case ISURUS_H2_STATE_IDLE:
        switch (ev) {
        case ISURUS_H2_EV_SEND_HEADERS:
            st->state = end_stream ? ISURUS_H2_STATE_HALF_CLOSED_LOCAL : ISURUS_H2_STATE_OPEN;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_RECV_HEADERS:
            st->state = end_stream ? ISURUS_H2_STATE_HALF_CLOSED_REMOTE : ISURUS_H2_STATE_OPEN;
            return ISURUS_H2_NO_ERROR;
        default:
            /* DATA or RST_STREAM on an idle stream is PROTOCOL_ERROR (RFC 9113 §5.1). */
            return ISURUS_H2_PROTOCOL_ERROR;
        }

    case ISURUS_H2_STATE_OPEN:
        switch (ev) {
        case ISURUS_H2_EV_SEND_HEADERS:
        case ISURUS_H2_EV_SEND_DATA:
            if (end_stream) st->state = ISURUS_H2_STATE_HALF_CLOSED_LOCAL;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_RECV_HEADERS:
        case ISURUS_H2_EV_RECV_DATA:
            if (end_stream) st->state = ISURUS_H2_STATE_HALF_CLOSED_REMOTE;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_SEND_RST_STREAM:
        case ISURUS_H2_EV_RECV_RST_STREAM:
            st->state = ISURUS_H2_STATE_CLOSED;
            return ISURUS_H2_NO_ERROR;
        }
        return ISURUS_H2_PROTOCOL_ERROR;

    case ISURUS_H2_STATE_HALF_CLOSED_LOCAL:
        switch (ev) {
        case ISURUS_H2_EV_RECV_HEADERS:
        case ISURUS_H2_EV_RECV_DATA:
            if (end_stream) st->state = ISURUS_H2_STATE_CLOSED;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_SEND_RST_STREAM:
        case ISURUS_H2_EV_RECV_RST_STREAM:
            st->state = ISURUS_H2_STATE_CLOSED;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_SEND_HEADERS:
        case ISURUS_H2_EV_SEND_DATA:
            return ISURUS_H2_STREAM_CLOSED;
        }
        return ISURUS_H2_PROTOCOL_ERROR;

    case ISURUS_H2_STATE_HALF_CLOSED_REMOTE:
        switch (ev) {
        case ISURUS_H2_EV_SEND_HEADERS:
        case ISURUS_H2_EV_SEND_DATA:
            if (end_stream) st->state = ISURUS_H2_STATE_CLOSED;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_SEND_RST_STREAM:
        case ISURUS_H2_EV_RECV_RST_STREAM:
            st->state = ISURUS_H2_STATE_CLOSED;
            return ISURUS_H2_NO_ERROR;
        case ISURUS_H2_EV_RECV_HEADERS:
        case ISURUS_H2_EV_RECV_DATA:
            return ISURUS_H2_STREAM_CLOSED;
        }
        return ISURUS_H2_PROTOCOL_ERROR;

    case ISURUS_H2_STATE_CLOSED:
        if (ev == ISURUS_H2_EV_RECV_RST_STREAM || ev == ISURUS_H2_EV_SEND_RST_STREAM) {
            return ISURUS_H2_NO_ERROR;
        }
        return ISURUS_H2_STREAM_CLOSED;
    }

    return ISURUS_H2_PROTOCOL_ERROR;
}

/* === RFC 9113 Section 5.2 & 6.9: Flow-Control Window Accounting === */
static inline isurus_h2_error isurus_h2_flow_consume_send(
    isurus_h2_conn*   conn,
    isurus_h2_stream* st,
    uint32_t          bytes
) {
    if (!conn || !st) return ISURUS_H2_PROTOCOL_ERROR;
    int64_t b = (int64_t)bytes;
    if (conn->send_window < b || st->send_window < b) {
        return ISURUS_H2_FLOW_CONTROL_ERROR;
    }
    conn->send_window -= b;
    st->send_window -= b;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_flow_consume_recv(
    isurus_h2_conn*   conn,
    isurus_h2_stream* st,
    uint32_t          bytes
) {
    if (!conn || !st) return ISURUS_H2_PROTOCOL_ERROR;
    int64_t b = (int64_t)bytes;
    if (conn->recv_window < b || st->recv_window < b) {
        return ISURUS_H2_FLOW_CONTROL_ERROR;
    }
    conn->recv_window -= b;
    st->recv_window -= b;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_flow_window_update_send(
    isurus_h2_conn*   conn,
    isurus_h2_stream* st_or_null,
    uint32_t          increment
) {
    if (!conn) return ISURUS_H2_PROTOCOL_ERROR;
    if (increment == 0U || increment > (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    int64_t inc = (int64_t)increment;
    if (st_or_null) {
        if (st_or_null->send_window + inc > (int64_t)ISURUS_H2_MAX_WINDOW_SIZE) {
            return ISURUS_H2_FLOW_CONTROL_ERROR;
        }
        st_or_null->send_window += inc;
    } else {
        if (conn->send_window + inc > (int64_t)ISURUS_H2_MAX_WINDOW_SIZE) {
            return ISURUS_H2_FLOW_CONTROL_ERROR;
        }
        conn->send_window += inc;
    }
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_flow_window_update_recv(
    isurus_h2_conn*   conn,
    isurus_h2_stream* st_or_null,
    uint32_t          increment
) {
    if (!conn) return ISURUS_H2_PROTOCOL_ERROR;
    if (increment == 0U || increment > (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    int64_t inc = (int64_t)increment;
    if (st_or_null) {
        if (st_or_null->recv_window + inc > (int64_t)ISURUS_H2_MAX_WINDOW_SIZE) {
            return ISURUS_H2_FLOW_CONTROL_ERROR;
        }
        st_or_null->recv_window += inc;
    } else {
        if (conn->recv_window + inc > (int64_t)ISURUS_H2_MAX_WINDOW_SIZE) {
            return ISURUS_H2_FLOW_CONTROL_ERROR;
        }
        conn->recv_window += inc;
    }
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_flow_apply_initial_window_size(
    isurus_h2_stream* st,
    uint32_t          old_initial,
    uint32_t          new_initial
) {
    if (!st) return ISURUS_H2_PROTOCOL_ERROR;
    if (new_initial > (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) {
        return ISURUS_H2_FLOW_CONTROL_ERROR;
    }
    int64_t delta = (int64_t)new_initial - (int64_t)old_initial;
    int64_t next = st->send_window + delta;
    if (next > (int64_t)ISURUS_H2_MAX_WINDOW_SIZE) {
        return ISURUS_H2_FLOW_CONTROL_ERROR;
    }
    st->send_window = next;
    return ISURUS_H2_NO_ERROR;
}

/* === RFC 9113 Control Frame Encoders / Decoders === */
static inline void isurus_h2_write_u32be(uint8_t* dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static inline uint32_t isurus_h2_read_u32be(const uint8_t* src) {
    return ((uint32_t)src[0] << 24)
         | ((uint32_t)src[1] << 16)
         | ((uint32_t)src[2] << 8)
         | (uint32_t)src[3];
}

static inline void isurus_h2_write_frame_hdr(
    uint8_t* dst,
    uint32_t length,
    uint8_t  type,
    uint8_t  flags,
    uint32_t stream_id
) {
    uint32_t sid = stream_id & 0x7FFFFFFFU;
    dst[0] = (uint8_t)((length >> 16) & 0xFFU);
    dst[1] = (uint8_t)((length >> 8) & 0xFFU);
    dst[2] = (uint8_t)(length & 0xFFU);
    dst[3] = type;
    dst[4] = flags;
    dst[5] = (uint8_t)((sid >> 24) & 0x7FU);
    dst[6] = (uint8_t)((sid >> 16) & 0xFFU);
    dst[7] = (uint8_t)((sid >> 8) & 0xFFU);
    dst[8] = (uint8_t)(sid & 0xFFU);
}

static inline isurus_h2_error isurus_h2_encode_rst_stream(
    uint32_t        stream_id,
    isurus_h2_error err,
    uint8_t*        dst,
    size_t          dst_cap,
    size_t*         out_len
) {
    if (!dst || !out_len || stream_id == 0U) return ISURUS_H2_PROTOCOL_ERROR;
    if (dst_cap < ISURUS_H2_FRAME_HDR_LEN + 4U) return ISURUS_H2_FRAME_SIZE_ERROR;
    isurus_h2_write_frame_hdr(dst, 4U, ISURUS_H2_FRAME_RST_STREAM, 0U, stream_id);
    isurus_h2_write_u32be(dst + ISURUS_H2_FRAME_HDR_LEN, (uint32_t)err);
    *out_len = ISURUS_H2_FRAME_HDR_LEN + 4U;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_encode_goaway(
    uint32_t        last_stream_id,
    isurus_h2_error err,
    const uint8_t*  debug_data,
    size_t          debug_len,
    uint8_t*        dst,
    size_t          dst_cap,
    size_t*         out_len
) {
    if (!dst || !out_len || (!debug_data && debug_len > 0U)) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    if (debug_len > ISURUS_H2_MAX_FRAME_SIZE_LIMIT - 8U) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    size_t payload_len = 8U + debug_len;
    if (dst_cap < ISURUS_H2_FRAME_HDR_LEN + payload_len) {
        return ISURUS_H2_FRAME_SIZE_ERROR;
    }
    isurus_h2_write_frame_hdr(dst, (uint32_t)payload_len, ISURUS_H2_FRAME_GOAWAY, 0U, 0U);
    isurus_h2_write_u32be(dst + ISURUS_H2_FRAME_HDR_LEN, last_stream_id & 0x7FFFFFFFU);
    isurus_h2_write_u32be(dst + ISURUS_H2_FRAME_HDR_LEN + 4U, (uint32_t)err);
    if (debug_len > 0U) {
        memcpy(dst + ISURUS_H2_FRAME_HDR_LEN + 8U, debug_data, debug_len);
    }
    *out_len = ISURUS_H2_FRAME_HDR_LEN + payload_len;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_encode_window_update(
    uint32_t stream_id,
    uint32_t increment,
    uint8_t* dst,
    size_t   dst_cap,
    size_t*  out_len
) {
    if (!dst || !out_len) return ISURUS_H2_PROTOCOL_ERROR;
    if (increment == 0U || increment > (uint32_t)ISURUS_H2_MAX_WINDOW_SIZE) {
        return ISURUS_H2_PROTOCOL_ERROR;
    }
    if (dst_cap < ISURUS_H2_FRAME_HDR_LEN + 4U) return ISURUS_H2_FRAME_SIZE_ERROR;
    isurus_h2_write_frame_hdr(dst, 4U, ISURUS_H2_FRAME_WINDOW_UPDATE, 0U, stream_id);
    isurus_h2_write_u32be(dst + ISURUS_H2_FRAME_HDR_LEN, increment & 0x7FFFFFFFU);
    *out_len = ISURUS_H2_FRAME_HDR_LEN + 4U;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_parse_window_update(
    const uint8_t* payload,
    size_t         payload_len,
    uint32_t*      out_increment
) {
    if (!payload || !out_increment) return ISURUS_H2_PROTOCOL_ERROR;
    if (payload_len != 4U) return ISURUS_H2_FRAME_SIZE_ERROR;
    uint32_t inc = isurus_h2_read_u32be(payload) & 0x7FFFFFFFU;
    if (inc == 0U) return ISURUS_H2_PROTOCOL_ERROR;
    *out_increment = inc;
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_parse_rst_stream(
    const uint8_t*   payload,
    size_t           payload_len,
    isurus_h2_error* out_err
) {
    if (!payload || !out_err) return ISURUS_H2_PROTOCOL_ERROR;
    if (payload_len != 4U) return ISURUS_H2_FRAME_SIZE_ERROR;
    *out_err = (isurus_h2_error)isurus_h2_read_u32be(payload);
    return ISURUS_H2_NO_ERROR;
}

static inline isurus_h2_error isurus_h2_parse_goaway(
    const uint8_t*   payload,
    size_t           payload_len,
    uint32_t*        out_last_stream_id,
    isurus_h2_error* out_err
) {
    if (!payload || !out_last_stream_id || !out_err) return ISURUS_H2_PROTOCOL_ERROR;
    if (payload_len < 8U) return ISURUS_H2_FRAME_SIZE_ERROR;
    *out_last_stream_id = isurus_h2_read_u32be(payload) & 0x7FFFFFFFU;
    *out_err = (isurus_h2_error)isurus_h2_read_u32be(payload + 4U);
    return ISURUS_H2_NO_ERROR;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_H2_PROTO_H */
