#ifndef ISURUS_MYSQL_WIRE_H
#define ISURUS_MYSQL_WIRE_H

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

/* --- Protocol constants --- */
#define ISURUS_MYSQL_PROTOCOL_V10           10u
#define ISURUS_MYSQL_HEADER_SIZE            4u
#define ISURUS_MYSQL_MAX_PACKET_PAYLOAD     0x00FFFFFFu /* 16 MiB - 1 */
#define ISURUS_MYSQL_DEFAULT_MAX_PACKET     ISURUS_MYSQL_MAX_PACKET_PAYLOAD

/* Common character set / collation IDs */
#define ISURUS_MYSQL_CHARSET_UTF8MB3        33u
#define ISURUS_MYSQL_CHARSET_UTF8MB4        45u  /* utf8mb4_general_ci */
#define ISURUS_MYSQL_CHARSET_UTF8MB4_0900   255u /* utf8mb4_0900_ai_ci */

/* Client/Server capability flags (MySQL Protocol v10) */
#define ISURUS_MYSQL_CLIENT_LONG_PASSWORD                  0x00000001u
#define ISURUS_MYSQL_CLIENT_FOUND_ROWS                     0x00000002u
#define ISURUS_MYSQL_CLIENT_LONG_FLAG                      0x00000004u
#define ISURUS_MYSQL_CLIENT_CONNECT_WITH_DB                0x00000008u
#define ISURUS_MYSQL_CLIENT_NO_SCHEMA                      0x00000010u
#define ISURUS_MYSQL_CLIENT_COMPRESS                       0x00000020u
#define ISURUS_MYSQL_CLIENT_ODBC                           0x00000040u
#define ISURUS_MYSQL_CLIENT_LOCAL_FILES                    0x00000080u
#define ISURUS_MYSQL_CLIENT_IGNORE_SPACE                   0x00000100u
#define ISURUS_MYSQL_CLIENT_PROTOCOL_41                    0x00000200u
#define ISURUS_MYSQL_CLIENT_INTERACTIVE                    0x00000400u
#define ISURUS_MYSQL_CLIENT_SSL                            0x00000800u
#define ISURUS_MYSQL_CLIENT_IGNORE_SIGPIPE                 0x00001000u
#define ISURUS_MYSQL_CLIENT_TRANSACTIONS                   0x00002000u
#define ISURUS_MYSQL_CLIENT_SECURE_CONNECTION              0x00008000u
#define ISURUS_MYSQL_CLIENT_MULTI_STATEMENTS               0x00010000u
#define ISURUS_MYSQL_CLIENT_MULTI_RESULTS                  0x00020000u
#define ISURUS_MYSQL_CLIENT_PS_MULTI_RESULTS               0x00040000u
#define ISURUS_MYSQL_CLIENT_PLUGIN_AUTH                    0x00080000u
#define ISURUS_MYSQL_CLIENT_CONNECT_ATTRS                  0x00100000u
#define ISURUS_MYSQL_CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA 0x00200000u
#define ISURUS_MYSQL_CLIENT_SESSION_TRACK                  0x00800000u
#define ISURUS_MYSQL_CLIENT_DEPRECATE_EOF                  0x01000000u

/* Command bytes */
#define ISURUS_MYSQL_COM_QUIT               0x01u
#define ISURUS_MYSQL_COM_QUERY              0x03u
#define ISURUS_MYSQL_COM_PING               0x0Eu
#define ISURUS_MYSQL_COM_STMT_PREPARE       0x16u
#define ISURUS_MYSQL_COM_STMT_CLOSE         0x19u

/* Response / lenenc header markers */
#define ISURUS_MYSQL_HDR_OK                 0x00u
#define ISURUS_MYSQL_HDR_NULL               0xFBu
#define ISURUS_MYSQL_HDR_EOF                0xFEu
#define ISURUS_MYSQL_HDR_ERR                0xFFu

/* --- Status codes --- */
typedef enum {
    ISURUS_MYSQL_OK              = 0,
    ISURUS_MYSQL_NEED_MORE       = 1,
    ISURUS_MYSQL_ERR_INVALID_ARG = -1,
    ISURUS_MYSQL_ERR_BUF_SMALL   = -2,
    ISURUS_MYSQL_ERR_OVERFLOW    = -3,
    ISURUS_MYSQL_ERR_INVALID_LEN = -4,
    ISURUS_MYSQL_ERR_MALFORMED   = -5,
    ISURUS_MYSQL_ERR_WRONG_TYPE  = -6
} isurus_mysql_status_t;

/* --- Common slice & structured message types --- */
typedef struct {
    const uint8_t* data;
    size_t         len;
    bool           is_null;
} isurus_mysql_bytes_t;

typedef struct {
    uint32_t       payload_len; /* 3-byte little-endian payload length */
    uint8_t        seq_id;      /* 1-byte sequence ID */
    const uint8_t* payload;     /* Points to payload bytes after 4-byte header */
    size_t         total_len;   /* Equals 4 + payload_len */
} isurus_mysql_frame_t;

typedef struct {
    uint8_t        protocol_version;
    const char*    server_version;
    size_t         server_version_len;
    uint32_t       connection_id;
    uint8_t        scramble[20];
    size_t         scramble_len;
    const uint8_t* auth_data_part2;
    size_t         auth_data_part2_len;
    uint32_t       capability_flags;
    uint8_t        charset;
    uint16_t       status_flags;
    uint8_t        auth_plugin_data_len;
    const char*    auth_plugin_name;
    size_t         auth_plugin_name_len;
} isurus_mysql_handshake_v10_t;

typedef struct {
    uint32_t       client_flags;
    uint32_t       max_packet_size;
    uint8_t        charset;
    const char*    username;
    const uint8_t* auth_response;
    size_t         auth_response_len;
    const char*    database;         /* Optional (NULL or "" to omit) */
    const char*    auth_plugin_name; /* Optional (NULL or "" to omit) */
} isurus_mysql_handshake_resp41_t;

typedef struct {
    uint8_t        header;
    uint64_t       affected_rows;
    uint64_t       last_insert_id;
    uint16_t       status_flags;
    uint16_t       warnings;
    const uint8_t* info;
    size_t         info_len;
} isurus_mysql_ok_t;

typedef struct {
    uint16_t    error_code;
    bool        has_sql_state;
    char        sql_state[6];
    const char* error_message;
    size_t      error_message_len;
} isurus_mysql_err_t;

typedef struct {
    uint16_t warnings;
    uint16_t status_flags;
} isurus_mysql_eof_t;

typedef struct {
    isurus_mysql_bytes_t catalog;
    isurus_mysql_bytes_t schema;
    isurus_mysql_bytes_t table;
    isurus_mysql_bytes_t org_table;
    isurus_mysql_bytes_t name;
    isurus_mysql_bytes_t org_name;
    uint16_t             charset;
    uint32_t             column_length;
    uint8_t              column_type;
    uint16_t             flags;
    uint8_t              decimals;
} isurus_mysql_col_def41_t;

typedef struct {
    const uint8_t* cur;
    size_t         rem;
    size_t         col_count;
    size_t         index;
} isurus_mysql_row_iter_t;

/* --- Internal little-endian helpers --- */
static inline uint16_t isurus_mysql_read_u16_le(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t isurus_mysql_read_u24_le(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16);
}

static inline uint32_t isurus_mysql_read_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t isurus_mysql_read_u64_le(const uint8_t* p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static inline void isurus_mysql_write_u16_le(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void isurus_mysql_write_u24_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
}

static inline void isurus_mysql_write_u32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void isurus_mysql_write_u64_le(uint8_t* p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/* --- Bounds-checked buffer writer --- */
typedef struct {
    uint8_t* buf;
    size_t   cap;
    size_t   pos;
} isurus_mysql_writer_t;

static inline isurus_mysql_status_t isurus_mysql_w_bytes(isurus_mysql_writer_t* w, const void* src, size_t n) {
    if (n > w->cap - w->pos) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    if (n > 0u) {
        memcpy(w->buf + w->pos, src, n);
        w->pos += n;
    }
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_zeros(isurus_mysql_writer_t* w, size_t n) {
    if (n > w->cap - w->pos) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    if (n > 0u) {
        memset(w->buf + w->pos, 0, n);
        w->pos += n;
    }
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_u8(isurus_mysql_writer_t* w, uint8_t b) {
    if (w->cap - w->pos < 1u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    w->buf[w->pos++] = b;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_u16_le(isurus_mysql_writer_t* w, uint16_t v) {
    if (w->cap - w->pos < 2u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u16_le(w->buf + w->pos, v);
    w->pos += 2u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_u24_le(isurus_mysql_writer_t* w, uint32_t v) {
    if (v > ISURUS_MYSQL_MAX_PACKET_PAYLOAD) {
        return ISURUS_MYSQL_ERR_OVERFLOW;
    }
    if (w->cap - w->pos < 3u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u24_le(w->buf + w->pos, v);
    w->pos += 3u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_u32_le(isurus_mysql_writer_t* w, uint32_t v) {
    if (w->cap - w->pos < 4u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u32_le(w->buf + w->pos, v);
    w->pos += 4u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_u64_le(isurus_mysql_writer_t* w, uint64_t v) {
    if (w->cap - w->pos < 8u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u64_le(w->buf + w->pos, v);
    w->pos += 8u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_w_cstr(isurus_mysql_writer_t* w, const char* s) {
    size_t n = strlen(s);
    if (n == SIZE_MAX || n + 1u > w->cap - w->pos) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    if (n > 0u) {
        memcpy(w->buf + w->pos, s, n);
        w->pos += n;
    }
    w->buf[w->pos++] = '\0';
    return ISURUS_MYSQL_OK;
}

/* --- Internal cursor reader helpers --- */
static inline isurus_mysql_status_t isurus_mysql_r_cstr(
    const uint8_t** cur, size_t* rem, const char** out_str, size_t* out_len)
{
    if (!cur || !*cur || !rem || !out_str || !out_len) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    const uint8_t* p = *cur;
    const void* nul = memchr(p, '\0', *rem);
    if (!nul) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    size_t len = (size_t)((const uint8_t*)nul - p);
    *out_str = (const char*)p;
    *out_len = len;
    *cur = p + len + 1u;
    *rem -= len + 1u;
    return ISURUS_MYSQL_OK;
}

/* --- Packet header & framing --- */
static inline isurus_mysql_status_t isurus_mysql_write_header(
    uint8_t out[ISURUS_MYSQL_HEADER_SIZE], uint32_t payload_len, uint8_t seq_id)
{
    if (!out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (payload_len > ISURUS_MYSQL_MAX_PACKET_PAYLOAD) {
        return ISURUS_MYSQL_ERR_INVALID_LEN;
    }
    isurus_mysql_write_u24_le(out, payload_len);
    out[3] = seq_id;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_encode_packet(
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t seq_id, const uint8_t* payload, size_t payload_len, size_t max_packet_size)
{
    if (!out || !out_len) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (payload_len > 0u && !payload) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    size_t limit = (max_packet_size == 0u || max_packet_size > ISURUS_MYSQL_MAX_PACKET_PAYLOAD)
                       ? ISURUS_MYSQL_MAX_PACKET_PAYLOAD
                       : max_packet_size;
    if (payload_len > limit) {
        return ISURUS_MYSQL_ERR_INVALID_LEN;
    }
    if (out_cap < ISURUS_MYSQL_HEADER_SIZE || payload_len > out_cap - ISURUS_MYSQL_HEADER_SIZE) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u24_le(out, (uint32_t)payload_len);
    out[3] = seq_id;
    if (payload_len > 0u) {
        memcpy(out + ISURUS_MYSQL_HEADER_SIZE, payload, payload_len);
    }
    *out_len = ISURUS_MYSQL_HEADER_SIZE + payload_len;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_decode_frame(
    const uint8_t* buf, size_t buf_len, size_t max_packet_size, isurus_mysql_frame_t* out_frame)
{
    if (!out_frame || (buf_len > 0u && !buf)) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (buf_len < ISURUS_MYSQL_HEADER_SIZE) {
        return ISURUS_MYSQL_NEED_MORE;
    }
    size_t limit = (max_packet_size == 0u || max_packet_size > ISURUS_MYSQL_MAX_PACKET_PAYLOAD)
                       ? ISURUS_MYSQL_MAX_PACKET_PAYLOAD
                       : max_packet_size;
    uint32_t payload_len = isurus_mysql_read_u24_le(buf);
    uint8_t seq_id = buf[3];
    if ((size_t)payload_len > limit) {
        return ISURUS_MYSQL_ERR_INVALID_LEN;
    }
    if (buf_len - ISURUS_MYSQL_HEADER_SIZE < (size_t)payload_len) {
        return ISURUS_MYSQL_NEED_MORE;
    }
    out_frame->payload_len = payload_len;
    out_frame->seq_id = seq_id;
    out_frame->payload = buf + ISURUS_MYSQL_HEADER_SIZE;
    out_frame->total_len = ISURUS_MYSQL_HEADER_SIZE + (size_t)payload_len;
    return ISURUS_MYSQL_OK;
}

/* --- Length-encoded integers & strings --- */
static inline size_t isurus_mysql_lenenc_int_size(uint64_t val) {
    if (val < 251u) {
        return 1u;
    }
    if (val <= 0xFFFFu) {
        return 3u;
    }
    if (val <= 0xFFFFFFu) {
        return 4u;
    }
    return 9u;
}

static inline isurus_mysql_status_t isurus_mysql_write_lenenc_int(isurus_mysql_writer_t* w, uint64_t val) {
    if (!w) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (val < 251u) {
        return isurus_mysql_w_u8(w, (uint8_t)val);
    }
    if (val <= 0xFFFFu) {
        if (w->cap - w->pos < 3u) {
            return ISURUS_MYSQL_ERR_BUF_SMALL;
        }
        w->buf[w->pos++] = 0xFCu;
        isurus_mysql_write_u16_le(w->buf + w->pos, (uint16_t)val);
        w->pos += 2u;
        return ISURUS_MYSQL_OK;
    }
    if (val <= 0xFFFFFFu) {
        if (w->cap - w->pos < 4u) {
            return ISURUS_MYSQL_ERR_BUF_SMALL;
        }
        w->buf[w->pos++] = 0xFDu;
        isurus_mysql_write_u24_le(w->buf + w->pos, (uint32_t)val);
        w->pos += 3u;
        return ISURUS_MYSQL_OK;
    }
    if (w->cap - w->pos < 9u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    w->buf[w->pos++] = 0xFEu;
    isurus_mysql_write_u64_le(w->buf + w->pos, val);
    w->pos += 8u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_encode_lenenc_int(
    uint8_t* out, size_t out_cap, size_t* out_len, uint64_t val)
{
    if (!out || !out_len) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    isurus_mysql_writer_t w = { out, out_cap, 0u };
    isurus_mysql_status_t st = isurus_mysql_write_lenenc_int(&w, val);
    if (st != ISURUS_MYSQL_OK) {
        return st;
    }
    *out_len = w.pos;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_read_lenenc_int(
    const uint8_t** cur, size_t* rem, uint64_t* out_val)
{
    if (!cur || !*cur || !rem || !out_val) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (*rem < 1u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    const uint8_t* p = *cur;
    uint8_t first = p[0];
    if (first < 0xFBu) {
        *out_val = (uint64_t)first;
        *cur = p + 1u;
        *rem -= 1u;
        return ISURUS_MYSQL_OK;
    }
    if (first == 0xFCu) {
        if (*rem < 3u) {
            return ISURUS_MYSQL_ERR_MALFORMED;
        }
        *out_val = (uint64_t)isurus_mysql_read_u16_le(p + 1u);
        *cur = p + 3u;
        *rem -= 3u;
        return ISURUS_MYSQL_OK;
    }
    if (first == 0xFDu) {
        if (*rem < 4u) {
            return ISURUS_MYSQL_ERR_MALFORMED;
        }
        *out_val = (uint64_t)isurus_mysql_read_u24_le(p + 1u);
        *cur = p + 4u;
        *rem -= 4u;
        return ISURUS_MYSQL_OK;
    }
    if (first == 0xFEu) {
        if (*rem < 9u) {
            return ISURUS_MYSQL_ERR_MALFORMED;
        }
        *out_val = isurus_mysql_read_u64_le(p + 1u);
        *cur = p + 9u;
        *rem -= 9u;
        return ISURUS_MYSQL_OK;
    }
    /* 0xFB (NULL) and 0xFF (ERR) are not valid length-encoded integers */
    return ISURUS_MYSQL_ERR_MALFORMED;
}

static inline isurus_mysql_status_t isurus_mysql_write_lenenc_str(
    isurus_mysql_writer_t* w, const uint8_t* data, size_t len, bool is_null)
{
    if (!w) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (is_null) {
        return isurus_mysql_w_u8(w, ISURUS_MYSQL_HDR_NULL);
    }
    if (len > 0u && !data) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    isurus_mysql_status_t st = isurus_mysql_write_lenenc_int(w, (uint64_t)len);
    if (st != ISURUS_MYSQL_OK) {
        return st;
    }
    return isurus_mysql_w_bytes(w, data, len);
}

static inline isurus_mysql_status_t isurus_mysql_read_lenenc_str(
    const uint8_t** cur, size_t* rem, isurus_mysql_bytes_t* out)
{
    if (!cur || !*cur || !rem || !out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (*rem < 1u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    if ((*cur)[0] == ISURUS_MYSQL_HDR_NULL) {
        *cur += 1u;
        *rem -= 1u;
        out->data = NULL;
        out->len = 0u;
        out->is_null = true;
        return ISURUS_MYSQL_OK;
    }
    uint64_t slen = 0u;
    isurus_mysql_status_t st = isurus_mysql_read_lenenc_int(cur, rem, &slen);
    if (st != ISURUS_MYSQL_OK) {
        return st;
    }
    if (slen > (uint64_t)(*rem)) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    out->data = *cur;
    out->len = (size_t)slen;
    out->is_null = false;
    *cur += (size_t)slen;
    *rem -= (size_t)slen;
    return ISURUS_MYSQL_OK;
}

/* --- Initial Handshake v10 parser --- */
static inline isurus_mysql_status_t isurus_mysql_decode_handshake_v10(
    const uint8_t* payload, size_t payload_len, isurus_mysql_handshake_v10_t* out)
{
    if (!payload || !out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    const uint8_t* cur = payload;
    size_t rem = payload_len;

    if (rem < 1u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    uint8_t proto = cur[0];
    cur += 1u;
    rem -= 1u;
    if (proto != ISURUS_MYSQL_PROTOCOL_V10) {
        return ISURUS_MYSQL_ERR_WRONG_TYPE;
    }
    out->protocol_version = proto;

    isurus_mysql_status_t st = isurus_mysql_r_cstr(&cur, &rem, &out->server_version, &out->server_version_len);
    if (st != ISURUS_MYSQL_OK) {
        return st;
    }

    /* connection_id(4) + auth_plugin_data_part_1(8) + filler(1) + cap_low(2) = 15 bytes */
    if (rem < 15u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    out->connection_id = isurus_mysql_read_u32_le(cur);
    cur += 4u;
    memcpy(out->scramble, cur, 8u);
    out->scramble_len = 8u;
    cur += 8u;
    cur += 1u; /* filler 0x00 */
    uint32_t cap_low = (uint32_t)isurus_mysql_read_u16_le(cur);
    cur += 2u;
    rem -= 15u;
    out->capability_flags = cap_low;

    if (rem == 0u) {
        return ISURUS_MYSQL_OK;
    }

    /* charset(1) + status_flags(2) + cap_high(2) + auth_plugin_data_len(1) + reserved(10) = 16 bytes */
    if (rem < 16u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    out->charset = cur[0];
    cur += 1u;
    out->status_flags = isurus_mysql_read_u16_le(cur);
    cur += 2u;
    uint32_t cap_high = (uint32_t)isurus_mysql_read_u16_le(cur);
    cur += 2u;
    out->capability_flags |= (cap_high << 16);
    out->auth_plugin_data_len = cur[0];
    cur += 1u;
    cur += 10u; /* reserved zeros */
    rem -= 16u;

    if ((out->capability_flags & ISURUS_MYSQL_CLIENT_SECURE_CONNECTION) != 0u) {
        size_t part2_len = 13u;
        if (out->auth_plugin_data_len > 8u) {
            size_t extra = (size_t)out->auth_plugin_data_len - 8u;
            if (extra > part2_len) {
                part2_len = extra;
            }
        }
        if (rem < part2_len) {
            return ISURUS_MYSQL_ERR_MALFORMED;
        }
        out->auth_data_part2 = cur;
        out->auth_data_part2_len = part2_len;
        /* First 12 bytes of part2 complete the standard 20-byte scramble */
        size_t copy_len = part2_len >= 12u ? 12u : part2_len;
        memcpy(out->scramble + 8u, cur, copy_len);
        out->scramble_len = 8u + copy_len;
        cur += part2_len;
        rem -= part2_len;
    }

    if ((out->capability_flags & ISURUS_MYSQL_CLIENT_PLUGIN_AUTH) != 0u && rem > 0u) {
        const void* nul = memchr(cur, '\0', rem);
        if (nul) {
            out->auth_plugin_name = (const char*)cur;
            out->auth_plugin_name_len = (size_t)((const uint8_t*)nul - cur);
        } else {
            /* Some servers omit the trailing NUL byte at EOF */
            out->auth_plugin_name = (const char*)cur;
            out->auth_plugin_name_len = rem;
        }
    }

    return ISURUS_MYSQL_OK;
}

/* --- HandshakeResponse41 builder --- */
static inline isurus_mysql_status_t isurus_mysql_encode_handshake_resp41(
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t seq_id, const isurus_mysql_handshake_resp41_t* resp)
{
    if (!out || !out_len || !resp || !resp->username) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (resp->auth_response_len > 0u && !resp->auth_response) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (out_cap < ISURUS_MYSQL_HEADER_SIZE) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }

    uint32_t flags = resp->client_flags | ISURUS_MYSQL_CLIENT_PROTOCOL_41;
    bool has_db = (resp->database != NULL && resp->database[0] != '\0');
    bool has_plugin = (resp->auth_plugin_name != NULL && resp->auth_plugin_name[0] != '\0');
    if (has_db) {
        flags |= ISURUS_MYSQL_CLIENT_CONNECT_WITH_DB;
    } else {
        flags &= ~ISURUS_MYSQL_CLIENT_CONNECT_WITH_DB;
    }
    if (has_plugin) {
        flags |= ISURUS_MYSQL_CLIENT_PLUGIN_AUTH;
    } else {
        flags &= ~ISURUS_MYSQL_CLIENT_PLUGIN_AUTH;
    }

    isurus_mysql_writer_t w = { out, out_cap, ISURUS_MYSQL_HEADER_SIZE };
    isurus_mysql_status_t st;

    if ((st = isurus_mysql_w_u32_le(&w, flags)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_w_u32_le(&w, resp->max_packet_size)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_w_u8(&w, resp->charset)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_w_zeros(&w, 23u)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_w_cstr(&w, resp->username)) != ISURUS_MYSQL_OK) return st;

    if ((flags & ISURUS_MYSQL_CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0u) {
        if ((st = isurus_mysql_write_lenenc_str(&w, resp->auth_response, resp->auth_response_len, false)) != ISURUS_MYSQL_OK) {
            return st;
        }
    } else if ((flags & ISURUS_MYSQL_CLIENT_SECURE_CONNECTION) != 0u) {
        if (resp->auth_response_len > 255u) {
            return ISURUS_MYSQL_ERR_INVALID_LEN;
        }
        if ((st = isurus_mysql_w_u8(&w, (uint8_t)resp->auth_response_len)) != ISURUS_MYSQL_OK) return st;
        if ((st = isurus_mysql_w_bytes(&w, resp->auth_response, resp->auth_response_len)) != ISURUS_MYSQL_OK) return st;
    } else {
        if ((st = isurus_mysql_w_bytes(&w, resp->auth_response, resp->auth_response_len)) != ISURUS_MYSQL_OK) return st;
        if ((st = isurus_mysql_w_u8(&w, 0u)) != ISURUS_MYSQL_OK) return st;
    }

    if (has_db) {
        if ((st = isurus_mysql_w_cstr(&w, resp->database)) != ISURUS_MYSQL_OK) return st;
    }
    if (has_plugin) {
        if ((st = isurus_mysql_w_cstr(&w, resp->auth_plugin_name)) != ISURUS_MYSQL_OK) return st;
    }

    size_t payload_len = w.pos - ISURUS_MYSQL_HEADER_SIZE;
    if (payload_len > ISURUS_MYSQL_MAX_PACKET_PAYLOAD) {
        return ISURUS_MYSQL_ERR_INVALID_LEN;
    }
    isurus_mysql_write_header(out, (uint32_t)payload_len, seq_id);
    *out_len = w.pos;
    return ISURUS_MYSQL_OK;
}

/* --- Command builders --- */
static inline isurus_mysql_status_t isurus_mysql_encode_com_str(
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t seq_id, uint8_t cmd, const char* data, size_t data_len)
{
    if (!out || !out_len || (data_len > 0u && !data)) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (data_len > ISURUS_MYSQL_MAX_PACKET_PAYLOAD - 1u) {
        return ISURUS_MYSQL_ERR_INVALID_LEN;
    }
    size_t payload_len = 1u + data_len;
    if (out_cap < ISURUS_MYSQL_HEADER_SIZE || payload_len > out_cap - ISURUS_MYSQL_HEADER_SIZE) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u24_le(out, (uint32_t)payload_len);
    out[3] = seq_id;
    out[4] = cmd;
    if (data_len > 0u) {
        memcpy(out + 5u, data, data_len);
    }
    *out_len = ISURUS_MYSQL_HEADER_SIZE + payload_len;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_encode_com_query(
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t seq_id, const char* sql, size_t sql_len)
{
    return isurus_mysql_encode_com_str(out, out_cap, out_len, seq_id, ISURUS_MYSQL_COM_QUERY, sql, sql_len);
}

static inline isurus_mysql_status_t isurus_mysql_encode_com_ping(
    uint8_t* out, size_t out_cap, size_t* out_len, uint8_t seq_id)
{
    if (!out || !out_len) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (out_cap < ISURUS_MYSQL_HEADER_SIZE + 1u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u24_le(out, 1u);
    out[3] = seq_id;
    out[4] = ISURUS_MYSQL_COM_PING;
    *out_len = 5u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_encode_com_quit(
    uint8_t* out, size_t out_cap, size_t* out_len, uint8_t seq_id)
{
    if (!out || !out_len) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (out_cap < ISURUS_MYSQL_HEADER_SIZE + 1u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u24_le(out, 1u);
    out[3] = seq_id;
    out[4] = ISURUS_MYSQL_COM_QUIT;
    *out_len = 5u;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_encode_com_stmt_prepare(
    uint8_t* out, size_t out_cap, size_t* out_len,
    uint8_t seq_id, const char* sql, size_t sql_len)
{
    return isurus_mysql_encode_com_str(out, out_cap, out_len, seq_id, ISURUS_MYSQL_COM_STMT_PREPARE, sql, sql_len);
}

static inline isurus_mysql_status_t isurus_mysql_encode_com_stmt_close(
    uint8_t* out, size_t out_cap, size_t* out_len, uint8_t seq_id, uint32_t stmt_id)
{
    if (!out || !out_len) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (out_cap < ISURUS_MYSQL_HEADER_SIZE + 5u) {
        return ISURUS_MYSQL_ERR_BUF_SMALL;
    }
    isurus_mysql_write_u24_le(out, 5u);
    out[3] = seq_id;
    out[4] = ISURUS_MYSQL_COM_STMT_CLOSE;
    isurus_mysql_write_u32_le(out + 5u, stmt_id);
    *out_len = 9u;
    return ISURUS_MYSQL_OK;
}

/* --- Response decoders --- */
static inline isurus_mysql_status_t isurus_mysql_decode_ok(
    const uint8_t* payload, size_t payload_len, uint32_t capabilities, isurus_mysql_ok_t* out)
{
    if (!payload || !out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    if (payload_len < 7u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    uint8_t hdr = payload[0];
    bool ok_hdr = (hdr == ISURUS_MYSQL_HDR_OK) ||
                  (hdr == ISURUS_MYSQL_HDR_EOF && payload_len < 0xFFFFFFu &&
                   (capabilities & ISURUS_MYSQL_CLIENT_DEPRECATE_EOF) != 0u);
    if (!ok_hdr) {
        return ISURUS_MYSQL_ERR_WRONG_TYPE;
    }
    out->header = hdr;

    const uint8_t* cur = payload + 1u;
    size_t rem = payload_len - 1u;
    isurus_mysql_status_t st;

    if ((st = isurus_mysql_read_lenenc_int(&cur, &rem, &out->affected_rows)) != ISURUS_MYSQL_OK) {
        return st;
    }
    if ((st = isurus_mysql_read_lenenc_int(&cur, &rem, &out->last_insert_id)) != ISURUS_MYSQL_OK) {
        return st;
    }

    if ((capabilities & ISURUS_MYSQL_CLIENT_PROTOCOL_41) != 0u) {
        if (rem < 4u) {
            return ISURUS_MYSQL_ERR_MALFORMED;
        }
        out->status_flags = isurus_mysql_read_u16_le(cur);
        out->warnings = isurus_mysql_read_u16_le(cur + 2u);
        cur += 4u;
        rem -= 4u;
    } else if ((capabilities & ISURUS_MYSQL_CLIENT_TRANSACTIONS) != 0u) {
        if (rem < 2u) {
            return ISURUS_MYSQL_ERR_MALFORMED;
        }
        out->status_flags = isurus_mysql_read_u16_le(cur);
        cur += 2u;
        rem -= 2u;
    }

    if (rem > 0u) {
        if ((capabilities & ISURUS_MYSQL_CLIENT_SESSION_TRACK) != 0u) {
            isurus_mysql_bytes_t info_slice;
            if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &info_slice)) != ISURUS_MYSQL_OK) {
                return st;
            }
            out->info = info_slice.data;
            out->info_len = info_slice.len;
        } else {
            out->info = cur;
            out->info_len = rem;
        }
    }

    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_decode_err(
    const uint8_t* payload, size_t payload_len, uint32_t capabilities, isurus_mysql_err_t* out)
{
    if (!payload || !out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    if (payload_len < 3u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    if (payload[0] != ISURUS_MYSQL_HDR_ERR) {
        return ISURUS_MYSQL_ERR_WRONG_TYPE;
    }
    out->error_code = isurus_mysql_read_u16_le(payload + 1u);

    const uint8_t* cur = payload + 3u;
    size_t rem = payload_len - 3u;

    if ((capabilities & ISURUS_MYSQL_CLIENT_PROTOCOL_41) != 0u && rem >= 6u && cur[0] == '#') {
        out->has_sql_state = true;
        memcpy(out->sql_state, cur + 1u, 5u);
        out->sql_state[5] = '\0';
        cur += 6u;
        rem -= 6u;
    }

    out->error_message = (const char*)cur;
    out->error_message_len = rem;
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_decode_eof(
    const uint8_t* payload, size_t payload_len, isurus_mysql_eof_t* out)
{
    if (!payload || !out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    if (payload_len < 1u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    if (payload[0] != ISURUS_MYSQL_HDR_EOF) {
        return ISURUS_MYSQL_ERR_WRONG_TYPE;
    }
    /* EOF_Packet is strictly < 9 bytes (to distinguish from 0xFE 8-byte lenenc int) */
    if (payload_len >= 9u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    if (payload_len >= 5u) {
        out->warnings = isurus_mysql_read_u16_le(payload + 1u);
        out->status_flags = isurus_mysql_read_u16_le(payload + 3u);
    } else if (payload_len != 1u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    return ISURUS_MYSQL_OK;
}

static inline isurus_mysql_status_t isurus_mysql_decode_col_def41(
    const uint8_t* payload, size_t payload_len, isurus_mysql_col_def41_t* out)
{
    if (!payload || !out) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    const uint8_t* cur = payload;
    size_t rem = payload_len;
    isurus_mysql_status_t st;

    if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &out->catalog)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &out->schema)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &out->table)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &out->org_table)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &out->name)) != ISURUS_MYSQL_OK) return st;
    if ((st = isurus_mysql_read_lenenc_str(&cur, &rem, &out->org_name)) != ISURUS_MYSQL_OK) return st;

    uint64_t fixed_len = 0u;
    if ((st = isurus_mysql_read_lenenc_int(&cur, &rem, &fixed_len)) != ISURUS_MYSQL_OK) return st;
    if (fixed_len != 0x0Cu || rem < 12u) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }

    out->charset = isurus_mysql_read_u16_le(cur);
    out->column_length = isurus_mysql_read_u32_le(cur + 2u);
    out->column_type = cur[6];
    out->flags = isurus_mysql_read_u16_le(cur + 7u);
    out->decimals = cur[9];
    /* cur[10..11] are 2 filler bytes */
    return ISURUS_MYSQL_OK;
}

static inline void isurus_mysql_row_init(
    isurus_mysql_row_iter_t* iter, const uint8_t* payload, size_t payload_len, size_t col_count)
{
    iter->cur = payload;
    iter->rem = payload_len;
    iter->col_count = col_count;
    iter->index = 0u;
}

static inline isurus_mysql_status_t isurus_mysql_row_next(
    isurus_mysql_row_iter_t* iter, isurus_mysql_bytes_t* out_val)
{
    if (!iter || !out_val) {
        return ISURUS_MYSQL_ERR_INVALID_ARG;
    }
    if (iter->index >= iter->col_count) {
        return ISURUS_MYSQL_ERR_MALFORMED;
    }
    isurus_mysql_status_t st = isurus_mysql_read_lenenc_str(&iter->cur, &iter->rem, out_val);
    if (st != ISURUS_MYSQL_OK) {
        return st;
    }
    iter->index++;
    return ISURUS_MYSQL_OK;
}

static inline bool isurus_mysql_row_done(const isurus_mysql_row_iter_t* iter) {
    return iter != NULL && iter->index == iter->col_count && iter->rem == 0u;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_MYSQL_WIRE_H */
