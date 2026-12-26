#ifndef ISURUS_AMQP_WIRE_H
#define ISURUS_AMQP_WIRE_H

/*
 * isurus_amqp_wire.h - Self-contained AMQP 0-9-1 (RabbitMQ) binary wire
 * protocol codec in strict ISO C99.
 *
 * Implements:
 *   - AMQP 0-9-1 protocol header ("AMQP\x00\x00\x09\x01")
 *   - Frame codec (type 1=Method, 2=Header, 3=Body, 8=Heartbeat; channel u16 BE;
 *     size u32 BE; payload; mandatory trailing 0xCE frame-end validation)
 *   - Big-endian primitive readers/writers
 *   - Short strings, long strings, and AMQP field-tables
 *     ('t' bool, 'I' i32, 'l' i64, 'S' longstr, 'V' void)
 *   - Core method encoders & decoders:
 *       Connection.StartOk (10,11), Connection.TuneOk (10,31),
 *       Connection.Open (10,40), Channel.Open (20,10),
 *       Exchange.Declare (40,10), Queue.Declare (50,10),
 *       Basic.Publish (60,40), Basic.Deliver (60,60),
 *       Basic.Ack (60,80), Basic.Nack (60,120)
 *   - Content Header (class 60 basic properties: content_type, delivery_mode,
 *     correlation_id, message_id) and Content Body frames
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Error Codes === */
#define ISURUS_AMQP_OK                    0
#define ISURUS_AMQP_ERR_ARG             (-1)
#define ISURUS_AMQP_ERR_BUFFER          (-2)
#define ISURUS_AMQP_ERR_TRUNCATED       (-3)
#define ISURUS_AMQP_ERR_OVERFLOW        (-4)
#define ISURUS_AMQP_ERR_INVALID_LEN     (-5)
#define ISURUS_AMQP_ERR_FRAME_TOO_LARGE (-6)
#define ISURUS_AMQP_ERR_BAD_HEADER      (-7)
#define ISURUS_AMQP_ERR_BAD_FRAME_END   (-8)
#define ISURUS_AMQP_ERR_BAD_FRAME_TYPE  (-9)
#define ISURUS_AMQP_ERR_BAD_METHOD      (-10)
#define ISURUS_AMQP_ERR_BAD_CLASS       (-11)
#define ISURUS_AMQP_ERR_INVALID_TYPE    (-12)
#define ISURUS_AMQP_ERR_UNSUPPORTED     (-13)
#define ISURUS_AMQP_ERR_MALFORMED       (-14)

/* === Protocol Constants === */
#define ISURUS_AMQP_PROTOCOL_HDR_LEN      8U
#define ISURUS_AMQP_FRAME_HDR_LEN         7U
#define ISURUS_AMQP_FRAME_MIN_LEN         8U
#define ISURUS_AMQP_FRAME_END             0xCEU
#define ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ  (16U * 1024U * 1024U) /* 16 MiB */

/* Frame types */
#define ISURUS_AMQP_FRAME_METHOD          1U
#define ISURUS_AMQP_FRAME_HEADER          2U
#define ISURUS_AMQP_FRAME_BODY            3U
#define ISURUS_AMQP_FRAME_HEARTBEAT       8U

/* Field-table value type tags */
#define ISURUS_AMQP_FT_BOOL               ((uint8_t)'t')
#define ISURUS_AMQP_FT_I32                ((uint8_t)'I')
#define ISURUS_AMQP_FT_I64                ((uint8_t)'l')
#define ISURUS_AMQP_FT_LONGSTR            ((uint8_t)'S')
#define ISURUS_AMQP_FT_VOID               ((uint8_t)'V')

/* AMQP 0-9-1 class IDs */
#define ISURUS_AMQP_CLASS_CONNECTION      10U
#define ISURUS_AMQP_CLASS_CHANNEL         20U
#define ISURUS_AMQP_CLASS_EXCHANGE        40U
#define ISURUS_AMQP_CLASS_QUEUE           50U
#define ISURUS_AMQP_CLASS_BASIC           60U

/* AMQP 0-9-1 method IDs */
#define ISURUS_AMQP_METHOD_CONN_START_OK      11U
#define ISURUS_AMQP_METHOD_CONN_TUNE_OK       31U
#define ISURUS_AMQP_METHOD_CONN_OPEN          40U
#define ISURUS_AMQP_METHOD_CHAN_OPEN          10U
#define ISURUS_AMQP_METHOD_EXCHANGE_DECLARE   10U
#define ISURUS_AMQP_METHOD_QUEUE_DECLARE      10U
#define ISURUS_AMQP_METHOD_BASIC_PUBLISH      40U
#define ISURUS_AMQP_METHOD_BASIC_DELIVER      60U
#define ISURUS_AMQP_METHOD_BASIC_ACK          80U
#define ISURUS_AMQP_METHOD_BASIC_NACK         120U

/* Basic content property flag bits (AMQP 0-9-1 spec, MSB-first in u16) */
#define ISURUS_AMQP_PROP_CONTENT_TYPE     0x8000U
#define ISURUS_AMQP_PROP_DELIVERY_MODE    0x1000U
#define ISURUS_AMQP_PROP_CORRELATION_ID   0x0400U
#define ISURUS_AMQP_PROP_MESSAGE_ID       0x0080U
#define ISURUS_AMQP_PROP_SUPPORTED_MASK   \
    (ISURUS_AMQP_PROP_CONTENT_TYPE | ISURUS_AMQP_PROP_DELIVERY_MODE | \
     ISURUS_AMQP_PROP_CORRELATION_ID | ISURUS_AMQP_PROP_MESSAGE_ID)

/* === Portable Integer Conversion Helpers === */
static inline int32_t isurus_amqp_u32_to_i32(uint32_t u) {
    if (u <= (uint32_t)INT32_MAX) {
        return (int32_t)u;
    }
    return -(int32_t)(UINT32_MAX - u) - 1;
}

static inline int64_t isurus_amqp_u64_to_i64(uint64_t u) {
    if (u <= (uint64_t)INT64_MAX) {
        return (int64_t)u;
    }
    return -(int64_t)(UINT64_MAX - u) - 1;
}

/* === Buffer Writer & Reader === */
typedef struct {
    uint8_t* data;
    size_t   cap;
    size_t   pos;
} isurus_amqp_writer_t;

typedef struct {
    const uint8_t* data;
    size_t         len;
    size_t         pos;
} isurus_amqp_reader_t;

typedef struct {
    const uint8_t* data;
    size_t         len;
} isurus_amqp_str_t;

static inline void isurus_amqp_writer_init(isurus_amqp_writer_t* w, uint8_t* buf, size_t cap) {
    w->data = buf;
    w->cap = cap;
    w->pos = 0U;
}

static inline void isurus_amqp_reader_init(isurus_amqp_reader_t* r, const uint8_t* buf, size_t len) {
    r->data = buf;
    r->len = len;
    r->pos = 0U;
}

static inline bool isurus_amqp_writer_valid(const isurus_amqp_writer_t* w) {
    return w != NULL && !(w->data == NULL && w->cap > 0U) && w->pos <= w->cap;
}

static inline bool isurus_amqp_reader_valid(const isurus_amqp_reader_t* r) {
    return r != NULL && !(r->data == NULL && r->len > 0U) && r->pos <= r->len;
}

static inline size_t isurus_amqp_reader_remaining(const isurus_amqp_reader_t* r) {
    if (r == NULL || r->pos > r->len) {
        return 0U;
    }
    return r->len - r->pos;
}

static inline isurus_amqp_str_t isurus_amqp_str_from_cstr(const char* s) {
    isurus_amqp_str_t out;
    if (s == NULL) {
        out.data = NULL;
        out.len = 0U;
    } else {
        out.data = (const uint8_t*)s;
        out.len = strlen(s);
    }
    return out;
}

/* === Big-Endian Primitive Writers === */
static inline int isurus_amqp_write_u8(isurus_amqp_writer_t* w, uint8_t v) {
    if (!isurus_amqp_writer_valid(w)) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 1U) {
        return ISURUS_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = v;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_write_bool(isurus_amqp_writer_t* w, bool v) {
    return isurus_amqp_write_u8(w, v ? 1U : 0U);
}

static inline int isurus_amqp_write_u16(isurus_amqp_writer_t* w, uint16_t v) {
    if (!isurus_amqp_writer_valid(w)) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 2U) {
        return ISURUS_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_write_u32(isurus_amqp_writer_t* w, uint32_t v) {
    if (!isurus_amqp_writer_valid(w)) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 4U) {
        return ISURUS_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_write_i32(isurus_amqp_writer_t* w, int32_t v) {
    return isurus_amqp_write_u32(w, (uint32_t)v);
}

static inline int isurus_amqp_write_u64(isurus_amqp_writer_t* w, uint64_t v) {
    if (!isurus_amqp_writer_valid(w)) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 8U) {
        return ISURUS_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 56U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 48U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 40U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 32U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_write_i64(isurus_amqp_writer_t* w, int64_t v) {
    return isurus_amqp_write_u64(w, (uint64_t)v);
}

static inline int isurus_amqp_write_bytes(isurus_amqp_writer_t* w, const uint8_t* data, size_t len) {
    if (!isurus_amqp_writer_valid(w)) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (len > 0U && data == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < len) {
        return ISURUS_AMQP_ERR_BUFFER;
    }
    if (len > 0U) {
        memcpy(w->data + w->pos, data, len);
        w->pos += len;
    }
    return ISURUS_AMQP_OK;
}

static inline void isurus_amqp_put_u32_be(uint8_t* dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

/* === Big-Endian Primitive Readers === */
static inline int isurus_amqp_read_u8(isurus_amqp_reader_t* r, uint8_t* out) {
    if (!isurus_amqp_reader_valid(r) || out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 1U) {
        return ISURUS_AMQP_ERR_TRUNCATED;
    }
    *out = r->data[r->pos++];
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_bool(isurus_amqp_reader_t* r, bool* out) {
    uint8_t v = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u8(r, &v);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    *out = (v != 0U);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_u16(isurus_amqp_reader_t* r, uint16_t* out) {
    if (!isurus_amqp_reader_valid(r) || out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 2U) {
        return ISURUS_AMQP_ERR_TRUNCATED;
    }
    *out = (uint16_t)(((uint16_t)r->data[r->pos] << 8U) |
                      ((uint16_t)r->data[r->pos + 1U]));
    r->pos += 2U;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_u32(isurus_amqp_reader_t* r, uint32_t* out) {
    if (!isurus_amqp_reader_valid(r) || out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 4U) {
        return ISURUS_AMQP_ERR_TRUNCATED;
    }
    *out = ((uint32_t)r->data[r->pos] << 24U) |
           ((uint32_t)r->data[r->pos + 1U] << 16U) |
           ((uint32_t)r->data[r->pos + 2U] << 8U) |
           ((uint32_t)r->data[r->pos + 3U]);
    r->pos += 4U;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_i32(isurus_amqp_reader_t* r, int32_t* out) {
    uint32_t u = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u32(r, &u);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    *out = isurus_amqp_u32_to_i32(u);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_u64(isurus_amqp_reader_t* r, uint64_t* out) {
    if (!isurus_amqp_reader_valid(r) || out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 8U) {
        return ISURUS_AMQP_ERR_TRUNCATED;
    }
    *out = ((uint64_t)r->data[r->pos] << 56U) |
           ((uint64_t)r->data[r->pos + 1U] << 48U) |
           ((uint64_t)r->data[r->pos + 2U] << 40U) |
           ((uint64_t)r->data[r->pos + 3U] << 32U) |
           ((uint64_t)r->data[r->pos + 4U] << 24U) |
           ((uint64_t)r->data[r->pos + 5U] << 16U) |
           ((uint64_t)r->data[r->pos + 6U] << 8U) |
           ((uint64_t)r->data[r->pos + 7U]);
    r->pos += 8U;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_i64(isurus_amqp_reader_t* r, int64_t* out) {
    uint64_t u = 0ULL;
    int rc;
    if (out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u64(r, &u);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    *out = isurus_amqp_u64_to_i64(u);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_bytes(isurus_amqp_reader_t* r, size_t n, const uint8_t** out) {
    if (!isurus_amqp_reader_valid(r) || out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < n) {
        return ISURUS_AMQP_ERR_TRUNCATED;
    }
    *out = (n > 0U) ? (r->data + r->pos) : NULL;
    r->pos += n;
    return ISURUS_AMQP_OK;
}

/* === Short Strings & Long Strings === */
static inline int isurus_amqp_write_shortstr(isurus_amqp_writer_t* w, const uint8_t* data, size_t len) {
    int rc;
    if (len > 255U) {
        return ISURUS_AMQP_ERR_INVALID_LEN;
    }
    if (len > 0U && data == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_write_u8(w, (uint8_t)len);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    return isurus_amqp_write_bytes(w, data, len);
}

static inline int isurus_amqp_read_shortstr(isurus_amqp_reader_t* r, isurus_amqp_str_t* out) {
    uint8_t len = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u8(r, &len);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_read_bytes(r, (size_t)len, &out->data);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    out->len = (size_t)len;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_write_longstr(isurus_amqp_writer_t* w, const uint8_t* data, size_t len) {
    int rc;
    if (len > (size_t)UINT32_MAX) {
        return ISURUS_AMQP_ERR_INVALID_LEN;
    }
    if (len > 0U && data == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_write_u32(w, (uint32_t)len);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    return isurus_amqp_write_bytes(w, data, len);
}

static inline int isurus_amqp_read_longstr(isurus_amqp_reader_t* r, isurus_amqp_str_t* out) {
    uint32_t len = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u32(r, &len);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_read_bytes(r, (size_t)len, &out->data);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    out->len = (size_t)len;
    return ISURUS_AMQP_OK;
}

/* === Field-Table Codec ('t', 'I', 'l', 'S', 'V') === */
typedef struct {
    isurus_amqp_str_t key;
    uint8_t           type;
    union {
        bool              b;
        int32_t           i32;
        int64_t           i64;
        isurus_amqp_str_t str;
    } val;
} isurus_amqp_field_t;

static inline int isurus_amqp_write_field_table(
    isurus_amqp_writer_t* w,
    const isurus_amqp_field_t* fields,
    size_t count
) {
    size_t len_pos;
    size_t start_pos;
    size_t body_len;
    size_t i;
    int rc;

    if (!isurus_amqp_writer_valid(w)) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (count > 0U && fields == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    len_pos = w->pos;
    rc = isurus_amqp_write_u32(w, 0U);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    start_pos = w->pos;
    for (i = 0U; i < count; i++) {
        rc = isurus_amqp_write_shortstr(w, fields[i].key.data, fields[i].key.len);
        if (rc != ISURUS_AMQP_OK) {
            return rc;
        }
        rc = isurus_amqp_write_u8(w, fields[i].type);
        if (rc != ISURUS_AMQP_OK) {
            return rc;
        }
        switch (fields[i].type) {
            case ISURUS_AMQP_FT_BOOL:
                rc = isurus_amqp_write_bool(w, fields[i].val.b);
                break;
            case ISURUS_AMQP_FT_I32:
                rc = isurus_amqp_write_i32(w, fields[i].val.i32);
                break;
            case ISURUS_AMQP_FT_I64:
                rc = isurus_amqp_write_i64(w, fields[i].val.i64);
                break;
            case ISURUS_AMQP_FT_LONGSTR:
                rc = isurus_amqp_write_longstr(w, fields[i].val.str.data, fields[i].val.str.len);
                break;
            case ISURUS_AMQP_FT_VOID:
                rc = ISURUS_AMQP_OK;
                break;
            default:
                return ISURUS_AMQP_ERR_INVALID_TYPE;
        }
        if (rc != ISURUS_AMQP_OK) {
            return rc;
        }
    }
    body_len = w->pos - start_pos;
    if (body_len > (size_t)UINT32_MAX) {
        return ISURUS_AMQP_ERR_OVERFLOW;
    }
    isurus_amqp_put_u32_be(w->data + len_pos, (uint32_t)body_len);
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_field_table_raw(isurus_amqp_reader_t* r, isurus_amqp_str_t* out) {
    return isurus_amqp_read_longstr(r, out);
}

static inline int isurus_amqp_decode_field_table(
    const uint8_t* data,
    size_t len,
    isurus_amqp_field_t* out_fields,
    size_t max_fields,
    size_t* out_count
) {
    isurus_amqp_reader_t r;
    size_t count = 0U;

    if (out_count == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (len > 0U && data == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (max_fields > 0U && out_fields == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    isurus_amqp_reader_init(&r, data, len);
    while (isurus_amqp_reader_remaining(&r) > 0U) {
        isurus_amqp_field_t f;
        int rc;
        if (count >= max_fields) {
            return ISURUS_AMQP_ERR_OVERFLOW;
        }
        memset(&f, 0, sizeof(f));
        rc = isurus_amqp_read_shortstr(&r, &f.key);
        if (rc != ISURUS_AMQP_OK) {
            return rc;
        }
        rc = isurus_amqp_read_u8(&r, &f.type);
        if (rc != ISURUS_AMQP_OK) {
            return rc;
        }
        switch (f.type) {
            case ISURUS_AMQP_FT_BOOL:
                rc = isurus_amqp_read_bool(&r, &f.val.b);
                break;
            case ISURUS_AMQP_FT_I32:
                rc = isurus_amqp_read_i32(&r, &f.val.i32);
                break;
            case ISURUS_AMQP_FT_I64:
                rc = isurus_amqp_read_i64(&r, &f.val.i64);
                break;
            case ISURUS_AMQP_FT_LONGSTR:
                rc = isurus_amqp_read_longstr(&r, &f.val.str);
                break;
            case ISURUS_AMQP_FT_VOID:
                rc = ISURUS_AMQP_OK;
                break;
            default:
                return ISURUS_AMQP_ERR_INVALID_TYPE;
        }
        if (rc != ISURUS_AMQP_OK) {
            return rc;
        }
        out_fields[count++] = f;
    }
    *out_count = count;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_read_field_table(
    isurus_amqp_reader_t* r,
    isurus_amqp_field_t* out_fields,
    size_t max_fields,
    size_t* out_count
) {
    isurus_amqp_str_t raw;
    int rc = isurus_amqp_read_field_table_raw(r, &raw);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    return isurus_amqp_decode_field_table(raw.data, raw.len, out_fields, max_fields, out_count);
}

/* === Protocol Header === */
static inline int isurus_amqp_write_protocol_header(isurus_amqp_writer_t* w) {
    static const uint8_t hdr[ISURUS_AMQP_PROTOCOL_HDR_LEN] = {
        'A', 'M', 'Q', 'P', 0x00U, 0x00U, 0x09U, 0x01U
    };
    return isurus_amqp_write_bytes(w, hdr, sizeof(hdr));
}

static inline int isurus_amqp_read_protocol_header(isurus_amqp_reader_t* r) {
    static const uint8_t expected[ISURUS_AMQP_PROTOCOL_HDR_LEN] = {
        'A', 'M', 'Q', 'P', 0x00U, 0x00U, 0x09U, 0x01U
    };
    const uint8_t* ptr = NULL;
    int rc = isurus_amqp_read_bytes(r, sizeof(expected), &ptr);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    if (memcmp(ptr, expected, sizeof(expected)) != 0) {
        return ISURUS_AMQP_ERR_BAD_HEADER;
    }
    return ISURUS_AMQP_OK;
}

/* === Frame Codec === */
typedef struct {
    uint8_t        type;
    uint16_t       channel;
    uint32_t       size;
    const uint8_t* payload;
} isurus_amqp_frame_t;

static inline bool isurus_amqp_frame_type_valid(uint8_t type) {
    return type == ISURUS_AMQP_FRAME_METHOD ||
           type == ISURUS_AMQP_FRAME_HEADER ||
           type == ISURUS_AMQP_FRAME_BODY ||
           type == ISURUS_AMQP_FRAME_HEARTBEAT;
}

static inline int isurus_amqp_write_frame(
    isurus_amqp_writer_t* w,
    uint8_t type,
    uint16_t channel,
    const uint8_t* payload,
    uint32_t size,
    uint32_t max_frame_size
) {
    uint32_t limit = (max_frame_size > 0U) ? max_frame_size : ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ;
    int rc;

    if (!isurus_amqp_frame_type_valid(type)) {
        return ISURUS_AMQP_ERR_BAD_FRAME_TYPE;
    }
    if (type == ISURUS_AMQP_FRAME_HEARTBEAT && (channel != 0U || size != 0U)) {
        return ISURUS_AMQP_ERR_MALFORMED;
    }
    if (size > limit) {
        return ISURUS_AMQP_ERR_FRAME_TOO_LARGE;
    }
    if (size > 0U && payload == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_write_u8(w, type);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_write_u16(w, channel);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_write_u32(w, size);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_write_bytes(w, payload, (size_t)size);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    return isurus_amqp_write_u8(w, (uint8_t)ISURUS_AMQP_FRAME_END);
}

static inline int isurus_amqp_read_frame(
    isurus_amqp_reader_t* r,
    isurus_amqp_frame_t* out,
    uint32_t max_frame_size
) {
    uint32_t limit = (max_frame_size > 0U) ? max_frame_size : ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ;
    uint8_t type = 0U;
    uint16_t channel = 0U;
    uint32_t size = 0U;
    const uint8_t* payload = NULL;
    uint8_t frame_end = 0U;
    int rc;

    if (out == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u8(r, &type);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_read_u16(r, &channel);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_read_u32(r, &size);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    if (!isurus_amqp_frame_type_valid(type)) {
        return ISURUS_AMQP_ERR_BAD_FRAME_TYPE;
    }
    if (size > limit) {
        return ISURUS_AMQP_ERR_FRAME_TOO_LARGE;
    }
    if (type == ISURUS_AMQP_FRAME_HEARTBEAT && (channel != 0U || size != 0U)) {
        return ISURUS_AMQP_ERR_MALFORMED;
    }
    rc = isurus_amqp_read_bytes(r, (size_t)size, &payload);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    rc = isurus_amqp_read_u8(r, &frame_end);
    if (rc != ISURUS_AMQP_OK) {
        return rc;
    }
    if (frame_end != ISURUS_AMQP_FRAME_END) {
        return ISURUS_AMQP_ERR_BAD_FRAME_END;
    }
    out->type = type;
    out->channel = channel;
    out->size = size;
    out->payload = payload;
    return ISURUS_AMQP_OK;
}

static inline int isurus_amqp_write_heartbeat_frame(isurus_amqp_writer_t* w) {
    return isurus_amqp_write_frame(w, ISURUS_AMQP_FRAME_HEARTBEAT, 0U, NULL, 0U, 0U);
}

static inline int isurus_amqp_write_content_body_frame(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const uint8_t* body,
    uint32_t body_len,
    uint32_t max_frame_size
) {
    return isurus_amqp_write_frame(w, ISURUS_AMQP_FRAME_BODY, channel, body, body_len, max_frame_size);
}

/* Internal helper: wrap a method payload into a frame by backpatching size. */
static inline int isurus_amqp_begin_method_frame(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    uint16_t class_id,
    uint16_t method_id,
    size_t* out_size_pos
) {
    int rc;
    if (!isurus_amqp_writer_valid(w) || out_size_pos == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_write_u8(w, (uint8_t)ISURUS_AMQP_FRAME_METHOD);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, channel);
    if (rc != ISURUS_AMQP_OK) return rc;
    *out_size_pos = w->pos;
    rc = isurus_amqp_write_u32(w, 0U);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, class_id);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_write_u16(w, method_id);
}

static inline int isurus_amqp_end_frame(
    isurus_amqp_writer_t* w,
    size_t size_pos,
    uint32_t max_frame_size
) {
    uint32_t limit = (max_frame_size > 0U) ? max_frame_size : ISURUS_AMQP_DEFAULT_MAX_FRAME_SZ;
    size_t payload_len;
    if (!isurus_amqp_writer_valid(w) || size_pos + 4U > w->pos) {
        return ISURUS_AMQP_ERR_ARG;
    }
    payload_len = w->pos - (size_pos + 4U);
    if (payload_len > (size_t)UINT32_MAX || (uint32_t)payload_len > limit) {
        return ISURUS_AMQP_ERR_FRAME_TOO_LARGE;
    }
    isurus_amqp_put_u32_be(w->data + size_pos, (uint32_t)payload_len);
    return isurus_amqp_write_u8(w, (uint8_t)ISURUS_AMQP_FRAME_END);
}

static inline int isurus_amqp_read_method_header(
    isurus_amqp_reader_t* r,
    uint16_t* out_class_id,
    uint16_t* out_method_id
) {
    int rc;
    if (out_class_id == NULL || out_method_id == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    rc = isurus_amqp_read_u16(r, out_class_id);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_u16(r, out_method_id);
}

static inline int isurus_amqp_expect_method(
    isurus_amqp_reader_t* r,
    uint16_t expected_class,
    uint16_t expected_method
) {
    uint16_t cid = 0U;
    uint16_t mid = 0U;
    int rc = isurus_amqp_read_method_header(r, &cid, &mid);
    if (rc != ISURUS_AMQP_OK) return rc;
    if (cid != expected_class) return ISURUS_AMQP_ERR_BAD_CLASS;
    if (mid != expected_method) return ISURUS_AMQP_ERR_BAD_METHOD;
    return ISURUS_AMQP_OK;
}

/* === Core Methods === */

/* Connection.StartOk (10, 11) */
typedef struct {
    const isurus_amqp_field_t* client_props;
    size_t                     client_props_count;
    isurus_amqp_str_t          client_props_raw; /* populated on decode */
    isurus_amqp_str_t          mechanism;
    isurus_amqp_str_t          response;
    isurus_amqp_str_t          locale;
} isurus_amqp_conn_start_ok_t;

static inline int isurus_amqp_encode_conn_start_ok(
    isurus_amqp_writer_t* w,
    const isurus_amqp_conn_start_ok_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    rc = isurus_amqp_begin_method_frame(w, 0U, ISURUS_AMQP_CLASS_CONNECTION, ISURUS_AMQP_METHOD_CONN_START_OK, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_field_table(w, msg->client_props, msg->client_props_count);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->mechanism.data, msg->mechanism.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_longstr(w, msg->response.data, msg->response.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->locale.data, msg->locale.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_conn_start_ok(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_conn_start_ok_t* out
) {
    isurus_amqp_reader_t r;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_CONNECTION, ISURUS_AMQP_METHOD_CONN_START_OK);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_field_table_raw(&r, &out->client_props_raw);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->mechanism);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_longstr(&r, &out->response);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_shortstr(&r, &out->locale);
}

/* Connection.TuneOk (10, 31) */
typedef struct {
    uint16_t channel_max;
    uint32_t frame_max;
    uint16_t heartbeat;
} isurus_amqp_conn_tune_ok_t;

static inline int isurus_amqp_encode_conn_tune_ok(
    isurus_amqp_writer_t* w,
    const isurus_amqp_conn_tune_ok_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    rc = isurus_amqp_begin_method_frame(w, 0U, ISURUS_AMQP_CLASS_CONNECTION, ISURUS_AMQP_METHOD_CONN_TUNE_OK, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, msg->channel_max);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u32(w, msg->frame_max);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, msg->heartbeat);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_conn_tune_ok(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_conn_tune_ok_t* out
) {
    isurus_amqp_reader_t r;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_CONNECTION, ISURUS_AMQP_METHOD_CONN_TUNE_OK);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u16(&r, &out->channel_max);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u32(&r, &out->frame_max);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_u16(&r, &out->heartbeat);
}

/* Connection.Open (10, 40) */
typedef struct {
    isurus_amqp_str_t virtual_host;
    isurus_amqp_str_t capabilities;
    bool              insist;
} isurus_amqp_conn_open_t;

static inline int isurus_amqp_encode_conn_open(
    isurus_amqp_writer_t* w,
    const isurus_amqp_conn_open_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    rc = isurus_amqp_begin_method_frame(w, 0U, ISURUS_AMQP_CLASS_CONNECTION, ISURUS_AMQP_METHOD_CONN_OPEN, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->virtual_host.data, msg->virtual_host.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->capabilities.data, msg->capabilities.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_bool(w, msg->insist);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_conn_open(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_conn_open_t* out
) {
    isurus_amqp_reader_t r;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_CONNECTION, ISURUS_AMQP_METHOD_CONN_OPEN);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->virtual_host);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->capabilities);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_bool(&r, &out->insist);
}

/* Channel.Open (20, 10) */
typedef struct {
    isurus_amqp_str_t out_of_band;
} isurus_amqp_chan_open_t;

static inline int isurus_amqp_encode_chan_open(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_chan_open_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_CHANNEL, ISURUS_AMQP_METHOD_CHAN_OPEN, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->out_of_band.data, msg->out_of_band.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_chan_open(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_chan_open_t* out
) {
    isurus_amqp_reader_t r;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_CHANNEL, ISURUS_AMQP_METHOD_CHAN_OPEN);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_shortstr(&r, &out->out_of_band);
}

/* Exchange.Declare (40, 10) */
typedef struct {
    uint16_t                   ticket;
    isurus_amqp_str_t          exchange;
    isurus_amqp_str_t          type;
    bool                       passive;
    bool                       durable;
    bool                       auto_delete;
    bool                       internal;
    bool                       nowait;
    const isurus_amqp_field_t* arguments;
    size_t                     arguments_count;
    isurus_amqp_str_t          arguments_raw; /* populated on decode */
} isurus_amqp_exchange_declare_t;

static inline int isurus_amqp_encode_exchange_declare(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_exchange_declare_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    if (msg->passive)     flags |= 0x01U;
    if (msg->durable)     flags |= 0x02U;
    if (msg->auto_delete) flags |= 0x04U;
    if (msg->internal)    flags |= 0x08U;
    if (msg->nowait)      flags |= 0x10U;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_EXCHANGE, ISURUS_AMQP_METHOD_EXCHANGE_DECLARE, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, msg->ticket);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->exchange.data, msg->exchange.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->type.data, msg->type.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u8(w, flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_field_table(w, msg->arguments, msg->arguments_count);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_exchange_declare(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_exchange_declare_t* out
) {
    isurus_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_EXCHANGE, ISURUS_AMQP_METHOD_EXCHANGE_DECLARE);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u16(&r, &out->ticket);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->exchange);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->type);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u8(&r, &flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    out->passive     = (flags & 0x01U) != 0U;
    out->durable     = (flags & 0x02U) != 0U;
    out->auto_delete = (flags & 0x04U) != 0U;
    out->internal    = (flags & 0x08U) != 0U;
    out->nowait      = (flags & 0x10U) != 0U;
    return isurus_amqp_read_field_table_raw(&r, &out->arguments_raw);
}

/* Queue.Declare (50, 10) */
typedef struct {
    uint16_t                   ticket;
    isurus_amqp_str_t          queue;
    bool                       passive;
    bool                       durable;
    bool                       exclusive;
    bool                       auto_delete;
    bool                       nowait;
    const isurus_amqp_field_t* arguments;
    size_t                     arguments_count;
    isurus_amqp_str_t          arguments_raw; /* populated on decode */
} isurus_amqp_queue_declare_t;

static inline int isurus_amqp_encode_queue_declare(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_queue_declare_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    if (msg->passive)     flags |= 0x01U;
    if (msg->durable)     flags |= 0x02U;
    if (msg->exclusive)   flags |= 0x04U;
    if (msg->auto_delete) flags |= 0x08U;
    if (msg->nowait)      flags |= 0x10U;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_QUEUE, ISURUS_AMQP_METHOD_QUEUE_DECLARE, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, msg->ticket);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->queue.data, msg->queue.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u8(w, flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_field_table(w, msg->arguments, msg->arguments_count);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_queue_declare(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_queue_declare_t* out
) {
    isurus_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_QUEUE, ISURUS_AMQP_METHOD_QUEUE_DECLARE);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u16(&r, &out->ticket);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->queue);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u8(&r, &flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    out->passive     = (flags & 0x01U) != 0U;
    out->durable     = (flags & 0x02U) != 0U;
    out->exclusive   = (flags & 0x04U) != 0U;
    out->auto_delete = (flags & 0x08U) != 0U;
    out->nowait      = (flags & 0x10U) != 0U;
    return isurus_amqp_read_field_table_raw(&r, &out->arguments_raw);
}

/* Basic.Publish (60, 40) */
typedef struct {
    uint16_t          ticket;
    isurus_amqp_str_t exchange;
    isurus_amqp_str_t routing_key;
    bool              mandatory;
    bool              immediate;
} isurus_amqp_basic_publish_t;

static inline int isurus_amqp_encode_basic_publish(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_basic_publish_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    if (msg->mandatory) flags |= 0x01U;
    if (msg->immediate) flags |= 0x02U;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_PUBLISH, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, msg->ticket);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->exchange.data, msg->exchange.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->routing_key.data, msg->routing_key.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u8(w, flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_basic_publish(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_basic_publish_t* out
) {
    isurus_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_PUBLISH);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u16(&r, &out->ticket);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->exchange);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->routing_key);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u8(&r, &flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    out->mandatory = (flags & 0x01U) != 0U;
    out->immediate = (flags & 0x02U) != 0U;
    return ISURUS_AMQP_OK;
}

/* Basic.Deliver (60, 60) */
typedef struct {
    isurus_amqp_str_t consumer_tag;
    uint64_t          delivery_tag;
    bool              redelivered;
    isurus_amqp_str_t exchange;
    isurus_amqp_str_t routing_key;
} isurus_amqp_basic_deliver_t;

static inline int isurus_amqp_encode_basic_deliver(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_basic_deliver_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_DELIVER, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->consumer_tag.data, msg->consumer_tag.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u64(w, msg->delivery_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_bool(w, msg->redelivered);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->exchange.data, msg->exchange.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_shortstr(w, msg->routing_key.data, msg->routing_key.len);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_basic_deliver(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_basic_deliver_t* out
) {
    isurus_amqp_reader_t r;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_DELIVER);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->consumer_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u64(&r, &out->delivery_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_bool(&r, &out->redelivered);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_shortstr(&r, &out->exchange);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_shortstr(&r, &out->routing_key);
}

/* Basic.Ack (60, 80) */
typedef struct {
    uint64_t delivery_tag;
    bool     multiple;
} isurus_amqp_basic_ack_t;

static inline int isurus_amqp_encode_basic_ack(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_basic_ack_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_ACK, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u64(w, msg->delivery_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_bool(w, msg->multiple);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_basic_ack(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_basic_ack_t* out
) {
    isurus_amqp_reader_t r;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_ACK);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u64(&r, &out->delivery_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_read_bool(&r, &out->multiple);
}

/* Basic.Nack (60, 120) */
typedef struct {
    uint64_t delivery_tag;
    bool     multiple;
    bool     requeue;
} isurus_amqp_basic_nack_t;

static inline int isurus_amqp_encode_basic_nack(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_basic_nack_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return ISURUS_AMQP_ERR_ARG;
    if (msg->multiple) flags |= 0x01U;
    if (msg->requeue)  flags |= 0x02U;
    rc = isurus_amqp_begin_method_frame(w, channel, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_NACK, &sz);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u64(w, msg->delivery_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u8(w, flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_basic_nack(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_basic_nack_t* out
) {
    isurus_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_expect_method(&r, ISURUS_AMQP_CLASS_BASIC, ISURUS_AMQP_METHOD_BASIC_NACK);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u64(&r, &out->delivery_tag);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u8(&r, &flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    out->multiple = (flags & 0x01U) != 0U;
    out->requeue  = (flags & 0x02U) != 0U;
    return ISURUS_AMQP_OK;
}

/* === Content Header (class 60 basic properties) === */
typedef struct {
    uint64_t          body_size;
    bool              has_content_type;
    isurus_amqp_str_t content_type;
    bool              has_delivery_mode;
    uint8_t           delivery_mode;
    bool              has_correlation_id;
    isurus_amqp_str_t correlation_id;
    bool              has_message_id;
    isurus_amqp_str_t message_id;
} isurus_amqp_content_header_t;

static inline int isurus_amqp_encode_content_header_frame(
    isurus_amqp_writer_t* w,
    uint16_t channel,
    const isurus_amqp_content_header_t* hdr
) {
    size_t sz = 0U;
    uint16_t flags = 0U;
    int rc;

    if (!isurus_amqp_writer_valid(w) || hdr == NULL) {
        return ISURUS_AMQP_ERR_ARG;
    }
    if (hdr->has_content_type)   flags |= ISURUS_AMQP_PROP_CONTENT_TYPE;
    if (hdr->has_delivery_mode)  flags |= ISURUS_AMQP_PROP_DELIVERY_MODE;
    if (hdr->has_correlation_id) flags |= ISURUS_AMQP_PROP_CORRELATION_ID;
    if (hdr->has_message_id)     flags |= ISURUS_AMQP_PROP_MESSAGE_ID;

    rc = isurus_amqp_write_u8(w, (uint8_t)ISURUS_AMQP_FRAME_HEADER);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, channel);
    if (rc != ISURUS_AMQP_OK) return rc;
    sz = w->pos;
    rc = isurus_amqp_write_u32(w, 0U);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, ISURUS_AMQP_CLASS_BASIC);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, 0U); /* weight = 0 */
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u64(w, hdr->body_size);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_write_u16(w, flags);
    if (rc != ISURUS_AMQP_OK) return rc;

    if (hdr->has_content_type) {
        rc = isurus_amqp_write_shortstr(w, hdr->content_type.data, hdr->content_type.len);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    if (hdr->has_delivery_mode) {
        rc = isurus_amqp_write_u8(w, hdr->delivery_mode);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    if (hdr->has_correlation_id) {
        rc = isurus_amqp_write_shortstr(w, hdr->correlation_id.data, hdr->correlation_id.len);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    if (hdr->has_message_id) {
        rc = isurus_amqp_write_shortstr(w, hdr->message_id.data, hdr->message_id.len);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    return isurus_amqp_end_frame(w, sz, 0U);
}

static inline int isurus_amqp_decode_content_header(
    const uint8_t* payload,
    size_t len,
    isurus_amqp_content_header_t* out
) {
    isurus_amqp_reader_t r;
    uint16_t class_id = 0U;
    uint16_t weight = 0U;
    uint16_t flags = 0U;
    int rc;

    if (out == NULL) return ISURUS_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    isurus_amqp_reader_init(&r, payload, len);
    rc = isurus_amqp_read_u16(&r, &class_id);
    if (rc != ISURUS_AMQP_OK) return rc;
    if (class_id != ISURUS_AMQP_CLASS_BASIC) return ISURUS_AMQP_ERR_BAD_CLASS;
    rc = isurus_amqp_read_u16(&r, &weight);
    if (rc != ISURUS_AMQP_OK) return rc;
    if (weight != 0U) return ISURUS_AMQP_ERR_MALFORMED;
    rc = isurus_amqp_read_u64(&r, &out->body_size);
    if (rc != ISURUS_AMQP_OK) return rc;
    rc = isurus_amqp_read_u16(&r, &flags);
    if (rc != ISURUS_AMQP_OK) return rc;
    if ((flags & (uint16_t)(~ISURUS_AMQP_PROP_SUPPORTED_MASK)) != 0U) {
        return ISURUS_AMQP_ERR_UNSUPPORTED;
    }
    if ((flags & ISURUS_AMQP_PROP_CONTENT_TYPE) != 0U) {
        out->has_content_type = true;
        rc = isurus_amqp_read_shortstr(&r, &out->content_type);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    if ((flags & ISURUS_AMQP_PROP_DELIVERY_MODE) != 0U) {
        out->has_delivery_mode = true;
        rc = isurus_amqp_read_u8(&r, &out->delivery_mode);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    if ((flags & ISURUS_AMQP_PROP_CORRELATION_ID) != 0U) {
        out->has_correlation_id = true;
        rc = isurus_amqp_read_shortstr(&r, &out->correlation_id);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    if ((flags & ISURUS_AMQP_PROP_MESSAGE_ID) != 0U) {
        out->has_message_id = true;
        rc = isurus_amqp_read_shortstr(&r, &out->message_id);
        if (rc != ISURUS_AMQP_OK) return rc;
    }
    return ISURUS_AMQP_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_AMQP_WIRE_H */
