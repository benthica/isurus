#ifndef ISURUS_KAFKA_WIRE_H
#define ISURUS_KAFKA_WIRE_H

/*
 * isurus_kafka_wire.h - Self-contained Apache Kafka binary wire protocol codec
 * in strict ISO C99.
 *
 * Implements:
 *   - Big-endian primitive readers/writers (i8/u8/i16/u16/i32/u32/i64/u64/bool)
 *   - Unsigned varints and ZigZag signed varint/varlong codecs
 *   - Kafka nullable strings/bytes, compact strings/bytes/arrays, tagged fields
 *   - Self-contained CRC32C (Castagnoli polynomial 0x82F63B78)
 *   - Size-prefixed frame header + RequestHeader v1/v2 + ResponseHeader v0/v1
 *   - ApiVersions (key 18) request/response (v0-v3)
 *   - Metadata (key 3) request/response (brokers + topic partitions, v1-v9)
 *   - RecordBatch v2 builder & parser (magic 2, CRC32C verification, headers)
 *   - Produce (key 0) request builder & response parser (v3-v8)
 *   - Fetch (key 1) request builder & response parser (v4-v11)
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
#define ISURUS_KAFKA_OK                    0
#define ISURUS_KAFKA_ERR_ARG             (-1)
#define ISURUS_KAFKA_ERR_BUFFER          (-2)
#define ISURUS_KAFKA_ERR_TRUNCATED       (-3)
#define ISURUS_KAFKA_ERR_OVERFLOW        (-4)
#define ISURUS_KAFKA_ERR_INVALID_LEN     (-5)
#define ISURUS_KAFKA_ERR_FRAME_TOO_LARGE (-6)
#define ISURUS_KAFKA_ERR_BAD_MAGIC       (-7)
#define ISURUS_KAFKA_ERR_BAD_CRC         (-8)
#define ISURUS_KAFKA_ERR_INVALID_TYPE    (-9)
#define ISURUS_KAFKA_ERR_UNSUPPORTED     (-10)
#define ISURUS_KAFKA_ERR_MALFORMED       (-11)

/* === Protocol Constants === */
#define ISURUS_KAFKA_API_PRODUCE           0
#define ISURUS_KAFKA_API_FETCH             1
#define ISURUS_KAFKA_API_LIST_OFFSETS      2
#define ISURUS_KAFKA_API_METADATA          3
#define ISURUS_KAFKA_API_API_VERSIONS      18

#define ISURUS_KAFKA_FRAME_HDR_LEN         4U
#define ISURUS_KAFKA_DEFAULT_MAX_FRAME_SZ  (64U * 1024U * 1024U) /* 64 MiB */
#define ISURUS_KAFKA_MAX_VARINT32_BYTES    5U
#define ISURUS_KAFKA_MAX_VARINT64_BYTES    10U
#define ISURUS_KAFKA_RECORD_BATCH_MAGIC_V2 2
#define ISURUS_KAFKA_RECORD_BATCH_HDR_LEN  61U
#define ISURUS_KAFKA_RECORD_BATCH_CRC_OFF  21U /* bytes from attributes..end */
#define ISURUS_KAFKA_RECORD_BATCH_LEN_OFF  12U /* batchLength starts after baseOffset+batchLength */

/* Common Kafka Error Codes (subset) */
#define ISURUS_KAFKA_ERRCODE_NONE          0

/* === Portable Integer Conversion Helpers === */
static inline int16_t isurus_kafka_u16_to_i16(uint16_t u) {
    if (u <= (uint16_t)INT16_MAX) {
        return (int16_t)u;
    }
    return (int16_t)(-(int32_t)(UINT16_MAX - u) - 1);
}

static inline int32_t isurus_kafka_u32_to_i32(uint32_t u) {
    if (u <= (uint32_t)INT32_MAX) {
        return (int32_t)u;
    }
    return -(int32_t)(UINT32_MAX - u) - 1;
}

static inline int64_t isurus_kafka_u64_to_i64(uint64_t u) {
    if (u <= (uint64_t)INT64_MAX) {
        return (int64_t)u;
    }
    return -(int64_t)(UINT64_MAX - u) - 1;
}

/* === ZigZag Codec === */
static inline uint32_t isurus_kafka_zigzag_encode32(int32_t v) {
    uint32_t u = (uint32_t)v;
    return (u << 1U) ^ (0U - (u >> 31U));
}

static inline int32_t isurus_kafka_zigzag_decode32(uint32_t z) {
    uint32_t u = (z >> 1U) ^ (0U - (z & 1U));
    return isurus_kafka_u32_to_i32(u);
}

static inline uint64_t isurus_kafka_zigzag_encode64(int64_t v) {
    uint64_t u = (uint64_t)v;
    return (u << 1U) ^ (0ULL - (u >> 63U));
}

static inline int64_t isurus_kafka_zigzag_decode64(uint64_t z) {
    uint64_t u = (z >> 1U) ^ (0ULL - (z & 1U));
    return isurus_kafka_u64_to_i64(u);
}

/* === Self-Contained CRC32C (Castagnoli 0x82F63B78, reflected) === */
static inline uint32_t isurus_kafka_crc32c_update(uint32_t crc, const uint8_t* data, size_t len) {
    static const uint32_t table[256] = {
        0x00000000U, 0xF26B8303U, 0xE13B70F7U, 0x1350F3F4U, 0xC79A971FU, 0x35F1141CU, 0x26A1E7E8U, 0xD4CA64EBU,
        0x8AD958CFU, 0x78B2DBCCU, 0x6BE22838U, 0x9989AB3BU, 0x4D43CFD0U, 0xBF284CD3U, 0xAC78BF27U, 0x5E133C24U,
        0x105EC76FU, 0xE235446CU, 0xF165B798U, 0x030E349BU, 0xD7C45070U, 0x25AFD373U, 0x36FF2087U, 0xC494A384U,
        0x9A879FA0U, 0x68EC1CA3U, 0x7BBCEF57U, 0x89D76C54U, 0x5D1D08BFU, 0xAF768BBCU, 0xBC267848U, 0x4E4DFB4BU,
        0x20BD8EDEU, 0xD2D60DDDU, 0xC186FE29U, 0x33ED7D2AU, 0xE72719C1U, 0x154C9AC2U, 0x061C6936U, 0xF477EA35U,
        0xAA64D611U, 0x580F5512U, 0x4B5FA6E6U, 0xB93425E5U, 0x6DFE410EU, 0x9F95C20DU, 0x8CC531F9U, 0x7EAEB2FAU,
        0x30E349B1U, 0xC288CAB2U, 0xD1D83946U, 0x23B3BA45U, 0xF779DEAEU, 0x05125DADU, 0x1642AE59U, 0xE4292D5AU,
        0xBA3A117EU, 0x4851927DU, 0x5B016189U, 0xA96AE28AU, 0x7DA08661U, 0x8FCB0562U, 0x9C9BF696U, 0x6EF07595U,
        0x417B1DBCU, 0xB3109EBFU, 0xA0406D4BU, 0x522BEE48U, 0x86E18AA3U, 0x748A09A0U, 0x67DAFA54U, 0x95B17957U,
        0xCBA24573U, 0x39C9C670U, 0x2A993584U, 0xD8F2B687U, 0x0C38D26CU, 0xFE53516FU, 0xED03A29BU, 0x1F682198U,
        0x5125DAD3U, 0xA34E59D0U, 0xB01EAA24U, 0x42752927U, 0x96BF4DCCU, 0x64D4CECFU, 0x77843D3BU, 0x85EFBE38U,
        0xDBFC821CU, 0x2997011FU, 0x3AC7F2EBU, 0xC8AC71E8U, 0x1C661503U, 0xEE0D9600U, 0xFD5D65F4U, 0x0F36E6F7U,
        0x61C69362U, 0x93AD1061U, 0x80FDE395U, 0x72966096U, 0xA65C047DU, 0x5437877EU, 0x4767748AU, 0xB50CF789U,
        0xEB1FCBADU, 0x197448AEU, 0x0A24BB5AU, 0xF84F3859U, 0x2C855CB2U, 0xDEEEDFB1U, 0xCDBE2C45U, 0x3FD5AF46U,
        0x7198540DU, 0x83F3D70EU, 0x90A324FAU, 0x62C8A7F9U, 0xB602C312U, 0x44694011U, 0x5739B3E5U, 0xA55230E6U,
        0xFB410CC2U, 0x092A8FC1U, 0x1A7A7C35U, 0xE811FF36U, 0x3CDB9BDDU, 0xCEB018DEU, 0xDDE0EB2AU, 0x2F8B6829U,
        0x82F63B78U, 0x709DB87BU, 0x63CD4B8FU, 0x91A6C88CU, 0x456CAC67U, 0xB7072F64U, 0xA457DC90U, 0x563C5F93U,
        0x082F63B7U, 0xFA44E0B4U, 0xE9141340U, 0x1B7F9043U, 0xCFB5F4A8U, 0x3DDE77ABU, 0x2E8E845FU, 0xDCE5075CU,
        0x92A8FC17U, 0x60C37F14U, 0x73938CE0U, 0x81F80FE3U, 0x55326B08U, 0xA759E80BU, 0xB4091BFFU, 0x466298FCU,
        0x1871A4D8U, 0xEA1A27DBU, 0xF94AD42FU, 0x0B21572CU, 0xDFEB33C7U, 0x2D80B0C4U, 0x3ED04330U, 0xCCBBC033U,
        0xA24BB5A6U, 0x502036A5U, 0x4370C551U, 0xB11B4652U, 0x65D122B9U, 0x97BAA1BAU, 0x84EA524EU, 0x7681D14DU,
        0x2892ED69U, 0xDAF96E6AU, 0xC9A99D9EU, 0x3BC21E9DU, 0xEF087A76U, 0x1D63F975U, 0x0E330A81U, 0xFC588982U,
        0xB21572C9U, 0x407EF1CAU, 0x532E023EU, 0xA145813DU, 0x758FE5D6U, 0x87E466D5U, 0x94B49521U, 0x66DF1622U,
        0x38CC2A06U, 0xCAA7A905U, 0xD9F75AF1U, 0x2B9CD9F2U, 0xFF56BD19U, 0x0D3D3E1AU, 0x1E6DCDEEU, 0xEC064EEDU,
        0xC38D26C4U, 0x31E6A5C7U, 0x22B65633U, 0xD0DDD530U, 0x0417B1DBU, 0xF67C32D8U, 0xE52CC12CU, 0x1747422FU,
        0x49547E0BU, 0xBB3FFD08U, 0xA86F0EFCU, 0x5A048DFFU, 0x8ECEE914U, 0x7CA56A17U, 0x6FF599E3U, 0x9D9E1AE0U,
        0xD3D3E1ABU, 0x21B862A8U, 0x32E8915CU, 0xC083125FU, 0x144976B4U, 0xE622F5B7U, 0xF5720643U, 0x07198540U,
        0x590AB964U, 0xAB613A67U, 0xB831C993U, 0x4A5A4A90U, 0x9E902E7BU, 0x6CFBAD78U, 0x7FAB5E8CU, 0x8DC0DD8FU,
        0xE330A81AU, 0x115B2B19U, 0x020BD8EDU, 0xF0605BEEU, 0x24AA3F05U, 0xD6C1BC06U, 0xC5914FF2U, 0x37FACCF1U,
        0x69E9F0D5U, 0x9B8273D6U, 0x88D28022U, 0x7AB90321U, 0xAE7367CAU, 0x5C18E4C9U, 0x4F48173DU, 0xBD23943EU,
        0xF36E6F75U, 0x0105EC76U, 0x12551F82U, 0xE03E9C81U, 0x34F4F86AU, 0xC69F7B69U, 0xD5CF889DU, 0x27A40B9EU,
        0x79B737BAU, 0x8BDCB4B9U, 0x988C474DU, 0x6AE7C44EU, 0xBE2DA0A5U, 0x4C4623A6U, 0x5F16D052U, 0xAD7D5351U
    };
    size_t i;
    uint32_t c = crc ^ 0xFFFFFFFFU;
    if (data == NULL && len > 0U) {
        return crc;
    }
    for (i = 0U; i < len; i++) {
        c = table[(c ^ (uint32_t)data[i]) & 0xFFU] ^ (c >> 8U);
    }
    return c ^ 0xFFFFFFFFU;
}

static inline uint32_t isurus_kafka_crc32c(const uint8_t* data, size_t len) {
    return isurus_kafka_crc32c_update(0U, data, len);
}

/* === Buffer Writer & Reader === */
typedef struct {
    uint8_t* data;
    size_t   cap;
    size_t   pos;
} isurus_kafka_writer_t;

typedef struct {
    const uint8_t* data;
    size_t         len;
    size_t         pos;
} isurus_kafka_reader_t;

typedef struct {
    const char* data;
    size_t      len;
    bool        is_null;
} isurus_kafka_str_t;

typedef struct {
    const uint8_t* data;
    size_t         len;
    bool           is_null;
} isurus_kafka_bytes_t;

static inline void isurus_kafka_writer_init(isurus_kafka_writer_t* w, uint8_t* buf, size_t cap) {
    w->data = buf;
    w->cap = cap;
    w->pos = 0U;
}

static inline void isurus_kafka_reader_init(isurus_kafka_reader_t* r, const uint8_t* buf, size_t len) {
    r->data = buf;
    r->len = len;
    r->pos = 0U;
}

static inline size_t isurus_kafka_reader_remaining(const isurus_kafka_reader_t* r) {
    if (r == NULL || r->pos > r->len) {
        return 0U;
    }
    return r->len - r->pos;
}

static inline bool isurus_kafka_writer_valid(const isurus_kafka_writer_t* w) {
    return w != NULL && !(w->data == NULL && w->cap > 0U) && w->pos <= w->cap;
}

static inline bool isurus_kafka_reader_valid(const isurus_kafka_reader_t* r) {
    return r != NULL && !(r->data == NULL && r->len > 0U) && r->pos <= r->len;
}

/* === Big-Endian Primitive Writers === */
static inline int isurus_kafka_write_u8(isurus_kafka_writer_t* w, uint8_t v) {
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (w->cap - w->pos < 1U) {
        return ISURUS_KAFKA_ERR_BUFFER;
    }
    w->data[w->pos++] = v;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_i8(isurus_kafka_writer_t* w, int8_t v) {
    return isurus_kafka_write_u8(w, (uint8_t)v);
}

static inline int isurus_kafka_write_bool(isurus_kafka_writer_t* w, bool v) {
    return isurus_kafka_write_u8(w, v ? 1U : 0U);
}

static inline int isurus_kafka_write_u16(isurus_kafka_writer_t* w, uint16_t v) {
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (w->cap - w->pos < 2U) {
        return ISURUS_KAFKA_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_i16(isurus_kafka_writer_t* w, int16_t v) {
    return isurus_kafka_write_u16(w, (uint16_t)v);
}

static inline int isurus_kafka_write_u32(isurus_kafka_writer_t* w, uint32_t v) {
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (w->cap - w->pos < 4U) {
        return ISURUS_KAFKA_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_i32(isurus_kafka_writer_t* w, int32_t v) {
    return isurus_kafka_write_u32(w, (uint32_t)v);
}

static inline int isurus_kafka_write_u64(isurus_kafka_writer_t* w, uint64_t v) {
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (w->cap - w->pos < 8U) {
        return ISURUS_KAFKA_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 56U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 48U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 40U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 32U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_i64(isurus_kafka_writer_t* w, int64_t v) {
    return isurus_kafka_write_u64(w, (uint64_t)v);
}

static inline void isurus_kafka_put_u32_be(uint8_t* dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static inline int isurus_kafka_write_raw(isurus_kafka_writer_t* w, const uint8_t* data, size_t len) {
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (len > 0U && data == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (w->cap - w->pos < len) {
        return ISURUS_KAFKA_ERR_BUFFER;
    }
    if (len > 0U) {
        memcpy(w->data + w->pos, data, len);
        w->pos += len;
    }
    return ISURUS_KAFKA_OK;
}

/* === Big-Endian Primitive Readers === */
static inline int isurus_kafka_read_u8(isurus_kafka_reader_t* r, uint8_t* out) {
    if (!isurus_kafka_reader_valid(r) || out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (isurus_kafka_reader_remaining(r) < 1U) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    *out = r->data[r->pos++];
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_i8(isurus_kafka_reader_t* r, int8_t* out) {
    uint8_t u = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_u8(r, &u);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = (u <= 127U) ? (int8_t)u : (int8_t)(-(int32_t)(255U - u) - 1);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_bool(isurus_kafka_reader_t* r, bool* out) {
    uint8_t u = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_u8(r, &u);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = (u != 0U);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_u16(isurus_kafka_reader_t* r, uint16_t* out) {
    if (!isurus_kafka_reader_valid(r) || out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (isurus_kafka_reader_remaining(r) < 2U) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    *out = (uint16_t)(((uint16_t)r->data[r->pos] << 8U) | (uint16_t)r->data[r->pos + 1U]);
    r->pos += 2U;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_i16(isurus_kafka_reader_t* r, int16_t* out) {
    uint16_t u = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_u16(r, &u);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = isurus_kafka_u16_to_i16(u);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_u32(isurus_kafka_reader_t* r, uint32_t* out) {
    if (!isurus_kafka_reader_valid(r) || out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (isurus_kafka_reader_remaining(r) < 4U) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    *out = ((uint32_t)r->data[r->pos] << 24U)
         | ((uint32_t)r->data[r->pos + 1U] << 16U)
         | ((uint32_t)r->data[r->pos + 2U] << 8U)
         | (uint32_t)r->data[r->pos + 3U];
    r->pos += 4U;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_i32(isurus_kafka_reader_t* r, int32_t* out) {
    uint32_t u = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_u32(r, &u);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = isurus_kafka_u32_to_i32(u);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_u64(isurus_kafka_reader_t* r, uint64_t* out) {
    if (!isurus_kafka_reader_valid(r) || out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (isurus_kafka_reader_remaining(r) < 8U) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    *out = ((uint64_t)r->data[r->pos] << 56U)
         | ((uint64_t)r->data[r->pos + 1U] << 48U)
         | ((uint64_t)r->data[r->pos + 2U] << 40U)
         | ((uint64_t)r->data[r->pos + 3U] << 32U)
         | ((uint64_t)r->data[r->pos + 4U] << 24U)
         | ((uint64_t)r->data[r->pos + 5U] << 16U)
         | ((uint64_t)r->data[r->pos + 6U] << 8U)
         | (uint64_t)r->data[r->pos + 7U];
    r->pos += 8U;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_i64(isurus_kafka_reader_t* r, int64_t* out) {
    uint64_t u = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_u64(r, &u);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = isurus_kafka_u64_to_i64(u);
    return ISURUS_KAFKA_OK;
}

/* === Varint / Varlong Codecs === */
static inline int isurus_kafka_write_uvarint64(isurus_kafka_writer_t* w, uint64_t value) {
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    do {
        uint8_t byte;
        if (w->pos >= w->cap) {
            return ISURUS_KAFKA_ERR_BUFFER;
        }
        byte = (uint8_t)(value & 0x7FU);
        value >>= 7U;
        if (value != 0U) {
            byte |= 0x80U;
        }
        w->data[w->pos++] = byte;
    } while (value != 0U);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_uvarint32(isurus_kafka_writer_t* w, uint32_t value) {
    return isurus_kafka_write_uvarint64(w, (uint64_t)value);
}

static inline int isurus_kafka_write_varint(isurus_kafka_writer_t* w, int32_t value) {
    return isurus_kafka_write_uvarint32(w, isurus_kafka_zigzag_encode32(value));
}

static inline int isurus_kafka_write_varlong(isurus_kafka_writer_t* w, int64_t value) {
    return isurus_kafka_write_uvarint64(w, isurus_kafka_zigzag_encode64(value));
}

static inline int isurus_kafka_read_uvarint64(isurus_kafka_reader_t* r, uint64_t* out) {
    uint64_t result = 0U;
    unsigned int i;
    if (!isurus_kafka_reader_valid(r) || out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    for (i = 0U; i < ISURUS_KAFKA_MAX_VARINT64_BYTES; i++) {
        uint8_t byte;
        if (r->pos >= r->len) {
            return ISURUS_KAFKA_ERR_TRUNCATED;
        }
        byte = r->data[r->pos++];
        if (i == (ISURUS_KAFKA_MAX_VARINT64_BYTES - 1U) && byte > 0x01U) {
            return ISURUS_KAFKA_ERR_OVERFLOW;
        }
        result |= ((uint64_t)(byte & 0x7FU)) << (i * 7U);
        if ((byte & 0x80U) == 0U) {
            *out = result;
            return ISURUS_KAFKA_OK;
        }
    }
    return ISURUS_KAFKA_ERR_OVERFLOW;
}

static inline int isurus_kafka_read_uvarint32(isurus_kafka_reader_t* r, uint32_t* out) {
    uint32_t result = 0U;
    unsigned int i;
    if (!isurus_kafka_reader_valid(r) || out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    for (i = 0U; i < ISURUS_KAFKA_MAX_VARINT32_BYTES; i++) {
        uint8_t byte;
        if (r->pos >= r->len) {
            return ISURUS_KAFKA_ERR_TRUNCATED;
        }
        byte = r->data[r->pos++];
        if (i == (ISURUS_KAFKA_MAX_VARINT32_BYTES - 1U) && byte > 0x0FU) {
            return ISURUS_KAFKA_ERR_OVERFLOW;
        }
        result |= ((uint32_t)(byte & 0x7FU)) << (i * 7U);
        if ((byte & 0x80U) == 0U) {
            *out = result;
            return ISURUS_KAFKA_OK;
        }
    }
    return ISURUS_KAFKA_ERR_OVERFLOW;
}

static inline int isurus_kafka_read_varint(isurus_kafka_reader_t* r, int32_t* out) {
    uint32_t z = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_uvarint32(r, &z);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = isurus_kafka_zigzag_decode32(z);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_varlong(isurus_kafka_reader_t* r, int64_t* out) {
    uint64_t z = 0U;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_uvarint64(r, &z);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    *out = isurus_kafka_zigzag_decode64(z);
    return ISURUS_KAFKA_OK;
}

/* === Kafka Strings, Bytes, Arrays & Tagged Fields === */
static inline int isurus_kafka_write_string(isurus_kafka_writer_t* w, const char* s, size_t len) {
    int rc;
    if (len > (size_t)INT16_MAX) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    if (len > 0U && s == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_write_i16(w, (int16_t)len);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    return isurus_kafka_write_raw(w, (const uint8_t*)s, len);
}

static inline int isurus_kafka_write_nullable_string(isurus_kafka_writer_t* w, const char* s, size_t len) {
    if (s == NULL) {
        return isurus_kafka_write_i16(w, -1);
    }
    return isurus_kafka_write_string(w, s, len);
}

static inline int isurus_kafka_read_nullable_string(isurus_kafka_reader_t* r, isurus_kafka_str_t* out) {
    int16_t len = 0;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_i16(r, &len);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (len == -1) {
        out->data = NULL;
        out->len = 0U;
        out->is_null = true;
        return ISURUS_KAFKA_OK;
    }
    if (len < -1) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    if ((size_t)len > isurus_kafka_reader_remaining(r)) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    out->data = (const char*)(r->data + r->pos);
    out->len = (size_t)len;
    out->is_null = false;
    r->pos += (size_t)len;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_string(isurus_kafka_reader_t* r, isurus_kafka_str_t* out) {
    int rc = isurus_kafka_read_nullable_string(r, out);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (out->is_null) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_bytes(isurus_kafka_writer_t* w, const uint8_t* data, size_t len) {
    int rc;
    if (len > (size_t)INT32_MAX) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    if (len > 0U && data == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_write_i32(w, (int32_t)len);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    return isurus_kafka_write_raw(w, data, len);
}

static inline int isurus_kafka_write_nullable_bytes(isurus_kafka_writer_t* w, const uint8_t* data, size_t len) {
    if (data == NULL) {
        return isurus_kafka_write_i32(w, -1);
    }
    return isurus_kafka_write_bytes(w, data, len);
}

static inline int isurus_kafka_read_nullable_bytes(isurus_kafka_reader_t* r, isurus_kafka_bytes_t* out) {
    int32_t len = 0;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_i32(r, &len);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (len == -1) {
        out->data = NULL;
        out->len = 0U;
        out->is_null = true;
        return ISURUS_KAFKA_OK;
    }
    if (len < -1) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    if ((size_t)len > isurus_kafka_reader_remaining(r)) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    out->data = r->data + r->pos;
    out->len = (size_t)len;
    out->is_null = false;
    r->pos += (size_t)len;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_compact_string(isurus_kafka_writer_t* w, const char* s, size_t len) {
    int rc;
    if (len >= (size_t)UINT32_MAX) {
        return ISURUS_KAFKA_ERR_OVERFLOW;
    }
    if (len > 0U && s == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_write_uvarint32(w, (uint32_t)(len + 1U));
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    return isurus_kafka_write_raw(w, (const uint8_t*)s, len);
}

static inline int isurus_kafka_write_compact_nullable_string(isurus_kafka_writer_t* w, const char* s, size_t len) {
    if (s == NULL) {
        return isurus_kafka_write_uvarint32(w, 0U);
    }
    return isurus_kafka_write_compact_string(w, s, len);
}

static inline int isurus_kafka_read_compact_nullable_string(isurus_kafka_reader_t* r, isurus_kafka_str_t* out) {
    uint32_t encoded = 0U;
    size_t len;
    int rc;
    if (out == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_uvarint32(r, &encoded);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (encoded == 0U) {
        out->data = NULL;
        out->len = 0U;
        out->is_null = true;
        return ISURUS_KAFKA_OK;
    }
    len = (size_t)(encoded - 1U);
    if (len > isurus_kafka_reader_remaining(r)) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    out->data = (const char*)(r->data + r->pos);
    out->len = len;
    out->is_null = false;
    r->pos += len;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_read_compact_string(isurus_kafka_reader_t* r, isurus_kafka_str_t* out) {
    int rc = isurus_kafka_read_compact_nullable_string(r, out);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (out->is_null) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_compact_array_len(isurus_kafka_writer_t* w, int32_t count) {
    if (count < -1) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    if (count == -1) {
        return isurus_kafka_write_uvarint32(w, 0U);
    }
    if (count == INT32_MAX) {
        return ISURUS_KAFKA_ERR_OVERFLOW;
    }
    return isurus_kafka_write_uvarint32(w, (uint32_t)count + 1U);
}

static inline int isurus_kafka_read_compact_array_len(isurus_kafka_reader_t* r, int32_t* out_count) {
    uint32_t encoded = 0U;
    int rc;
    if (out_count == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_uvarint32(r, &encoded);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (encoded == 0U) {
        *out_count = -1;
        return ISURUS_KAFKA_OK;
    }
    if (encoded - 1U > (uint32_t)INT32_MAX) {
        return ISURUS_KAFKA_ERR_OVERFLOW;
    }
    *out_count = (int32_t)(encoded - 1U);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_empty_tags(isurus_kafka_writer_t* w) {
    return isurus_kafka_write_u8(w, 0U);
}

static inline int isurus_kafka_skip_tagged_fields(isurus_kafka_reader_t* r) {
    uint32_t count = 0U;
    uint32_t i;
    int rc = isurus_kafka_read_uvarint32(r, &count);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    for (i = 0U; i < count; i++) {
        uint32_t tag = 0U;
        uint32_t size = 0U;
        rc = isurus_kafka_read_uvarint32(r, &tag);
        if (rc != ISURUS_KAFKA_OK) {
            return rc;
        }
        (void)tag;
        rc = isurus_kafka_read_uvarint32(r, &size);
        if (rc != ISURUS_KAFKA_OK) {
            return rc;
        }
        if ((size_t)size > isurus_kafka_reader_remaining(r)) {
            return ISURUS_KAFKA_ERR_TRUNCATED;
        }
        r->pos += (size_t)size;
    }
    return ISURUS_KAFKA_OK;
}

/* === Size-Prefixed Framing & Headers === */
typedef struct {
    uint32_t       size;      /* Payload size following the 4-byte prefix */
    const uint8_t* payload;   /* Points inside caller buffer */
    size_t         total_len; /* 4 + size */
} isurus_kafka_frame_t;

typedef struct {
    int16_t            api_key;
    int16_t            api_version;
    int32_t            correlation_id;
    isurus_kafka_str_t client_id;
} isurus_kafka_request_header_t;

static inline int isurus_kafka_begin_frame(isurus_kafka_writer_t* w, size_t* size_pos) {
    if (!isurus_kafka_writer_valid(w) || size_pos == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    *size_pos = w->pos;
    return isurus_kafka_write_u32(w, 0U);
}

static inline int isurus_kafka_end_frame(isurus_kafka_writer_t* w, size_t size_pos, uint32_t max_frame_size) {
    size_t frame_bytes;
    if (!isurus_kafka_writer_valid(w)) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (size_pos > w->pos || w->pos - size_pos < ISURUS_KAFKA_FRAME_HDR_LEN) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    frame_bytes = w->pos - size_pos - ISURUS_KAFKA_FRAME_HDR_LEN;
    if (frame_bytes > (size_t)INT32_MAX ||
        (max_frame_size > 0U && frame_bytes > (size_t)max_frame_size)) {
        return ISURUS_KAFKA_ERR_FRAME_TOO_LARGE;
    }
    isurus_kafka_put_u32_be(w->data + size_pos, (uint32_t)frame_bytes);
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_decode_frame(const uint8_t* buf, size_t buf_len,
                                            uint32_t max_frame_size,
                                            isurus_kafka_frame_t* out,
                                            size_t* consumed) {
    isurus_kafka_reader_t r;
    int32_t signed_size = 0;
    uint32_t size;
    int rc;
    if (buf == NULL || out == NULL || consumed == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (buf_len < ISURUS_KAFKA_FRAME_HDR_LEN) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    isurus_kafka_reader_init(&r, buf, buf_len);
    rc = isurus_kafka_read_i32(&r, &signed_size);
    if (rc != ISURUS_KAFKA_OK) {
        return rc;
    }
    if (signed_size < 0) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    size = (uint32_t)signed_size;
    if (max_frame_size > 0U && size > max_frame_size) {
        return ISURUS_KAFKA_ERR_FRAME_TOO_LARGE;
    }
    if ((size_t)size > buf_len - ISURUS_KAFKA_FRAME_HDR_LEN) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    out->size = size;
    out->payload = buf + ISURUS_KAFKA_FRAME_HDR_LEN;
    out->total_len = ISURUS_KAFKA_FRAME_HDR_LEN + (size_t)size;
    *consumed = out->total_len;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_write_request_header_v1(isurus_kafka_writer_t* w,
                                                       int16_t api_key,
                                                       int16_t api_version,
                                                       int32_t correlation_id,
                                                       const char* client_id,
                                                       size_t client_id_len) {
    int rc;
    rc = isurus_kafka_write_i16(w, api_key);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i16(w, api_version);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(w, correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    return isurus_kafka_write_nullable_string(w, client_id, client_id_len);
}

static inline int isurus_kafka_write_request_header_v2(isurus_kafka_writer_t* w,
                                                       int16_t api_key,
                                                       int16_t api_version,
                                                       int32_t correlation_id,
                                                       const char* client_id,
                                                       size_t client_id_len) {
    int rc = isurus_kafka_write_request_header_v1(w, api_key, api_version,
                                                  correlation_id, client_id, client_id_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    return isurus_kafka_write_empty_tags(w);
}

static inline int isurus_kafka_read_request_header_v1(isurus_kafka_reader_t* r,
                                                      isurus_kafka_request_header_t* out) {
    int rc;
    if (out == NULL) return ISURUS_KAFKA_ERR_ARG;
    rc = isurus_kafka_read_i16(r, &out->api_key);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i16(r, &out->api_version);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(r, &out->correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    return isurus_kafka_read_nullable_string(r, &out->client_id);
}

static inline int isurus_kafka_read_request_header_v2(isurus_kafka_reader_t* r,
                                                      isurus_kafka_request_header_t* out) {
    int rc = isurus_kafka_read_request_header_v1(r, out);
    if (rc != ISURUS_KAFKA_OK) return rc;
    return isurus_kafka_skip_tagged_fields(r);
}

static inline int isurus_kafka_read_response_header_v0(isurus_kafka_reader_t* r,
                                                       int32_t* out_correlation_id) {
    return isurus_kafka_read_i32(r, out_correlation_id);
}

static inline int isurus_kafka_read_response_header_v1(isurus_kafka_reader_t* r,
                                                       int32_t* out_correlation_id) {
    int rc = isurus_kafka_read_i32(r, out_correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    return isurus_kafka_skip_tagged_fields(r);
}

/* === ApiVersions (Key 18) === */
typedef struct {
    int16_t api_key;
    int16_t min_version;
    int16_t max_version;
} isurus_kafka_api_version_t;

typedef struct {
    int32_t correlation_id;
    int16_t error_code;
    size_t  api_count;
    int32_t throttle_time_ms;
} isurus_kafka_api_versions_resp_t;

static inline int isurus_kafka_encode_api_versions_req(uint8_t* out, size_t out_cap, size_t* out_len,
                                                       int16_t api_version, int32_t correlation_id,
                                                       const char* client_id, size_t client_id_len,
                                                       const char* software_name, size_t software_name_len,
                                                       const char* software_ver, size_t software_ver_len) {
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    int rc;
    if (out == NULL || out_len == NULL || api_version < 0 || api_version > 3) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    isurus_kafka_writer_init(&w, out, out_cap);
    rc = isurus_kafka_begin_frame(&w, &size_pos);
    if (rc != ISURUS_KAFKA_OK) return rc;

    if (api_version >= 3) {
        rc = isurus_kafka_write_request_header_v2(&w, ISURUS_KAFKA_API_API_VERSIONS, api_version,
                                                  correlation_id, client_id, client_id_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_compact_string(&w, software_name ? software_name : "",
                                               software_name ? software_name_len : 0U);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_compact_string(&w, software_ver ? software_ver : "",
                                               software_ver ? software_ver_len : 0U);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_empty_tags(&w);
        if (rc != ISURUS_KAFKA_OK) return rc;
    } else {
        rc = isurus_kafka_write_request_header_v1(&w, ISURUS_KAFKA_API_API_VERSIONS, api_version,
                                                  correlation_id, client_id, client_id_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_end_frame(&w, size_pos, ISURUS_KAFKA_DEFAULT_MAX_FRAME_SZ);
    if (rc != ISURUS_KAFKA_OK) return rc;
    *out_len = w.pos;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_encode_api_versions_resp(uint8_t* out, size_t out_cap, size_t* out_len,
                                                        int16_t api_version, int32_t correlation_id,
                                                        int16_t error_code,
                                                        const isurus_kafka_api_version_t* apis, size_t api_count,
                                                        int32_t throttle_time_ms) {
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    size_t i;
    int rc;
    if (out == NULL || out_len == NULL || api_version < 0 || api_version > 3) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (api_count > 0U && apis == NULL) return ISURUS_KAFKA_ERR_ARG;
    if (api_count > (size_t)INT32_MAX - 1U) return ISURUS_KAFKA_ERR_OVERFLOW;

    isurus_kafka_writer_init(&w, out, out_cap);
    rc = isurus_kafka_begin_frame(&w, &size_pos);
    if (rc != ISURUS_KAFKA_OK) return rc;
    /* Note: ApiVersions response ALWAYS uses ResponseHeader v0 even for v3+ per Kafka spec. */
    rc = isurus_kafka_write_i32(&w, correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i16(&w, error_code);
    if (rc != ISURUS_KAFKA_OK) return rc;

    if (api_version >= 3) {
        rc = isurus_kafka_write_compact_array_len(&w, (int32_t)api_count);
    } else {
        rc = isurus_kafka_write_i32(&w, (int32_t)api_count);
    }
    if (rc != ISURUS_KAFKA_OK) return rc;

    for (i = 0U; i < api_count; i++) {
        rc = isurus_kafka_write_i16(&w, apis[i].api_key);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_i16(&w, apis[i].min_version);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_i16(&w, apis[i].max_version);
        if (rc != ISURUS_KAFKA_OK) return rc;
        if (api_version >= 3) {
            rc = isurus_kafka_write_empty_tags(&w);
            if (rc != ISURUS_KAFKA_OK) return rc;
        }
    }

    if (api_version >= 1) {
        rc = isurus_kafka_write_i32(&w, throttle_time_ms);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    if (api_version >= 3) {
        rc = isurus_kafka_write_empty_tags(&w);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_end_frame(&w, size_pos, ISURUS_KAFKA_DEFAULT_MAX_FRAME_SZ);
    if (rc != ISURUS_KAFKA_OK) return rc;
    *out_len = w.pos;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_decode_api_versions_resp(const uint8_t* frame_payload, size_t payload_len,
                                                        int16_t api_version,
                                                        isurus_kafka_api_versions_resp_t* out_hdr,
                                                        isurus_kafka_api_version_t* out_apis, size_t apis_cap) {
    isurus_kafka_reader_t r;
    int32_t count = 0;
    int32_t i;
    int rc;
    if (frame_payload == NULL || out_hdr == NULL || api_version < 0 || api_version > 3) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (apis_cap > 0U && out_apis == NULL) return ISURUS_KAFKA_ERR_ARG;

    isurus_kafka_reader_init(&r, frame_payload, payload_len);
    rc = isurus_kafka_read_response_header_v0(&r, &out_hdr->correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i16(&r, &out_hdr->error_code);
    if (rc != ISURUS_KAFKA_OK) return rc;

    if (api_version >= 3) {
        rc = isurus_kafka_read_compact_array_len(&r, &count);
    } else {
        rc = isurus_kafka_read_i32(&r, &count);
    }
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (count < 0) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    out_hdr->api_count = (size_t)count;
    out_hdr->throttle_time_ms = 0;

    for (i = 0; i < count; i++) {
        isurus_kafka_api_version_t entry;
        rc = isurus_kafka_read_i16(&r, &entry.api_key);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_i16(&r, &entry.min_version);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_i16(&r, &entry.max_version);
        if (rc != ISURUS_KAFKA_OK) return rc;
        if (api_version >= 3) {
            rc = isurus_kafka_skip_tagged_fields(&r);
            if (rc != ISURUS_KAFKA_OK) return rc;
        }
        if ((size_t)i < apis_cap) {
            out_apis[i] = entry;
        }
    }

    if (api_version >= 1) {
        rc = isurus_kafka_read_i32(&r, &out_hdr->throttle_time_ms);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    if (api_version >= 3) {
        rc = isurus_kafka_skip_tagged_fields(&r);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    return ISURUS_KAFKA_OK;
}

/* === Metadata (Key 3) === */
typedef struct {
    int32_t            node_id;
    isurus_kafka_str_t host;
    int32_t            port;
    isurus_kafka_str_t rack;
} isurus_kafka_broker_t;

typedef struct {
    int16_t error_code;
    int32_t partition_index;
    int32_t leader_id;
    int32_t leader_epoch;
    size_t  replica_count;
    size_t  isr_count;
    size_t  offline_count;
} isurus_kafka_partition_meta_t;

typedef struct {
    int16_t            error_code;
    isurus_kafka_str_t name;
    bool               is_internal;
    size_t             partition_count;
} isurus_kafka_topic_meta_t;

typedef struct {
    int32_t            correlation_id;
    int32_t            throttle_time_ms;
    size_t             broker_count;
    isurus_kafka_str_t cluster_id;
    int32_t            controller_id;
    size_t             topic_count;
} isurus_kafka_metadata_resp_t;

static inline int isurus_kafka_encode_metadata_req(uint8_t* out, size_t out_cap, size_t* out_len,
                                                   int16_t api_version, int32_t correlation_id,
                                                   const char* client_id, size_t client_id_len,
                                                   const char* const* topics, size_t topic_count,
                                                   bool allow_auto_topic_creation) {
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    size_t i;
    int rc;
    if (out == NULL || out_len == NULL || api_version < 1 || api_version > 8) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (topic_count > 0U && topics == NULL) return ISURUS_KAFKA_ERR_ARG;
    if (topic_count > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_OVERFLOW;

    isurus_kafka_writer_init(&w, out, out_cap);
    rc = isurus_kafka_begin_frame(&w, &size_pos);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_request_header_v1(&w, ISURUS_KAFKA_API_METADATA, api_version,
                                              correlation_id, client_id, client_id_len);
    if (rc != ISURUS_KAFKA_OK) return rc;

    if (topics == NULL) {
        /* Nullable array = -1 means request metadata for all topics. */
        rc = isurus_kafka_write_i32(&w, -1);
        if (rc != ISURUS_KAFKA_OK) return rc;
    } else {
        rc = isurus_kafka_write_i32(&w, (int32_t)topic_count);
        if (rc != ISURUS_KAFKA_OK) return rc;
        for (i = 0U; i < topic_count; i++) {
            const char* name = topics[i];
            if (name == NULL) return ISURUS_KAFKA_ERR_ARG;
            rc = isurus_kafka_write_string(&w, name, strlen(name));
            if (rc != ISURUS_KAFKA_OK) return rc;
        }
    }

    if (api_version >= 4) {
        rc = isurus_kafka_write_bool(&w, allow_auto_topic_creation);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    if (api_version >= 8) {
        rc = isurus_kafka_write_bool(&w, false); /* include_cluster_authorized_operations */
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_bool(&w, false); /* include_topic_authorized_operations */
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_end_frame(&w, size_pos, ISURUS_KAFKA_DEFAULT_MAX_FRAME_SZ);
    if (rc != ISURUS_KAFKA_OK) return rc;
    *out_len = w.pos;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_decode_metadata_resp(const uint8_t* frame_payload, size_t payload_len,
                                                    int16_t api_version,
                                                    isurus_kafka_metadata_resp_t* out_hdr,
                                                    isurus_kafka_broker_t* out_brokers, size_t brokers_cap,
                                                    isurus_kafka_topic_meta_t* out_topics, size_t topics_cap,
                                                    isurus_kafka_partition_meta_t* out_parts, size_t parts_cap,
                                                    size_t* out_total_parts) {
    isurus_kafka_reader_t r;
    int32_t count = 0;
    int32_t i;
    size_t parts_seen = 0U;
    int rc;
    if (frame_payload == NULL || out_hdr == NULL || api_version < 1 || api_version > 8) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (brokers_cap > 0U && out_brokers == NULL) return ISURUS_KAFKA_ERR_ARG;
    if (topics_cap > 0U && out_topics == NULL) return ISURUS_KAFKA_ERR_ARG;
    if (parts_cap > 0U && out_parts == NULL) return ISURUS_KAFKA_ERR_ARG;

    memset(out_hdr, 0, sizeof(*out_hdr));
    out_hdr->controller_id = -1;
    out_hdr->cluster_id.is_null = true;

    isurus_kafka_reader_init(&r, frame_payload, payload_len);
    rc = isurus_kafka_read_response_header_v0(&r, &out_hdr->correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (api_version >= 3) {
        rc = isurus_kafka_read_i32(&r, &out_hdr->throttle_time_ms);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_read_i32(&r, &count);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (count < 0) return ISURUS_KAFKA_ERR_INVALID_LEN;
    out_hdr->broker_count = (size_t)count;

    for (i = 0; i < count; i++) {
        isurus_kafka_broker_t b;
        memset(&b, 0, sizeof(b));
        b.rack.is_null = true;
        rc = isurus_kafka_read_i32(&r, &b.node_id);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_string(&r, &b.host);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_i32(&r, &b.port);
        if (rc != ISURUS_KAFKA_OK) return rc;
        if (api_version >= 1) {
            rc = isurus_kafka_read_nullable_string(&r, &b.rack);
            if (rc != ISURUS_KAFKA_OK) return rc;
        }
        if ((size_t)i < brokers_cap) {
            out_brokers[i] = b;
        }
    }

    if (api_version >= 2) {
        rc = isurus_kafka_read_nullable_string(&r, &out_hdr->cluster_id);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    if (api_version >= 1) {
        rc = isurus_kafka_read_i32(&r, &out_hdr->controller_id);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_read_i32(&r, &count);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (count < 0) return ISURUS_KAFKA_ERR_INVALID_LEN;
    out_hdr->topic_count = (size_t)count;

    for (i = 0; i < count; i++) {
        isurus_kafka_topic_meta_t t;
        int32_t pcount = 0;
        int32_t p;
        memset(&t, 0, sizeof(t));
        rc = isurus_kafka_read_i16(&r, &t.error_code);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_string(&r, &t.name);
        if (rc != ISURUS_KAFKA_OK) return rc;
        if (api_version >= 1) {
            rc = isurus_kafka_read_bool(&r, &t.is_internal);
            if (rc != ISURUS_KAFKA_OK) return rc;
        }
        rc = isurus_kafka_read_i32(&r, &pcount);
        if (rc != ISURUS_KAFKA_OK) return rc;
        if (pcount < 0) return ISURUS_KAFKA_ERR_INVALID_LEN;
        t.partition_count = (size_t)pcount;
        if ((size_t)i < topics_cap) {
            out_topics[i] = t;
        }

        for (p = 0; p < pcount; p++) {
            isurus_kafka_partition_meta_t pm;
            int32_t n = 0;
            int32_t k;
            int32_t dummy = 0;
            memset(&pm, 0, sizeof(pm));
            pm.leader_epoch = -1;
            rc = isurus_kafka_read_i16(&r, &pm.error_code);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i32(&r, &pm.partition_index);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i32(&r, &pm.leader_id);
            if (rc != ISURUS_KAFKA_OK) return rc;
            if (api_version >= 7) {
                rc = isurus_kafka_read_i32(&r, &pm.leader_epoch);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            /* replica_nodes */
            rc = isurus_kafka_read_i32(&r, &n);
            if (rc != ISURUS_KAFKA_OK || n < 0) return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
            pm.replica_count = (size_t)n;
            for (k = 0; k < n; k++) {
                rc = isurus_kafka_read_i32(&r, &dummy);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            /* isr_nodes */
            rc = isurus_kafka_read_i32(&r, &n);
            if (rc != ISURUS_KAFKA_OK || n < 0) return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
            pm.isr_count = (size_t)n;
            for (k = 0; k < n; k++) {
                rc = isurus_kafka_read_i32(&r, &dummy);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            /* offline_replicas (v5+) */
            if (api_version >= 5) {
                rc = isurus_kafka_read_i32(&r, &n);
                if (rc != ISURUS_KAFKA_OK || n < 0) return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
                pm.offline_count = (size_t)n;
                for (k = 0; k < n; k++) {
                    rc = isurus_kafka_read_i32(&r, &dummy);
                    if (rc != ISURUS_KAFKA_OK) return rc;
                }
            }
            if (parts_seen < parts_cap) {
                out_parts[parts_seen] = pm;
            }
            parts_seen++;
        }

        if (api_version >= 8) {
            int32_t topic_auth_ops = 0;
            rc = isurus_kafka_read_i32(&r, &topic_auth_ops);
            if (rc != ISURUS_KAFKA_OK) return rc;
            (void)topic_auth_ops;
        }
    }

    if (api_version >= 8) {
        int32_t cluster_auth_ops = 0;
        rc = isurus_kafka_read_i32(&r, &cluster_auth_ops);
        if (rc != ISURUS_KAFKA_OK) return rc;
        (void)cluster_auth_ops;
    }

    if (out_total_parts != NULL) {
        *out_total_parts = parts_seen;
    }
    return ISURUS_KAFKA_OK;
}

/* === RecordBatch v2 Builder & Parser === */
typedef struct {
    const char*    key;
    size_t         key_len;
    const uint8_t* value;
    size_t         value_len;
    bool           value_is_null;
} isurus_kafka_record_header_t;

typedef struct {
    int8_t                              attributes;
    int64_t                             timestamp_delta;
    int32_t                             offset_delta;
    const uint8_t*                      key;
    size_t                              key_len;
    bool                                key_is_null;
    const uint8_t*                      value;
    size_t                              value_len;
    bool                                value_is_null;
    const isurus_kafka_record_header_t* headers;
    size_t                              header_count;
} isurus_kafka_record_input_t;

typedef struct {
    int8_t         attributes;
    int64_t        timestamp_delta;
    int32_t        offset_delta;
    const uint8_t* key;
    size_t         key_len;
    bool           key_is_null;
    const uint8_t* value;
    size_t         value_len;
    bool           value_is_null;
    size_t         header_count;
    const uint8_t* headers_ptr; /* Raw encoded headers section for iteration */
    size_t         headers_len;
} isurus_kafka_record_view_t;

typedef struct {
    int64_t  base_offset;
    int32_t  batch_length;
    int32_t  partition_leader_epoch;
    int8_t   magic;
    uint32_t crc;
    int16_t  attributes;
    int32_t  last_offset_delta;
    int64_t  base_timestamp;
    int64_t  max_timestamp;
    int64_t  producer_id;
    int16_t  producer_epoch;
    int32_t  base_sequence;
    int32_t  records_count;
    const uint8_t* records_ptr;
    size_t         records_len;
} isurus_kafka_record_batch_t;

static inline int isurus_kafka_encode_record_v2(isurus_kafka_writer_t* w,
                                                const isurus_kafka_record_input_t* rec) {
    uint8_t tmp[64];
    isurus_kafka_writer_t inner;
    size_t body_len = 0U;
    size_t i;
    int rc;

    if (!isurus_kafka_writer_valid(w) || rec == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }

    /* Compute record body length accurately using a two-pass varint sizing helper. */
    isurus_kafka_writer_init(&inner, tmp, sizeof(tmp));
    rc = isurus_kafka_write_i8(&inner, rec->attributes);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_varlong(&inner, rec->timestamp_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_varint(&inner, rec->offset_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;
    body_len += inner.pos;

    isurus_kafka_writer_init(&inner, tmp, sizeof(tmp));
    if (rec->key_is_null) {
        rc = isurus_kafka_write_varint(&inner, -1);
    } else {
        if (rec->key_len > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_INVALID_LEN;
        if (rec->key_len > 0U && rec->key == NULL) return ISURUS_KAFKA_ERR_ARG;
        rc = isurus_kafka_write_varint(&inner, (int32_t)rec->key_len);
        body_len += rec->key_len;
    }
    if (rc != ISURUS_KAFKA_OK) return rc;
    body_len += inner.pos;

    isurus_kafka_writer_init(&inner, tmp, sizeof(tmp));
    if (rec->value_is_null) {
        rc = isurus_kafka_write_varint(&inner, -1);
    } else {
        if (rec->value_len > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_INVALID_LEN;
        if (rec->value_len > 0U && rec->value == NULL) return ISURUS_KAFKA_ERR_ARG;
        rc = isurus_kafka_write_varint(&inner, (int32_t)rec->value_len);
        body_len += rec->value_len;
    }
    if (rc != ISURUS_KAFKA_OK) return rc;
    body_len += inner.pos;

    if (rec->header_count > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_OVERFLOW;
    if (rec->header_count > 0U && rec->headers == NULL) return ISURUS_KAFKA_ERR_ARG;
    isurus_kafka_writer_init(&inner, tmp, sizeof(tmp));
    rc = isurus_kafka_write_varint(&inner, (int32_t)rec->header_count);
    if (rc != ISURUS_KAFKA_OK) return rc;
    body_len += inner.pos;

    for (i = 0U; i < rec->header_count; i++) {
        const isurus_kafka_record_header_t* h = &rec->headers[i];
        if (h->key == NULL || h->key_len > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_ARG;
        isurus_kafka_writer_init(&inner, tmp, sizeof(tmp));
        rc = isurus_kafka_write_varint(&inner, (int32_t)h->key_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
        body_len += inner.pos + h->key_len;

        isurus_kafka_writer_init(&inner, tmp, sizeof(tmp));
        if (h->value_is_null) {
            rc = isurus_kafka_write_varint(&inner, -1);
        } else {
            if (h->value_len > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_INVALID_LEN;
            if (h->value_len > 0U && h->value == NULL) return ISURUS_KAFKA_ERR_ARG;
            rc = isurus_kafka_write_varint(&inner, (int32_t)h->value_len);
            body_len += h->value_len;
        }
        if (rc != ISURUS_KAFKA_OK) return rc;
        body_len += inner.pos;
    }

    if (body_len > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_OVERFLOW;

    /* Emit length + body directly into output writer. */
    rc = isurus_kafka_write_varint(w, (int32_t)body_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i8(w, rec->attributes);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_varlong(w, rec->timestamp_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_varint(w, rec->offset_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;

    if (rec->key_is_null) {
        rc = isurus_kafka_write_varint(w, -1);
        if (rc != ISURUS_KAFKA_OK) return rc;
    } else {
        rc = isurus_kafka_write_varint(w, (int32_t)rec->key_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_raw(w, rec->key, rec->key_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    if (rec->value_is_null) {
        rc = isurus_kafka_write_varint(w, -1);
        if (rc != ISURUS_KAFKA_OK) return rc;
    } else {
        rc = isurus_kafka_write_varint(w, (int32_t)rec->value_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_raw(w, rec->value, rec->value_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_write_varint(w, (int32_t)rec->header_count);
    if (rc != ISURUS_KAFKA_OK) return rc;
    for (i = 0U; i < rec->header_count; i++) {
        const isurus_kafka_record_header_t* h = &rec->headers[i];
        rc = isurus_kafka_write_varint(w, (int32_t)h->key_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_raw(w, (const uint8_t*)h->key, h->key_len);
        if (rc != ISURUS_KAFKA_OK) return rc;
        if (h->value_is_null) {
            rc = isurus_kafka_write_varint(w, -1);
            if (rc != ISURUS_KAFKA_OK) return rc;
        } else {
            rc = isurus_kafka_write_varint(w, (int32_t)h->value_len);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_write_raw(w, h->value, h->value_len);
            if (rc != ISURUS_KAFKA_OK) return rc;
        }
    }
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_build_record_batch_v2(uint8_t* out, size_t out_cap, size_t* out_len,
                                                     int64_t base_offset,
                                                     int32_t partition_leader_epoch,
                                                     int16_t attributes,
                                                     int64_t base_timestamp,
                                                     int64_t producer_id,
                                                     int16_t producer_epoch,
                                                     int32_t base_sequence,
                                                     const isurus_kafka_record_input_t* records,
                                                     size_t record_count) {
    isurus_kafka_writer_t w;
    size_t i;
    int32_t last_offset_delta = -1;
    int64_t max_timestamp = base_timestamp;
    uint32_t crc;
    size_t batch_len;
    int rc;

    if (out == NULL || out_len == NULL) return ISURUS_KAFKA_ERR_ARG;
    if (record_count > 0U && records == NULL) return ISURUS_KAFKA_ERR_ARG;
    if (record_count > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_OVERFLOW;

    for (i = 0U; i < record_count; i++) {
        int64_t ts = base_timestamp + records[i].timestamp_delta;
        if (i == 0U || ts > max_timestamp) {
            max_timestamp = ts;
        }
        if (records[i].offset_delta > last_offset_delta) {
            last_offset_delta = records[i].offset_delta;
        }
    }
    if (record_count == 0U) {
        last_offset_delta = -1;
    }

    isurus_kafka_writer_init(&w, out, out_cap);
    rc = isurus_kafka_write_i64(&w, base_offset);            /* offset 0  */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, 0);                      /* offset 8: batchLength placeholder */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, partition_leader_epoch); /* offset 12 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i8(&w, ISURUS_KAFKA_RECORD_BATCH_MAGIC_V2); /* offset 16 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_u32(&w, 0U);                     /* offset 17: CRC placeholder */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i16(&w, attributes);             /* offset 21: CRC starts here */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, last_offset_delta);      /* offset 23 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i64(&w, base_timestamp);         /* offset 27 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i64(&w, max_timestamp);          /* offset 35 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i64(&w, producer_id);            /* offset 43 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i16(&w, producer_epoch);         /* offset 51 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, base_sequence);          /* offset 53 */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, (int32_t)record_count);  /* offset 57 */
    if (rc != ISURUS_KAFKA_OK) return rc;

    for (i = 0U; i < record_count; i++) {
        rc = isurus_kafka_encode_record_v2(&w, &records[i]);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    batch_len = w.pos - ISURUS_KAFKA_RECORD_BATCH_LEN_OFF;
    if (batch_len > (size_t)INT32_MAX) return ISURUS_KAFKA_ERR_OVERFLOW;
    isurus_kafka_put_u32_be(out + 8U, (uint32_t)batch_len);

    crc = isurus_kafka_crc32c(out + ISURUS_KAFKA_RECORD_BATCH_CRC_OFF,
                              w.pos - ISURUS_KAFKA_RECORD_BATCH_CRC_OFF);
    isurus_kafka_put_u32_be(out + 17U, crc);

    *out_len = w.pos;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_parse_record_batch_v2(const uint8_t* buf, size_t len,
                                                     isurus_kafka_record_batch_t* out,
                                                     size_t* consumed) {
    isurus_kafka_reader_t r;
    size_t total_len;
    uint32_t computed_crc;
    int rc;
    if (buf == NULL || out == NULL || consumed == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (len < ISURUS_KAFKA_RECORD_BATCH_HDR_LEN) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    isurus_kafka_reader_init(&r, buf, len);
    rc = isurus_kafka_read_i64(&r, &out->base_offset);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(&r, &out->batch_length);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (out->batch_length < (int32_t)(ISURUS_KAFKA_RECORD_BATCH_HDR_LEN - ISURUS_KAFKA_RECORD_BATCH_LEN_OFF)) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    total_len = ISURUS_KAFKA_RECORD_BATCH_LEN_OFF + (size_t)out->batch_length;
    if (total_len > len) {
        return ISURUS_KAFKA_ERR_TRUNCATED;
    }
    rc = isurus_kafka_read_i32(&r, &out->partition_leader_epoch);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i8(&r, &out->magic);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (out->magic != ISURUS_KAFKA_RECORD_BATCH_MAGIC_V2) {
        return ISURUS_KAFKA_ERR_BAD_MAGIC;
    }
    rc = isurus_kafka_read_u32(&r, &out->crc);
    if (rc != ISURUS_KAFKA_OK) return rc;

    computed_crc = isurus_kafka_crc32c(buf + ISURUS_KAFKA_RECORD_BATCH_CRC_OFF,
                                       total_len - ISURUS_KAFKA_RECORD_BATCH_CRC_OFF);
    if (computed_crc != out->crc) {
        return ISURUS_KAFKA_ERR_BAD_CRC;
    }

    rc = isurus_kafka_read_i16(&r, &out->attributes);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(&r, &out->last_offset_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i64(&r, &out->base_timestamp);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i64(&r, &out->max_timestamp);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i64(&r, &out->producer_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i16(&r, &out->producer_epoch);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(&r, &out->base_sequence);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(&r, &out->records_count);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (out->records_count < 0) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    }

    out->records_ptr = buf + ISURUS_KAFKA_RECORD_BATCH_HDR_LEN;
    out->records_len = total_len - ISURUS_KAFKA_RECORD_BATCH_HDR_LEN;
    *consumed = total_len;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_next_record_v2(isurus_kafka_reader_t* r,
                                              isurus_kafka_record_view_t* out) {
    int32_t rec_len = 0;
    isurus_kafka_reader_t sub;
    int32_t klen = 0;
    int32_t vlen = 0;
    int32_t hcount = 0;
    int32_t i;
    int rc;

    if (!isurus_kafka_reader_valid(r) || out == NULL) return ISURUS_KAFKA_ERR_ARG;
    memset(out, 0, sizeof(*out));

    rc = isurus_kafka_read_varint(r, &rec_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (rec_len < 0) return ISURUS_KAFKA_ERR_INVALID_LEN;
    if ((size_t)rec_len > isurus_kafka_reader_remaining(r)) return ISURUS_KAFKA_ERR_TRUNCATED;

    isurus_kafka_reader_init(&sub, r->data + r->pos, (size_t)rec_len);
    r->pos += (size_t)rec_len;

    rc = isurus_kafka_read_i8(&sub, &out->attributes);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_varlong(&sub, &out->timestamp_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_varint(&sub, &out->offset_delta);
    if (rc != ISURUS_KAFKA_OK) return rc;

    rc = isurus_kafka_read_varint(&sub, &klen);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (klen == -1) {
        out->key = NULL;
        out->key_len = 0U;
        out->key_is_null = true;
    } else if (klen < -1) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    } else {
        if ((size_t)klen > isurus_kafka_reader_remaining(&sub)) return ISURUS_KAFKA_ERR_TRUNCATED;
        out->key = sub.data + sub.pos;
        out->key_len = (size_t)klen;
        out->key_is_null = false;
        sub.pos += (size_t)klen;
    }

    rc = isurus_kafka_read_varint(&sub, &vlen);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (vlen == -1) {
        out->value = NULL;
        out->value_len = 0U;
        out->value_is_null = true;
    } else if (vlen < -1) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    } else {
        if ((size_t)vlen > isurus_kafka_reader_remaining(&sub)) return ISURUS_KAFKA_ERR_TRUNCATED;
        out->value = sub.data + sub.pos;
        out->value_len = (size_t)vlen;
        out->value_is_null = false;
        sub.pos += (size_t)vlen;
    }

    rc = isurus_kafka_read_varint(&sub, &hcount);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (hcount < 0) return ISURUS_KAFKA_ERR_INVALID_LEN;
    out->header_count = (size_t)hcount;
    out->headers_ptr = sub.data + sub.pos;
    out->headers_len = isurus_kafka_reader_remaining(&sub);

    for (i = 0; i < hcount; i++) {
        int32_t hklen = 0;
        int32_t hvlen = 0;
        rc = isurus_kafka_read_varint(&sub, &hklen);
        if (rc != ISURUS_KAFKA_OK || hklen < 0) return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
        if ((size_t)hklen > isurus_kafka_reader_remaining(&sub)) return ISURUS_KAFKA_ERR_TRUNCATED;
        sub.pos += (size_t)hklen;

        rc = isurus_kafka_read_varint(&sub, &hvlen);
        if (rc != ISURUS_KAFKA_OK || hvlen < -1) return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
        if (hvlen >= 0) {
            if ((size_t)hvlen > isurus_kafka_reader_remaining(&sub)) return ISURUS_KAFKA_ERR_TRUNCATED;
            sub.pos += (size_t)hvlen;
        }
    }
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_next_record_header_v2(isurus_kafka_reader_t* hr,
                                                     isurus_kafka_str_t* out_key,
                                                     isurus_kafka_bytes_t* out_val) {
    int32_t hklen = 0;
    int32_t hvlen = 0;
    int rc;
    if (!isurus_kafka_reader_valid(hr) || out_key == NULL || out_val == NULL) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    rc = isurus_kafka_read_varint(hr, &hklen);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (hklen < 0) return ISURUS_KAFKA_ERR_INVALID_LEN;
    if ((size_t)hklen > isurus_kafka_reader_remaining(hr)) return ISURUS_KAFKA_ERR_TRUNCATED;
    out_key->data = (const char*)(hr->data + hr->pos);
    out_key->len = (size_t)hklen;
    out_key->is_null = false;
    hr->pos += (size_t)hklen;

    rc = isurus_kafka_read_varint(hr, &hvlen);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (hvlen == -1) {
        out_val->data = NULL;
        out_val->len = 0U;
        out_val->is_null = true;
    } else if (hvlen < -1) {
        return ISURUS_KAFKA_ERR_INVALID_LEN;
    } else {
        if ((size_t)hvlen > isurus_kafka_reader_remaining(hr)) return ISURUS_KAFKA_ERR_TRUNCATED;
        out_val->data = hr->data + hr->pos;
        out_val->len = (size_t)hvlen;
        out_val->is_null = false;
        hr->pos += (size_t)hvlen;
    }
    return ISURUS_KAFKA_OK;
}

/* === Produce (Key 0, v3-v8) === */
typedef struct {
    const char*    topic;
    int32_t        partition;
    const uint8_t* records;
    size_t         records_len;
} isurus_kafka_produce_item_t;

typedef struct {
    isurus_kafka_str_t topic;
    int32_t            partition;
    int16_t            error_code;
    int64_t            base_offset;
    int64_t            log_append_time_ms;
    int64_t            log_start_offset;
} isurus_kafka_produce_part_resp_t;

typedef struct {
    int32_t correlation_id;
    size_t  topic_count;
    size_t  partition_count;
    int32_t throttle_time_ms;
} isurus_kafka_produce_resp_t;

static inline int isurus_kafka_encode_produce_req(uint8_t* out, size_t out_cap, size_t* out_len,
                                                  int16_t api_version, int32_t correlation_id,
                                                  const char* client_id, size_t client_id_len,
                                                  const char* transactional_id, size_t transactional_id_len,
                                                  int16_t acks, int32_t timeout_ms,
                                                  const char* topic, size_t topic_len,
                                                  int32_t partition,
                                                  const uint8_t* records, size_t records_len) {
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    int rc;
    if (out == NULL || out_len == NULL || topic == NULL || api_version < 3 || api_version > 8) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    isurus_kafka_writer_init(&w, out, out_cap);
    rc = isurus_kafka_begin_frame(&w, &size_pos);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_request_header_v1(&w, ISURUS_KAFKA_API_PRODUCE, api_version,
                                              correlation_id, client_id, client_id_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_nullable_string(&w, transactional_id, transactional_id_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i16(&w, acks);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, timeout_ms);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, 1); /* 1 topic */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_string(&w, topic, topic_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, 1); /* 1 partition */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, partition);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_nullable_bytes(&w, records, records_len);
    if (rc != ISURUS_KAFKA_OK) return rc;

    rc = isurus_kafka_end_frame(&w, size_pos, ISURUS_KAFKA_DEFAULT_MAX_FRAME_SZ);
    if (rc != ISURUS_KAFKA_OK) return rc;
    *out_len = w.pos;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_decode_produce_resp(const uint8_t* frame_payload, size_t payload_len,
                                                   int16_t api_version,
                                                   isurus_kafka_produce_resp_t* out_hdr,
                                                   isurus_kafka_produce_part_resp_t* out_parts, size_t parts_cap) {
    isurus_kafka_reader_t r;
    int32_t tcount = 0;
    int32_t t;
    size_t parts_seen = 0U;
    int rc;
    if (frame_payload == NULL || out_hdr == NULL || api_version < 3 || api_version > 8) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (parts_cap > 0U && out_parts == NULL) return ISURUS_KAFKA_ERR_ARG;

    memset(out_hdr, 0, sizeof(*out_hdr));
    isurus_kafka_reader_init(&r, frame_payload, payload_len);
    rc = isurus_kafka_read_response_header_v0(&r, &out_hdr->correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(&r, &tcount);
    if (rc != ISURUS_KAFKA_OK || tcount < 0) {
        return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    out_hdr->topic_count = (size_t)tcount;

    for (t = 0; t < tcount; t++) {
        isurus_kafka_str_t topic;
        int32_t pcount = 0;
        int32_t p;
        rc = isurus_kafka_read_string(&r, &topic);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_i32(&r, &pcount);
        if (rc != ISURUS_KAFKA_OK || pcount < 0) {
            return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
        }
        for (p = 0; p < pcount; p++) {
            isurus_kafka_produce_part_resp_t pr;
            memset(&pr, 0, sizeof(pr));
            pr.topic = topic;
            pr.log_start_offset = -1;
            rc = isurus_kafka_read_i32(&r, &pr.partition);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i16(&r, &pr.error_code);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i64(&r, &pr.base_offset);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i64(&r, &pr.log_append_time_ms);
            if (rc != ISURUS_KAFKA_OK) return rc;
            if (api_version >= 5) {
                rc = isurus_kafka_read_i64(&r, &pr.log_start_offset);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            if (api_version >= 8) {
                int32_t ecount = 0;
                int32_t e;
                isurus_kafka_str_t emsg;
                rc = isurus_kafka_read_i32(&r, &ecount);
                if (rc != ISURUS_KAFKA_OK || ecount < 0) {
                    return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
                }
                for (e = 0; e < ecount; e++) {
                    int32_t bidx = 0;
                    isurus_kafka_str_t bmsg;
                    rc = isurus_kafka_read_i32(&r, &bidx);
                    if (rc != ISURUS_KAFKA_OK) return rc;
                    rc = isurus_kafka_read_nullable_string(&r, &bmsg);
                    if (rc != ISURUS_KAFKA_OK) return rc;
                }
                rc = isurus_kafka_read_nullable_string(&r, &emsg);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            if (parts_seen < parts_cap) {
                out_parts[parts_seen] = pr;
            }
            parts_seen++;
        }
    }

    out_hdr->partition_count = parts_seen;
    rc = isurus_kafka_read_i32(&r, &out_hdr->throttle_time_ms);
    if (rc != ISURUS_KAFKA_OK) return rc;
    return ISURUS_KAFKA_OK;
}

/* === Fetch (Key 1, v4-v11) === */
typedef struct {
    isurus_kafka_str_t   topic;
    int32_t              partition_index;
    int16_t              error_code;
    int64_t              high_watermark;
    int64_t              last_stable_offset;
    int64_t              log_start_offset;
    size_t               aborted_count;
    int32_t              preferred_read_replica;
    isurus_kafka_bytes_t records;
} isurus_kafka_fetch_part_resp_t;

typedef struct {
    int32_t correlation_id;
    int32_t throttle_time_ms;
    int16_t error_code;
    int32_t session_id;
    size_t  topic_count;
    size_t  partition_count;
} isurus_kafka_fetch_resp_t;

static inline int isurus_kafka_encode_fetch_req(uint8_t* out, size_t out_cap, size_t* out_len,
                                                int16_t api_version, int32_t correlation_id,
                                                const char* client_id, size_t client_id_len,
                                                int32_t max_wait_ms, int32_t min_bytes, int32_t max_bytes,
                                                int8_t isolation_level,
                                                const char* topic, size_t topic_len,
                                                int32_t partition, int64_t fetch_offset,
                                                int32_t partition_max_bytes) {
    isurus_kafka_writer_t w;
    size_t size_pos = 0U;
    int rc;
    if (out == NULL || out_len == NULL || topic == NULL || api_version < 4 || api_version > 11) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    isurus_kafka_writer_init(&w, out, out_cap);
    rc = isurus_kafka_begin_frame(&w, &size_pos);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_request_header_v1(&w, ISURUS_KAFKA_API_FETCH, api_version,
                                              correlation_id, client_id, client_id_len);
    if (rc != ISURUS_KAFKA_OK) return rc;

    rc = isurus_kafka_write_i32(&w, -1); /* replica_id (-1 for consumer) */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, max_wait_ms);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, min_bytes);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, max_bytes);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i8(&w, isolation_level);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (api_version >= 7) {
        rc = isurus_kafka_write_i32(&w, 0);  /* session_id */
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_write_i32(&w, -1); /* session_epoch */
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_write_i32(&w, 1); /* 1 topic */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_string(&w, topic, topic_len);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, 1); /* 1 partition */
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_write_i32(&w, partition);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (api_version >= 9) {
        rc = isurus_kafka_write_i32(&w, -1); /* current_leader_epoch */
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    rc = isurus_kafka_write_i64(&w, fetch_offset);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (api_version >= 5) {
        rc = isurus_kafka_write_i64(&w, -1); /* log_start_offset */
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    rc = isurus_kafka_write_i32(&w, partition_max_bytes);
    if (rc != ISURUS_KAFKA_OK) return rc;

    if (api_version >= 7) {
        rc = isurus_kafka_write_i32(&w, 0); /* forgotten_topics_data (empty) */
        if (rc != ISURUS_KAFKA_OK) return rc;
    }
    if (api_version >= 11) {
        rc = isurus_kafka_write_string(&w, "", 0U); /* rack_id */
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_end_frame(&w, size_pos, ISURUS_KAFKA_DEFAULT_MAX_FRAME_SZ);
    if (rc != ISURUS_KAFKA_OK) return rc;
    *out_len = w.pos;
    return ISURUS_KAFKA_OK;
}

static inline int isurus_kafka_decode_fetch_resp(const uint8_t* frame_payload, size_t payload_len,
                                                 int16_t api_version,
                                                 isurus_kafka_fetch_resp_t* out_hdr,
                                                 isurus_kafka_fetch_part_resp_t* out_parts, size_t parts_cap) {
    isurus_kafka_reader_t r;
    int32_t tcount = 0;
    int32_t t;
    size_t parts_seen = 0U;
    int rc;
    if (frame_payload == NULL || out_hdr == NULL || api_version < 4 || api_version > 11) {
        return ISURUS_KAFKA_ERR_ARG;
    }
    if (parts_cap > 0U && out_parts == NULL) return ISURUS_KAFKA_ERR_ARG;

    memset(out_hdr, 0, sizeof(*out_hdr));
    isurus_kafka_reader_init(&r, frame_payload, payload_len);
    rc = isurus_kafka_read_response_header_v0(&r, &out_hdr->correlation_id);
    if (rc != ISURUS_KAFKA_OK) return rc;
    rc = isurus_kafka_read_i32(&r, &out_hdr->throttle_time_ms);
    if (rc != ISURUS_KAFKA_OK) return rc;
    if (api_version >= 7) {
        rc = isurus_kafka_read_i16(&r, &out_hdr->error_code);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_i32(&r, &out_hdr->session_id);
        if (rc != ISURUS_KAFKA_OK) return rc;
    }

    rc = isurus_kafka_read_i32(&r, &tcount);
    if (rc != ISURUS_KAFKA_OK || tcount < 0) {
        return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
    }
    out_hdr->topic_count = (size_t)tcount;

    for (t = 0; t < tcount; t++) {
        isurus_kafka_str_t topic;
        int32_t pcount = 0;
        int32_t p;
        rc = isurus_kafka_read_string(&r, &topic);
        if (rc != ISURUS_KAFKA_OK) return rc;
        rc = isurus_kafka_read_i32(&r, &pcount);
        if (rc != ISURUS_KAFKA_OK || pcount < 0) {
            return rc != ISURUS_KAFKA_OK ? rc : ISURUS_KAFKA_ERR_INVALID_LEN;
        }
        for (p = 0; p < pcount; p++) {
            isurus_kafka_fetch_part_resp_t fp;
            int32_t acount = 0;
            int32_t a;
            memset(&fp, 0, sizeof(fp));
            fp.topic = topic;
            fp.log_start_offset = -1;
            fp.preferred_read_replica = -1;
            fp.records.is_null = true;

            rc = isurus_kafka_read_i32(&r, &fp.partition_index);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i16(&r, &fp.error_code);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i64(&r, &fp.high_watermark);
            if (rc != ISURUS_KAFKA_OK) return rc;
            rc = isurus_kafka_read_i64(&r, &fp.last_stable_offset);
            if (rc != ISURUS_KAFKA_OK) return rc;
            if (api_version >= 5) {
                rc = isurus_kafka_read_i64(&r, &fp.log_start_offset);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            /* aborted_transactions (nullable array) */
            rc = isurus_kafka_read_i32(&r, &acount);
            if (rc != ISURUS_KAFKA_OK) return rc;
            if (acount < -1) return ISURUS_KAFKA_ERR_INVALID_LEN;
            if (acount > 0) {
                fp.aborted_count = (size_t)acount;
                for (a = 0; a < acount; a++) {
                    int64_t pid = 0, first_off = 0;
                    rc = isurus_kafka_read_i64(&r, &pid);
                    if (rc != ISURUS_KAFKA_OK) return rc;
                    rc = isurus_kafka_read_i64(&r, &first_off);
                    if (rc != ISURUS_KAFKA_OK) return rc;
                }
            }
            if (api_version >= 11) {
                rc = isurus_kafka_read_i32(&r, &fp.preferred_read_replica);
                if (rc != ISURUS_KAFKA_OK) return rc;
            }
            rc = isurus_kafka_read_nullable_bytes(&r, &fp.records);
            if (rc != ISURUS_KAFKA_OK) return rc;
            if (parts_seen < parts_cap) {
                out_parts[parts_seen] = fp;
            }
            parts_seen++;
        }
    }

    out_hdr->partition_count = parts_seen;
    return ISURUS_KAFKA_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_KAFKA_WIRE_H */
