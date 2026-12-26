#ifndef ISURUS_LSM_KV_H
#define ISURUS_LSM_KV_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration & Constants (caller may override before including)
 * ============================================================================ */

#ifndef ISURUS_LSM_MAX_KEY_LEN
#define ISURUS_LSM_MAX_KEY_LEN 1024u
#endif

#ifndef ISURUS_LSM_MAX_VAL_LEN
#define ISURUS_LSM_MAX_VAL_LEN 65536u
#endif

#ifndef ISURUS_LSM_MAX_LEVELS
#define ISURUS_LSM_MAX_LEVELS 4u
#endif

#ifndef ISURUS_LSM_MAX_TABLES_PER_LEVEL
#define ISURUS_LSM_MAX_TABLES_PER_LEVEL 16u
#endif

#ifndef ISURUS_LSM_DEFAULT_SPARSE_INTERVAL
#define ISURUS_LSM_DEFAULT_SPARSE_INTERVAL 4u
#endif

#define ISURUS_LSM_WAL_MAGIC   ((uint32_t)0x4953574Cu) /* "ISWL" */
#define ISURUS_LSM_WAL_VERSION ((uint8_t)1u)
#define ISURUS_LSM_WAL_HDR_LEN ((size_t)24u)

#define ISURUS_LSM_SST_MAGIC    ((uint32_t)0x49535354u) /* "ISST" */
#define ISURUS_LSM_SST_VERSION  ((uint32_t)1u)
#define ISURUS_LSM_SST_HDR_LEN  ((size_t)24u)
#define ISURUS_LSM_SST_ENT_HDR  ((size_t)16u)
#define ISURUS_LSM_SST_IDX_ENT  ((size_t)8u)
#define ISURUS_LSM_SST_FTR_LEN  ((size_t)16u)

/* Record operation types */
#define ISURUS_LSM_OP_PUT    ((uint8_t)1u)
#define ISURUS_LSM_OP_DELETE ((uint8_t)2u)

typedef enum {
    ISURUS_LSM_OK            = 0,
    ISURUS_LSM_NOT_FOUND     = 1,
    ISURUS_LSM_TOMBSTONE     = 2,
    ISURUS_LSM_ERR_INVALID   = -1,
    ISURUS_LSM_ERR_NOMEM     = -2,
    ISURUS_LSM_ERR_CORRUPT   = -3,
    ISURUS_LSM_ERR_TRUNCATED = -4,
    ISURUS_LSM_ERR_TOO_LARGE = -5,
    ISURUS_LSM_ERR_FULL      = -6
} isurus_lsm_status_t;

/* ============================================================================
 * Little-Endian Encoding & Key Comparison Helpers
 * ============================================================================ */

static inline void isurus_lsm_put_u16_le(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline uint16_t isurus_lsm_get_u16_le(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline void isurus_lsm_put_u32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint32_t isurus_lsm_get_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void isurus_lsm_put_u64_le(uint8_t* p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static inline uint64_t isurus_lsm_get_u64_le(const uint8_t* p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static inline int isurus_lsm_key_cmp(const uint8_t* a, size_t a_len,
                                     const uint8_t* b, size_t b_len) {
    size_t min_len = (a_len < b_len) ? a_len : b_len;
    if (min_len > 0u) {
        int c = memcmp(a, b, min_len);
        if (c != 0) {
            return c;
        }
    }
    if (a_len < b_len) {
        return -1;
    }
    if (a_len > b_len) {
        return 1;
    }
    return 0;
}

/* ============================================================================
 * CRC32C (Castagnoli polynomial 0x82F63B78, reflected)
 * ============================================================================ */

static inline uint32_t isurus_lsm_crc32c_update(uint32_t crc,
                                                const uint8_t* data,
                                                size_t len) {
    static const uint32_t k_tbl[16] = {
        0x00000000u, 0x105EC76Fu, 0x20BD8EDEu, 0x30E349B1u,
        0x417B1DBCu, 0x5125DAD3u, 0x61C69362u, 0x7198540Du,
        0x82F63B78u, 0x92A8FC17u, 0xA24BB5A6u, 0xB21572C9u,
        0xC38D26C4u, 0xD3D3E1ABu, 0xE330A81Au, 0xF36E6F75u
    };
    size_t i;
    crc = ~crc;
    for (i = 0u; i < len; i++) {
        uint8_t b = data[i];
        crc = k_tbl[(crc ^ b) & 0x0Fu] ^ (crc >> 4);
        crc = k_tbl[(crc ^ (b >> 4)) & 0x0Fu] ^ (crc >> 4);
    }
    return ~crc;
}

static inline uint32_t isurus_lsm_crc32c(const uint8_t* data, size_t len) {
    return isurus_lsm_crc32c_update(0u, data, len);
}

/* ============================================================================
 * Dynamic Byte Buffer
 * ============================================================================ */

typedef struct {
    uint8_t* data;
    size_t   len;
    size_t   cap;
} isurus_lsm_buf_t;

static inline void isurus_lsm_buf_init(isurus_lsm_buf_t* b) {
    if (!b) {
        return;
    }
    b->data = NULL;
    b->len  = 0u;
    b->cap  = 0u;
}

static inline void isurus_lsm_buf_free(isurus_lsm_buf_t* b) {
    if (!b) {
        return;
    }
    free(b->data);
    b->data = NULL;
    b->len  = 0u;
    b->cap  = 0u;
}

static inline void isurus_lsm_buf_clear(isurus_lsm_buf_t* b) {
    if (b) {
        b->len = 0u;
    }
}

static inline isurus_lsm_status_t isurus_lsm_buf_reserve(isurus_lsm_buf_t* b,
                                                         size_t extra) {
    size_t needed;
    size_t new_cap;
    uint8_t* next;
    if (!b) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (extra > SIZE_MAX - b->len) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    needed = b->len + extra;
    if (needed <= b->cap) {
        return ISURUS_LSM_OK;
    }
    new_cap = (b->cap == 0u) ? 256u : b->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    next = (uint8_t*)realloc(b->data, new_cap);
    if (!next) {
        return ISURUS_LSM_ERR_NOMEM;
    }
    b->data = next;
    b->cap  = new_cap;
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_buf_append(isurus_lsm_buf_t* b,
                                                        const uint8_t* src,
                                                        size_t len) {
    isurus_lsm_status_t st;
    if (len == 0u) {
        return ISURUS_LSM_OK;
    }
    if (!b || !src) {
        return ISURUS_LSM_ERR_INVALID;
    }
    st = isurus_lsm_buf_reserve(b, len);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    memcpy(b->data + b->len, src, len);
    b->len += len;
    return ISURUS_LSM_OK;
}

/* ============================================================================
 * Write-Ahead Log (WAL)
 *
 * Frame layout (little-endian):
 *   [0..3]   uint32_t magic   = ISURUS_LSM_WAL_MAGIC
 *   [4..7]   uint32_t crc32c  = CRC32C(bytes[8 .. total_len - 1])
 *   [8..15]  uint64_t seq
 *   [16]     uint8_t  version = ISURUS_LSM_WAL_VERSION
 *   [17]     uint8_t  op      = PUT (1) | DELETE (2)
 *   [18..19] uint16_t key_len (> 0, <= ISURUS_LSM_MAX_KEY_LEN)
 *   [20..23] uint32_t val_len (0 for DELETE, <= ISURUS_LSM_MAX_VAL_LEN)
 *   [24..]   key[key_len], val[val_len]
 * ============================================================================ */

typedef struct {
    uint64_t       seq;
    uint8_t        op;
    const uint8_t* key;
    size_t         key_len;
    const uint8_t* val;
    size_t         val_len;
} isurus_lsm_wal_record_t;

typedef struct {
    size_t   valid_bytes;
    size_t   records_replayed;
    uint64_t max_seq;
    bool     had_torn_tail;
} isurus_lsm_wal_replay_report_t;

typedef isurus_lsm_status_t (*isurus_lsm_wal_apply_fn)(
    const isurus_lsm_wal_record_t* rec, void* ctx);

static inline isurus_lsm_status_t isurus_lsm_wal_encode_record(
    isurus_lsm_buf_t* out,
    uint8_t op,
    uint64_t seq,
    const uint8_t* key,
    size_t key_len,
    const uint8_t* val,
    size_t val_len) {
    uint8_t hdr[ISURUS_LSM_WAL_HDR_LEN];
    uint32_t crc;
    size_t total_len;
    size_t start_off;
    isurus_lsm_status_t st;

    if (!out || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (key_len > ISURUS_LSM_MAX_KEY_LEN || key_len > 0xFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    if (op == ISURUS_LSM_OP_DELETE) {
        val_len = 0u;
    } else if (op != ISURUS_LSM_OP_PUT) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (val_len > 0u && !val) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (val_len > ISURUS_LSM_MAX_VAL_LEN || val_len > 0xFFFFFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    if (key_len > SIZE_MAX - ISURUS_LSM_WAL_HDR_LEN ||
        val_len > SIZE_MAX - (ISURUS_LSM_WAL_HDR_LEN + key_len)) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    total_len = ISURUS_LSM_WAL_HDR_LEN + key_len + val_len;
    st = isurus_lsm_buf_reserve(out, total_len);
    if (st != ISURUS_LSM_OK) {
        return st;
    }

    start_off = out->len;
    isurus_lsm_put_u32_le(hdr + 0, ISURUS_LSM_WAL_MAGIC);
    isurus_lsm_put_u32_le(hdr + 4, 0u); /* CRC placeholder */
    isurus_lsm_put_u64_le(hdr + 8, seq);
    hdr[16] = ISURUS_LSM_WAL_VERSION;
    hdr[17] = op;
    isurus_lsm_put_u16_le(hdr + 18, (uint16_t)key_len);
    isurus_lsm_put_u32_le(hdr + 20, (uint32_t)val_len);

    memcpy(out->data + start_off, hdr, ISURUS_LSM_WAL_HDR_LEN);
    memcpy(out->data + start_off + ISURUS_LSM_WAL_HDR_LEN, key, key_len);
    if (val_len > 0u) {
        memcpy(out->data + start_off + ISURUS_LSM_WAL_HDR_LEN + key_len, val, val_len);
    }

    crc = isurus_lsm_crc32c(out->data + start_off + 8u, total_len - 8u);
    isurus_lsm_put_u32_le(out->data + start_off + 4u, crc);
    out->len = start_off + total_len;
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_wal_decode_record(
    const uint8_t* buf,
    size_t len,
    size_t offset,
    isurus_lsm_wal_record_t* rec,
    size_t* next_offset) {
    size_t rem;
    uint32_t magic, stored_crc, calc_crc;
    uint64_t seq;
    uint8_t ver, op;
    uint16_t key_len;
    uint32_t val_len;
    size_t total_len;
    const uint8_t* base;

    if (!buf || !rec || offset > len) {
        return ISURUS_LSM_ERR_INVALID;
    }
    rem = len - offset;
    if (rem == 0u) {
        return ISURUS_LSM_NOT_FOUND;
    }
    if (rem < ISURUS_LSM_WAL_HDR_LEN) {
        /* Incomplete header at end of WAL buffer (torn tail). */
        return ISURUS_LSM_ERR_TRUNCATED;
    }

    base       = buf + offset;
    magic      = isurus_lsm_get_u32_le(base + 0);
    stored_crc = isurus_lsm_get_u32_le(base + 4);
    seq        = isurus_lsm_get_u64_le(base + 8);
    ver        = base[16];
    op         = base[17];
    key_len    = isurus_lsm_get_u16_le(base + 18);
    val_len    = isurus_lsm_get_u32_le(base + 20);

    if (magic != ISURUS_LSM_WAL_MAGIC) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if (ver != ISURUS_LSM_WAL_VERSION) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if (op != ISURUS_LSM_OP_PUT && op != ISURUS_LSM_OP_DELETE) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if (key_len == 0u || (size_t)key_len > ISURUS_LSM_MAX_KEY_LEN) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if ((size_t)val_len > ISURUS_LSM_MAX_VAL_LEN) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if (op == ISURUS_LSM_OP_DELETE && val_len != 0u) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if ((size_t)val_len > SIZE_MAX - (ISURUS_LSM_WAL_HDR_LEN + (size_t)key_len)) {
        return ISURUS_LSM_ERR_CORRUPT;
    }

    total_len = ISURUS_LSM_WAL_HDR_LEN + (size_t)key_len + (size_t)val_len;
    if (rem < total_len) {
        /* Valid header, incomplete payload at end of WAL (torn tail). */
        return ISURUS_LSM_ERR_TRUNCATED;
    }

    calc_crc = isurus_lsm_crc32c(base + 8u, total_len - 8u);
    if (calc_crc != stored_crc) {
        return ISURUS_LSM_ERR_CORRUPT;
    }

    rec->seq     = seq;
    rec->op      = op;
    rec->key     = base + ISURUS_LSM_WAL_HDR_LEN;
    rec->key_len = (size_t)key_len;
    rec->val     = (val_len > 0u) ? (base + ISURUS_LSM_WAL_HDR_LEN + (size_t)key_len) : NULL;
    rec->val_len = (size_t)val_len;

    if (next_offset) {
        *next_offset = offset + total_len;
    }
    return ISURUS_LSM_OK;
}

/* Replays WAL records sequentially.
 * - Cleanly stops at torn tail records (returns ISURUS_LSM_OK, sets had_torn_tail = true).
 * - Immediately rejects corrupted middle (or complete bad-CRC) records (returns ISURUS_LSM_ERR_CORRUPT). */
static inline isurus_lsm_status_t isurus_lsm_wal_replay(
    const uint8_t* buf,
    size_t len,
    isurus_lsm_wal_apply_fn apply_fn,
    void* ctx,
    isurus_lsm_wal_replay_report_t* report) {
    size_t offset = 0u;
    isurus_lsm_wal_replay_report_t local_rep;

    memset(&local_rep, 0, sizeof(local_rep));
    if (len > 0u && !buf) {
        return ISURUS_LSM_ERR_INVALID;
    }

    while (offset < len) {
        isurus_lsm_wal_record_t rec;
        size_t next_offset = offset;
        isurus_lsm_status_t st = isurus_lsm_wal_decode_record(
            buf, len, offset, &rec, &next_offset);

        if (st == ISURUS_LSM_OK) {
            if (apply_fn) {
                isurus_lsm_status_t ast = apply_fn(&rec, ctx);
                if (ast != ISURUS_LSM_OK) {
                    local_rep.valid_bytes = offset;
                    if (report) {
                        *report = local_rep;
                    }
                    return ast;
                }
            }
            offset = next_offset;
            local_rep.valid_bytes = offset;
            local_rep.records_replayed++;
            if (rec.seq > local_rep.max_seq) {
                local_rep.max_seq = rec.seq;
            }
            continue;
        }
        if (st == ISURUS_LSM_ERR_TRUNCATED) {
            /* Torn tail: stop cleanly without applying partial record. */
            local_rep.had_torn_tail = true;
            local_rep.valid_bytes   = offset;
            if (report) {
                *report = local_rep;
            }
            return ISURUS_LSM_OK;
        }
        if (st == ISURUS_LSM_NOT_FOUND) {
            break;
        }
        /* Corrupted record (bad magic/version/len/CRC): reject. */
        local_rep.valid_bytes = offset;
        if (report) {
            *report = local_rep;
        }
        return ISURUS_LSM_ERR_CORRUPT;
    }

    if (report) {
        *report = local_rep;
    }
    return ISURUS_LSM_OK;
}

/* ============================================================================
 * Sorted In-Memory MemTable
 * ============================================================================ */

typedef struct {
    uint8_t* key;
    uint32_t key_len;
    uint8_t* val;
    uint32_t val_len;
    uint64_t seq;
    uint8_t  op;
} isurus_lsm_entry_t;

typedef struct {
    isurus_lsm_entry_t* entries;
    size_t              len;
    size_t              cap;
    size_t              approx_bytes;
    uint64_t            min_seq;
    uint64_t            max_seq;
} isurus_lsm_memtable_t;

static inline void isurus_lsm_memtable_init(isurus_lsm_memtable_t* mt) {
    if (!mt) {
        return;
    }
    memset(mt, 0, sizeof(*mt));
}

static inline void isurus_lsm_memtable_clear(isurus_lsm_memtable_t* mt) {
    size_t i;
    if (!mt) {
        return;
    }
    for (i = 0u; i < mt->len; i++) {
        free(mt->entries[i].key);
        free(mt->entries[i].val);
    }
    mt->len          = 0u;
    mt->approx_bytes = 0u;
    mt->min_seq      = 0u;
    mt->max_seq      = 0u;
}

static inline void isurus_lsm_memtable_free(isurus_lsm_memtable_t* mt) {
    if (!mt) {
        return;
    }
    isurus_lsm_memtable_clear(mt);
    free(mt->entries);
    mt->entries = NULL;
    mt->cap     = 0u;
}

static inline size_t isurus_lsm_memtable_lower_bound(
    const isurus_lsm_memtable_t* mt,
    const uint8_t* key,
    size_t key_len,
    bool* found) {
    size_t lo = 0u;
    size_t hi = mt->len;
    if (found) {
        *found = false;
    }
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = isurus_lsm_key_cmp(mt->entries[mid].key, mt->entries[mid].key_len,
                                   key, key_len);
        if (c < 0) {
            lo = mid + 1u;
        } else if (c > 0) {
            hi = mid;
        } else {
            if (found) {
                *found = true;
            }
            return mid;
        }
    }
    return lo;
}

static inline isurus_lsm_status_t isurus_lsm_memtable_upsert(
    isurus_lsm_memtable_t* mt,
    uint8_t op,
    const uint8_t* key,
    size_t key_len,
    const uint8_t* val,
    size_t val_len,
    uint64_t seq) {
    bool found = false;
    size_t idx;
    uint8_t* key_copy = NULL;
    uint8_t* val_copy = NULL;

    if (!mt || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (key_len > ISURUS_LSM_MAX_KEY_LEN || key_len > 0xFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    if (op == ISURUS_LSM_OP_DELETE) {
        val_len = 0u;
    } else if (op != ISURUS_LSM_OP_PUT) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (val_len > 0u && !val) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (val_len > ISURUS_LSM_MAX_VAL_LEN || val_len > 0xFFFFFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }

    if (val_len > 0u) {
        val_copy = (uint8_t*)malloc(val_len);
        if (!val_copy) {
            return ISURUS_LSM_ERR_NOMEM;
        }
        memcpy(val_copy, val, val_len);
    }

    idx = isurus_lsm_memtable_lower_bound(mt, key, key_len, &found);
    if (found) {
        isurus_lsm_entry_t* e = &mt->entries[idx];
        if (seq < e->seq) {
            free(val_copy);
            return ISURUS_LSM_OK;
        }
        mt->approx_bytes -= (size_t)e->val_len;
        free(e->val);
        e->val     = val_copy;
        e->val_len = (uint32_t)val_len;
        e->seq     = seq;
        e->op      = op;
        mt->approx_bytes += val_len;
    } else {
        if (mt->len == mt->cap) {
            size_t new_cap = (mt->cap == 0u) ? 16u : mt->cap * 2u;
            isurus_lsm_entry_t* next = (isurus_lsm_entry_t*)realloc(
                mt->entries, new_cap * sizeof(isurus_lsm_entry_t));
            if (!next) {
                free(val_copy);
                return ISURUS_LSM_ERR_NOMEM;
            }
            mt->entries = next;
            mt->cap     = new_cap;
        }
        key_copy = (uint8_t*)malloc(key_len);
        if (!key_copy) {
            free(val_copy);
            return ISURUS_LSM_ERR_NOMEM;
        }
        memcpy(key_copy, key, key_len);
        if (idx < mt->len) {
            memmove(&mt->entries[idx + 1u], &mt->entries[idx],
                    (mt->len - idx) * sizeof(isurus_lsm_entry_t));
        }
        mt->entries[idx].key     = key_copy;
        mt->entries[idx].key_len = (uint32_t)key_len;
        mt->entries[idx].val     = val_copy;
        mt->entries[idx].val_len = (uint32_t)val_len;
        mt->entries[idx].seq     = seq;
        mt->entries[idx].op      = op;
        mt->len++;
        mt->approx_bytes += key_len + val_len;
    }

    if (mt->min_seq == 0u || seq < mt->min_seq) {
        mt->min_seq = seq;
    }
    if (seq > mt->max_seq) {
        mt->max_seq = seq;
    }
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_memtable_put(
    isurus_lsm_memtable_t* mt,
    const uint8_t* key,
    size_t key_len,
    const uint8_t* val,
    size_t val_len,
    uint64_t seq) {
    return isurus_lsm_memtable_upsert(mt, ISURUS_LSM_OP_PUT, key, key_len,
                                      val, val_len, seq);
}

static inline isurus_lsm_status_t isurus_lsm_memtable_del(
    isurus_lsm_memtable_t* mt,
    const uint8_t* key,
    size_t key_len,
    uint64_t seq) {
    return isurus_lsm_memtable_upsert(mt, ISURUS_LSM_OP_DELETE, key, key_len,
                                      NULL, 0u, seq);
}

static inline isurus_lsm_status_t isurus_lsm_memtable_get(
    const isurus_lsm_memtable_t* mt,
    const uint8_t* key,
    size_t key_len,
    const uint8_t** out_val,
    size_t* out_val_len,
    uint64_t* out_seq,
    uint8_t* out_op) {
    bool found = false;
    size_t idx;

    if (!mt || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    idx = isurus_lsm_memtable_lower_bound(mt, key, key_len, &found);
    if (!found) {
        return ISURUS_LSM_NOT_FOUND;
    }
    if (out_seq) {
        *out_seq = mt->entries[idx].seq;
    }
    if (out_op) {
        *out_op = mt->entries[idx].op;
    }
    if (mt->entries[idx].op == ISURUS_LSM_OP_DELETE) {
        if (out_val) {
            *out_val = NULL;
        }
        if (out_val_len) {
            *out_val_len = 0u;
        }
        return ISURUS_LSM_TOMBSTONE;
    }
    if (out_val) {
        *out_val = mt->entries[idx].val;
    }
    if (out_val_len) {
        *out_val_len = mt->entries[idx].val_len;
    }
    return ISURUS_LSM_OK;
}

/* ============================================================================
 * Immutable Sorted SSTable Buffer (with Sparse Index & Binary Search)
 *
 * Format:
 *   Header (24 bytes):
 *     [0..3]   magic (ISURUS_LSM_SST_MAGIC)
 *     [4..7]   version (ISURUS_LSM_SST_VERSION)
 *     [8..11]  entry_count
 *     [12..15] index_count
 *     [16..19] index_offset
 *     [20..23] sparse_interval
 *   Data block (sorted ascending by key):
 *     Entry header (16 bytes):
 *       [0..7]   uint64_t seq
 *       [8]      uint8_t  op
 *       [9]      uint8_t  reserved (0)
 *       [10..11] uint16_t key_len
 *       [12..15] uint32_t val_len
 *       key[key_len], val[val_len]
 *   Sparse index block (at index_offset):
 *     Entry (8 bytes + key):
 *       [0..3]   uint32_t entry_offset
 *       [4..5]   uint16_t key_len
 *       [6..7]   uint16_t reserved (0)
 *       key[key_len]
 *   Footer (16 bytes):
 *     [0..3]   uint32_t index_offset
 *     [4..7]   uint32_t crc32c (over bytes [0 .. total_size - 13])
 *     [8..11]  uint32_t version
 *     [12..15] uint32_t magic
 * ============================================================================ */

typedef struct {
    uint32_t entry_offset;
    uint32_t key_offset;
    uint16_t key_len;
} isurus_lsm_sst_idx_t;

typedef struct {
    isurus_lsm_buf_t      buf;
    uint32_t              entry_count;
    uint32_t              index_count;
    uint32_t              index_offset;
    uint32_t              sparse_interval;
    uint64_t              min_seq;
    uint64_t              max_seq;
    isurus_lsm_sst_idx_t* index;
} isurus_lsm_sstable_t;

typedef struct {
    uint64_t       seq;
    uint8_t        op;
    const uint8_t* key;
    size_t         key_len;
    const uint8_t* val;
    size_t         val_len;
} isurus_lsm_kv_view_t;

static inline void isurus_lsm_sstable_init(isurus_lsm_sstable_t* sst) {
    if (!sst) {
        return;
    }
    memset(sst, 0, sizeof(*sst));
}

static inline void isurus_lsm_sstable_free(isurus_lsm_sstable_t* sst) {
    if (!sst) {
        return;
    }
    isurus_lsm_buf_free(&sst->buf);
    free(sst->index);
    memset(sst, 0, sizeof(*sst));
}

static inline isurus_lsm_status_t isurus_lsm_sst_decode_entry(
    const isurus_lsm_sstable_t* sst,
    size_t offset,
    isurus_lsm_kv_view_t* out,
    size_t* next_offset) {
    const uint8_t* base;
    uint16_t key_len;
    uint32_t val_len;
    uint8_t op;
    size_t total;

    if (!sst || !out || offset > sst->index_offset) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if (offset == sst->index_offset) {
        return ISURUS_LSM_NOT_FOUND;
    }
    if (sst->index_offset - offset < ISURUS_LSM_SST_ENT_HDR) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    base    = sst->buf.data + offset;
    op      = base[8];
    key_len = isurus_lsm_get_u16_le(base + 10);
    val_len = isurus_lsm_get_u32_le(base + 12);

    if ((op != ISURUS_LSM_OP_PUT && op != ISURUS_LSM_OP_DELETE) ||
        key_len == 0u || (size_t)key_len > ISURUS_LSM_MAX_KEY_LEN ||
        (size_t)val_len > ISURUS_LSM_MAX_VAL_LEN) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if ((size_t)val_len > SIZE_MAX - (ISURUS_LSM_SST_ENT_HDR + (size_t)key_len)) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    total = ISURUS_LSM_SST_ENT_HDR + (size_t)key_len + (size_t)val_len;
    if (total > sst->index_offset - offset) {
        return ISURUS_LSM_ERR_CORRUPT;
    }

    out->seq     = isurus_lsm_get_u64_le(base + 0);
    out->op      = op;
    out->key     = base + ISURUS_LSM_SST_ENT_HDR;
    out->key_len = (size_t)key_len;
    out->val     = (val_len > 0u) ? (base + ISURUS_LSM_SST_ENT_HDR + (size_t)key_len) : NULL;
    out->val_len = (size_t)val_len;
    if (next_offset) {
        *next_offset = offset + total;
    }
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_sstable_open(
    isurus_lsm_sstable_t* sst,
    const uint8_t* data,
    size_t len) {
    uint32_t magic, ver, entry_count, index_count, index_offset, sparse_interval;
    uint32_t ftr_idx_off, ftr_crc, ftr_ver, ftr_magic, calc_crc;
    size_t ftr_off;
    size_t pos;
    uint32_t i;
    isurus_lsm_status_t st;

    if (!sst || !data || len < ISURUS_LSM_SST_HDR_LEN + ISURUS_LSM_SST_FTR_LEN) {
        return ISURUS_LSM_ERR_INVALID;
    }

    magic           = isurus_lsm_get_u32_le(data + 0);
    ver             = isurus_lsm_get_u32_le(data + 4);
    entry_count     = isurus_lsm_get_u32_le(data + 8);
    index_count     = isurus_lsm_get_u32_le(data + 12);
    index_offset    = isurus_lsm_get_u32_le(data + 16);
    sparse_interval = isurus_lsm_get_u32_le(data + 20);

    ftr_off     = len - ISURUS_LSM_SST_FTR_LEN;
    ftr_idx_off = isurus_lsm_get_u32_le(data + ftr_off + 0);
    ftr_crc     = isurus_lsm_get_u32_le(data + ftr_off + 4);
    ftr_ver     = isurus_lsm_get_u32_le(data + ftr_off + 8);
    ftr_magic   = isurus_lsm_get_u32_le(data + ftr_off + 12);

    if (magic != ISURUS_LSM_SST_MAGIC || ftr_magic != ISURUS_LSM_SST_MAGIC ||
        ver != ISURUS_LSM_SST_VERSION || ftr_ver != ISURUS_LSM_SST_VERSION ||
        index_offset != ftr_idx_off || sparse_interval == 0u) {
        return ISURUS_LSM_ERR_CORRUPT;
    }
    if ((size_t)index_offset < ISURUS_LSM_SST_HDR_LEN || (size_t)index_offset > ftr_off) {
        return ISURUS_LSM_ERR_CORRUPT;
    }

    calc_crc = isurus_lsm_crc32c(data, ftr_off + 4u);
    if (calc_crc != ftr_crc) {
        return ISURUS_LSM_ERR_CORRUPT;
    }

    isurus_lsm_sstable_free(sst);
    st = isurus_lsm_buf_append(&sst->buf, data, len);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    sst->entry_count     = entry_count;
    sst->index_count     = index_count;
    sst->index_offset    = index_offset;
    sst->sparse_interval = sparse_interval;

    if (index_count > 0u) {
        sst->index = (isurus_lsm_sst_idx_t*)calloc(index_count, sizeof(isurus_lsm_sst_idx_t));
        if (!sst->index) {
            isurus_lsm_sstable_free(sst);
            return ISURUS_LSM_ERR_NOMEM;
        }
    }

    pos = (size_t)index_offset;
    for (i = 0u; i < index_count; i++) {
        uint32_t ent_off;
        uint16_t klen;
        if (ftr_off - pos < ISURUS_LSM_SST_IDX_ENT) {
            isurus_lsm_sstable_free(sst);
            return ISURUS_LSM_ERR_CORRUPT;
        }
        ent_off = isurus_lsm_get_u32_le(sst->buf.data + pos);
        klen    = isurus_lsm_get_u16_le(sst->buf.data + pos + 4u);
        pos += ISURUS_LSM_SST_IDX_ENT;
        if (klen == 0u || (size_t)klen > ftr_off - pos ||
            ent_off < ISURUS_LSM_SST_HDR_LEN || ent_off >= index_offset) {
            isurus_lsm_sstable_free(sst);
            return ISURUS_LSM_ERR_CORRUPT;
        }
        sst->index[i].entry_offset = ent_off;
        sst->index[i].key_offset   = (uint32_t)pos;
        sst->index[i].key_len      = klen;
        pos += (size_t)klen;
    }
    if (pos != ftr_off) {
        isurus_lsm_sstable_free(sst);
        return ISURUS_LSM_ERR_CORRUPT;
    }

    /* Compute min_seq / max_seq */
    pos = ISURUS_LSM_SST_HDR_LEN;
    while (pos < (size_t)index_offset) {
        isurus_lsm_kv_view_t kv;
        size_t next_pos = pos;
        st = isurus_lsm_sst_decode_entry(sst, pos, &kv, &next_pos);
        if (st != ISURUS_LSM_OK) {
            isurus_lsm_sstable_free(sst);
            return ISURUS_LSM_ERR_CORRUPT;
        }
        if (sst->min_seq == 0u || kv.seq < sst->min_seq) {
            sst->min_seq = kv.seq;
        }
        if (kv.seq > sst->max_seq) {
            sst->max_seq = kv.seq;
        }
        pos = next_pos;
    }
    return ISURUS_LSM_OK;
}

typedef struct {
    isurus_lsm_buf_t      buf;
    isurus_lsm_buf_t      idx_buf;
    isurus_lsm_sst_idx_t* index;
    size_t                index_len;
    size_t                index_cap;
    uint32_t              entry_count;
    uint32_t              sparse_interval;
    uint64_t              min_seq;
    uint64_t              max_seq;
} isurus_lsm_sst_builder_t;

static inline isurus_lsm_status_t isurus_lsm_sst_builder_init(
    isurus_lsm_sst_builder_t* b, uint32_t sparse_interval) {
    uint8_t hdr[ISURUS_LSM_SST_HDR_LEN];
    if (!b) {
        return ISURUS_LSM_ERR_INVALID;
    }
    memset(b, 0, sizeof(*b));
    b->sparse_interval = (sparse_interval == 0u)
                             ? ISURUS_LSM_DEFAULT_SPARSE_INTERVAL
                             : sparse_interval;
    memset(hdr, 0, sizeof(hdr));
    return isurus_lsm_buf_append(&b->buf, hdr, sizeof(hdr));
}

static inline void isurus_lsm_sst_builder_free(isurus_lsm_sst_builder_t* b) {
    if (!b) {
        return;
    }
    isurus_lsm_buf_free(&b->buf);
    isurus_lsm_buf_free(&b->idx_buf);
    free(b->index);
    memset(b, 0, sizeof(*b));
}

static inline isurus_lsm_status_t isurus_lsm_sst_builder_add(
    isurus_lsm_sst_builder_t* b,
    const isurus_lsm_kv_view_t* kv) {
    uint8_t ent_hdr[ISURUS_LSM_SST_ENT_HDR];
    uint32_t entry_offset;
    isurus_lsm_status_t st;

    if (!b || !kv || !kv->key || kv->key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (kv->key_len > 0xFFFFu || kv->val_len > 0xFFFFFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    if (b->buf.len > 0xFFFFFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }

    entry_offset = (uint32_t)b->buf.len;
    if ((b->entry_count % b->sparse_interval) == 0u) {
        uint8_t idx_hdr[ISURUS_LSM_SST_IDX_ENT];
        isurus_lsm_put_u32_le(idx_hdr + 0, entry_offset);
        isurus_lsm_put_u16_le(idx_hdr + 4, (uint16_t)kv->key_len);
        isurus_lsm_put_u16_le(idx_hdr + 6, 0u);
        st = isurus_lsm_buf_append(&b->idx_buf, idx_hdr, sizeof(idx_hdr));
        if (st != ISURUS_LSM_OK) {
            return st;
        }
        st = isurus_lsm_buf_append(&b->idx_buf, kv->key, kv->key_len);
        if (st != ISURUS_LSM_OK) {
            return st;
        }
        if (b->index_len == b->index_cap) {
            size_t new_cap = (b->index_cap == 0u) ? 8u : b->index_cap * 2u;
            isurus_lsm_sst_idx_t* next = (isurus_lsm_sst_idx_t*)realloc(
                b->index, new_cap * sizeof(isurus_lsm_sst_idx_t));
            if (!next) {
                return ISURUS_LSM_ERR_NOMEM;
            }
            b->index     = next;
            b->index_cap = new_cap;
        }
        b->index[b->index_len].entry_offset = entry_offset;
        /* key_offset fixed up once index_offset is known in finish() */
        b->index[b->index_len].key_offset =
            (uint32_t)(b->idx_buf.len - kv->key_len);
        b->index[b->index_len].key_len = (uint16_t)kv->key_len;
        b->index_len++;
    }

    isurus_lsm_put_u64_le(ent_hdr + 0, kv->seq);
    ent_hdr[8] = kv->op;
    ent_hdr[9] = 0u;
    isurus_lsm_put_u16_le(ent_hdr + 10, (uint16_t)kv->key_len);
    isurus_lsm_put_u32_le(ent_hdr + 12, (uint32_t)kv->val_len);

    st = isurus_lsm_buf_append(&b->buf, ent_hdr, sizeof(ent_hdr));
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    st = isurus_lsm_buf_append(&b->buf, kv->key, kv->key_len);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    if (kv->val_len > 0u) {
        st = isurus_lsm_buf_append(&b->buf, kv->val, kv->val_len);
        if (st != ISURUS_LSM_OK) {
            return st;
        }
    }

    if (b->min_seq == 0u || kv->seq < b->min_seq) {
        b->min_seq = kv->seq;
    }
    if (kv->seq > b->max_seq) {
        b->max_seq = kv->seq;
    }
    b->entry_count++;
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_sst_builder_finish(
    isurus_lsm_sst_builder_t* b,
    isurus_lsm_sstable_t* out_sst) {
    uint32_t index_offset;
    uint8_t ftr[ISURUS_LSM_SST_FTR_LEN];
    uint32_t crc;
    size_t i;
    isurus_lsm_status_t st;

    if (!b || !out_sst) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (b->buf.len > 0xFFFFFFFFu) {
        return ISURUS_LSM_ERR_TOO_LARGE;
    }
    index_offset = (uint32_t)b->buf.len;

    if (b->idx_buf.len > 0u) {
        st = isurus_lsm_buf_append(&b->buf, b->idx_buf.data, b->idx_buf.len);
        if (st != ISURUS_LSM_OK) {
            return st;
        }
    }

    /* Fix up relative key offsets to absolute offsets inside buf */
    for (i = 0u; i < b->index_len; i++) {
        b->index[i].key_offset += index_offset;
    }

    /* Write header */
    isurus_lsm_put_u32_le(b->buf.data + 0, ISURUS_LSM_SST_MAGIC);
    isurus_lsm_put_u32_le(b->buf.data + 4, ISURUS_LSM_SST_VERSION);
    isurus_lsm_put_u32_le(b->buf.data + 8, b->entry_count);
    isurus_lsm_put_u32_le(b->buf.data + 12, (uint32_t)b->index_len);
    isurus_lsm_put_u32_le(b->buf.data + 16, index_offset);
    isurus_lsm_put_u32_le(b->buf.data + 20, b->sparse_interval);

    /* Write footer with CRC32C over everything before footer crc field */
    isurus_lsm_put_u32_le(ftr + 0, index_offset);
    isurus_lsm_put_u32_le(ftr + 4, 0u);
    isurus_lsm_put_u32_le(ftr + 8, ISURUS_LSM_SST_VERSION);
    isurus_lsm_put_u32_le(ftr + 12, ISURUS_LSM_SST_MAGIC);

    st = isurus_lsm_buf_append(&b->buf, ftr, sizeof(ftr));
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    crc = isurus_lsm_crc32c(b->buf.data, b->buf.len - 12u);
    isurus_lsm_put_u32_le(b->buf.data + b->buf.len - 12u, crc);

    isurus_lsm_sstable_free(out_sst);
    out_sst->buf             = b->buf;
    out_sst->entry_count     = b->entry_count;
    out_sst->index_count     = (uint32_t)b->index_len;
    out_sst->index_offset    = index_offset;
    out_sst->sparse_interval = b->sparse_interval;
    out_sst->min_seq         = b->min_seq;
    out_sst->max_seq         = b->max_seq;
    out_sst->index           = b->index;

    /* Ownership transferred to out_sst */
    isurus_lsm_buf_init(&b->buf);
    isurus_lsm_buf_free(&b->idx_buf);
    b->index     = NULL;
    b->index_len = 0u;
    b->index_cap = 0u;
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_memtable_flush(
    const isurus_lsm_memtable_t* mt,
    isurus_lsm_sstable_t* out_sst,
    uint32_t sparse_interval) {
    isurus_lsm_sst_builder_t b;
    size_t i;
    isurus_lsm_status_t st;

    if (!mt || !out_sst) {
        return ISURUS_LSM_ERR_INVALID;
    }
    st = isurus_lsm_sst_builder_init(&b, sparse_interval);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    for (i = 0u; i < mt->len; i++) {
        isurus_lsm_kv_view_t kv;
        kv.seq     = mt->entries[i].seq;
        kv.op      = mt->entries[i].op;
        kv.key     = mt->entries[i].key;
        kv.key_len = mt->entries[i].key_len;
        kv.val     = mt->entries[i].val;
        kv.val_len = mt->entries[i].val_len;
        st = isurus_lsm_sst_builder_add(&b, &kv);
        if (st != ISURUS_LSM_OK) {
            isurus_lsm_sst_builder_free(&b);
            return st;
        }
    }
    st = isurus_lsm_sst_builder_finish(&b, out_sst);
    isurus_lsm_sst_builder_free(&b);
    return st;
}

/* Lookup via binary search on the sparse index followed by bounded block scan. */
static inline isurus_lsm_status_t isurus_lsm_sstable_get(
    const isurus_lsm_sstable_t* sst,
    const uint8_t* key,
    size_t key_len,
    const uint8_t** out_val,
    size_t* out_val_len,
    uint64_t* out_seq,
    uint8_t* out_op) {
    size_t lo, hi, start_off;
    size_t pos;

    if (!sst || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (sst->entry_count == 0u || sst->index_count == 0u || !sst->index) {
        return ISURUS_LSM_NOT_FOUND;
    }

    /* Binary search: find largest index i where index[i].key <= target key */
    lo = 0u;
    hi = sst->index_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        const uint8_t* ikey = sst->buf.data + sst->index[mid].key_offset;
        size_t ilen = sst->index[mid].key_len;
        int c = isurus_lsm_key_cmp(ikey, ilen, key, key_len);
        if (c <= 0) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    if (lo == 0u) {
        /* Target key is strictly less than the first key in the SSTable */
        return ISURUS_LSM_NOT_FOUND;
    }
    start_off = (size_t)sst->index[lo - 1u].entry_offset;

    /* Scan forward within the candidate block (stop early if key > target) */
    pos = start_off;
    while (pos < (size_t)sst->index_offset) {
        isurus_lsm_kv_view_t kv;
        size_t next_pos = pos;
        isurus_lsm_status_t st = isurus_lsm_sst_decode_entry(sst, pos, &kv, &next_pos);
        int c;
        if (st != ISURUS_LSM_OK) {
            return st;
        }
        c = isurus_lsm_key_cmp(kv.key, kv.key_len, key, key_len);
        if (c == 0) {
            if (out_seq) {
                *out_seq = kv.seq;
            }
            if (out_op) {
                *out_op = kv.op;
            }
            if (kv.op == ISURUS_LSM_OP_DELETE) {
                if (out_val) {
                    *out_val = NULL;
                }
                if (out_val_len) {
                    *out_val_len = 0u;
                }
                return ISURUS_LSM_TOMBSTONE;
            }
            if (out_val) {
                *out_val = kv.val;
            }
            if (out_val_len) {
                *out_val_len = kv.val_len;
            }
            return ISURUS_LSM_OK;
        }
        if (c > 0) {
            return ISURUS_LSM_NOT_FOUND;
        }
        pos = next_pos;
    }
    return ISURUS_LSM_NOT_FOUND;
}

/* ============================================================================
 * Multi-Way Merge & SSTable Compaction
 * ============================================================================ */

typedef struct {
    const isurus_lsm_memtable_t* mt;  /* non-NULL if MemTable source */
    const isurus_lsm_sstable_t*  sst; /* non-NULL if SSTable source */
    size_t                       pos; /* index for mt, byte offset for sst */
    isurus_lsm_kv_view_t         cur;
    bool                         valid;
} isurus_lsm_src_cursor_t;

static inline void isurus_lsm_cursor_advance(isurus_lsm_src_cursor_t* c) {
    if (!c) {
        return;
    }
    if (c->mt) {
        if (c->pos < c->mt->len) {
            const isurus_lsm_entry_t* e = &c->mt->entries[c->pos++];
            c->cur.seq     = e->seq;
            c->cur.op      = e->op;
            c->cur.key     = e->key;
            c->cur.key_len = e->key_len;
            c->cur.val     = e->val;
            c->cur.val_len = e->val_len;
            c->valid       = true;
        } else {
            c->valid = false;
        }
    } else if (c->sst) {
        if (c->pos < (size_t)c->sst->index_offset) {
            size_t next_pos = c->pos;
            if (isurus_lsm_sst_decode_entry(c->sst, c->pos, &c->cur, &next_pos) ==
                ISURUS_LSM_OK) {
                c->pos   = next_pos;
                c->valid = true;
            } else {
                c->valid = false;
            }
        } else {
            c->valid = false;
        }
    } else {
        c->valid = false;
    }
}

/* Compacts an array of SSTables into a single sorted SSTable.
 * For identical keys, keeps the entry with the highest sequence number.
 * If drop_tombstones is true (bottommost level), DELETE tombstones are dropped. */
static inline isurus_lsm_status_t isurus_lsm_compact_tables(
    const isurus_lsm_sstable_t* const* tables,
    size_t table_count,
    bool drop_tombstones,
    uint32_t sparse_interval,
    isurus_lsm_sstable_t* out_sst) {
    isurus_lsm_src_cursor_t* cursors = NULL;
    isurus_lsm_sst_builder_t builder;
    size_t i;
    isurus_lsm_status_t st;

    if (!out_sst || (table_count > 0u && !tables)) {
        return ISURUS_LSM_ERR_INVALID;
    }
    st = isurus_lsm_sst_builder_init(&builder, sparse_interval);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    if (table_count > 0u) {
        cursors = (isurus_lsm_src_cursor_t*)calloc(
            table_count, sizeof(isurus_lsm_src_cursor_t));
        if (!cursors) {
            isurus_lsm_sst_builder_free(&builder);
            return ISURUS_LSM_ERR_NOMEM;
        }
        for (i = 0u; i < table_count; i++) {
            cursors[i].sst = tables[i];
            cursors[i].pos = ISURUS_LSM_SST_HDR_LEN;
            isurus_lsm_cursor_advance(&cursors[i]);
        }
    }

    for (;;) {
        size_t best = table_count;
        isurus_lsm_kv_view_t winner;

        /* Pick smallest key across all active cursors; break ties by highest seq */
        for (i = 0u; i < table_count; i++) {
            int cmp;
            if (!cursors[i].valid) {
                continue;
            }
            if (best == table_count) {
                best = i;
                continue;
            }
            cmp = isurus_lsm_key_cmp(cursors[i].cur.key, cursors[i].cur.key_len,
                                     cursors[best].cur.key, cursors[best].cur.key_len);
            if (cmp < 0 ||
                (cmp == 0 && cursors[i].cur.seq > cursors[best].cur.seq)) {
                best = i;
            }
        }
        if (best == table_count) {
            break;
        }

        winner = cursors[best].cur;

        /* Advance all cursors that match winner's key (dropping shadowed entries) */
        for (i = 0u; i < table_count; i++) {
            if (!cursors[i].valid) {
                continue;
            }
            if (isurus_lsm_key_cmp(cursors[i].cur.key, cursors[i].cur.key_len,
                                   winner.key, winner.key_len) == 0) {
                isurus_lsm_cursor_advance(&cursors[i]);
            }
        }

        /* At bottommost level, drop DELETE tombstones */
        if (drop_tombstones && winner.op == ISURUS_LSM_OP_DELETE) {
            continue;
        }
        st = isurus_lsm_sst_builder_add(&builder, &winner);
        if (st != ISURUS_LSM_OK) {
            free(cursors);
            isurus_lsm_sst_builder_free(&builder);
            return st;
        }
    }

    free(cursors);
    st = isurus_lsm_sst_builder_finish(&builder, out_sst);
    isurus_lsm_sst_builder_free(&builder);
    return st;
}

/* ============================================================================
 * Multi-Level LSM-Tree Key-Value Database Engine
 * ============================================================================ */

typedef struct {
    isurus_lsm_buf_t      wal;
    isurus_lsm_memtable_t memtable;
    uint64_t              next_seq;
    uint32_t              sparse_interval;
    uint32_t              level_counts[ISURUS_LSM_MAX_LEVELS];
    isurus_lsm_sstable_t  levels[ISURUS_LSM_MAX_LEVELS][ISURUS_LSM_MAX_TABLES_PER_LEVEL];
} isurus_lsm_db_t;

static inline void isurus_lsm_db_init(isurus_lsm_db_t* db) {
    if (!db) {
        return;
    }
    memset(db, 0, sizeof(*db));
    isurus_lsm_buf_init(&db->wal);
    isurus_lsm_memtable_init(&db->memtable);
    db->next_seq        = 1u;
    db->sparse_interval = ISURUS_LSM_DEFAULT_SPARSE_INTERVAL;
}

static inline void isurus_lsm_db_free(isurus_lsm_db_t* db) {
    uint32_t lvl, i;
    if (!db) {
        return;
    }
    isurus_lsm_buf_free(&db->wal);
    isurus_lsm_memtable_free(&db->memtable);
    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        for (i = 0u; i < db->level_counts[lvl]; i++) {
            isurus_lsm_sstable_free(&db->levels[lvl][i]);
        }
        db->level_counts[lvl] = 0u;
    }
    db->next_seq = 1u;
}

static inline isurus_lsm_status_t isurus_lsm_db_put(
    isurus_lsm_db_t* db,
    const uint8_t* key,
    size_t key_len,
    const uint8_t* val,
    size_t val_len) {
    uint64_t seq;
    size_t prev_wal_len;
    isurus_lsm_status_t st;

    if (!db || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    seq          = db->next_seq;
    prev_wal_len = db->wal.len;

    st = isurus_lsm_wal_encode_record(&db->wal, ISURUS_LSM_OP_PUT, seq,
                                      key, key_len, val, val_len);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    st = isurus_lsm_memtable_put(&db->memtable, key, key_len, val, val_len, seq);
    if (st != ISURUS_LSM_OK) {
        db->wal.len = prev_wal_len;
        return st;
    }
    db->next_seq = seq + 1u;
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_db_del(
    isurus_lsm_db_t* db,
    const uint8_t* key,
    size_t key_len) {
    uint64_t seq;
    size_t prev_wal_len;
    isurus_lsm_status_t st;

    if (!db || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }
    seq          = db->next_seq;
    prev_wal_len = db->wal.len;

    st = isurus_lsm_wal_encode_record(&db->wal, ISURUS_LSM_OP_DELETE, seq,
                                      key, key_len, NULL, 0u);
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    st = isurus_lsm_memtable_del(&db->memtable, key, key_len, seq);
    if (st != ISURUS_LSM_OK) {
        db->wal.len = prev_wal_len;
        return st;
    }
    db->next_seq = seq + 1u;
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_db_get(
    const isurus_lsm_db_t* db,
    const uint8_t* key,
    size_t key_len,
    const uint8_t** out_val,
    size_t* out_val_len) {
    uint32_t lvl;
    isurus_lsm_status_t st;

    if (!db || !key || key_len == 0u) {
        return ISURUS_LSM_ERR_INVALID;
    }

    /* 1. Check active MemTable (always newest) */
    st = isurus_lsm_memtable_get(&db->memtable, key, key_len,
                                 out_val, out_val_len, NULL, NULL);
    if (st == ISURUS_LSM_OK) {
        return ISURUS_LSM_OK;
    }
    if (st == ISURUS_LSM_TOMBSTONE) {
        return ISURUS_LSM_NOT_FOUND;
    }
    if (st != ISURUS_LSM_NOT_FOUND) {
        return st;
    }

    /* 2. Check SSTables from L0 (newest) to bottommost level (oldest),
     *    scanning each level from newest table to oldest table. */
    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        uint32_t cnt = db->level_counts[lvl];
        while (cnt > 0u) {
            cnt--;
            st = isurus_lsm_sstable_get(&db->levels[lvl][cnt], key, key_len,
                                        out_val, out_val_len, NULL, NULL);
            if (st == ISURUS_LSM_OK) {
                return ISURUS_LSM_OK;
            }
            if (st == ISURUS_LSM_TOMBSTONE) {
                return ISURUS_LSM_NOT_FOUND;
            }
            if (st != ISURUS_LSM_NOT_FOUND) {
                return st;
            }
        }
    }
    return ISURUS_LSM_NOT_FOUND;
}

static inline isurus_lsm_status_t isurus_lsm_db_flush(isurus_lsm_db_t* db) {
    isurus_lsm_sstable_t sst;
    isurus_lsm_status_t st;

    if (!db) {
        return ISURUS_LSM_ERR_INVALID;
    }
    if (db->memtable.len == 0u) {
        return ISURUS_LSM_OK;
    }
    if (db->level_counts[0] >= ISURUS_LSM_MAX_TABLES_PER_LEVEL) {
        return ISURUS_LSM_ERR_FULL;
    }
    isurus_lsm_sstable_init(&sst);
    st = isurus_lsm_memtable_flush(&db->memtable, &sst, db->sparse_interval);
    if (st != ISURUS_LSM_OK) {
        isurus_lsm_sstable_free(&sst);
        return st;
    }
    db->levels[0][db->level_counts[0]++] = sst;
    isurus_lsm_memtable_clear(&db->memtable);
    return ISURUS_LSM_OK;
}

/* Compacts `level` into `level + 1` (or in-place if `level` is bottommost).
 * At the bottommost level, expired DELETE tombstones are dropped. */
static inline isurus_lsm_status_t isurus_lsm_db_compact_level(
    isurus_lsm_db_t* db, uint32_t level) {
    uint32_t target_level;
    bool drop_tombstones;
    const isurus_lsm_sstable_t* inputs[ISURUS_LSM_MAX_TABLES_PER_LEVEL * 2u];
    size_t n_inputs = 0u;
    uint32_t i;
    isurus_lsm_sstable_t merged;
    isurus_lsm_status_t st;

    if (!db || level >= ISURUS_LSM_MAX_LEVELS) {
        return ISURUS_LSM_ERR_INVALID;
    }
    target_level = (level + 1u < ISURUS_LSM_MAX_LEVELS) ? (level + 1u) : level;
    drop_tombstones = (target_level == ISURUS_LSM_MAX_LEVELS - 1u);

    for (i = 0u; i < db->level_counts[level]; i++) {
        inputs[n_inputs++] = &db->levels[level][i];
    }
    if (target_level != level) {
        for (i = 0u; i < db->level_counts[target_level]; i++) {
            inputs[n_inputs++] = &db->levels[target_level][i];
        }
    }
    if (n_inputs == 0u) {
        return ISURUS_LSM_OK;
    }

    isurus_lsm_sstable_init(&merged);
    st = isurus_lsm_compact_tables(inputs, n_inputs, drop_tombstones,
                                   db->sparse_interval, &merged);
    if (st != ISURUS_LSM_OK) {
        isurus_lsm_sstable_free(&merged);
        return st;
    }

    for (i = 0u; i < db->level_counts[level]; i++) {
        isurus_lsm_sstable_free(&db->levels[level][i]);
    }
    db->level_counts[level] = 0u;

    if (target_level != level) {
        for (i = 0u; i < db->level_counts[target_level]; i++) {
            isurus_lsm_sstable_free(&db->levels[target_level][i]);
        }
        db->level_counts[target_level] = 0u;
    }

    if (merged.entry_count > 0u) {
        db->levels[target_level][0]    = merged;
        db->level_counts[target_level] = 1u;
    } else {
        isurus_lsm_sstable_free(&merged);
    }
    return ISURUS_LSM_OK;
}

static inline isurus_lsm_status_t isurus_lsm_wal_apply_to_db(
    const isurus_lsm_wal_record_t* rec, void* ctx) {
    isurus_lsm_db_t* db = (isurus_lsm_db_t*)ctx;
    if (rec->op == ISURUS_LSM_OP_PUT) {
        return isurus_lsm_memtable_put(&db->memtable, rec->key, rec->key_len,
                                       rec->val, rec->val_len, rec->seq);
    }
    if (rec->op == ISURUS_LSM_OP_DELETE) {
        return isurus_lsm_memtable_del(&db->memtable, rec->key, rec->key_len,
                                       rec->seq);
    }
    return ISURUS_LSM_ERR_CORRUPT;
}

static inline isurus_lsm_status_t isurus_lsm_db_recover(
    isurus_lsm_db_t* db,
    const uint8_t* wal_data,
    size_t wal_len,
    isurus_lsm_wal_replay_report_t* report) {
    isurus_lsm_wal_replay_report_t rep;
    isurus_lsm_status_t st;
    memset(&rep, 0, sizeof(rep));

    if (!db) {
        return ISURUS_LSM_ERR_INVALID;
    }
    st = isurus_lsm_wal_replay(wal_data, wal_len, isurus_lsm_wal_apply_to_db,
                               db, &rep);
    if (report) {
        *report = rep;
    }
    if (st != ISURUS_LSM_OK) {
        return st;
    }
    if (rep.max_seq >= db->next_seq) {
        db->next_seq = rep.max_seq + 1u;
    }
    isurus_lsm_buf_clear(&db->wal);
    if (rep.valid_bytes > 0u) {
        st = isurus_lsm_buf_append(&db->wal, wal_data, rep.valid_bytes);
        if (st != ISURUS_LSM_OK) {
            return st;
        }
    }
    return ISURUS_LSM_OK;
}

/* ============================================================================
 * Sorted Range Scan Iterator (inclusive [start_key, end_key])
 * ============================================================================ */

typedef struct {
    isurus_lsm_src_cursor_t* cursors;
    size_t                   n_cursors;
    const uint8_t*           start_key;
    size_t                   start_len;
    const uint8_t*           end_key;
    size_t                   end_len;
    bool                     done;
} isurus_lsm_iter_t;

static inline isurus_lsm_status_t isurus_lsm_iter_init(
    isurus_lsm_iter_t* it,
    const isurus_lsm_db_t* db,
    const uint8_t* start_key,
    size_t start_len,
    const uint8_t* end_key,
    size_t end_len) {
    size_t total_srcs = 1u;
    uint32_t lvl, i;
    size_t idx = 0u;

    if (!it || !db) {
        return ISURUS_LSM_ERR_INVALID;
    }
    memset(it, 0, sizeof(*it));
    it->start_key = start_key;
    it->start_len = start_len;
    it->end_key   = end_key;
    it->end_len   = end_len;

    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        total_srcs += (size_t)db->level_counts[lvl];
    }

    it->cursors = (isurus_lsm_src_cursor_t*)calloc(
        total_srcs, sizeof(isurus_lsm_src_cursor_t));
    if (!it->cursors) {
        return ISURUS_LSM_ERR_NOMEM;
    }
    it->n_cursors = total_srcs;

    it->cursors[idx].mt  = &db->memtable;
    it->cursors[idx].pos = 0u;
    isurus_lsm_cursor_advance(&it->cursors[idx]);
    idx++;

    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        for (i = 0u; i < db->level_counts[lvl]; i++) {
            it->cursors[idx].sst = &db->levels[lvl][i];
            it->cursors[idx].pos = ISURUS_LSM_SST_HDR_LEN;
            isurus_lsm_cursor_advance(&it->cursors[idx]);
            idx++;
        }
    }

    /* Fast-forward cursors strictly below start_key */
    if (start_key && start_len > 0u) {
        for (idx = 0u; idx < it->n_cursors; idx++) {
            while (it->cursors[idx].valid &&
                   isurus_lsm_key_cmp(it->cursors[idx].cur.key,
                                      it->cursors[idx].cur.key_len,
                                      start_key, start_len) < 0) {
                isurus_lsm_cursor_advance(&it->cursors[idx]);
            }
        }
    }
    return ISURUS_LSM_OK;
}

static inline void isurus_lsm_iter_free(isurus_lsm_iter_t* it) {
    if (!it) {
        return;
    }
    free(it->cursors);
    memset(it, 0, sizeof(*it));
}

static inline bool isurus_lsm_iter_next(isurus_lsm_iter_t* it,
                                        isurus_lsm_kv_view_t* out) {
    if (!it || it->done || !out) {
        return false;
    }
    for (;;) {
        size_t i;
        size_t best = it->n_cursors;
        isurus_lsm_kv_view_t winner;

        for (i = 0u; i < it->n_cursors; i++) {
            int cmp;
            if (!it->cursors[i].valid) {
                continue;
            }
            if (best == it->n_cursors) {
                best = i;
                continue;
            }
            cmp = isurus_lsm_key_cmp(it->cursors[i].cur.key,
                                     it->cursors[i].cur.key_len,
                                     it->cursors[best].cur.key,
                                     it->cursors[best].cur.key_len);
            if (cmp < 0 ||
                (cmp == 0 && it->cursors[i].cur.seq > it->cursors[best].cur.seq)) {
                best = i;
            }
        }
        if (best == it->n_cursors) {
            it->done = true;
            return false;
        }

        winner = it->cursors[best].cur;
        if (it->end_key && it->end_len > 0u &&
            isurus_lsm_key_cmp(winner.key, winner.key_len,
                               it->end_key, it->end_len) > 0) {
            it->done = true;
            return false;
        }

        for (i = 0u; i < it->n_cursors; i++) {
            if (!it->cursors[i].valid) {
                continue;
            }
            if (isurus_lsm_key_cmp(it->cursors[i].cur.key,
                                   it->cursors[i].cur.key_len,
                                   winner.key, winner.key_len) == 0) {
                isurus_lsm_cursor_advance(&it->cursors[i]);
            }
        }

        if (winner.op == ISURUS_LSM_OP_DELETE) {
            continue;
        }
        *out = winner;
        return true;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_LSM_KV_H */
