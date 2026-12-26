#ifndef ISURUS_KV_PRODUCT_SERVER_H
#define ISURUS_KV_PRODUCT_SERVER_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "disk_engine.h"
#include "isurus_cache_resp.h"
#include "isurus_compress.h"
#include "isurus_consistent_hash.h"
#include "isurus_lsm_kv.h"
#include "isurus_metrics.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Value Compression Envelope (stored inside LSM-KV values)
 *   [0]    : flags (0x00 = raw, 0x01 = LZ4)
 *   [1..3] : magic 'I','K','V'
 *   [4..7] : little-endian uint32 uncompressed byte length
 * ============================================================================ */

#define ISURUS_KV_VAL_HDR_LEN        8u
#define ISURUS_KV_VAL_FLAG_RAW       ((uint8_t)0x00u)
#define ISURUS_KV_VAL_FLAG_LZ4       ((uint8_t)0x01u)
#define ISURUS_KV_DEFAULT_LZ4_THRESH 128u
#define ISURUS_KV_MAX_SCAN_LIMIT     1024u

/* Reserved internal key prefixes for Redis-parity structures & TTL */
#define ISURUS_KV_PFX_TTL            ((uint8_t)0x01u)
#define ISURUS_KV_PFX_HASH           ((uint8_t)0x02u)
#define ISURUS_KV_PFX_LIST_META      ((uint8_t)0x03u)
#define ISURUS_KV_PFX_LIST_ITEM      ((uint8_t)0x04u)
#define ISURUS_KV_LIST_MID           ((uint64_t)0x8000000000000000ULL)

#define ISURUS_KV_OK                 0
#define ISURUS_KV_NOT_FOUND          1
#define ISURUS_KV_ERR_ARG            (-1)
#define ISURUS_KV_ERR_NOMEM          (-2)
#define ISURUS_KV_ERR_LSM            (-3)
#define ISURUS_KV_ERR_COMPRESS       (-4)
#define ISURUS_KV_ERR_CORRUPT        (-5)
#define ISURUS_KV_ERR_EMPTY_RING     (-6)
#define ISURUS_KV_ERR_IO             (-7)

typedef struct {
    const uint8_t* data;
    size_t         len;
} isurus_kv_slice_t;

typedef struct {
    char*  data;
    size_t len;
    size_t cap;
} isurus_kv_outbuf_t;

typedef struct {
    isurus_lsm_db_t       db;
    isurus_kv_disk_t      disk;
    isurus_chash_ring_t   ring;
    isurus_metrics_reg_t  metrics;

    isurus_metric_t*      m_cmds_total;
    isurus_metric_t*      m_sets_total;
    isurus_metric_t*      m_gets_total;
    isurus_metric_t*      m_get_hits;
    isurus_metric_t*      m_get_misses;
    isurus_metric_t*      m_dels_total;
    isurus_metric_t*      m_scans_total;
    isurus_metric_t*      m_compactions_total;
    isurus_metric_t*      m_lz4_compressed;
    isurus_metric_t*      m_lz4_bytes_saved;
    isurus_metric_t*      m_errors_total;
    isurus_metric_t*      m_wal_bytes;
    isurus_metric_t*      m_sst_count;
    isurus_metric_t*      m_memtable_entries;
    isurus_metric_t*      m_fsyncs_total;
    isurus_metric_t*      m_expired_total;

    size_t                lz4_threshold;
    uint64_t              compactions_done;
    uint64_t              compressed_puts;
    uint64_t              bytes_saved;
    uint64_t              expired_evicted;
    int                   initialized;
} isurus_kv_server_t;

/* ============================================================================
 * Dynamic Output Buffer Helpers
 * ============================================================================ */

static inline void isurus_kv_outbuf_init(isurus_kv_outbuf_t* b) {
    if (!b) {
        return;
    }
    b->data = NULL;
    b->len  = 0u;
    b->cap  = 0u;
}

static inline void isurus_kv_outbuf_free(isurus_kv_outbuf_t* b) {
    if (!b) {
        return;
    }
    free(b->data);
    b->data = NULL;
    b->len  = 0u;
    b->cap  = 0u;
}

static inline int isurus_kv_outbuf_reserve(isurus_kv_outbuf_t* b, size_t extra) {
    size_t need;
    size_t new_cap;
    char*  next;

    if (!b) {
        return ISURUS_KV_ERR_ARG;
    }
    if (extra > SIZE_MAX - b->len - 1u) {
        return ISURUS_KV_ERR_NOMEM;
    }
    need = b->len + extra + 1u;
    if (need <= b->cap) {
        return ISURUS_KV_OK;
    }
    new_cap = (b->cap == 0u) ? 256u : b->cap;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = need;
            break;
        }
        new_cap *= 2u;
    }
    next = (char*)realloc(b->data, new_cap);
    if (!next) {
        return ISURUS_KV_ERR_NOMEM;
    }
    b->data = next;
    b->cap  = new_cap;
    return ISURUS_KV_OK;
}

static inline int isurus_kv_outbuf_append(isurus_kv_outbuf_t* b,
                                          const void* data,
                                          size_t len) {
    int rc = isurus_kv_outbuf_reserve(b, len);
    if (rc != ISURUS_KV_OK) {
        return rc;
    }
    if (len > 0u) {
        memcpy(b->data + b->len, data, len);
        b->len += len;
    }
    b->data[b->len] = '\0';
    return ISURUS_KV_OK;
}

static inline int isurus_kv_outbuf_append_cstr(isurus_kv_outbuf_t* b,
                                               const char* s) {
    if (!s) {
        return ISURUS_KV_ERR_ARG;
    }
    return isurus_kv_outbuf_append(b, s, strlen(s));
}

/* ============================================================================
 * RESP3 Response Encoders
 * ============================================================================ */

static inline int isurus_kv_resp_simple(isurus_kv_outbuf_t* out, const char* s) {
    int rc;
    rc = isurus_kv_outbuf_append(out, "+", 1u);
    if (rc != ISURUS_KV_OK) return rc;
    rc = isurus_kv_outbuf_append_cstr(out, s);
    if (rc != ISURUS_KV_OK) return rc;
    return isurus_kv_outbuf_append(out, "\r\n", 2u);
}

static inline int isurus_kv_resp_error(isurus_kv_outbuf_t* out, const char* msg) {
    int rc;
    rc = isurus_kv_outbuf_append(out, "-ERR ", 5u);
    if (rc != ISURUS_KV_OK) return rc;
    rc = isurus_kv_outbuf_append_cstr(out, msg);
    if (rc != ISURUS_KV_OK) return rc;
    return isurus_kv_outbuf_append(out, "\r\n", 2u);
}

static inline int isurus_kv_resp_int(isurus_kv_outbuf_t* out, int64_t val) {
    char tmp[32];
    size_t n = 0u;
    int rc;
    if (isurus_resp_format_i64(tmp, val, &n) != ISURUS_RESP_OK) {
        return ISURUS_KV_ERR_ARG;
    }
    rc = isurus_kv_outbuf_append(out, ":", 1u);
    if (rc != ISURUS_KV_OK) return rc;
    rc = isurus_kv_outbuf_append(out, tmp, n);
    if (rc != ISURUS_KV_OK) return rc;
    return isurus_kv_outbuf_append(out, "\r\n", 2u);
}

static inline int isurus_kv_resp_null(isurus_kv_outbuf_t* out) {
    return isurus_kv_outbuf_append(out, "_\r\n", 3u);
}

static inline int isurus_kv_resp_bulk(isurus_kv_outbuf_t* out,
                                      const void* data,
                                      size_t len) {
    char tmp[32];
    size_t n = 0u;
    int rc;
    if (isurus_resp_format_u64(tmp, (uint64_t)len, &n) != ISURUS_RESP_OK) {
        return ISURUS_KV_ERR_ARG;
    }
    rc = isurus_kv_outbuf_append(out, "$", 1u);
    if (rc != ISURUS_KV_OK) return rc;
    rc = isurus_kv_outbuf_append(out, tmp, n);
    if (rc != ISURUS_KV_OK) return rc;
    rc = isurus_kv_outbuf_append(out, "\r\n", 2u);
    if (rc != ISURUS_KV_OK) return rc;
    if (len > 0u) {
        rc = isurus_kv_outbuf_append(out, data, len);
        if (rc != ISURUS_KV_OK) return rc;
    }
    return isurus_kv_outbuf_append(out, "\r\n", 2u);
}

static inline int isurus_kv_resp_array_hdr(isurus_kv_outbuf_t* out, size_t count) {
    char tmp[32];
    size_t n = 0u;
    int rc;
    if (isurus_resp_format_u64(tmp, (uint64_t)count, &n) != ISURUS_RESP_OK) {
        return ISURUS_KV_ERR_ARG;
    }
    rc = isurus_kv_outbuf_append(out, "*", 1u);
    if (rc != ISURUS_KV_OK) return rc;
    rc = isurus_kv_outbuf_append(out, tmp, n);
    if (rc != ISURUS_KV_OK) return rc;
    return isurus_kv_outbuf_append(out, "\r\n", 2u);
}

/* ============================================================================
 * Transparent LZ4 Value Envelope
 * ============================================================================ */

static inline int isurus_kv_encode_val(isurus_kv_server_t* srv,
                                       const uint8_t* raw,
                                       size_t raw_len,
                                       uint8_t** out_buf,
                                       size_t* out_len,
                                       int* out_compressed) {
    size_t thresh = srv ? srv->lz4_threshold : ISURUS_KV_DEFAULT_LZ4_THRESH;
    uint8_t* buf = NULL;
    size_t total;

    if (!out_buf || !out_len || (!raw && raw_len > 0u)) {
        return ISURUS_KV_ERR_ARG;
    }
    *out_buf = NULL;
    *out_len = 0u;
    if (out_compressed) {
        *out_compressed = 0;
    }
    if (raw_len > (size_t)UINT32_MAX ||
        raw_len + ISURUS_KV_VAL_HDR_LEN > ISURUS_LSM_MAX_VAL_LEN) {
        return ISURUS_KV_ERR_LSM;
    }

    /* Try LZ4 when value meets threshold */
    if (raw_len >= thresh) {
        size_t bound = isurus_cmp_lz4_compress_bound(raw_len);
        uint8_t* cbuf = (uint8_t*)malloc(bound);
        if (cbuf) {
            size_t clen = 0u;
            int crc = isurus_cmp_lz4_compress(raw, raw_len, cbuf, bound, &clen);
            if (crc == ISURUS_CMP_OK && clen < raw_len &&
                clen + ISURUS_KV_VAL_HDR_LEN <= ISURUS_LSM_MAX_VAL_LEN) {
                total = ISURUS_KV_VAL_HDR_LEN + clen;
                buf = (uint8_t*)malloc(total);
                if (!buf) {
                    free(cbuf);
                    return ISURUS_KV_ERR_NOMEM;
                }
                buf[0] = ISURUS_KV_VAL_FLAG_LZ4;
                buf[1] = (uint8_t)'I';
                buf[2] = (uint8_t)'K';
                buf[3] = (uint8_t)'V';
                isurus_lsm_put_u32_le(buf + 4u, (uint32_t)raw_len);
                memcpy(buf + ISURUS_KV_VAL_HDR_LEN, cbuf, clen);
                free(cbuf);
                *out_buf = buf;
                *out_len = total;
                if (out_compressed) {
                    *out_compressed = 1;
                }
                if (srv) {
                    srv->compressed_puts++;
                    srv->bytes_saved += (uint64_t)(raw_len - clen);
                    if (srv->m_lz4_compressed) {
                        (void)isurus_counter_inc(srv->m_lz4_compressed);
                    }
                    if (srv->m_lz4_bytes_saved) {
                        (void)isurus_counter_add(srv->m_lz4_bytes_saved,
                                                 (double)(raw_len - clen));
                    }
                }
                return ISURUS_KV_OK;
            }
            free(cbuf);
        }
    }

    total = ISURUS_KV_VAL_HDR_LEN + raw_len;
    buf = (uint8_t*)malloc(total);
    if (!buf) {
        return ISURUS_KV_ERR_NOMEM;
    }
    buf[0] = ISURUS_KV_VAL_FLAG_RAW;
    buf[1] = (uint8_t)'I';
    buf[2] = (uint8_t)'K';
    buf[3] = (uint8_t)'V';
    isurus_lsm_put_u32_le(buf + 4u, (uint32_t)raw_len);
    if (raw_len > 0u) {
        memcpy(buf + ISURUS_KV_VAL_HDR_LEN, raw, raw_len);
    }
    *out_buf = buf;
    *out_len = total;
    return ISURUS_KV_OK;
}

static inline int isurus_kv_decode_val(const uint8_t* stored,
                                       size_t stored_len,
                                       uint8_t** out_buf,
                                       size_t* out_len) {
    uint8_t  flag;
    uint32_t raw_len;
    uint8_t* out;

    if (!out_buf || !out_len || (!stored && stored_len > 0u)) {
        return ISURUS_KV_ERR_ARG;
    }
    *out_buf = NULL;
    *out_len = 0u;

    /* Pass through unframed legacy values safely if too short or no magic */
    if (stored_len < ISURUS_KV_VAL_HDR_LEN ||
        stored[1] != (uint8_t)'I' ||
        stored[2] != (uint8_t)'K' ||
        stored[3] != (uint8_t)'V') {
        out = (uint8_t*)malloc(stored_len + 1u);
        if (!out) {
            return ISURUS_KV_ERR_NOMEM;
        }
        if (stored_len > 0u) {
            memcpy(out, stored, stored_len);
        }
        out[stored_len] = '\0';
        *out_buf = out;
        *out_len = stored_len;
        return ISURUS_KV_OK;
    }

    flag    = stored[0];
    raw_len = isurus_lsm_get_u32_le(stored + 4u);

    if (flag == ISURUS_KV_VAL_FLAG_RAW) {
        if (stored_len - ISURUS_KV_VAL_HDR_LEN != (size_t)raw_len) {
            return ISURUS_KV_ERR_CORRUPT;
        }
        out = (uint8_t*)malloc((size_t)raw_len + 1u);
        if (!out) {
            return ISURUS_KV_ERR_NOMEM;
        }
        if (raw_len > 0u) {
            memcpy(out, stored + ISURUS_KV_VAL_HDR_LEN, (size_t)raw_len);
        }
        out[raw_len] = '\0';
        *out_buf = out;
        *out_len = (size_t)raw_len;
        return ISURUS_KV_OK;
    }

    if (flag == ISURUS_KV_VAL_FLAG_LZ4) {
        size_t got_len = 0u;
        int drc;
        out = (uint8_t*)malloc((size_t)raw_len + 1u);
        if (!out) {
            return ISURUS_KV_ERR_NOMEM;
        }
        drc = isurus_cmp_lz4_decompress(stored + ISURUS_KV_VAL_HDR_LEN,
                                        stored_len - ISURUS_KV_VAL_HDR_LEN,
                                        out, (size_t)raw_len, &got_len);
        if (drc != ISURUS_CMP_OK || got_len != (size_t)raw_len) {
            free(out);
            return ISURUS_KV_ERR_CORRUPT;
        }
        out[raw_len] = '\0';
        *out_buf = out;
        *out_len = (size_t)raw_len;
        return ISURUS_KV_OK;
    }

    return ISURUS_KV_ERR_CORRUPT;
}

/* ============================================================================
 * Server Lifecycle & Operations
 * ============================================================================ */

static inline void isurus_kv_update_gauges(isurus_kv_server_t* srv) {
    uint32_t lvl;
    uint32_t sst_total = 0u;

    if (!srv || !srv->initialized) {
        return;
    }
    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        sst_total += srv->db.level_counts[lvl];
    }
    if (srv->m_wal_bytes) {
        double wb = srv->disk.active ? (double)srv->disk.wal_bytes : (double)srv->db.wal.len;
        (void)isurus_gauge_set(srv->m_wal_bytes, wb);
    }
    if (srv->m_sst_count) {
        (void)isurus_gauge_set(srv->m_sst_count, (double)sst_total);
    }
    if (srv->m_memtable_entries) {
        (void)isurus_gauge_set(srv->m_memtable_entries, (double)srv->db.memtable.len);
    }
    if (srv->m_fsyncs_total) {
        (void)isurus_gauge_set(srv->m_fsyncs_total, (double)srv->disk.fsync_count);
    }
    if (srv->m_expired_total) {
        (void)isurus_gauge_set(srv->m_expired_total, (double)srv->expired_evicted);
    }
}

static inline int isurus_kv_server_init(isurus_kv_server_t* srv,
                                        size_t lz4_threshold,
                                        const char* const* shards,
                                        size_t num_shards) {
    static const char* const default_shards[3] = {
        "shard-0", "shard-1", "shard-2"
    };
    const char* const* use_shards = shards;
    size_t use_n = num_shards;
    size_t i;

    if (!srv) {
        return ISURUS_KV_ERR_ARG;
    }
    memset(srv, 0, sizeof(*srv));
    isurus_lsm_db_init(&srv->db);
    isurus_kv_disk_init(&srv->disk);
    srv->lz4_threshold = (lz4_threshold == 0u) ? ISURUS_KV_DEFAULT_LZ4_THRESH : lz4_threshold;

    if (isurus_chash_ring_init(&srv->ring, ISURUS_CHASH_DEFAULT_VNODES) != ISURUS_CHASH_OK) {
        isurus_lsm_db_free(&srv->db);
        return ISURUS_KV_ERR_NOMEM;
    }
    if (!use_shards || use_n == 0u) {
        use_shards = default_shards;
        use_n = 3u;
    }
    for (i = 0u; i < use_n; i++) {
        if (isurus_chash_ring_add(&srv->ring, use_shards[i], 1u) != ISURUS_CHASH_OK) {
            isurus_chash_ring_free(&srv->ring);
            isurus_lsm_db_free(&srv->db);
            return ISURUS_KV_ERR_NOMEM;
        }
    }

    if (isurus_metrics_init(&srv->metrics) != ISURUS_METRICS_OK) {
        isurus_chash_ring_free(&srv->ring);
        isurus_lsm_db_free(&srv->db);
        return ISURUS_KV_ERR_NOMEM;
    }

    srv->m_cmds_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_commands_total", "Total RESP3 commands handled", NULL, 0u);
    srv->m_sets_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_sets_total", "Total SET commands", NULL, 0u);
    srv->m_gets_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_gets_total", "Total GET commands", NULL, 0u);
    srv->m_get_hits = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_get_hits_total", "Total GET cache/LSM hits", NULL, 0u);
    srv->m_get_misses = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_get_misses_total", "Total GET misses", NULL, 0u);
    srv->m_dels_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_dels_total", "Total DEL commands", NULL, 0u);
    srv->m_scans_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_scans_total", "Total SCAN commands", NULL, 0u);
    srv->m_compactions_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_compactions_total", "Total COMPACT operations", NULL, 0u);
    srv->m_lz4_compressed = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_lz4_compressed_puts_total", "Values compressed with LZ4", NULL, 0u);
    srv->m_lz4_bytes_saved = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_lz4_bytes_saved_total", "Bytes saved by LZ4 compression", NULL, 0u);
    srv->m_errors_total = isurus_metrics_counter(
        &srv->metrics, "isurus_kv_errors_total", "Total command errors", NULL, 0u);
    srv->m_wal_bytes = isurus_metrics_gauge(
        &srv->metrics, "isurus_kv_wal_bytes", "Current WAL size in bytes", NULL, 0u);
    srv->m_sst_count = isurus_metrics_gauge(
        &srv->metrics, "isurus_kv_sstable_count", "Total SSTables across all levels", NULL, 0u);
    srv->m_memtable_entries = isurus_metrics_gauge(
        &srv->metrics, "isurus_kv_memtable_entries", "Active MemTable entry count", NULL, 0u);
    srv->m_fsyncs_total = isurus_metrics_gauge(
        &srv->metrics, "isurus_kv_disk_fsyncs_total", "Total disk fsync operations", NULL, 0u);
    srv->m_expired_total = isurus_metrics_gauge(
        &srv->metrics, "isurus_kv_expired_keys_total", "Total expired keys evicted", NULL, 0u);

    srv->initialized = 1;
    isurus_kv_update_gauges(srv);
    return ISURUS_KV_OK;
}

static inline void isurus_kv_server_free(isurus_kv_server_t* srv) {
    if (!srv) {
        return;
    }
    if (srv->initialized) {
        isurus_kv_disk_close(&srv->disk);
        isurus_metrics_destroy(&srv->metrics);
        isurus_chash_ring_free(&srv->ring);
        isurus_lsm_db_free(&srv->db);
    }
    memset(srv, 0, sizeof(*srv));
}

static inline int isurus_kv_server_init_disk(isurus_kv_server_t* srv,
                                             const char* data_dir,
                                             size_t lz4_threshold,
                                             const char* const* shards,
                                             size_t num_shards,
                                             isurus_lsm_wal_replay_report_t* out_report) {
    int rc = isurus_kv_server_init(srv, lz4_threshold, shards, num_shards);
    if (rc != ISURUS_KV_OK) {
        return rc;
    }
    if (data_dir && data_dir[0]) {
        if (isurus_kv_disk_open(&srv->disk, data_dir, &srv->db, out_report) != ISURUS_KV_DISK_OK) {
            isurus_kv_server_free(srv);
            return ISURUS_KV_ERR_IO;
        }
        isurus_kv_update_gauges(srv);
    }
    return ISURUS_KV_OK;
}

static inline int isurus_kv_put(isurus_kv_server_t* srv,
                                const uint8_t* key,
                                size_t key_len,
                                const uint8_t* val,
                                size_t val_len,
                                int* out_compressed) {
    uint8_t* enc = NULL;
    size_t   enc_len = 0u;
    size_t   prev_wal_len;
    int      rc;
    isurus_lsm_status_t st;

    if (!srv || !srv->initialized || !key || key_len == 0u) {
        return ISURUS_KV_ERR_ARG;
    }
    rc = isurus_kv_encode_val(srv, val, val_len, &enc, &enc_len, out_compressed);
    if (rc != ISURUS_KV_OK) {
        return rc;
    }
    prev_wal_len = srv->db.wal.len;
    st = isurus_lsm_db_put(&srv->db, key, key_len, enc, enc_len);
    free(enc);
    if (st != ISURUS_LSM_OK) {
        return ISURUS_KV_ERR_LSM;
    }
    if (srv->disk.active && srv->db.wal.len > prev_wal_len) {
        if (isurus_kv_disk_append_wal(&srv->disk,
                                      srv->db.wal.data + prev_wal_len,
                                      srv->db.wal.len - prev_wal_len) != ISURUS_KV_DISK_OK) {
            return ISURUS_KV_ERR_IO;
        }
    }
    isurus_kv_update_gauges(srv);
    return ISURUS_KV_OK;
}

static inline int isurus_kv_get(const isurus_kv_server_t* srv,
                                const uint8_t* key,
                                size_t key_len,
                                uint8_t** out_val,
                                size_t* out_len) {
    const uint8_t* stored = NULL;
    size_t stored_len = 0u;
    isurus_lsm_status_t st;

    if (!srv || !srv->initialized || !key || key_len == 0u || !out_val || !out_len) {
        return ISURUS_KV_ERR_ARG;
    }
    *out_val = NULL;
    *out_len = 0u;

    st = isurus_lsm_db_get(&srv->db, key, key_len, &stored, &stored_len);
    if (st == ISURUS_LSM_NOT_FOUND) {
        return ISURUS_KV_NOT_FOUND;
    }
    if (st != ISURUS_LSM_OK) {
        return ISURUS_KV_ERR_LSM;
    }
    return isurus_kv_decode_val(stored, stored_len, out_val, out_len);
}

static inline int isurus_kv_del(isurus_kv_server_t* srv,
                                const uint8_t* key,
                                size_t key_len,
                                int* out_existed) {
    const uint8_t* existing = NULL;
    size_t existing_len = 0u;
    size_t prev_wal_len;
    int existed = 0;
    isurus_lsm_status_t st;

    if (!srv || !srv->initialized || !key || key_len == 0u) {
        return ISURUS_KV_ERR_ARG;
    }
    if (isurus_lsm_db_get(&srv->db, key, key_len, &existing, &existing_len) == ISURUS_LSM_OK) {
        existed = 1;
    }
    prev_wal_len = srv->db.wal.len;
    st = isurus_lsm_db_del(&srv->db, key, key_len);
    if (st != ISURUS_LSM_OK) {
        return ISURUS_KV_ERR_LSM;
    }
    if (srv->disk.active && srv->db.wal.len > prev_wal_len) {
        if (isurus_kv_disk_append_wal(&srv->disk,
                                      srv->db.wal.data + prev_wal_len,
                                      srv->db.wal.len - prev_wal_len) != ISURUS_KV_DISK_OK) {
            return ISURUS_KV_ERR_IO;
        }
    }
    if (out_existed) {
        *out_existed = existed;
    }
    isurus_kv_update_gauges(srv);
    return ISURUS_KV_OK;
}

static inline int isurus_kv_compact(isurus_kv_server_t* srv) {
    uint32_t lvl;
    isurus_lsm_status_t st;

    if (!srv || !srv->initialized) {
        return ISURUS_KV_ERR_ARG;
    }
    st = isurus_lsm_db_flush(&srv->db);
    if (st != ISURUS_LSM_OK) {
        return ISURUS_KV_ERR_LSM;
    }
    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        if (srv->db.level_counts[lvl] > 0u) {
            st = isurus_lsm_db_compact_level(&srv->db, lvl);
            if (st != ISURUS_LSM_OK) {
                return ISURUS_KV_ERR_LSM;
            }
        }
    }
    if (srv->disk.active) {
        if (isurus_kv_disk_save_all_sstables(&srv->disk, &srv->db) != ISURUS_KV_DISK_OK) {
            return ISURUS_KV_ERR_IO;
        }
        if (isurus_kv_disk_truncate_wal(&srv->disk) != ISURUS_KV_DISK_OK) {
            return ISURUS_KV_ERR_IO;
        }
        isurus_lsm_buf_clear(&srv->db.wal);
    }
    srv->compactions_done++;
    if (srv->m_compactions_total) {
        (void)isurus_counter_inc(srv->m_compactions_total);
    }
    isurus_kv_update_gauges(srv);
    return ISURUS_KV_OK;
}

static inline int isurus_kv_shard(const isurus_kv_server_t* srv,
                                  const uint8_t* key,
                                  size_t key_len,
                                  const char** out_node_id) {
    if (!srv || !srv->initialized || !key || !out_node_id) {
        return ISURUS_KV_ERR_ARG;
    }
    if (isurus_chash_ring_get(&srv->ring, key, key_len, out_node_id) != ISURUS_CHASH_OK) {
        return ISURUS_KV_ERR_EMPTY_RING;
    }
    return ISURUS_KV_OK;
}

static inline int isurus_kv_recover_from_wal(isurus_kv_server_t* srv,
                                             const uint8_t* wal_data,
                                             size_t wal_len,
                                             isurus_lsm_wal_replay_report_t* report) {
    isurus_lsm_status_t st;
    if (!srv || !srv->initialized) {
        return ISURUS_KV_ERR_ARG;
    }
    st = isurus_lsm_db_recover(&srv->db, wal_data, wal_len, report);
    if (st != ISURUS_LSM_OK) {
        return ISURUS_KV_ERR_LSM;
    }
    isurus_kv_update_gauges(srv);
    return ISURUS_KV_OK;
}

/* ============================================================================
 * Internal Key Builders & Redis-Parity Helpers (TTL, Counters, Hash, List)
 * ============================================================================ */

static inline void isurus_kv_put_u32_be(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void isurus_kv_put_u64_be(uint8_t* p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8) & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

static inline uint64_t isurus_kv_get_u64_be(const uint8_t* p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) |
           (uint64_t)p[7];
}

static inline int isurus_kv_is_internal_key(const uint8_t* key, size_t len) {
    if (!key || len == 0u) {
        return 0;
    }
    return (key[0] == ISURUS_KV_PFX_TTL ||
            key[0] == ISURUS_KV_PFX_HASH ||
            key[0] == ISURUS_KV_PFX_LIST_META ||
            key[0] == ISURUS_KV_PFX_LIST_ITEM);
}

static inline uint8_t* isurus_kv_make_ttl_key(const uint8_t* key, size_t klen, size_t* out_len) {
    uint8_t* buf;
    if (!key || klen == 0u || klen > ISURUS_LSM_MAX_KEY_LEN - 1u) {
        return NULL;
    }
    buf = (uint8_t*)malloc(1u + klen);
    if (!buf) {
        return NULL;
    }
    buf[0] = ISURUS_KV_PFX_TTL;
    memcpy(buf + 1u, key, klen);
    *out_len = 1u + klen;
    return buf;
}

static inline uint8_t* isurus_kv_make_hash_prefix(const uint8_t* key, size_t klen, size_t* out_len) {
    uint8_t* buf;
    if (!key || klen == 0u || klen > ISURUS_LSM_MAX_KEY_LEN - 5u) {
        return NULL;
    }
    buf = (uint8_t*)malloc(5u + klen);
    if (!buf) {
        return NULL;
    }
    buf[0] = ISURUS_KV_PFX_HASH;
    isurus_kv_put_u32_be(buf + 1u, (uint32_t)klen);
    memcpy(buf + 5u, key, klen);
    *out_len = 5u + klen;
    return buf;
}

static inline uint8_t* isurus_kv_make_hash_key(const uint8_t* key, size_t klen,
                                               const uint8_t* field, size_t flen,
                                               size_t* out_len) {
    uint8_t* buf;
    if (!key || klen == 0u || (!field && flen > 0u)) {
        return NULL;
    }
    if (5u + klen + flen > ISURUS_LSM_MAX_KEY_LEN) {
        return NULL;
    }
    buf = (uint8_t*)malloc(5u + klen + flen);
    if (!buf) {
        return NULL;
    }
    buf[0] = ISURUS_KV_PFX_HASH;
    isurus_kv_put_u32_be(buf + 1u, (uint32_t)klen);
    memcpy(buf + 5u, key, klen);
    if (flen > 0u) {
        memcpy(buf + 5u + klen, field, flen);
    }
    *out_len = 5u + klen + flen;
    return buf;
}

static inline uint8_t* isurus_kv_make_list_meta_key(const uint8_t* key, size_t klen, size_t* out_len) {
    uint8_t* buf;
    if (!key || klen == 0u || klen > ISURUS_LSM_MAX_KEY_LEN - 5u) {
        return NULL;
    }
    buf = (uint8_t*)malloc(5u + klen);
    if (!buf) {
        return NULL;
    }
    buf[0] = ISURUS_KV_PFX_LIST_META;
    isurus_kv_put_u32_be(buf + 1u, (uint32_t)klen);
    memcpy(buf + 5u, key, klen);
    *out_len = 5u + klen;
    return buf;
}

static inline uint8_t* isurus_kv_make_list_item_key(const uint8_t* key, size_t klen,
                                                    uint64_t idx, size_t* out_len) {
    uint8_t* buf;
    if (!key || klen == 0u || 5u + klen + 8u > ISURUS_LSM_MAX_KEY_LEN) {
        return NULL;
    }
    buf = (uint8_t*)malloc(5u + klen + 8u);
    if (!buf) {
        return NULL;
    }
    buf[0] = ISURUS_KV_PFX_LIST_ITEM;
    isurus_kv_put_u32_be(buf + 1u, (uint32_t)klen);
    memcpy(buf + 5u, key, klen);
    isurus_kv_put_u64_be(buf + 5u + klen, idx);
    *out_len = 5u + klen + 8u;
    return buf;
}

static inline int isurus_kv_parse_i64_strict(const uint8_t* data, size_t len, int64_t* out) {
    char buf[32];
    char* end = NULL;
    long long v;
    size_t i;

    if (!data || len == 0u || len >= sizeof(buf) || !out) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        char c = (char)data[i];
        if (i == 0u && (c == '-' || c == '+')) {
            if (len == 1u) {
                return 0;
            }
            continue;
        }
        if (c < '0' || c > '9') {
            return 0;
        }
    }
    memcpy(buf, data, len);
    buf[len] = '\0';
    errno = 0;
    v = strtoll(buf, &end, 10);
    if (errno != 0 || !end || (size_t)(end - buf) != len) {
        return 0;
    }
    *out = (int64_t)v;
    return 1;
}

static inline int isurus_kv_key_exists_any(const isurus_kv_server_t* srv,
                                           const uint8_t* key,
                                           size_t klen) {
    const uint8_t* dummy = NULL;
    size_t dummy_len = 0u;
    uint8_t* mkey;
    size_t mlen = 0u;
    uint8_t* hpfx;
    size_t hpfx_len = 0u;
    uint8_t* end_buf;
    isurus_lsm_iter_t it;
    isurus_lsm_kv_view_t kv;
    int found = 0;

    if (isurus_lsm_db_get(&srv->db, key, klen, &dummy, &dummy_len) == ISURUS_LSM_OK) {
        return 1;
    }
    mkey = isurus_kv_make_list_meta_key(key, klen, &mlen);
    if (mkey) {
        if (isurus_lsm_db_get(&srv->db, mkey, mlen, &dummy, &dummy_len) == ISURUS_LSM_OK) {
            free(mkey);
            return 1;
        }
        free(mkey);
    }
    hpfx = isurus_kv_make_hash_prefix(key, klen, &hpfx_len);
    if (hpfx) {
        end_buf = (uint8_t*)malloc(hpfx_len + 1u);
        if (end_buf) {
            memcpy(end_buf, hpfx, hpfx_len);
            end_buf[hpfx_len] = 0xFFu;
            if (isurus_lsm_iter_init(&it, &srv->db, hpfx, hpfx_len, end_buf, hpfx_len + 1u) == ISURUS_LSM_OK) {
                while (isurus_lsm_iter_next(&it, &kv)) {
                    if (kv.key_len >= hpfx_len && memcmp(kv.key, hpfx, hpfx_len) == 0) {
                        found = 1;
                        break;
                    }
                    if (kv.key_len < hpfx_len || memcmp(kv.key, hpfx, hpfx_len) > 0) {
                        break;
                    }
                }
                isurus_lsm_iter_free(&it);
            }
            free(end_buf);
        }
        free(hpfx);
    }
    return found;
}

static inline void isurus_kv_delete_hash_and_list(isurus_kv_server_t* srv,
                                                  const uint8_t* key,
                                                  size_t klen) {
    uint8_t* mkey;
    size_t mlen = 0u;
    mkey = isurus_kv_make_list_meta_key(key, klen, &mlen);
    if (mkey) {
        (void)isurus_kv_del(srv, mkey, mlen, NULL);
        free(mkey);
    }
}

/* Lazy expiration check. Returns 1 if key was expired and deleted, 0 otherwise. */
static inline int isurus_kv_check_expire(isurus_kv_server_t* srv,
                                         const uint8_t* key,
                                         size_t klen) {
    uint8_t* tkey;
    size_t tlen = 0u;
    uint8_t* val = NULL;
    size_t vlen = 0u;
    int64_t expire_at = 0;
    int64_t now;

    if (!srv || !key || klen == 0u) {
        return 0;
    }
    tkey = isurus_kv_make_ttl_key(key, klen, &tlen);
    if (!tkey) {
        return 0;
    }
    if (isurus_kv_get(srv, tkey, tlen, &val, &vlen) != ISURUS_KV_OK) {
        free(tkey);
        return 0;
    }
    if (!isurus_kv_parse_i64_strict(val, vlen, &expire_at)) {
        free(val);
        free(tkey);
        return 0;
    }
    free(val);
    now = (int64_t)time(NULL);
    if (now >= expire_at) {
        (void)isurus_kv_del(srv, key, klen, NULL);
        isurus_kv_delete_hash_and_list(srv, key, klen);
        (void)isurus_kv_del(srv, tkey, tlen, NULL);
        srv->expired_evicted++;
        isurus_kv_update_gauges(srv);
        free(tkey);
        return 1;
    }
    free(tkey);
    return 0;
}

/* Active sweep expiration: deletes up to max_keys expired keys. Returns count evicted. */
static inline size_t isurus_kv_sweep_expired(isurus_kv_server_t* srv, size_t max_keys) {
    uint8_t pfx_start[1];
    uint8_t pfx_end[2];
    isurus_lsm_iter_t it;
    isurus_lsm_kv_view_t kv;
    uint8_t** expired_keys = NULL;
    size_t* expired_lens = NULL;
    size_t count = 0u;
    size_t i;
    int64_t now;

    if (!srv || !srv->initialized || max_keys == 0u) {
        return 0u;
    }
    pfx_start[0] = ISURUS_KV_PFX_TTL;
    pfx_end[0]   = (uint8_t)(ISURUS_KV_PFX_TTL + 1u);
    pfx_end[1]   = 0u;

    expired_keys = (uint8_t**)calloc(max_keys, sizeof(uint8_t*));
    expired_lens = (size_t*)calloc(max_keys, sizeof(size_t));
    if (!expired_keys || !expired_lens) {
        free(expired_keys);
        free(expired_lens);
        return 0u;
    }

    now = (int64_t)time(NULL);
    if (isurus_lsm_iter_init(&it, &srv->db, pfx_start, 1u, pfx_end, 1u) == ISURUS_LSM_OK) {
        while (count < max_keys && isurus_lsm_iter_next(&it, &kv)) {
            uint8_t* dec = NULL;
            size_t dec_len = 0u;
            int64_t expire_at = 0;
            if (kv.key_len <= 1u || kv.key[0] != ISURUS_KV_PFX_TTL) {
                continue;
            }
            if (isurus_kv_decode_val(kv.val, kv.val_len, &dec, &dec_len) == ISURUS_KV_OK) {
                if (isurus_kv_parse_i64_strict(dec, dec_len, &expire_at) && now >= expire_at) {
                    size_t ulen = kv.key_len - 1u;
                    uint8_t* ukey = (uint8_t*)malloc(ulen);
                    if (ukey) {
                        memcpy(ukey, kv.key + 1u, ulen);
                        expired_keys[count] = ukey;
                        expired_lens[count] = ulen;
                        count++;
                    }
                }
                free(dec);
            }
        }
        isurus_lsm_iter_free(&it);
    }

    for (i = 0u; i < count; i++) {
        uint8_t* tkey;
        size_t tlen = 0u;
        (void)isurus_kv_del(srv, expired_keys[i], expired_lens[i], NULL);
        isurus_kv_delete_hash_and_list(srv, expired_keys[i], expired_lens[i]);
        tkey = isurus_kv_make_ttl_key(expired_keys[i], expired_lens[i], &tlen);
        if (tkey) {
            (void)isurus_kv_del(srv, tkey, tlen, NULL);
            free(tkey);
        }
        free(expired_keys[i]);
        srv->expired_evicted++;
    }
    free(expired_keys);
    free(expired_lens);
    if (count > 0u) {
        isurus_kv_update_gauges(srv);
    }
    return count;
}

/* ============================================================================
 * Command Dispatcher (case-insensitive command name)
 * ============================================================================ */

static inline int isurus_kv_cmd_eq(const isurus_kv_slice_t* s, const char* upper) {
    size_t n = strlen(upper);
    size_t i;
    if (s->len != n) {
        return 0;
    }
    for (i = 0u; i < n; i++) {
        if ((char)toupper((unsigned char)s->data[i]) != upper[i]) {
            return 0;
        }
    }
    return 1;
}

static inline int isurus_kv_dispatch_cmd(isurus_kv_server_t* srv,
                                         const isurus_kv_slice_t* argv,
                                         size_t argc,
                                         isurus_kv_outbuf_t* out) {
    if (!srv || !srv->initialized || !out) {
        return ISURUS_KV_ERR_ARG;
    }
    if (argc == 0u || !argv || !argv[0].data) {
        if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
        return isurus_kv_resp_error(out, "empty command");
    }
    if (srv->m_cmds_total) {
        (void)isurus_counter_inc(srv->m_cmds_total);
    }

    if (isurus_kv_cmd_eq(&argv[0], "PING")) {
        if (argc == 1u) {
            return isurus_kv_resp_simple(out, "PONG");
        }
        return isurus_kv_resp_bulk(out, argv[1].data, argv[1].len);
    }

    if (isurus_kv_cmd_eq(&argv[0], "SET")) {
        uint8_t* tkey;
        size_t tlen = 0u;
        int rc;
        if (argc != 3u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'SET'");
        }
        if (srv->m_sets_total) (void)isurus_counter_inc(srv->m_sets_total);
        rc = isurus_kv_put(srv, argv[1].data, argv[1].len,
                           argv[2].data, argv[2].len, NULL);
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "SET failed");
        }
        /* Redis SET clears existing TTL */
        tkey = isurus_kv_make_ttl_key(argv[1].data, argv[1].len, &tlen);
        if (tkey) {
            const uint8_t* dummy = NULL;
            size_t dummy_len = 0u;
            if (isurus_lsm_db_get(&srv->db, tkey, tlen, &dummy, &dummy_len) == ISURUS_LSM_OK) {
                (void)isurus_kv_del(srv, tkey, tlen, NULL);
            }
            free(tkey);
        }
        return isurus_kv_resp_simple(out, "OK");
    }

    if (isurus_kv_cmd_eq(&argv[0], "GET")) {
        uint8_t* val = NULL;
        size_t val_len = 0u;
        int rc;
        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'GET'");
        }
        if (srv->m_gets_total) (void)isurus_counter_inc(srv->m_gets_total);
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            if (srv->m_get_misses) (void)isurus_counter_inc(srv->m_get_misses);
            return isurus_kv_resp_null(out);
        }
        rc = isurus_kv_get(srv, argv[1].data, argv[1].len, &val, &val_len);
        if (rc == ISURUS_KV_NOT_FOUND) {
            if (srv->m_get_misses) (void)isurus_counter_inc(srv->m_get_misses);
            return isurus_kv_resp_null(out);
        }
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "GET failed");
        }
        if (srv->m_get_hits) (void)isurus_counter_inc(srv->m_get_hits);
        rc = isurus_kv_resp_bulk(out, val, val_len);
        free(val);
        return rc;
    }

    if (isurus_kv_cmd_eq(&argv[0], "DEL")) {
        uint8_t* tkey;
        size_t tlen = 0u;
        int existed = 0;
        int rc;
        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'DEL'");
        }
        if (srv->m_dels_total) (void)isurus_counter_inc(srv->m_dels_total);
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_int(out, 0);
        }
        rc = isurus_kv_del(srv, argv[1].data, argv[1].len, &existed);
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "DEL failed");
        }
        tkey = isurus_kv_make_ttl_key(argv[1].data, argv[1].len, &tlen);
        if (tkey) {
            const uint8_t* dummy = NULL;
            size_t dummy_len = 0u;
            if (isurus_lsm_db_get(&srv->db, tkey, tlen, &dummy, &dummy_len) == ISURUS_LSM_OK) {
                (void)isurus_kv_del(srv, tkey, tlen, NULL);
            }
            free(tkey);
        }
        return isurus_kv_resp_int(out, existed ? 1 : 0);
    }

    if (isurus_kv_cmd_eq(&argv[0], "EXPIRE")) {
        int64_t sec = 0;
        uint8_t* tkey;
        size_t tlen = 0u;
        char exp_buf[32];
        int n;
        int rc;

        if (argc != 3u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'EXPIRE'");
        }
        if (!isurus_kv_parse_i64_strict(argv[2].data, argv[2].len, &sec)) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "value is not an integer or out of range");
        }
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_int(out, 0);
        }
        if (!isurus_kv_key_exists_any(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_int(out, 0);
        }
        tkey = isurus_kv_make_ttl_key(argv[1].data, argv[1].len, &tlen);
        if (!tkey) {
            return isurus_kv_resp_error(out, "EXPIRE key failed");
        }
        if (sec <= 0) {
            (void)isurus_kv_del(srv, argv[1].data, argv[1].len, NULL);
            isurus_kv_delete_hash_and_list(srv, argv[1].data, argv[1].len);
            (void)isurus_kv_del(srv, tkey, tlen, NULL);
            free(tkey);
            srv->expired_evicted++;
            isurus_kv_update_gauges(srv);
            return isurus_kv_resp_int(out, 1);
        }
        n = snprintf(exp_buf, sizeof(exp_buf), "%lld",
                     (long long)((int64_t)time(NULL) + sec));
        if (n <= 0) {
            free(tkey);
            return isurus_kv_resp_error(out, "EXPIRE format failed");
        }
        rc = isurus_kv_put(srv, tkey, tlen, (const uint8_t*)exp_buf, (size_t)n, NULL);
        free(tkey);
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "EXPIRE write failed");
        }
        return isurus_kv_resp_int(out, 1);
    }

    if (isurus_kv_cmd_eq(&argv[0], "TTL")) {
        uint8_t* tkey;
        size_t tlen = 0u;
        uint8_t* val = NULL;
        size_t vlen = 0u;
        int64_t expire_at = 0;
        int64_t rem;

        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'TTL'");
        }
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_int(out, -2);
        }
        if (!isurus_kv_key_exists_any(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_int(out, -2);
        }
        tkey = isurus_kv_make_ttl_key(argv[1].data, argv[1].len, &tlen);
        if (!tkey) {
            return isurus_kv_resp_error(out, "TTL key failed");
        }
        if (isurus_kv_get(srv, tkey, tlen, &val, &vlen) != ISURUS_KV_OK) {
            free(tkey);
            return isurus_kv_resp_int(out, -1);
        }
        free(tkey);
        if (!isurus_kv_parse_i64_strict(val, vlen, &expire_at)) {
            free(val);
            return isurus_kv_resp_int(out, -1);
        }
        free(val);
        rem = expire_at - (int64_t)time(NULL);
        if (rem <= 0) {
            (void)isurus_kv_check_expire(srv, argv[1].data, argv[1].len);
            return isurus_kv_resp_int(out, -2);
        }
        return isurus_kv_resp_int(out, rem);
    }

    if (isurus_kv_cmd_eq(&argv[0], "INCR") || isurus_kv_cmd_eq(&argv[0], "DECR")) {
        int is_decr = isurus_kv_cmd_eq(&argv[0], "DECR");
        uint8_t* val = NULL;
        size_t vlen = 0u;
        int64_t cur = 0;
        char buf[32];
        int n;
        int rc;

        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, is_decr
                ? "wrong number of arguments for 'DECR'"
                : "wrong number of arguments for 'INCR'");
        }
        (void)isurus_kv_check_expire(srv, argv[1].data, argv[1].len);
        rc = isurus_kv_get(srv, argv[1].data, argv[1].len, &val, &vlen);
        if (rc == ISURUS_KV_OK) {
            if (!isurus_kv_parse_i64_strict(val, vlen, &cur)) {
                free(val);
                if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
                return isurus_kv_resp_error(out, "value is not an integer or out of range");
            }
            free(val);
        } else if (rc != ISURUS_KV_NOT_FOUND) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "counter read failed");
        }
        if (is_decr) {
            if (cur == INT64_MIN) {
                return isurus_kv_resp_error(out, "decrement would overflow");
            }
            cur--;
        } else {
            if (cur == INT64_MAX) {
                return isurus_kv_resp_error(out, "increment would overflow");
            }
            cur++;
        }
        n = snprintf(buf, sizeof(buf), "%lld", (long long)cur);
        if (n <= 0) {
            return isurus_kv_resp_error(out, "counter format failed");
        }
        rc = isurus_kv_put(srv, argv[1].data, argv[1].len,
                           (const uint8_t*)buf, (size_t)n, NULL);
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "counter write failed");
        }
        return isurus_kv_resp_int(out, cur);
    }

    if (isurus_kv_cmd_eq(&argv[0], "HSET")) {
        uint8_t* hkey;
        size_t hlen = 0u;
        const uint8_t* dummy = NULL;
        size_t dummy_len = 0u;
        int is_new = 1;
        int rc;

        if (argc != 4u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'HSET'");
        }
        (void)isurus_kv_check_expire(srv, argv[1].data, argv[1].len);
        hkey = isurus_kv_make_hash_key(argv[1].data, argv[1].len,
                                       argv[2].data, argv[2].len, &hlen);
        if (!hkey) {
            return isurus_kv_resp_error(out, "HSET key too large");
        }
        if (isurus_lsm_db_get(&srv->db, hkey, hlen, &dummy, &dummy_len) == ISURUS_LSM_OK) {
            is_new = 0;
        }
        rc = isurus_kv_put(srv, hkey, hlen, argv[3].data, argv[3].len, NULL);
        free(hkey);
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "HSET failed");
        }
        return isurus_kv_resp_int(out, is_new ? 1 : 0);
    }

    if (isurus_kv_cmd_eq(&argv[0], "HGET")) {
        uint8_t* hkey;
        size_t hlen = 0u;
        uint8_t* val = NULL;
        size_t vlen = 0u;
        int rc;

        if (argc != 3u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'HGET'");
        }
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_null(out);
        }
        hkey = isurus_kv_make_hash_key(argv[1].data, argv[1].len,
                                       argv[2].data, argv[2].len, &hlen);
        if (!hkey) {
            return isurus_kv_resp_error(out, "HGET key too large");
        }
        rc = isurus_kv_get(srv, hkey, hlen, &val, &vlen);
        free(hkey);
        if (rc == ISURUS_KV_NOT_FOUND) {
            return isurus_kv_resp_null(out);
        }
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "HGET failed");
        }
        rc = isurus_kv_resp_bulk(out, val, vlen);
        free(val);
        return rc;
    }

    if (isurus_kv_cmd_eq(&argv[0], "HGETALL")) {
        uint8_t* hpfx;
        size_t hpfx_len = 0u;
        uint8_t* end_buf;
        isurus_lsm_iter_t it;
        isurus_lsm_kv_view_t kv;
        isurus_kv_outbuf_t body;
        size_t pair_count = 0u;
        int rc;

        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'HGETALL'");
        }
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_array_hdr(out, 0u);
        }
        hpfx = isurus_kv_make_hash_prefix(argv[1].data, argv[1].len, &hpfx_len);
        if (!hpfx) {
            return isurus_kv_resp_error(out, "HGETALL key too large");
        }
        end_buf = (uint8_t*)malloc(hpfx_len + 1u);
        if (!end_buf) {
            free(hpfx);
            return ISURUS_KV_ERR_NOMEM;
        }
        memcpy(end_buf, hpfx, hpfx_len);
        end_buf[hpfx_len] = 0xFFu;

        if (isurus_lsm_iter_init(&it, &srv->db, hpfx, hpfx_len, end_buf, hpfx_len + 1u) != ISURUS_LSM_OK) {
            free(end_buf);
            free(hpfx);
            return isurus_kv_resp_error(out, "HGETALL init failed");
        }
        isurus_kv_outbuf_init(&body);
        while (pair_count < ISURUS_KV_MAX_SCAN_LIMIT && isurus_lsm_iter_next(&it, &kv)) {
            uint8_t* dec = NULL;
            size_t dec_len = 0u;
            if (kv.key_len < hpfx_len || memcmp(kv.key, hpfx, hpfx_len) != 0) {
                break;
            }
            if (isurus_kv_decode_val(kv.val, kv.val_len, &dec, &dec_len) != ISURUS_KV_OK) {
                isurus_kv_outbuf_free(&body);
                isurus_lsm_iter_free(&it);
                free(end_buf);
                free(hpfx);
                return isurus_kv_resp_error(out, "HGETALL decode failed");
            }
            rc = isurus_kv_resp_bulk(&body, kv.key + hpfx_len, kv.key_len - hpfx_len);
            if (rc == ISURUS_KV_OK) {
                rc = isurus_kv_resp_bulk(&body, dec, dec_len);
            }
            free(dec);
            if (rc != ISURUS_KV_OK) {
                isurus_kv_outbuf_free(&body);
                isurus_lsm_iter_free(&it);
                free(end_buf);
                free(hpfx);
                return rc;
            }
            pair_count++;
        }
        isurus_lsm_iter_free(&it);
        free(end_buf);
        free(hpfx);
        rc = isurus_kv_resp_array_hdr(out, pair_count * 2u);
        if (rc == ISURUS_KV_OK && body.len > 0u) {
            rc = isurus_kv_outbuf_append(out, body.data, body.len);
        }
        isurus_kv_outbuf_free(&body);
        return rc;
    }

    if (isurus_kv_cmd_eq(&argv[0], "LPUSH")) {
        uint8_t* mkey;
        size_t mlen = 0u;
        uint8_t* mval = NULL;
        size_t mvlen = 0u;
        uint64_t head = ISURUS_KV_LIST_MID;
        uint64_t tail = ISURUS_KV_LIST_MID;
        uint8_t meta_buf[16];
        uint8_t* ikey;
        size_t ilen = 0u;
        int rc;

        if (argc != 3u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'LPUSH'");
        }
        (void)isurus_kv_check_expire(srv, argv[1].data, argv[1].len);
        mkey = isurus_kv_make_list_meta_key(argv[1].data, argv[1].len, &mlen);
        if (!mkey) {
            return isurus_kv_resp_error(out, "LPUSH key too large");
        }
        if (isurus_kv_get(srv, mkey, mlen, &mval, &mvlen) == ISURUS_KV_OK && mvlen == 16u) {
            head = isurus_kv_get_u64_be(mval);
            tail = isurus_kv_get_u64_be(mval + 8u);
        }
        free(mval);
        if (head == 0u) {
            free(mkey);
            return isurus_kv_resp_error(out, "list index underflow");
        }
        head--;
        ikey = isurus_kv_make_list_item_key(argv[1].data, argv[1].len, head, &ilen);
        if (!ikey) {
            free(mkey);
            return isurus_kv_resp_error(out, "LPUSH item key too large");
        }
        rc = isurus_kv_put(srv, ikey, ilen, argv[2].data, argv[2].len, NULL);
        free(ikey);
        if (rc != ISURUS_KV_OK) {
            free(mkey);
            return isurus_kv_resp_error(out, "LPUSH item write failed");
        }
        isurus_kv_put_u64_be(meta_buf, head);
        isurus_kv_put_u64_be(meta_buf + 8u, tail);
        rc = isurus_kv_put(srv, mkey, mlen, meta_buf, sizeof(meta_buf), NULL);
        free(mkey);
        if (rc != ISURUS_KV_OK) {
            return isurus_kv_resp_error(out, "LPUSH meta write failed");
        }
        return isurus_kv_resp_int(out, (int64_t)(tail - head));
    }

    if (isurus_kv_cmd_eq(&argv[0], "RPOP")) {
        uint8_t* mkey;
        size_t mlen = 0u;
        uint8_t* mval = NULL;
        size_t mvlen = 0u;
        uint64_t head = 0u;
        uint64_t tail = 0u;
        uint8_t* ikey;
        size_t ilen = 0u;
        uint8_t* val = NULL;
        size_t vlen = 0u;
        int rc;

        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'RPOP'");
        }
        if (isurus_kv_check_expire(srv, argv[1].data, argv[1].len)) {
            return isurus_kv_resp_null(out);
        }
        mkey = isurus_kv_make_list_meta_key(argv[1].data, argv[1].len, &mlen);
        if (!mkey) {
            return isurus_kv_resp_error(out, "RPOP key too large");
        }
        rc = isurus_kv_get(srv, mkey, mlen, &mval, &mvlen);
        if (rc == ISURUS_KV_NOT_FOUND || mvlen != 16u) {
            free(mval);
            free(mkey);
            return isurus_kv_resp_null(out);
        }
        head = isurus_kv_get_u64_be(mval);
        tail = isurus_kv_get_u64_be(mval + 8u);
        free(mval);
        if (tail <= head) {
            (void)isurus_kv_del(srv, mkey, mlen, NULL);
            free(mkey);
            return isurus_kv_resp_null(out);
        }
        tail--;
        ikey = isurus_kv_make_list_item_key(argv[1].data, argv[1].len, tail, &ilen);
        if (!ikey) {
            free(mkey);
            return isurus_kv_resp_error(out, "RPOP item key too large");
        }
        rc = isurus_kv_get(srv, ikey, ilen, &val, &vlen);
        (void)isurus_kv_del(srv, ikey, ilen, NULL);
        free(ikey);
        if (tail == head) {
            (void)isurus_kv_del(srv, mkey, mlen, NULL);
        } else {
            uint8_t meta_buf[16];
            isurus_kv_put_u64_be(meta_buf, head);
            isurus_kv_put_u64_be(meta_buf + 8u, tail);
            (void)isurus_kv_put(srv, mkey, mlen, meta_buf, sizeof(meta_buf), NULL);
        }
        free(mkey);
        if (rc != ISURUS_KV_OK) {
            free(val);
            return isurus_kv_resp_null(out);
        }
        rc = isurus_kv_resp_bulk(out, val, vlen);
        free(val);
        return rc;
    }

    if (isurus_kv_cmd_eq(&argv[0], "SCAN")) {
        isurus_lsm_iter_t it;
        isurus_lsm_kv_view_t kv;
        isurus_kv_outbuf_t body;
        size_t pair_count = 0u;
        int rc;

        if (argc != 3u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'SCAN'");
        }
        if (srv->m_scans_total) (void)isurus_counter_inc(srv->m_scans_total);
        if (isurus_lsm_iter_init(&it, &srv->db,
                                 argv[1].data, argv[1].len,
                                 argv[2].data, argv[2].len) != ISURUS_LSM_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "SCAN init failed");
        }
        isurus_kv_outbuf_init(&body);
        while (pair_count < ISURUS_KV_MAX_SCAN_LIMIT && isurus_lsm_iter_next(&it, &kv)) {
            uint8_t* dec = NULL;
            size_t dec_len = 0u;
            if (isurus_kv_is_internal_key(kv.key, kv.key_len)) {
                continue;
            }
            if (isurus_kv_decode_val(kv.val, kv.val_len, &dec, &dec_len) != ISURUS_KV_OK) {
                isurus_kv_outbuf_free(&body);
                isurus_lsm_iter_free(&it);
                if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
                return isurus_kv_resp_error(out, "SCAN decode failed");
            }
            rc = isurus_kv_resp_bulk(&body, kv.key, kv.key_len);
            if (rc == ISURUS_KV_OK) {
                rc = isurus_kv_resp_bulk(&body, dec, dec_len);
            }
            free(dec);
            if (rc != ISURUS_KV_OK) {
                isurus_kv_outbuf_free(&body);
                isurus_lsm_iter_free(&it);
                return rc;
            }
            pair_count++;
        }
        isurus_lsm_iter_free(&it);
        rc = isurus_kv_resp_array_hdr(out, pair_count * 2u);
        if (rc == ISURUS_KV_OK && body.len > 0u) {
            rc = isurus_kv_outbuf_append(out, body.data, body.len);
        }
        isurus_kv_outbuf_free(&body);
        return rc;
    }

    if (isurus_kv_cmd_eq(&argv[0], "COMPACT")) {
        int rc = isurus_kv_compact(srv);
        if (rc != ISURUS_KV_OK) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "COMPACT failed");
        }
        return isurus_kv_resp_simple(out, "OK");
    }

    if (isurus_kv_cmd_eq(&argv[0], "SHARD")) {
        const char* node = NULL;
        int rc;
        if (argc != 2u) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "wrong number of arguments for 'SHARD'");
        }
        rc = isurus_kv_shard(srv, argv[1].data, argv[1].len, &node);
        if (rc != ISURUS_KV_OK || !node) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "SHARD routing failed");
        }
        return isurus_kv_resp_bulk(out, node, strlen(node));
    }

    if (isurus_kv_cmd_eq(&argv[0], "INFO")) {
        size_t mlen = 0u;
        char* rendered;
        int rc;
        isurus_kv_update_gauges(srv);
        rendered = isurus_metrics_render_alloc(&srv->metrics, &mlen);
        if (!rendered) {
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            return isurus_kv_resp_error(out, "INFO render failed");
        }
        rc = isurus_kv_resp_bulk(out, rendered, mlen);
        free(rendered);
        return rc;
    }

    if (srv->m_errors_total) {
        (void)isurus_counter_inc(srv->m_errors_total);
    }
    return isurus_kv_resp_error(out, "unknown command");
}

static inline int isurus_kv_dispatch_resp(isurus_kv_server_t* srv,
                                          const uint8_t* in_buf,
                                          size_t in_len,
                                          size_t* consumed,
                                          isurus_kv_outbuf_t* out) {
    isurus_resp_value_t val;
    isurus_kv_slice_t*  argv = NULL;
    size_t i;
    int prc;
    int rc;

    if (!srv || !out || !consumed) {
        return ISURUS_RESP_ERR_INVALID_ARG;
    }
    *consumed = 0u;
    prc = isurus_resp_parse(in_buf, in_len, NULL, &val, consumed);
    if (prc == ISURUS_RESP_INCOMPLETE) {
        return ISURUS_RESP_INCOMPLETE;
    }
    if (prc != ISURUS_RESP_OK) {
        if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
        (void)isurus_kv_resp_error(out, "RESP3 parse error");
        return prc;
    }
    if (val.type != ISURUS_RESP_ARRAY || val.v.col.count == 0u) {
        isurus_resp_value_free(&val);
        if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
        (void)isurus_kv_resp_error(out, "expected non-empty RESP3 array command");
        return ISURUS_KV_ERR_ARG;
    }
    argv = (isurus_kv_slice_t*)calloc(val.v.col.count, sizeof(*argv));
    if (!argv) {
        isurus_resp_value_free(&val);
        return ISURUS_KV_ERR_NOMEM;
    }
    for (i = 0u; i < val.v.col.count; i++) {
        const isurus_resp_value_t* item = &val.v.col.items[i];
        if (item->type != ISURUS_RESP_BULK_STRING &&
            item->type != ISURUS_RESP_SIMPLE_STRING) {
            free(argv);
            isurus_resp_value_free(&val);
            if (srv->m_errors_total) (void)isurus_counter_inc(srv->m_errors_total);
            (void)isurus_kv_resp_error(out, "command arguments must be strings");
            return ISURUS_KV_ERR_ARG;
        }
        argv[i].data = item->v.str.data;
        argv[i].len  = item->v.str.len;
    }
    rc = isurus_kv_dispatch_cmd(srv, argv, val.v.col.count, out);
    free(argv);
    isurus_resp_value_free(&val);
    return rc;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_KV_PRODUCT_SERVER_H */
