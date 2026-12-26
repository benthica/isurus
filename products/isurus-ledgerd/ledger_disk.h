#ifndef ISURUS_LEDGER_DISK_H
#define ISURUS_LEDGER_DISK_H

/*
 * products/isurus-ledgerd/ledger_disk.h
 *
 * Crash-safe fsync disk journal (ledger.wal), atomic checkpoint snapshots
 * (ledger.snap.tmp -> fsync -> rename), immutable audit log export, and
 * multi-currency FX quote/conversion with banker's rounding (ROUND_HALF_EVEN).
 *
 * Strict ISO C99, header-only (all static inline), zero external deps, NO -lm.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "ledgerd_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants ─────────────────────────────────────────────────────────────── */

#define LEDGER_DISK_MAX_PATH_LEN        640U
#define LEDGER_DISK_WAL_FILE            "ledger.wal"
#define LEDGER_DISK_SNAP_FILE           "ledger.snap"
#define LEDGER_DISK_SNAP_TMP_FILE       "ledger.snap.tmp"
#define LEDGER_DISK_AUDIT_FILE          "ledger_audit.jsonl"

#define LEDGER_DISK_WAL_HDR_SIZE        24U
#define LEDGER_DISK_WAL_REC_HDR_SIZE    16U
#define LEDGER_DISK_WAL_REC_MAGIC       0x52574C31U /* "1LWR" LE */
#define LEDGER_DISK_WAL_VERSION         1U
#define LEDGER_DISK_WAL_MAX_PAYLOAD     (1024U * 1024U)

#define LEDGER_DISK_SNAP_HDR_SIZE       48U
#define LEDGER_DISK_SNAP_VERSION        1U

#define LEDGER_WAL_REC_CREATE_ACCOUNT   1U
#define LEDGER_WAL_REC_POST_ENTRY       2U

#define LEDGER_FX_RATE_SCALE            1000000ULL /* 10^6 micro-units per major unit */

/* ── Little-Endian Serialization Helpers (UB-free) ─────────────────────────── */

static inline void ledger_disk_put_u16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline uint16_t ledger_disk_get_u16_le(const uint8_t *src) {
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8));
}

static inline void ledger_disk_put_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint32_t ledger_disk_get_u32_le(const uint8_t *src) {
    return (uint32_t)src[0] |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static inline void ledger_disk_put_u64_le(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFFULL);
    dst[1] = (uint8_t)((v >> 8) & 0xFFULL);
    dst[2] = (uint8_t)((v >> 16) & 0xFFULL);
    dst[3] = (uint8_t)((v >> 24) & 0xFFULL);
    dst[4] = (uint8_t)((v >> 32) & 0xFFULL);
    dst[5] = (uint8_t)((v >> 40) & 0xFFULL);
    dst[6] = (uint8_t)((v >> 48) & 0xFFULL);
    dst[7] = (uint8_t)((v >> 56) & 0xFFULL);
}

static inline uint64_t ledger_disk_get_u64_le(const uint8_t *src) {
    return (uint64_t)src[0] |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static inline void ledger_disk_put_i64_le(uint8_t *dst, int64_t v) {
    ledger_disk_put_u64_le(dst, (uint64_t)v);
}

static inline int64_t ledger_disk_get_i64_le(const uint8_t *src) {
    return (int64_t)ledger_disk_get_u64_le(src);
}

/* ── CRC32C (Castagnoli, reflected polynomial 0x82F63B78) ──────────────────── */

static inline uint32_t ledger_disk_crc32c_update(uint32_t crc, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t i;
    int b;
    for (i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0x82F63B78U & mask);
        }
    }
    return crc;
}

static inline uint32_t ledger_disk_crc32c(const void *data, size_t len) {
    return ~ledger_disk_crc32c_update(0xFFFFFFFFU, data, len);
}

/* ── Multi-Currency FX Quote & Banker's Rounding Conversion ────────────────── */

typedef struct {
    char from_ccy[4];
    char to_ccy[4];
    uint8_t from_scale;
    uint8_t to_scale;
    uint64_t rate_micro;  /* Major-to-major FX rate * 1,000,000 (e.g. 1 USD = 34.50 THB -> 34500000) */
    int64_t spread_bps;   /* Optional FX spread in basis points (1 bps = 0.01%) */
} ledger_fx_quote_t;

static inline bool ledger_fx_currency_scale(const char *currency, uint8_t *out_scale) {
    if (!currency || !isurus_ledger_valid_currency(currency)) {
        return false;
    }
    if (strcmp(currency, "USD") == 0 ||
        strcmp(currency, "THB") == 0 ||
        strcmp(currency, "EUR") == 0) {
        if (out_scale) *out_scale = 2U;
        return true;
    }
    if (strcmp(currency, "JPY") == 0) {
        if (out_scale) *out_scale = 0U;
        return true;
    }
    return false;
}

/* Reference USD-per-1-major-unit rates in micro-units (10^6):
 *   1 USD = 1.000000 USD
 *   1 EUR = 1.080000 USD
 *   1 THB = 0.029000 USD
 *   1 JPY = 0.006500 USD
 */
static inline bool ledger_fx_usd_per_unit_micro(const char *currency, uint64_t *out_micro) {
    if (!currency || !out_micro) return false;
    if (strcmp(currency, "USD") == 0) { *out_micro = 1000000ULL; return true; }
    if (strcmp(currency, "EUR") == 0) { *out_micro = 1080000ULL; return true; }
    if (strcmp(currency, "THB") == 0) { *out_micro =   29000ULL; return true; }
    if (strcmp(currency, "JPY") == 0) { *out_micro =    6500ULL; return true; }
    return false;
}

/* Exact unsigned 128-bit divide by uint64_t divisor using binary long division (C99, no __int128). */
static inline isurus_ledger_u128_t ledger_fx_div_u128_u64(
    isurus_ledger_u128_t num,
    uint64_t den,
    uint64_t *out_rem
) {
    isurus_ledger_u128_t q = {0ULL, 0ULL};
    uint64_t rem_hi = 0ULL;
    uint64_t rem_lo = 0ULL;
    int i;

    for (i = 127; i >= 0; i--) {
        uint64_t bit;
        uint64_t new_hi = (rem_hi << 1) | (rem_lo >> 63);
        uint64_t new_lo = rem_lo << 1;
        if (i >= 64) {
            bit = (num.hi >> (i - 64)) & 1ULL;
        } else {
            bit = (num.lo >> i) & 1ULL;
        }
        new_lo |= bit;
        rem_hi = new_hi;
        rem_lo = new_lo;

        if (rem_hi > 0ULL || rem_lo >= den) {
            uint64_t borrow = (rem_lo < den) ? 1ULL : 0ULL;
            rem_lo -= den;
            rem_hi -= borrow;
            if (i >= 64) {
                q.hi |= (1ULL << (i - 64));
            } else {
                q.lo |= (1ULL << i);
            }
        }
    }
    if (out_rem) *out_rem = rem_lo;
    return q;
}

static inline uint64_t ledger_fx_round_half_even_u128(
    isurus_ledger_u128_t num,
    uint64_t den,
    bool *out_overflow
) {
    uint64_t rem = 0ULL;
    isurus_ledger_u128_t q = ledger_fx_div_u128_u64(num, den, &rem);
    bool round_up = false;

    if (out_overflow) *out_overflow = false;
    if (q.hi != 0ULL) {
        if (out_overflow) *out_overflow = true;
        return 0ULL;
    }

    /* Compare 2 * rem vs den without overflow. */
    {
        uint64_t half_den = den / 2ULL;
        if ((den & 1ULL) == 0ULL) {
            if (rem > half_den) {
                round_up = true;
            } else if (rem == half_den && (q.lo & 1ULL) != 0ULL) {
                round_up = true;
            }
        } else {
            if (rem > half_den) {
                round_up = true;
            }
        }
    }

    if (round_up) {
        if (q.lo == UINT64_MAX) {
            if (out_overflow) *out_overflow = true;
            return 0ULL;
        }
        q.lo += 1ULL;
    }
    return q.lo;
}

static inline ledgerd_err_t ledger_fx_default_quote(
    const char *from_ccy,
    const char *to_ccy,
    ledger_fx_quote_t *out
) {
    uint8_t fs = 0U, ts = 0U;
    uint64_t from_usd = 0ULL, to_usd = 0ULL;
    isurus_ledger_u128_t num;
    bool ov = false;

    if (!out || !ledger_fx_currency_scale(from_ccy, &fs) ||
        !ledger_fx_currency_scale(to_ccy, &ts)) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    if (!ledger_fx_usd_per_unit_micro(from_ccy, &from_usd) ||
        !ledger_fx_usd_per_unit_micro(to_ccy, &to_usd)) {
        return LEDGERD_ERR_INVALID_ARG;
    }

    memset(out, 0, sizeof(*out));
    memcpy(out->from_ccy, from_ccy, 4U);
    memcpy(out->to_ccy, to_ccy, 4U);
    out->from_scale = fs;
    out->to_scale = ts;
    if (strcmp(from_ccy, to_ccy) == 0) {
        out->rate_micro = LEDGER_FX_RATE_SCALE;
    } else {
        num = isurus_ledger_mul_u64_u128(from_usd, LEDGER_FX_RATE_SCALE);
        out->rate_micro = ledger_fx_round_half_even_u128(num, to_usd, &ov);
        if (ov || out->rate_micro == 0ULL) {
            return LEDGERD_ERR_OVERFLOW;
        }
    }
    out->spread_bps = 0;
    return LEDGERD_OK;
}

/*
 * Convert `amount_minor` from quote->from_ccy (scale quote->from_scale) to
 * quote->to_ccy (scale quote->to_scale) using exact integer arithmetic and
 * banker's rounding (ROUND_HALF_EVEN). Supports USD/THB/EUR/JPY and arbitrary
 * positive `rate_micro`. No floating point, no __int128, no -lm.
 */
static inline ledgerd_err_t ledger_fx_convert(
    int64_t amount_minor,
    const ledger_fx_quote_t *quote,
    int64_t *out_minor
) {
    bool neg = false;
    uint64_t mag;
    uint64_t pow_from = 1ULL;
    uint64_t pow_to = 1ULL;
    uint64_t num_scale = 1ULL;
    uint64_t den_scale = 1ULL;
    isurus_ledger_u128_t num;
    uint64_t den;
    uint64_t rounded;
    bool ov = false;

    if (!quote || !out_minor || quote->rate_micro == 0ULL ||
        quote->spread_bps < 0 || quote->spread_bps > 10000 ||
        !isurus_ledger_valid_currency(quote->from_ccy) ||
        !isurus_ledger_valid_currency(quote->to_ccy)) {
        return LEDGERD_ERR_INVALID_ARG;
    }
    if (!isurus_ledger_pow10_u64(quote->from_scale, &pow_from) ||
        !isurus_ledger_pow10_u64(quote->to_scale, &pow_to)) {
        return LEDGERD_ERR_INVALID_ARG;
    }

    if (amount_minor == 0) {
        *out_minor = 0;
        return LEDGERD_OK;
    }

    neg = (amount_minor < 0);
    mag = isurus_ledger_abs_u64(amount_minor);

    if (pow_to >= pow_from) {
        num_scale = pow_to / pow_from;
        den_scale = 1ULL;
    } else {
        num_scale = 1ULL;
        den_scale = pow_from / pow_to;
    }

    if (den_scale > UINT64_MAX / LEDGER_FX_RATE_SCALE) {
        return LEDGERD_ERR_OVERFLOW;
    }
    den = den_scale * LEDGER_FX_RATE_SCALE;

    /* Check mag * num_scale overflow in uint64 before widening to u128. */
    if (num_scale > 0ULL && mag > UINT64_MAX / num_scale) {
        return LEDGERD_ERR_OVERFLOW;
    }
    num = isurus_ledger_mul_u64_u128(mag * num_scale, quote->rate_micro);

    rounded = ledger_fx_round_half_even_u128(num, den, &ov);
    if (ov) {
        return LEDGERD_ERR_OVERFLOW;
    }

    /* Apply optional spread (in basis points, deducted from magnitude) using banker's rounding. */
    if (quote->spread_bps > 0) {
        isurus_ledger_u128_t spread_num = isurus_ledger_mul_u64_u128(
            rounded, (uint64_t)(10000 - quote->spread_bps)
        );
        rounded = ledger_fx_round_half_even_u128(spread_num, 10000ULL, &ov);
        if (ov) {
            return LEDGERD_ERR_OVERFLOW;
        }
    }

    if (!neg) {
        if (rounded > (uint64_t)INT64_MAX) {
            return LEDGERD_ERR_OVERFLOW;
        }
        *out_minor = (int64_t)rounded;
    } else {
        if (rounded > ((uint64_t)INT64_MAX) + 1ULL) {
            return LEDGERD_ERR_OVERFLOW;
        }
        if (rounded == ((uint64_t)INT64_MAX) + 1ULL) {
            *out_minor = INT64_MIN;
        } else {
            *out_minor = -(int64_t)rounded;
        }
    }
    return LEDGERD_OK;
}

/* ── POSIX Low-Level Durable I/O Helpers ───────────────────────────────────── */

#ifndef _WIN32

static inline int ledger_disk_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0U;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static inline ssize_t ledger_disk_read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0U;
    while (done < len) {
        ssize_t n = read(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            break;
        }
        done += (size_t)n;
    }
    return (ssize_t)done;
}

static inline int ledger_disk_fsync_dir(const char *dir_path) {
    int dfd = open(dir_path, O_RDONLY);
    int rc;
    if (dfd < 0) {
        return -1;
    }
    rc = fsync(dfd);
    (void)close(dfd);
    return rc;
}

static inline int ledger_disk_mkdir_single(const char *path) {
    if (mkdir(path, 0755) == 0 || errno == EEXIST) {
        return 0;
    }
    return -1;
}

static inline int ledger_disk_mkdir_p(const char *dir_path) {
    char tmp[LEDGER_DISK_MAX_PATH_LEN];
    size_t len;
    size_t i;

    if (!dir_path || dir_path[0] == '\0') {
        return -1;
    }
    len = strlen(dir_path);
    if (len >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, dir_path, len + 1U);
    if (len > 1U && tmp[len - 1U] == '/') {
        tmp[len - 1U] = '\0';
        len--;
    }
    for (i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (ledger_disk_mkdir_single(tmp) != 0) {
                return -1;
            }
            tmp[i] = '/';
        }
    }
    return ledger_disk_mkdir_single(tmp);
}

#endif /* !_WIN32 */

/* ── Disk Journal & Atomic Snapshot Store ──────────────────────────────────── */

typedef struct {
    char data_dir[512];
    char wal_path[LEDGER_DISK_MAX_PATH_LEN];
    char snap_path[LEDGER_DISK_MAX_PATH_LEN];
    char snap_tmp_path[LEDGER_DISK_MAX_PATH_LEN];
    char audit_path[LEDGER_DISK_MAX_PATH_LEN];
    int wal_fd;
    uint64_t wal_records_written;
    uint64_t wal_records_replayed;
    uint64_t wal_truncated_bytes;
    uint64_t last_checkpoint_entry_id;
    bool is_open;
} ledger_disk_store_t;

static inline void ledger_disk_init_paths(ledger_disk_store_t *store, const char *data_dir) {
    memset(store, 0, sizeof(*store));
    store->wal_fd = -1;
    ledgerd_copy_str(store->data_dir, sizeof(store->data_dir), data_dir);
    snprintf(store->wal_path, sizeof(store->wal_path), "%s/%s", store->data_dir, LEDGER_DISK_WAL_FILE);
    snprintf(store->snap_path, sizeof(store->snap_path), "%s/%s", store->data_dir, LEDGER_DISK_SNAP_FILE);
    snprintf(store->snap_tmp_path, sizeof(store->snap_tmp_path), "%s/%s", store->data_dir, LEDGER_DISK_SNAP_TMP_FILE);
    snprintf(store->audit_path, sizeof(store->audit_path), "%s/%s", store->data_dir, LEDGER_DISK_AUDIT_FILE);
}

/* ── Immutable Hash-Chained Audit Log Export ───────────────────────────────── */

static inline int ledger_disk_export_audit_log(const ledgerd_t *svc, const char *out_path) {
#ifdef _WIN32
    (void)svc;
    (void)out_path;
    return -1;
#else
    char tmp_path[LEDGER_DISK_MAX_PATH_LEN + 8U];
    int fd;
    size_t i;
    uint32_t prev_crc = 0U;

    if (!svc || !svc->init_ok || !out_path || out_path[0] == '\0') {
        return -1;
    }
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", out_path) >= (int)sizeof(tmp_path)) {
        return -1;
    }
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return -1;
    }

    for (i = 0; i < svc->ledger.entry_count; i++) {
        const isurus_ledger_entry_t *e = &svc->ledger.entries[i];
        char esc_idem[ISURUS_LEDGER_MAX_IDEM_LEN * 2U];
        char esc_memo[ISURUS_LEDGER_MAX_MEMO_LEN * 2U];
        char core[1024];
        char line[1152];
        int clen;
        int llen;
        uint32_t rec_crc;

        ledgerd_json_escape(e->idempotency_key, esc_idem, sizeof(esc_idem));
        ledgerd_json_escape(e->memo, esc_memo, sizeof(esc_memo));
        clen = snprintf(
            core, sizeof(core),
            "{\"entry_id\":%llu,\"idempotency_key\":\"%s\",\"memo\":\"%s\","
            "\"timestamp_ms\":%lld,\"leg_count\":%zu,\"prev_crc32c\":\"%08x\"",
            (unsigned long long)e->entry_id,
            esc_idem,
            esc_memo,
            (long long)e->timestamp_ms,
            e->leg_count,
            (unsigned)prev_crc
        );
        if (clen < 0 || (size_t)clen >= sizeof(core)) {
            (void)close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        rec_crc = ledger_disk_crc32c(core, (size_t)clen);
        llen = snprintf(line, sizeof(line), "%s,\"crc32c\":\"%08x\"}\n", core, (unsigned)rec_crc);
        if (llen < 0 || (size_t)llen >= sizeof(line)) {
            (void)close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        if (ledger_disk_write_all(fd, line, (size_t)llen) != 0) {
            (void)close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        prev_crc = rec_crc;
    }

    if (fsync(fd) != 0) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, out_path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
#endif
}

/* ── WAL Frame Encoding / Decoding ─────────────────────────────────────────── */

static inline int ledger_disk_write_wal_header(int fd) {
#ifdef _WIN32
    (void)fd;
    return -1;
#else
    uint8_t hdr[LEDGER_DISK_WAL_HDR_SIZE];
    uint32_t crc;
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "ISRWAL01", 8U);
    ledger_disk_put_u32_le(hdr + 8U, LEDGER_DISK_WAL_VERSION);
    ledger_disk_put_u32_le(hdr + 12U, 0U);
    crc = ledger_disk_crc32c(hdr, 16U);
    ledger_disk_put_u32_le(hdr + 16U, crc);
    if (ledger_disk_write_all(fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    return fsync(fd);
#endif
}

static inline int ledger_disk_write_wal_frame(
    ledger_disk_store_t *store,
    uint32_t rec_type,
    const uint8_t *payload,
    uint32_t payload_len
) {
#ifdef _WIN32
    (void)store; (void)rec_type; (void)payload; (void)payload_len;
    return -1;
#else
    uint8_t hdr[LEDGER_DISK_WAL_REC_HDR_SIZE];
    uint32_t crc;
    if (!store || !store->is_open || store->wal_fd < 0) {
        return -1;
    }
    ledger_disk_put_u32_le(hdr, LEDGER_DISK_WAL_REC_MAGIC);
    ledger_disk_put_u32_le(hdr + 4U, rec_type);
    ledger_disk_put_u32_le(hdr + 8U, payload_len);
    crc = ledger_disk_crc32c_update(0xFFFFFFFFU, hdr, 12U);
    if (payload_len > 0U) {
        crc = ledger_disk_crc32c_update(crc, payload, payload_len);
    }
    crc = ~crc;
    ledger_disk_put_u32_le(hdr + 12U, crc);

    if (ledger_disk_write_all(store->wal_fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    if (payload_len > 0U && ledger_disk_write_all(store->wal_fd, payload, payload_len) != 0) {
        return -1;
    }
    if (fsync(store->wal_fd) != 0) {
        return -1;
    }
    store->wal_records_written++;
    return 0;
#endif
}

static inline int ledger_disk_append_account_record(
    ledger_disk_store_t *store,
    const isurus_ledger_account_t *acct
) {
    uint8_t buf[256];
    size_t pos = 0U;
    uint16_t id_len;
    uint16_t name_len;

    if (!store || !acct) return -1;
    id_len = (uint16_t)strlen(acct->id);
    name_len = (uint16_t)strlen(acct->name);
    if (16U + (size_t)id_len + (size_t)name_len > sizeof(buf)) {
        return -1;
    }
    ledger_disk_put_u32_le(buf + pos, (uint32_t)acct->type); pos += 4U;
    buf[pos++] = acct->scale;
    buf[pos++] = acct->allow_overdraft ? 1U : 0U;
    memcpy(buf + pos, acct->currency, 4U); pos += 4U;
    ledger_disk_put_u16_le(buf + pos, id_len); pos += 2U;
    ledger_disk_put_u16_le(buf + pos, name_len); pos += 2U;
    memcpy(buf + pos, acct->id, id_len); pos += id_len;
    memcpy(buf + pos, acct->name, name_len); pos += name_len;
    return ledger_disk_write_wal_frame(store, LEDGER_WAL_REC_CREATE_ACCOUNT, buf, (uint32_t)pos);
}

static inline int ledger_disk_append_entry_record(
    ledger_disk_store_t *store,
    const isurus_ledger_t *ledger,
    const isurus_ledger_entry_t *entry
) {
    uint8_t *buf;
    size_t max_len;
    size_t pos = 0U;
    uint16_t idem_len;
    uint16_t memo_len;
    size_t i;
    int rc;

    if (!store || !ledger || !entry) return -1;
    idem_len = (uint16_t)strlen(entry->idempotency_key);
    memo_len = (uint16_t)strlen(entry->memo);
    max_len = 32U + (size_t)idem_len + (size_t)memo_len +
              entry->leg_count * (16U + ISURUS_LEDGER_MAX_ID_LEN);
    buf = (uint8_t *)malloc(max_len);
    if (!buf) return -1;

    ledger_disk_put_u64_le(buf + pos, entry->entry_id); pos += 8U;
    ledger_disk_put_i64_le(buf + pos, entry->timestamp_ms); pos += 8U;
    ledger_disk_put_u32_le(buf + pos, (uint32_t)entry->leg_count); pos += 4U;
    ledger_disk_put_u16_le(buf + pos, idem_len); pos += 2U;
    ledger_disk_put_u16_le(buf + pos, memo_len); pos += 2U;
    memcpy(buf + pos, entry->idempotency_key, idem_len); pos += idem_len;
    memcpy(buf + pos, entry->memo, memo_len); pos += memo_len;

    for (i = 0; i < entry->leg_count; i++) {
        const isurus_ledger_leg_record_t *leg = &ledger->legs[entry->first_leg + i];
        const isurus_ledger_account_t *acct = &ledger->accounts[leg->account_index];
        uint16_t aid_len = (uint16_t)strlen(acct->id);
        buf[pos++] = (uint8_t)leg->side;
        buf[pos++] = leg->amount.scale;
        memcpy(buf + pos, leg->amount.currency, 4U); pos += 4U;
        ledger_disk_put_i64_le(buf + pos, leg->amount.amount_minor); pos += 8U;
        ledger_disk_put_u16_le(buf + pos, aid_len); pos += 2U;
        memcpy(buf + pos, acct->id, aid_len); pos += aid_len;
    }

    rc = ledger_disk_write_wal_frame(store, LEDGER_WAL_REC_POST_ENTRY, buf, (uint32_t)pos);
    free(buf);
    return rc;
}

/* ── Atomic Checkpoint Snapshot (ledger.snap.tmp -> fsync -> rename) ───────── */

static inline int ledger_disk_checkpoint(ledger_disk_store_t *store, const ledgerd_t *svc) {
#ifdef _WIN32
    (void)store; (void)svc;
    return -1;
#else
    uint8_t hdr[LEDGER_DISK_SNAP_HDR_SIZE];
    uint8_t *payload = NULL;
    size_t cap;
    size_t pos = 0U;
    size_t i;
    int fd;
    uint32_t crc;
    uint64_t cp_entry_id = 0ULL;

    if (!store || !store->is_open || !svc || !svc->init_ok) {
        return -1;
    }
    if (svc->ledger.entry_count > 0U) {
        cp_entry_id = svc->ledger.entries[svc->ledger.entry_count - 1U].entry_id;
    }

    cap = svc->ledger.account_count * (sizeof(isurus_ledger_account_t) + 16U) +
          svc->ledger.entry_count * (sizeof(isurus_ledger_entry_t) + 16U) +
          svc->ledger.leg_count * (sizeof(isurus_ledger_leg_record_t) + 16U) + 64U;
    payload = (uint8_t *)malloc(cap);
    if (!payload) return -1;

    /* Accounts */
    for (i = 0; i < svc->ledger.account_count; i++) {
        const isurus_ledger_account_t *a = &svc->ledger.accounts[i];
        memcpy(payload + pos, a->id, ISURUS_LEDGER_MAX_ID_LEN); pos += ISURUS_LEDGER_MAX_ID_LEN;
        memcpy(payload + pos, a->name, ISURUS_LEDGER_MAX_NAME_LEN); pos += ISURUS_LEDGER_MAX_NAME_LEN;
        ledger_disk_put_u32_le(payload + pos, (uint32_t)a->type); pos += 4U;
        memcpy(payload + pos, a->currency, 4U); pos += 4U;
        payload[pos++] = a->scale;
        payload[pos++] = a->allow_overdraft ? 1U : 0U;
        ledger_disk_put_i64_le(payload + pos, a->balance_minor); pos += 8U;
    }
    /* Entries */
    for (i = 0; i < svc->ledger.entry_count; i++) {
        const isurus_ledger_entry_t *e = &svc->ledger.entries[i];
        ledger_disk_put_u64_le(payload + pos, e->entry_id); pos += 8U;
        memcpy(payload + pos, e->idempotency_key, ISURUS_LEDGER_MAX_IDEM_LEN); pos += ISURUS_LEDGER_MAX_IDEM_LEN;
        memcpy(payload + pos, e->memo, ISURUS_LEDGER_MAX_MEMO_LEN); pos += ISURUS_LEDGER_MAX_MEMO_LEN;
        ledger_disk_put_i64_le(payload + pos, e->timestamp_ms); pos += 8U;
        ledger_disk_put_u64_le(payload + pos, (uint64_t)e->first_leg); pos += 8U;
        ledger_disk_put_u64_le(payload + pos, (uint64_t)e->leg_count); pos += 8U;
    }
    /* Legs */
    for (i = 0; i < svc->ledger.leg_count; i++) {
        const isurus_ledger_leg_record_t *l = &svc->ledger.legs[i];
        ledger_disk_put_u64_le(payload + pos, (uint64_t)l->account_index); pos += 8U;
        payload[pos++] = (uint8_t)l->side;
        payload[pos++] = l->amount.scale;
        memcpy(payload + pos, l->amount.currency, 4U); pos += 4U;
        ledger_disk_put_i64_le(payload + pos, l->amount.amount_minor); pos += 8U;
    }

    crc = ledger_disk_crc32c(payload, pos);
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "ISRSNP01", 8U);
    ledger_disk_put_u32_le(hdr + 8U, LEDGER_DISK_SNAP_VERSION);
    ledger_disk_put_u32_le(hdr + 12U, crc);
    ledger_disk_put_u64_le(hdr + 16U, (uint64_t)svc->ledger.account_count);
    ledger_disk_put_u64_le(hdr + 24U, (uint64_t)svc->ledger.entry_count);
    ledger_disk_put_u64_le(hdr + 32U, (uint64_t)svc->ledger.leg_count);
    ledger_disk_put_u64_le(hdr + 40U, svc->ledger.next_entry_id);

    fd = open(store->snap_tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        free(payload);
        return -1;
    }
    if (ledger_disk_write_all(fd, hdr, sizeof(hdr)) != 0 ||
        (pos > 0U && ledger_disk_write_all(fd, payload, pos) != 0) ||
        fsync(fd) != 0) {
        (void)close(fd);
        (void)unlink(store->snap_tmp_path);
        free(payload);
        return -1;
    }
    if (close(fd) != 0) {
        (void)unlink(store->snap_tmp_path);
        free(payload);
        return -1;
    }
    free(payload);

    if (rename(store->snap_tmp_path, store->snap_path) != 0) {
        (void)unlink(store->snap_tmp_path);
        return -1;
    }
    (void)ledger_disk_fsync_dir(store->data_dir);
    store->last_checkpoint_entry_id = cp_entry_id;
    return 0;
#endif
}

static inline int ledger_disk_load_snapshot(ledger_disk_store_t *store, ledgerd_t *svc) {
#ifdef _WIN32
    (void)store; (void)svc;
    return 0;
#else
    struct stat st;
    int fd;
    uint8_t hdr[LEDGER_DISK_SNAP_HDR_SIZE];
    uint8_t *payload = NULL;
    size_t payload_len;
    size_t pos = 0U;
    uint32_t ver, expected_crc, actual_crc;
    uint64_t acct_cnt, entry_cnt, leg_cnt, next_id;
    uint64_t i;

    if (stat(store->snap_path, &st) != 0) {
        return 0; /* No snapshot yet — normal cold start. */
    }
    if ((size_t)st.st_size < LEDGER_DISK_SNAP_HDR_SIZE) {
        return -1;
    }
    fd = open(store->snap_path, O_RDONLY);
    if (fd < 0) return -1;

    if (ledger_disk_read_all(fd, hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
        (void)close(fd);
        return -1;
    }
    if (memcmp(hdr, "ISRSNP01", 8U) != 0) {
        (void)close(fd);
        return -1;
    }
    ver = ledger_disk_get_u32_le(hdr + 8U);
    expected_crc = ledger_disk_get_u32_le(hdr + 12U);
    acct_cnt = ledger_disk_get_u64_le(hdr + 16U);
    entry_cnt = ledger_disk_get_u64_le(hdr + 24U);
    leg_cnt = ledger_disk_get_u64_le(hdr + 32U);
    next_id = ledger_disk_get_u64_le(hdr + 40U);
    if (ver != LEDGER_DISK_SNAP_VERSION) {
        (void)close(fd);
        return -1;
    }

    payload_len = (size_t)st.st_size - LEDGER_DISK_SNAP_HDR_SIZE;
    if (payload_len > 0U) {
        payload = (uint8_t *)malloc(payload_len);
        if (!payload) {
            (void)close(fd);
            return -1;
        }
        if (ledger_disk_read_all(fd, payload, payload_len) != (ssize_t)payload_len) {
            free(payload);
            (void)close(fd);
            return -1;
        }
    }
    (void)close(fd);

    actual_crc = ledger_disk_crc32c(payload ? payload : (const uint8_t *)"", payload_len);
    if (actual_crc != expected_crc) {
        free(payload);
        return -1;
    }

    if (!isurus_ledger_ensure_accounts(&svc->ledger, (size_t)acct_cnt) ||
        !isurus_ledger_ensure_entries(&svc->ledger, (size_t)entry_cnt) ||
        !isurus_ledger_ensure_legs(&svc->ledger, (size_t)leg_cnt)) {
        free(payload);
        return -1;
    }

    for (i = 0; i < acct_cnt; i++) {
        isurus_ledger_account_t *a = &svc->ledger.accounts[svc->ledger.account_count++];
        memset(a, 0, sizeof(*a));
        memcpy(a->id, payload + pos, ISURUS_LEDGER_MAX_ID_LEN); pos += ISURUS_LEDGER_MAX_ID_LEN;
        a->id[ISURUS_LEDGER_MAX_ID_LEN - 1U] = '\0';
        memcpy(a->name, payload + pos, ISURUS_LEDGER_MAX_NAME_LEN); pos += ISURUS_LEDGER_MAX_NAME_LEN;
        a->name[ISURUS_LEDGER_MAX_NAME_LEN - 1U] = '\0';
        a->type = (isurus_ledger_account_type_t)ledger_disk_get_u32_le(payload + pos); pos += 4U;
        memcpy(a->currency, payload + pos, 4U); pos += 4U;
        a->currency[3] = '\0';
        a->scale = payload[pos++];
        a->allow_overdraft = (payload[pos++] != 0U);
        a->balance_minor = ledger_disk_get_i64_le(payload + pos); pos += 8U;
        (void)ledgerd__get_or_add_fence_locked(svc, a->id);
    }
    for (i = 0; i < entry_cnt; i++) {
        isurus_ledger_entry_t *e = &svc->ledger.entries[svc->ledger.entry_count++];
        memset(e, 0, sizeof(*e));
        e->entry_id = ledger_disk_get_u64_le(payload + pos); pos += 8U;
        memcpy(e->idempotency_key, payload + pos, ISURUS_LEDGER_MAX_IDEM_LEN); pos += ISURUS_LEDGER_MAX_IDEM_LEN;
        e->idempotency_key[ISURUS_LEDGER_MAX_IDEM_LEN - 1U] = '\0';
        memcpy(e->memo, payload + pos, ISURUS_LEDGER_MAX_MEMO_LEN); pos += ISURUS_LEDGER_MAX_MEMO_LEN;
        e->memo[ISURUS_LEDGER_MAX_MEMO_LEN - 1U] = '\0';
        e->timestamp_ms = ledger_disk_get_i64_le(payload + pos); pos += 8U;
        e->first_leg = (size_t)ledger_disk_get_u64_le(payload + pos); pos += 8U;
        e->leg_count = (size_t)ledger_disk_get_u64_le(payload + pos); pos += 8U;
    }
    for (i = 0; i < leg_cnt; i++) {
        isurus_ledger_leg_record_t *l = &svc->ledger.legs[svc->ledger.leg_count++];
        memset(l, 0, sizeof(*l));
        l->account_index = (size_t)ledger_disk_get_u64_le(payload + pos); pos += 8U;
        l->side = (isurus_ledger_side_t)payload[pos++];
        l->amount.scale = payload[pos++];
        memcpy(l->amount.currency, payload + pos, 4U); pos += 4U;
        l->amount.currency[3] = '\0';
        l->amount.amount_minor = ledger_disk_get_i64_le(payload + pos); pos += 8U;
    }
    free(payload);

    svc->ledger.next_entry_id = next_id;
    if (svc->ledger.entry_count > 0U) {
        store->last_checkpoint_entry_id = svc->ledger.entries[svc->ledger.entry_count - 1U].entry_id;
    }
    return 1;
#endif
}

/* ── Open / Replay / Torn-Tail Truncation / Close ──────────────────────────── */

static inline int ledger_disk_replay_wal_record(
    ledgerd_t *svc,
    uint32_t rec_type,
    const uint8_t *payload,
    uint32_t payload_len,
    uint64_t checkpoint_entry_id
) {
    if (rec_type == LEDGER_WAL_REC_CREATE_ACCOUNT) {
        size_t pos = 0U;
        uint32_t acct_type;
        uint8_t scale;
        bool allow_od;
        char ccy[4];
        uint16_t id_len, name_len;
        char id[ISURUS_LEDGER_MAX_ID_LEN];
        char name[ISURUS_LEDGER_MAX_NAME_LEN];
        isurus_ledger_err_t lrc;

        if (payload_len < 14U) return -1;
        acct_type = ledger_disk_get_u32_le(payload + pos); pos += 4U;
        scale = payload[pos++];
        allow_od = (payload[pos++] != 0U);
        memcpy(ccy, payload + pos, 4U); pos += 4U;
        ccy[3] = '\0';
        id_len = ledger_disk_get_u16_le(payload + pos); pos += 2U;
        name_len = ledger_disk_get_u16_le(payload + pos); pos += 2U;
        if (pos + (size_t)id_len + (size_t)name_len > payload_len ||
            id_len >= sizeof(id) || name_len >= sizeof(name)) {
            return -1;
        }
        memcpy(id, payload + pos, id_len); id[id_len] = '\0'; pos += id_len;
        memcpy(name, payload + pos, name_len); name[name_len] = '\0';

        lrc = isurus_ledger_create_account(
            &svc->ledger, id, name, (isurus_ledger_account_type_t)acct_type, ccy, scale, allow_od
        );
        if (lrc == ISURUS_LEDGER_OK) {
            (void)ledgerd__get_or_add_fence_locked(svc, id);
        } else if (lrc != ISURUS_LEDGER_ERR_ACCOUNT_EXISTS) {
            return -1;
        }
        return 0;
    }

    if (rec_type == LEDGER_WAL_REC_POST_ENTRY) {
        size_t pos = 0U;
        uint64_t entry_id;
        int64_t ts_ms;
        uint32_t leg_count;
        uint16_t idem_len, memo_len;
        char idem[ISURUS_LEDGER_MAX_IDEM_LEN];
        char memo[ISURUS_LEDGER_MAX_MEMO_LEN];
        char acct_ids[ISURUS_LEDGER_MAX_ENTRY_LEGS][ISURUS_LEDGER_MAX_ID_LEN];
        isurus_ledger_leg_input_t legs[ISURUS_LEDGER_MAX_ENTRY_LEGS];
        uint32_t i;
        uint64_t out_eid = 0ULL;
        isurus_ledger_err_t lrc;

        if (payload_len < 24U) return -1;
        entry_id = ledger_disk_get_u64_le(payload + pos); pos += 8U;
        ts_ms = ledger_disk_get_i64_le(payload + pos); pos += 8U;
        leg_count = ledger_disk_get_u32_le(payload + pos); pos += 4U;
        idem_len = ledger_disk_get_u16_le(payload + pos); pos += 2U;
        memo_len = ledger_disk_get_u16_le(payload + pos); pos += 2U;
        if (leg_count < 2U || leg_count > ISURUS_LEDGER_MAX_ENTRY_LEGS ||
            pos + (size_t)idem_len + (size_t)memo_len > payload_len ||
            idem_len >= sizeof(idem) || memo_len >= sizeof(memo)) {
            return -1;
        }
        memcpy(idem, payload + pos, idem_len); idem[idem_len] = '\0'; pos += idem_len;
        memcpy(memo, payload + pos, memo_len); memo[memo_len] = '\0'; pos += memo_len;

        if (entry_id <= checkpoint_entry_id) {
            return 0; /* Already covered by atomic snapshot. */
        }

        for (i = 0; i < leg_count; i++) {
            uint8_t side, scale;
            char ccy[4];
            int64_t amt;
            uint16_t aid_len;
            if (pos + 16U > payload_len) return -1;
            side = payload[pos++];
            scale = payload[pos++];
            memcpy(ccy, payload + pos, 4U); pos += 4U;
            ccy[3] = '\0';
            amt = ledger_disk_get_i64_le(payload + pos); pos += 8U;
            aid_len = ledger_disk_get_u16_le(payload + pos); pos += 2U;
            if (pos + (size_t)aid_len > payload_len || aid_len >= ISURUS_LEDGER_MAX_ID_LEN) {
                return -1;
            }
            memcpy(acct_ids[i], payload + pos, aid_len);
            acct_ids[i][aid_len] = '\0';
            pos += aid_len;

            legs[i].account_id = acct_ids[i];
            legs[i].side = (isurus_ledger_side_t)side;
            if (isurus_ledger_money_make(amt, ccy, scale, &legs[i].amount) != ISURUS_LEDGER_OK) {
                return -1;
            }
        }

        lrc = isurus_ledger_post_entry(&svc->ledger, idem, memo, ts_ms, legs, (size_t)leg_count, &out_eid);
        if (lrc != ISURUS_LEDGER_OK && lrc != ISURUS_LEDGER_ERR_DUPLICATE_KEY) {
            return -1;
        }
        return 0;
    }

    return -1;
}

static inline int ledger_disk_open(
    ledger_disk_store_t *store,
    const char *data_dir,
    ledgerd_t *svc
) {
#ifdef _WIN32
    (void)store; (void)data_dir; (void)svc;
    return -1;
#else
    struct stat st;
    off_t valid_off = 0;

    if (!store || !data_dir || !svc || !svc->init_ok) {
        return -1;
    }
    ledger_disk_init_paths(store, data_dir);

    if (ledger_disk_mkdir_p(store->data_dir) != 0) {
        return -1;
    }

    /* 1. Load atomic checkpoint snapshot if present. */
    if (ledger_disk_load_snapshot(store, svc) < 0) {
        return -1;
    }

    /* 2. Open or create append-only WAL. */
    store->wal_fd = open(store->wal_path, O_RDWR | O_CREAT, 0644);
    if (store->wal_fd < 0) {
        return -1;
    }
    if (fstat(store->wal_fd, &st) != 0) {
        (void)close(store->wal_fd);
        store->wal_fd = -1;
        return -1;
    }

    if (st.st_size == 0) {
        if (ledger_disk_write_wal_header(store->wal_fd) != 0) {
            (void)close(store->wal_fd);
            store->wal_fd = -1;
            return -1;
        }
        (void)ledger_disk_fsync_dir(store->data_dir);
    } else {
        uint8_t hdr[LEDGER_DISK_WAL_HDR_SIZE];
        uint32_t expected_crc, actual_crc;
        if ((size_t)st.st_size < LEDGER_DISK_WAL_HDR_SIZE ||
            ledger_disk_read_all(store->wal_fd, hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
            (void)close(store->wal_fd);
            store->wal_fd = -1;
            return -1;
        }
        expected_crc = ledger_disk_get_u32_le(hdr + 16U);
        actual_crc = ledger_disk_crc32c(hdr, 16U);
        if (memcmp(hdr, "ISRWAL01", 8U) != 0 ||
            ledger_disk_get_u32_le(hdr + 8U) != LEDGER_DISK_WAL_VERSION ||
            expected_crc != actual_crc) {
            (void)close(store->wal_fd);
            store->wal_fd = -1;
            return -1;
        }

        valid_off = (off_t)LEDGER_DISK_WAL_HDR_SIZE;
        while (valid_off < st.st_size) {
            uint8_t rhdr[LEDGER_DISK_WAL_REC_HDR_SIZE];
            uint32_t magic, rec_type, plen, rec_crc, calc_crc;
            uint8_t *payload = NULL;
            ssize_t rn;

            rn = ledger_disk_read_all(store->wal_fd, rhdr, sizeof(rhdr));
            if (rn != (ssize_t)sizeof(rhdr)) {
                break; /* Torn record header */
            }
            magic = ledger_disk_get_u32_le(rhdr);
            rec_type = ledger_disk_get_u32_le(rhdr + 4U);
            plen = ledger_disk_get_u32_le(rhdr + 8U);
            rec_crc = ledger_disk_get_u32_le(rhdr + 12U);
            if (magic != LEDGER_DISK_WAL_REC_MAGIC ||
                plen > LEDGER_DISK_WAL_MAX_PAYLOAD ||
                valid_off + (off_t)LEDGER_DISK_WAL_REC_HDR_SIZE + (off_t)plen > st.st_size) {
                break; /* Torn or corrupt frame */
            }
            if (plen > 0U) {
                payload = (uint8_t *)malloc(plen);
                if (!payload) {
                    (void)close(store->wal_fd);
                    store->wal_fd = -1;
                    return -1;
                }
                if (ledger_disk_read_all(store->wal_fd, payload, plen) != (ssize_t)plen) {
                    free(payload);
                    break; /* Torn payload */
                }
            }
            calc_crc = ledger_disk_crc32c_update(0xFFFFFFFFU, rhdr, 12U);
            if (plen > 0U) {
                calc_crc = ledger_disk_crc32c_update(calc_crc, payload, plen);
            }
            calc_crc = ~calc_crc;
            if (calc_crc != rec_crc) {
                free(payload);
                break; /* CRC32C mismatch — torn tail */
            }
            if (ledger_disk_replay_wal_record(
                    svc, rec_type, payload, plen, store->last_checkpoint_entry_id) != 0) {
                free(payload);
                break;
            }
            free(payload);
            store->wal_records_replayed++;
            valid_off += (off_t)LEDGER_DISK_WAL_REC_HDR_SIZE + (off_t)plen;
        }

        if (valid_off < st.st_size) {
            store->wal_truncated_bytes = (uint64_t)(st.st_size - valid_off);
            if (ftruncate(store->wal_fd, valid_off) != 0 || fsync(store->wal_fd) != 0) {
                (void)close(store->wal_fd);
                store->wal_fd = -1;
                return -1;
            }
        }
        if (lseek(store->wal_fd, valid_off, SEEK_SET) < 0) {
            (void)close(store->wal_fd);
            store->wal_fd = -1;
            return -1;
        }
    }

    store->is_open = true;
    return 0;
#endif
}

static inline void ledger_disk_close(ledger_disk_store_t *store) {
#ifndef _WIN32
    if (store && store->wal_fd >= 0) {
        (void)fsync(store->wal_fd);
        (void)close(store->wal_fd);
        store->wal_fd = -1;
    }
#endif
    if (store) {
        store->is_open = false;
    }
}

/* Sync newly appended accounts/entries since previous counts, fsyncing each to ledger.wal. */
static inline int ledger_disk_sync_since(
    ledger_disk_store_t *store,
    const ledgerd_t *svc,
    size_t prev_acct_count,
    size_t prev_entry_count
) {
    size_t i;
    if (!store || !store->is_open || !svc) {
        return -1;
    }
    for (i = prev_acct_count; i < svc->ledger.account_count; i++) {
        if (ledger_disk_append_account_record(store, &svc->ledger.accounts[i]) != 0) {
            return -1;
        }
    }
    for (i = prev_entry_count; i < svc->ledger.entry_count; i++) {
        if (ledger_disk_append_entry_record(store, &svc->ledger, &svc->ledger.entries[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

/* ── Durable Wrapper Functions (apply + fsync to ledger.wal) ───────────────── */

static inline ledgerd_err_t ledger_disk_create_account(
    ledger_disk_store_t *store,
    ledgerd_t *svc,
    const char *account_id,
    const char *name,
    isurus_ledger_account_type_t type,
    const char *currency,
    uint8_t scale,
    bool allow_overdraft
) {
    size_t prev_accts = svc ? svc->ledger.account_count : 0U;
    ledgerd_err_t err = ledgerd_create_account(
        svc, account_id, name, type, currency, scale, allow_overdraft
    );
    if (err == LEDGERD_OK && store && store->is_open) {
        if (ledger_disk_sync_since(store, svc, prev_accts, svc->ledger.entry_count) != 0) {
            return LEDGERD_ERR_INTERNAL;
        }
    }
    return err;
}

static inline ledgerd_err_t ledger_disk_post_entry(
    ledger_disk_store_t *store,
    ledgerd_t *svc,
    const char *idempotency_key,
    const char *memo,
    const char *owner_id,
    uint64_t incoming_fencing_token,
    int64_t timestamp_ms,
    const isurus_ledger_leg_input_t *legs,
    size_t leg_count,
    uint64_t *out_entry_id,
    uint64_t *out_outbox_event_id,
    uint64_t *out_fencing_token,
    bool *out_idempotent_replay
) {
    size_t prev_entries = svc ? svc->ledger.entry_count : 0U;
    ledgerd_err_t err = ledgerd_post_entry(
        svc, idempotency_key, memo, owner_id, incoming_fencing_token, timestamp_ms,
        legs, leg_count, out_entry_id, out_outbox_event_id, out_fencing_token, out_idempotent_replay
    );
    if (err == LEDGERD_OK && store && store->is_open) {
        if (ledger_disk_sync_since(store, svc, svc->ledger.account_count, prev_entries) != 0) {
            return LEDGERD_ERR_INTERNAL;
        }
    }
    return err;
}

static inline ledgerd_err_t ledger_disk_transfer(
    ledger_disk_store_t *store,
    ledgerd_t *svc,
    const ledgerd_transfer_req_t *req,
    ledgerd_transfer_res_t *out
) {
    size_t prev_entries = svc ? svc->ledger.entry_count : 0U;
    ledgerd_err_t err = ledgerd_transfer(svc, req, out);
    if (err == LEDGERD_OK && store && store->is_open) {
        if (ledger_disk_sync_since(store, svc, svc->ledger.account_count, prev_entries) != 0) {
            return LEDGERD_ERR_INTERNAL;
        }
    }
    return err;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_LEDGER_DISK_H */
