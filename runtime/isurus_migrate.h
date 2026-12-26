#ifndef ISURUS_MIGRATE_H
#define ISURUS_MIGRATE_H

/*
 * isurus_migrate.h — Self-contained, strict ISO C99 transactional SQL
 * database migrations engine (zero external dependencies).
 *
 * Features:
 *   - Versioned migration filename parser: V<digits>__<description>.sql
 *   - Sequence validation: rejects malformed names, duplicate versions,
 *     and non-monotonic version ordering
 *   - FIPS 180-4 SHA-256 checksum computation & constant-time ledger drift
 *     detector (returns ISURUS_MIG_ERR_CHECKSUM_MISMATCH on edit)
 *   - Deterministic plan_up / plan_down planner with target version support
 *   - Callback-driven transactional executor (begin_tx, exec_sql,
 *     record_applied, commit_tx, rollback_tx) with dry-run mode
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_MIG_MAX_DESC        128
#define ISURUS_MIG_SHA256_LEN      32
#define ISURUS_MIG_SHA256_HEX_LEN  65 /* 64 lowercase hex chars + NUL */

typedef enum {
    ISURUS_MIG_OK                    = 0,
    ISURUS_MIG_ERR_INVALID_ARG       = -1,
    ISURUS_MIG_ERR_MALFORMED_NAME    = -2,
    ISURUS_MIG_ERR_DUPLICATE_VERSION = -3,
    ISURUS_MIG_ERR_NON_MONOTONIC     = -4,
    ISURUS_MIG_ERR_CHECKSUM_MISMATCH = -5,
    ISURUS_MIG_ERR_MISSING_DOWN_SQL  = -6,
    ISURUS_MIG_ERR_CAPACITY          = -7,
    ISURUS_MIG_ERR_UNKNOWN_APPLIED   = -8,
    ISURUS_MIG_ERR_TX_BEGIN          = -9,
    ISURUS_MIG_ERR_EXEC_SQL          = -10,
    ISURUS_MIG_ERR_RECORD_APPLIED    = -11,
    ISURUS_MIG_ERR_TX_COMMIT         = -12,
    ISURUS_MIG_ERR_TX_ROLLBACK       = -13,
    ISURUS_MIG_ERR_BUFFER_TOO_SMALL  = -14
} isurus_mig_err_t;

typedef enum {
    ISURUS_MIG_DIR_UP   = 1,
    ISURUS_MIG_DIR_DOWN = 2
} isurus_mig_dir_t;

typedef struct {
    uint64_t version;
    char description[ISURUS_MIG_MAX_DESC];
} isurus_mig_meta_t;

typedef struct {
    const char *filename; /* e.g. "V001__create_users.sql" */
    const char *up_sql;   /* SQL for applying migration (required) */
    const char *down_sql; /* SQL for reverting migration (required for down) */
} isurus_mig_t;

typedef struct {
    uint64_t version;
    const char *checksum_hex; /* 64-char SHA-256 hex digest */
} isurus_mig_ledger_entry_t;

typedef struct {
    uint64_t version;
    char description[ISURUS_MIG_MAX_DESC];
    const char *filename;
    const char *sql;
    char checksum_hex[ISURUS_MIG_SHA256_HEX_LEN];
    size_t migration_index;
    isurus_mig_dir_t direction;
} isurus_mig_step_t;

typedef struct {
    isurus_mig_step_t *steps;
    size_t count;
    size_t capacity;
    isurus_mig_dir_t direction;
} isurus_mig_plan_t;

typedef struct {
    int (*begin_tx)(void *ctx);
    int (*exec_sql)(void *ctx, uint64_t version, const char *sql, isurus_mig_dir_t dir);
    int (*record_applied)(void *ctx, uint64_t version, const char *filename,
                          const char *checksum_hex, isurus_mig_dir_t dir);
    int (*commit_tx)(void *ctx);
    int (*rollback_tx)(void *ctx);
} isurus_mig_callbacks_t;

typedef struct {
    bool dry_run;
    bool per_migration_tx; /* false (default) = single tx for entire plan */
} isurus_mig_exec_opts_t;

typedef struct {
    size_t planned_count;
    size_t applied_count;
    size_t skipped_count;
    uint64_t failed_version;
    bool rolled_back;
    bool dry_run;
} isurus_mig_exec_result_t;

static inline const char *isurus_mig_err_str(isurus_mig_err_t err) {
    switch (err) {
    case ISURUS_MIG_OK:                    return "ok";
    case ISURUS_MIG_ERR_INVALID_ARG:       return "invalid argument";
    case ISURUS_MIG_ERR_MALFORMED_NAME:    return "malformed migration filename";
    case ISURUS_MIG_ERR_DUPLICATE_VERSION: return "duplicate migration version";
    case ISURUS_MIG_ERR_NON_MONOTONIC:     return "non-monotonic migration version order";
    case ISURUS_MIG_ERR_CHECKSUM_MISMATCH: return "applied migration checksum mismatch";
    case ISURUS_MIG_ERR_MISSING_DOWN_SQL:  return "missing down SQL for rollback";
    case ISURUS_MIG_ERR_CAPACITY:          return "plan buffer capacity exceeded";
    case ISURUS_MIG_ERR_UNKNOWN_APPLIED:   return "applied migration missing from registry";
    case ISURUS_MIG_ERR_TX_BEGIN:          return "begin transaction failed";
    case ISURUS_MIG_ERR_EXEC_SQL:          return "SQL execution failed";
    case ISURUS_MIG_ERR_RECORD_APPLIED:    return "record migration ledger failed";
    case ISURUS_MIG_ERR_TX_COMMIT:         return "commit transaction failed";
    case ISURUS_MIG_ERR_TX_ROLLBACK:       return "rollback transaction failed";
    case ISURUS_MIG_ERR_BUFFER_TOO_SMALL:  return "buffer too small";
    default:                               return "unknown error";
    }
}

/* ── Self-contained FIPS 180-4 SHA-256 ────────────────────────────────────── */

static inline uint32_t isurus_mig_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t isurus_mig_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void isurus_mig_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8)  & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static inline void isurus_mig_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0; i < 16; i++) {
        w[i] = isurus_mig_load_be32(block + i * 4);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = isurus_mig_rotr32(w[i - 15], 7u) ^
                      isurus_mig_rotr32(w[i - 15], 18u) ^
                      (w[i - 15] >> 3u);
        uint32_t s1 = isurus_mig_rotr32(w[i - 2], 17u) ^
                      isurus_mig_rotr32(w[i - 2], 19u) ^
                      (w[i - 2] >> 10u);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = isurus_mig_rotr32(e, 6u) ^
                      isurus_mig_rotr32(e, 11u) ^
                      isurus_mig_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = isurus_mig_rotr32(a, 2u) ^
                      isurus_mig_rotr32(a, 13u) ^
                      isurus_mig_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static inline void isurus_mig_sha256(const uint8_t *data, size_t len,
                                     uint8_t out_digest[ISURUS_MIG_SHA256_LEN]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf[64];
    uint64_t bit_len = (uint64_t)len * 8u;
    size_t offset = 0;
    size_t rem;
    size_t i;

    while (offset + 64 <= len) {
        isurus_mig_sha256_compress(state, data + offset);
        offset += 64;
    }

    rem = len - offset;
    memset(buf, 0, sizeof(buf));
    if (rem > 0) {
        memcpy(buf, data + offset, rem);
    }
    buf[rem] = 0x80u;

    if (rem >= 56) {
        isurus_mig_sha256_compress(state, buf);
        memset(buf, 0, sizeof(buf));
    }

    for (i = 0; i < 8; i++) {
        buf[63 - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
    }
    isurus_mig_sha256_compress(state, buf);

    for (i = 0; i < 8; i++) {
        isurus_mig_store_be32(out_digest + i * 4, state[i]);
    }
}

static inline void isurus_mig_sha256_hex(const char *data, size_t len,
                                         char out_hex[ISURUS_MIG_SHA256_HEX_LEN]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[ISURUS_MIG_SHA256_LEN];
    size_t i;

    isurus_mig_sha256((const uint8_t *)data, len, digest);
    for (i = 0; i < ISURUS_MIG_SHA256_LEN; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0x0fu];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0fu];
    }
    out_hex[64] = '\0';
}

/* Constant-time case-insensitive comparison for 64-char hex checksums. */
static inline bool isurus_mig_checksum_eq(const char *a, const char *b) {
    unsigned char diff = 0;
    size_t i;
    if (!a || !b) {
        return false;
    }
    if (strlen(a) != 64 || strlen(b) != 64) {
        return false;
    }
    for (i = 0; i < 64; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'F') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'F') cb = (unsigned char)(cb - 'A' + 'a');
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

/* ── Versioned migration filename parser ──────────────────────────────────── */

static inline bool isurus_mig_is_digit(char c) {
    return c >= '0' && c <= '9';
}

static inline bool isurus_mig_is_desc_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '-';
}

static inline const char *isurus_mig_basename(const char *path) {
    const char *slash = path;
    const char *p = path;
    while (*p != '\0') {
        if (*p == '/' || *p == '\\') {
            slash = p + 1;
        }
        p++;
    }
    return slash;
}

/*
 * Parses "V<digits>__<description>.sql" (or path ending in such a basename).
 * Rejects lowercase 'v', missing/zero/overflowing version, missing "__",
 * empty or unsafe description characters, and non-".sql" extensions.
 */
static inline isurus_mig_err_t isurus_mig_parse_filename(
    const char *filename,
    isurus_mig_meta_t *out
) {
    const char *base;
    size_t len;
    size_t i;
    uint64_t version = 0;
    size_t desc_start;
    size_t desc_end;
    size_t desc_len;

    if (!filename || !out) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }

    base = isurus_mig_basename(filename);
    len = strlen(base);
    if (len < 9) { /* Minimum: "V1__a.sql" (9 chars) */
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }
    if (base[0] != 'V') {
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }

    i = 1;
    if (!isurus_mig_is_digit(base[i])) {
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }
    while (i < len && isurus_mig_is_digit(base[i])) {
        uint64_t d = (uint64_t)(base[i] - '0');
        if (version > (UINT64_MAX - d) / 10u) {
            return ISURUS_MIG_ERR_MALFORMED_NAME;
        }
        version = version * 10u + d;
        i++;
    }
    if (version == 0) {
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }

    if (i + 2 >= len || base[i] != '_' || base[i + 1] != '_') {
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }
    desc_start = i + 2;

    if (len < 4 || strcmp(base + len - 4, ".sql") != 0) {
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }
    desc_end = len - 4;
    if (desc_end <= desc_start) {
        return ISURUS_MIG_ERR_MALFORMED_NAME;
    }
    desc_len = desc_end - desc_start;
    if (desc_len >= ISURUS_MIG_MAX_DESC) {
        return ISURUS_MIG_ERR_BUFFER_TOO_SMALL;
    }

    for (i = desc_start; i < desc_end; i++) {
        if (!isurus_mig_is_desc_char(base[i])) {
            return ISURUS_MIG_ERR_MALFORMED_NAME;
        }
    }

    out->version = version;
    memcpy(out->description, base + desc_start, desc_len);
    out->description[desc_len] = '\0';
    return ISURUS_MIG_OK;
}

/* ── Sequence validation & checksum drift detection ───────────────────────── */

static inline isurus_mig_err_t isurus_mig_validate_sequence(
    const isurus_mig_t *migrations,
    size_t count,
    uint64_t *out_bad_version
) {
    size_t i;
    size_t j;
    uint64_t prev_version = 0;

    if (out_bad_version) {
        *out_bad_version = 0;
    }
    if (count > 0 && !migrations) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }

    for (i = 0; i < count; i++) {
        isurus_mig_meta_t meta;
        isurus_mig_err_t err;

        if (!migrations[i].filename || !migrations[i].up_sql) {
            return ISURUS_MIG_ERR_INVALID_ARG;
        }
        err = isurus_mig_parse_filename(migrations[i].filename, &meta);
        if (err != ISURUS_MIG_OK) {
            return err;
        }

        for (j = 0; j < i; j++) {
            isurus_mig_meta_t earlier;
            (void)isurus_mig_parse_filename(migrations[j].filename, &earlier);
            if (earlier.version == meta.version) {
                if (out_bad_version) {
                    *out_bad_version = meta.version;
                }
                return ISURUS_MIG_ERR_DUPLICATE_VERSION;
            }
        }

        if (i > 0 && meta.version <= prev_version) {
            if (out_bad_version) {
                *out_bad_version = meta.version;
            }
            return ISURUS_MIG_ERR_NON_MONOTONIC;
        }
        prev_version = meta.version;
    }

    return ISURUS_MIG_OK;
}

static inline isurus_mig_err_t isurus_mig_find_ledger(
    const isurus_mig_ledger_entry_t *applied,
    size_t applied_count,
    uint64_t version,
    size_t *out_idx
) {
    size_t i;
    for (i = 0; i < applied_count; i++) {
        if (applied[i].version == version) {
            if (out_idx) {
                *out_idx = i;
            }
            return ISURUS_MIG_OK;
        }
    }
    return ISURUS_MIG_ERR_UNKNOWN_APPLIED;
}

static inline isurus_mig_err_t isurus_mig_verify_ledger_ex(
    const isurus_mig_t *migrations,
    size_t mig_count,
    const isurus_mig_ledger_entry_t *applied,
    size_t applied_count,
    bool allow_unknown_applied,
    uint64_t *out_bad_version
) {
    isurus_mig_err_t err;
    size_t i;
    size_t j;

    if (out_bad_version) {
        *out_bad_version = 0;
    }
    if (applied_count > 0 && !applied) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }

    err = isurus_mig_validate_sequence(migrations, mig_count, out_bad_version);
    if (err != ISURUS_MIG_OK) {
        return err;
    }

    /* Reject duplicate versions inside the applied ledger. */
    for (i = 0; i < applied_count; i++) {
        if (!applied[i].checksum_hex) {
            return ISURUS_MIG_ERR_INVALID_ARG;
        }
        for (j = 0; j < i; j++) {
            if (applied[j].version == applied[i].version) {
                if (out_bad_version) {
                    *out_bad_version = applied[i].version;
                }
                return ISURUS_MIG_ERR_DUPLICATE_VERSION;
            }
        }
    }

    /* Compare SHA-256 checksums for every applied ledger entry. */
    for (i = 0; i < applied_count; i++) {
        bool found = false;
        for (j = 0; j < mig_count; j++) {
            isurus_mig_meta_t meta;
            (void)isurus_mig_parse_filename(migrations[j].filename, &meta);
            if (meta.version == applied[i].version) {
                char expected_hex[ISURUS_MIG_SHA256_HEX_LEN];
                found = true;
                isurus_mig_sha256_hex(
                    migrations[j].up_sql,
                    strlen(migrations[j].up_sql),
                    expected_hex
                );
                if (!isurus_mig_checksum_eq(expected_hex, applied[i].checksum_hex)) {
                    if (out_bad_version) {
                        *out_bad_version = applied[i].version;
                    }
                    return ISURUS_MIG_ERR_CHECKSUM_MISMATCH;
                }
                break;
            }
        }
        if (!found && !allow_unknown_applied) {
            if (out_bad_version) {
                *out_bad_version = applied[i].version;
            }
            return ISURUS_MIG_ERR_UNKNOWN_APPLIED;
        }
    }

    return ISURUS_MIG_OK;
}

static inline isurus_mig_err_t isurus_mig_verify_ledger(
    const isurus_mig_t *migrations,
    size_t mig_count,
    const isurus_mig_ledger_entry_t *applied,
    size_t applied_count,
    uint64_t *out_bad_version
) {
    return isurus_mig_verify_ledger_ex(
        migrations, mig_count, applied, applied_count, false, out_bad_version
    );
}

/* ── Deterministic plan_up / plan_down planner ────────────────────────────── */

static inline isurus_mig_err_t isurus_mig_plan_up(
    const isurus_mig_t *migrations,
    size_t mig_count,
    const isurus_mig_ledger_entry_t *applied,
    size_t applied_count,
    uint64_t target_version, /* 0 = apply all pending migrations */
    isurus_mig_plan_t *out_plan,
    uint64_t *out_bad_version
) {
    isurus_mig_err_t err;
    size_t i;
    size_t planned = 0;

    if (!out_plan || (out_plan->capacity > 0 && !out_plan->steps)) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }
    out_plan->count = 0;
    out_plan->direction = ISURUS_MIG_DIR_UP;

    err = isurus_mig_verify_ledger(
        migrations, mig_count, applied, applied_count, out_bad_version
    );
    if (err != ISURUS_MIG_OK) {
        return err;
    }

    for (i = 0; i < mig_count; i++) {
        isurus_mig_meta_t meta;
        (void)isurus_mig_parse_filename(migrations[i].filename, &meta);

        if (target_version > 0 && meta.version > target_version) {
            continue;
        }
        if (isurus_mig_find_ledger(applied, applied_count, meta.version, NULL) == ISURUS_MIG_OK) {
            continue;
        }

        if (planned >= out_plan->capacity) {
            return ISURUS_MIG_ERR_CAPACITY;
        }

        out_plan->steps[planned].version = meta.version;
        memcpy(out_plan->steps[planned].description, meta.description, sizeof(meta.description));
        out_plan->steps[planned].filename = migrations[i].filename;
        out_plan->steps[planned].sql = migrations[i].up_sql;
        isurus_mig_sha256_hex(
            migrations[i].up_sql,
            strlen(migrations[i].up_sql),
            out_plan->steps[planned].checksum_hex
        );
        out_plan->steps[planned].migration_index = i;
        out_plan->steps[planned].direction = ISURUS_MIG_DIR_UP;
        planned++;
    }

    out_plan->count = planned;
    return ISURUS_MIG_OK;
}

static inline isurus_mig_err_t isurus_mig_plan_down(
    const isurus_mig_t *migrations,
    size_t mig_count,
    const isurus_mig_ledger_entry_t *applied,
    size_t applied_count,
    uint64_t target_version, /* 0 = roll back all applied migrations */
    isurus_mig_plan_t *out_plan,
    uint64_t *out_bad_version
) {
    isurus_mig_err_t err;
    size_t idx;
    size_t planned = 0;

    if (!out_plan || (out_plan->capacity > 0 && !out_plan->steps)) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }
    out_plan->count = 0;
    out_plan->direction = ISURUS_MIG_DIR_DOWN;

    err = isurus_mig_verify_ledger(
        migrations, mig_count, applied, applied_count, out_bad_version
    );
    if (err != ISURUS_MIG_OK) {
        return err;
    }

    /* Registered migrations are strictly ascending; iterate backwards for descending rollback. */
    for (idx = mig_count; idx > 0; idx--) {
        size_t i = idx - 1;
        isurus_mig_meta_t meta;
        (void)isurus_mig_parse_filename(migrations[i].filename, &meta);

        if (meta.version <= target_version) {
            continue;
        }
        if (isurus_mig_find_ledger(applied, applied_count, meta.version, NULL) != ISURUS_MIG_OK) {
            continue;
        }

        if (!migrations[i].down_sql || migrations[i].down_sql[0] == '\0') {
            if (out_bad_version) {
                *out_bad_version = meta.version;
            }
            return ISURUS_MIG_ERR_MISSING_DOWN_SQL;
        }

        if (planned >= out_plan->capacity) {
            return ISURUS_MIG_ERR_CAPACITY;
        }

        out_plan->steps[planned].version = meta.version;
        memcpy(out_plan->steps[planned].description, meta.description, sizeof(meta.description));
        out_plan->steps[planned].filename = migrations[i].filename;
        out_plan->steps[planned].sql = migrations[i].down_sql;
        isurus_mig_sha256_hex(
            migrations[i].up_sql,
            strlen(migrations[i].up_sql),
            out_plan->steps[planned].checksum_hex
        );
        out_plan->steps[planned].migration_index = i;
        out_plan->steps[planned].direction = ISURUS_MIG_DIR_DOWN;
        planned++;
    }

    out_plan->count = planned;
    return ISURUS_MIG_OK;
}

/* ── Callback-driven transactional executor with dry-run mode ─────────────── */

static inline isurus_mig_err_t isurus_mig_execute(
    const isurus_mig_plan_t *plan,
    const isurus_mig_callbacks_t *cb,
    void *ctx,
    const isurus_mig_exec_opts_t *opts,
    isurus_mig_exec_result_t *out_res
) {
    bool dry_run = opts ? opts->dry_run : false;
    bool per_tx = opts ? opts->per_migration_tx : false;
    isurus_mig_exec_result_t res;
    size_t i;

    if (!plan) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }

    memset(&res, 0, sizeof(res));
    res.planned_count = plan->count;
    res.dry_run = dry_run;

    if (dry_run) {
        res.skipped_count = plan->count;
        if (out_res) {
            *out_res = res;
        }
        return ISURUS_MIG_OK;
    }

    if (!cb || !cb->begin_tx || !cb->exec_sql || !cb->record_applied ||
        !cb->commit_tx || !cb->rollback_tx) {
        return ISURUS_MIG_ERR_INVALID_ARG;
    }

    if (plan->count == 0) {
        if (out_res) {
            *out_res = res;
        }
        return ISURUS_MIG_OK;
    }

    if (per_tx) {
        for (i = 0; i < plan->count; i++) {
            const isurus_mig_step_t *step = &plan->steps[i];
            if (cb->begin_tx(ctx) != 0) {
                res.failed_version = step->version;
                if (out_res) *out_res = res;
                return ISURUS_MIG_ERR_TX_BEGIN;
            }
            if (cb->exec_sql(ctx, step->version, step->sql, step->direction) != 0) {
                int rb = cb->rollback_tx(ctx);
                res.rolled_back = (rb == 0);
                res.failed_version = step->version;
                if (out_res) *out_res = res;
                return ISURUS_MIG_ERR_EXEC_SQL;
            }
            if (cb->record_applied(ctx, step->version, step->filename,
                                   step->checksum_hex, step->direction) != 0) {
                int rb = cb->rollback_tx(ctx);
                res.rolled_back = (rb == 0);
                res.failed_version = step->version;
                if (out_res) *out_res = res;
                return ISURUS_MIG_ERR_RECORD_APPLIED;
            }
            if (cb->commit_tx(ctx) != 0) {
                int rb = cb->rollback_tx(ctx);
                res.rolled_back = (rb == 0);
                res.failed_version = step->version;
                if (out_res) *out_res = res;
                return ISURUS_MIG_ERR_TX_COMMIT;
            }
            res.applied_count++;
        }
    } else {
        if (cb->begin_tx(ctx) != 0) {
            res.failed_version = plan->steps[0].version;
            if (out_res) *out_res = res;
            return ISURUS_MIG_ERR_TX_BEGIN;
        }

        for (i = 0; i < plan->count; i++) {
            const isurus_mig_step_t *step = &plan->steps[i];
            if (cb->exec_sql(ctx, step->version, step->sql, step->direction) != 0) {
                int rb = cb->rollback_tx(ctx);
                res.rolled_back = (rb == 0);
                res.applied_count = 0;
                res.failed_version = step->version;
                if (out_res) *out_res = res;
                return ISURUS_MIG_ERR_EXEC_SQL;
            }
            if (cb->record_applied(ctx, step->version, step->filename,
                                   step->checksum_hex, step->direction) != 0) {
                int rb = cb->rollback_tx(ctx);
                res.rolled_back = (rb == 0);
                res.applied_count = 0;
                res.failed_version = step->version;
                if (out_res) *out_res = res;
                return ISURUS_MIG_ERR_RECORD_APPLIED;
            }
            res.applied_count++;
        }

        if (cb->commit_tx(ctx) != 0) {
            int rb = cb->rollback_tx(ctx);
            res.rolled_back = (rb == 0);
            res.applied_count = 0;
            res.failed_version = plan->steps[plan->count - 1].version;
            if (out_res) *out_res = res;
            return ISURUS_MIG_ERR_TX_COMMIT;
        }
    }

    if (out_res) {
        *out_res = res;
    }
    return ISURUS_MIG_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_MIGRATE_H */
