#ifndef ISURUS_FEATURE_FLAGS_H
#define ISURUS_FEATURE_FLAGS_H

/*
 * isurus_feature_flags.h — Native Feature Flag, Percentage Rollout &
 * A/B Experimentation Engine for Isurus.
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, no -lm, co-includable with runtime/isurus_rt.h.
 *
 * Features:
 *   - Deterministic sticky bucketing (0..9999 basis points) from
 *     (flag_key, salt, subject_key) using FNV-1a + SplitMix64 mixing so
 *     rollouts are sticky per subject and independent across flags/salts.
 *   - Monotonic percentage rollouts: increasing threshold (e.g. 10% -> 25%)
 *     keeps every previously included subject in-bucket.
 *   - Targeting rules with EQ, NEQ, IN_CSV, PREFIX, SEMVER_GTE, SEMVER_LT,
 *     and PERCENTAGE predicates (AND semantics within a rule).
 *   - Multi-variant weighted experiments (A/B/C splits summing to <= 10000 bps).
 *   - Kill-switch override, explicit subject allow/deny lists, and structured
 *     evaluation reason (KILL_SWITCH, TARGET_MATCH, ROLLOUT, DEFAULT,
 *     FLAG_NOT_FOUND).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Configuration limits (overridable before #include)                        */
/* ------------------------------------------------------------------------- */

#ifndef ISURUS_FF_MAX_FLAGS
#define ISURUS_FF_MAX_FLAGS 32u
#endif

#ifndef ISURUS_FF_MAX_VARIANTS
#define ISURUS_FF_MAX_VARIANTS 8u
#endif

#ifndef ISURUS_FF_MAX_RULES
#define ISURUS_FF_MAX_RULES 16u
#endif

#ifndef ISURUS_FF_MAX_PREDS
#define ISURUS_FF_MAX_PREDS 8u
#endif

#ifndef ISURUS_FF_MAX_LIST
#define ISURUS_FF_MAX_LIST 32u
#endif

#ifndef ISURUS_FF_MAX_ATTRS
#define ISURUS_FF_MAX_ATTRS 16u
#endif

#ifndef ISURUS_FF_MAX_ID
#define ISURUS_FF_MAX_ID 64u
#endif

#ifndef ISURUS_FF_MAX_SALT
#define ISURUS_FF_MAX_SALT 64u
#endif

#ifndef ISURUS_FF_MAX_VAL
#define ISURUS_FF_MAX_VAL 128u
#endif

#define ISURUS_FF_BPS_SCALE 10000u

/* ------------------------------------------------------------------------- */
/* Enumerations                                                              */
/* ------------------------------------------------------------------------- */

typedef enum {
    ISURUS_FF_OK                  = 0,
    ISURUS_FF_ERR_INVALID_ARG     = -1,
    ISURUS_FF_ERR_FULL            = -2,
    ISURUS_FF_ERR_NOT_FOUND       = -3,
    ISURUS_FF_ERR_DUPLICATE       = -4,
    ISURUS_FF_ERR_WEIGHT_OVERFLOW = -5,
    ISURUS_FF_ERR_BAD_VALUE       = -6
} isurus_ff_err_t;

typedef enum {
    ISURUS_FF_OP_EQ         = 0,
    ISURUS_FF_OP_NEQ        = 1,
    ISURUS_FF_OP_IN_CSV     = 2,
    ISURUS_FF_OP_PREFIX     = 3,
    ISURUS_FF_OP_SEMVER_GTE = 4,
    ISURUS_FF_OP_SEMVER_LT  = 5,
    ISURUS_FF_OP_PERCENTAGE = 6
} isurus_ff_op_t;

typedef enum {
    ISURUS_FF_REASON_FLAG_NOT_FOUND = 0,
    ISURUS_FF_REASON_KILL_SWITCH    = 1,
    ISURUS_FF_REASON_TARGET_MATCH   = 2,
    ISURUS_FF_REASON_ROLLOUT        = 3,
    ISURUS_FF_REASON_DEFAULT        = 4
} isurus_ff_reason_t;

/* ------------------------------------------------------------------------- */
/* Core data structures                                                      */
/* ------------------------------------------------------------------------- */

typedef struct {
    char key[ISURUS_FF_MAX_ID];
    char value[ISURUS_FF_MAX_VAL];
} isurus_ff_attr_t;

typedef struct {
    char subject_key[ISURUS_FF_MAX_ID];
    isurus_ff_attr_t attrs[ISURUS_FF_MAX_ATTRS];
    size_t attr_count;
} isurus_ff_context_t;

typedef struct {
    isurus_ff_op_t op;
    char attr_key[ISURUS_FF_MAX_ID];
    char expected[ISURUS_FF_MAX_VAL];
    uint32_t threshold_bps; /* Used for ISURUS_FF_OP_PERCENTAGE (0..10000). */
} isurus_ff_pred_t;

typedef struct {
    char rule_id[ISURUS_FF_MAX_ID];
    isurus_ff_pred_t preds[ISURUS_FF_MAX_PREDS];
    size_t pred_count;
    bool enabled_value;
    char variant_key[ISURUS_FF_MAX_ID];
    bool active;
} isurus_ff_rule_t;

typedef struct {
    char key[ISURUS_FF_MAX_ID];
    uint32_t weight_bps; /* 0..10000; sum across variants <= 10000 */
    bool enabled_value;
    char payload[ISURUS_FF_MAX_VAL];
} isurus_ff_variant_t;

typedef struct {
    char key[ISURUS_FF_MAX_ID];
    char salt[ISURUS_FF_MAX_SALT];
    bool kill_switch;
    bool default_enabled;
    char default_variant[ISURUS_FF_MAX_ID];
    char default_payload[ISURUS_FF_MAX_VAL];
    uint32_t rollout_bps; /* 0..10000 */
    char rollout_variant[ISURUS_FF_MAX_ID];
    char allow_variant[ISURUS_FF_MAX_ID];
    char allow_list[ISURUS_FF_MAX_LIST][ISURUS_FF_MAX_ID];
    size_t allow_count;
    char deny_list[ISURUS_FF_MAX_LIST][ISURUS_FF_MAX_ID];
    size_t deny_count;
    isurus_ff_rule_t rules[ISURUS_FF_MAX_RULES];
    size_t rule_count;
    isurus_ff_variant_t variants[ISURUS_FF_MAX_VARIANTS];
    size_t variant_count;
    bool used;
} isurus_ff_flag_t;

typedef struct {
    isurus_ff_flag_t flags[ISURUS_FF_MAX_FLAGS];
    size_t flag_count;
} isurus_ff_store_t;

typedef struct {
    bool enabled;
    isurus_ff_reason_t reason;
    uint32_t bucket_bps;
    char flag_key[ISURUS_FF_MAX_ID];
    char variant[ISURUS_FF_MAX_ID];
    char payload[ISURUS_FF_MAX_VAL];
    char matched_rule_id[ISURUS_FF_MAX_ID];
} isurus_ff_eval_t;

typedef struct {
    uint64_t major;
    uint64_t minor;
    uint64_t patch;
    char prerelease[ISURUS_FF_MAX_VAL];
    bool has_prerelease;
} isurus_ff_semver_t;

/* ------------------------------------------------------------------------- */
/* Internal string & parsing helpers                                         */
/* ------------------------------------------------------------------------- */

static inline bool isurus_ff_str_empty(const char *s) {
    return (s == NULL || s[0] == '\0');
}

static inline void isurus_ff_str_copy(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline bool isurus_ff_csv_contains(const char *csv, const char *target) {
    const char *p = csv;
    size_t target_len;

    if (csv == NULL || target == NULL) {
        return false;
    }
    target_len = strlen(target);

    for (;;) {
        const char *start;
        const char *end;
        const char *comma;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        comma = strchr(p, ',');
        end = (comma != NULL) ? comma : (p + strlen(p));
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        if ((size_t)(end - start) == target_len &&
            memcmp(start, target, target_len) == 0) {
            return true;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }

    return false;
}

static inline bool isurus_ff_parse_u32(const char *s, uint32_t *out) {
    uint64_t val = 0u;
    size_t i = 0u;

    if (isurus_ff_str_empty(s) || out == NULL) {
        return false;
    }
    while (s[i] == ' ' || s[i] == '\t') {
        i++;
    }
    if (s[i] < '0' || s[i] > '9') {
        return false;
    }
    while (s[i] >= '0' && s[i] <= '9') {
        val = val * 10u + (uint64_t)(s[i] - '0');
        if (val > (uint64_t)UINT32_MAX) {
            return false;
        }
        i++;
    }
    while (s[i] == ' ' || s[i] == '\t') {
        i++;
    }
    if (s[i] != '\0') {
        return false;
    }
    *out = (uint32_t)val;
    return true;
}

/* ------------------------------------------------------------------------- */
/* SemVer 2.0 parsing & comparison                                           */
/* ------------------------------------------------------------------------- */

static inline bool isurus_ff_parse_u64_prefix(const char **pp, uint64_t *out) {
    const char *p = *pp;
    uint64_t val = 0u;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9') {
        uint64_t digit = (uint64_t)(*p - '0');
        if (val > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        val = val * 10u + digit;
        p++;
    }
    *out = val;
    *pp = p;
    return true;
}

static inline bool isurus_ff_semver_parse(const char *s, isurus_ff_semver_t *out) {
    const char *p;
    const char *end;
    size_t pre_len;

    if (isurus_ff_str_empty(s) || out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    p = s;
    if (*p == 'v' || *p == 'V') {
        p++;
    }
    if (!isurus_ff_parse_u64_prefix(&p, &out->major)) {
        return false;
    }
    if (*p == '.') {
        p++;
        if (!isurus_ff_parse_u64_prefix(&p, &out->minor)) {
            return false;
        }
    }
    if (*p == '.') {
        p++;
        if (!isurus_ff_parse_u64_prefix(&p, &out->patch)) {
            return false;
        }
    }
    if (*p == '-') {
        p++;
        end = p;
        while (*end != '\0' && *end != '+') {
            end++;
        }
        pre_len = (size_t)(end - p);
        if (pre_len == 0u || pre_len >= sizeof(out->prerelease)) {
            return false;
        }
        memcpy(out->prerelease, p, pre_len);
        out->prerelease[pre_len] = '\0';
        out->has_prerelease = true;
        p = end;
    }
    if (*p == '+') {
        /* Ignore build metadata for precedence per SemVer 2.0 */
        while (*p != '\0') {
            p++;
        }
    }
    return (*p == '\0');
}

static inline bool isurus_ff_is_all_digits(const char *s, size_t len) {
    size_t i;
    if (len == 0u) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

static inline int isurus_ff_compare_prerelease(const char *a, const char *b) {
    const char *pa = a;
    const char *pb = b;

    for (;;) {
        const char *da = strchr(pa, '.');
        const char *db = strchr(pb, '.');
        size_t la = (da != NULL) ? (size_t)(da - pa) : strlen(pa);
        size_t lb = (db != NULL) ? (size_t)(db - pb) : strlen(pb);
        bool na = isurus_ff_is_all_digits(pa, la);
        bool nb = isurus_ff_is_all_digits(pb, lb);

        if (na && nb) {
            /* Compare numeric identifiers without overflow by length/lex */
            size_t ia = 0u;
            size_t ib = 0u;
            while (ia + 1u < la && pa[ia] == '0') {
                ia++;
            }
            while (ib + 1u < lb && pb[ib] == '0') {
                ib++;
            }
            if ((la - ia) != (lb - ib)) {
                return ((la - ia) < (lb - ib)) ? -1 : 1;
            }
            {
                int cmp = memcmp(pa + ia, pb + ib, la - ia);
                if (cmp != 0) {
                    return (cmp < 0) ? -1 : 1;
                }
            }
        } else if (na != nb) {
            /* Numeric identifiers always have lower precedence than non-numeric */
            return na ? -1 : 1;
        } else {
            size_t min_l = (la < lb) ? la : lb;
            int cmp = memcmp(pa, pb, min_l);
            if (cmp != 0) {
                return (cmp < 0) ? -1 : 1;
            }
            if (la != lb) {
                return (la < lb) ? -1 : 1;
            }
        }

        if (da == NULL && db == NULL) {
            return 0;
        }
        if (da == NULL) {
            return -1;
        }
        if (db == NULL) {
            return 1;
        }
        pa = da + 1;
        pb = db + 1;
    }
}

static inline bool isurus_ff_semver_compare(const char *a, const char *b, int *out_cmp) {
    isurus_ff_semver_t va;
    isurus_ff_semver_t vb;

    if (out_cmp == NULL) {
        return false;
    }
    if (!isurus_ff_semver_parse(a, &va) || !isurus_ff_semver_parse(b, &vb)) {
        return false;
    }
    if (va.major != vb.major) {
        *out_cmp = (va.major < vb.major) ? -1 : 1;
        return true;
    }
    if (va.minor != vb.minor) {
        *out_cmp = (va.minor < vb.minor) ? -1 : 1;
        return true;
    }
    if (va.patch != vb.patch) {
        *out_cmp = (va.patch < vb.patch) ? -1 : 1;
        return true;
    }
    if (va.has_prerelease != vb.has_prerelease) {
        *out_cmp = va.has_prerelease ? -1 : 1;
        return true;
    }
    if (va.has_prerelease) {
        *out_cmp = isurus_ff_compare_prerelease(va.prerelease, vb.prerelease);
        return true;
    }
    *out_cmp = 0;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Deterministic bucketing (FNV-1a 64-bit + SplitMix64 / SipHash-style mix)  */
/* ------------------------------------------------------------------------- */

static inline uint64_t isurus_ff_fnv1a_update(uint64_t h, const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    size_t i;
    for (i = 0u; i < len; i++) {
        h ^= (uint64_t)bytes[i];
        h *= UINT64_C(0x100000001b3);
    }
    return h;
}

static inline uint64_t isurus_ff_mix64(uint64_t x) {
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static inline uint32_t isurus_ff_bucket_bps(const char *flag_key,
                                            const char *salt,
                                            const char *subject_key) {
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    const char sep = '\0';
    size_t fk_len = (flag_key != NULL) ? strlen(flag_key) : 0u;
    size_t sa_len = (salt != NULL) ? strlen(salt) : 0u;
    size_t sk_len = (subject_key != NULL) ? strlen(subject_key) : 0u;
    uint32_t len_hdr;

    len_hdr = (uint32_t)fk_len;
    h = isurus_ff_fnv1a_update(h, &len_hdr, sizeof(len_hdr));
    h = isurus_ff_fnv1a_update(h, flag_key, fk_len);
    h = isurus_ff_fnv1a_update(h, &sep, 1u);

    len_hdr = (uint32_t)sa_len;
    h = isurus_ff_fnv1a_update(h, &len_hdr, sizeof(len_hdr));
    h = isurus_ff_fnv1a_update(h, salt, sa_len);
    h = isurus_ff_fnv1a_update(h, &sep, 1u);

    len_hdr = (uint32_t)sk_len;
    h = isurus_ff_fnv1a_update(h, &len_hdr, sizeof(len_hdr));
    h = isurus_ff_fnv1a_update(h, subject_key, sk_len);

    h = isurus_ff_mix64(h);
    return (uint32_t)(h % (uint64_t)ISURUS_FF_BPS_SCALE);
}

static inline const char *isurus_ff_reason_name(isurus_ff_reason_t reason) {
    switch (reason) {
        case ISURUS_FF_REASON_FLAG_NOT_FOUND: return "FLAG_NOT_FOUND";
        case ISURUS_FF_REASON_KILL_SWITCH:    return "KILL_SWITCH";
        case ISURUS_FF_REASON_TARGET_MATCH:   return "TARGET_MATCH";
        case ISURUS_FF_REASON_ROLLOUT:        return "ROLLOUT";
        case ISURUS_FF_REASON_DEFAULT:        return "DEFAULT";
        default:                              return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------------- */
/* Store & context management                                                */
/* ------------------------------------------------------------------------- */

static inline void isurus_ff_store_init(isurus_ff_store_t *store) {
    if (store == NULL) {
        return;
    }
    memset(store, 0, sizeof(*store));
}

static inline void isurus_ff_context_init(isurus_ff_context_t *ctx,
                                          const char *subject_key) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    isurus_ff_str_copy(ctx->subject_key, sizeof(ctx->subject_key), subject_key);
}

static inline isurus_ff_err_t isurus_ff_context_set_attr(isurus_ff_context_t *ctx,
                                                         const char *key,
                                                         const char *value) {
    size_t i;
    if (ctx == NULL || isurus_ff_str_empty(key)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    for (i = 0u; i < ctx->attr_count; i++) {
        if (strcmp(ctx->attrs[i].key, key) == 0) {
            isurus_ff_str_copy(ctx->attrs[i].value, sizeof(ctx->attrs[i].value), value);
            return ISURUS_FF_OK;
        }
    }
    if (ctx->attr_count >= ISURUS_FF_MAX_ATTRS) {
        return ISURUS_FF_ERR_FULL;
    }
    isurus_ff_str_copy(ctx->attrs[ctx->attr_count].key,
                       sizeof(ctx->attrs[ctx->attr_count].key), key);
    isurus_ff_str_copy(ctx->attrs[ctx->attr_count].value,
                       sizeof(ctx->attrs[ctx->attr_count].value), value);
    ctx->attr_count++;
    return ISURUS_FF_OK;
}

static inline const char *isurus_ff_context_get_attr(const isurus_ff_context_t *ctx,
                                                     const char *key) {
    size_t i;
    if (ctx == NULL || isurus_ff_str_empty(key)) {
        return NULL;
    }
    for (i = 0u; i < ctx->attr_count; i++) {
        if (strcmp(ctx->attrs[i].key, key) == 0) {
            return ctx->attrs[i].value;
        }
    }
    return NULL;
}

static inline isurus_ff_flag_t *isurus_ff_find_flag_mut(isurus_ff_store_t *store,
                                                        const char *flag_key) {
    size_t i;
    if (store == NULL || isurus_ff_str_empty(flag_key)) {
        return NULL;
    }
    for (i = 0u; i < store->flag_count; i++) {
        if (store->flags[i].used && strcmp(store->flags[i].key, flag_key) == 0) {
            return &store->flags[i];
        }
    }
    return NULL;
}

static inline const isurus_ff_flag_t *isurus_ff_find_flag(const isurus_ff_store_t *store,
                                                          const char *flag_key) {
    size_t i;
    if (store == NULL || isurus_ff_str_empty(flag_key)) {
        return NULL;
    }
    for (i = 0u; i < store->flag_count; i++) {
        if (store->flags[i].used && strcmp(store->flags[i].key, flag_key) == 0) {
            return &store->flags[i];
        }
    }
    return NULL;
}

static inline isurus_ff_err_t isurus_ff_add_flag(isurus_ff_store_t *store,
                                                 const char *flag_key,
                                                 const char *salt,
                                                 bool default_enabled,
                                                 const char *default_variant) {
    isurus_ff_flag_t *flag;
    if (store == NULL || isurus_ff_str_empty(flag_key)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    if (isurus_ff_find_flag(store, flag_key) != NULL) {
        return ISURUS_FF_ERR_DUPLICATE;
    }
    if (store->flag_count >= ISURUS_FF_MAX_FLAGS) {
        return ISURUS_FF_ERR_FULL;
    }
    flag = &store->flags[store->flag_count++];
    memset(flag, 0, sizeof(*flag));
    flag->used = true;
    isurus_ff_str_copy(flag->key, sizeof(flag->key), flag_key);
    isurus_ff_str_copy(flag->salt, sizeof(flag->salt),
                       (salt != NULL) ? salt : "default");
    flag->default_enabled = default_enabled;
    isurus_ff_str_copy(flag->default_variant, sizeof(flag->default_variant),
                       default_variant);
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_set_kill_switch(isurus_ff_store_t *store,
                                                        const char *flag_key,
                                                        bool active) {
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    flag->kill_switch = active;
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_set_rollout(isurus_ff_store_t *store,
                                                    const char *flag_key,
                                                    uint32_t rollout_bps,
                                                    const char *rollout_variant) {
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    if (rollout_bps > ISURUS_FF_BPS_SCALE) {
        return ISURUS_FF_ERR_BAD_VALUE;
    }
    flag->rollout_bps = rollout_bps;
    isurus_ff_str_copy(flag->rollout_variant, sizeof(flag->rollout_variant),
                       rollout_variant);
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_add_allow_subject(isurus_ff_store_t *store,
                                                          const char *flag_key,
                                                          const char *subject_key) {
    size_t i;
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    if (isurus_ff_str_empty(subject_key)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    for (i = 0u; i < flag->allow_count; i++) {
        if (strcmp(flag->allow_list[i], subject_key) == 0) {
            return ISURUS_FF_OK;
        }
    }
    if (flag->allow_count >= ISURUS_FF_MAX_LIST) {
        return ISURUS_FF_ERR_FULL;
    }
    isurus_ff_str_copy(flag->allow_list[flag->allow_count++],
                       ISURUS_FF_MAX_ID, subject_key);
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_set_allow_variant(isurus_ff_store_t *store,
                                                          const char *flag_key,
                                                          const char *allow_variant) {
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    isurus_ff_str_copy(flag->allow_variant, sizeof(flag->allow_variant),
                       allow_variant);
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_add_deny_subject(isurus_ff_store_t *store,
                                                         const char *flag_key,
                                                         const char *subject_key) {
    size_t i;
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    if (isurus_ff_str_empty(subject_key)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    for (i = 0u; i < flag->deny_count; i++) {
        if (strcmp(flag->deny_list[i], subject_key) == 0) {
            return ISURUS_FF_OK;
        }
    }
    if (flag->deny_count >= ISURUS_FF_MAX_LIST) {
        return ISURUS_FF_ERR_FULL;
    }
    isurus_ff_str_copy(flag->deny_list[flag->deny_count++],
                       ISURUS_FF_MAX_ID, subject_key);
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_add_variant(isurus_ff_store_t *store,
                                                    const char *flag_key,
                                                    const char *variant_key,
                                                    uint32_t weight_bps,
                                                    bool enabled_value,
                                                    const char *payload) {
    size_t i;
    uint32_t total = 0u;
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    isurus_ff_variant_t *v;

    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    if (isurus_ff_str_empty(variant_key)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    if (weight_bps > ISURUS_FF_BPS_SCALE) {
        return ISURUS_FF_ERR_WEIGHT_OVERFLOW;
    }
    for (i = 0u; i < flag->variant_count; i++) {
        if (strcmp(flag->variants[i].key, variant_key) == 0) {
            return ISURUS_FF_ERR_DUPLICATE;
        }
        total += flag->variants[i].weight_bps;
    }
    if (total + weight_bps > ISURUS_FF_BPS_SCALE) {
        return ISURUS_FF_ERR_WEIGHT_OVERFLOW;
    }
    if (flag->variant_count >= ISURUS_FF_MAX_VARIANTS) {
        return ISURUS_FF_ERR_FULL;
    }
    v = &flag->variants[flag->variant_count++];
    memset(v, 0, sizeof(*v));
    isurus_ff_str_copy(v->key, sizeof(v->key), variant_key);
    v->weight_bps = weight_bps;
    v->enabled_value = enabled_value;
    isurus_ff_str_copy(v->payload, sizeof(v->payload), payload);
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_add_rule(isurus_ff_store_t *store,
                                                 const char *flag_key,
                                                 const char *rule_id,
                                                 bool enabled_value,
                                                 const char *variant_key,
                                                 size_t *out_rule_idx) {
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    isurus_ff_rule_t *rule;
    size_t idx;

    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    if (isurus_ff_str_empty(rule_id)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    if (flag->rule_count >= ISURUS_FF_MAX_RULES) {
        return ISURUS_FF_ERR_FULL;
    }
    idx = flag->rule_count++;
    rule = &flag->rules[idx];
    memset(rule, 0, sizeof(*rule));
    isurus_ff_str_copy(rule->rule_id, sizeof(rule->rule_id), rule_id);
    rule->enabled_value = enabled_value;
    isurus_ff_str_copy(rule->variant_key, sizeof(rule->variant_key), variant_key);
    rule->active = true;
    if (out_rule_idx != NULL) {
        *out_rule_idx = idx;
    }
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_rule_add_pred(isurus_ff_store_t *store,
                                                      const char *flag_key,
                                                      size_t rule_idx,
                                                      const char *attr_key,
                                                      isurus_ff_op_t op,
                                                      const char *expected) {
    isurus_ff_flag_t *flag = isurus_ff_find_flag_mut(store, flag_key);
    isurus_ff_rule_t *rule;
    isurus_ff_pred_t *pred;
    uint32_t threshold = 0u;

    if (flag == NULL) {
        return ISURUS_FF_ERR_NOT_FOUND;
    }
    if (rule_idx >= flag->rule_count) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }
    if (op == ISURUS_FF_OP_PERCENTAGE) {
        if (!isurus_ff_parse_u32(expected, &threshold) ||
            threshold > ISURUS_FF_BPS_SCALE) {
            return ISURUS_FF_ERR_BAD_VALUE;
        }
    } else if (isurus_ff_str_empty(attr_key)) {
        return ISURUS_FF_ERR_INVALID_ARG;
    }

    rule = &flag->rules[rule_idx];
    if (rule->pred_count >= ISURUS_FF_MAX_PREDS) {
        return ISURUS_FF_ERR_FULL;
    }
    pred = &rule->preds[rule->pred_count++];
    memset(pred, 0, sizeof(*pred));
    pred->op = op;
    isurus_ff_str_copy(pred->attr_key, sizeof(pred->attr_key), attr_key);
    isurus_ff_str_copy(pred->expected, sizeof(pred->expected), expected);
    pred->threshold_bps = threshold;
    return ISURUS_FF_OK;
}

static inline isurus_ff_err_t isurus_ff_rule_add_percentage_pred(
    isurus_ff_store_t *store,
    const char *flag_key,
    size_t rule_idx,
    uint32_t threshold_bps) {
    char buf[16];
    if (threshold_bps > ISURUS_FF_BPS_SCALE) {
        return ISURUS_FF_ERR_BAD_VALUE;
    }
    snprintf(buf, sizeof(buf), "%u", (unsigned)threshold_bps);
    return isurus_ff_rule_add_pred(store, flag_key, rule_idx,
                                   "", ISURUS_FF_OP_PERCENTAGE, buf);
}

/* ------------------------------------------------------------------------- */
/* Rule & flag evaluation                                                    */
/* ------------------------------------------------------------------------- */

static inline bool isurus_ff_eval_pred(const isurus_ff_pred_t *pred,
                                       const isurus_ff_context_t *ctx,
                                       uint32_t bucket_bps) {
    const char *actual;
    size_t prefix_len;
    int cmp = 0;

    if (pred == NULL) {
        return false;
    }
    if (pred->op == ISURUS_FF_OP_PERCENTAGE) {
        return (bucket_bps < pred->threshold_bps);
    }

    actual = isurus_ff_context_get_attr(ctx, pred->attr_key);
    if (actual == NULL) {
        return false;
    }

    switch (pred->op) {
        case ISURUS_FF_OP_EQ:
            return (strcmp(actual, pred->expected) == 0);
        case ISURUS_FF_OP_NEQ:
            return (strcmp(actual, pred->expected) != 0);
        case ISURUS_FF_OP_IN_CSV:
            return isurus_ff_csv_contains(pred->expected, actual);
        case ISURUS_FF_OP_PREFIX:
            prefix_len = strlen(pred->expected);
            return (strncmp(actual, pred->expected, prefix_len) == 0);
        case ISURUS_FF_OP_SEMVER_GTE:
            if (!isurus_ff_semver_compare(actual, pred->expected, &cmp)) {
                return false;
            }
            return (cmp >= 0);
        case ISURUS_FF_OP_SEMVER_LT:
            if (!isurus_ff_semver_compare(actual, pred->expected, &cmp)) {
                return false;
            }
            return (cmp < 0);
        default:
            return false;
    }
}

static inline bool isurus_ff_list_contains(const char list[ISURUS_FF_MAX_LIST][ISURUS_FF_MAX_ID],
                                           size_t count,
                                           const char *subject_key) {
    size_t i;
    if (isurus_ff_str_empty(subject_key)) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        if (strcmp(list[i], subject_key) == 0) {
            return true;
        }
    }
    return false;
}

static inline isurus_ff_eval_t isurus_ff_evaluate(const isurus_ff_store_t *store,
                                                  const char *flag_key,
                                                  const isurus_ff_context_t *ctx) {
    isurus_ff_eval_t res;
    const isurus_ff_flag_t *flag;
    const char *subject_key = (ctx != NULL) ? ctx->subject_key : "";
    size_t i;
    size_t j;
    uint32_t cum;

    memset(&res, 0, sizeof(res));
    isurus_ff_str_copy(res.flag_key, sizeof(res.flag_key), flag_key);
    res.reason = ISURUS_FF_REASON_FLAG_NOT_FOUND;

    flag = isurus_ff_find_flag(store, flag_key);
    if (flag == NULL) {
        return res;
    }

    res.bucket_bps = isurus_ff_bucket_bps(flag->key, flag->salt, subject_key);

    /* 1. Kill-switch override takes highest precedence. */
    if (flag->kill_switch) {
        res.enabled = false;
        res.reason = ISURUS_FF_REASON_KILL_SWITCH;
        isurus_ff_str_copy(res.variant, sizeof(res.variant), flag->default_variant);
        isurus_ff_str_copy(res.payload, sizeof(res.payload), flag->default_payload);
        return res;
    }

    /* 2. Explicit deny list overrides allow list and rules. */
    if (isurus_ff_list_contains(flag->deny_list, flag->deny_count, subject_key)) {
        res.enabled = false;
        res.reason = ISURUS_FF_REASON_TARGET_MATCH;
        isurus_ff_str_copy(res.variant, sizeof(res.variant), flag->default_variant);
        isurus_ff_str_copy(res.payload, sizeof(res.payload), flag->default_payload);
        isurus_ff_str_copy(res.matched_rule_id, sizeof(res.matched_rule_id), "deny_list");
        return res;
    }

    /* 3. Explicit allow list. */
    if (isurus_ff_list_contains(flag->allow_list, flag->allow_count, subject_key)) {
        res.enabled = true;
        res.reason = ISURUS_FF_REASON_TARGET_MATCH;
        isurus_ff_str_copy(res.variant, sizeof(res.variant),
                           !isurus_ff_str_empty(flag->allow_variant)
                               ? flag->allow_variant
                               : flag->default_variant);
        isurus_ff_str_copy(res.matched_rule_id, sizeof(res.matched_rule_id), "allow_list");
        return res;
    }

    /* 4. Targeting rules evaluated in registration order. */
    for (i = 0u; i < flag->rule_count; i++) {
        const isurus_ff_rule_t *rule = &flag->rules[i];
        bool all_match = true;
        bool has_attr_pred = false;
        bool has_pct_pred = false;

        if (!rule->active || rule->pred_count == 0u) {
            continue;
        }
        for (j = 0u; j < rule->pred_count; j++) {
            if (rule->preds[j].op == ISURUS_FF_OP_PERCENTAGE) {
                has_pct_pred = true;
            } else {
                has_attr_pred = true;
            }
            if (!isurus_ff_eval_pred(&rule->preds[j], ctx, res.bucket_bps)) {
                all_match = false;
                break;
            }
        }
        if (all_match) {
            res.enabled = rule->enabled_value;
            res.reason = (has_pct_pred && !has_attr_pred)
                             ? ISURUS_FF_REASON_ROLLOUT
                             : ISURUS_FF_REASON_TARGET_MATCH;
            isurus_ff_str_copy(res.variant, sizeof(res.variant),
                               !isurus_ff_str_empty(rule->variant_key)
                                   ? rule->variant_key
                                   : flag->default_variant);
            isurus_ff_str_copy(res.matched_rule_id, sizeof(res.matched_rule_id),
                               rule->rule_id);
            return res;
        }
    }

    /* 5. Multi-variant weighted experiment (A/B/C traffic splits). */
    if (flag->variant_count > 0u) {
        cum = 0u;
        for (i = 0u; i < flag->variant_count; i++) {
            cum += flag->variants[i].weight_bps;
            if (res.bucket_bps < cum) {
                res.enabled = flag->variants[i].enabled_value;
                res.reason = ISURUS_FF_REASON_ROLLOUT;
                isurus_ff_str_copy(res.variant, sizeof(res.variant),
                                   flag->variants[i].key);
                isurus_ff_str_copy(res.payload, sizeof(res.payload),
                                   flag->variants[i].payload);
                return res;
            }
        }
    }

    /* 6. Flag-level percentage rollout. */
    if (flag->rollout_bps > 0u && res.bucket_bps < flag->rollout_bps) {
        res.enabled = true;
        res.reason = ISURUS_FF_REASON_ROLLOUT;
        isurus_ff_str_copy(res.variant, sizeof(res.variant),
                           !isurus_ff_str_empty(flag->rollout_variant)
                               ? flag->rollout_variant
                               : flag->default_variant);
        return res;
    }

    /* 7. Default fallback. */
    res.enabled = flag->default_enabled;
    res.reason = ISURUS_FF_REASON_DEFAULT;
    isurus_ff_str_copy(res.variant, sizeof(res.variant), flag->default_variant);
    isurus_ff_str_copy(res.payload, sizeof(res.payload), flag->default_payload);
    return res;
}

static inline bool isurus_ff_eval_bool(const isurus_ff_store_t *store,
                                       const char *flag_key,
                                       const isurus_ff_context_t *ctx) {
    return isurus_ff_evaluate(store, flag_key, ctx).enabled;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_FEATURE_FLAGS_H */
