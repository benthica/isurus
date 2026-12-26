#ifndef ISURUS_LEDGER_H
#define ISURUS_LEDGER_H

/*
 * isurus_ledger.h — Self-contained, strict ISO C99 Fixed-Point Money Arithmetic
 * & Immutable Double-Entry Accounting Ledger Engine (zero external deps, no -lm).
 *
 * Part of benthica/isurus Wave 7 #68.
 * Co-includable with runtime/isurus_rt.h.
 *
 * Components:
 *   1. Fixed-Point Money (isurus_money_t)
 *      - int64_t minor units + 3-char ISO 4217 uppercase currency + scale (0..18)
 *      - Overflow-checked add, sub, neg
 *      - Overflow-checked mul_bps with exact 128-bit magnitude arithmetic and
 *        banker's rounding (ROUND_HALF_EVEN) — no __int128 or floating point
 *      - Strict currency & scale mismatch rejection
 *      - Exact decimal formatting & parsing (e.g. 12345, scale 2 <-> "123.45")
 *
 *   2. Immutable Double-Entry Ledger (isurus_ledger_t)
 *      - Account types: ASSET, LIABILITY, EQUITY, REVENUE, EXPENSE
 *      - Multi-leg append-only journal entry posting enforcing
 *        SUM(debits) == SUM(credits) independently per currency
 *      - Idempotency key deduplication (prevents duplicate postings)
 *      - Optional no-overdraft guard on ASSET accounts (atomic rejection)
 *      - Real-time account balance queries (normal-balance sign convention)
 *      - Global trial-balance invariant verifier:
 *        SUM(Assets) + SUM(Expenses) == SUM(Liabilities) + SUM(Equity) + SUM(Revenue)
 *        (replays immutable journal entries to verify cached balances too)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants ─────────────────────────────────────────────────────────────── */

#define ISURUS_LEDGER_MAX_SCALE      18U
#define ISURUS_LEDGER_MAX_ID_LEN     64U
#define ISURUS_LEDGER_MAX_NAME_LEN   64U
#define ISURUS_LEDGER_MAX_MEMO_LEN   128U
#define ISURUS_LEDGER_MAX_IDEM_LEN   96U
#define ISURUS_LEDGER_MAX_ENTRY_LEGS 64U

/* ── Error Codes ───────────────────────────────────────────────────────────── */

typedef enum {
    ISURUS_LEDGER_OK                    =   0,
    ISURUS_LEDGER_ERR_INVALID_ARG       =  -1,
    ISURUS_LEDGER_ERR_OVERFLOW          =  -2,
    ISURUS_LEDGER_ERR_CURRENCY_MISMATCH =  -3,
    ISURUS_LEDGER_ERR_SCALE_MISMATCH    =  -4,
    ISURUS_LEDGER_ERR_PARSE             =  -5,
    ISURUS_LEDGER_ERR_BUF_TOO_SMALL     =  -6,
    ISURUS_LEDGER_ERR_ACCOUNT_EXISTS    =  -7,
    ISURUS_LEDGER_ERR_ACCOUNT_NOT_FOUND =  -8,
    ISURUS_LEDGER_ERR_UNBALANCED        =  -9,
    ISURUS_LEDGER_ERR_DUPLICATE_KEY     = -10,
    ISURUS_LEDGER_ERR_OVERDRAFT         = -11,
    ISURUS_LEDGER_ERR_EMPTY_ENTRY       = -12,
    ISURUS_LEDGER_ERR_INVALID_AMOUNT    = -13,
    ISURUS_LEDGER_ERR_TRIAL_BALANCE     = -14,
    ISURUS_LEDGER_ERR_OUT_OF_MEMORY     = -15,
    ISURUS_LEDGER_ERR_CAPACITY          = -16
} isurus_ledger_err_t;

static inline const char *isurus_ledger_err_str(isurus_ledger_err_t err) {
    switch (err) {
        case ISURUS_LEDGER_OK:                    return "OK";
        case ISURUS_LEDGER_ERR_INVALID_ARG:       return "INVALID_ARG";
        case ISURUS_LEDGER_ERR_OVERFLOW:          return "OVERFLOW";
        case ISURUS_LEDGER_ERR_CURRENCY_MISMATCH: return "CURRENCY_MISMATCH";
        case ISURUS_LEDGER_ERR_SCALE_MISMATCH:    return "SCALE_MISMATCH";
        case ISURUS_LEDGER_ERR_PARSE:             return "PARSE_ERROR";
        case ISURUS_LEDGER_ERR_BUF_TOO_SMALL:     return "BUFFER_TOO_SMALL";
        case ISURUS_LEDGER_ERR_ACCOUNT_EXISTS:    return "ACCOUNT_EXISTS";
        case ISURUS_LEDGER_ERR_ACCOUNT_NOT_FOUND: return "ACCOUNT_NOT_FOUND";
        case ISURUS_LEDGER_ERR_UNBALANCED:        return "UNBALANCED_ENTRY";
        case ISURUS_LEDGER_ERR_DUPLICATE_KEY:     return "DUPLICATE_IDEMPOTENCY_KEY";
        case ISURUS_LEDGER_ERR_OVERDRAFT:         return "OVERDRAFT_DENIED";
        case ISURUS_LEDGER_ERR_EMPTY_ENTRY:       return "EMPTY_ENTRY";
        case ISURUS_LEDGER_ERR_INVALID_AMOUNT:    return "INVALID_AMOUNT";
        case ISURUS_LEDGER_ERR_TRIAL_BALANCE:     return "TRIAL_BALANCE_MISMATCH";
        case ISURUS_LEDGER_ERR_OUT_OF_MEMORY:     return "OUT_OF_MEMORY";
        case ISURUS_LEDGER_ERR_CAPACITY:          return "CAPACITY_EXCEEDED";
        default:                                  return "UNKNOWN_ERROR";
    }
}

/* ── Internal Helpers ──────────────────────────────────────────────────────── */

static inline bool isurus_ledger_valid_currency(const char *currency) {
    if (!currency) {
        return false;
    }
    return (currency[0] >= 'A' && currency[0] <= 'Z') &&
           (currency[1] >= 'A' && currency[1] <= 'Z') &&
           (currency[2] >= 'A' && currency[2] <= 'Z') &&
           currency[3] == '\0';
}

static inline bool isurus_ledger_currency_eq(const char a[4], const char b[4]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == '\0' && b[3] == '\0';
}

static inline void isurus_ledger_copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t len;
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static inline uint64_t isurus_ledger_abs_u64(int64_t v) {
    if (v >= 0) {
        return (uint64_t)v;
    }
    /* Avoid UB on INT64_MIN negation by performing unsigned negation. */
    return 0ULL - (uint64_t)v;
}

static inline bool isurus_ledger_checked_add_i64(int64_t a, int64_t b, int64_t *out) {
    if (b > 0 && a > INT64_MAX - b) {
        return false;
    }
    if (b < 0 && a < INT64_MIN - b) {
        return false;
    }
    *out = a + b;
    return true;
}

static inline bool isurus_ledger_checked_sub_i64(int64_t a, int64_t b, int64_t *out) {
    if (b < 0 && a > INT64_MAX + b) {
        return false;
    }
    if (b > 0 && a < INT64_MIN + b) {
        return false;
    }
    *out = a - b;
    return true;
}

static inline bool isurus_ledger_checked_neg_i64(int64_t a, int64_t *out) {
    if (a == INT64_MIN) {
        return false;
    }
    *out = -a;
    return true;
}

/* Portable 64x64 -> 128-bit unsigned multiply using 32-bit partial products. */
typedef struct {
    uint64_t hi;
    uint64_t lo;
} isurus_ledger_u128_t;

static inline isurus_ledger_u128_t isurus_ledger_mul_u64_u128(uint64_t a, uint64_t b) {
    uint64_t a_lo = a & 0xFFFFFFFFULL;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFFULL;
    uint64_t b_hi = b >> 32;

    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;

    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    isurus_ledger_u128_t res;
    res.lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    res.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return res;
}

/* Divide 128-bit unsigned integer by a small uint32_t divisor (den > 0). */
static inline isurus_ledger_u128_t isurus_ledger_div_u128_u32(
    isurus_ledger_u128_t n,
    uint32_t den,
    uint32_t *out_rem
) {
    /* Process in four 32-bit limbs from most-significant to least-significant. */
    uint32_t limbs[4];
    uint32_t q_limbs[4];
    uint64_t rem = 0;
    size_t i;
    isurus_ledger_u128_t q;

    limbs[0] = (uint32_t)(n.hi >> 32);
    limbs[1] = (uint32_t)(n.hi & 0xFFFFFFFFULL);
    limbs[2] = (uint32_t)(n.lo >> 32);
    limbs[3] = (uint32_t)(n.lo & 0xFFFFFFFFULL);

    for (i = 0; i < 4; i++) {
        uint64_t cur = (rem << 32) | (uint64_t)limbs[i];
        q_limbs[i] = (uint32_t)(cur / (uint64_t)den);
        rem = cur % (uint64_t)den;
    }

    q.hi = ((uint64_t)q_limbs[0] << 32) | (uint64_t)q_limbs[1];
    q.lo = ((uint64_t)q_limbs[2] << 32) | (uint64_t)q_limbs[3];
    if (out_rem) {
        *out_rem = (uint32_t)rem;
    }
    return q;
}

static inline bool isurus_ledger_pow10_u64(uint8_t exp, uint64_t *out) {
    uint64_t v = 1;
    uint8_t i;
    if (exp > ISURUS_LEDGER_MAX_SCALE) {
        return false;
    }
    for (i = 0; i < exp; i++) {
        if (v > UINT64_MAX / 10ULL) {
            return false;
        }
        v *= 10ULL;
    }
    *out = v;
    return true;
}

/* ── 1. Fixed-Point Money Arithmetic ───────────────────────────────────────── */

typedef struct {
    int64_t amount_minor;
    char currency[4];
    uint8_t scale;
} isurus_money_t;

static inline isurus_ledger_err_t isurus_ledger_money_make(
    int64_t amount_minor,
    const char *currency,
    uint8_t scale,
    isurus_money_t *out
) {
    if (!out || !isurus_ledger_valid_currency(currency) || scale > ISURUS_LEDGER_MAX_SCALE) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    out->amount_minor = amount_minor;
    out->currency[0] = currency[0];
    out->currency[1] = currency[1];
    out->currency[2] = currency[2];
    out->currency[3] = '\0';
    out->scale = scale;
    return ISURUS_LEDGER_OK;
}

static inline isurus_ledger_err_t isurus_ledger_money_check_compat(
    const isurus_money_t *a,
    const isurus_money_t *b
) {
    if (!a || !b || !isurus_ledger_valid_currency(a->currency) ||
        !isurus_ledger_valid_currency(b->currency)) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    if (!isurus_ledger_currency_eq(a->currency, b->currency)) {
        return ISURUS_LEDGER_ERR_CURRENCY_MISMATCH;
    }
    if (a->scale != b->scale) {
        return ISURUS_LEDGER_ERR_SCALE_MISMATCH;
    }
    return ISURUS_LEDGER_OK;
}

static inline isurus_ledger_err_t isurus_ledger_money_add(
    isurus_money_t a,
    isurus_money_t b,
    isurus_money_t *out
) {
    isurus_ledger_err_t rc;
    int64_t sum = 0;
    if (!out) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    rc = isurus_ledger_money_check_compat(&a, &b);
    if (rc != ISURUS_LEDGER_OK) {
        return rc;
    }
    if (!isurus_ledger_checked_add_i64(a.amount_minor, b.amount_minor, &sum)) {
        return ISURUS_LEDGER_ERR_OVERFLOW;
    }
    return isurus_ledger_money_make(sum, a.currency, a.scale, out);
}

static inline isurus_ledger_err_t isurus_ledger_money_sub(
    isurus_money_t a,
    isurus_money_t b,
    isurus_money_t *out
) {
    isurus_ledger_err_t rc;
    int64_t diff = 0;
    if (!out) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    rc = isurus_ledger_money_check_compat(&a, &b);
    if (rc != ISURUS_LEDGER_OK) {
        return rc;
    }
    if (!isurus_ledger_checked_sub_i64(a.amount_minor, b.amount_minor, &diff)) {
        return ISURUS_LEDGER_ERR_OVERFLOW;
    }
    return isurus_ledger_money_make(diff, a.currency, a.scale, out);
}

static inline isurus_ledger_err_t isurus_ledger_money_neg(
    isurus_money_t a,
    isurus_money_t *out
) {
    int64_t neg = 0;
    if (!out || !isurus_ledger_valid_currency(a.currency) || a.scale > ISURUS_LEDGER_MAX_SCALE) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    if (!isurus_ledger_checked_neg_i64(a.amount_minor, &neg)) {
        return ISURUS_LEDGER_ERR_OVERFLOW;
    }
    return isurus_ledger_money_make(neg, a.currency, a.scale, out);
}

/*
 * Multiply minor-unit money by basis points (1 bps = 1/10000 = 0.01%) using
 * exact 128-bit magnitude arithmetic and banker's rounding (ROUND_HALF_EVEN).
 */
static inline isurus_ledger_err_t isurus_ledger_money_mul_bps(
    isurus_money_t a,
    int64_t bps,
    isurus_money_t *out
) {
    bool negative;
    uint64_t mag_a;
    uint64_t mag_b;
    isurus_ledger_u128_t prod;
    isurus_ledger_u128_t quot;
    uint32_t rem = 0;
    int64_t signed_res;

    if (!out || !isurus_ledger_valid_currency(a.currency) || a.scale > ISURUS_LEDGER_MAX_SCALE) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }

    negative = ((a.amount_minor < 0) != (bps < 0)) && (a.amount_minor != 0) && (bps != 0);
    mag_a = isurus_ledger_abs_u64(a.amount_minor);
    mag_b = isurus_ledger_abs_u64(bps);

    prod = isurus_ledger_mul_u64_u128(mag_a, mag_b);
    quot = isurus_ledger_div_u128_u32(prod, 10000U, &rem);

    /* Banker's rounding (HALF_EVEN): tie at rem == 5000 rounds to even quotient. */
    if (rem > 5000U || (rem == 5000U && (quot.lo & 1ULL) != 0ULL)) {
        quot.lo += 1ULL;
        if (quot.lo == 0ULL) {
            quot.hi += 1ULL;
        }
    }

    if (quot.hi != 0ULL) {
        return ISURUS_LEDGER_ERR_OVERFLOW;
    }

    if (!negative) {
        if (quot.lo > (uint64_t)INT64_MAX) {
            return ISURUS_LEDGER_ERR_OVERFLOW;
        }
        signed_res = (int64_t)quot.lo;
    } else {
        uint64_t max_neg_mag = ((uint64_t)INT64_MAX) + 1ULL;
        if (quot.lo > max_neg_mag) {
            return ISURUS_LEDGER_ERR_OVERFLOW;
        }
        if (quot.lo == max_neg_mag) {
            signed_res = INT64_MIN;
        } else {
            signed_res = -(int64_t)quot.lo;
        }
    }

    return isurus_ledger_money_make(signed_res, a.currency, a.scale, out);
}

/*
 * Format money as exact decimal string (e.g. 12345, scale 2 -> "123.45").
 * Writes NUL-terminated output to buf. If out_len != NULL, stores strlen(buf).
 */
static inline isurus_ledger_err_t isurus_ledger_money_format(
    const isurus_money_t *m,
    char *buf,
    size_t buf_cap,
    size_t *out_len
) {
    uint64_t mag;
    char digits[24];
    size_t ndigits = 0;
    size_t pos = 0;
    size_t total_len;
    size_t int_digits;
    size_t leading_zeros;
    size_t i;
    bool neg;

    if (!m || !buf || buf_cap == 0 ||
        !isurus_ledger_valid_currency(m->currency) ||
        m->scale > ISURUS_LEDGER_MAX_SCALE) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }

    neg = (m->amount_minor < 0);
    mag = isurus_ledger_abs_u64(m->amount_minor);

    if (mag == 0ULL) {
        digits[ndigits++] = '0';
    } else {
        while (mag > 0ULL) {
            digits[ndigits++] = (char)('0' + (mag % 10ULL));
            mag /= 10ULL;
        }
    }

    if (m->scale == 0U) {
        total_len = (neg ? 1U : 0U) + ndigits;
        if (total_len + 1U > buf_cap) {
            return ISURUS_LEDGER_ERR_BUF_TOO_SMALL;
        }
        if (neg) {
            buf[pos++] = '-';
        }
        for (i = 0; i < ndigits; i++) {
            buf[pos++] = digits[ndigits - 1U - i];
        }
        buf[pos] = '\0';
        if (out_len) {
            *out_len = pos;
        }
        return ISURUS_LEDGER_OK;
    }

    if (ndigits > (size_t)m->scale) {
        int_digits = ndigits - (size_t)m->scale;
        leading_zeros = 0;
    } else {
        int_digits = 1;
        leading_zeros = (size_t)m->scale - ndigits;
    }

    total_len = (neg ? 1U : 0U) + int_digits + 1U + (size_t)m->scale;
    if (total_len + 1U > buf_cap) {
        return ISURUS_LEDGER_ERR_BUF_TOO_SMALL;
    }

    if (neg) {
        buf[pos++] = '-';
    }

    if (ndigits > (size_t)m->scale) {
        for (i = 0; i < int_digits; i++) {
            buf[pos++] = digits[ndigits - 1U - i];
        }
        buf[pos++] = '.';
        for (i = 0; i < (size_t)m->scale; i++) {
            buf[pos++] = digits[(size_t)m->scale - 1U - i];
        }
    } else {
        buf[pos++] = '0';
        buf[pos++] = '.';
        for (i = 0; i < leading_zeros; i++) {
            buf[pos++] = '0';
        }
        for (i = 0; i < ndigits; i++) {
            buf[pos++] = digits[ndigits - 1U - i];
        }
    }

    buf[pos] = '\0';
    if (out_len) {
        *out_len = pos;
    }
    return ISURUS_LEDGER_OK;
}

/*
 * Parse exact decimal string into minor units for the given currency & scale.
 * Rejects invalid characters, excess fractional digits, and int64_t overflow.
 */
static inline isurus_ledger_err_t isurus_ledger_money_parse(
    const char *s,
    const char *currency,
    uint8_t scale,
    isurus_money_t *out
) {
    bool neg = false;
    bool seen_dot = false;
    bool seen_digit = false;
    uint8_t frac_digits = 0;
    uint64_t acc = 0;
    uint64_t limit;
    size_t i = 0;
    uint64_t pad_factor = 1;
    int64_t signed_val;

    if (!s || !out || !isurus_ledger_valid_currency(currency) ||
        scale > ISURUS_LEDGER_MAX_SCALE) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }

    if (s[0] == '\0') {
        return ISURUS_LEDGER_ERR_PARSE;
    }

    if (s[i] == '-') {
        neg = true;
        i++;
    } else if (s[i] == '+') {
        i++;
    }

    limit = neg ? (((uint64_t)INT64_MAX) + 1ULL) : (uint64_t)INT64_MAX;

    for (; s[i] != '\0'; i++) {
        char c = s[i];
        if (c == '.') {
            if (seen_dot) {
                return ISURUS_LEDGER_ERR_PARSE;
            }
            seen_dot = true;
            continue;
        }
        if (c < '0' || c > '9') {
            return ISURUS_LEDGER_ERR_PARSE;
        }
        seen_digit = true;
        if (seen_dot) {
            if (frac_digits >= scale) {
                return ISURUS_LEDGER_ERR_PARSE;
            }
            frac_digits++;
        }
        {
            uint64_t d = (uint64_t)(c - '0');
            if (acc > (limit - d) / 10ULL) {
                return ISURUS_LEDGER_ERR_OVERFLOW;
            }
            acc = acc * 10ULL + d;
        }
    }

    if (!seen_digit) {
        return ISURUS_LEDGER_ERR_PARSE;
    }

    if (frac_digits < scale) {
        if (!isurus_ledger_pow10_u64((uint8_t)(scale - frac_digits), &pad_factor)) {
            return ISURUS_LEDGER_ERR_OVERFLOW;
        }
        if (acc > limit / pad_factor) {
            return ISURUS_LEDGER_ERR_OVERFLOW;
        }
        acc *= pad_factor;
    }

    if (!neg) {
        signed_val = (int64_t)acc;
    } else if (acc == ((uint64_t)INT64_MAX) + 1ULL) {
        signed_val = INT64_MIN;
    } else {
        signed_val = -(int64_t)acc;
    }

    return isurus_ledger_money_make(signed_val, currency, scale, out);
}

/* ── 2. Immutable Double-Entry Accounting Ledger ───────────────────────────── */

typedef enum {
    ISURUS_LEDGER_ASSET     = 0, /* Debit-normal */
    ISURUS_LEDGER_LIABILITY = 1, /* Credit-normal */
    ISURUS_LEDGER_EQUITY    = 2, /* Credit-normal */
    ISURUS_LEDGER_REVENUE   = 3, /* Credit-normal */
    ISURUS_LEDGER_EXPENSE   = 4  /* Debit-normal */
} isurus_ledger_account_type_t;

typedef enum {
    ISURUS_LEDGER_DEBIT  = 0,
    ISURUS_LEDGER_CREDIT = 1
} isurus_ledger_side_t;

static inline const char *isurus_ledger_account_type_str(isurus_ledger_account_type_t t) {
    switch (t) {
        case ISURUS_LEDGER_ASSET:     return "ASSET";
        case ISURUS_LEDGER_LIABILITY: return "LIABILITY";
        case ISURUS_LEDGER_EQUITY:    return "EQUITY";
        case ISURUS_LEDGER_REVENUE:   return "REVENUE";
        case ISURUS_LEDGER_EXPENSE:   return "EXPENSE";
        default:                      return "UNKNOWN";
    }
}

static inline bool isurus_ledger_is_debit_normal(isurus_ledger_account_type_t t) {
    return (t == ISURUS_LEDGER_ASSET || t == ISURUS_LEDGER_EXPENSE);
}

typedef struct {
    char id[ISURUS_LEDGER_MAX_ID_LEN];
    char name[ISURUS_LEDGER_MAX_NAME_LEN];
    isurus_ledger_account_type_t type;
    char currency[4];
    uint8_t scale;
    bool allow_overdraft; /* Meaningful for ASSET accounts; ignored otherwise. */
    int64_t balance_minor;
} isurus_ledger_account_t;

typedef struct {
    const char *account_id;
    isurus_ledger_side_t side;
    isurus_money_t amount;
} isurus_ledger_leg_input_t;

typedef struct {
    size_t account_index;
    isurus_ledger_side_t side;
    isurus_money_t amount;
} isurus_ledger_leg_record_t;

typedef struct {
    uint64_t entry_id;
    char idempotency_key[ISURUS_LEDGER_MAX_IDEM_LEN];
    char memo[ISURUS_LEDGER_MAX_MEMO_LEN];
    int64_t timestamp_ms;
    size_t first_leg;
    size_t leg_count;
} isurus_ledger_entry_t;

typedef struct {
    isurus_ledger_account_t *accounts;
    size_t account_count;
    size_t account_cap;

    isurus_ledger_entry_t *entries;
    size_t entry_count;
    size_t entry_cap;

    isurus_ledger_leg_record_t *legs;
    size_t leg_count;
    size_t leg_cap;

    uint64_t next_entry_id;
} isurus_ledger_t;

typedef struct {
    char currency[4];
    uint8_t scale;
    int64_t assets;
    int64_t liabilities;
    int64_t equity;
    int64_t revenue;
    int64_t expenses;
    bool balanced;
} isurus_ledger_trial_balance_t;

static inline void isurus_ledger_init(isurus_ledger_t *ledger) {
    if (!ledger) {
        return;
    }
    memset(ledger, 0, sizeof(*ledger));
    ledger->next_entry_id = 1ULL;
}

static inline void isurus_ledger_free(isurus_ledger_t *ledger) {
    if (!ledger) {
        return;
    }
    free(ledger->accounts);
    free(ledger->entries);
    free(ledger->legs);
    memset(ledger, 0, sizeof(*ledger));
}

static inline bool isurus_ledger_find_account_index(
    const isurus_ledger_t *ledger,
    const char *account_id,
    size_t *out_idx
) {
    size_t i;
    if (!ledger || !account_id || account_id[0] == '\0') {
        return false;
    }
    for (i = 0; i < ledger->account_count; i++) {
        if (strcmp(ledger->accounts[i].id, account_id) == 0) {
            if (out_idx) {
                *out_idx = i;
            }
            return true;
        }
    }
    return false;
}

static inline bool isurus_ledger_ensure_accounts(isurus_ledger_t *ledger, size_t need) {
    size_t new_cap;
    isurus_ledger_account_t *p;
    if (ledger->account_count + need <= ledger->account_cap) {
        return true;
    }
    new_cap = ledger->account_cap == 0 ? 16U : ledger->account_cap * 2U;
    while (new_cap < ledger->account_count + need) {
        new_cap *= 2U;
    }
    p = (isurus_ledger_account_t *)realloc(
        ledger->accounts, new_cap * sizeof(isurus_ledger_account_t)
    );
    if (!p) {
        return false;
    }
    ledger->accounts = p;
    ledger->account_cap = new_cap;
    return true;
}

static inline bool isurus_ledger_ensure_entries(isurus_ledger_t *ledger, size_t need) {
    size_t new_cap;
    isurus_ledger_entry_t *p;
    if (ledger->entry_count + need <= ledger->entry_cap) {
        return true;
    }
    new_cap = ledger->entry_cap == 0 ? 32U : ledger->entry_cap * 2U;
    while (new_cap < ledger->entry_count + need) {
        new_cap *= 2U;
    }
    p = (isurus_ledger_entry_t *)realloc(
        ledger->entries, new_cap * sizeof(isurus_ledger_entry_t)
    );
    if (!p) {
        return false;
    }
    ledger->entries = p;
    ledger->entry_cap = new_cap;
    return true;
}

static inline bool isurus_ledger_ensure_legs(isurus_ledger_t *ledger, size_t need) {
    size_t new_cap;
    isurus_ledger_leg_record_t *p;
    if (ledger->leg_count + need <= ledger->leg_cap) {
        return true;
    }
    new_cap = ledger->leg_cap == 0 ? 64U : ledger->leg_cap * 2U;
    while (new_cap < ledger->leg_count + need) {
        new_cap *= 2U;
    }
    p = (isurus_ledger_leg_record_t *)realloc(
        ledger->legs, new_cap * sizeof(isurus_ledger_leg_record_t)
    );
    if (!p) {
        return false;
    }
    ledger->legs = p;
    ledger->leg_cap = new_cap;
    return true;
}

static inline isurus_ledger_err_t isurus_ledger_create_account(
    isurus_ledger_t *ledger,
    const char *account_id,
    const char *name,
    isurus_ledger_account_type_t type,
    const char *currency,
    uint8_t scale,
    bool allow_overdraft
) {
    isurus_ledger_account_t *acct;
    if (!ledger || !account_id || account_id[0] == '\0' ||
        strlen(account_id) >= ISURUS_LEDGER_MAX_ID_LEN ||
        !isurus_ledger_valid_currency(currency) ||
        scale > ISURUS_LEDGER_MAX_SCALE ||
        type < ISURUS_LEDGER_ASSET || type > ISURUS_LEDGER_EXPENSE) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    if (isurus_ledger_find_account_index(ledger, account_id, NULL)) {
        return ISURUS_LEDGER_ERR_ACCOUNT_EXISTS;
    }
    if (!isurus_ledger_ensure_accounts(ledger, 1U)) {
        return ISURUS_LEDGER_ERR_OUT_OF_MEMORY;
    }
    acct = &ledger->accounts[ledger->account_count++];
    memset(acct, 0, sizeof(*acct));
    isurus_ledger_copy_str(acct->id, sizeof(acct->id), account_id);
    isurus_ledger_copy_str(acct->name, sizeof(acct->name), name ? name : account_id);
    acct->type = type;
    acct->currency[0] = currency[0];
    acct->currency[1] = currency[1];
    acct->currency[2] = currency[2];
    acct->currency[3] = '\0';
    acct->scale = scale;
    acct->allow_overdraft = allow_overdraft;
    acct->balance_minor = 0;
    return ISURUS_LEDGER_OK;
}

static inline int64_t isurus_ledger_leg_signed_delta(
    isurus_ledger_account_type_t type,
    isurus_ledger_side_t side,
    int64_t amount_minor
) {
    bool is_debit = (side == ISURUS_LEDGER_DEBIT);
    bool debit_normal = isurus_ledger_is_debit_normal(type);
    if (is_debit == debit_normal) {
        return amount_minor;
    }
    return -amount_minor;
}

/*
 * Atomically post an immutable multi-leg journal entry.
 * Enforces:
 *   - Non-empty entry (>= 2 legs) and leg_count <= ISURUS_LEDGER_MAX_ENTRY_LEGS
 *   - Idempotency key deduplication (returns ISURUS_LEDGER_ERR_DUPLICATE_KEY
 *     and writes the existing entry_id to *out_entry_id if provided)
 *   - All accounts exist; leg amount > 0; leg currency & scale match account
 *   - Per-currency double-entry invariant: SUM(debits) == SUM(credits)
 *   - Overflow safety on all sums and updated account balances
 *   - No-overdraft guard on ASSET accounts with allow_overdraft == false
 */
static inline isurus_ledger_err_t isurus_ledger_post_entry(
    isurus_ledger_t *ledger,
    const char *idempotency_key,
    const char *memo,
    int64_t timestamp_ms,
    const isurus_ledger_leg_input_t *legs,
    size_t leg_count,
    uint64_t *out_entry_id
) {
    size_t leg_acct_idx[ISURUS_LEDGER_MAX_ENTRY_LEGS];
    struct {
        char currency[4];
        uint8_t scale;
        int64_t debit_sum;
        int64_t credit_sum;
    } ccy_totals[ISURUS_LEDGER_MAX_ENTRY_LEGS];
    size_t ccy_count = 0;

    struct {
        size_t acct_idx;
        int64_t new_balance;
    } acct_updates[ISURUS_LEDGER_MAX_ENTRY_LEGS];
    size_t upd_count = 0;

    size_t i;
    size_t j;
    isurus_ledger_entry_t *entry;
    size_t first_leg;

    if (!ledger || !legs) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    if (leg_count < 2U) {
        return ISURUS_LEDGER_ERR_EMPTY_ENTRY;
    }
    if (leg_count > ISURUS_LEDGER_MAX_ENTRY_LEGS) {
        return ISURUS_LEDGER_ERR_CAPACITY;
    }

    if (idempotency_key && idempotency_key[0] != '\0') {
        if (strlen(idempotency_key) >= ISURUS_LEDGER_MAX_IDEM_LEN) {
            return ISURUS_LEDGER_ERR_INVALID_ARG;
        }
        for (i = 0; i < ledger->entry_count; i++) {
            if (strcmp(ledger->entries[i].idempotency_key, idempotency_key) == 0) {
                if (out_entry_id) {
                    *out_entry_id = ledger->entries[i].entry_id;
                }
                return ISURUS_LEDGER_ERR_DUPLICATE_KEY;
            }
        }
    }

    /* Phase 1: validate legs, accumulate per-currency debits/credits and account updates. */
    for (i = 0; i < leg_count; i++) {
        size_t acct_idx = 0;
        const isurus_ledger_account_t *acct;
        const isurus_ledger_leg_input_t *leg = &legs[i];
        int64_t delta;
        bool found_ccy = false;
        bool found_upd = false;

        if (!leg->account_id ||
            (leg->side != ISURUS_LEDGER_DEBIT && leg->side != ISURUS_LEDGER_CREDIT)) {
            return ISURUS_LEDGER_ERR_INVALID_ARG;
        }
        if (leg->amount.amount_minor <= 0) {
            return ISURUS_LEDGER_ERR_INVALID_AMOUNT;
        }
        if (!isurus_ledger_valid_currency(leg->amount.currency) ||
            leg->amount.scale > ISURUS_LEDGER_MAX_SCALE) {
            return ISURUS_LEDGER_ERR_INVALID_ARG;
        }
        if (!isurus_ledger_find_account_index(ledger, leg->account_id, &acct_idx)) {
            return ISURUS_LEDGER_ERR_ACCOUNT_NOT_FOUND;
        }
        acct = &ledger->accounts[acct_idx];
        if (!isurus_ledger_currency_eq(acct->currency, leg->amount.currency)) {
            return ISURUS_LEDGER_ERR_CURRENCY_MISMATCH;
        }
        if (acct->scale != leg->amount.scale) {
            return ISURUS_LEDGER_ERR_SCALE_MISMATCH;
        }
        leg_acct_idx[i] = acct_idx;

        /* Accumulate per-currency debit / credit totals. */
        for (j = 0; j < ccy_count; j++) {
            if (isurus_ledger_currency_eq(ccy_totals[j].currency, leg->amount.currency)) {
                if (ccy_totals[j].scale != leg->amount.scale) {
                    return ISURUS_LEDGER_ERR_SCALE_MISMATCH;
                }
                found_ccy = true;
                break;
            }
        }
        if (!found_ccy) {
            j = ccy_count++;
            ccy_totals[j].currency[0] = leg->amount.currency[0];
            ccy_totals[j].currency[1] = leg->amount.currency[1];
            ccy_totals[j].currency[2] = leg->amount.currency[2];
            ccy_totals[j].currency[3] = '\0';
            ccy_totals[j].scale = leg->amount.scale;
            ccy_totals[j].debit_sum = 0;
            ccy_totals[j].credit_sum = 0;
        }
        if (leg->side == ISURUS_LEDGER_DEBIT) {
            if (!isurus_ledger_checked_add_i64(
                    ccy_totals[j].debit_sum, leg->amount.amount_minor, &ccy_totals[j].debit_sum)) {
                return ISURUS_LEDGER_ERR_OVERFLOW;
            }
        } else {
            if (!isurus_ledger_checked_add_i64(
                    ccy_totals[j].credit_sum, leg->amount.amount_minor, &ccy_totals[j].credit_sum)) {
                return ISURUS_LEDGER_ERR_OVERFLOW;
            }
        }

        /* Compute cumulative updated balance for this account. */
        delta = isurus_ledger_leg_signed_delta(acct->type, leg->side, leg->amount.amount_minor);
        for (j = 0; j < upd_count; j++) {
            if (acct_updates[j].acct_idx == acct_idx) {
                if (!isurus_ledger_checked_add_i64(
                        acct_updates[j].new_balance, delta, &acct_updates[j].new_balance)) {
                    return ISURUS_LEDGER_ERR_OVERFLOW;
                }
                found_upd = true;
                break;
            }
        }
        if (!found_upd) {
            int64_t next_bal = 0;
            if (!isurus_ledger_checked_add_i64(acct->balance_minor, delta, &next_bal)) {
                return ISURUS_LEDGER_ERR_OVERFLOW;
            }
            acct_updates[upd_count].acct_idx = acct_idx;
            acct_updates[upd_count].new_balance = next_bal;
            upd_count++;
        }
    }

    /* Phase 2: enforce SUM(debits) == SUM(credits) for every currency. */
    for (j = 0; j < ccy_count; j++) {
        if (ccy_totals[j].debit_sum != ccy_totals[j].credit_sum) {
            return ISURUS_LEDGER_ERR_UNBALANCED;
        }
    }

    /* Phase 3: enforce no-overdraft guard on ASSET accounts. */
    for (j = 0; j < upd_count; j++) {
        const isurus_ledger_account_t *acct = &ledger->accounts[acct_updates[j].acct_idx];
        if (acct->type == ISURUS_LEDGER_ASSET &&
            !acct->allow_overdraft &&
            acct_updates[j].new_balance < 0) {
            return ISURUS_LEDGER_ERR_OVERDRAFT;
        }
    }

    /* Phase 4: reserve space before mutating anything (atomic commit). */
    if (!isurus_ledger_ensure_entries(ledger, 1U) ||
        !isurus_ledger_ensure_legs(ledger, leg_count)) {
        return ISURUS_LEDGER_ERR_OUT_OF_MEMORY;
    }

    first_leg = ledger->leg_count;
    for (i = 0; i < leg_count; i++) {
        isurus_ledger_leg_record_t *rec = &ledger->legs[ledger->leg_count++];
        rec->account_index = leg_acct_idx[i];
        rec->side = legs[i].side;
        rec->amount = legs[i].amount;
    }

    entry = &ledger->entries[ledger->entry_count++];
    entry->entry_id = ledger->next_entry_id++;
    isurus_ledger_copy_str(
        entry->idempotency_key,
        sizeof(entry->idempotency_key),
        idempotency_key ? idempotency_key : ""
    );
    isurus_ledger_copy_str(entry->memo, sizeof(entry->memo), memo ? memo : "");
    entry->timestamp_ms = timestamp_ms;
    entry->first_leg = first_leg;
    entry->leg_count = leg_count;

    for (j = 0; j < upd_count; j++) {
        ledger->accounts[acct_updates[j].acct_idx].balance_minor = acct_updates[j].new_balance;
    }

    if (out_entry_id) {
        *out_entry_id = entry->entry_id;
    }
    return ISURUS_LEDGER_OK;
}

static inline isurus_ledger_err_t isurus_ledger_get_balance(
    const isurus_ledger_t *ledger,
    const char *account_id,
    isurus_money_t *out
) {
    size_t idx = 0;
    const isurus_ledger_account_t *acct;
    if (!ledger || !account_id || !out) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    if (!isurus_ledger_find_account_index(ledger, account_id, &idx)) {
        return ISURUS_LEDGER_ERR_ACCOUNT_NOT_FOUND;
    }
    acct = &ledger->accounts[idx];
    return isurus_ledger_money_make(acct->balance_minor, acct->currency, acct->scale, out);
}

static inline isurus_ledger_err_t isurus_ledger_trial_balance_for_currency(
    const isurus_ledger_t *ledger,
    const char *currency,
    isurus_ledger_trial_balance_t *out
) {
    size_t i;
    bool seen = false;
    int64_t lhs = 0;
    int64_t rhs = 0;
    int64_t tmp = 0;

    if (!ledger || !out || !isurus_ledger_valid_currency(currency)) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->currency[0] = currency[0];
    out->currency[1] = currency[1];
    out->currency[2] = currency[2];
    out->currency[3] = '\0';

    for (i = 0; i < ledger->account_count; i++) {
        const isurus_ledger_account_t *acct = &ledger->accounts[i];
        int64_t *bucket = NULL;
        if (!isurus_ledger_currency_eq(acct->currency, currency)) {
            continue;
        }
        if (!seen) {
            out->scale = acct->scale;
            seen = true;
        } else if (out->scale != acct->scale) {
            return ISURUS_LEDGER_ERR_SCALE_MISMATCH;
        }
        switch (acct->type) {
            case ISURUS_LEDGER_ASSET:     bucket = &out->assets;      break;
            case ISURUS_LEDGER_LIABILITY: bucket = &out->liabilities; break;
            case ISURUS_LEDGER_EQUITY:    bucket = &out->equity;      break;
            case ISURUS_LEDGER_REVENUE:   bucket = &out->revenue;     break;
            case ISURUS_LEDGER_EXPENSE:   bucket = &out->expenses;    break;
            default:                      return ISURUS_LEDGER_ERR_INVALID_ARG;
        }
        if (!isurus_ledger_checked_add_i64(*bucket, acct->balance_minor, bucket)) {
            return ISURUS_LEDGER_ERR_OVERFLOW;
        }
    }

    if (!isurus_ledger_checked_add_i64(out->assets, out->expenses, &lhs)) {
        return ISURUS_LEDGER_ERR_OVERFLOW;
    }
    if (!isurus_ledger_checked_add_i64(out->liabilities, out->equity, &tmp) ||
        !isurus_ledger_checked_add_i64(tmp, out->revenue, &rhs)) {
        return ISURUS_LEDGER_ERR_OVERFLOW;
    }

    out->balanced = (lhs == rhs);
    return out->balanced ? ISURUS_LEDGER_OK : ISURUS_LEDGER_ERR_TRIAL_BALANCE;
}

/*
 * Global trial-balance invariant verifier:
 *   1. Replays all immutable journal legs to verify cached account balances.
 *   2. Verifies SUM(Assets) + SUM(Expenses) == SUM(Liabilities) + SUM(Equity) + SUM(Revenue)
 *      independently for every currency present in the ledger.
 */
static inline isurus_ledger_err_t isurus_ledger_verify_trial_balance(
    const isurus_ledger_t *ledger
) {
    size_t i;
    size_t j;
    int64_t *replayed = NULL;

    if (!ledger) {
        return ISURUS_LEDGER_ERR_INVALID_ARG;
    }

    if (ledger->account_count > 0) {
        replayed = (int64_t *)calloc(ledger->account_count, sizeof(int64_t));
        if (!replayed) {
            return ISURUS_LEDGER_ERR_OUT_OF_MEMORY;
        }
        for (i = 0; i < ledger->leg_count; i++) {
            const isurus_ledger_leg_record_t *rec = &ledger->legs[i];
            int64_t delta;
            if (rec->account_index >= ledger->account_count) {
                free(replayed);
                return ISURUS_LEDGER_ERR_TRIAL_BALANCE;
            }
            delta = isurus_ledger_leg_signed_delta(
                ledger->accounts[rec->account_index].type,
                rec->side,
                rec->amount.amount_minor
            );
            if (!isurus_ledger_checked_add_i64(
                    replayed[rec->account_index], delta, &replayed[rec->account_index])) {
                free(replayed);
                return ISURUS_LEDGER_ERR_OVERFLOW;
            }
        }
        for (i = 0; i < ledger->account_count; i++) {
            if (replayed[i] != ledger->accounts[i].balance_minor) {
                free(replayed);
                return ISURUS_LEDGER_ERR_TRIAL_BALANCE;
            }
        }
        free(replayed);
    }

    for (i = 0; i < ledger->account_count; i++) {
        bool already_checked = false;
        isurus_ledger_trial_balance_t tb;
        isurus_ledger_err_t rc;
        for (j = 0; j < i; j++) {
            if (isurus_ledger_currency_eq(ledger->accounts[j].currency, ledger->accounts[i].currency)) {
                already_checked = true;
                break;
            }
        }
        if (already_checked) {
            continue;
        }
        rc = isurus_ledger_trial_balance_for_currency(ledger, ledger->accounts[i].currency, &tb);
        if (rc != ISURUS_LEDGER_OK) {
            return rc;
        }
    }

    return ISURUS_LEDGER_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_LEDGER_H */
