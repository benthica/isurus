/* Structured JSON Logger, W3C Trace Context Propagator & PII Redactor for Isurus.
 *
 * Strict ISO C99, header-only, zero external dependencies, zero heap allocations
 * on the logging hot path, cross-platform (POSIX pthread_mutex_t + Win32 CRITICAL_SECTION),
 * and co-includable with runtime/isurus_rt.h.
 */

#ifndef ISURUS_LOG_OTEL_H
#define ISURUS_LOG_OTEL_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#  define _DARWIN_C_SOURCE
#endif

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_LOG_OK          0
#define ISURUS_LOG_ERR_ARG    (-1)
#define ISURUS_LOG_ERR_TRACE  (-2)
#define ISURUS_LOG_ERR_TRUNC  (-3)
#define ISURUS_LOG_ERR_FULL   (-4)
#define ISURUS_LOG_ERR_EMPTY  (-5)

#define ISURUS_TRACEPARENT_LEN     55u
#define ISURUS_TRACEPARENT_BUF_LEN 56u
#define ISURUS_TRACE_ID_HEX_LEN    33u
#define ISURUS_SPAN_ID_HEX_LEN     17u
#define ISURUS_LOG_MAX_LINE        4096u
#define ISURUS_LOG_REDACTED_STR    "[REDACTED]"

typedef enum {
    ISURUS_LOG_DEBUG = 0,
    ISURUS_LOG_INFO  = 1,
    ISURUS_LOG_WARN  = 2,
    ISURUS_LOG_ERROR = 3
} isurus_log_level_t;

typedef enum {
    ISURUS_LOG_FIELD_STR  = 0,
    ISURUS_LOG_FIELD_I64  = 1,
    ISURUS_LOG_FIELD_U64  = 2,
    ISURUS_LOG_FIELD_F64  = 3,
    ISURUS_LOG_FIELD_BOOL = 4
} isurus_log_field_kind_t;

typedef struct {
    const char* key;
    isurus_log_field_kind_t kind;
    union {
        const char* str_val;
        int64_t     i64_val;
        uint64_t    u64_val;
        double      f64_val;
        int         bool_val;
    } v;
} isurus_log_field_t;

typedef struct {
    uint8_t version;
    uint8_t trace_id[16];
    uint8_t span_id[8];
    uint8_t flags;
    int     valid;
} isurus_trace_ctx_t;

typedef void (*isurus_log_sink_fn)(
    isurus_log_level_t level,
    const char* json_line,
    size_t len,
    void* user_data
);

typedef uint64_t (*isurus_log_clock_fn)(void* user_data);

typedef struct {
    char*    storage;
    size_t   slot_count;
    size_t   slot_size;
    size_t   head;
    size_t   tail;
    size_t   count;
    uint64_t dropped;
} isurus_log_ring_t;

typedef struct {
#ifdef _WIN32
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
    int                 initialized;
    isurus_log_level_t  min_level;
    isurus_log_sink_fn  sink;
    void*               sink_user_data;
    isurus_log_clock_fn clock_fn;
    void*               clock_user_data;
    isurus_log_ring_t*  ring;
} isurus_logger_t;

/* ---- Field constructors ---- */

static inline isurus_log_field_t isurus_log_str(const char* key, const char* val) {
    isurus_log_field_t f;
    f.key = key;
    f.kind = ISURUS_LOG_FIELD_STR;
    f.v.str_val = val;
    return f;
}

static inline isurus_log_field_t isurus_log_i64(const char* key, int64_t val) {
    isurus_log_field_t f;
    f.key = key;
    f.kind = ISURUS_LOG_FIELD_I64;
    f.v.i64_val = val;
    return f;
}

static inline isurus_log_field_t isurus_log_u64(const char* key, uint64_t val) {
    isurus_log_field_t f;
    f.key = key;
    f.kind = ISURUS_LOG_FIELD_U64;
    f.v.u64_val = val;
    return f;
}

static inline isurus_log_field_t isurus_log_f64(const char* key, double val) {
    isurus_log_field_t f;
    f.key = key;
    f.kind = ISURUS_LOG_FIELD_F64;
    f.v.f64_val = val;
    return f;
}

static inline isurus_log_field_t isurus_log_bool(const char* key, int val) {
    isurus_log_field_t f;
    f.key = key;
    f.kind = ISURUS_LOG_FIELD_BOOL;
    f.v.bool_val = val ? 1 : 0;
    return f;
}

/* ---- Internal mutex helpers ---- */

static inline int isurus_log_mu_init_(isurus_logger_t* logger) {
#ifdef _WIN32
    InitializeCriticalSection(&logger->mu);
    return ISURUS_LOG_OK;
#else
    return pthread_mutex_init(&logger->mu, NULL) == 0 ? ISURUS_LOG_OK : ISURUS_LOG_ERR_ARG;
#endif
}

static inline void isurus_log_mu_destroy_(isurus_logger_t* logger) {
#ifdef _WIN32
    DeleteCriticalSection(&logger->mu);
#else
    (void)pthread_mutex_destroy(&logger->mu);
#endif
}

static inline void isurus_log_lock_(isurus_logger_t* logger) {
#ifdef _WIN32
    EnterCriticalSection(&logger->mu);
#else
    (void)pthread_mutex_lock(&logger->mu);
#endif
}

static inline void isurus_log_unlock_(isurus_logger_t* logger) {
#ifdef _WIN32
    LeaveCriticalSection(&logger->mu);
#else
    (void)pthread_mutex_unlock(&logger->mu);
#endif
}

/* ---- Internal time & random helpers ---- */

static inline uint64_t isurus_log_now_ms_(void) {
#ifdef _WIN32
    FILETIME ft;
    uint64_t t;
    GetSystemTimeAsFileTime(&ft);
    t = (((uint64_t)ft.dwHighDateTime) << 32) | (uint64_t)ft.dwLowDateTime;
    /* Convert 100-ns intervals since 1601-01-01 to Unix epoch ms */
    return (t >= 116444736000000000ULL)
        ? (t - 116444736000000000ULL) / 10000ULL
        : 0ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return (uint64_t)time(NULL) * 1000ULL;
#endif
}

static inline uint64_t isurus_log_splitmix64_(uint64_t* state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline void isurus_log_random_bytes_(uint8_t* dst, size_t n) {
#ifdef _WIN32
    static CRITICAL_SECTION rng_mu;
    static LONG rng_mu_state = 0;
    static uint64_t rng_state = 0;
    uint64_t seed;
    size_t i = 0;
    while (InterlockedCompareExchange(&rng_mu_state, 1, 0) != 0) {
        if (rng_mu_state == 2) break;
    }
    if (rng_mu_state == 1) {
        InitializeCriticalSection(&rng_mu);
        InterlockedExchange(&rng_mu_state, 2);
    }
    EnterCriticalSection(&rng_mu);
    if (rng_state == 0) {
        seed = isurus_log_now_ms_() ^ (uint64_t)(uintptr_t)&dst ^ (uint64_t)GetCurrentThreadId();
        rng_state = seed ? seed : 0x243f6a8885a308d3ULL;
    }
    while (i < n) {
        uint64_t r = isurus_log_splitmix64_(&rng_state);
        size_t chunk = (n - i < 8u) ? (n - i) : 8u;
        size_t j;
        for (j = 0; j < chunk; j++) {
            dst[i + j] = (uint8_t)((r >> (j * 8u)) & 0xffu);
        }
        i += chunk;
    }
    LeaveCriticalSection(&rng_mu);
#else
    static pthread_mutex_t rng_mu = PTHREAD_MUTEX_INITIALIZER;
    static uint64_t rng_state = 0;
    FILE* fp = fopen("/dev/urandom", "rb");
    if (fp != NULL) {
        size_t got = fread(dst, 1, n, fp);
        fclose(fp);
        if (got == n) return;
    }
    (void)pthread_mutex_lock(&rng_mu);
    if (rng_state == 0) {
        uint64_t seed = isurus_log_now_ms_() ^ (uint64_t)(uintptr_t)&dst;
        rng_state = seed ? seed : 0x243f6a8885a308d3ULL;
    }
    {
        size_t i = 0;
        while (i < n) {
            uint64_t r = isurus_log_splitmix64_(&rng_state);
            size_t chunk = (n - i < 8u) ? (n - i) : 8u;
            size_t j;
            for (j = 0; j < chunk; j++) {
                dst[i + j] = (uint8_t)((r >> (j * 8u)) & 0xffu);
            }
            i += chunk;
        }
    }
    (void)pthread_mutex_unlock(&rng_mu);
#endif
}

/* ---- Internal hex & string helpers ---- */

static inline int isurus_log_hex_nibble_(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    return -1;
}

static inline int isurus_log_parse_hex_(const char* s, uint8_t* out, size_t nbytes) {
    size_t i;
    for (i = 0; i < nbytes; i++) {
        int hi = isurus_log_hex_nibble_(s[i * 2u]);
        int lo = isurus_log_hex_nibble_(s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static inline void isurus_log_encode_hex_(const uint8_t* src, size_t nbytes, char* out) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < nbytes; i++) {
        out[i * 2u]      = hex[(src[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = hex[src[i] & 0x0fu];
    }
    out[nbytes * 2u] = '\0';
}

static inline int isurus_log_all_zero_(const uint8_t* buf, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (buf[i] != 0u) return 0;
    }
    return 1;
}

static inline char isurus_log_ascii_tolower_(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static inline int isurus_log_stricmp_(const char* a, const char* b) {
    while (*a && *b) {
        char ca = isurus_log_ascii_tolower_(*a);
        char cb = isurus_log_ascii_tolower_(*b);
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        a++;
        b++;
    }
    return (int)(unsigned char)isurus_log_ascii_tolower_(*a) -
           (int)(unsigned char)isurus_log_ascii_tolower_(*b);
}

static inline int isurus_log_is_b64url_(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '_';
}

/* ---- W3C Trace Context (traceparent) ---- */

static inline int isurus_trace_is_valid(const isurus_trace_ctx_t* ctx) {
    if (!ctx || !ctx->valid) return 0;
    if (ctx->version == 0xffu) return 0;
    if (isurus_log_all_zero_(ctx->trace_id, 16u)) return 0;
    if (isurus_log_all_zero_(ctx->span_id, 8u)) return 0;
    return 1;
}

static inline int isurus_trace_parse(const char* traceparent, isurus_trace_ctx_t* out) {
    isurus_trace_ctx_t tmp;
    if (!out) return ISURUS_LOG_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!traceparent) return ISURUS_LOG_ERR_TRACE;
    if (strlen(traceparent) != ISURUS_TRACEPARENT_LEN) return ISURUS_LOG_ERR_TRACE;
    if (traceparent[2] != '-' || traceparent[35] != '-' || traceparent[52] != '-') {
        return ISURUS_LOG_ERR_TRACE;
    }

    memset(&tmp, 0, sizeof(tmp));
    if (isurus_log_parse_hex_(traceparent, &tmp.version, 1u) != 0) {
        return ISURUS_LOG_ERR_TRACE;
    }
    if (tmp.version == 0xffu || tmp.version != 0x00u) {
        return ISURUS_LOG_ERR_TRACE;
    }
    if (isurus_log_parse_hex_(traceparent + 3, tmp.trace_id, 16u) != 0) {
        return ISURUS_LOG_ERR_TRACE;
    }
    if (isurus_log_parse_hex_(traceparent + 36, tmp.span_id, 8u) != 0) {
        return ISURUS_LOG_ERR_TRACE;
    }
    if (isurus_log_parse_hex_(traceparent + 53, &tmp.flags, 1u) != 0) {
        return ISURUS_LOG_ERR_TRACE;
    }
    if (isurus_log_all_zero_(tmp.trace_id, 16u) || isurus_log_all_zero_(tmp.span_id, 8u)) {
        return ISURUS_LOG_ERR_TRACE;
    }
    tmp.valid = 1;
    *out = tmp;
    return ISURUS_LOG_OK;
}

static inline int isurus_trace_new(isurus_trace_ctx_t* out, uint8_t flags) {
    if (!out) return ISURUS_LOG_ERR_ARG;
    memset(out, 0, sizeof(*out));
    out->version = 0x00u;
    out->flags = flags;
    do {
        isurus_log_random_bytes_(out->trace_id, 16u);
    } while (isurus_log_all_zero_(out->trace_id, 16u));
    do {
        isurus_log_random_bytes_(out->span_id, 8u);
    } while (isurus_log_all_zero_(out->span_id, 8u));
    out->valid = 1;
    return ISURUS_LOG_OK;
}

static inline int isurus_trace_child(const isurus_trace_ctx_t* parent, isurus_trace_ctx_t* child) {
    if (!child || !isurus_trace_is_valid(parent)) return ISURUS_LOG_ERR_TRACE;
    memset(child, 0, sizeof(*child));
    child->version = parent->version;
    memcpy(child->trace_id, parent->trace_id, 16u);
    child->flags = parent->flags;
    do {
        isurus_log_random_bytes_(child->span_id, 8u);
    } while (isurus_log_all_zero_(child->span_id, 8u) ||
             memcmp(child->span_id, parent->span_id, 8u) == 0);
    child->valid = 1;
    return ISURUS_LOG_OK;
}

static inline int isurus_trace_format(const isurus_trace_ctx_t* ctx, char out[ISURUS_TRACEPARENT_BUF_LEN]) {
    if (!out || !isurus_trace_is_valid(ctx)) return ISURUS_LOG_ERR_TRACE;
    isurus_log_encode_hex_(&ctx->version, 1u, out);
    out[2] = '-';
    isurus_log_encode_hex_(ctx->trace_id, 16u, out + 3);
    out[35] = '-';
    isurus_log_encode_hex_(ctx->span_id, 8u, out + 36);
    out[52] = '-';
    isurus_log_encode_hex_(&ctx->flags, 1u, out + 53);
    out[55] = '\0';
    return ISURUS_LOG_OK;
}

/* ---- PII & Secret Redactor ---- */

static inline int isurus_log_is_redacted_key(const char* key) {
    static const char* const denylist[] = {
        "authorization",
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "cookie",
        "set-cookie",
        "private_key",
        "ssn"
    };
    size_t i;
    if (!key) return 0;
    for (i = 0; i < sizeof(denylist) / sizeof(denylist[0]); i++) {
        if (isurus_log_stricmp_(key, denylist[i]) == 0) return 1;
    }
    return 0;
}

static inline size_t isurus_log_match_jwt_(const char* s) {
    size_t i = 0;
    size_t dots = 0;
    size_t seg_len = 0;
    if (!s || s[0] != 'e' || s[1] != 'y' || s[2] != 'J') return 0;
    i = 3;
    seg_len = 3;
    while (s[i] != '\0') {
        if (isurus_log_is_b64url_(s[i])) {
            seg_len++;
            i++;
        } else if (s[i] == '.' && dots < 2u && seg_len > 0u) {
            dots++;
            seg_len = 0;
            i++;
        } else {
            break;
        }
    }
    if (dots == 2u && seg_len > 0u) return i;
    return 0;
}

static inline size_t isurus_log_match_bearer_(const char* s) {
    static const char prefix[] = "bearer ";
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 7u; i++) {
        if (isurus_log_ascii_tolower_(s[i]) != prefix[i]) return 0;
    }
    if (s[7] == '\0' || s[7] == ' ' || s[7] == '\t' || s[7] == '\r' || s[7] == '\n') {
        return 0;
    }
    i = 7u;
    while (s[i] != '\0' && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') {
        i++;
    }
    return i;
}

static inline int isurus_log_value_has_secret(const char* val) {
    const char* p = val;
    if (!val) return 0;
    while (*p != '\0') {
        if (isurus_log_match_bearer_(p) > 0u) return 1;
        if (isurus_log_match_jwt_(p) > 0u) return 1;
        p++;
    }
    return 0;
}

/* ---- Stack-buffer JSON writer ---- */

typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
    int    truncated;
} isurus_log_buf_t;

static inline void isurus_log_buf_putc_(isurus_log_buf_t* b, char c) {
    if (b->cap == 0u) {
        b->truncated = 1;
        return;
    }
    if (b->len + 1u < b->cap) {
        b->buf[b->len++] = c;
    } else {
        b->truncated = 1;
    }
}

static inline void isurus_log_buf_puts_(isurus_log_buf_t* b, const char* s) {
    if (!s) return;
    while (*s != '\0') {
        isurus_log_buf_putc_(b, *s++);
    }
}

static inline void isurus_log_buf_escape_char_(isurus_log_buf_t* b, unsigned char uc) {
    static const char hex[] = "0123456789abcdef";
    switch (uc) {
        case '"':  isurus_log_buf_puts_(b, "\\\""); break;
        case '\\': isurus_log_buf_puts_(b, "\\\\"); break;
        case '\b': isurus_log_buf_puts_(b, "\\b");  break;
        case '\f': isurus_log_buf_puts_(b, "\\f");  break;
        case '\n': isurus_log_buf_puts_(b, "\\n");  break;
        case '\r': isurus_log_buf_puts_(b, "\\r");  break;
        case '\t': isurus_log_buf_puts_(b, "\\t");  break;
        default:
            if (uc < 0x20u) {
                isurus_log_buf_puts_(b, "\\u00");
                isurus_log_buf_putc_(b, hex[(uc >> 4) & 0x0fu]);
                isurus_log_buf_putc_(b, hex[uc & 0x0fu]);
            } else {
                isurus_log_buf_putc_(b, (char)uc);
            }
            break;
    }
}

static inline void isurus_log_buf_json_str_(isurus_log_buf_t* b, const char* s) {
    const unsigned char* p = (const unsigned char*)(s ? s : "");
    isurus_log_buf_putc_(b, '"');
    while (*p != '\0') {
        isurus_log_buf_escape_char_(b, *p++);
    }
    isurus_log_buf_putc_(b, '"');
}

/* Like isurus_log_buf_json_str_, but redacts inline Bearer / JWT tokens. */
static inline void isurus_log_buf_json_msg_(isurus_log_buf_t* b, const char* s) {
    const char* p = s ? s : "";
    isurus_log_buf_putc_(b, '"');
    while (*p != '\0') {
        size_t m = isurus_log_match_bearer_(p);
        if (m == 0u) m = isurus_log_match_jwt_(p);
        if (m > 0u) {
            isurus_log_buf_puts_(b, ISURUS_LOG_REDACTED_STR);
            p += m;
        } else {
            isurus_log_buf_escape_char_(b, (unsigned char)(*p));
            p++;
        }
    }
    isurus_log_buf_putc_(b, '"');
}

static inline const char* isurus_log_level_name(isurus_log_level_t level) {
    switch (level) {
        case ISURUS_LOG_DEBUG: return "DEBUG";
        case ISURUS_LOG_INFO:  return "INFO";
        case ISURUS_LOG_WARN:  return "WARN";
        case ISURUS_LOG_ERROR: return "ERROR";
        default:               return "UNKNOWN";
    }
}

static inline int isurus_log_format_json(
    char* out,
    size_t out_cap,
    isurus_log_level_t level,
    uint64_t ts_ms,
    const isurus_trace_ctx_t* trace,
    const char* msg,
    const isurus_log_field_t* fields,
    size_t nfields,
    size_t* out_len
) {
    isurus_log_buf_t b;
    char trace_hex[ISURUS_TRACE_ID_HEX_LEN];
    char span_hex[ISURUS_SPAN_ID_HEX_LEN];
    char numbuf[64];
    size_t i;

    if (!out || out_cap == 0u) return ISURUS_LOG_ERR_ARG;

    b.buf = out;
    b.cap = out_cap;
    b.len = 0u;
    b.truncated = 0;

    if (isurus_trace_is_valid(trace)) {
        isurus_log_encode_hex_(trace->trace_id, 16u, trace_hex);
        isurus_log_encode_hex_(trace->span_id, 8u, span_hex);
    } else {
        trace_hex[0] = '\0';
        span_hex[0] = '\0';
    }

    isurus_log_buf_puts_(&b, "{\"level\":");
    isurus_log_buf_json_str_(&b, isurus_log_level_name(level));

    snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)ts_ms);
    isurus_log_buf_puts_(&b, ",\"ts_ms\":");
    isurus_log_buf_puts_(&b, numbuf);

    isurus_log_buf_puts_(&b, ",\"trace_id\":");
    isurus_log_buf_json_str_(&b, trace_hex);

    isurus_log_buf_puts_(&b, ",\"span_id\":");
    isurus_log_buf_json_str_(&b, span_hex);

    isurus_log_buf_puts_(&b, ",\"msg\":");
    isurus_log_buf_json_msg_(&b, msg ? msg : "");

    for (i = 0; i < nfields; i++) {
        const isurus_log_field_t* f = &fields[i];
        if (!f->key) continue;

        isurus_log_buf_putc_(&b, ',');
        isurus_log_buf_json_str_(&b, f->key);
        isurus_log_buf_putc_(&b, ':');

        if (isurus_log_is_redacted_key(f->key)) {
            isurus_log_buf_json_str_(&b, ISURUS_LOG_REDACTED_STR);
            continue;
        }

        switch (f->kind) {
            case ISURUS_LOG_FIELD_STR:
                if (f->v.str_val && isurus_log_value_has_secret(f->v.str_val)) {
                    isurus_log_buf_json_str_(&b, ISURUS_LOG_REDACTED_STR);
                } else {
                    isurus_log_buf_json_str_(&b, f->v.str_val ? f->v.str_val : "");
                }
                break;
            case ISURUS_LOG_FIELD_I64:
                snprintf(numbuf, sizeof(numbuf), "%lld", (long long)f->v.i64_val);
                isurus_log_buf_puts_(&b, numbuf);
                break;
            case ISURUS_LOG_FIELD_U64:
                snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)f->v.u64_val);
                isurus_log_buf_puts_(&b, numbuf);
                break;
            case ISURUS_LOG_FIELD_F64:
                if (isnan(f->v.f64_val) || isinf(f->v.f64_val)) {
                    isurus_log_buf_puts_(&b, "null");
                } else {
                    snprintf(numbuf, sizeof(numbuf), "%.17g", f->v.f64_val);
                    isurus_log_buf_puts_(&b, numbuf);
                }
                break;
            case ISURUS_LOG_FIELD_BOOL:
                isurus_log_buf_puts_(&b, f->v.bool_val ? "true" : "false");
                break;
            default:
                isurus_log_buf_puts_(&b, "null");
                break;
        }
    }

    isurus_log_buf_putc_(&b, '}');
    b.buf[b.len] = '\0';

    if (out_len) *out_len = b.len;
    return b.truncated ? ISURUS_LOG_ERR_TRUNC : ISURUS_LOG_OK;
}

/* ---- Bounded ring buffer helpers ---- */

static inline int isurus_log_ring_init(
    isurus_log_ring_t* ring,
    char* storage,
    size_t slot_count,
    size_t slot_size
) {
    if (!ring || !storage || slot_count == 0u || slot_size < 2u) {
        return ISURUS_LOG_ERR_ARG;
    }
    ring->storage = storage;
    ring->slot_count = slot_count;
    ring->slot_size = slot_size;
    ring->head = 0u;
    ring->tail = 0u;
    ring->count = 0u;
    ring->dropped = 0u;
    return ISURUS_LOG_OK;
}

static inline int isurus_log_ring_push_locked_(
    isurus_log_ring_t* ring,
    const char* line,
    size_t len
) {
    char* slot;
    size_t copy_len;
    if (!ring || !ring->storage) return ISURUS_LOG_ERR_ARG;
    if (ring->count >= ring->slot_count) {
        ring->dropped++;
        return ISURUS_LOG_ERR_FULL;
    }
    slot = ring->storage + ring->tail * ring->slot_size;
    copy_len = (len < ring->slot_size - 1u) ? len : (ring->slot_size - 1u);
    memcpy(slot, line, copy_len);
    slot[copy_len] = '\0';
    ring->tail = (ring->tail + 1u) % ring->slot_count;
    ring->count++;
    return ISURUS_LOG_OK;
}

/* ---- Logger lifecycle & thread-safe emission ---- */

static inline int isurus_log_init(
    isurus_logger_t* logger,
    isurus_log_level_t min_level,
    isurus_log_sink_fn sink,
    void* user_data
) {
    if (!logger) return ISURUS_LOG_ERR_ARG;
    memset(logger, 0, sizeof(*logger));
    if (isurus_log_mu_init_(logger) != ISURUS_LOG_OK) {
        return ISURUS_LOG_ERR_ARG;
    }
    logger->initialized = 1;
    logger->min_level = min_level;
    logger->sink = sink;
    logger->sink_user_data = user_data;
    logger->clock_fn = NULL;
    logger->clock_user_data = NULL;
    logger->ring = NULL;
    return ISURUS_LOG_OK;
}

static inline void isurus_log_destroy(isurus_logger_t* logger) {
    if (!logger || !logger->initialized) return;
    isurus_log_mu_destroy_(logger);
    logger->initialized = 0;
}

static inline void isurus_log_set_level(isurus_logger_t* logger, isurus_log_level_t min_level) {
    if (!logger || !logger->initialized) return;
    isurus_log_lock_(logger);
    logger->min_level = min_level;
    isurus_log_unlock_(logger);
}

static inline void isurus_log_set_ring(isurus_logger_t* logger, isurus_log_ring_t* ring) {
    if (!logger || !logger->initialized) return;
    isurus_log_lock_(logger);
    logger->ring = ring;
    isurus_log_unlock_(logger);
}

static inline void isurus_log_set_clock(
    isurus_logger_t* logger,
    isurus_log_clock_fn fn,
    void* user_data
) {
    if (!logger || !logger->initialized) return;
    isurus_log_lock_(logger);
    logger->clock_fn = fn;
    logger->clock_user_data = user_data;
    isurus_log_unlock_(logger);
}

static inline int isurus_log_write(
    isurus_logger_t* logger,
    isurus_log_level_t level,
    const isurus_trace_ctx_t* trace,
    const char* msg,
    const isurus_log_field_t* fields,
    size_t nfields
) {
    char line[ISURUS_LOG_MAX_LINE];
    size_t len = 0u;
    uint64_t ts_ms;
    isurus_log_clock_fn clk;
    void* clk_ud;
    isurus_log_level_t min_lvl;
    int rc;

    if (!logger || !logger->initialized) return ISURUS_LOG_ERR_ARG;

    isurus_log_lock_(logger);
    min_lvl = logger->min_level;
    clk = logger->clock_fn;
    clk_ud = logger->clock_user_data;
    isurus_log_unlock_(logger);

    if ((int)level < (int)min_lvl) {
        return ISURUS_LOG_OK;
    }

    ts_ms = clk ? clk(clk_ud) : isurus_log_now_ms_();
    rc = isurus_log_format_json(
        line, sizeof(line), level, ts_ms, trace, msg, fields, nfields, &len
    );

    isurus_log_lock_(logger);
    if (logger->ring) {
        int ring_rc = isurus_log_ring_push_locked_(logger->ring, line, len);
        if (rc == ISURUS_LOG_OK && ring_rc != ISURUS_LOG_OK) {
            rc = ring_rc;
        }
    }
    if (logger->sink) {
        logger->sink(level, line, len, logger->sink_user_data);
    }
    isurus_log_unlock_(logger);

    return rc;
}

static inline int isurus_log_ring_pop(
    isurus_logger_t* logger,
    char* out,
    size_t out_cap,
    size_t* out_len
) {
    const char* slot;
    size_t slen;
    size_t copy_len;

    if (!logger || !logger->initialized || !out || out_cap == 0u) {
        return ISURUS_LOG_ERR_ARG;
    }

    isurus_log_lock_(logger);
    if (!logger->ring || logger->ring->count == 0u) {
        isurus_log_unlock_(logger);
        return ISURUS_LOG_ERR_EMPTY;
    }
    slot = logger->ring->storage + logger->ring->head * logger->ring->slot_size;
    slen = strlen(slot);
    copy_len = (slen < out_cap - 1u) ? slen : (out_cap - 1u);
    memcpy(out, slot, copy_len);
    out[copy_len] = '\0';
    logger->ring->head = (logger->ring->head + 1u) % logger->ring->slot_count;
    logger->ring->count--;
    isurus_log_unlock_(logger);

    if (out_len) *out_len = copy_len;
    return ISURUS_LOG_OK;
}

static inline uint64_t isurus_log_ring_dropped(isurus_logger_t* logger) {
    uint64_t d = 0u;
    if (!logger || !logger->initialized) return 0u;
    isurus_log_lock_(logger);
    if (logger->ring) d = logger->ring->dropped;
    isurus_log_unlock_(logger);
    return d;
}

static inline size_t isurus_log_ring_count(isurus_logger_t* logger) {
    size_t c = 0u;
    if (!logger || !logger->initialized) return 0u;
    isurus_log_lock_(logger);
    if (logger->ring) c = logger->ring->count;
    isurus_log_unlock_(logger);
    return c;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_LOG_OTEL_H */
