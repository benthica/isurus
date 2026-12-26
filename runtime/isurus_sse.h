#ifndef ISURUS_SSE_H
#define ISURUS_SSE_H

/*
 * isurus_sse.h - Self-contained WHATWG Server-Sent Events (EventSource)
 * streaming codec and thread-safe Pub/Sub broker in strict ISO C99.
 *
 * Features:
 *   - Wire encoder: event:, id:, retry:, multi-line data: splitting on
 *     \r\n / \n / \r, heartbeat comment ": keepalive\n\n", CRLF/NUL
 *     injection rejection on event and id fields.
 *   - Incremental streaming parser: arbitrary chunk boundaries (including
 *     1-byte chunks), \r\n / \n / \r line endings, UTF-8 BOM stripping at
 *     stream start, multi-line data: concatenation with \n, last_event_id
 *     tracking, retry: ms parsing, comment lines (:), configurable limits.
 *   - Thread-safe Pub/Sub broker: POSIX/Win32 mutex + condvar, configurable
 *     ring buffer history for Last-Event-ID replay, bounded per-subscriber
 *     queues with slow-consumer drop counters, graceful close/unsubscribe.
 *
 * Co-includable with runtime/isurus_rt.h. Zero external dependencies.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <errno.h>
#  include <pthread.h>
#  include <time.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_SSE_DEFAULT_MAX_LINE (64U * 1024U)
#define ISURUS_SSE_DEFAULT_MAX_DATA (1024U * 1024U)
#define ISURUS_SSE_DEFAULT_EVENT    "message"
#define ISURUS_SSE_KEEPALIVE_FRAME  ": keepalive\n\n"

/* Return codes */
typedef enum {
    ISURUS_SSE_OK                = 0,
    ISURUS_SSE_ERR_BAD_ARG       = -1,
    ISURUS_SSE_ERR_BUF_TOO_SMALL = -2,
    ISURUS_SSE_ERR_INJECTION     = -3,
    ISURUS_SSE_ERR_TOO_BIG       = -4,
    ISURUS_SSE_ERR_OOM           = -5,
    ISURUS_SSE_ERR_CLOSED        = -6,
    ISURUS_SSE_ERR_EMPTY         = -7,
    ISURUS_SSE_ERR_TIMEOUT       = -8,
    ISURUS_SSE_ERR_NOT_FOUND     = -9
} isurus_sse_err;

/* ---------- Low-level validation & append helpers ---------- */

static inline bool isurus_sse_has_crlf_or_nul(const char* s, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '\0') return true;
    }
    return false;
}

static inline char* isurus_sse_strdup_n(const char* s, size_t len) {
    char* p = (char*)malloc(len + 1U);
    if (!p) return NULL;
    if (len > 0U && s) memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
} isurus_sse_writer;

static inline int isurus_sse_writer_put(isurus_sse_writer* w, const char* data, size_t n) {
    if (n > 0U && !data) return ISURUS_SSE_ERR_BAD_ARG;
    if (n > w->cap - w->len) return ISURUS_SSE_ERR_BUF_TOO_SMALL;
    if (n > 0U) memcpy(w->buf + w->len, data, n);
    w->len += n;
    return ISURUS_SSE_OK;
}

static inline int isurus_sse_writer_putc(isurus_sse_writer* w, char c) {
    if (w->len >= w->cap) return ISURUS_SSE_ERR_BUF_TOO_SMALL;
    w->buf[w->len++] = c;
    return ISURUS_SSE_OK;
}

/* ---------- 1. WHATWG EventSource Wire Encoder ---------- */

/*
 * Encodes a single SSE event into `out` (NUL-terminated if `out_cap > out_len`).
 *
 * Parameters:
 *   event    - Optional event name (NULL or "" omits "event:" line).
 *              Rejects \r, \n, \0 with ISURUS_SSE_ERR_INJECTION.
 *   id       - Optional event ID (NULL omits "id:" line; "" emits "id: \n").
 *              Rejects \r, \n, \0 with ISURUS_SSE_ERR_INJECTION.
 *   retry_ms - Optional reconnect time in ms (< 0 omits "retry:" line).
 *   data     - Payload bytes (may be NULL if data_len == 0).
 *              Splits on \r\n, \n, \r into separate "data: <line>\n" lines.
 *   data_len - Length of payload bytes.
 *   out      - Destination buffer.
 *   out_cap  - Capacity of destination buffer (must fit trailing '\0').
 *   out_len  - Receives encoded byte length (excluding trailing '\0').
 */
static inline int isurus_sse_encode_event(const char* event,
                                          const char* id,
                                          int64_t retry_ms,
                                          const char* data,
                                          size_t data_len,
                                          char* out,
                                          size_t out_cap,
                                          size_t* out_len) {
    if (!out || out_cap == 0U || (!data && data_len > 0U)) {
        return ISURUS_SSE_ERR_BAD_ARG;
    }

    isurus_sse_writer w;
    w.buf = out;
    w.cap = out_cap - 1U; /* reserve NUL terminator */
    w.len = 0U;

    int rc;

    if (event && event[0] != '\0') {
        size_t elen = strlen(event);
        if (isurus_sse_has_crlf_or_nul(event, elen)) {
            return ISURUS_SSE_ERR_INJECTION;
        }
        rc = isurus_sse_writer_put(&w, "event: ", 7U);
        if (rc != ISURUS_SSE_OK) return rc;
        rc = isurus_sse_writer_put(&w, event, elen);
        if (rc != ISURUS_SSE_OK) return rc;
        rc = isurus_sse_writer_putc(&w, '\n');
        if (rc != ISURUS_SSE_OK) return rc;
    }

    if (id != NULL) {
        size_t ilen = strlen(id);
        if (isurus_sse_has_crlf_or_nul(id, ilen)) {
            return ISURUS_SSE_ERR_INJECTION;
        }
        rc = isurus_sse_writer_put(&w, "id: ", 4U);
        if (rc != ISURUS_SSE_OK) return rc;
        rc = isurus_sse_writer_put(&w, id, ilen);
        if (rc != ISURUS_SSE_OK) return rc;
        rc = isurus_sse_writer_putc(&w, '\n');
        if (rc != ISURUS_SSE_OK) return rc;
    }

    if (retry_ms >= 0) {
        char rbuf[40];
        int n = snprintf(rbuf, sizeof(rbuf), "retry: %lld\n", (long long)retry_ms);
        if (n <= 0 || (size_t)n >= sizeof(rbuf)) return ISURUS_SSE_ERR_BAD_ARG;
        rc = isurus_sse_writer_put(&w, rbuf, (size_t)n);
        if (rc != ISURUS_SSE_OK) return rc;
    }

    /* Split data on \r\n, \n, or \r */
    if (data_len == 0U) {
        rc = isurus_sse_writer_put(&w, "data:\n", 6U);
        if (rc != ISURUS_SSE_OK) return rc;
    } else {
        size_t line_start = 0U;
        for (size_t i = 0U; i <= data_len; i++) {
            bool at_end = (i == data_len);
            bool is_nl = (!at_end && (data[i] == '\n' || data[i] == '\r'));
            if (at_end || is_nl) {
                rc = isurus_sse_writer_put(&w, "data: ", 6U);
                if (rc != ISURUS_SSE_OK) return rc;
                if (i > line_start) {
                    rc = isurus_sse_writer_put(&w, data + line_start, i - line_start);
                    if (rc != ISURUS_SSE_OK) return rc;
                }
                rc = isurus_sse_writer_putc(&w, '\n');
                if (rc != ISURUS_SSE_OK) return rc;

                if (!at_end) {
                    if (data[i] == '\r' && i + 1U < data_len && data[i + 1U] == '\n') {
                        i++; /* consume \n of \r\n */
                    }
                    line_start = i + 1U;
                }
            }
        }
    }

    /* Blank line terminator to dispatch event */
    rc = isurus_sse_writer_putc(&w, '\n');
    if (rc != ISURUS_SSE_OK) return rc;

    w.buf[w.len] = '\0';
    if (out_len) *out_len = w.len;
    return ISURUS_SSE_OK;
}

/* Encode a comment line ": <text>\n\n". Rejects \r, \n, \0 in text. */
static inline int isurus_sse_encode_comment(const char* comment,
                                            char* out,
                                            size_t out_cap,
                                            size_t* out_len) {
    if (!out || out_cap == 0U || !comment) return ISURUS_SSE_ERR_BAD_ARG;
    size_t clen = strlen(comment);
    if (isurus_sse_has_crlf_or_nul(comment, clen)) return ISURUS_SSE_ERR_INJECTION;

    isurus_sse_writer w;
    w.buf = out;
    w.cap = out_cap - 1U;
    w.len = 0U;

    int rc = isurus_sse_writer_put(&w, ": ", 2U);
    if (rc != ISURUS_SSE_OK) return rc;
    rc = isurus_sse_writer_put(&w, comment, clen);
    if (rc != ISURUS_SSE_OK) return rc;
    rc = isurus_sse_writer_put(&w, "\n\n", 2U);
    if (rc != ISURUS_SSE_OK) return rc;

    w.buf[w.len] = '\0';
    if (out_len) *out_len = w.len;
    return ISURUS_SSE_OK;
}

/* Encode standard heartbeat keepalive comment ": keepalive\n\n". */
static inline int isurus_sse_encode_keepalive(char* out, size_t out_cap, size_t* out_len) {
    if (!out || out_cap == 0U) return ISURUS_SSE_ERR_BAD_ARG;
    const size_t klen = sizeof(ISURUS_SSE_KEEPALIVE_FRAME) - 1U;
    if (out_cap < klen + 1U) return ISURUS_SSE_ERR_BUF_TOO_SMALL;
    memcpy(out, ISURUS_SSE_KEEPALIVE_FRAME, klen + 1U);
    if (out_len) *out_len = klen;
    return ISURUS_SSE_OK;
}

/* ---------- 2. Incremental Streaming SSE Parser ---------- */

typedef struct {
    const char* event;         /* Event type (defaults to "message"), NUL-terminated */
    const char* data;          /* Concatenated data payload, NUL-terminated */
    size_t      data_len;      /* Length of data payload */
    const char* last_event_id; /* Current lastEventId value, NUL-terminated */
    int64_t     retry_ms;      /* Reconnect time in ms (-1 if unset) */
} isurus_sse_event;

typedef void (*isurus_sse_event_cb)(const isurus_sse_event* ev, void* user_data);

typedef struct {
    /* Stream state */
    bool     bom_checked;
    uint8_t  bom_buf[3];
    uint8_t  bom_len;
    bool     pending_cr;

    /* Current line accumulation */
    char*    line_buf;
    size_t   line_len;
    size_t   line_cap;

    /* Current event buffers */
    char*    event_buf;
    size_t   event_len;
    size_t   event_cap;

    char*    data_buf;
    size_t   data_len;
    size_t   data_cap;
    bool     has_data;

    /* Persistent EventSource state */
    char*    last_id_buf;
    size_t   last_id_len;
    size_t   last_id_cap;
    int64_t  retry_ms;

    /* Limits & callback */
    size_t              max_line;
    size_t              max_data;
    isurus_sse_event_cb cb;
    void*               user_data;
} isurus_sse_parser;

static inline int isurus_sse_buf_reserve(char** buf, size_t* cap, size_t needed) {
    if (needed <= *cap) return ISURUS_SSE_OK;
    size_t new_cap = (*cap == 0U) ? 128U : *cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }
    char* nb = (char*)realloc(*buf, new_cap);
    if (!nb) return ISURUS_SSE_ERR_OOM;
    *buf = nb;
    *cap = new_cap;
    return ISURUS_SSE_OK;
}

static inline int isurus_sse_buf_append(char** buf, size_t* len, size_t* cap,
                                        const char* src, size_t n) {
    if (n > SIZE_MAX - *len - 1U) return ISURUS_SSE_ERR_TOO_BIG;
    int rc = isurus_sse_buf_reserve(buf, cap, *len + n + 1U);
    if (rc != ISURUS_SSE_OK) return rc;
    if (n > 0U && src) memcpy(*buf + *len, src, n);
    *len += n;
    (*buf)[*len] = '\0';
    return ISURUS_SSE_OK;
}

static inline int isurus_sse_parser_init(isurus_sse_parser* p,
                                         isurus_sse_event_cb cb,
                                         void* user_data) {
    if (!p) return ISURUS_SSE_ERR_BAD_ARG;
    memset(p, 0, sizeof(*p));
    p->retry_ms = -1;
    p->max_line = ISURUS_SSE_DEFAULT_MAX_LINE;
    p->max_data = ISURUS_SSE_DEFAULT_MAX_DATA;
    p->cb = cb;
    p->user_data = user_data;
    return ISURUS_SSE_OK;
}

static inline void isurus_sse_parser_free(isurus_sse_parser* p) {
    if (!p) return;
    free(p->line_buf);
    free(p->event_buf);
    free(p->data_buf);
    free(p->last_id_buf);
    memset(p, 0, sizeof(*p));
}

static inline void isurus_sse_parser_reset_event(isurus_sse_parser* p) {
    p->event_len = 0U;
    if (p->event_buf) p->event_buf[0] = '\0';
    p->data_len = 0U;
    if (p->data_buf) p->data_buf[0] = '\0';
    p->has_data = false;
}

static inline void isurus_sse_parser_dispatch(isurus_sse_parser* p) {
    if (!p->has_data) {
        p->event_len = 0U;
        if (p->event_buf) p->event_buf[0] = '\0';
        return;
    }

    /* Per WHATWG EventSource: strip a single trailing U+000A LF from data buffer. */
    if (p->data_len > 0U && p->data_buf[p->data_len - 1U] == '\n') {
        p->data_len--;
        p->data_buf[p->data_len] = '\0';
    }

    if (p->cb) {
        isurus_sse_event ev;
        ev.event = (p->event_len > 0U && p->event_buf) ? p->event_buf : ISURUS_SSE_DEFAULT_EVENT;
        ev.data = p->data_buf ? p->data_buf : "";
        ev.data_len = p->data_len;
        ev.last_event_id = p->last_id_buf ? p->last_id_buf : "";
        ev.retry_ms = p->retry_ms;
        p->cb(&ev, p->user_data);
    }

    isurus_sse_parser_reset_event(p);
}

static inline int isurus_sse_parser_process_line(isurus_sse_parser* p) {
    if (p->line_len == 0U) {
        isurus_sse_parser_dispatch(p);
        return ISURUS_SSE_OK;
    }

    const char* line = p->line_buf;
    size_t len = p->line_len;

    /* Comment line */
    if (line[0] == ':') {
        p->line_len = 0U;
        return ISURUS_SSE_OK;
    }

    const char* colon = (const char*)memchr(line, ':', len);
    const char* field;
    size_t field_len;
    const char* val;
    size_t val_len;

    if (colon) {
        field = line;
        field_len = (size_t)(colon - line);
        val = colon + 1;
        val_len = len - field_len - 1U;
        /* Strip at most one leading U+0020 SPACE */
        if (val_len > 0U && val[0] == ' ') {
            val++;
            val_len--;
        }
    } else {
        field = line;
        field_len = len;
        val = "";
        val_len = 0U;
    }

    int rc = ISURUS_SSE_OK;

    if (field_len == 4U && memcmp(field, "data", 4U) == 0) {
        if (p->data_len + val_len + 1U > p->max_data) {
            p->line_len = 0U;
            return ISURUS_SSE_ERR_TOO_BIG;
        }
        rc = isurus_sse_buf_append(&p->data_buf, &p->data_len, &p->data_cap, val, val_len);
        if (rc == ISURUS_SSE_OK) {
            rc = isurus_sse_buf_append(&p->data_buf, &p->data_len, &p->data_cap, "\n", 1U);
        }
        if (rc == ISURUS_SSE_OK) {
            p->has_data = true;
        }
    } else if (field_len == 5U && memcmp(field, "event", 5U) == 0) {
        p->event_len = 0U;
        if (val_len > 0U) {
            rc = isurus_sse_buf_append(&p->event_buf, &p->event_len, &p->event_cap, val, val_len);
        } else if (p->event_buf) {
            p->event_buf[0] = '\0';
        }
    } else if (field_len == 2U && memcmp(field, "id", 2U) == 0) {
        /* Per WHATWG EventSource: ignore id fields containing U+0000 NULL */
        if (memchr(val, '\0', val_len) == NULL) {
            p->last_id_len = 0U;
            if (val_len > 0U) {
                rc = isurus_sse_buf_append(&p->last_id_buf, &p->last_id_len, &p->last_id_cap, val, val_len);
            } else {
                rc = isurus_sse_buf_reserve(&p->last_id_buf, &p->last_id_cap, 1U);
                if (rc == ISURUS_SSE_OK) p->last_id_buf[0] = '\0';
            }
        }
    } else if (field_len == 5U && memcmp(field, "retry", 5U) == 0) {
        /* Parse only if non-empty and all ASCII digits */
        if (val_len > 0U) {
            bool all_digits = true;
            int64_t ms = 0;
            for (size_t i = 0U; i < val_len; i++) {
                unsigned char c = (unsigned char)val[i];
                if (c < '0' || c > '9') {
                    all_digits = false;
                    break;
                }
                if (ms > (INT64_MAX - 9) / 10) {
                    all_digits = false;
                    break;
                }
                ms = ms * 10 + (int64_t)(c - '0');
            }
            if (all_digits) {
                p->retry_ms = ms;
            }
        }
    }
    /* Unknown fields are ignored per WHATWG spec */

    p->line_len = 0U;
    if (p->line_buf) p->line_buf[0] = '\0';
    return rc;
}

static inline int isurus_sse_parser_feed_byte(isurus_sse_parser* p, uint8_t b) {
    if (p->pending_cr) {
        p->pending_cr = false;
        if (b == '\n') {
            return ISURUS_SSE_OK;
        }
    }

    if (b == '\r') {
        p->pending_cr = true;
        return isurus_sse_parser_process_line(p);
    }
    if (b == '\n') {
        return isurus_sse_parser_process_line(p);
    }

    if (p->line_len + 1U > p->max_line) {
        return ISURUS_SSE_ERR_TOO_BIG;
    }
    char ch = (char)b;
    return isurus_sse_buf_append(&p->line_buf, &p->line_len, &p->line_cap, &ch, 1U);
}

static inline int isurus_sse_parser_feed(isurus_sse_parser* p, const char* chunk, size_t len) {
    if (!p || (!chunk && len > 0U)) return ISURUS_SSE_ERR_BAD_ARG;
    const uint8_t* bytes = (const uint8_t*)chunk;
    size_t i = 0U;

    /* Strip optional UTF-8 BOM (0xEF 0xBB 0xBF) at stream start, even split across chunks */
    while (!p->bom_checked && i < len) {
        static const uint8_t bom[3] = { 0xEFU, 0xBBU, 0xBFU };
        uint8_t b = bytes[i++];
        if (b == bom[p->bom_len]) {
            p->bom_buf[p->bom_len++] = b;
            if (p->bom_len == 3U) {
                p->bom_checked = true;
                p->bom_len = 0U;
            }
        } else {
            p->bom_checked = true;
            for (uint8_t k = 0U; k < p->bom_len; k++) {
                int rc = isurus_sse_parser_feed_byte(p, p->bom_buf[k]);
                if (rc != ISURUS_SSE_OK) return rc;
            }
            p->bom_len = 0U;
            int rc = isurus_sse_parser_feed_byte(p, b);
            if (rc != ISURUS_SSE_OK) return rc;
        }
    }

    while (i < len) {
        int rc = isurus_sse_parser_feed_byte(p, bytes[i++]);
        if (rc != ISURUS_SSE_OK) return rc;
    }

    return ISURUS_SSE_OK;
}

static inline const char* isurus_sse_parser_last_id(const isurus_sse_parser* p) {
    if (!p || !p->last_id_buf) return "";
    return p->last_id_buf;
}

/* ---------- 3. Thread-Safe Pub/Sub SSE Broker ---------- */

typedef struct {
    char*  id;
    char*  event;
    char*  data;
    size_t data_len;
} isurus_sse_msg;

static inline void isurus_sse_msg_free(isurus_sse_msg* m) {
    if (!m) return;
    free(m->id);
    free(m->event);
    free(m->data);
    m->id = NULL;
    m->event = NULL;
    m->data = NULL;
    m->data_len = 0U;
}

static inline int isurus_sse_msg_copy(isurus_sse_msg* dst, const isurus_sse_msg* src) {
    dst->id = NULL;
    dst->event = NULL;
    dst->data = NULL;
    dst->data_len = 0U;

    size_t id_len = src->id ? strlen(src->id) : 0U;
    size_t ev_len = src->event ? strlen(src->event) : 0U;

    dst->id = isurus_sse_strdup_n(src->id ? src->id : "", id_len);
    dst->event = isurus_sse_strdup_n(src->event ? src->event : ISURUS_SSE_DEFAULT_EVENT,
                                     src->event ? ev_len : (sizeof(ISURUS_SSE_DEFAULT_EVENT) - 1U));
    dst->data = isurus_sse_strdup_n(src->data ? src->data : "", src->data_len);
    if (!dst->id || !dst->event || !dst->data) {
        isurus_sse_msg_free(dst);
        return ISURUS_SSE_ERR_OOM;
    }
    dst->data_len = src->data_len;
    return ISURUS_SSE_OK;
}

typedef struct isurus_sse_sub {
    isurus_sse_msg*        queue;
    size_t                 cap;
    size_t                 head;
    size_t                 count;
    uint64_t               dropped;
    bool                   closed;
    bool                   detached;
    struct isurus_sse_sub* next;
} isurus_sse_sub;

typedef struct {
    isurus_sse_msg* history;
    size_t          history_cap;
    size_t          history_head;  /* index of oldest entry when full, or 0 */
    size_t          history_count;
    uint64_t        next_seq;

    size_t          sub_queue_cap;
    isurus_sse_sub* subs;
    size_t          sub_count;
    uint64_t        total_dropped;
    bool            closed;
    bool            initialized;

#ifdef _WIN32
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t mu;
    pthread_cond_t  cv;
#endif
} isurus_sse_broker;

static inline void isurus_sse_broker_lock(isurus_sse_broker* b) {
#ifdef _WIN32
    EnterCriticalSection(&b->mu);
#else
    (void)pthread_mutex_lock(&b->mu);
#endif
}

static inline void isurus_sse_broker_unlock(isurus_sse_broker* b) {
#ifdef _WIN32
    LeaveCriticalSection(&b->mu);
#else
    (void)pthread_mutex_unlock(&b->mu);
#endif
}

static inline void isurus_sse_broker_broadcast(isurus_sse_broker* b) {
#ifdef _WIN32
    WakeAllConditionVariable(&b->cv);
#else
    (void)pthread_cond_broadcast(&b->cv);
#endif
}

static inline int isurus_sse_broker_init(isurus_sse_broker* b,
                                         size_t history_cap,
                                         size_t sub_queue_cap) {
    if (!b || sub_queue_cap == 0U) return ISURUS_SSE_ERR_BAD_ARG;
    memset(b, 0, sizeof(*b));

    if (history_cap > 0U) {
        b->history = (isurus_sse_msg*)calloc(history_cap, sizeof(isurus_sse_msg));
        if (!b->history) return ISURUS_SSE_ERR_OOM;
    }

    b->history_cap = history_cap;
    b->sub_queue_cap = sub_queue_cap;
    b->next_seq = 1ULL;

#ifdef _WIN32
    InitializeCriticalSection(&b->mu);
    InitializeConditionVariable(&b->cv);
#else
    if (pthread_mutex_init(&b->mu, NULL) != 0) {
        free(b->history);
        b->history = NULL;
        return ISURUS_SSE_ERR_OOM;
    }
    if (pthread_cond_init(&b->cv, NULL) != 0) {
        (void)pthread_mutex_destroy(&b->mu);
        free(b->history);
        b->history = NULL;
        return ISURUS_SSE_ERR_OOM;
    }
#endif

    b->initialized = true;
    return ISURUS_SSE_OK;
}

static inline void isurus_sse_sub_enqueue_locked(isurus_sse_broker* b,
                                                 isurus_sse_sub* sub,
                                                 const isurus_sse_msg* msg) {
    if (sub->closed || sub->detached) return;
    if (sub->count >= sub->cap) {
        sub->dropped++;
        b->total_dropped++;
        return;
    }
    size_t idx = (sub->head + sub->count) % sub->cap;
    if (isurus_sse_msg_copy(&sub->queue[idx], msg) == ISURUS_SSE_OK) {
        sub->count++;
    } else {
        sub->dropped++;
        b->total_dropped++;
    }
}

static inline int isurus_sse_broker_publish_with_id(isurus_sse_broker* b,
                                                    const char* id,
                                                    const char* event,
                                                    const char* data,
                                                    size_t data_len,
                                                    char* out_id_buf,
                                                    size_t out_id_cap) {
    if (!b || !b->initialized || (!data && data_len > 0U)) return ISURUS_SSE_ERR_BAD_ARG;
    if (event && event[0] != '\0' && isurus_sse_has_crlf_or_nul(event, strlen(event))) {
        return ISURUS_SSE_ERR_INJECTION;
    }
    if (id && isurus_sse_has_crlf_or_nul(id, strlen(id))) {
        return ISURUS_SSE_ERR_INJECTION;
    }

    char auto_id[32];
    isurus_sse_msg msg;
    msg.id = NULL;
    msg.event = NULL;
    msg.data = NULL;
    msg.data_len = 0U;

    isurus_sse_broker_lock(b);
    if (b->closed) {
        isurus_sse_broker_unlock(b);
        return ISURUS_SSE_ERR_CLOSED;
    }

    const char* use_id = id;
    if (!use_id || use_id[0] == '\0') {
        snprintf(auto_id, sizeof(auto_id), "%llu", (unsigned long long)b->next_seq++);
        use_id = auto_id;
    }
    const char* use_event = (event && event[0] != '\0') ? event : ISURUS_SSE_DEFAULT_EVENT;

    msg.id = isurus_sse_strdup_n(use_id, strlen(use_id));
    msg.event = isurus_sse_strdup_n(use_event, strlen(use_event));
    msg.data = isurus_sse_strdup_n(data ? data : "", data_len);
    msg.data_len = data_len;

    if (!msg.id || !msg.event || !msg.data) {
        isurus_sse_msg_free(&msg);
        isurus_sse_broker_unlock(b);
        return ISURUS_SSE_ERR_OOM;
    }

    /* Record in ring buffer history */
    if (b->history_cap > 0U) {
        size_t slot;
        if (b->history_count < b->history_cap) {
            slot = (b->history_head + b->history_count) % b->history_cap;
            b->history_count++;
        } else {
            slot = b->history_head;
            isurus_sse_msg_free(&b->history[slot]);
            b->history_head = (b->history_head + 1U) % b->history_cap;
        }
        if (isurus_sse_msg_copy(&b->history[slot], &msg) != ISURUS_SSE_OK) {
            isurus_sse_msg_free(&msg);
            isurus_sse_broker_unlock(b);
            return ISURUS_SSE_ERR_OOM;
        }
    }

    /* Fan-out to all active subscribers */
    for (isurus_sse_sub* sub = b->subs; sub != NULL; sub = sub->next) {
        isurus_sse_sub_enqueue_locked(b, sub, &msg);
    }

    if (out_id_buf && out_id_cap > 0U) {
        size_t ilen = strlen(use_id);
        if (ilen >= out_id_cap) ilen = out_id_cap - 1U;
        memcpy(out_id_buf, use_id, ilen);
        out_id_buf[ilen] = '\0';
    }

    isurus_sse_msg_free(&msg);
    isurus_sse_broker_broadcast(b);
    isurus_sse_broker_unlock(b);
    return ISURUS_SSE_OK;
}

static inline int isurus_sse_broker_publish(isurus_sse_broker* b,
                                            const char* event,
                                            const char* data,
                                            size_t data_len,
                                            char* out_id_buf,
                                            size_t out_id_cap) {
    return isurus_sse_broker_publish_with_id(b, NULL, event, data, data_len, out_id_buf, out_id_cap);
}

static inline int isurus_sse_broker_subscribe(isurus_sse_broker* b,
                                              const char* last_event_id,
                                              isurus_sse_sub** out_sub) {
    if (!b || !b->initialized || !out_sub) return ISURUS_SSE_ERR_BAD_ARG;
    *out_sub = NULL;

    isurus_sse_sub* sub = (isurus_sse_sub*)calloc(1U, sizeof(isurus_sse_sub));
    if (!sub) return ISURUS_SSE_ERR_OOM;
    sub->queue = (isurus_sse_msg*)calloc(b->sub_queue_cap, sizeof(isurus_sse_msg));
    if (!sub->queue) {
        free(sub);
        return ISURUS_SSE_ERR_OOM;
    }
    sub->cap = b->sub_queue_cap;

    isurus_sse_broker_lock(b);
    if (b->closed) {
        isurus_sse_broker_unlock(b);
        free(sub->queue);
        free(sub);
        return ISURUS_SSE_ERR_CLOSED;
    }

    /* Replay history strictly after last_event_id (if found) */
    if (last_event_id && last_event_id[0] != '\0' && b->history_count > 0U) {
        size_t match_pos = b->history_count;
        for (size_t i = 0U; i < b->history_count; i++) {
            size_t slot = (b->history_head + i) % b->history_cap;
            if (b->history[slot].id && strcmp(b->history[slot].id, last_event_id) == 0) {
                match_pos = i;
                break;
            }
        }
        if (match_pos < b->history_count) {
            for (size_t i = match_pos + 1U; i < b->history_count; i++) {
                size_t slot = (b->history_head + i) % b->history_cap;
                isurus_sse_sub_enqueue_locked(b, sub, &b->history[slot]);
            }
        }
    }

    sub->next = b->subs;
    b->subs = sub;
    b->sub_count++;

    isurus_sse_broker_unlock(b);
    *out_sub = sub;
    return ISURUS_SSE_OK;
}

static inline int isurus_sse_broker_poll(isurus_sse_broker* b,
                                         isurus_sse_sub* sub,
                                         isurus_sse_msg* out_msg) {
    if (!b || !b->initialized || !sub || !out_msg) return ISURUS_SSE_ERR_BAD_ARG;
    memset(out_msg, 0, sizeof(*out_msg));

    isurus_sse_broker_lock(b);
    if (sub->count > 0U) {
        *out_msg = sub->queue[sub->head];
        memset(&sub->queue[sub->head], 0, sizeof(isurus_sse_msg));
        sub->head = (sub->head + 1U) % sub->cap;
        sub->count--;
        isurus_sse_broker_unlock(b);
        return ISURUS_SSE_OK;
    }
    bool is_closed = (sub->closed || sub->detached || b->closed);
    isurus_sse_broker_unlock(b);
    return is_closed ? ISURUS_SSE_ERR_CLOSED : ISURUS_SSE_ERR_EMPTY;
}

static inline int isurus_sse_broker_wait(isurus_sse_broker* b,
                                         isurus_sse_sub* sub,
                                         isurus_sse_msg* out_msg,
                                         uint32_t timeout_ms) {
    if (!b || !b->initialized || !sub || !out_msg) return ISURUS_SSE_ERR_BAD_ARG;
    memset(out_msg, 0, sizeof(*out_msg));

    isurus_sse_broker_lock(b);

#ifdef _WIN32
    DWORD remaining = (DWORD)timeout_ms;
    while (sub->count == 0U && !sub->closed && !sub->detached && !b->closed) {
        DWORD start = GetTickCount();
        if (!SleepConditionVariableCS(&b->cv, &b->mu, remaining)) {
            if (GetLastError() == ERROR_TIMEOUT) {
                isurus_sse_broker_unlock(b);
                return ISURUS_SSE_ERR_TIMEOUT;
            }
            break;
        }
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= remaining) break;
        remaining -= elapsed;
    }
#else
    struct timespec deadline;
    (void)clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000U);
    deadline.tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    while (sub->count == 0U && !sub->closed && !sub->detached && !b->closed) {
        int wr = pthread_cond_timedwait(&b->cv, &b->mu, &deadline);
        if (wr == ETIMEDOUT) {
            isurus_sse_broker_unlock(b);
            return ISURUS_SSE_ERR_TIMEOUT;
        }
    }
#endif

    if (sub->count > 0U) {
        *out_msg = sub->queue[sub->head];
        memset(&sub->queue[sub->head], 0, sizeof(isurus_sse_msg));
        sub->head = (sub->head + 1U) % sub->cap;
        sub->count--;
        isurus_sse_broker_unlock(b);
        return ISURUS_SSE_OK;
    }

    bool is_closed = (sub->closed || sub->detached || b->closed);
    isurus_sse_broker_unlock(b);
    return is_closed ? ISURUS_SSE_ERR_CLOSED : ISURUS_SSE_ERR_TIMEOUT;
}

static inline uint64_t isurus_sse_sub_dropped(isurus_sse_broker* b, isurus_sse_sub* sub) {
    if (!b || !b->initialized || !sub) return 0ULL;
    isurus_sse_broker_lock(b);
    uint64_t d = sub->dropped;
    isurus_sse_broker_unlock(b);
    return d;
}

static inline void isurus_sse_broker_unsubscribe(isurus_sse_broker* b, isurus_sse_sub* sub) {
    if (!b || !b->initialized || !sub) return;

    isurus_sse_broker_lock(b);
    sub->closed = true;
    if (!sub->detached) {
        isurus_sse_sub** pp = &b->subs;
        while (*pp) {
            if (*pp == sub) {
                *pp = sub->next;
                b->sub_count--;
                break;
            }
            pp = &(*pp)->next;
        }
        sub->detached = true;
    }
    for (size_t i = 0U; i < sub->count; i++) {
        size_t idx = (sub->head + i) % sub->cap;
        isurus_sse_msg_free(&sub->queue[idx]);
    }
    sub->count = 0U;
    sub->head = 0U;
    isurus_sse_broker_broadcast(b);
    isurus_sse_broker_unlock(b);

    free(sub->queue);
    free(sub);
}

static inline void isurus_sse_broker_close(isurus_sse_broker* b) {
    if (!b || !b->initialized) return;
    isurus_sse_broker_lock(b);
    b->closed = true;
    for (isurus_sse_sub* sub = b->subs; sub != NULL; sub = sub->next) {
        sub->closed = true;
    }
    isurus_sse_broker_broadcast(b);
    isurus_sse_broker_unlock(b);
}

static inline void isurus_sse_broker_destroy(isurus_sse_broker* b) {
    if (!b || !b->initialized) return;
    isurus_sse_broker_close(b);

    isurus_sse_broker_lock(b);
    for (size_t i = 0U; i < b->history_count; i++) {
        size_t slot = (b->history_head + i) % b->history_cap;
        isurus_sse_msg_free(&b->history[slot]);
    }
    free(b->history);
    b->history = NULL;
    b->history_count = 0U;
    b->history_cap = 0U;
    b->subs = NULL;
    b->sub_count = 0U;
    isurus_sse_broker_unlock(b);

#ifdef _WIN32
    DeleteCriticalSection(&b->mu);
#else
    (void)pthread_cond_destroy(&b->cv);
    (void)pthread_mutex_destroy(&b->mu);
#endif
    b->initialized = false;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_SSE_H */
