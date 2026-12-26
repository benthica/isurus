#ifndef ISURUS_LIVE_NET_BRIDGE_H
#define ISURUS_LIVE_NET_BRIDGE_H

/*
 * Isurus Wave 12 Track 1 — Live TCP Driver Bridge for `.isr` Built-ins
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, no -lm required, cross-OS POSIX/Darwin/Win32 guards.
 *
 * Wraps the Wave 11 live TCP C99 drivers:
 *   - isurus_pg_client.h       -> isurus_live_pg_query_str(...)
 *   - isurus_redis_client.h    -> isurus_live_redis_cmd_str(...)
 *   - isurus_http_client_live.h -> isurus_live_http_req_str(...)
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#ifndef ISURUS_PG_CLIENT_H
#include "isurus_pg_client.h"
#endif
#ifndef ISURUS_REDIS_CLIENT_H
#include "isurus_redis_client.h"
#endif
#ifndef ISURUS_HTTP_CLIENT_LIVE_H
#include "isurus_http_client_live.h"
#endif

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline char *isurus_lnet_dup_len(const char *s, size_t len) {
    char *out = (char *)malloc(len + 1u);
    if (!out) return NULL;
    if (len > 0u && s) {
        memcpy(out, s, len);
    }
    out[len] = '\0';
    return out;
}

static inline char *isurus_lnet_dup_cstr(const char *s) {
    if (!s) s = "";
    return isurus_lnet_dup_len(s, strlen(s));
}

static inline int isurus_lnet_streq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} isurus_lnet_buf_t;

static inline int isurus_lnet_buf_reserve(isurus_lnet_buf_t *b, size_t add) {
    if (b->oom) return -1;
    if (b->len + add + 1u <= b->cap) return 0;
    size_t new_cap = b->cap == 0u ? 256u : b->cap;
    while (new_cap < b->len + add + 1u) {
        if (new_cap > (SIZE_MAX / 2u)) {
            b->oom = 1;
            return -1;
        }
        new_cap *= 2u;
    }
    char *next = (char *)realloc(b->data, new_cap);
    if (!next) {
        b->oom = 1;
        return -1;
    }
    b->data = next;
    b->cap = new_cap;
    return 0;
}

static inline void isurus_lnet_buf_push_char(isurus_lnet_buf_t *b, char c) {
    if (isurus_lnet_buf_reserve(b, 1u) != 0) return;
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static inline void isurus_lnet_buf_push_str(isurus_lnet_buf_t *b, const char *s) {
    if (!s) return;
    size_t n = strlen(s);
    if (n == 0u) return;
    if (isurus_lnet_buf_reserve(b, n) != 0) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static inline void isurus_lnet_buf_push_json_str(isurus_lnet_buf_t *b, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    isurus_lnet_buf_push_char(b, '"');
    while (*p) {
        unsigned char c = *p++;
        if (c == '"') {
            isurus_lnet_buf_push_str(b, "\\\"");
        } else if (c == '\\') {
            isurus_lnet_buf_push_str(b, "\\\\");
        } else if (c == '\b') {
            isurus_lnet_buf_push_str(b, "\\b");
        } else if (c == '\f') {
            isurus_lnet_buf_push_str(b, "\\f");
        } else if (c == '\n') {
            isurus_lnet_buf_push_str(b, "\\n");
        } else if (c == '\r') {
            isurus_lnet_buf_push_str(b, "\\r");
        } else if (c == '\t') {
            isurus_lnet_buf_push_str(b, "\\t");
        } else if (c < 0x20u) {
            char esc[8];
            snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
            isurus_lnet_buf_push_str(b, esc);
        } else {
            isurus_lnet_buf_push_char(b, (char)c);
        }
    }
    isurus_lnet_buf_push_char(b, '"');
}

/*
 * Executes a live TCP PostgreSQL v3.0 Simple Query and returns a malloc'd
 * C string (JSON array of row objects when columns are returned, otherwise
 * the command tag). Sets *out_ok to 1 on success or 0 on error.
 */
static inline char *isurus_live_pg_query_str(
    const char *host,
    int64_t port,
    const char *user,
    const char *db,
    const char *sql,
    int *out_ok
) {
    isurus_pg_conn_t conn;
    isurus_pg_result_t res;
    isurus_lnet_buf_t out;
    int r;
    int c;

    if (out_ok) *out_ok = 0;
    if (!host || !user || !db || !sql || port < 1 || port > 65535) {
        return isurus_lnet_dup_cstr("pg_query: invalid arguments");
    }

    if (isurus_pg_connect(&conn, host, (uint16_t)port, user, db, NULL, 5000) != 0) {
        return isurus_lnet_dup_cstr(conn.last_error[0] ? conn.last_error : "pg_query: connect failed");
    }

    if (isurus_pg_query(&conn, sql, &res) != 0) {
        isurus_pg_close(&conn);
        return isurus_lnet_dup_cstr(res.error_msg[0] ? res.error_msg : "pg_query: query failed");
    }
    isurus_pg_close(&conn);

    if (out_ok) *out_ok = 1;
    if (res.col_count == 0 && res.row_count == 0) {
        return isurus_lnet_dup_cstr(res.command_tag[0] ? res.command_tag : "OK");
    }

    memset(&out, 0, sizeof(out));
    isurus_lnet_buf_push_char(&out, '[');
    for (r = 0; r < res.row_count; r++) {
        if (r > 0) isurus_lnet_buf_push_char(&out, ',');
        isurus_lnet_buf_push_char(&out, '{');
        for (c = 0; c < res.col_count; c++) {
            if (c > 0) isurus_lnet_buf_push_char(&out, ',');
            isurus_lnet_buf_push_json_str(&out, res.cols[c].name);
            isurus_lnet_buf_push_char(&out, ':');
            if (res.rows[r].is_null[c]) {
                isurus_lnet_buf_push_str(&out, "null");
            } else {
                isurus_lnet_buf_push_json_str(&out, res.rows[r].cells[c]);
            }
        }
        isurus_lnet_buf_push_char(&out, '}');
    }
    isurus_lnet_buf_push_char(&out, ']');

    if (out.oom || !out.data) {
        free(out.data);
        if (out_ok) *out_ok = 0;
        return isurus_lnet_dup_cstr("pg_query: out of memory");
    }
    return out.data;
}

/*
 * Executes a live TCP Redis/RESP3 command (`PING`, `SET`, `GET`, `INCR`,
 * `DEL`, `HSET`, `HGET`, or generic 1-3 arg command).
 * For `HSET`, pass `val` as `"field=value"`. For `HGET`, pass `val` as `"field"`.
 * Returns a malloc'd C string and sets *out_ok to 1 on success or 0 on error.
 */
static inline char *isurus_live_redis_cmd_str(
    const char *host,
    int64_t port,
    const char *cmd,
    const char *key,
    const char *val,
    int *out_ok
) {
    isurus_redis_conn_t conn;
    isurus_redis_reply_t rep;
    int rc = -1;

    if (out_ok) *out_ok = 0;
    if (!host || !cmd || cmd[0] == '\0' || port < 1 || port > 65535) {
        return isurus_lnet_dup_cstr("redis_cmd: invalid arguments");
    }

    if (isurus_redis_connect(&conn, host, (uint16_t)port, 5000) != 0) {
        return isurus_lnet_dup_cstr("redis_cmd: connect failed");
    }

    if (isurus_lnet_streq_ci(cmd, "PING")) {
        rc = isurus_redis_ping(&conn, &rep);
    } else if (isurus_lnet_streq_ci(cmd, "SET")) {
        if (!key || !val) {
            isurus_redis_close(&conn);
            return isurus_lnet_dup_cstr("redis_cmd: SET requires key and val");
        }
        rc = isurus_redis_set(&conn, key, val, &rep);
    } else if (isurus_lnet_streq_ci(cmd, "GET")) {
        if (!key) {
            isurus_redis_close(&conn);
            return isurus_lnet_dup_cstr("redis_cmd: GET requires key");
        }
        rc = isurus_redis_get(&conn, key, &rep);
    } else if (isurus_lnet_streq_ci(cmd, "INCR")) {
        if (!key) {
            isurus_redis_close(&conn);
            return isurus_lnet_dup_cstr("redis_cmd: INCR requires key");
        }
        rc = isurus_redis_incr(&conn, key, &rep);
    } else if (isurus_lnet_streq_ci(cmd, "HSET")) {
        const char *eq;
        if (!key || !val) {
            isurus_redis_close(&conn);
            return isurus_lnet_dup_cstr("redis_cmd: HSET requires key and field=value");
        }
        eq = strchr(val, '=');
        if (eq) {
            char *field = isurus_lnet_dup_len(val, (size_t)(eq - val));
            if (!field) {
                isurus_redis_close(&conn);
                return isurus_lnet_dup_cstr("redis_cmd: out of memory");
            }
            rc = isurus_redis_hset(&conn, key, field, eq + 1, &rep);
            free(field);
        } else {
            rc = isurus_redis_hset(&conn, key, val, "", &rep);
        }
    } else if (isurus_lnet_streq_ci(cmd, "HGET")) {
        if (!key || !val) {
            isurus_redis_close(&conn);
            return isurus_lnet_dup_cstr("redis_cmd: HGET requires key and field");
        }
        rc = isurus_redis_hget(&conn, key, val, &rep);
    } else {
        const char *argv[3];
        int argc = 1;
        argv[0] = cmd;
        if (key && key[0] != '\0') argv[argc++] = key;
        if (val && val[0] != '\0') argv[argc++] = val;
        rc = isurus_redis_cmd_argv(&conn, argc, argv, &rep);
    }

    isurus_redis_close(&conn);
    if (rc != 0) {
        return isurus_lnet_dup_cstr("redis_cmd: protocol or io error");
    }

    if (rep.kind == ISURUS_RESP_ERROR) {
        return isurus_lnet_dup_cstr(rep.str_val[0] ? rep.str_val : "redis_cmd: server error");
    }
    if (out_ok) *out_ok = 1;
    if (rep.kind == ISURUS_RESP_INT) {
        char num[64];
        snprintf(num, sizeof(num), "%lld", (long long)rep.int_val);
        return isurus_lnet_dup_cstr(num);
    }
    if (rep.kind == ISURUS_RESP_NULL) {
        return isurus_lnet_dup_cstr("(nil)");
    }
    return isurus_lnet_dup_cstr(rep.str_val);
}

/*
 * Executes a live TCP HTTP/1.1 request via isurus_http_client_live.h.
 * Enforces CRLF rejection always and SSRF private-IP guard except for
 * explicit literal loopback "127.0.0.1".
 */
static inline char *isurus_live_http_req_str(
    const char *host,
    int64_t port,
    const char *method,
    const char *path,
    const char *extra_headers,
    const char *body,
    int *out_ok
) {
    isurus_http_resp_t resp;
    int block_private;
    int rc;

    if (out_ok) *out_ok = 0;
    if (!host || !method || !path || port < 1 || port > 65535) {
        return isurus_lnet_dup_cstr("http_live_request: invalid arguments");
    }

    block_private = (strcmp(host, "127.0.0.1") == 0) ? 0 : 1;
    rc = isurus_http_request(
        host,
        (uint16_t)port,
        method,
        path,
        extra_headers,
        body,
        block_private,
        5000,
        &resp
    );
    if (rc == -2) {
        return isurus_lnet_dup_cstr("http_live_request: SSRF blocked private IP");
    }
    if (rc == -3) {
        return isurus_lnet_dup_cstr("http_live_request: CRLF injection rejected");
    }
    if (rc != 0) {
        return isurus_lnet_dup_cstr("http_live_request: request failed");
    }
    if (out_ok) *out_ok = 1;
    return isurus_lnet_dup_len(resp.body, resp.body_len);
}

#endif /* ISURUS_LIVE_NET_BRIDGE_H */
