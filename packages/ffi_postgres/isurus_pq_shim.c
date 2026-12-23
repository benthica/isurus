/*
 * isurus_pq_shim.c — Hardened ISO C99 shim for packages/ffi_postgres/lib.isr.
 *
 * Implements all 15 `extern fn isurus_pq_*` symbols declared in lib.isr:
 *   1. isurus_pq_connectdb
 *   2. isurus_pq_finish
 *   3. isurus_pq_status
 *   4. isurus_pq_error_message
 *   5. isurus_pq_exec_params_0
 *   6. isurus_pq_exec_params_1_text
 *   7. isurus_pq_exec_params_2_text
 *   8. isurus_pq_exec_params_1_int64
 *   9. isurus_pq_result_status
 *  10. isurus_pq_result_error_message
 *  11. isurus_pq_ntuples
 *  12. isurus_pq_nfields
 *  13. isurus_pq_getvalue
 *  14. isurus_pq_clear
 *  15. isurus_pq_lib_version
 *
 * Security & hardening properties:
 *   - Strict ISO C99 (-std=c99 -Wall -Wextra -Wpedantic -Werror).
 *   - No raw PQexec or SQL string concatenation; every query executes via PQexecParams.
 *   - Null-pointer and bounds guards on all handles, strings, and row/column indices.
 *   - Safe pointer <-> int64_t handle conversions via uintptr_t/intptr_t.
 *   - Defaults TLS mode to sslmode=verify-full when ISURUS_PG_SSLMODE_VERIFY_DEFAULT != 0
 *     and the caller has not explicitly specified sslmode in conninfo.
 */

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libpq-fe.h>

#ifndef ISURUS_PG_SSLMODE_VERIFY_DEFAULT
#define ISURUS_PG_SSLMODE_VERIFY_DEFAULT 1
#endif

/* Compile-time guarantee that opaque libpq pointers fit in Isurus i64 handles. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(void *) <= sizeof(int64_t), "pointer must fit in int64_t");
#elif defined(__GNUC__) || defined(__clang__)
__extension__ _Static_assert(sizeof(void *) <= sizeof(int64_t), "pointer must fit in int64_t");
#else
typedef char isurus_pq_ptr_fits_i64[(sizeof(void *) <= sizeof(int64_t)) ? 1 : -1];
#endif

static int64_t pgconn_to_handle(PGconn *conn) {
    if (conn == NULL) {
        return 0;
    }
    return (int64_t)(intptr_t)(uintptr_t)conn;
}

static PGconn *handle_to_pgconn(int64_t handle) {
    if (handle == 0) {
        return NULL;
    }
    return (PGconn *)(uintptr_t)(intptr_t)handle;
}

static int64_t pgres_to_handle(PGresult *res) {
    if (res == NULL) {
        return 0;
    }
    return (int64_t)(intptr_t)(uintptr_t)res;
}

static PGresult *handle_to_pgres(int64_t handle) {
    if (handle == 0) {
        return NULL;
    }
    return (PGresult *)(uintptr_t)(intptr_t)handle;
}

#if ISURUS_PG_SSLMODE_VERIFY_DEFAULT

static int starts_with_ci(const char *s, const char *prefix) {
    size_t i = 0;
    while (prefix[i] != '\0') {
        unsigned char cs = (unsigned char)s[i];
        unsigned char cp = (unsigned char)prefix[i];
        if (cs == '\0' || tolower(cs) != tolower(cp)) {
            return 0;
        }
        i++;
    }
    return 1;
}

static int is_pg_uri(const char *conninfo) {
    return starts_with_ci(conninfo, "postgresql://") ||
           starts_with_ci(conninfo, "postgres://");
}

static int conninfo_has_sslmode(const char *conninfo, int uri_mode) {
    const char *p = conninfo;
    const char *key = "sslmode=";
    int in_quote = 0;

    while (*p != '\0') {
        if (uri_mode && *p == '#') {
            break;
        }
        if (!uri_mode) {
            if (in_quote) {
                if (*p == '\\' && p[1] != '\0') {
                    p += 2;
                    continue;
                }
                if (*p == '\'') {
                    in_quote = 0;
                }
                p++;
                continue;
            }
            if (*p == '\'') {
                in_quote = 1;
                p++;
                continue;
            }
        }
        if (starts_with_ci(p, key)) {
            if (p == conninfo) {
                return 1;
            }
            if (uri_mode) {
                if (p[-1] == '?' || p[-1] == '&') {
                    return 1;
                }
            } else {
                if (isspace((unsigned char)p[-1])) {
                    return 1;
                }
            }
        }
        p++;
    }
    return 0;
}

/*
 * Returns a newly allocated conninfo string with sslmode=verify-full appended
 * when not already present, or NULL on allocation failure.
 * Caller must free() the returned buffer.
 */
static char *with_default_sslmode(const char *conninfo) {
    static const char kv_suffix[] = " sslmode=verify-full";
    static const char uri_q_suffix[] = "?sslmode=verify-full";
    static const char uri_amp_suffix[] = "&sslmode=verify-full";
    static const char bare_default[] = "sslmode=verify-full";

    int uri_mode = 0;
    size_t len = strlen(conninfo);
    char *out = NULL;

    if (len == 0) {
        size_t n = sizeof(bare_default);
        out = (char *)malloc(n);
        if (out != NULL) {
            memcpy(out, bare_default, n);
        }
        return out;
    }

    uri_mode = is_pg_uri(conninfo);
    if (conninfo_has_sslmode(conninfo, uri_mode)) {
        return NULL;
    }

    if (uri_mode) {
        const char *hash = strchr(conninfo, '#');
        const char *q = strchr(conninfo, '?');
        int has_query = (q != NULL && (hash == NULL || q < hash));
        const char *suffix = has_query ? uri_amp_suffix : uri_q_suffix;
        size_t suffix_len = strlen(suffix);
        size_t prefix_len = (hash != NULL) ? (size_t)(hash - conninfo) : len;
        size_t tail_len = len - prefix_len;

        if (len > SIZE_MAX - suffix_len - 1) {
            return NULL;
        }
        out = (char *)malloc(len + suffix_len + 1);
        if (out == NULL) {
            return NULL;
        }
        memcpy(out, conninfo, prefix_len);
        memcpy(out + prefix_len, suffix, suffix_len);
        if (tail_len > 0) {
            memcpy(out + prefix_len + suffix_len, hash, tail_len);
        }
        out[len + suffix_len] = '\0';
        return out;
    } else {
        size_t suffix_len = sizeof(kv_suffix) - 1;
        if (len > SIZE_MAX - suffix_len - 1) {
            return NULL;
        }
        out = (char *)malloc(len + suffix_len + 1);
        if (out == NULL) {
            return NULL;
        }
        memcpy(out, conninfo, len);
        memcpy(out + len, kv_suffix, suffix_len + 1);
        return out;
    }
}

#endif /* ISURUS_PG_SSLMODE_VERIFY_DEFAULT */

int64_t isurus_pq_connectdb(const char *conninfo) {
    PGconn *conn = NULL;

    if (conninfo == NULL) {
        return 0;
    }

#if ISURUS_PG_SSLMODE_VERIFY_DEFAULT
    {
        int uri_mode = is_pg_uri(conninfo);
        if (conninfo[0] == '\0' || !conninfo_has_sslmode(conninfo, uri_mode)) {
            char *effective = with_default_sslmode(conninfo);
            if (effective == NULL) {
                /* Fail closed on allocation error rather than downgrading TLS. */
                return 0;
            }
            conn = PQconnectdb(effective);
            free(effective);
            return pgconn_to_handle(conn);
        }
    }
#endif

    conn = PQconnectdb(conninfo);
    return pgconn_to_handle(conn);
}

int64_t isurus_pq_finish(int64_t conn) {
    PGconn *c = handle_to_pgconn(conn);
    if (c != NULL) {
        PQfinish(c);
    }
    return 0;
}

int64_t isurus_pq_status(int64_t conn) {
    PGconn *c = handle_to_pgconn(conn);
    if (c == NULL) {
        return (int64_t)CONNECTION_BAD;
    }
    return (int64_t)PQstatus(c);
}

const char *isurus_pq_error_message(int64_t conn) {
    PGconn *c = handle_to_pgconn(conn);
    const char *msg = NULL;

    if (c == NULL) {
        return "";
    }
    msg = PQerrorMessage(c);
    return (msg != NULL) ? msg : "";
}

int64_t isurus_pq_exec_params_0(int64_t conn, const char *sql) {
    PGconn *c = handle_to_pgconn(conn);
    PGresult *res = NULL;

    if (c == NULL || sql == NULL) {
        return 0;
    }
    res = PQexecParams(c, sql, 0, NULL, NULL, NULL, NULL, 0);
    return pgres_to_handle(res);
}

int64_t isurus_pq_exec_params_1_text(int64_t conn, const char *sql, const char *p1) {
    PGconn *c = handle_to_pgconn(conn);
    const char *param_values[1];
    PGresult *res = NULL;

    if (c == NULL || sql == NULL) {
        return 0;
    }
    param_values[0] = (p1 != NULL) ? p1 : "";
    res = PQexecParams(c, sql, 1, NULL, param_values, NULL, NULL, 0);
    return pgres_to_handle(res);
}

int64_t isurus_pq_exec_params_2_text(int64_t conn,
                                     const char *sql,
                                     const char *p1,
                                     const char *p2) {
    PGconn *c = handle_to_pgconn(conn);
    const char *param_values[2];
    PGresult *res = NULL;

    if (c == NULL || sql == NULL) {
        return 0;
    }
    param_values[0] = (p1 != NULL) ? p1 : "";
    param_values[1] = (p2 != NULL) ? p2 : "";
    res = PQexecParams(c, sql, 2, NULL, param_values, NULL, NULL, 0);
    return pgres_to_handle(res);
}

int64_t isurus_pq_exec_params_1_int64(int64_t conn, const char *sql, int64_t p1) {
    PGconn *c = handle_to_pgconn(conn);
    char num_buf[32];
    const char *param_values[1];
    int n = 0;
    PGresult *res = NULL;

    if (c == NULL || sql == NULL) {
        return 0;
    }
    n = snprintf(num_buf, sizeof(num_buf), "%" PRId64, p1);
    if (n < 0 || (size_t)n >= sizeof(num_buf)) {
        return 0;
    }
    param_values[0] = num_buf;
    res = PQexecParams(c, sql, 1, NULL, param_values, NULL, NULL, 0);
    return pgres_to_handle(res);
}

int64_t isurus_pq_result_status(int64_t res) {
    PGresult *r = handle_to_pgres(res);
    if (r == NULL) {
        return (int64_t)PGRES_FATAL_ERROR;
    }
    return (int64_t)PQresultStatus(r);
}

const char *isurus_pq_result_error_message(int64_t res) {
    PGresult *r = handle_to_pgres(res);
    const char *msg = NULL;

    if (r == NULL) {
        return "";
    }
    msg = PQresultErrorMessage(r);
    return (msg != NULL) ? msg : "";
}

int64_t isurus_pq_ntuples(int64_t res) {
    PGresult *r = handle_to_pgres(res);
    if (r == NULL) {
        return 0;
    }
    return (int64_t)PQntuples(r);
}

int64_t isurus_pq_nfields(int64_t res) {
    PGresult *r = handle_to_pgres(res);
    if (r == NULL) {
        return 0;
    }
    return (int64_t)PQnfields(r);
}

const char *isurus_pq_getvalue(int64_t res, int64_t row, int64_t col) {
    PGresult *r = handle_to_pgres(res);
    int nrows = 0;
    int ncols = 0;
    const char *val = NULL;

    if (r == NULL || row < 0 || col < 0) {
        return "";
    }
    if (row > (int64_t)INT_MAX || col > (int64_t)INT_MAX) {
        return "";
    }
    nrows = PQntuples(r);
    ncols = PQnfields(r);
    if ((int)row >= nrows || (int)col >= ncols) {
        return "";
    }
    val = PQgetvalue(r, (int)row, (int)col);
    return (val != NULL) ? val : "";
}

int64_t isurus_pq_clear(int64_t res) {
    PGresult *r = handle_to_pgres(res);
    if (r != NULL) {
        PQclear(r);
    }
    return 0;
}

int64_t isurus_pq_lib_version(void) {
    return (int64_t)PQlibVersion();
}
