/* Minimal ISO C99 libpq shim for Isurus FFI("pq") adapter. */
#include <libpq-fe.h>
#include <stdint.h>
#include <stddef.h>

int64_t isurus_pq_connectdb(const char *conninfo) {
    PGconn *c = PQconnectdb(conninfo ? conninfo : "");
    return (int64_t)(intptr_t)c;
}

int64_t isurus_pq_finish(int64_t handle) {
    if (handle != 0) PQfinish((PGconn *)(intptr_t)handle);
    return 0;
}

int64_t isurus_pq_status(int64_t handle) {
    if (handle == 0) return 1;
    return PQstatus((PGconn *)(intptr_t)handle) == CONNECTION_OK ? 0 : 1;
}

int64_t isurus_pq_exec_params_1_text(int64_t handle, const char *sql, const char *p1) {
    if (handle == 0 || !sql) return 0;
    const char *params[1] = { p1 };
    PGresult *r = PQexecParams(
        (PGconn *)(intptr_t)handle, sql, 1, NULL, params, NULL, NULL, 0);
    return (int64_t)(intptr_t)r;
}

int64_t isurus_pq_ntuples(int64_t res_h) {
    return res_h ? (int64_t)PQntuples((PGresult *)(intptr_t)res_h) : 0;
}

const char *isurus_pq_getvalue(int64_t res_h, int64_t row, int64_t col) {
    if (!res_h) return "";
    const char *v = PQgetvalue((PGresult *)(intptr_t)res_h, (int)row, (int)col);
    return v ? v : "";
}

int64_t isurus_pq_clear(int64_t res_h) {
    if (res_h) PQclear((PGresult *)(intptr_t)res_h);
    return 0;
}
