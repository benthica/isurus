/*
 * Hardened native C99 shim for Isurus packages/ffi_sqlite.
 *
 * NOTE: libsqlite3-dev (/usr/include/sqlite3.h) is not installed on the build VM.
 * This file is verified against a local stub header under -std=c99 -Wall -Wextra
 * -Wpedantic -Werror and is intended to be compiled and linked against -lsqlite3
 * in CI:
 *   cc -std=c99 -O2 -Wall -Wextra -Wpedantic \
 *      -DSQLITE_OMIT_LOAD_EXTENSION=1 -DSQLITE_DQS=0 \
 *      <emitted>.c isurus_sqlite3_shim.c -lsqlite3 -o <bin>
 */

#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sqlite3.h>

typedef const char* isurus_str;

/*
 * Compile-time guarantee that opaque SQLite pointers fit in Isurus i64 handles.
 */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(void*) <= sizeof(int64_t), "pointer must fit in int64_t");
#elif defined(__GNUC__) || defined(__clang__)
__extension__ _Static_assert(sizeof(void*) <= sizeof(int64_t), "pointer must fit in int64_t");
#else
typedef char isurus_sqlite3_ptr_fits_i64[(sizeof(void*) <= sizeof(int64_t)) ? 1 : -1];
#endif

/*
 * Prefer sqlite3_close_v2 when available (SQLite >= 3.7.14) so closing a
 * connection while statements remain unfinalized defers deallocation rather
 * than returning SQLITE_BUSY and leaking the handle.
 */
static int isurus_sqlite3_close_db(sqlite3* db) {
#if defined(SQLITE_VERSION_NUMBER) && SQLITE_VERSION_NUMBER >= 3007014
    return sqlite3_close_v2(db);
#else
    return sqlite3_close(db);
#endif
}

/*
 * Check that an Isurus i64 handle safely fits into a C pointer and is non-zero.
 */
static sqlite3* isurus_to_db(int64_t conn) {
    if (conn == 0) {
        return NULL;
    }
    return (sqlite3*)(intptr_t)conn;
}

static sqlite3_stmt* isurus_to_stmt(int64_t stmt) {
    if (stmt == 0) {
        return NULL;
    }
    return (sqlite3_stmt*)(intptr_t)stmt;
}

/*
 * 11 existing externs matching packages/ffi_sqlite/lib.isr.
 */

int64_t isurus_sqlite3_open(isurus_str path) {
    sqlite3* db = NULL;
    int rc;

    if (path == NULL || path[0] == '\0') {
        return 0;
    }

    rc = sqlite3_open(path, &db);
    if (rc != SQLITE_OK) {
        if (db != NULL) {
            (void)isurus_sqlite3_close_db(db);
        }
        return 0;
    }

    /*
     * Disable dynamic extension loading at runtime even if the linked system
     * libsqlite3 was built without SQLITE_OMIT_LOAD_EXTENSION.
     */
#ifdef SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
    rc = sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, (int*)NULL);
    /*
     * A library built without extension support (as on macOS) answers this
     * with an error, and has nothing to disable.
     */
    if (rc != SQLITE_OK && !sqlite3_compileoption_used("OMIT_LOAD_EXTENSION")) {
        (void)isurus_sqlite3_close_db(db);
        return 0;
    }
#endif

    /*
     * Defense-in-depth: disable double-quoted string literals at runtime when
     * supported by the linked SQLite version.
     */
#ifdef SQLITE_DBCONFIG_DQS_DML
    (void)sqlite3_db_config(db, SQLITE_DBCONFIG_DQS_DML, 0, (int*)NULL);
#endif
#ifdef SQLITE_DBCONFIG_DQS_DDL
    (void)sqlite3_db_config(db, SQLITE_DBCONFIG_DQS_DDL, 0, (int*)NULL);
#endif

    return (int64_t)(intptr_t)db;
}

int64_t isurus_sqlite3_close(int64_t conn) {
    sqlite3* db = isurus_to_db(conn);
    if (db == NULL) {
        return (int64_t)SQLITE_OK;
    }
    return (int64_t)isurus_sqlite3_close_db(db);
}

int64_t isurus_sqlite3_prepare(int64_t conn, isurus_str sql) {
    sqlite3* db = isurus_to_db(conn);
    sqlite3_stmt* stmt = NULL;
    size_t sql_len;
    int rc;

    if (db == NULL || sql == NULL) {
        return 0;
    }

    sql_len = strlen(sql);
    if (sql_len >= (size_t)INT_MAX) {
        return 0;
    }

    rc = sqlite3_prepare_v2(db, sql, (int)sql_len + 1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        if (stmt != NULL) {
            (void)sqlite3_finalize(stmt);
        }
        return 0;
    }
    return (int64_t)(intptr_t)stmt;
}

int64_t isurus_sqlite3_finalize(int64_t stmt) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    if (s == NULL) {
        return (int64_t)SQLITE_OK;
    }
    return (int64_t)sqlite3_finalize(s);
}

int64_t isurus_sqlite3_bind_int64(int64_t stmt, int64_t index, int64_t value) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    if (s == NULL) {
        return (int64_t)SQLITE_MISUSE;
    }
    if (index < 1 || index > (int64_t)INT_MAX) {
        return (int64_t)SQLITE_RANGE;
    }
    return (int64_t)sqlite3_bind_int64(s, (int)index, (sqlite3_int64)value);
}

int64_t isurus_sqlite3_bind_text(int64_t stmt, int64_t index, isurus_str value) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    size_t len;

    if (s == NULL) {
        return (int64_t)SQLITE_MISUSE;
    }
    if (index < 1 || index > (int64_t)INT_MAX) {
        return (int64_t)SQLITE_RANGE;
    }
    if (value == NULL) {
        return (int64_t)sqlite3_bind_null(s, (int)index);
    }

    len = strlen(value);
    if (len > (size_t)INT_MAX) {
        return (int64_t)SQLITE_TOOBIG;
    }
    return (int64_t)sqlite3_bind_text(s, (int)index, value, (int)len, SQLITE_TRANSIENT);
}

int64_t isurus_sqlite3_step(int64_t stmt) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    if (s == NULL) {
        return (int64_t)SQLITE_MISUSE;
    }
    return (int64_t)sqlite3_step(s);
}

int64_t isurus_sqlite3_changes(int64_t conn) {
    sqlite3* db = isurus_to_db(conn);
    if (db == NULL) {
        return 0;
    }
    return (int64_t)sqlite3_changes(db);
}

int64_t isurus_sqlite3_last_insert_rowid(int64_t conn) {
    sqlite3* db = isurus_to_db(conn);
    if (db == NULL) {
        return 0;
    }
    return (int64_t)sqlite3_last_insert_rowid(db);
}

int64_t isurus_sqlite3_errcode(int64_t conn) {
    sqlite3* db = isurus_to_db(conn);
    if (db == NULL) {
        return (int64_t)SQLITE_MISUSE;
    }
    return (int64_t)sqlite3_errcode(db);
}

int64_t isurus_sqlite3_version_number(void) {
    return (int64_t)sqlite3_libversion_number();
}

/*
 * Additional helpers for column readback, statement reset, and error messages.
 *
 * Lifetime / ABI notes:
 *   - Column indices are 0-based (unlike bind indices, which are 1-based).
 *   - Strings returned by isurus_sqlite3_column_text and isurus_sqlite3_errmsg
 *     are owned by SQLite and must NEVER be freed by the caller.
 *     * column_text is invalidated by the next step(), reset(), finalize(), or
 *       type-converting column call on the same statement.
 *     * errmsg is invalidated by the next SQLite API call on the same
 *       connection or by close().
 */

int64_t isurus_sqlite3_column_int64(int64_t stmt, int64_t index) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    int col_count;

    if (s == NULL) {
        return 0;
    }
    col_count = sqlite3_column_count(s);
    if (index < 0 || index >= (int64_t)col_count) {
        return 0;
    }
    return (int64_t)sqlite3_column_int64(s, (int)index);
}

isurus_str isurus_sqlite3_column_text(int64_t stmt, int64_t index) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    int col_count;
    const unsigned char* text;

    if (s == NULL) {
        return "";
    }
    col_count = sqlite3_column_count(s);
    if (index < 0 || index >= (int64_t)col_count) {
        return "";
    }
    text = sqlite3_column_text(s, (int)index);
    if (text == NULL) {
        return "";
    }
    return (const char*)text;
}

int64_t isurus_sqlite3_column_count(int64_t stmt) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    if (s == NULL) {
        return 0;
    }
    return (int64_t)sqlite3_column_count(s);
}

int64_t isurus_sqlite3_reset(int64_t stmt) {
    sqlite3_stmt* s = isurus_to_stmt(stmt);
    if (s == NULL) {
        return (int64_t)SQLITE_MISUSE;
    }
    return (int64_t)sqlite3_reset(s);
}

isurus_str isurus_sqlite3_errmsg(int64_t conn) {
    sqlite3* db = isurus_to_db(conn);
    const char* msg;

    if (db == NULL) {
        return "invalid sqlite3 connection handle";
    }
    msg = sqlite3_errmsg(db);
    if (msg == NULL) {
        return "";
    }
    return msg;
}
