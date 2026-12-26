#ifndef ISURUS_CONFIG_H
#define ISURUS_CONFIG_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by configuration operations. */
typedef enum {
    ISURUS_CFG_OK = 0,
    ISURUS_CFG_ERR_MISSING = 1,
    ISURUS_CFG_ERR_TYPE = 2,
    ISURUS_CFG_ERR_RANGE = 3,
    ISURUS_CFG_ERR_SYNTAX = 4,
    ISURUS_CFG_ERR_IO = 5,
    ISURUS_CFG_ERR_NOMEM = 6,
    ISURUS_CFG_ERR_INVALID_ARG = 7
} isurus_cfg_status_t;

/* Layered precedence order: DEFAULT < ENV_FILE < ENV_VAR. */
typedef enum {
    ISURUS_CFG_SRC_DEFAULT = 0,
    ISURUS_CFG_SRC_ENV_FILE = 1,
    ISURUS_CFG_SRC_ENV_VAR = 2
} isurus_cfg_source_t;

/* Schema value types. */
typedef enum {
    ISURUS_CFG_TYPE_STR = 0,
    ISURUS_CFG_TYPE_I64 = 1,
    ISURUS_CFG_TYPE_BOOL = 2,
    ISURUS_CFG_TYPE_DURATION_MS = 3
} isurus_cfg_type_t;

/* Syntax or I/O error reported by .env parsing. */
typedef struct {
    int line;
    char message[128];
} isurus_cfg_error_t;

/* Single schema field descriptor. */
typedef struct {
    const char* key;
    isurus_cfg_type_t type;
    bool required;
    bool is_secret;
    bool has_range;
    int64_t min_val;
    int64_t max_val;
} isurus_cfg_schema_field_t;

/* Single validation diagnostic (never contains secret values). */
typedef struct {
    const char* key;
    isurus_cfg_status_t code;
    char message[128];
} isurus_cfg_diag_t;

/* Dynamic list of validation diagnostics. */
typedef struct {
    isurus_cfg_diag_t* items;
    size_t count;
    size_t cap;
} isurus_cfg_diags_t;

/* Internal key/value entry. */
typedef struct {
    char* key;
    char* value;
    size_t value_len;
    isurus_cfg_source_t source;
    bool is_secret;
} isurus_cfg_entry_t;

/* 12-Factor configuration store. */
typedef struct {
    isurus_cfg_entry_t* entries;
    size_t count;
    size_t cap;
    char** secret_keys;
    size_t secret_count;
    size_t secret_cap;
    void (*on_zeroize)(void* ptr, size_t len); /* Optional test hook. */
} isurus_cfg_t;

/* --- Internal utilities --- */

static inline void isurus_cfg_zeroize(void* ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

static inline void isurus_cfg_wipe_buf(const isurus_cfg_t* cfg, void* ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    if (cfg && cfg->on_zeroize) {
        cfg->on_zeroize(ptr, len);
    }
    isurus_cfg_zeroize(ptr, len);
}

static inline void isurus_cfg_set_err(isurus_cfg_error_t* err, int line, const char* msg) {
    if (!err) {
        return;
    }
    err->line = line;
    if (msg) {
        size_t n = strlen(msg);
        if (n >= sizeof(err->message)) {
            n = sizeof(err->message) - 1;
        }
        memcpy(err->message, msg, n);
        err->message[n] = '\0';
    } else {
        err->message[0] = '\0';
    }
}

static inline char* isurus_cfg_strndup(const char* s, size_t n) {
    char* copy = (char*)malloc(n + 1);
    if (!copy) {
        return NULL;
    }
    if (n > 0) {
        memcpy(copy, s, n);
    }
    copy[n] = '\0';
    return copy;
}

static inline char* isurus_cfg_strdup(const char* s) {
    return s ? isurus_cfg_strndup(s, strlen(s)) : NULL;
}

static inline bool isurus_cfg_is_key_start(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static inline bool isurus_cfg_is_key_char(unsigned char c) {
    return isurus_cfg_is_key_start(c) || (c >= '0' && c <= '9') || c == '.' || c == '-';
}

static inline bool isurus_cfg_is_secret_key_registered(const isurus_cfg_t* cfg, const char* key) {
    for (size_t i = 0; i < cfg->secret_count; i++) {
        if (strcmp(cfg->secret_keys[i], key) == 0) {
            return true;
        }
    }
    return false;
}

static inline isurus_cfg_entry_t* isurus_cfg_find_entry(const isurus_cfg_t* cfg, const char* key) {
    if (!cfg || !key) {
        return NULL;
    }
    for (size_t i = 0; i < cfg->count; i++) {
        if (strcmp(cfg->entries[i].key, key) == 0) {
            return &cfg->entries[i];
        }
    }
    return NULL;
}

static inline bool isurus_cfg_streq_ci(const char* a, const char* b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/* --- Diagnostics lifecycle --- */

static inline void isurus_cfg_diags_init(isurus_cfg_diags_t* diags) {
    if (!diags) {
        return;
    }
    diags->items = NULL;
    diags->count = 0;
    diags->cap = 0;
}

static inline void isurus_cfg_diags_destroy(isurus_cfg_diags_t* diags) {
    if (!diags) {
        return;
    }
    free(diags->items);
    diags->items = NULL;
    diags->count = 0;
    diags->cap = 0;
}

static inline isurus_cfg_status_t isurus_cfg_diags_push(
    isurus_cfg_diags_t* diags,
    const char* key,
    isurus_cfg_status_t code,
    const char* message
) {
    if (!diags) {
        return ISURUS_CFG_OK;
    }
    if (diags->count == diags->cap) {
        size_t new_cap = diags->cap == 0 ? 8 : diags->cap * 2;
        isurus_cfg_diag_t* grown = (isurus_cfg_diag_t*)realloc(
            diags->items, new_cap * sizeof(isurus_cfg_diag_t)
        );
        if (!grown) {
            return ISURUS_CFG_ERR_NOMEM;
        }
        diags->items = grown;
        diags->cap = new_cap;
    }
    isurus_cfg_diag_t* d = &diags->items[diags->count++];
    d->key = key;
    d->code = code;
    size_t n = message ? strlen(message) : 0;
    if (n >= sizeof(d->message)) {
        n = sizeof(d->message) - 1;
    }
    if (n > 0) {
        memcpy(d->message, message, n);
    }
    d->message[n] = '\0';
    return ISURUS_CFG_OK;
}

/* --- Store lifecycle --- */

static inline void isurus_cfg_init(isurus_cfg_t* cfg) {
    if (!cfg) {
        return;
    }
    cfg->entries = NULL;
    cfg->count = 0;
    cfg->cap = 0;
    cfg->secret_keys = NULL;
    cfg->secret_count = 0;
    cfg->secret_cap = 0;
    cfg->on_zeroize = NULL;
}

static inline void isurus_cfg_destroy(isurus_cfg_t* cfg) {
    if (!cfg) {
        return;
    }
    for (size_t i = 0; i < cfg->count; i++) {
        if (cfg->entries[i].value) {
            if (cfg->entries[i].is_secret) {
                isurus_cfg_wipe_buf(cfg, cfg->entries[i].value, cfg->entries[i].value_len);
            }
            free(cfg->entries[i].value);
        }
        free(cfg->entries[i].key);
    }
    free(cfg->entries);
    for (size_t i = 0; i < cfg->secret_count; i++) {
        free(cfg->secret_keys[i]);
    }
    free(cfg->secret_keys);
    isurus_cfg_init(cfg);
}

static inline isurus_cfg_status_t isurus_cfg_mark_secret(isurus_cfg_t* cfg, const char* key) {
    if (!cfg || !key || key[0] == '\0') {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    isurus_cfg_entry_t* existing = isurus_cfg_find_entry(cfg, key);
    if (existing) {
        existing->is_secret = true;
    }
    if (isurus_cfg_is_secret_key_registered(cfg, key)) {
        return ISURUS_CFG_OK;
    }
    if (cfg->secret_count == cfg->secret_cap) {
        size_t new_cap = cfg->secret_cap == 0 ? 8 : cfg->secret_cap * 2;
        char** grown = (char**)realloc(cfg->secret_keys, new_cap * sizeof(char*));
        if (!grown) {
            return ISURUS_CFG_ERR_NOMEM;
        }
        cfg->secret_keys = grown;
        cfg->secret_cap = new_cap;
    }
    char* dup = isurus_cfg_strdup(key);
    if (!dup) {
        return ISURUS_CFG_ERR_NOMEM;
    }
    cfg->secret_keys[cfg->secret_count++] = dup;
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_set_with_source(
    isurus_cfg_t* cfg,
    const char* key,
    const char* value,
    size_t value_len,
    isurus_cfg_source_t source,
    bool is_secret
) {
    if (!cfg || !key || key[0] == '\0' || !value) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    bool secret = is_secret || isurus_cfg_is_secret_key_registered(cfg, key);
    if (is_secret) {
        isurus_cfg_status_t ms = isurus_cfg_mark_secret(cfg, key);
        if (ms != ISURUS_CFG_OK) {
            return ms;
        }
    }
    isurus_cfg_entry_t* existing = isurus_cfg_find_entry(cfg, key);
    if (existing) {
        if (secret) {
            existing->is_secret = true;
        }
        if (source < existing->source) {
            return ISURUS_CFG_OK;
        }
        char* new_val = isurus_cfg_strndup(value, value_len);
        if (!new_val) {
            return ISURUS_CFG_ERR_NOMEM;
        }
        if (existing->value) {
            if (existing->is_secret) {
                isurus_cfg_wipe_buf(cfg, existing->value, existing->value_len);
            }
            free(existing->value);
        }
        existing->value = new_val;
        existing->value_len = value_len;
        existing->source = source;
        return ISURUS_CFG_OK;
    }
    if (cfg->count == cfg->cap) {
        size_t new_cap = cfg->cap == 0 ? 16 : cfg->cap * 2;
        isurus_cfg_entry_t* grown = (isurus_cfg_entry_t*)realloc(
            cfg->entries, new_cap * sizeof(isurus_cfg_entry_t)
        );
        if (!grown) {
            return ISURUS_CFG_ERR_NOMEM;
        }
        cfg->entries = grown;
        cfg->cap = new_cap;
    }
    char* kdup = isurus_cfg_strdup(key);
    char* vdup = isurus_cfg_strndup(value, value_len);
    if (!kdup || !vdup) {
        free(kdup);
        free(vdup);
        return ISURUS_CFG_ERR_NOMEM;
    }
    isurus_cfg_entry_t* e = &cfg->entries[cfg->count++];
    e->key = kdup;
    e->value = vdup;
    e->value_len = value_len;
    e->source = source;
    e->is_secret = secret;
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_set_default(
    isurus_cfg_t* cfg,
    const char* key,
    const char* value
) {
    if (!value) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    return isurus_cfg_set_with_source(cfg, key, value, strlen(value), ISURUS_CFG_SRC_DEFAULT, false);
}

static inline isurus_cfg_status_t isurus_cfg_set_default_secret(
    isurus_cfg_t* cfg,
    const char* key,
    const char* value
) {
    if (!value) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    return isurus_cfg_set_with_source(cfg, key, value, strlen(value), ISURUS_CFG_SRC_DEFAULT, true);
}

static inline isurus_cfg_status_t isurus_cfg_load_env_var(isurus_cfg_t* cfg, const char* key) {
    if (!cfg || !key || key[0] == '\0') {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    const char* val = getenv(key);
    if (!val) {
        return ISURUS_CFG_OK;
    }
    return isurus_cfg_set_with_source(cfg, key, val, strlen(val), ISURUS_CFG_SRC_ENV_VAR, false);
}

static inline isurus_cfg_status_t isurus_cfg_load_env_overrides(
    isurus_cfg_t* cfg,
    const char* const* keys,
    size_t key_count
) {
    if (!cfg || (!keys && key_count > 0)) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < key_count; i++) {
        isurus_cfg_status_t st = isurus_cfg_load_env_var(cfg, keys[i]);
        if (st != ISURUS_CFG_OK) {
            return st;
        }
    }
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_load_env_for_schema(
    isurus_cfg_t* cfg,
    const isurus_cfg_schema_field_t* schema,
    size_t schema_count
) {
    if (!cfg || (!schema && schema_count > 0)) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < schema_count; i++) {
        if (schema[i].is_secret) {
            isurus_cfg_status_t ms = isurus_cfg_mark_secret(cfg, schema[i].key);
            if (ms != ISURUS_CFG_OK) {
                return ms;
            }
        }
        isurus_cfg_status_t st = isurus_cfg_load_env_var(cfg, schema[i].key);
        if (st != ISURUS_CFG_OK) {
            return st;
        }
    }
    return ISURUS_CFG_OK;
}

/* --- .env parser --- */

static inline bool isurus_cfg_buf_append(char** buf, size_t* len, size_t* cap, char c) {
    if (*len + 1 >= *cap) {
        size_t new_cap = *cap == 0 ? 64 : *cap * 2;
        char* grown = (char*)realloc(*buf, new_cap);
        if (!grown) {
            return false;
        }
        *buf = grown;
        *cap = new_cap;
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = '\0';
    return true;
}

static inline isurus_cfg_status_t isurus_cfg_load_env_str(
    isurus_cfg_t* cfg,
    const char* content,
    size_t content_len,
    isurus_cfg_error_t* err
) {
    if (!cfg || (!content && content_len > 0)) {
        isurus_cfg_set_err(err, 0, "invalid argument");
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    isurus_cfg_set_err(err, 0, "");

    size_t pos = 0;
    int line_no = 1;
    while (pos < content_len) {
        size_t line_start = pos;
        while (pos < content_len && content[pos] != '\n' && content[pos] != '\r') {
            pos++;
        }
        size_t line_end = pos;
        if (pos < content_len) {
            if (content[pos] == '\r' && pos + 1 < content_len && content[pos + 1] == '\n') {
                pos += 2;
            } else {
                pos += 1;
            }
        }

        const char* p = content + line_start;
        const char* end = content + line_end;

        /* Skip leading horizontal whitespace. */
        while (p < end && (*p == ' ' || *p == '\t')) {
            p++;
        }

        /* Skip blank lines and comment lines. */
        if (p == end || *p == '#') {
            line_no++;
            continue;
        }

        /* Optional leading `export ` prefix. */
        if ((size_t)(end - p) >= 7 && memcmp(p, "export", 6) == 0 && (p[6] == ' ' || p[6] == '\t')) {
            p += 6;
            while (p < end && (*p == ' ' || *p == '\t')) {
                p++;
            }
            if (p == end) {
                isurus_cfg_set_err(err, line_no, "expected KEY=VALUE after export");
                return ISURUS_CFG_ERR_SYNTAX;
            }
        }

        /* Parse key. */
        if (!isurus_cfg_is_key_start((unsigned char)*p)) {
            isurus_cfg_set_err(err, line_no, "invalid key name");
            return ISURUS_CFG_ERR_SYNTAX;
        }
        const char* key_start = p;
        while (p < end && isurus_cfg_is_key_char((unsigned char)*p)) {
            p++;
        }
        const char* key_end = p;

        while (p < end && (*p == ' ' || *p == '\t')) {
            p++;
        }
        if (p == end || *p != '=') {
            isurus_cfg_set_err(err, line_no, "expected '=' after key");
            return ISURUS_CFG_ERR_SYNTAX;
        }
        p++; /* skip '=' */

        while (p < end && (*p == ' ' || *p == '\t')) {
            p++;
        }

        char* key = isurus_cfg_strndup(key_start, (size_t)(key_end - key_start));
        if (!key) {
            isurus_cfg_set_err(err, line_no, "out of memory");
            return ISURUS_CFG_ERR_NOMEM;
        }

        char* val = NULL;
        size_t val_len = 0;
        size_t val_cap = 0;
        if (!isurus_cfg_buf_append(&val, &val_len, &val_cap, '\0')) {
            free(key);
            isurus_cfg_set_err(err, line_no, "out of memory");
            return ISURUS_CFG_ERR_NOMEM;
        }
        val_len = 0;
        val[0] = '\0';

        if (p < end && (*p == '"' || *p == '\'')) {
            char quote = *p++;
            bool closed = false;
            while (p < end) {
                char c = *p++;
                if (c == '\\' && quote == '"') {
                    if (p == end) {
                        isurus_cfg_zeroize(val, val_cap);
                        free(val);
                        free(key);
                        isurus_cfg_set_err(err, line_no, "trailing backslash in double-quoted value");
                        return ISURUS_CFG_ERR_SYNTAX;
                    }
                    char esc = *p++;
                    char out_c;
                    if (esc == 'n') {
                        out_c = '\n';
                    } else if (esc == 'r') {
                        out_c = '\r';
                    } else if (esc == 't') {
                        out_c = '\t';
                    } else if (esc == '"') {
                        out_c = '"';
                    } else if (esc == '\\') {
                        out_c = '\\';
                    } else {
                        isurus_cfg_zeroize(val, val_cap);
                        free(val);
                        free(key);
                        isurus_cfg_set_err(err, line_no, "unsupported escape sequence in double-quoted value");
                        return ISURUS_CFG_ERR_SYNTAX;
                    }
                    if (!isurus_cfg_buf_append(&val, &val_len, &val_cap, out_c)) {
                        isurus_cfg_zeroize(val, val_cap);
                        free(val);
                        free(key);
                        isurus_cfg_set_err(err, line_no, "out of memory");
                        return ISURUS_CFG_ERR_NOMEM;
                    }
                } else if (c == '\\' && quote == '\'' && p < end && (*p == '\'' || *p == '\\')) {
                    char out_c = *p++;
                    if (!isurus_cfg_buf_append(&val, &val_len, &val_cap, out_c)) {
                        isurus_cfg_zeroize(val, val_cap);
                        free(val);
                        free(key);
                        isurus_cfg_set_err(err, line_no, "out of memory");
                        return ISURUS_CFG_ERR_NOMEM;
                    }
                } else if (c == quote) {
                    closed = true;
                    break;
                } else {
                    if (!isurus_cfg_buf_append(&val, &val_len, &val_cap, c)) {
                        isurus_cfg_zeroize(val, val_cap);
                        free(val);
                        free(key);
                        isurus_cfg_set_err(err, line_no, "out of memory");
                        return ISURUS_CFG_ERR_NOMEM;
                    }
                }
            }
            if (!closed) {
                isurus_cfg_zeroize(val, val_cap);
                free(val);
                free(key);
                isurus_cfg_set_err(err, line_no, "unterminated quoted value");
                return ISURUS_CFG_ERR_SYNTAX;
            }
            /* Only whitespace and optional inline # comment allowed after closing quote. */
            while (p < end && (*p == ' ' || *p == '\t')) {
                p++;
            }
            if (p < end && *p != '#') {
                isurus_cfg_zeroize(val, val_cap);
                free(val);
                free(key);
                isurus_cfg_set_err(err, line_no, "unexpected characters after closing quote");
                return ISURUS_CFG_ERR_SYNTAX;
            }
        } else {
            /* Unquoted value: stop at inline '#' comment, trim trailing whitespace. */
            const char* val_start = p;
            const char* val_end = p;
            while (p < end) {
                if (*p == '#') {
                    break;
                }
                p++;
            }
            val_end = p;
            while (val_end > val_start && (val_end[-1] == ' ' || val_end[-1] == '\t')) {
                val_end--;
            }
            for (const char* q = val_start; q < val_end; q++) {
                if (!isurus_cfg_buf_append(&val, &val_len, &val_cap, *q)) {
                    isurus_cfg_zeroize(val, val_cap);
                    free(val);
                    free(key);
                    isurus_cfg_set_err(err, line_no, "out of memory");
                    return ISURUS_CFG_ERR_NOMEM;
                }
            }
        }

        isurus_cfg_status_t st = isurus_cfg_set_with_source(
            cfg, key, val, val_len, ISURUS_CFG_SRC_ENV_FILE, false
        );
        if (isurus_cfg_is_secret_key_registered(cfg, key)) {
            isurus_cfg_zeroize(val, val_cap);
        }
        free(val);
        free(key);
        if (st != ISURUS_CFG_OK) {
            isurus_cfg_set_err(err, line_no, "failed to store key");
            return st;
        }
        line_no++;
    }
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_load_env_file(
    isurus_cfg_t* cfg,
    const char* path,
    isurus_cfg_error_t* err
) {
    if (!cfg || !path) {
        isurus_cfg_set_err(err, 0, "invalid argument");
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    FILE* fp = fopen(path, "rb");
    if (!fp) {
        isurus_cfg_set_err(err, 0, "failed to open .env file");
        return ISURUS_CFG_ERR_IO;
    }
    char* buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    char chunk[1024];
    for (;;) {
        size_t n = fread(chunk, 1, sizeof(chunk), fp);
        if (n > 0) {
            if (len + n + 1 > cap) {
                size_t new_cap = cap == 0 ? 2048 : cap * 2;
                while (new_cap < len + n + 1) {
                    new_cap *= 2;
                }
                char* grown = (char*)realloc(buf, new_cap);
                if (!grown) {
                    isurus_cfg_zeroize(buf, cap);
                    free(buf);
                    fclose(fp);
                    isurus_cfg_set_err(err, 0, "out of memory");
                    return ISURUS_CFG_ERR_NOMEM;
                }
                buf = grown;
                cap = new_cap;
            }
            memcpy(buf + len, chunk, n);
            len += n;
        }
        if (n < sizeof(chunk)) {
            if (ferror(fp)) {
                isurus_cfg_zeroize(buf, cap);
                free(buf);
                fclose(fp);
                isurus_cfg_set_err(err, 0, "error reading .env file");
                return ISURUS_CFG_ERR_IO;
            }
            break;
        }
    }
    fclose(fp);
    isurus_cfg_zeroize(chunk, sizeof(chunk));
    if (buf) {
        buf[len] = '\0';
    }
    isurus_cfg_status_t st = isurus_cfg_load_env_str(cfg, buf ? buf : "", len, err);
    isurus_cfg_zeroize(buf, cap);
    free(buf);
    return st;
}

/* --- Strict typed parsers & getters --- */

static inline isurus_cfg_status_t isurus_cfg_parse_i64(
    const char* raw,
    int64_t min_val,
    int64_t max_val,
    int64_t* out
) {
    if (!raw || raw[0] == '\0' || !out) {
        return ISURUS_CFG_ERR_TYPE;
    }
    if (isspace((unsigned char)raw[0])) {
        return ISURUS_CFG_ERR_TYPE;
    }
    const char* p = raw;
    bool neg = false;
    if (*p == '+') {
        p++;
    } else if (*p == '-') {
        neg = true;
        p++;
    }
    if (*p < '0' || *p > '9') {
        return ISURUS_CFG_ERR_TYPE;
    }
    uint64_t acc = 0;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    while (*p != '\0') {
        if (*p < '0' || *p > '9') {
            return ISURUS_CFG_ERR_TYPE;
        }
        uint64_t digit = (uint64_t)(*p - '0');
        if (acc > (limit - digit) / 10ULL) {
            return ISURUS_CFG_ERR_RANGE;
        }
        acc = acc * 10ULL + digit;
        p++;
    }
    int64_t val;
    if (neg) {
        if (acc == ((uint64_t)INT64_MAX + 1ULL)) {
            val = INT64_MIN;
        } else {
            val = -(int64_t)acc;
        }
    } else {
        val = (int64_t)acc;
    }
    if (val < min_val || val > max_val) {
        return ISURUS_CFG_ERR_RANGE;
    }
    *out = val;
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_parse_bool(const char* raw, bool* out) {
    if (!raw || !out) {
        return ISURUS_CFG_ERR_TYPE;
    }
    if (isurus_cfg_streq_ci(raw, "true") || isurus_cfg_streq_ci(raw, "1") || isurus_cfg_streq_ci(raw, "yes")) {
        *out = true;
        return ISURUS_CFG_OK;
    }
    if (isurus_cfg_streq_ci(raw, "false") || isurus_cfg_streq_ci(raw, "0") || isurus_cfg_streq_ci(raw, "no")) {
        *out = false;
        return ISURUS_CFG_OK;
    }
    return ISURUS_CFG_ERR_TYPE;
}

static inline isurus_cfg_status_t isurus_cfg_parse_duration_ms(const char* raw, int64_t* out_ms) {
    if (!raw || raw[0] == '\0' || !out_ms) {
        return ISURUS_CFG_ERR_TYPE;
    }
    const char* p = raw;
    if (*p < '0' || *p > '9') {
        return ISURUS_CFG_ERR_TYPE;
    }
    uint64_t acc = 0;
    while (*p >= '0' && *p <= '9') {
        uint64_t digit = (uint64_t)(*p - '0');
        if (acc > ((uint64_t)INT64_MAX - digit) / 10ULL) {
            return ISURUS_CFG_ERR_RANGE;
        }
        acc = acc * 10ULL + digit;
        p++;
    }
    uint64_t mult = 0;
    if (strcmp(p, "ms") == 0) {
        mult = 1ULL;
    } else if (strcmp(p, "s") == 0) {
        mult = 1000ULL;
    } else if (strcmp(p, "m") == 0) {
        mult = 60ULL * 1000ULL;
    } else if (strcmp(p, "h") == 0) {
        mult = 3600ULL * 1000ULL;
    } else {
        return ISURUS_CFG_ERR_TYPE;
    }
    if (acc > (uint64_t)INT64_MAX / mult) {
        return ISURUS_CFG_ERR_RANGE;
    }
    *out_ms = (int64_t)(acc * mult);
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_get_str(
    const isurus_cfg_t* cfg,
    const char* key,
    const char** out
) {
    if (!cfg || !key || !out) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    const isurus_cfg_entry_t* e = isurus_cfg_find_entry(cfg, key);
    if (!e) {
        return ISURUS_CFG_ERR_MISSING;
    }
    *out = e->value;
    return ISURUS_CFG_OK;
}

static inline isurus_cfg_status_t isurus_cfg_get_i64(
    const isurus_cfg_t* cfg,
    const char* key,
    int64_t min_val,
    int64_t max_val,
    int64_t* out
) {
    if (!cfg || !key || !out) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    const isurus_cfg_entry_t* e = isurus_cfg_find_entry(cfg, key);
    if (!e) {
        return ISURUS_CFG_ERR_MISSING;
    }
    return isurus_cfg_parse_i64(e->value, min_val, max_val, out);
}

static inline isurus_cfg_status_t isurus_cfg_get_bool(
    const isurus_cfg_t* cfg,
    const char* key,
    bool* out
) {
    if (!cfg || !key || !out) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    const isurus_cfg_entry_t* e = isurus_cfg_find_entry(cfg, key);
    if (!e) {
        return ISURUS_CFG_ERR_MISSING;
    }
    return isurus_cfg_parse_bool(e->value, out);
}

static inline isurus_cfg_status_t isurus_cfg_get_duration_ms(
    const isurus_cfg_t* cfg,
    const char* key,
    int64_t* out_ms
) {
    if (!cfg || !key || !out_ms) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    const isurus_cfg_entry_t* e = isurus_cfg_find_entry(cfg, key);
    if (!e) {
        return ISURUS_CFG_ERR_MISSING;
    }
    return isurus_cfg_parse_duration_ms(e->value, out_ms);
}

static inline isurus_cfg_source_t isurus_cfg_get_source(
    const isurus_cfg_t* cfg,
    const char* key,
    bool* found
) {
    const isurus_cfg_entry_t* e = isurus_cfg_find_entry(cfg, key);
    if (found) {
        *found = (e != NULL);
    }
    return e ? e->source : ISURUS_CFG_SRC_DEFAULT;
}

/* --- Schema validator --- */

static inline isurus_cfg_status_t isurus_cfg_validate(
    isurus_cfg_t* cfg,
    const isurus_cfg_schema_field_t* schema,
    size_t schema_count,
    isurus_cfg_diags_t* diags
) {
    if (!cfg || (!schema && schema_count > 0)) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    isurus_cfg_status_t first_err = ISURUS_CFG_OK;

    for (size_t i = 0; i < schema_count; i++) {
        const isurus_cfg_schema_field_t* f = &schema[i];
        if (!f->key || f->key[0] == '\0') {
            return ISURUS_CFG_ERR_INVALID_ARG;
        }
        if (f->is_secret) {
            isurus_cfg_status_t ms = isurus_cfg_mark_secret(cfg, f->key);
            if (ms != ISURUS_CFG_OK) {
                return ms;
            }
        }
        const isurus_cfg_entry_t* e = isurus_cfg_find_entry(cfg, f->key);
        if (!e) {
            if (f->required) {
                if (first_err == ISURUS_CFG_OK) {
                    first_err = ISURUS_CFG_ERR_MISSING;
                }
                isurus_cfg_diags_push(diags, f->key, ISURUS_CFG_ERR_MISSING, "missing required key");
            }
            continue;
        }

        if (f->required && e->value_len == 0) {
            if (first_err == ISURUS_CFG_OK) {
                first_err = ISURUS_CFG_ERR_MISSING;
            }
            isurus_cfg_diags_push(diags, f->key, ISURUS_CFG_ERR_MISSING, "required key is empty");
            continue;
        }

        if (f->type == ISURUS_CFG_TYPE_STR) {
            continue;
        } else if (f->type == ISURUS_CFG_TYPE_I64) {
            int64_t lo = f->has_range ? f->min_val : INT64_MIN;
            int64_t hi = f->has_range ? f->max_val : INT64_MAX;
            int64_t tmp = 0;
            isurus_cfg_status_t st = isurus_cfg_parse_i64(e->value, lo, hi, &tmp);
            if (st != ISURUS_CFG_OK) {
                if (first_err == ISURUS_CFG_OK) {
                    first_err = st;
                }
                const char* msg = (st == ISURUS_CFG_ERR_RANGE)
                    ? "integer value out of allowed range"
                    : "expected valid i64 integer";
                isurus_cfg_diags_push(diags, f->key, st, msg);
            }
        } else if (f->type == ISURUS_CFG_TYPE_BOOL) {
            bool tmp = false;
            isurus_cfg_status_t st = isurus_cfg_parse_bool(e->value, &tmp);
            if (st != ISURUS_CFG_OK) {
                if (first_err == ISURUS_CFG_OK) {
                    first_err = st;
                }
                isurus_cfg_diags_push(diags, f->key, st, "expected boolean (true/false/1/0/yes/no)");
            }
        } else if (f->type == ISURUS_CFG_TYPE_DURATION_MS) {
            int64_t tmp = 0;
            isurus_cfg_status_t st = isurus_cfg_parse_duration_ms(e->value, &tmp);
            if (st != ISURUS_CFG_OK) {
                if (first_err == ISURUS_CFG_OK) {
                    first_err = st;
                }
                const char* msg = (st == ISURUS_CFG_ERR_RANGE)
                    ? "duration overflows i64 milliseconds"
                    : "expected duration (e.g. 500ms, 30s, 5m, 2h)";
                isurus_cfg_diags_push(diags, f->key, st, msg);
            }
        }
    }
    return first_err;
}

/* --- Safe secret redaction --- */

static inline isurus_cfg_status_t isurus_cfg_dump_redacted(
    const isurus_cfg_t* cfg,
    char* buf,
    size_t buf_cap,
    size_t* out_written
) {
    if (!cfg || (buf_cap > 0 && !buf)) {
        return ISURUS_CFG_ERR_INVALID_ARG;
    }
    size_t pos = 0;
    for (size_t i = 0; i < cfg->count; i++) {
        const isurus_cfg_entry_t* e = &cfg->entries[i];
        const char* val_out = e->is_secret ? "[REDACTED]" : e->value;
        size_t klen = strlen(e->key);
        size_t vlen = strlen(val_out);
        size_t needed = klen + 1 + vlen + 1;
        if (buf && buf_cap > 0 && pos + needed < buf_cap) {
            memcpy(buf + pos, e->key, klen);
            pos += klen;
            buf[pos++] = '=';
            memcpy(buf + pos, val_out, vlen);
            pos += vlen;
            buf[pos++] = '\n';
        } else {
            pos += needed;
        }
    }
    if (buf && buf_cap > 0) {
        size_t term = pos < buf_cap ? pos : buf_cap - 1;
        buf[term] = '\0';
    }
    if (out_written) {
        *out_written = pos;
    }
    return ISURUS_CFG_OK;
}

static inline void isurus_cfg_dump_redacted_fp(const isurus_cfg_t* cfg, FILE* fp) {
    if (!cfg || !fp) {
        return;
    }
    for (size_t i = 0; i < cfg->count; i++) {
        const isurus_cfg_entry_t* e = &cfg->entries[i];
        const char* val_out = e->is_secret ? "[REDACTED]" : e->value;
        fprintf(fp, "%s=%s\n", e->key, val_out);
    }
}

#ifdef __cplusplus
}
#endif

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* ISURUS_CONFIG_H */
