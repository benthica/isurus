#ifndef ISURUS_JSON_SCHEMA_PATCH_H
#define ISURUS_JSON_SCHEMA_PATCH_H

/*
 * isurus_json_schema_patch.h - Self-contained strict JSON DOM parser/serializer,
 * RFC 6901 JSON Pointer resolver, RFC 6902 JSON Patch executor with atomic
 * rollback, JSON Schema validator, and RFC 9457 Problem Details serializer in
 * strict ISO C99.
 *
 * Zero external dependencies. No -lm. All functions are static inline.
 * Cross-platform safe (Linux, macOS, Windows). Co-includable with isurus_rt.h.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Compile-Time Defaults & Bounds === */

#ifndef ISURUS_JSP_MAX_DEPTH
#define ISURUS_JSP_MAX_DEPTH 32U
#endif

#ifndef ISURUS_JSP_MAX_VALIDATION_ERRORS
#define ISURUS_JSP_MAX_VALIDATION_ERRORS 32U
#endif

#ifndef ISURUS_JSP_MAX_PATH_LEN
#define ISURUS_JSP_MAX_PATH_LEN 256U
#endif

#ifndef ISURUS_JSP_MAX_MSG_LEN
#define ISURUS_JSP_MAX_MSG_LEN 256U
#endif

#define ISURUS_JSP_PROBLEM_MEDIA_TYPE "application/problem+json"

/* === Status Codes === */

typedef enum isurus_jsp_status {
    ISURUS_JSP_OK = 0,
    ISURUS_JSP_ERR_NULL_ARG = 1,
    ISURUS_JSP_ERR_OOM = 2,
    ISURUS_JSP_ERR_SYNTAX = 3,
    ISURUS_JSP_ERR_DEPTH_LIMIT = 4,
    ISURUS_JSP_ERR_TRAILING_DATA = 5,
    ISURUS_JSP_ERR_INVALID_ESCAPE = 6,
    ISURUS_JSP_ERR_INVALID_NUMBER = 7,
    ISURUS_JSP_ERR_BUFFER_TOO_SMALL = 8,
    ISURUS_JSP_ERR_INVALID_POINTER = 9,
    ISURUS_JSP_ERR_NOT_FOUND = 10,
    ISURUS_JSP_ERR_TYPE_MISMATCH = 11,
    ISURUS_JSP_ERR_PATCH_INVALID_OP = 12,
    ISURUS_JSP_ERR_PATCH_MISSING_FIELD = 13,
    ISURUS_JSP_ERR_PATCH_TEST_FAILED = 14,
    ISURUS_JSP_ERR_INVALID_SCHEMA = 15,
    ISURUS_JSP_ERR_VALIDATION_FAILED = 16
} isurus_jsp_status_t;

/* === JSON DOM Types === */

typedef enum isurus_jsp_type {
    ISURUS_JSP_NULL = 0,
    ISURUS_JSP_BOOL = 1,
    ISURUS_JSP_NUMBER = 2,
    ISURUS_JSP_STRING = 3,
    ISURUS_JSP_ARRAY = 4,
    ISURUS_JSP_OBJECT = 5
} isurus_jsp_type_t;

typedef struct isurus_jsp_value isurus_jsp_value_t;

typedef struct isurus_jsp_member {
    char *key;
    size_t key_len;
    isurus_jsp_value_t *value;
} isurus_jsp_member_t;

struct isurus_jsp_value {
    isurus_jsp_type_t type;
    union {
        bool boolean;
        struct {
            double value;
            bool is_int_repr;
            int64_t int_value;
        } number;
        struct {
            char *data;
            size_t len;
        } string;
        struct {
            isurus_jsp_value_t **items;
            size_t count;
            size_t cap;
        } array;
        struct {
            isurus_jsp_member_t *members;
            size_t count;
            size_t cap;
        } object;
    } as;
};

typedef struct isurus_jsp_parse_error {
    isurus_jsp_status_t code;
    size_t offset;
    char message[ISURUS_JSP_MAX_MSG_LEN];
} isurus_jsp_parse_error_t;

typedef struct isurus_jsp_patch_error {
    isurus_jsp_status_t code;
    size_t op_index;
    char path[ISURUS_JSP_MAX_PATH_LEN];
    char message[ISURUS_JSP_MAX_MSG_LEN];
} isurus_jsp_patch_error_t;

typedef struct isurus_jsp_validation_error {
    char path[ISURUS_JSP_MAX_PATH_LEN];
    char message[ISURUS_JSP_MAX_MSG_LEN];
} isurus_jsp_validation_error_t;

typedef struct isurus_jsp_validation {
    bool valid;
    bool truncated;
    size_t error_count;
    isurus_jsp_validation_error_t errors[ISURUS_JSP_MAX_VALIDATION_ERRORS];
} isurus_jsp_validation_t;

typedef struct isurus_jsp_problem {
    const char *type;
    const char *title;
    int status;
    const char *detail;
    const char *instance;
    const isurus_jsp_validation_t *validation;
} isurus_jsp_problem_t;

/* === Internal Helpers === */

static inline void isurus_jsp__copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t len;
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static inline char *isurus_jsp__dup_bytes(const char *src, size_t len) {
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    if (len > 0U && src != NULL) {
        memcpy(copy, src, len);
    }
    copy[len] = '\0';
    return copy;
}

static inline bool isurus_jsp__is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline int isurus_jsp__hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static inline void isurus_jsp__set_parse_err(
    isurus_jsp_parse_error_t *err,
    isurus_jsp_status_t code,
    size_t offset,
    const char *msg
) {
    if (err != NULL) {
        err->code = code;
        err->offset = offset;
        isurus_jsp__copy_str(err->message, sizeof(err->message), msg);
    }
}

static inline void isurus_jsp__set_patch_err(
    isurus_jsp_patch_error_t *err,
    isurus_jsp_status_t code,
    size_t op_index,
    const char *path,
    const char *msg
) {
    if (err != NULL) {
        err->code = code;
        err->op_index = op_index;
        isurus_jsp__copy_str(err->path, sizeof(err->path), path ? path : "");
        isurus_jsp__copy_str(err->message, sizeof(err->message), msg);
    }
}

static inline bool isurus_jsp__is_integer_value(const isurus_jsp_value_t *v) {
    double d;
    if (v == NULL || v->type != ISURUS_JSP_NUMBER) {
        return false;
    }
    if (v->as.number.is_int_repr) {
        return true;
    }
    d = v->as.number.value;
    if (d != d) {
        return false;
    }
    /* Safe exact integer range for IEEE-754 binary64: [-2^53, 2^53]. */
    if (d >= -9007199254740992.0 && d <= 9007199254740992.0) {
        return ((double)(int64_t)d) == d;
    }
    return false;
}

static inline size_t isurus_jsp__utf8_codepoint_len(const char *s, size_t byte_len) {
    size_t i = 0U;
    size_t count = 0U;
    while (i < byte_len) {
        unsigned char c = (unsigned char)s[i];
        if ((c & 0xC0U) != 0x80U) {
            count++;
        }
        i++;
    }
    return count;
}

/* === DOM Lifecycle === */

static inline isurus_jsp_value_t *isurus_jsp_value_new(isurus_jsp_type_t type) {
    isurus_jsp_value_t *v = (isurus_jsp_value_t *)calloc(1U, sizeof(isurus_jsp_value_t));
    if (v == NULL) {
        return NULL;
    }
    v->type = type;
    return v;
}

static inline void isurus_jsp_value_free(isurus_jsp_value_t *v) {
    size_t i;
    if (v == NULL) {
        return;
    }
    switch (v->type) {
    case ISURUS_JSP_STRING:
        free(v->as.string.data);
        break;
    case ISURUS_JSP_ARRAY:
        for (i = 0U; i < v->as.array.count; i++) {
            isurus_jsp_value_free(v->as.array.items[i]);
        }
        free(v->as.array.items);
        break;
    case ISURUS_JSP_OBJECT:
        for (i = 0U; i < v->as.object.count; i++) {
            free(v->as.object.members[i].key);
            isurus_jsp_value_free(v->as.object.members[i].value);
        }
        free(v->as.object.members);
        break;
    case ISURUS_JSP_NULL:
    case ISURUS_JSP_BOOL:
    case ISURUS_JSP_NUMBER:
    default:
        break;
    }
    free(v);
}

static inline isurus_jsp_status_t isurus_jsp_array_push(
    isurus_jsp_value_t *arr,
    isurus_jsp_value_t *item
) {
    size_t new_cap;
    isurus_jsp_value_t **new_items;
    if (arr == NULL || item == NULL || arr->type != ISURUS_JSP_ARRAY) {
        return ISURUS_JSP_ERR_TYPE_MISMATCH;
    }
    if (arr->as.array.count == arr->as.array.cap) {
        new_cap = (arr->as.array.cap == 0U) ? 8U : arr->as.array.cap * 2U;
        if (new_cap < arr->as.array.cap) {
            return ISURUS_JSP_ERR_OOM;
        }
        new_items = (isurus_jsp_value_t **)realloc(
            arr->as.array.items,
            new_cap * sizeof(isurus_jsp_value_t *)
        );
        if (new_items == NULL) {
            return ISURUS_JSP_ERR_OOM;
        }
        arr->as.array.items = new_items;
        arr->as.array.cap = new_cap;
    }
    arr->as.array.items[arr->as.array.count++] = item;
    return ISURUS_JSP_OK;
}

static inline isurus_jsp_status_t isurus_jsp_array_insert(
    isurus_jsp_value_t *arr,
    size_t index,
    isurus_jsp_value_t *item
) {
    isurus_jsp_status_t st;
    if (arr == NULL || item == NULL || arr->type != ISURUS_JSP_ARRAY) {
        return ISURUS_JSP_ERR_TYPE_MISMATCH;
    }
    if (index > arr->as.array.count) {
        return ISURUS_JSP_ERR_NOT_FOUND;
    }
    st = isurus_jsp_array_push(arr, item);
    if (st != ISURUS_JSP_OK) {
        return st;
    }
    if (index < arr->as.array.count - 1U) {
        memmove(
            &arr->as.array.items[index + 1U],
            &arr->as.array.items[index],
            (arr->as.array.count - 1U - index) * sizeof(isurus_jsp_value_t *)
        );
        arr->as.array.items[index] = item;
    }
    return ISURUS_JSP_OK;
}

static inline isurus_jsp_value_t *isurus_jsp_object_get_n(
    const isurus_jsp_value_t *obj,
    const char *key,
    size_t key_len
) {
    size_t i;
    if (obj == NULL || obj->type != ISURUS_JSP_OBJECT || key == NULL) {
        return NULL;
    }
    for (i = 0U; i < obj->as.object.count; i++) {
        if (obj->as.object.members[i].key_len == key_len &&
            memcmp(obj->as.object.members[i].key, key, key_len) == 0) {
            return obj->as.object.members[i].value;
        }
    }
    return NULL;
}

static inline isurus_jsp_value_t *isurus_jsp_object_get(
    const isurus_jsp_value_t *obj,
    const char *key
) {
    if (key == NULL) {
        return NULL;
    }
    return isurus_jsp_object_get_n(obj, key, strlen(key));
}

static inline isurus_jsp_status_t isurus_jsp_object_set_n(
    isurus_jsp_value_t *obj,
    const char *key,
    size_t key_len,
    isurus_jsp_value_t *val
) {
    size_t i;
    size_t new_cap;
    isurus_jsp_member_t *new_members;
    char *key_copy;
    if (obj == NULL || obj->type != ISURUS_JSP_OBJECT || key == NULL || val == NULL) {
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    for (i = 0U; i < obj->as.object.count; i++) {
        if (obj->as.object.members[i].key_len == key_len &&
            memcmp(obj->as.object.members[i].key, key, key_len) == 0) {
            isurus_jsp_value_free(obj->as.object.members[i].value);
            obj->as.object.members[i].value = val;
            return ISURUS_JSP_OK;
        }
    }
    if (obj->as.object.count == obj->as.object.cap) {
        new_cap = (obj->as.object.cap == 0U) ? 8U : obj->as.object.cap * 2U;
        if (new_cap < obj->as.object.cap) {
            return ISURUS_JSP_ERR_OOM;
        }
        new_members = (isurus_jsp_member_t *)realloc(
            obj->as.object.members,
            new_cap * sizeof(isurus_jsp_member_t)
        );
        if (new_members == NULL) {
            return ISURUS_JSP_ERR_OOM;
        }
        obj->as.object.members = new_members;
        obj->as.object.cap = new_cap;
    }
    key_copy = isurus_jsp__dup_bytes(key, key_len);
    if (key_copy == NULL) {
        return ISURUS_JSP_ERR_OOM;
    }
    obj->as.object.members[obj->as.object.count].key = key_copy;
    obj->as.object.members[obj->as.object.count].key_len = key_len;
    obj->as.object.members[obj->as.object.count].value = val;
    obj->as.object.count++;
    return ISURUS_JSP_OK;
}

static inline isurus_jsp_value_t *isurus_jsp_clone(const isurus_jsp_value_t *src) {
    isurus_jsp_value_t *copy;
    size_t i;
    if (src == NULL) {
        return NULL;
    }
    copy = isurus_jsp_value_new(src->type);
    if (copy == NULL) {
        return NULL;
    }
    switch (src->type) {
    case ISURUS_JSP_NULL:
        break;
    case ISURUS_JSP_BOOL:
        copy->as.boolean = src->as.boolean;
        break;
    case ISURUS_JSP_NUMBER:
        copy->as.number = src->as.number;
        break;
    case ISURUS_JSP_STRING:
        copy->as.string.data = isurus_jsp__dup_bytes(src->as.string.data, src->as.string.len);
        if (copy->as.string.data == NULL) {
            isurus_jsp_value_free(copy);
            return NULL;
        }
        copy->as.string.len = src->as.string.len;
        break;
    case ISURUS_JSP_ARRAY:
        for (i = 0U; i < src->as.array.count; i++) {
            isurus_jsp_value_t *item = isurus_jsp_clone(src->as.array.items[i]);
            if (item == NULL || isurus_jsp_array_push(copy, item) != ISURUS_JSP_OK) {
                isurus_jsp_value_free(item);
                isurus_jsp_value_free(copy);
                return NULL;
            }
        }
        break;
    case ISURUS_JSP_OBJECT:
        for (i = 0U; i < src->as.object.count; i++) {
            isurus_jsp_value_t *val = isurus_jsp_clone(src->as.object.members[i].value);
            if (val == NULL ||
                isurus_jsp_object_set_n(
                    copy,
                    src->as.object.members[i].key,
                    src->as.object.members[i].key_len,
                    val
                ) != ISURUS_JSP_OK) {
                isurus_jsp_value_free(val);
                isurus_jsp_value_free(copy);
                return NULL;
            }
        }
        break;
    }
    return copy;
}

static inline bool isurus_jsp_equal(
    const isurus_jsp_value_t *a,
    const isurus_jsp_value_t *b
) {
    size_t i;
    if (a == b) {
        return true;
    }
    if (a == NULL || b == NULL || a->type != b->type) {
        return false;
    }
    switch (a->type) {
    case ISURUS_JSP_NULL:
        return true;
    case ISURUS_JSP_BOOL:
        return a->as.boolean == b->as.boolean;
    case ISURUS_JSP_NUMBER:
        if (a->as.number.is_int_repr && b->as.number.is_int_repr) {
            return a->as.number.int_value == b->as.number.int_value;
        }
        return a->as.number.value == b->as.number.value;
    case ISURUS_JSP_STRING:
        return a->as.string.len == b->as.string.len &&
               (a->as.string.len == 0U ||
                memcmp(a->as.string.data, b->as.string.data, a->as.string.len) == 0);
    case ISURUS_JSP_ARRAY:
        if (a->as.array.count != b->as.array.count) {
            return false;
        }
        for (i = 0U; i < a->as.array.count; i++) {
            if (!isurus_jsp_equal(a->as.array.items[i], b->as.array.items[i])) {
                return false;
            }
        }
        return true;
    case ISURUS_JSP_OBJECT:
        if (a->as.object.count != b->as.object.count) {
            return false;
        }
        for (i = 0U; i < a->as.object.count; i++) {
            const isurus_jsp_member_t *m = &a->as.object.members[i];
            const isurus_jsp_value_t *bv = isurus_jsp_object_get_n(b, m->key, m->key_len);
            if (bv == NULL || !isurus_jsp_equal(m->value, bv)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

/* === Strict JSON Parser === */

typedef struct isurus_jsp__parser {
    const char *src;
    size_t len;
    size_t pos;
    size_t max_depth;
    isurus_jsp_parse_error_t *err;
} isurus_jsp__parser_t;

static inline void isurus_jsp__skip_ws(isurus_jsp__parser_t *p) {
    while (p->pos < p->len && isurus_jsp__is_ws((unsigned char)p->src[p->pos])) {
        p->pos++;
    }
}

static inline bool isurus_jsp__buf_append(
    char **buf,
    size_t *len,
    size_t *cap,
    char c
) {
    size_t new_cap;
    char *tmp;
    if (*len + 1U >= *cap) {
        new_cap = (*cap == 0U) ? 32U : (*cap * 2U);
        if (new_cap <= *cap) {
            return false;
        }
        tmp = (char *)realloc(*buf, new_cap);
        if (tmp == NULL) {
            return false;
        }
        *buf = tmp;
        *cap = new_cap;
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = '\0';
    return true;
}

static inline bool isurus_jsp__append_utf8(
    char **buf,
    size_t *len,
    size_t *cap,
    uint32_t cp
) {
    if (cp <= 0x7FU) {
        return isurus_jsp__buf_append(buf, len, cap, (char)cp);
    }
    if (cp <= 0x7FFU) {
        return isurus_jsp__buf_append(buf, len, cap, (char)(0xC0U | (cp >> 6))) &&
               isurus_jsp__buf_append(buf, len, cap, (char)(0x80U | (cp & 0x3FU)));
    }
    if (cp <= 0xFFFFU) {
        return isurus_jsp__buf_append(buf, len, cap, (char)(0xE0U | (cp >> 12))) &&
               isurus_jsp__buf_append(buf, len, cap, (char)(0x80U | ((cp >> 6) & 0x3FU))) &&
               isurus_jsp__buf_append(buf, len, cap, (char)(0x80U | (cp & 0x3FU)));
    }
    if (cp <= 0x10FFFFU) {
        return isurus_jsp__buf_append(buf, len, cap, (char)(0xF0U | (cp >> 18))) &&
               isurus_jsp__buf_append(buf, len, cap, (char)(0x80U | ((cp >> 12) & 0x3FU))) &&
               isurus_jsp__buf_append(buf, len, cap, (char)(0x80U | ((cp >> 6) & 0x3FU))) &&
               isurus_jsp__buf_append(buf, len, cap, (char)(0x80U | (cp & 0x3FU)));
    }
    return false;
}

static inline bool isurus_jsp__parse_hex4(isurus_jsp__parser_t *p, uint32_t *out) {
    uint32_t val = 0U;
    size_t i;
    if (p->pos + 4U > p->len) {
        return false;
    }
    for (i = 0U; i < 4U; i++) {
        int d = isurus_jsp__hex_val((unsigned char)p->src[p->pos + i]);
        if (d < 0) {
            return false;
        }
        val = (val << 4) | (uint32_t)d;
    }
    p->pos += 4U;
    *out = val;
    return true;
}

static inline isurus_jsp_status_t isurus_jsp__parse_string_raw(
    isurus_jsp__parser_t *p,
    char **out_str,
    size_t *out_len
) {
    char *buf = NULL;
    size_t len = 0U;
    size_t cap = 0U;
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "expected '\"'");
        return ISURUS_JSP_ERR_SYNTAX;
    }
    p->pos++;
    buf = isurus_jsp__dup_bytes("", 0U);
    if (buf == NULL) {
        return ISURUS_JSP_ERR_OOM;
    }
    cap = 1U;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            *out_str = buf;
            *out_len = len;
            return ISURUS_JSP_OK;
        }
        if (c < 0x20U) {
            free(buf);
            isurus_jsp__set_parse_err(
                p->err,
                ISURUS_JSP_ERR_INVALID_ESCAPE,
                p->pos - 1U,
                "unescaped control character in string"
            );
            return ISURUS_JSP_ERR_INVALID_ESCAPE;
        }
        if (c == '\\') {
            unsigned char esc;
            if (p->pos >= p->len) {
                free(buf);
                isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_ESCAPE, p->pos, "truncated escape");
                return ISURUS_JSP_ERR_INVALID_ESCAPE;
            }
            esc = (unsigned char)p->src[p->pos++];
            switch (esc) {
            case '"':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '"'))  { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case '\\': if (!isurus_jsp__buf_append(&buf, &len, &cap, '\\')) { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case '/':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '/'))  { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case 'b':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '\b')) { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case 'f':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '\f')) { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case 'n':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '\n')) { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case 'r':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '\r')) { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case 't':  if (!isurus_jsp__buf_append(&buf, &len, &cap, '\t')) { free(buf); return ISURUS_JSP_ERR_OOM; } break;
            case 'u': {
                uint32_t cp = 0U;
                if (!isurus_jsp__parse_hex4(p, &cp)) {
                    free(buf);
                    isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_ESCAPE, p->pos, "invalid \\uXXXX escape");
                    return ISURUS_JSP_ERR_INVALID_ESCAPE;
                }
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    uint32_t low = 0U;
                    if (p->pos + 2U > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1U] != 'u') {
                        free(buf);
                        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_ESCAPE, p->pos, "missing low surrogate");
                        return ISURUS_JSP_ERR_INVALID_ESCAPE;
                    }
                    p->pos += 2U;
                    if (!isurus_jsp__parse_hex4(p, &low) || low < 0xDC00U || low > 0xDFFFU) {
                        free(buf);
                        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_ESCAPE, p->pos, "invalid low surrogate");
                        return ISURUS_JSP_ERR_INVALID_ESCAPE;
                    }
                    cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                    free(buf);
                    isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_ESCAPE, p->pos, "unexpected low surrogate");
                    return ISURUS_JSP_ERR_INVALID_ESCAPE;
                }
                if (!isurus_jsp__append_utf8(&buf, &len, &cap, cp)) {
                    free(buf);
                    return ISURUS_JSP_ERR_OOM;
                }
                break;
            }
            default:
                free(buf);
                isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_ESCAPE, p->pos - 1U, "invalid escape sequence");
                return ISURUS_JSP_ERR_INVALID_ESCAPE;
            }
        } else {
            if (!isurus_jsp__buf_append(&buf, &len, &cap, (char)c)) {
                free(buf);
                return ISURUS_JSP_ERR_OOM;
            }
        }
    }
    free(buf);
    isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "unterminated string");
    return ISURUS_JSP_ERR_SYNTAX;
}

static inline isurus_jsp_value_t *isurus_jsp__parse_number(isurus_jsp__parser_t *p) {
    size_t start = p->pos;
    bool has_frac = false;
    bool has_exp = false;
    char tmp_buf[128];
    char *num_str = tmp_buf;
    size_t num_len;
    char *endptr = NULL;
    double val;
    isurus_jsp_value_t *v;

    if (p->pos < p->len && p->src[p->pos] == '-') {
        p->pos++;
    }
    if (p->pos >= p->len) {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_NUMBER, start, "incomplete number");
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_NUMBER, start, "leading zero in number");
            return NULL;
        }
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    } else {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_NUMBER, start, "invalid number");
        return NULL;
    }

    if (p->pos < p->len && p->src[p->pos] == '.') {
        has_frac = true;
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_NUMBER, p->pos, "expected digit after '.'");
            return NULL;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        has_exp = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_NUMBER, p->pos, "expected digit in exponent");
            return NULL;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    num_len = p->pos - start;
    if (num_len >= sizeof(tmp_buf)) {
        num_str = isurus_jsp__dup_bytes(p->src + start, num_len);
        if (num_str == NULL) {
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, start, "out of memory");
            return NULL;
        }
    } else {
        memcpy(tmp_buf, p->src + start, num_len);
        tmp_buf[num_len] = '\0';
    }

    errno = 0;
    val = strtod(num_str, &endptr);
    if (endptr != num_str + num_len || errno == ERANGE) {
        if (num_str != tmp_buf) {
            free(num_str);
        }
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_INVALID_NUMBER, start, "number out of range");
        return NULL;
    }

    v = isurus_jsp_value_new(ISURUS_JSP_NUMBER);
    if (v != NULL) {
        v->as.number.value = val;
        v->as.number.is_int_repr = false;
        v->as.number.int_value = 0;
        if (!has_frac && !has_exp) {
            long long iv;
            errno = 0;
            endptr = NULL;
            iv = strtoll(num_str, &endptr, 10);
            if (errno == 0 && endptr == num_str + num_len) {
                v->as.number.is_int_repr = true;
                v->as.number.int_value = (int64_t)iv;
            }
        }
    } else {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, start, "out of memory");
    }

    if (num_str != tmp_buf) {
        free(num_str);
    }
    return v;
}

static inline isurus_jsp_value_t *isurus_jsp__parse_value(
    isurus_jsp__parser_t *p,
    size_t depth
);

static inline isurus_jsp_value_t *isurus_jsp__parse_array(
    isurus_jsp__parser_t *p,
    size_t depth
) {
    isurus_jsp_value_t *arr;
    if (depth >= p->max_depth) {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_DEPTH_LIMIT, p->pos, "maximum JSON nesting depth exceeded");
        return NULL;
    }
    p->pos++; /* '[' */
    arr = isurus_jsp_value_new(ISURUS_JSP_ARRAY);
    if (arr == NULL) {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, p->pos, "out of memory");
        return NULL;
    }
    isurus_jsp__skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return arr;
    }
    for (;;) {
        isurus_jsp_value_t *item;
        isurus_jsp__skip_ws(p);
        item = isurus_jsp__parse_value(p, depth + 1U);
        if (item == NULL) {
            isurus_jsp_value_free(arr);
            return NULL;
        }
        if (isurus_jsp_array_push(arr, item) != ISURUS_JSP_OK) {
            isurus_jsp_value_free(item);
            isurus_jsp_value_free(arr);
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, p->pos, "out of memory");
            return NULL;
        }
        isurus_jsp__skip_ws(p);
        if (p->pos >= p->len) {
            isurus_jsp_value_free(arr);
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "unterminated array");
            return NULL;
        }
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            return arr;
        }
        isurus_jsp_value_free(arr);
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "expected ',' or ']' in array");
        return NULL;
    }
}

static inline isurus_jsp_value_t *isurus_jsp__parse_object(
    isurus_jsp__parser_t *p,
    size_t depth
) {
    isurus_jsp_value_t *obj;
    if (depth >= p->max_depth) {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_DEPTH_LIMIT, p->pos, "maximum JSON nesting depth exceeded");
        return NULL;
    }
    p->pos++; /* '{' */
    obj = isurus_jsp_value_new(ISURUS_JSP_OBJECT);
    if (obj == NULL) {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, p->pos, "out of memory");
        return NULL;
    }
    isurus_jsp__skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return obj;
    }
    for (;;) {
        char *key = NULL;
        size_t key_len = 0U;
        isurus_jsp_value_t *val;
        isurus_jsp_status_t st;
        isurus_jsp__skip_ws(p);
        st = isurus_jsp__parse_string_raw(p, &key, &key_len);
        if (st != ISURUS_JSP_OK) {
            isurus_jsp_value_free(obj);
            return NULL;
        }
        isurus_jsp__skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            isurus_jsp_value_free(obj);
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "expected ':' after object key");
            return NULL;
        }
        p->pos++;
        isurus_jsp__skip_ws(p);
        val = isurus_jsp__parse_value(p, depth + 1U);
        if (val == NULL) {
            free(key);
            isurus_jsp_value_free(obj);
            return NULL;
        }
        st = isurus_jsp_object_set_n(obj, key, key_len, val);
        free(key);
        if (st != ISURUS_JSP_OK) {
            isurus_jsp_value_free(val);
            isurus_jsp_value_free(obj);
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, p->pos, "out of memory");
            return NULL;
        }
        isurus_jsp__skip_ws(p);
        if (p->pos >= p->len) {
            isurus_jsp_value_free(obj);
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "unterminated object");
            return NULL;
        }
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            return obj;
        }
        isurus_jsp_value_free(obj);
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "expected ',' or '}' in object");
        return NULL;
    }
}

static inline isurus_jsp_value_t *isurus_jsp__parse_value(
    isurus_jsp__parser_t *p,
    size_t depth
) {
    unsigned char c;
    isurus_jsp__skip_ws(p);
    if (p->pos >= p->len) {
        isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "unexpected end of input");
        return NULL;
    }
    c = (unsigned char)p->src[p->pos];
    if (c == '{') {
        return isurus_jsp__parse_object(p, depth);
    }
    if (c == '[') {
        return isurus_jsp__parse_array(p, depth);
    }
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0U;
        isurus_jsp_value_t *v;
        if (isurus_jsp__parse_string_raw(p, &s, &slen) != ISURUS_JSP_OK) {
            return NULL;
        }
        v = isurus_jsp_value_new(ISURUS_JSP_STRING);
        if (v == NULL) {
            free(s);
            isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_OOM, p->pos, "out of memory");
            return NULL;
        }
        v->as.string.data = s;
        v->as.string.len = slen;
        return v;
    }
    if (c == 't' && p->pos + 4U <= p->len && memcmp(p->src + p->pos, "true", 4U) == 0) {
        isurus_jsp_value_t *v = isurus_jsp_value_new(ISURUS_JSP_BOOL);
        if (v != NULL) {
            v->as.boolean = true;
            p->pos += 4U;
        }
        return v;
    }
    if (c == 'f' && p->pos + 5U <= p->len && memcmp(p->src + p->pos, "false", 5U) == 0) {
        isurus_jsp_value_t *v = isurus_jsp_value_new(ISURUS_JSP_BOOL);
        if (v != NULL) {
            v->as.boolean = false;
            p->pos += 5U;
        }
        return v;
    }
    if (c == 'n' && p->pos + 4U <= p->len && memcmp(p->src + p->pos, "null", 4U) == 0) {
        isurus_jsp_value_t *v = isurus_jsp_value_new(ISURUS_JSP_NULL);
        if (v != NULL) {
            p->pos += 4U;
        }
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return isurus_jsp__parse_number(p);
    }
    isurus_jsp__set_parse_err(p->err, ISURUS_JSP_ERR_SYNTAX, p->pos, "unexpected token");
    return NULL;
}

static inline isurus_jsp_status_t isurus_jsp_parse_n(
    const char *json,
    size_t len,
    isurus_jsp_value_t **out,
    isurus_jsp_parse_error_t *err
) {
    isurus_jsp__parser_t p;
    isurus_jsp_value_t *root;
    if (err != NULL) {
        err->code = ISURUS_JSP_OK;
        err->offset = 0U;
        err->message[0] = '\0';
    }
    if (json == NULL || out == NULL) {
        isurus_jsp__set_parse_err(err, ISURUS_JSP_ERR_NULL_ARG, 0U, "null argument");
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    *out = NULL;
    p.src = json;
    p.len = len;
    p.pos = 0U;
    p.max_depth = ISURUS_JSP_MAX_DEPTH;
    p.err = err;
    root = isurus_jsp__parse_value(&p, 0U);
    if (root == NULL) {
        return (err != NULL && err->code != ISURUS_JSP_OK) ? err->code : ISURUS_JSP_ERR_SYNTAX;
    }
    isurus_jsp__skip_ws(&p);
    if (p.pos != p.len) {
        isurus_jsp_value_free(root);
        isurus_jsp__set_parse_err(err, ISURUS_JSP_ERR_TRAILING_DATA, p.pos, "trailing data after JSON value");
        return ISURUS_JSP_ERR_TRAILING_DATA;
    }
    *out = root;
    return ISURUS_JSP_OK;
}

static inline isurus_jsp_status_t isurus_jsp_parse(
    const char *json,
    isurus_jsp_value_t **out,
    isurus_jsp_parse_error_t *err
) {
    if (json == NULL) {
        isurus_jsp__set_parse_err(err, ISURUS_JSP_ERR_NULL_ARG, 0U, "null argument");
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    return isurus_jsp_parse_n(json, strlen(json), out, err);
}

/* === JSON Serializer === */

typedef struct isurus_jsp__writer {
    char *buf;
    size_t cap;
    size_t pos;
    bool overflow;
} isurus_jsp__writer_t;

static inline void isurus_jsp__w_char(isurus_jsp__writer_t *w, char c) {
    if (w->pos + 1U < w->cap && w->buf != NULL) {
        w->buf[w->pos] = c;
        w->buf[w->pos + 1U] = '\0';
    } else {
        w->overflow = true;
    }
    w->pos++;
}

static inline void isurus_jsp__w_raw(isurus_jsp__writer_t *w, const char *s, size_t len) {
    size_t i;
    for (i = 0U; i < len; i++) {
        isurus_jsp__w_char(w, s[i]);
    }
}

static inline void isurus_jsp__w_str_escaped(
    isurus_jsp__writer_t *w,
    const char *s,
    size_t len
) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    isurus_jsp__w_char(w, '"');
    for (i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  isurus_jsp__w_raw(w, "\\\"", 2U); break;
        case '\\': isurus_jsp__w_raw(w, "\\\\", 2U); break;
        case '\b': isurus_jsp__w_raw(w, "\\b", 2U); break;
        case '\f': isurus_jsp__w_raw(w, "\\f", 2U); break;
        case '\n': isurus_jsp__w_raw(w, "\\n", 2U); break;
        case '\r': isurus_jsp__w_raw(w, "\\r", 2U); break;
        case '\t': isurus_jsp__w_raw(w, "\\t", 2U); break;
        default:
            if (c < 0x20U) {
                char esc[6];
                esc[0] = '\\';
                esc[1] = 'u';
                esc[2] = '0';
                esc[3] = '0';
                esc[4] = hex[(c >> 4) & 0xFU];
                esc[5] = hex[c & 0xFU];
                isurus_jsp__w_raw(w, esc, 6U);
            } else {
                isurus_jsp__w_char(w, (char)c);
            }
            break;
        }
    }
    isurus_jsp__w_char(w, '"');
}

static inline void isurus_jsp__w_value(
    isurus_jsp__writer_t *w,
    const isurus_jsp_value_t *v
) {
    char num_buf[64];
    size_t i;
    int n;
    if (v == NULL) {
        isurus_jsp__w_raw(w, "null", 4U);
        return;
    }
    switch (v->type) {
    case ISURUS_JSP_NULL:
        isurus_jsp__w_raw(w, "null", 4U);
        break;
    case ISURUS_JSP_BOOL:
        if (v->as.boolean) {
            isurus_jsp__w_raw(w, "true", 4U);
        } else {
            isurus_jsp__w_raw(w, "false", 5U);
        }
        break;
    case ISURUS_JSP_NUMBER:
        if (v->as.number.is_int_repr) {
            n = snprintf(num_buf, sizeof(num_buf), "%lld", (long long)v->as.number.int_value);
        } else {
            n = snprintf(num_buf, sizeof(num_buf), "%.15g", v->as.number.value);
        }
        if (n > 0) {
            isurus_jsp__w_raw(w, num_buf, (size_t)n);
        } else {
            isurus_jsp__w_raw(w, "0", 1U);
        }
        break;
    case ISURUS_JSP_STRING:
        isurus_jsp__w_str_escaped(w, v->as.string.data, v->as.string.len);
        break;
    case ISURUS_JSP_ARRAY:
        isurus_jsp__w_char(w, '[');
        for (i = 0U; i < v->as.array.count; i++) {
            if (i > 0U) {
                isurus_jsp__w_char(w, ',');
            }
            isurus_jsp__w_value(w, v->as.array.items[i]);
        }
        isurus_jsp__w_char(w, ']');
        break;
    case ISURUS_JSP_OBJECT:
        isurus_jsp__w_char(w, '{');
        for (i = 0U; i < v->as.object.count; i++) {
            if (i > 0U) {
                isurus_jsp__w_char(w, ',');
            }
            isurus_jsp__w_str_escaped(
                w,
                v->as.object.members[i].key,
                v->as.object.members[i].key_len
            );
            isurus_jsp__w_char(w, ':');
            isurus_jsp__w_value(w, v->as.object.members[i].value);
        }
        isurus_jsp__w_char(w, '}');
        break;
    }
}

static inline isurus_jsp_status_t isurus_jsp_serialize(
    const isurus_jsp_value_t *v,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    isurus_jsp__writer_t w;
    if (v == NULL || (out == NULL && out_cap > 0U)) {
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    w.buf = out;
    w.cap = out_cap;
    w.pos = 0U;
    w.overflow = false;
    isurus_jsp__w_value(&w, v);
    if (out_len != NULL) {
        *out_len = w.pos;
    }
    if (w.overflow) {
        return ISURUS_JSP_ERR_BUFFER_TOO_SMALL;
    }
    return ISURUS_JSP_OK;
}

/* === RFC 6901 JSON Pointer === */

static inline isurus_jsp_status_t isurus_jsp_pointer_unescape(
    const char *tok,
    size_t tok_len,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t i = 0U;
    size_t o = 0U;
    if (out == NULL || out_cap == 0U) {
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    while (i < tok_len) {
        char c = tok[i];
        if (c == '~') {
            if (i + 1U >= tok_len) {
                return ISURUS_JSP_ERR_INVALID_POINTER;
            }
            if (tok[i + 1U] == '0') {
                c = '~';
            } else if (tok[i + 1U] == '1') {
                c = '/';
            } else {
                return ISURUS_JSP_ERR_INVALID_POINTER;
            }
            i += 2U;
        } else {
            i += 1U;
        }
        if (o + 1U >= out_cap) {
            return ISURUS_JSP_ERR_BUFFER_TOO_SMALL;
        }
        out[o++] = c;
    }
    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return ISURUS_JSP_OK;
}

static inline bool isurus_jsp__parse_array_index(
    const char *tok,
    size_t tok_len,
    size_t *out_index
) {
    size_t i;
    size_t val = 0U;
    if (tok_len == 0U) {
        return false;
    }
    if (tok_len == 1U && tok[0] == '0') {
        *out_index = 0U;
        return true;
    }
    if (tok[0] < '1' || tok[0] > '9') {
        return false;
    }
    for (i = 0U; i < tok_len; i++) {
        size_t digit;
        if (tok[i] < '0' || tok[i] > '9') {
            return false;
        }
        digit = (size_t)(tok[i] - '0');
        if (val > (SIZE_MAX - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
    }
    *out_index = val;
    return true;
}

static inline isurus_jsp_status_t isurus_jsp_pointer_get_mut(
    isurus_jsp_value_t *root,
    const char *pointer,
    isurus_jsp_value_t **out
) {
    const char *p;
    isurus_jsp_value_t *cur;
    char tok_buf[ISURUS_JSP_MAX_PATH_LEN];
    if (root == NULL || pointer == NULL || out == NULL) {
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    *out = NULL;
    if (pointer[0] == '\0') {
        *out = root;
        return ISURUS_JSP_OK;
    }
    if (pointer[0] != '/') {
        return ISURUS_JSP_ERR_INVALID_POINTER;
    }
    cur = root;
    p = pointer;
    while (*p == '/') {
        const char *start = p + 1;
        const char *end = start;
        size_t tok_len = 0U;
        isurus_jsp_status_t st;
        while (*end != '\0' && *end != '/') {
            end++;
        }
        st = isurus_jsp_pointer_unescape(start, (size_t)(end - start), tok_buf, sizeof(tok_buf), &tok_len);
        if (st != ISURUS_JSP_OK) {
            return st;
        }
        if (cur->type == ISURUS_JSP_OBJECT) {
            cur = isurus_jsp_object_get_n(cur, tok_buf, tok_len);
            if (cur == NULL) {
                return ISURUS_JSP_ERR_NOT_FOUND;
            }
        } else if (cur->type == ISURUS_JSP_ARRAY) {
            size_t idx = 0U;
            if (!isurus_jsp__parse_array_index(tok_buf, tok_len, &idx) || idx >= cur->as.array.count) {
                return ISURUS_JSP_ERR_NOT_FOUND;
            }
            cur = cur->as.array.items[idx];
        } else {
            return ISURUS_JSP_ERR_NOT_FOUND;
        }
        p = end;
    }
    *out = cur;
    return ISURUS_JSP_OK;
}

static inline isurus_jsp_status_t isurus_jsp_pointer_get(
    const isurus_jsp_value_t *root,
    const char *pointer,
    const isurus_jsp_value_t **out
) {
    isurus_jsp_value_t *found = NULL;
    isurus_jsp_status_t st = isurus_jsp_pointer_get_mut((isurus_jsp_value_t *)root, pointer, &found);
    if (out != NULL) {
        *out = found;
    }
    return st;
}

static inline isurus_jsp_status_t isurus_jsp__pointer_resolve_parent(
    isurus_jsp_value_t *root,
    const char *pointer,
    isurus_jsp_value_t **out_parent,
    char *out_tok,
    size_t out_tok_cap,
    size_t *out_tok_len
) {
    const char *last_slash;
    const char *p;
    isurus_jsp_value_t *cur;
    char tok_buf[ISURUS_JSP_MAX_PATH_LEN];
    if (root == NULL || pointer == NULL || pointer[0] != '/') {
        return ISURUS_JSP_ERR_INVALID_POINTER;
    }
    last_slash = strrchr(pointer, '/');
    cur = root;
    p = pointer;
    while (p < last_slash) {
        const char *start = p + 1;
        const char *end = start;
        size_t tok_len = 0U;
        isurus_jsp_status_t st;
        while (end < last_slash && *end != '/') {
            end++;
        }
        st = isurus_jsp_pointer_unescape(start, (size_t)(end - start), tok_buf, sizeof(tok_buf), &tok_len);
        if (st != ISURUS_JSP_OK) {
            return st;
        }
        if (cur->type == ISURUS_JSP_OBJECT) {
            cur = isurus_jsp_object_get_n(cur, tok_buf, tok_len);
            if (cur == NULL) {
                return ISURUS_JSP_ERR_NOT_FOUND;
            }
        } else if (cur->type == ISURUS_JSP_ARRAY) {
            size_t idx = 0U;
            if (!isurus_jsp__parse_array_index(tok_buf, tok_len, &idx) || idx >= cur->as.array.count) {
                return ISURUS_JSP_ERR_NOT_FOUND;
            }
            cur = cur->as.array.items[idx];
        } else {
            return ISURUS_JSP_ERR_NOT_FOUND;
        }
        p = end;
    }
    *out_parent = cur;
    return isurus_jsp_pointer_unescape(last_slash + 1, strlen(last_slash + 1), out_tok, out_tok_cap, out_tok_len);
}

/* === RFC 6902 JSON Patch (add, remove, replace, test) with Atomic Rollback === */

static inline isurus_jsp_status_t isurus_jsp__patch_apply_one(
    isurus_jsp_value_t **doc_ptr,
    const isurus_jsp_value_t *op_obj,
    size_t op_index,
    isurus_jsp_patch_error_t *err
) {
    const isurus_jsp_value_t *op_v;
    const isurus_jsp_value_t *path_v;
    const char *op;
    const char *path;
    char tok[ISURUS_JSP_MAX_PATH_LEN];
    size_t tok_len = 0U;
    isurus_jsp_value_t *parent = NULL;
    isurus_jsp_status_t st;

    if (op_obj == NULL || op_obj->type != ISURUS_JSP_OBJECT) {
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_INVALID_OP, op_index, "", "patch operation must be an object");
        return ISURUS_JSP_ERR_PATCH_INVALID_OP;
    }
    op_v = isurus_jsp_object_get(op_obj, "op");
    path_v = isurus_jsp_object_get(op_obj, "path");
    if (op_v == NULL || op_v->type != ISURUS_JSP_STRING) {
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_MISSING_FIELD, op_index, "", "patch operation missing string 'op'");
        return ISURUS_JSP_ERR_PATCH_MISSING_FIELD;
    }
    if (path_v == NULL || path_v->type != ISURUS_JSP_STRING) {
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_MISSING_FIELD, op_index, "", "patch operation missing string 'path'");
        return ISURUS_JSP_ERR_PATCH_MISSING_FIELD;
    }
    op = op_v->as.string.data;
    path = path_v->as.string.data;

    if (strcmp(op, "test") == 0) {
        const isurus_jsp_value_t *val_v = isurus_jsp_object_get(op_obj, "value");
        const isurus_jsp_value_t *target = NULL;
        if (val_v == NULL) {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_MISSING_FIELD, op_index, path, "'test' operation missing 'value'");
            return ISURUS_JSP_ERR_PATCH_MISSING_FIELD;
        }
        st = isurus_jsp_pointer_get(*doc_ptr, path, &target);
        if (st != ISURUS_JSP_OK) {
            isurus_jsp__set_patch_err(err, st, op_index, path, "'test' target path not found");
            return st;
        }
        if (!isurus_jsp_equal(target, val_v)) {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_TEST_FAILED, op_index, path, "'test' assertion failed");
            return ISURUS_JSP_ERR_PATCH_TEST_FAILED;
        }
        return ISURUS_JSP_OK;
    }

    if (strcmp(op, "add") == 0) {
        const isurus_jsp_value_t *val_v = isurus_jsp_object_get(op_obj, "value");
        isurus_jsp_value_t *cloned;
        if (val_v == NULL) {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_MISSING_FIELD, op_index, path, "'add' operation missing 'value'");
            return ISURUS_JSP_ERR_PATCH_MISSING_FIELD;
        }
        cloned = isurus_jsp_clone(val_v);
        if (cloned == NULL) {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_OOM, op_index, path, "out of memory");
            return ISURUS_JSP_ERR_OOM;
        }
        if (path[0] == '\0') {
            isurus_jsp_value_free(*doc_ptr);
            *doc_ptr = cloned;
            return ISURUS_JSP_OK;
        }
        st = isurus_jsp__pointer_resolve_parent(*doc_ptr, path, &parent, tok, sizeof(tok), &tok_len);
        if (st != ISURUS_JSP_OK) {
            isurus_jsp_value_free(cloned);
            isurus_jsp__set_patch_err(err, st, op_index, path, "'add' parent path not found");
            return st;
        }
        if (parent->type == ISURUS_JSP_OBJECT) {
            st = isurus_jsp_object_set_n(parent, tok, tok_len, cloned);
            if (st != ISURUS_JSP_OK) {
                isurus_jsp_value_free(cloned);
                isurus_jsp__set_patch_err(err, st, op_index, path, "'add' failed on object");
            }
            return st;
        }
        if (parent->type == ISURUS_JSP_ARRAY) {
            size_t idx = 0U;
            if (tok_len == 1U && tok[0] == '-') {
                st = isurus_jsp_array_push(parent, cloned);
            } else if (isurus_jsp__parse_array_index(tok, tok_len, &idx) && idx <= parent->as.array.count) {
                st = isurus_jsp_array_insert(parent, idx, cloned);
            } else {
                st = ISURUS_JSP_ERR_INVALID_POINTER;
            }
            if (st != ISURUS_JSP_OK) {
                isurus_jsp_value_free(cloned);
                isurus_jsp__set_patch_err(err, st, op_index, path, "'add' invalid array index");
            }
            return st;
        }
        isurus_jsp_value_free(cloned);
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_TYPE_MISMATCH, op_index, path, "'add' parent is not an object or array");
        return ISURUS_JSP_ERR_TYPE_MISMATCH;
    }

    if (strcmp(op, "remove") == 0) {
        size_t i;
        if (path[0] == '\0') {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_INVALID_POINTER, op_index, path, "cannot remove root document");
            return ISURUS_JSP_ERR_INVALID_POINTER;
        }
        st = isurus_jsp__pointer_resolve_parent(*doc_ptr, path, &parent, tok, sizeof(tok), &tok_len);
        if (st != ISURUS_JSP_OK) {
            isurus_jsp__set_patch_err(err, st, op_index, path, "'remove' parent path not found");
            return st;
        }
        if (parent->type == ISURUS_JSP_OBJECT) {
            for (i = 0U; i < parent->as.object.count; i++) {
                if (parent->as.object.members[i].key_len == tok_len &&
                    memcmp(parent->as.object.members[i].key, tok, tok_len) == 0) {
                    free(parent->as.object.members[i].key);
                    isurus_jsp_value_free(parent->as.object.members[i].value);
                    if (i + 1U < parent->as.object.count) {
                        memmove(
                            &parent->as.object.members[i],
                            &parent->as.object.members[i + 1U],
                            (parent->as.object.count - 1U - i) * sizeof(isurus_jsp_member_t)
                        );
                    }
                    parent->as.object.count--;
                    return ISURUS_JSP_OK;
                }
            }
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_NOT_FOUND, op_index, path, "'remove' key not found");
            return ISURUS_JSP_ERR_NOT_FOUND;
        }
        if (parent->type == ISURUS_JSP_ARRAY) {
            size_t idx = 0U;
            if (!isurus_jsp__parse_array_index(tok, tok_len, &idx) || idx >= parent->as.array.count) {
                isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_NOT_FOUND, op_index, path, "'remove' array index out of bounds");
                return ISURUS_JSP_ERR_NOT_FOUND;
            }
            isurus_jsp_value_free(parent->as.array.items[idx]);
            if (idx + 1U < parent->as.array.count) {
                memmove(
                    &parent->as.array.items[idx],
                    &parent->as.array.items[idx + 1U],
                    (parent->as.array.count - 1U - idx) * sizeof(isurus_jsp_value_t *)
                );
            }
            parent->as.array.count--;
            return ISURUS_JSP_OK;
        }
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_TYPE_MISMATCH, op_index, path, "'remove' parent is not an object or array");
        return ISURUS_JSP_ERR_TYPE_MISMATCH;
    }

    if (strcmp(op, "replace") == 0) {
        const isurus_jsp_value_t *val_v = isurus_jsp_object_get(op_obj, "value");
        isurus_jsp_value_t *cloned;
        size_t i;
        if (val_v == NULL) {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_MISSING_FIELD, op_index, path, "'replace' operation missing 'value'");
            return ISURUS_JSP_ERR_PATCH_MISSING_FIELD;
        }
        cloned = isurus_jsp_clone(val_v);
        if (cloned == NULL) {
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_OOM, op_index, path, "out of memory");
            return ISURUS_JSP_ERR_OOM;
        }
        if (path[0] == '\0') {
            isurus_jsp_value_free(*doc_ptr);
            *doc_ptr = cloned;
            return ISURUS_JSP_OK;
        }
        st = isurus_jsp__pointer_resolve_parent(*doc_ptr, path, &parent, tok, sizeof(tok), &tok_len);
        if (st != ISURUS_JSP_OK) {
            isurus_jsp_value_free(cloned);
            isurus_jsp__set_patch_err(err, st, op_index, path, "'replace' parent path not found");
            return st;
        }
        if (parent->type == ISURUS_JSP_OBJECT) {
            for (i = 0U; i < parent->as.object.count; i++) {
                if (parent->as.object.members[i].key_len == tok_len &&
                    memcmp(parent->as.object.members[i].key, tok, tok_len) == 0) {
                    isurus_jsp_value_free(parent->as.object.members[i].value);
                    parent->as.object.members[i].value = cloned;
                    return ISURUS_JSP_OK;
                }
            }
            isurus_jsp_value_free(cloned);
            isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_NOT_FOUND, op_index, path, "'replace' key not found");
            return ISURUS_JSP_ERR_NOT_FOUND;
        }
        if (parent->type == ISURUS_JSP_ARRAY) {
            size_t idx = 0U;
            if (!isurus_jsp__parse_array_index(tok, tok_len, &idx) || idx >= parent->as.array.count) {
                isurus_jsp_value_free(cloned);
                isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_NOT_FOUND, op_index, path, "'replace' array index out of bounds");
                return ISURUS_JSP_ERR_NOT_FOUND;
            }
            isurus_jsp_value_free(parent->as.array.items[idx]);
            parent->as.array.items[idx] = cloned;
            return ISURUS_JSP_OK;
        }
        isurus_jsp_value_free(cloned);
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_TYPE_MISMATCH, op_index, path, "'replace' parent is not an object or array");
        return ISURUS_JSP_ERR_TYPE_MISMATCH;
    }

    isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_INVALID_OP, op_index, path, "unsupported patch op");
    return ISURUS_JSP_ERR_PATCH_INVALID_OP;
}

static inline isurus_jsp_status_t isurus_jsp_patch_apply(
    isurus_jsp_value_t **doc_ptr,
    const isurus_jsp_value_t *patch_doc,
    isurus_jsp_patch_error_t *err
) {
    isurus_jsp_value_t *working;
    size_t i;
    if (err != NULL) {
        err->code = ISURUS_JSP_OK;
        err->op_index = 0U;
        err->path[0] = '\0';
        err->message[0] = '\0';
    }
    if (doc_ptr == NULL || *doc_ptr == NULL || patch_doc == NULL) {
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_NULL_ARG, 0U, "", "null argument");
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    if (patch_doc->type != ISURUS_JSP_ARRAY) {
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_PATCH_INVALID_OP, 0U, "", "patch document must be a JSON array");
        return ISURUS_JSP_ERR_PATCH_INVALID_OP;
    }
    working = isurus_jsp_clone(*doc_ptr);
    if (working == NULL) {
        isurus_jsp__set_patch_err(err, ISURUS_JSP_ERR_OOM, 0U, "", "out of memory cloning document for atomic patch");
        return ISURUS_JSP_ERR_OOM;
    }
    for (i = 0U; i < patch_doc->as.array.count; i++) {
        isurus_jsp_status_t st = isurus_jsp__patch_apply_one(
            &working,
            patch_doc->as.array.items[i],
            i,
            err
        );
        if (st != ISURUS_JSP_OK) {
            /* Atomic rollback: discard working copy, leave *doc_ptr untouched. */
            isurus_jsp_value_free(working);
            return st;
        }
    }
    isurus_jsp_value_free(*doc_ptr);
    *doc_ptr = working;
    return ISURUS_JSP_OK;
}

/* === JSON Schema Validator === */

static inline void isurus_jsp__add_val_err(
    isurus_jsp_validation_t *res,
    const char *path,
    const char *msg
) {
    res->valid = false;
    if (res->error_count >= ISURUS_JSP_MAX_VALIDATION_ERRORS) {
        res->truncated = true;
        return;
    }
    isurus_jsp__copy_str(
        res->errors[res->error_count].path,
        sizeof(res->errors[res->error_count].path),
        path ? path : ""
    );
    isurus_jsp__copy_str(
        res->errors[res->error_count].message,
        sizeof(res->errors[res->error_count].message),
        msg
    );
    res->error_count++;
}

static inline void isurus_jsp__join_path(
    char *dst,
    size_t dst_cap,
    const char *base,
    const char *seg,
    size_t seg_len
) {
    size_t pos = 0U;
    size_t base_len = (base != NULL) ? strlen(base) : 0U;
    size_t i;
    if (dst_cap == 0U) {
        return;
    }
    if (base_len >= dst_cap) {
        base_len = dst_cap - 1U;
    }
    if (base_len > 0U) {
        memcpy(dst, base, base_len);
        pos = base_len;
    }
    if (pos + 1U < dst_cap) {
        dst[pos++] = '/';
    }
    for (i = 0U; i < seg_len && pos + 1U < dst_cap; i++) {
        char c = seg[i];
        if (c == '~') {
            if (pos + 2U < dst_cap) {
                dst[pos++] = '~';
                dst[pos++] = '0';
            } else {
                break;
            }
        } else if (c == '/') {
            if (pos + 2U < dst_cap) {
                dst[pos++] = '~';
                dst[pos++] = '1';
            } else {
                break;
            }
        } else {
            dst[pos++] = c;
        }
    }
    dst[pos] = '\0';
}

static inline bool isurus_jsp__matches_type_name(
    const isurus_jsp_value_t *instance,
    const char *type_name
) {
    if (strcmp(type_name, "null") == 0)    return instance->type == ISURUS_JSP_NULL;
    if (strcmp(type_name, "boolean") == 0) return instance->type == ISURUS_JSP_BOOL;
    if (strcmp(type_name, "number") == 0)  return instance->type == ISURUS_JSP_NUMBER;
    if (strcmp(type_name, "integer") == 0) return isurus_jsp__is_integer_value(instance);
    if (strcmp(type_name, "string") == 0)  return instance->type == ISURUS_JSP_STRING;
    if (strcmp(type_name, "array") == 0)   return instance->type == ISURUS_JSP_ARRAY;
    if (strcmp(type_name, "object") == 0)  return instance->type == ISURUS_JSP_OBJECT;
    return false;
}

static inline void isurus_jsp__validate_node(
    const isurus_jsp_value_t *schema,
    const isurus_jsp_value_t *instance,
    const char *path,
    size_t depth,
    isurus_jsp_validation_t *res
) {
    const isurus_jsp_value_t *kw;
    size_t i;
    char child_path[ISURUS_JSP_MAX_PATH_LEN];
    char msg[ISURUS_JSP_MAX_MSG_LEN];

    if (depth >= ISURUS_JSP_MAX_DEPTH) {
        isurus_jsp__add_val_err(res, path, "maximum schema validation depth exceeded");
        return;
    }
    if (schema == NULL || schema->type != ISURUS_JSP_OBJECT || instance == NULL) {
        isurus_jsp__add_val_err(res, path, "schema must be a JSON object");
        return;
    }

    /* type */
    kw = isurus_jsp_object_get(schema, "type");
    if (kw != NULL) {
        bool ok = false;
        if (kw->type == ISURUS_JSP_STRING) {
            ok = isurus_jsp__matches_type_name(instance, kw->as.string.data);
            if (!ok) {
                snprintf(msg, sizeof(msg), "expected type '%s'", kw->as.string.data);
                isurus_jsp__add_val_err(res, path, msg);
            }
        } else if (kw->type == ISURUS_JSP_ARRAY) {
            for (i = 0U; i < kw->as.array.count; i++) {
                const isurus_jsp_value_t *ti = kw->as.array.items[i];
                if (ti->type == ISURUS_JSP_STRING && isurus_jsp__matches_type_name(instance, ti->as.string.data)) {
                    ok = true;
                    break;
                }
            }
            if (!ok) {
                isurus_jsp__add_val_err(res, path, "value does not match any allowed type");
            }
        }
    }

    /* enum */
    kw = isurus_jsp_object_get(schema, "enum");
    if (kw != NULL && kw->type == ISURUS_JSP_ARRAY) {
        bool matched = false;
        for (i = 0U; i < kw->as.array.count; i++) {
            if (isurus_jsp_equal(instance, kw->as.array.items[i])) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            isurus_jsp__add_val_err(res, path, "value is not in allowed enum set");
        }
    }

    /* String checks: minLength / maxLength */
    if (instance->type == ISURUS_JSP_STRING) {
        size_t slen = isurus_jsp__utf8_codepoint_len(instance->as.string.data, instance->as.string.len);
        kw = isurus_jsp_object_get(schema, "minLength");
        if (kw != NULL && kw->type == ISURUS_JSP_NUMBER && (double)slen < kw->as.number.value) {
            snprintf(msg, sizeof(msg), "string length %lu is less than minLength %.0f", (unsigned long)slen, kw->as.number.value);
            isurus_jsp__add_val_err(res, path, msg);
        }
        kw = isurus_jsp_object_get(schema, "maxLength");
        if (kw != NULL && kw->type == ISURUS_JSP_NUMBER && (double)slen > kw->as.number.value) {
            snprintf(msg, sizeof(msg), "string length %lu exceeds maxLength %.0f", (unsigned long)slen, kw->as.number.value);
            isurus_jsp__add_val_err(res, path, msg);
        }
    }

    /* Number checks: minimum / maximum */
    if (instance->type == ISURUS_JSP_NUMBER) {
        double val = instance->as.number.value;
        kw = isurus_jsp_object_get(schema, "minimum");
        if (kw != NULL && kw->type == ISURUS_JSP_NUMBER && val < kw->as.number.value) {
            snprintf(msg, sizeof(msg), "value %.15g is less than minimum %.15g", val, kw->as.number.value);
            isurus_jsp__add_val_err(res, path, msg);
        }
        kw = isurus_jsp_object_get(schema, "maximum");
        if (kw != NULL && kw->type == ISURUS_JSP_NUMBER && val > kw->as.number.value) {
            snprintf(msg, sizeof(msg), "value %.15g exceeds maximum %.15g", val, kw->as.number.value);
            isurus_jsp__add_val_err(res, path, msg);
        }
    }

    /* Array checks: minItems / maxItems / items */
    if (instance->type == ISURUS_JSP_ARRAY) {
        size_t cnt = instance->as.array.count;
        kw = isurus_jsp_object_get(schema, "minItems");
        if (kw != NULL && kw->type == ISURUS_JSP_NUMBER && (double)cnt < kw->as.number.value) {
            snprintf(msg, sizeof(msg), "array length %lu is less than minItems %.0f", (unsigned long)cnt, kw->as.number.value);
            isurus_jsp__add_val_err(res, path, msg);
        }
        kw = isurus_jsp_object_get(schema, "maxItems");
        if (kw != NULL && kw->type == ISURUS_JSP_NUMBER && (double)cnt > kw->as.number.value) {
            snprintf(msg, sizeof(msg), "array length %lu exceeds maxItems %.0f", (unsigned long)cnt, kw->as.number.value);
            isurus_jsp__add_val_err(res, path, msg);
        }
        kw = isurus_jsp_object_get(schema, "items");
        if (kw != NULL && kw->type == ISURUS_JSP_OBJECT) {
            char idx_buf[32];
            for (i = 0U; i < cnt; i++) {
                int ilen = snprintf(idx_buf, sizeof(idx_buf), "%lu", (unsigned long)i);
                if (ilen > 0) {
                    isurus_jsp__join_path(child_path, sizeof(child_path), path, idx_buf, (size_t)ilen);
                    isurus_jsp__validate_node(kw, instance->as.array.items[i], child_path, depth + 1U, res);
                }
            }
        }
    }

    /* Object checks: required / properties / additionalProperties: false */
    if (instance->type == ISURUS_JSP_OBJECT) {
        const isurus_jsp_value_t *props = isurus_jsp_object_get(schema, "properties");
        const isurus_jsp_value_t *addl = isurus_jsp_object_get(schema, "additionalProperties");
        kw = isurus_jsp_object_get(schema, "required");
        if (kw != NULL && kw->type == ISURUS_JSP_ARRAY) {
            for (i = 0U; i < kw->as.array.count; i++) {
                const isurus_jsp_value_t *req_key = kw->as.array.items[i];
                if (req_key->type == ISURUS_JSP_STRING) {
                    if (isurus_jsp_object_get_n(instance, req_key->as.string.data, req_key->as.string.len) == NULL) {
                        isurus_jsp__join_path(child_path, sizeof(child_path), path, req_key->as.string.data, req_key->as.string.len);
                        snprintf(msg, sizeof(msg), "required property '%s' is missing", req_key->as.string.data);
                        isurus_jsp__add_val_err(res, child_path, msg);
                    }
                }
            }
        }
        if (props != NULL && props->type == ISURUS_JSP_OBJECT) {
            for (i = 0U; i < props->as.object.count; i++) {
                const isurus_jsp_member_t *pm = &props->as.object.members[i];
                const isurus_jsp_value_t *inst_val = isurus_jsp_object_get_n(instance, pm->key, pm->key_len);
                if (inst_val != NULL) {
                    isurus_jsp__join_path(child_path, sizeof(child_path), path, pm->key, pm->key_len);
                    isurus_jsp__validate_node(pm->value, inst_val, child_path, depth + 1U, res);
                }
            }
        }
        if (addl != NULL && addl->type == ISURUS_JSP_BOOL && !addl->as.boolean) {
            for (i = 0U; i < instance->as.object.count; i++) {
                const isurus_jsp_member_t *im = &instance->as.object.members[i];
                bool declared = (props != NULL && props->type == ISURUS_JSP_OBJECT &&
                                 isurus_jsp_object_get_n(props, im->key, im->key_len) != NULL);
                if (!declared) {
                    isurus_jsp__join_path(child_path, sizeof(child_path), path, im->key, im->key_len);
                    snprintf(msg, sizeof(msg), "additional property '%s' is not allowed", im->key);
                    isurus_jsp__add_val_err(res, child_path, msg);
                }
            }
        }
    }
}

static inline isurus_jsp_status_t isurus_jsp_validate(
    const isurus_jsp_value_t *schema,
    const isurus_jsp_value_t *instance,
    isurus_jsp_validation_t *out
) {
    if (out == NULL) {
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->valid = true;
    if (schema == NULL || instance == NULL) {
        out->valid = false;
        isurus_jsp__add_val_err(out, "", "schema or instance is null");
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    if (schema->type != ISURUS_JSP_OBJECT) {
        out->valid = false;
        isurus_jsp__add_val_err(out, "", "schema must be a JSON object");
        return ISURUS_JSP_ERR_INVALID_SCHEMA;
    }
    isurus_jsp__validate_node(schema, instance, "", 0U, out);
    return out->valid ? ISURUS_JSP_OK : ISURUS_JSP_ERR_VALIDATION_FAILED;
}

/* === RFC 9457 Problem Details (application/problem+json) Serializer === */

static inline void isurus_jsp__w_problem_field(
    isurus_jsp__writer_t *w,
    bool *first,
    const char *key,
    const char *val
) {
    if (val == NULL) {
        return;
    }
    if (!(*first)) {
        isurus_jsp__w_char(w, ',');
    }
    *first = false;
    isurus_jsp__w_str_escaped(w, key, strlen(key));
    isurus_jsp__w_char(w, ':');
    isurus_jsp__w_str_escaped(w, val, strlen(val));
}

static inline isurus_jsp_status_t isurus_jsp_problem_serialize(
    const isurus_jsp_problem_t *problem,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    isurus_jsp__writer_t w;
    bool first = true;
    char num_buf[32];
    int n;
    size_t i;

    if (problem == NULL || (out == NULL && out_cap > 0U)) {
        return ISURUS_JSP_ERR_NULL_ARG;
    }
    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    w.buf = out;
    w.cap = out_cap;
    w.pos = 0U;
    w.overflow = false;

    isurus_jsp__w_char(&w, '{');
    isurus_jsp__w_problem_field(&w, &first, "type", problem->type ? problem->type : "about:blank");
    isurus_jsp__w_problem_field(&w, &first, "title", problem->title);
    if (problem->status > 0) {
        if (!first) {
            isurus_jsp__w_char(&w, ',');
        }
        first = false;
        isurus_jsp__w_str_escaped(&w, "status", 6U);
        isurus_jsp__w_char(&w, ':');
        n = snprintf(num_buf, sizeof(num_buf), "%d", problem->status);
        if (n > 0) {
            isurus_jsp__w_raw(&w, num_buf, (size_t)n);
        }
    }
    isurus_jsp__w_problem_field(&w, &first, "detail", problem->detail);
    isurus_jsp__w_problem_field(&w, &first, "instance", problem->instance);

    if (problem->validation != NULL && problem->validation->error_count > 0U) {
        if (!first) {
            isurus_jsp__w_char(&w, ',');
        }
        first = false;
        isurus_jsp__w_str_escaped(&w, "errors", 6U);
        isurus_jsp__w_char(&w, ':');
        isurus_jsp__w_char(&w, '[');
        for (i = 0U; i < problem->validation->error_count; i++) {
            const isurus_jsp_validation_error_t *ve = &problem->validation->errors[i];
            if (i > 0U) {
                isurus_jsp__w_char(&w, ',');
            }
            isurus_jsp__w_char(&w, '{');
            isurus_jsp__w_str_escaped(&w, "path", 4U);
            isurus_jsp__w_char(&w, ':');
            isurus_jsp__w_str_escaped(&w, ve->path, strlen(ve->path));
            isurus_jsp__w_char(&w, ',');
            isurus_jsp__w_str_escaped(&w, "message", 7U);
            isurus_jsp__w_char(&w, ':');
            isurus_jsp__w_str_escaped(&w, ve->message, strlen(ve->message));
            isurus_jsp__w_char(&w, '}');
        }
        isurus_jsp__w_char(&w, ']');
    }

    isurus_jsp__w_char(&w, '}');
    if (out_len != NULL) {
        *out_len = w.pos;
    }
    return w.overflow ? ISURUS_JSP_ERR_BUFFER_TOO_SMALL : ISURUS_JSP_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_JSON_SCHEMA_PATCH_H */
