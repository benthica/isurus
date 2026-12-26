#ifndef ISURUS_MULTIPART_H
#define ISURUS_MULTIPART_H

/*
 * isurus_multipart.h — Streaming RFC 7578 multipart/form-data &
 * application/x-www-form-urlencoded parser for Isurus.
 *
 * Strict ISO C99, header-only, zero external dependencies, co-includable
 * with runtime/isurus_rt.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 2046 §5.1.1 maximum boundary length (excluding leading "--"). */
#define ISURUS_MP_MAX_BOUNDARY_LEN 70u
/* "\r\n--" + 70-byte boundary */
#define ISURUS_MP_MAX_DELIM_LEN (ISURUS_MP_MAX_BOUNDARY_LEN + 4u)

#define ISURUS_MP_DEFAULT_MAX_PARTS        128u
#define ISURUS_MP_DEFAULT_MAX_HEADER_BYTES 16384u
#define ISURUS_MP_DEFAULT_MAX_PART_BYTES   (16u * 1024u * 1024u)
#define ISURUS_MP_DEFAULT_MAX_TOTAL_BYTES  (64u * 1024u * 1024u)

#define ISURUS_FORM_DEFAULT_MAX_PAIRS       256u
#define ISURUS_FORM_DEFAULT_MAX_INPUT_BYTES (16u * 1024u * 1024u)
#define ISURUS_FORM_DEFAULT_MAX_DECODED_LEN (16u * 1024u * 1024u)

typedef enum {
    ISURUS_MP_OK               = 0,
    ISURUS_MP_DONE             = 1,
    ISURUS_MP_ERR_INVALID_ARG  = -1,
    ISURUS_MP_ERR_NO_BOUNDARY  = -2,
    ISURUS_MP_ERR_BAD_BOUNDARY = -3,
    ISURUS_MP_ERR_SYNTAX       = -4,
    ISURUS_MP_ERR_LIMIT_PARTS  = -5,
    ISURUS_MP_ERR_LIMIT_HEADER = -6,
    ISURUS_MP_ERR_LIMIT_PART   = -7,
    ISURUS_MP_ERR_LIMIT_TOTAL  = -8,
    ISURUS_MP_ERR_CALLBACK     = -9,
    ISURUS_MP_ERR_BAD_ENCODING = -10,
    ISURUS_MP_ERR_NUL_BYTE     = -11,
    ISURUS_MP_ERR_OVERFLOW     = -12,
    ISURUS_MP_ERR_NOMEM        = -13,
    ISURUS_MP_ERR_INCOMPLETE   = -14
} isurus_mp_err_t;

typedef struct {
    void *user_data;
    int (*on_part_begin)(void *user_data,
                         const char *name,
                         const char *filename,
                         const char *content_type);
    int (*on_part_data)(void *user_data,
                        const uint8_t *chunk,
                        size_t len);
    int (*on_part_end)(void *user_data);
} isurus_mp_callbacks_t;

typedef struct {
    size_t max_parts;        /* 0 => ISURUS_MP_DEFAULT_MAX_PARTS */
    size_t max_header_bytes; /* 0 => ISURUS_MP_DEFAULT_MAX_HEADER_BYTES */
    size_t max_part_bytes;   /* 0 => ISURUS_MP_DEFAULT_MAX_PART_BYTES */
    size_t max_total_bytes;  /* 0 => ISURUS_MP_DEFAULT_MAX_TOTAL_BYTES */
} isurus_mp_limits_t;

typedef enum {
    ISURUS_MP_STATE_PREAMBLE = 0,
    ISURUS_MP_STATE_BOUNDARY_AFTER,
    ISURUS_MP_STATE_BOUNDARY_DASH,
    ISURUS_MP_STATE_BOUNDARY_LF,
    ISURUS_MP_STATE_HEADERS,
    ISURUS_MP_STATE_DATA,
    ISURUS_MP_STATE_DONE,
    ISURUS_MP_STATE_ERROR
} isurus_mp_state_t;

typedef struct {
    isurus_mp_state_t state;
    isurus_mp_err_t err;

    isurus_mp_callbacks_t cb;
    isurus_mp_limits_t limits;

    char dash_boundary[ISURUS_MP_MAX_BOUNDARY_LEN + 3u]; /* "--" + boundary + '\0' */
    size_t dash_boundary_len;
    uint8_t crlf_boundary[ISURUS_MP_MAX_DELIM_LEN + 1u]; /* "\r\n--" + boundary */
    size_t crlf_boundary_len;

    /* Streaming lookahead/match buffer for boundaries */
    uint8_t tail[ISURUS_MP_MAX_DELIM_LEN + 1u];
    size_t tail_len;
    bool preamble_at_bol;
    size_t preamble_match;

    /* Counters for DoS limits */
    size_t part_count;
    size_t part_bytes;
    size_t total_bytes;

    /* Dynamic header accumulator (bounded by limits.max_header_bytes) */
    char *header_buf;
    size_t header_len;
    size_t header_cap;

    /* Reusable metadata buffers for current part */
    char *name_buf;
    size_t name_cap;
    char *filename_buf;
    size_t filename_cap;
    char *ct_buf;
    size_t ct_cap;
} isurus_mp_parser_t;

typedef struct {
    bool reject_nul;         /* Reject %00 and raw NUL bytes */
    size_t max_pairs;        /* 0 => ISURUS_FORM_DEFAULT_MAX_PAIRS */
    size_t max_input_bytes;  /* 0 => ISURUS_FORM_DEFAULT_MAX_INPUT_BYTES */
    size_t max_decoded_len;  /* 0 => ISURUS_FORM_DEFAULT_MAX_DECODED_LEN */
} isurus_form_opts_t;

typedef int (*isurus_form_pair_cb)(void *user_data,
                                   const char *key, size_t key_len,
                                   const char *val, size_t val_len);

/* --- Internal ASCII helpers (locale-independent) --- */

static inline int isurus_mp_ascii_lower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c + ('a' - 'A'));
    }
    return (int)c;
}

static inline bool isurus_mp_ascii_isalpha(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline bool isurus_mp_ascii_isdigit(unsigned char c) {
    return c >= '0' && c <= '9';
}

static inline bool isurus_mp_is_ows(unsigned char c) {
    return c == ' ' || c == '\t';
}

static inline int isurus_mp_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static inline bool isurus_mp_strncaseeq(const char *a, size_t a_len,
                                        const char *b, size_t b_len) {
    size_t i;
    if (a_len != b_len) return false;
    for (i = 0; i < a_len; i++) {
        if (isurus_mp_ascii_lower((unsigned char)a[i]) !=
            isurus_mp_ascii_lower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static inline bool isurus_mp_is_bchar(unsigned char c) {
    /* RFC 2046 §5.1.1 bcharsnospace / space */
    if (isurus_mp_ascii_isalpha(c) || isurus_mp_ascii_isdigit(c)) {
        return true;
    }
    switch (c) {
        case '\'': case '(': case ')': case '+': case '_':
        case ',':  case '-': case '.': case '/': case ':':
        case '=':  case '?': case ' ':
            return true;
        default:
            return false;
    }
}

static inline bool isurus_mp_validate_boundary(const char *b, size_t len) {
    size_t i;
    if (b == NULL || len == 0 || len > ISURUS_MP_MAX_BOUNDARY_LEN) {
        return false;
    }
    if (b[len - 1] == ' ') {
        return false;
    }
    for (i = 0; i < len; i++) {
        if (!isurus_mp_is_bchar((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static inline isurus_mp_err_t isurus_mp_ensure_buf(char **buf,
                                                   size_t *cap,
                                                   size_t needed) {
    char *next;
    size_t new_cap;
    if (*cap >= needed) return ISURUS_MP_OK;
    new_cap = (*cap == 0) ? 128u : *cap;
    while (new_cap < needed) {
        if (new_cap > ((size_t)-1) / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    next = (char *)realloc(*buf, new_cap);
    if (next == NULL) return ISURUS_MP_ERR_NOMEM;
    *buf = next;
    *cap = new_cap;
    return ISURUS_MP_OK;
}

/* --- Error strings --- */

static inline const char *isurus_mp_strerror(isurus_mp_err_t err) {
    switch (err) {
        case ISURUS_MP_OK:               return "ok";
        case ISURUS_MP_DONE:             return "done";
        case ISURUS_MP_ERR_INVALID_ARG:  return "invalid argument";
        case ISURUS_MP_ERR_NO_BOUNDARY:  return "missing boundary parameter";
        case ISURUS_MP_ERR_BAD_BOUNDARY: return "invalid boundary parameter";
        case ISURUS_MP_ERR_SYNTAX:       return "malformed multipart syntax";
        case ISURUS_MP_ERR_LIMIT_PARTS:  return "max_parts limit exceeded";
        case ISURUS_MP_ERR_LIMIT_HEADER: return "max_header_bytes limit exceeded";
        case ISURUS_MP_ERR_LIMIT_PART:   return "max_part_bytes limit exceeded";
        case ISURUS_MP_ERR_LIMIT_TOTAL:  return "max_total_bytes limit exceeded";
        case ISURUS_MP_ERR_CALLBACK:     return "callback aborted parsing";
        case ISURUS_MP_ERR_BAD_ENCODING: return "invalid percent-encoding";
        case ISURUS_MP_ERR_NUL_BYTE:     return "forbidden NUL byte";
        case ISURUS_MP_ERR_OVERFLOW:     return "output buffer too small";
        case ISURUS_MP_ERR_NOMEM:        return "out of memory";
        case ISURUS_MP_ERR_INCOMPLETE:   return "unexpected end of stream";
        default:                         return "unknown error";
    }
}

/* --- Filename path-traversal sanitizer --- */

static inline isurus_mp_err_t isurus_mp_sanitize_filename(const char *raw,
                                                          size_t raw_len,
                                                          char *out,
                                                          size_t out_cap,
                                                          size_t *out_len) {
    size_t i;
    size_t start = 0;
    size_t base_len;
    const char *base;

    if (raw == NULL || out == NULL || out_cap == 0) {
        return ISURUS_MP_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    if (out_len != NULL) *out_len = 0;

    /* Reject NUL bytes and ASCII control characters (0x00..0x1F, 0x7F). */
    for (i = 0; i < raw_len; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == 0x00) {
            return ISURUS_MP_ERR_NUL_BYTE;
        }
        if (c < 0x20 || c == 0x7F) {
            return ISURUS_MP_ERR_SYNTAX;
        }
        if (c == '/' || c == '\\') {
            start = i + 1u;
        }
    }

    base = raw + start;
    base_len = raw_len - start;

    /* Strip Windows drive prefix such as "C:" if no slash followed it. */
    if (base_len >= 2u && isurus_mp_ascii_isalpha((unsigned char)base[0]) && base[1] == ':') {
        base += 2u;
        base_len -= 2u;
    }

    /* Reject empty basename, ".", or "..". */
    if (base_len == 0) {
        return ISURUS_MP_ERR_SYNTAX;
    }
    if (base_len == 1u && base[0] == '.') {
        return ISURUS_MP_ERR_SYNTAX;
    }
    if (base_len == 2u && base[0] == '.' && base[1] == '.') {
        return ISURUS_MP_ERR_SYNTAX;
    }

    if (base_len + 1u > out_cap) {
        return ISURUS_MP_ERR_OVERFLOW;
    }
    memcpy(out, base, base_len);
    out[base_len] = '\0';
    if (out_len != NULL) *out_len = base_len;
    return ISURUS_MP_OK;
}

/* --- Content-Type boundary extractor --- */

static inline isurus_mp_err_t isurus_mp_extract_boundary(const char *content_type,
                                                         size_t content_type_len,
                                                         char *out_boundary,
                                                         size_t out_cap,
                                                         size_t *out_len) {
    size_t i = 0;
    size_t mt_start, mt_end;
    bool found = false;
    char tmp[ISURUS_MP_MAX_BOUNDARY_LEN + 1u];
    size_t tmp_len = 0;

    if (content_type == NULL || out_boundary == NULL || out_cap == 0) {
        return ISURUS_MP_ERR_INVALID_ARG;
    }
    out_boundary[0] = '\0';
    if (out_len != NULL) *out_len = 0;

    /* Reject embedded NUL or CR/LF in Content-Type header value. */
    for (i = 0; i < content_type_len; i++) {
        unsigned char c = (unsigned char)content_type[i];
        if (c == 0x00) return ISURUS_MP_ERR_NUL_BYTE;
        if (c == '\r' || c == '\n') return ISURUS_MP_ERR_SYNTAX;
    }

    i = 0;
    while (i < content_type_len && isurus_mp_is_ows((unsigned char)content_type[i])) {
        i++;
    }
    mt_start = i;
    while (i < content_type_len && content_type[i] != ';' &&
           !isurus_mp_is_ows((unsigned char)content_type[i])) {
        i++;
    }
    mt_end = i;
    if (!isurus_mp_strncaseeq(content_type + mt_start, mt_end - mt_start,
                              "multipart/form-data", 19u)) {
        return ISURUS_MP_ERR_NO_BOUNDARY;
    }

    while (i < content_type_len) {
        size_t key_start, key_end;
        bool is_boundary;
        char val_buf[ISURUS_MP_MAX_BOUNDARY_LEN + 1u];
        size_t val_len = 0;

        while (i < content_type_len && isurus_mp_is_ows((unsigned char)content_type[i])) {
            i++;
        }
        if (i >= content_type_len) break;
        if (content_type[i] != ';') {
            return ISURUS_MP_ERR_SYNTAX;
        }
        i++; /* skip ';' */
        while (i < content_type_len && isurus_mp_is_ows((unsigned char)content_type[i])) {
            i++;
        }
        if (i >= content_type_len) break;

        key_start = i;
        while (i < content_type_len && content_type[i] != '=' &&
               content_type[i] != ';' &&
               !isurus_mp_is_ows((unsigned char)content_type[i])) {
            i++;
        }
        key_end = i;
        while (i < content_type_len && isurus_mp_is_ows((unsigned char)content_type[i])) {
            i++;
        }
        if (i >= content_type_len || content_type[i] != '=') {
            return ISURUS_MP_ERR_SYNTAX;
        }
        i++; /* skip '=' */
        while (i < content_type_len && isurus_mp_is_ows((unsigned char)content_type[i])) {
            i++;
        }

        is_boundary = isurus_mp_strncaseeq(content_type + key_start,
                                           key_end - key_start,
                                           "boundary", 8u);

        if (i < content_type_len && content_type[i] == '"') {
            bool closed = false;
            i++; /* skip opening quote */
            while (i < content_type_len) {
                char c = content_type[i++];
                if (c == '"') {
                    closed = true;
                    break;
                }
                if (c == '\\') {
                    if (i >= content_type_len) {
                        return ISURUS_MP_ERR_BAD_BOUNDARY;
                    }
                    c = content_type[i++];
                }
                if (is_boundary) {
                    if (val_len >= ISURUS_MP_MAX_BOUNDARY_LEN) {
                        return ISURUS_MP_ERR_BAD_BOUNDARY;
                    }
                    val_buf[val_len++] = c;
                }
            }
            if (!closed) {
                return is_boundary ? ISURUS_MP_ERR_BAD_BOUNDARY : ISURUS_MP_ERR_SYNTAX;
            }
        } else {
            size_t vstart = i;
            size_t vend;
            while (i < content_type_len && content_type[i] != ';' &&
                   !isurus_mp_is_ows((unsigned char)content_type[i])) {
                i++;
            }
            vend = i;
            if (is_boundary) {
                size_t raw_vlen = vend - vstart;
                if (raw_vlen == 0 || raw_vlen > ISURUS_MP_MAX_BOUNDARY_LEN) {
                    return ISURUS_MP_ERR_BAD_BOUNDARY;
                }
                memcpy(val_buf, content_type + vstart, raw_vlen);
                val_len = raw_vlen;
            }
        }

        if (is_boundary) {
            if (found) {
                /* Reject duplicate boundary parameters (smuggling defense). */
                return ISURUS_MP_ERR_BAD_BOUNDARY;
            }
            if (!isurus_mp_validate_boundary(val_buf, val_len)) {
                return ISURUS_MP_ERR_BAD_BOUNDARY;
            }
            memcpy(tmp, val_buf, val_len);
            tmp[val_len] = '\0';
            tmp_len = val_len;
            found = true;
        }
    }

    if (!found) {
        return ISURUS_MP_ERR_NO_BOUNDARY;
    }
    if (tmp_len + 1u > out_cap) {
        return ISURUS_MP_ERR_OVERFLOW;
    }
    memcpy(out_boundary, tmp, tmp_len + 1u);
    if (out_len != NULL) *out_len = tmp_len;
    return ISURUS_MP_OK;
}

/* --- Multipart header parsing --- */

static inline isurus_mp_err_t isurus_mp_parse_cd_params(isurus_mp_parser_t *p,
                                                        const char *val,
                                                        size_t val_len,
                                                        bool *has_name,
                                                        bool *has_filename) {
    size_t i = 0;
    size_t dt_start, dt_end;

    *has_name = false;
    *has_filename = false;

    while (i < val_len && isurus_mp_is_ows((unsigned char)val[i])) i++;
    dt_start = i;
    while (i < val_len && val[i] != ';' && !isurus_mp_is_ows((unsigned char)val[i])) i++;
    dt_end = i;

    if (!isurus_mp_strncaseeq(val + dt_start, dt_end - dt_start, "form-data", 9u)) {
        return ISURUS_MP_ERR_SYNTAX;
    }

    while (i < val_len) {
        size_t kstart, kend;
        bool is_name, is_filename;
        char *param_buf = NULL;
        size_t param_len = 0;
        size_t param_cap = 0;
        isurus_mp_err_t rc;

        while (i < val_len && isurus_mp_is_ows((unsigned char)val[i])) i++;
        if (i >= val_len) break;
        if (val[i] != ';') return ISURUS_MP_ERR_SYNTAX;
        i++;
        while (i < val_len && isurus_mp_is_ows((unsigned char)val[i])) i++;
        if (i >= val_len) break;

        kstart = i;
        while (i < val_len && val[i] != '=' && val[i] != ';' &&
               !isurus_mp_is_ows((unsigned char)val[i])) i++;
        kend = i;
        while (i < val_len && isurus_mp_is_ows((unsigned char)val[i])) i++;
        if (i >= val_len || val[i] != '=') return ISURUS_MP_ERR_SYNTAX;
        i++;
        while (i < val_len && isurus_mp_is_ows((unsigned char)val[i])) i++;

        is_name = isurus_mp_strncaseeq(val + kstart, kend - kstart, "name", 4u);
        is_filename = isurus_mp_strncaseeq(val + kstart, kend - kstart, "filename", 8u);

        if (i < val_len && val[i] == '"') {
            bool closed = false;
            i++;
            while (i < val_len) {
                char c = val[i++];
                if (c == '"') {
                    closed = true;
                    break;
                }
                if (c == '\\') {
                    if (i < val_len && (val[i] == '"' || val[i] == '\\')) {
                        c = val[i++];
                    }
                }
                if (is_name || is_filename) {
                    rc = isurus_mp_ensure_buf(&param_buf, &param_cap, param_len + 2u);
                    if (rc != ISURUS_MP_OK) {
                        free(param_buf);
                        return rc;
                    }
                    param_buf[param_len++] = c;
                }
            }
            if (!closed) {
                free(param_buf);
                return ISURUS_MP_ERR_SYNTAX;
            }
        } else {
            size_t vstart = i;
            size_t vlen;
            while (i < val_len && val[i] != ';' && !isurus_mp_is_ows((unsigned char)val[i])) i++;
            vlen = i - vstart;
            if (is_name || is_filename) {
                rc = isurus_mp_ensure_buf(&param_buf, &param_cap, vlen + 1u);
                if (rc != ISURUS_MP_OK) {
                    free(param_buf);
                    return rc;
                }
                if (vlen > 0) memcpy(param_buf, val + vstart, vlen);
                param_len = vlen;
            }
        }

        if (is_name) {
            if (param_len == 0) {
                free(param_buf);
                return ISURUS_MP_ERR_SYNTAX;
            }
            rc = isurus_mp_ensure_buf(&p->name_buf, &p->name_cap, param_len + 1u);
            if (rc != ISURUS_MP_OK) {
                free(param_buf);
                return rc;
            }
            memcpy(p->name_buf, param_buf, param_len);
            p->name_buf[param_len] = '\0';
            *has_name = true;
        } else if (is_filename) {
            size_t clean_len = 0;
            rc = isurus_mp_ensure_buf(&p->filename_buf, &p->filename_cap, param_len + 1u);
            if (rc != ISURUS_MP_OK) {
                free(param_buf);
                return rc;
            }
            rc = isurus_mp_sanitize_filename(param_buf ? param_buf : "",
                                             param_len,
                                             p->filename_buf,
                                             p->filename_cap,
                                             &clean_len);
            free(param_buf);
            if (rc != ISURUS_MP_OK) {
                return rc;
            }
            *has_filename = true;
            continue;
        }
        free(param_buf);
    }

    return ISURUS_MP_OK;
}

static inline isurus_mp_err_t isurus_mp_parse_headers_block(isurus_mp_parser_t *p) {
    size_t pos = 0;
    bool has_name = false;
    bool has_filename = false;
    bool has_ct = false;
    isurus_mp_err_t rc;

    while (pos < p->header_len) {
        size_t line_start = pos;
        size_t line_end;
        size_t colon;
        size_t hname_len;
        size_t vstart, vend;

        while (pos < p->header_len && p->header_buf[pos] != '\n') {
            if (p->header_buf[pos] == '\0') {
                return ISURUS_MP_ERR_NUL_BYTE;
            }
            pos++;
        }
        line_end = pos;
        if (pos < p->header_len && p->header_buf[pos] == '\n') {
            pos++;
        }
        if (line_end > line_start && p->header_buf[line_end - 1u] == '\r') {
            line_end--;
        }
        if (line_end == line_start) {
            break; /* Empty line ends headers */
        }

        colon = line_start;
        while (colon < line_end && p->header_buf[colon] != ':') {
            colon++;
        }
        if (colon >= line_end || colon == line_start) {
            return ISURUS_MP_ERR_SYNTAX;
        }
        hname_len = colon - line_start;

        vstart = colon + 1u;
        while (vstart < line_end && isurus_mp_is_ows((unsigned char)p->header_buf[vstart])) {
            vstart++;
        }
        vend = line_end;
        while (vend > vstart && isurus_mp_is_ows((unsigned char)p->header_buf[vend - 1u])) {
            vend--;
        }

        if (isurus_mp_strncaseeq(p->header_buf + line_start, hname_len,
                                 "content-disposition", 19u)) {
            rc = isurus_mp_parse_cd_params(p,
                                           p->header_buf + vstart,
                                           vend - vstart,
                                           &has_name,
                                           &has_filename);
            if (rc != ISURUS_MP_OK) return rc;
        } else if (isurus_mp_strncaseeq(p->header_buf + line_start, hname_len,
                                        "content-type", 12u)) {
            size_t ct_len = vend - vstart;
            rc = isurus_mp_ensure_buf(&p->ct_buf, &p->ct_cap, ct_len + 1u);
            if (rc != ISURUS_MP_OK) return rc;
            if (ct_len > 0) memcpy(p->ct_buf, p->header_buf + vstart, ct_len);
            p->ct_buf[ct_len] = '\0';
            has_ct = true;
        }
    }

    if (!has_name) {
        return ISURUS_MP_ERR_SYNTAX;
    }

    if (p->cb.on_part_begin != NULL) {
        int cb_rc = p->cb.on_part_begin(
            p->cb.user_data,
            p->name_buf,
            has_filename ? p->filename_buf : NULL,
            has_ct ? p->ct_buf : NULL);
        if (cb_rc != 0) {
            return ISURUS_MP_ERR_CALLBACK;
        }
    }

    return ISURUS_MP_OK;
}

/* --- Streaming parser lifecycle --- */

static inline isurus_mp_err_t isurus_mp_set_err(isurus_mp_parser_t *p,
                                                isurus_mp_err_t err) {
    p->state = ISURUS_MP_STATE_ERROR;
    p->err = err;
    return err;
}

static inline isurus_mp_err_t isurus_mp_emit_data(isurus_mp_parser_t *p,
                                                  const uint8_t *data,
                                                  size_t len) {
    if (len == 0) return ISURUS_MP_OK;
    if (len > p->limits.max_part_bytes - p->part_bytes) {
        return isurus_mp_set_err(p, ISURUS_MP_ERR_LIMIT_PART);
    }
    p->part_bytes += len;
    if (p->cb.on_part_data != NULL) {
        if (p->cb.on_part_data(p->cb.user_data, data, len) != 0) {
            return isurus_mp_set_err(p, ISURUS_MP_ERR_CALLBACK);
        }
    }
    return ISURUS_MP_OK;
}

static inline isurus_mp_err_t isurus_mp_init(isurus_mp_parser_t *p,
                                             const char *boundary,
                                             size_t boundary_len,
                                             const isurus_mp_callbacks_t *cb,
                                             const isurus_mp_limits_t *limits) {
    if (p == NULL || boundary == NULL) {
        return ISURUS_MP_ERR_INVALID_ARG;
    }
    if (!isurus_mp_validate_boundary(boundary, boundary_len)) {
        return ISURUS_MP_ERR_BAD_BOUNDARY;
    }

    memset(p, 0, sizeof(*p));
    p->state = ISURUS_MP_STATE_PREAMBLE;
    p->err = ISURUS_MP_OK;
    p->preamble_at_bol = true;
    p->preamble_match = 0;

    if (cb != NULL) {
        p->cb = *cb;
    }
    if (limits != NULL) {
        p->limits = *limits;
    }
    if (p->limits.max_parts == 0) {
        p->limits.max_parts = ISURUS_MP_DEFAULT_MAX_PARTS;
    }
    if (p->limits.max_header_bytes == 0) {
        p->limits.max_header_bytes = ISURUS_MP_DEFAULT_MAX_HEADER_BYTES;
    }
    if (p->limits.max_part_bytes == 0) {
        p->limits.max_part_bytes = ISURUS_MP_DEFAULT_MAX_PART_BYTES;
    }
    if (p->limits.max_total_bytes == 0) {
        p->limits.max_total_bytes = ISURUS_MP_DEFAULT_MAX_TOTAL_BYTES;
    }

    p->dash_boundary[0] = '-';
    p->dash_boundary[1] = '-';
    memcpy(p->dash_boundary + 2u, boundary, boundary_len);
    p->dash_boundary[boundary_len + 2u] = '\0';
    p->dash_boundary_len = boundary_len + 2u;

    p->crlf_boundary[0] = '\r';
    p->crlf_boundary[1] = '\n';
    p->crlf_boundary[2] = '-';
    p->crlf_boundary[3] = '-';
    memcpy(p->crlf_boundary + 4u, boundary, boundary_len);
    p->crlf_boundary_len = boundary_len + 4u;

    return ISURUS_MP_OK;
}

static inline void isurus_mp_free(isurus_mp_parser_t *p) {
    if (p == NULL) return;
    free(p->header_buf);
    free(p->name_buf);
    free(p->filename_buf);
    free(p->ct_buf);
    p->header_buf = NULL;
    p->header_cap = 0;
    p->header_len = 0;
    p->name_buf = NULL;
    p->name_cap = 0;
    p->filename_buf = NULL;
    p->filename_cap = 0;
    p->ct_buf = NULL;
    p->ct_cap = 0;
}

static inline bool isurus_mp_headers_complete(const char *buf, size_t len) {
    if (len >= 2u && buf[0] == '\r' && buf[1] == '\n') {
        return true;
    }
    if (len >= 4u &&
        buf[len - 4u] == '\r' && buf[len - 3u] == '\n' &&
        buf[len - 2u] == '\r' && buf[len - 1u] == '\n') {
        return true;
    }
    return false;
}

static inline isurus_mp_err_t isurus_mp_feed(isurus_mp_parser_t *p,
                                             const uint8_t *data,
                                             size_t len) {
    size_t i = 0;
    isurus_mp_err_t rc;

    if (p == NULL) return ISURUS_MP_ERR_INVALID_ARG;
    if (p->state == ISURUS_MP_STATE_ERROR) return p->err;
    if (p->state == ISURUS_MP_STATE_DONE) return ISURUS_MP_DONE;
    if (len == 0) return ISURUS_MP_OK;
    if (data == NULL) return isurus_mp_set_err(p, ISURUS_MP_ERR_INVALID_ARG);

    if (len > p->limits.max_total_bytes - p->total_bytes) {
        return isurus_mp_set_err(p, ISURUS_MP_ERR_LIMIT_TOTAL);
    }
    p->total_bytes += len;

    while (i < len) {
        switch (p->state) {
            case ISURUS_MP_STATE_PREAMBLE: {
                uint8_t b = data[i++];
                if (p->preamble_at_bol) {
                    if (b == (uint8_t)p->dash_boundary[p->preamble_match]) {
                        p->preamble_match++;
                        if (p->preamble_match == p->dash_boundary_len) {
                            p->preamble_match = 0;
                            p->state = ISURUS_MP_STATE_BOUNDARY_AFTER;
                        }
                    } else if (b == '\n') {
                        p->preamble_match = 0;
                        p->preamble_at_bol = true;
                    } else {
                        p->preamble_match = 0;
                        p->preamble_at_bol = false;
                    }
                } else {
                    if (b == '\n') {
                        p->preamble_at_bol = true;
                        p->preamble_match = 0;
                    }
                }
                break;
            }

            case ISURUS_MP_STATE_BOUNDARY_AFTER: {
                uint8_t b = data[i++];
                if (b == '-') {
                    p->state = ISURUS_MP_STATE_BOUNDARY_DASH;
                } else if (b == '\r') {
                    p->state = ISURUS_MP_STATE_BOUNDARY_LF;
                } else if (b == ' ' || b == '\t') {
                    /* RFC 2046 transport padding */
                } else {
                    return isurus_mp_set_err(p, ISURUS_MP_ERR_SYNTAX);
                }
                break;
            }

            case ISURUS_MP_STATE_BOUNDARY_DASH: {
                uint8_t b = data[i++];
                if (b == '-') {
                    p->state = ISURUS_MP_STATE_DONE;
                    return ISURUS_MP_DONE;
                }
                return isurus_mp_set_err(p, ISURUS_MP_ERR_SYNTAX);
            }

            case ISURUS_MP_STATE_BOUNDARY_LF: {
                uint8_t b = data[i++];
                if (b != '\n') {
                    return isurus_mp_set_err(p, ISURUS_MP_ERR_SYNTAX);
                }
                if (p->part_count >= p->limits.max_parts) {
                    return isurus_mp_set_err(p, ISURUS_MP_ERR_LIMIT_PARTS);
                }
                p->part_count++;
                p->header_len = 0;
                p->state = ISURUS_MP_STATE_HEADERS;
                break;
            }

            case ISURUS_MP_STATE_HEADERS: {
                uint8_t b = data[i++];
                if (p->header_len >= p->limits.max_header_bytes) {
                    return isurus_mp_set_err(p, ISURUS_MP_ERR_LIMIT_HEADER);
                }
                rc = isurus_mp_ensure_buf(&p->header_buf, &p->header_cap,
                                          p->header_len + 2u);
                if (rc != ISURUS_MP_OK) {
                    return isurus_mp_set_err(p, rc);
                }
                p->header_buf[p->header_len++] = (char)b;
                p->header_buf[p->header_len] = '\0';

                if (isurus_mp_headers_complete(p->header_buf, p->header_len)) {
                    rc = isurus_mp_parse_headers_block(p);
                    if (rc != ISURUS_MP_OK) {
                        return isurus_mp_set_err(p, rc);
                    }
                    p->part_bytes = 0;
                    p->tail_len = 0;
                    p->state = ISURUS_MP_STATE_DATA;
                }
                break;
            }

            case ISURUS_MP_STATE_DATA: {
                /* Fast path when no partial boundary is active: scan to next '\r'. */
                if (p->tail_len == 0) {
                    const uint8_t *cr = (const uint8_t *)memchr(
                        data + i, '\r', len - i);
                    if (cr == NULL) {
                        rc = isurus_mp_emit_data(p, data + i, len - i);
                        if (rc != ISURUS_MP_OK) return rc;
                        i = len;
                        break;
                    }
                    if (cr > data + i) {
                        size_t span = (size_t)(cr - (data + i));
                        rc = isurus_mp_emit_data(p, data + i, span);
                        if (rc != ISURUS_MP_OK) return rc;
                        i += span;
                    }
                }

                {
                    uint8_t b = data[i++];
                    if (b == p->crlf_boundary[p->tail_len]) {
                        p->tail[p->tail_len++] = b;
                        if (p->tail_len == p->crlf_boundary_len) {
                            p->tail_len = 0;
                            if (p->cb.on_part_end != NULL) {
                                if (p->cb.on_part_end(p->cb.user_data) != 0) {
                                    return isurus_mp_set_err(p, ISURUS_MP_ERR_CALLBACK);
                                }
                            }
                            p->state = ISURUS_MP_STATE_BOUNDARY_AFTER;
                        }
                    } else {
                        /* Shift out oldest tail byte until remaining tail + b matches prefix. */
                        bool matched = false;
                        while (p->tail_len > 0) {
                            rc = isurus_mp_emit_data(p, &p->tail[0], 1u);
                            if (rc != ISURUS_MP_OK) return rc;
                            p->tail_len--;
                            if (p->tail_len > 0) {
                                memmove(p->tail, p->tail + 1u, p->tail_len);
                            }
                            if (memcmp(p->tail, p->crlf_boundary, p->tail_len) == 0 &&
                                b == p->crlf_boundary[p->tail_len]) {
                                p->tail[p->tail_len++] = b;
                                matched = true;
                                break;
                            }
                        }
                        if (!matched) {
                            if (b == p->crlf_boundary[0]) {
                                p->tail[0] = b;
                                p->tail_len = 1u;
                            } else {
                                rc = isurus_mp_emit_data(p, &b, 1u);
                                if (rc != ISURUS_MP_OK) return rc;
                            }
                        }
                    }
                }
                break;
            }

            case ISURUS_MP_STATE_DONE:
                return ISURUS_MP_DONE;

            case ISURUS_MP_STATE_ERROR:
                return p->err;
        }
    }

    return ISURUS_MP_OK;
}

static inline isurus_mp_err_t isurus_mp_finish(isurus_mp_parser_t *p) {
    if (p == NULL) return ISURUS_MP_ERR_INVALID_ARG;
    if (p->state == ISURUS_MP_STATE_ERROR) return p->err;
    if (p->state == ISURUS_MP_STATE_DONE) return ISURUS_MP_DONE;
    return isurus_mp_set_err(p, ISURUS_MP_ERR_INCOMPLETE);
}

/* --- Strict application/x-www-form-urlencoded parser --- */

static inline isurus_mp_err_t isurus_form_percent_decode(const char *in,
                                                         size_t in_len,
                                                         bool plus_as_space,
                                                         bool reject_nul,
                                                         char *out,
                                                         size_t out_cap,
                                                         size_t *out_len) {
    size_t i = 0;
    size_t w = 0;

    if ((in == NULL && in_len > 0) || out == NULL || out_cap == 0) {
        return ISURUS_MP_ERR_INVALID_ARG;
    }

    while (i < in_len) {
        unsigned char c = (unsigned char)in[i++];
        unsigned char decoded;

        if (c == '+') {
            decoded = plus_as_space ? (unsigned char)' ' : c;
        } else if (c == '%') {
            int hi, lo;
            if (i + 1u >= in_len) {
                return ISURUS_MP_ERR_BAD_ENCODING;
            }
            hi = isurus_mp_hex_val((unsigned char)in[i]);
            lo = isurus_mp_hex_val((unsigned char)in[i + 1u]);
            if (hi < 0 || lo < 0) {
                return ISURUS_MP_ERR_BAD_ENCODING;
            }
            decoded = (unsigned char)((hi << 4) | lo);
            i += 2u;
        } else {
            decoded = c;
        }

        if (reject_nul && decoded == 0x00) {
            return ISURUS_MP_ERR_NUL_BYTE;
        }
        if (w + 1u >= out_cap) {
            return ISURUS_MP_ERR_OVERFLOW;
        }
        out[w++] = (char)decoded;
    }

    out[w] = '\0';
    if (out_len != NULL) *out_len = w;
    return ISURUS_MP_OK;
}

static inline isurus_mp_err_t isurus_form_parse(const char *body,
                                                size_t body_len,
                                                const isurus_form_opts_t *opts,
                                                isurus_form_pair_cb on_pair,
                                                void *user_data) {
    bool reject_nul = true;
    size_t max_pairs = ISURUS_FORM_DEFAULT_MAX_PAIRS;
    size_t max_input = ISURUS_FORM_DEFAULT_MAX_INPUT_BYTES;
    size_t max_decoded = ISURUS_FORM_DEFAULT_MAX_DECODED_LEN;
    size_t pos = 0;
    size_t pairs = 0;
    char *kbuf = NULL;
    char *vbuf = NULL;
    size_t kcap = 0;
    size_t vcap = 0;
    isurus_mp_err_t rc = ISURUS_MP_OK;

    if ((body == NULL && body_len > 0) || on_pair == NULL) {
        return ISURUS_MP_ERR_INVALID_ARG;
    }

    if (opts != NULL) {
        reject_nul = opts->reject_nul;
        if (opts->max_pairs != 0) max_pairs = opts->max_pairs;
        if (opts->max_input_bytes != 0) max_input = opts->max_input_bytes;
        if (opts->max_decoded_len != 0) max_decoded = opts->max_decoded_len;
    }

    if (body_len > max_input) {
        return ISURUS_MP_ERR_LIMIT_TOTAL;
    }

    while (pos < body_len) {
        size_t seg_start = pos;
        size_t seg_end;
        size_t eq;
        size_t klen_raw, vlen_raw;
        size_t klen = 0, vlen = 0;

        while (pos < body_len && body[pos] != '&') {
            pos++;
        }
        seg_end = pos;
        if (pos < body_len && body[pos] == '&') {
            pos++;
        }

        if (seg_end == seg_start) {
            continue; /* Skip empty segment */
        }

        if (pairs >= max_pairs) {
            rc = ISURUS_MP_ERR_LIMIT_PARTS;
            break;
        }
        pairs++;

        eq = seg_start;
        while (eq < seg_end && body[eq] != '=') {
            eq++;
        }
        klen_raw = eq - seg_start;
        vlen_raw = (eq < seg_end) ? (seg_end - (eq + 1u)) : 0u;

        if (klen_raw > max_decoded || vlen_raw > max_decoded) {
            rc = ISURUS_MP_ERR_LIMIT_PART;
            break;
        }

        rc = isurus_mp_ensure_buf(&kbuf, &kcap, klen_raw + 1u);
        if (rc != ISURUS_MP_OK) break;
        rc = isurus_mp_ensure_buf(&vbuf, &vcap, vlen_raw + 1u);
        if (rc != ISURUS_MP_OK) break;

        rc = isurus_form_percent_decode(body + seg_start, klen_raw,
                                        true, reject_nul,
                                        kbuf, kcap, &klen);
        if (rc != ISURUS_MP_OK) break;

        rc = isurus_form_percent_decode((eq < seg_end) ? (body + eq + 1u) : "",
                                        vlen_raw,
                                        true, reject_nul,
                                        vbuf, vcap, &vlen);
        if (rc != ISURUS_MP_OK) break;

        if (on_pair(user_data, kbuf, klen, vbuf, vlen) != 0) {
            rc = ISURUS_MP_ERR_CALLBACK;
            break;
        }
    }

    free(kbuf);
    free(vbuf);
    return rc;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_MULTIPART_H */
