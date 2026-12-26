#ifndef ISURUS_GRAPHQL_H
#define ISURUS_GRAPHQL_H

/*
 * isurus_graphql.h - Self-contained GraphQL lexer, bounded recursive-descent
 * executable-document parser, and security/DoS complexity guard in strict
 * ISO C99.
 *
 * Zero external dependencies. No heap allocations. Cross-platform safe
 * (Linux, macOS, Windows). Co-includable with isurus_rt.h.
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Compile-Time Bounds === */
#ifndef ISURUS_GQL_MAX_FRAGMENTS
#define ISURUS_GQL_MAX_FRAGMENTS 64U
#endif

#ifndef ISURUS_GQL_MAX_TOTAL_SPREADS
#define ISURUS_GQL_MAX_TOTAL_SPREADS 256U
#endif

#ifndef ISURUS_GQL_MAX_OPERATIONS
#define ISURUS_GQL_MAX_OPERATIONS 32U
#endif

#ifndef ISURUS_GQL_MAX_NAME_LEN
#define ISURUS_GQL_MAX_NAME_LEN 128U
#endif

#ifndef ISURUS_GQL_DEFAULT_MAX_DEPTH
#define ISURUS_GQL_DEFAULT_MAX_DEPTH 16U
#endif

#ifndef ISURUS_GQL_DEFAULT_MAX_ALIASES
#define ISURUS_GQL_DEFAULT_MAX_ALIASES 15U
#endif

#ifndef ISURUS_GQL_DEFAULT_MAX_FIELDS
#define ISURUS_GQL_DEFAULT_MAX_FIELDS 100U
#endif

#ifndef ISURUS_GQL_DEFAULT_MAX_COMPLEXITY
#define ISURUS_GQL_DEFAULT_MAX_COMPLEXITY 500U
#endif

#ifndef ISURUS_GQL_DEFAULT_MAX_VALUE_DEPTH
#define ISURUS_GQL_DEFAULT_MAX_VALUE_DEPTH 16U
#endif

#ifndef ISURUS_GQL_DEFAULT_MAX_TOKENS
#define ISURUS_GQL_DEFAULT_MAX_TOKENS 16384U
#endif

/* === Error Codes === */
typedef enum {
    ISURUS_GQL_OK = 0,
    ISURUS_GQL_ERR_ARG = -1,
    ISURUS_GQL_ERR_LEX = -2,
    ISURUS_GQL_ERR_SYNTAX = -3,
    ISURUS_GQL_ERR_MAX_DEPTH = -4,
    ISURUS_GQL_ERR_MAX_ALIASES = -5,
    ISURUS_GQL_ERR_MAX_FIELDS = -6,
    ISURUS_GQL_ERR_MAX_COMPLEXITY = -7,
    ISURUS_GQL_ERR_INTROSPECTION = -8,
    ISURUS_GQL_ERR_FRAGMENT_CYCLE = -9,
    ISURUS_GQL_ERR_UNKNOWN_FRAGMENT = -10,
    ISURUS_GQL_ERR_DUPLICATE_FRAGMENT = -11,
    ISURUS_GQL_ERR_LIMIT_EXCEEDED = -12
} isurus_gql_error_code;

static inline const char *isurus_gql_error_name(int code) {
    switch (code) {
    case ISURUS_GQL_OK:
        return "OK";
    case ISURUS_GQL_ERR_ARG:
        return "ERR_ARG";
    case ISURUS_GQL_ERR_LEX:
        return "ERR_LEX";
    case ISURUS_GQL_ERR_SYNTAX:
        return "ERR_SYNTAX";
    case ISURUS_GQL_ERR_MAX_DEPTH:
        return "ERR_MAX_DEPTH";
    case ISURUS_GQL_ERR_MAX_ALIASES:
        return "ERR_MAX_ALIASES";
    case ISURUS_GQL_ERR_MAX_FIELDS:
        return "ERR_MAX_FIELDS";
    case ISURUS_GQL_ERR_MAX_COMPLEXITY:
        return "ERR_MAX_COMPLEXITY";
    case ISURUS_GQL_ERR_INTROSPECTION:
        return "ERR_INTROSPECTION";
    case ISURUS_GQL_ERR_FRAGMENT_CYCLE:
        return "ERR_FRAGMENT_CYCLE";
    case ISURUS_GQL_ERR_UNKNOWN_FRAGMENT:
        return "ERR_UNKNOWN_FRAGMENT";
    case ISURUS_GQL_ERR_DUPLICATE_FRAGMENT:
        return "ERR_DUPLICATE_FRAGMENT";
    case ISURUS_GQL_ERR_LIMIT_EXCEEDED:
        return "ERR_LIMIT_EXCEEDED";
    default:
        return "ERR_UNKNOWN";
    }
}

/* === Token Types === */
typedef enum {
    ISURUS_GQL_TOK_EOF = 0,
    ISURUS_GQL_TOK_ERROR,
    ISURUS_GQL_TOK_NAME,
    ISURUS_GQL_TOK_INT,
    ISURUS_GQL_TOK_FLOAT,
    ISURUS_GQL_TOK_STRING,
    ISURUS_GQL_TOK_TRUE,
    ISURUS_GQL_TOK_FALSE,
    ISURUS_GQL_TOK_NULL,
    ISURUS_GQL_TOK_LBRACE,    /* { */
    ISURUS_GQL_TOK_RBRACE,    /* } */
    ISURUS_GQL_TOK_LPAREN,    /* ( */
    ISURUS_GQL_TOK_RPAREN,    /* ) */
    ISURUS_GQL_TOK_LBRACKET,  /* [ */
    ISURUS_GQL_TOK_RBRACKET,  /* ] */
    ISURUS_GQL_TOK_COLON,     /* : */
    ISURUS_GQL_TOK_EQUALS,    /* = */
    ISURUS_GQL_TOK_AT,        /* @ */
    ISURUS_GQL_TOK_SPREAD,    /* ... */
    ISURUS_GQL_TOK_BANG,      /* ! */
    ISURUS_GQL_TOK_DOLLAR     /* $ */
} isurus_gql_token_kind;

typedef struct {
    isurus_gql_token_kind kind;
    const char *start;
    size_t len;
    size_t offset;
    size_t line; /* 1-based */
    size_t col;  /* 1-based */
} isurus_gql_token;

/* === Error Reporting === */
typedef struct {
    int code;
    size_t line;   /* 1-based */
    size_t col;    /* 1-based */
    size_t offset; /* 0-based byte offset */
    char message[128];
} isurus_gql_error;

/* === Security / DoS Guard Policy === */
typedef struct {
    size_t max_depth;
    size_t max_aliases;
    size_t max_fields;
    size_t max_complexity;
    size_t max_value_depth;
    size_t max_tokens;
    bool allow_introspection;
} isurus_gql_policy;

static inline isurus_gql_policy isurus_gql_default_policy(void) {
    isurus_gql_policy p;
    p.max_depth = ISURUS_GQL_DEFAULT_MAX_DEPTH;
    p.max_aliases = ISURUS_GQL_DEFAULT_MAX_ALIASES;
    p.max_fields = ISURUS_GQL_DEFAULT_MAX_FIELDS;
    p.max_complexity = ISURUS_GQL_DEFAULT_MAX_COMPLEXITY;
    p.max_value_depth = ISURUS_GQL_DEFAULT_MAX_VALUE_DEPTH;
    p.max_tokens = ISURUS_GQL_DEFAULT_MAX_TOKENS;
    p.allow_introspection = false;
    return p;
}

/* === Validation Statistics === */
typedef struct {
    size_t operation_count;
    size_t query_count;
    size_t mutation_count;
    size_t subscription_count;
    size_t fragment_count;
    size_t max_depth;
    size_t field_count;
    size_t alias_count;
    size_t complexity;
    bool has_introspection;
    bool has_variables;
} isurus_gql_stats;

/* === Internal Character Helpers === */
static inline bool isurus_gql_is_name_start(unsigned char c) {
    return (c == '_') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static inline bool isurus_gql_is_name_continue(unsigned char c) {
    return isurus_gql_is_name_start(c) || (c >= '0' && c <= '9');
}

static inline bool isurus_gql_is_digit(unsigned char c) {
    return (c >= '0' && c <= '9');
}

static inline bool isurus_gql_is_hex(unsigned char c) {
    return isurus_gql_is_digit(c) || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline bool isurus_gql_tok_eq(const isurus_gql_token *tok,
                                     const char *lit) {
    size_t lit_len = strlen(lit);
    return tok->len == lit_len && memcmp(tok->start, lit, lit_len) == 0;
}

static inline bool isurus_gql_tok_is_name(const isurus_gql_token *tok) {
    return tok->kind == ISURUS_GQL_TOK_NAME ||
           tok->kind == ISURUS_GQL_TOK_TRUE ||
           tok->kind == ISURUS_GQL_TOK_FALSE ||
           tok->kind == ISURUS_GQL_TOK_NULL;
}

static inline size_t isurus_gql_sat_add(size_t a, size_t b) {
    if (a > SIZE_MAX - b) {
        return SIZE_MAX;
    }
    return a + b;
}

static inline void isurus_gql_set_error(isurus_gql_error *err, int code,
                                        size_t line, size_t col, size_t offset,
                                        const char *msg) {
    size_t n;
    if (!err) {
        return;
    }
    err->code = code;
    err->line = line;
    err->col = col;
    err->offset = offset;
    if (!msg) {
        err->message[0] = '\0';
        return;
    }
    n = strlen(msg);
    if (n >= sizeof(err->message)) {
        n = sizeof(err->message) - 1U;
    }
    memcpy(err->message, msg, n);
    err->message[n] = '\0';
}

/* === Lexer === */
typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    size_t line; /* 1-based */
    size_t col;  /* 1-based */
    isurus_gql_error *err;
} isurus_gql_lexer;

static inline void isurus_gql_lexer_init(isurus_gql_lexer *lex,
                                         const char *src, size_t len,
                                         isurus_gql_error *err) {
    lex->src = src ? src : "";
    lex->len = src ? len : 0U;
    lex->pos = 0U;
    lex->line = 1U;
    lex->col = 1U;
    lex->err = err;
    /* Skip optional UTF-8 BOM at start of document. */
    if (lex->len >= 3U && (unsigned char)lex->src[0] == 0xEFU &&
        (unsigned char)lex->src[1] == 0xBBU &&
        (unsigned char)lex->src[2] == 0xBFU) {
        lex->pos = 3U;
    }
}

static inline void isurus_gql_lexer_advance_char(isurus_gql_lexer *lex) {
    unsigned char c;
    if (lex->pos >= lex->len) {
        return;
    }
    c = (unsigned char)lex->src[lex->pos];
    lex->pos++;
    if (c == '\r') {
        if (lex->pos < lex->len && lex->src[lex->pos] == '\n') {
            lex->pos++;
        }
        lex->line++;
        lex->col = 1U;
    } else if (c == '\n') {
        lex->line++;
        lex->col = 1U;
    } else {
        lex->col++;
    }
}

static inline void isurus_gql_lexer_skip_ignored(isurus_gql_lexer *lex) {
    while (lex->pos < lex->len) {
        unsigned char c = (unsigned char)lex->src[lex->pos];
        if (c == ' ' || c == '\t' || c == ',' || c == '\r' || c == '\n') {
            isurus_gql_lexer_advance_char(lex);
        } else if (c == '#') {
            while (lex->pos < lex->len) {
                unsigned char cc = (unsigned char)lex->src[lex->pos];
                if (cc == '\r' || cc == '\n') {
                    break;
                }
                lex->pos++;
                lex->col++;
            }
        } else {
            break;
        }
    }
}

static inline isurus_gql_token isurus_gql_lexer_err(isurus_gql_lexer *lex,
                                                    size_t offset, size_t line,
                                                    size_t col,
                                                    const char *msg) {
    isurus_gql_token tok;
    tok.kind = ISURUS_GQL_TOK_ERROR;
    tok.start = lex->src + offset;
    tok.len = (lex->pos >= offset) ? (lex->pos - offset) : 0U;
    tok.offset = offset;
    tok.line = line;
    tok.col = col;
    isurus_gql_set_error(lex->err, ISURUS_GQL_ERR_LEX, line, col, offset, msg);
    return tok;
}

static inline isurus_gql_token isurus_gql_lexer_scan_string(
    isurus_gql_lexer *lex, size_t start_pos, size_t start_line,
    size_t start_col) {
    isurus_gql_token tok;
    /* Opening quote already confirmed at start_pos. */
    if (lex->pos + 2U < lex->len && lex->src[lex->pos + 1U] == '"' &&
        lex->src[lex->pos + 2U] == '"') {
        /* Block string: """ ... """ */
        lex->pos += 3U;
        lex->col += 3U;
        while (lex->pos < lex->len) {
            if (lex->src[lex->pos] == '\\' && lex->pos + 3U < lex->len &&
                lex->src[lex->pos + 1U] == '"' &&
                lex->src[lex->pos + 2U] == '"' &&
                lex->src[lex->pos + 3U] == '"') {
                lex->pos += 4U;
                lex->col += 4U;
                continue;
            }
            if (lex->pos + 2U < lex->len && lex->src[lex->pos] == '"' &&
                lex->src[lex->pos + 1U] == '"' &&
                lex->src[lex->pos + 2U] == '"') {
                lex->pos += 3U;
                lex->col += 3U;
                tok.kind = ISURUS_GQL_TOK_STRING;
                tok.start = lex->src + start_pos;
                tok.len = lex->pos - start_pos;
                tok.offset = start_pos;
                tok.line = start_line;
                tok.col = start_col;
                return tok;
            }
            isurus_gql_lexer_advance_char(lex);
        }
        return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                    "unterminated block string");
    }

    /* Single-line string: "..." */
    lex->pos++;
    lex->col++;
    while (lex->pos < lex->len) {
        unsigned char c = (unsigned char)lex->src[lex->pos];
        if (c == '"') {
            lex->pos++;
            lex->col++;
            tok.kind = ISURUS_GQL_TOK_STRING;
            tok.start = lex->src + start_pos;
            tok.len = lex->pos - start_pos;
            tok.offset = start_pos;
            tok.line = start_line;
            tok.col = start_col;
            return tok;
        }
        if (c == '\r' || c == '\n') {
            return isurus_gql_lexer_err(lex, lex->pos, lex->line, lex->col,
                                        "unescaped newline in string");
        }
        if (c == '\\') {
            unsigned char esc;
            size_t esc_line = lex->line;
            size_t esc_col = lex->col;
            size_t esc_pos = lex->pos;
            lex->pos++;
            lex->col++;
            if (lex->pos >= lex->len) {
                return isurus_gql_lexer_err(lex, esc_pos, esc_line, esc_col,
                                            "unterminated escape sequence");
            }
            esc = (unsigned char)lex->src[lex->pos];
            if (esc == '"' || esc == '\\' || esc == '/' || esc == 'b' ||
                esc == 'f' || esc == 'n' || esc == 'r' || esc == 't') {
                lex->pos++;
                lex->col++;
            } else if (esc == 'u') {
                size_t k;
                lex->pos++;
                lex->col++;
                if (lex->pos + 4U > lex->len) {
                    return isurus_gql_lexer_err(lex, esc_pos, esc_line,
                                                esc_col,
                                                "invalid unicode escape");
                }
                for (k = 0U; k < 4U; k++) {
                    if (!isurus_gql_is_hex((unsigned char)lex->src[lex->pos])) {
                        return isurus_gql_lexer_err(
                            lex, lex->pos, lex->line, lex->col,
                            "invalid hex digit in unicode escape");
                    }
                    lex->pos++;
                    lex->col++;
                }
            } else {
                return isurus_gql_lexer_err(lex, esc_pos, esc_line, esc_col,
                                            "invalid string escape sequence");
            }
            continue;
        }
        if (c < 0x20U && c != '\t') {
            return isurus_gql_lexer_err(lex, lex->pos, lex->line, lex->col,
                                        "invalid control character in string");
        }
        lex->pos++;
        lex->col++;
    }
    return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                "unterminated string literal");
}

static inline isurus_gql_token isurus_gql_lexer_scan_number(
    isurus_gql_lexer *lex, size_t start_pos, size_t start_line,
    size_t start_col) {
    isurus_gql_token tok;
    bool is_float = false;

    if (lex->src[lex->pos] == '-') {
        lex->pos++;
        lex->col++;
    }
    if (lex->pos >= lex->len ||
        !isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
        return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                    "invalid number literal");
    }
    if (lex->src[lex->pos] == '0') {
        lex->pos++;
        lex->col++;
        if (lex->pos < lex->len &&
            isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                        "leading zero in number literal");
        }
    } else {
        while (lex->pos < lex->len &&
               isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
    }
    if (lex->pos < lex->len && lex->src[lex->pos] == '.') {
        is_float = true;
        lex->pos++;
        lex->col++;
        if (lex->pos >= lex->len ||
            !isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                        "missing fractional digits");
        }
        while (lex->pos < lex->len &&
               isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
    }
    if (lex->pos < lex->len &&
        (lex->src[lex->pos] == 'e' || lex->src[lex->pos] == 'E')) {
        is_float = true;
        lex->pos++;
        lex->col++;
        if (lex->pos < lex->len &&
            (lex->src[lex->pos] == '+' || lex->src[lex->pos] == '-')) {
            lex->pos++;
            lex->col++;
        }
        if (lex->pos >= lex->len ||
            !isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                        "missing exponent digits");
        }
        while (lex->pos < lex->len &&
               isurus_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
    }
    if (lex->pos < lex->len &&
        (isurus_gql_is_name_start((unsigned char)lex->src[lex->pos]) ||
         lex->src[lex->pos] == '.')) {
        return isurus_gql_lexer_err(lex, lex->pos, lex->line, lex->col,
                                    "invalid character after number");
    }

    tok.kind = is_float ? ISURUS_GQL_TOK_FLOAT : ISURUS_GQL_TOK_INT;
    tok.start = lex->src + start_pos;
    tok.len = lex->pos - start_pos;
    tok.offset = start_pos;
    tok.line = start_line;
    tok.col = start_col;
    return tok;
}

static inline isurus_gql_token isurus_gql_lexer_next(isurus_gql_lexer *lex) {
    isurus_gql_token tok;
    unsigned char c;
    size_t start_pos, start_line, start_col;

    isurus_gql_lexer_skip_ignored(lex);
    start_pos = lex->pos;
    start_line = lex->line;
    start_col = lex->col;

    if (lex->pos >= lex->len) {
        tok.kind = ISURUS_GQL_TOK_EOF;
        tok.start = lex->src + lex->pos;
        tok.len = 0U;
        tok.offset = start_pos;
        tok.line = start_line;
        tok.col = start_col;
        return tok;
    }

    c = (unsigned char)lex->src[lex->pos];
    switch (c) {
    case '{':
        tok.kind = ISURUS_GQL_TOK_LBRACE;
        lex->pos++;
        lex->col++;
        goto single;
    case '}':
        tok.kind = ISURUS_GQL_TOK_RBRACE;
        lex->pos++;
        lex->col++;
        goto single;
    case '(':
        tok.kind = ISURUS_GQL_TOK_LPAREN;
        lex->pos++;
        lex->col++;
        goto single;
    case ')':
        tok.kind = ISURUS_GQL_TOK_RPAREN;
        lex->pos++;
        lex->col++;
        goto single;
    case '[':
        tok.kind = ISURUS_GQL_TOK_LBRACKET;
        lex->pos++;
        lex->col++;
        goto single;
    case ']':
        tok.kind = ISURUS_GQL_TOK_RBRACKET;
        lex->pos++;
        lex->col++;
        goto single;
    case ':':
        tok.kind = ISURUS_GQL_TOK_COLON;
        lex->pos++;
        lex->col++;
        goto single;
    case '=':
        tok.kind = ISURUS_GQL_TOK_EQUALS;
        lex->pos++;
        lex->col++;
        goto single;
    case '@':
        tok.kind = ISURUS_GQL_TOK_AT;
        lex->pos++;
        lex->col++;
        goto single;
    case '!':
        tok.kind = ISURUS_GQL_TOK_BANG;
        lex->pos++;
        lex->col++;
        goto single;
    case '$':
        tok.kind = ISURUS_GQL_TOK_DOLLAR;
        lex->pos++;
        lex->col++;
        goto single;
    case '.':
        if (lex->pos + 2U < lex->len && lex->src[lex->pos + 1U] == '.' &&
            lex->src[lex->pos + 2U] == '.') {
            tok.kind = ISURUS_GQL_TOK_SPREAD;
            lex->pos += 3U;
            lex->col += 3U;
            goto single;
        }
        return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                    "unexpected '.' (expected '...')");
    case '"':
        return isurus_gql_lexer_scan_string(lex, start_pos, start_line,
                                            start_col);
    default:
        break;
    }

    if (c == '-' || isurus_gql_is_digit(c)) {
        return isurus_gql_lexer_scan_number(lex, start_pos, start_line,
                                            start_col);
    }

    if (isurus_gql_is_name_start(c)) {
        while (lex->pos < lex->len &&
               isurus_gql_is_name_continue((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
        tok.start = lex->src + start_pos;
        tok.len = lex->pos - start_pos;
        tok.offset = start_pos;
        tok.line = start_line;
        tok.col = start_col;
        if (tok.len == 4U && memcmp(tok.start, "true", 4U) == 0) {
            tok.kind = ISURUS_GQL_TOK_TRUE;
        } else if (tok.len == 5U && memcmp(tok.start, "false", 5U) == 0) {
            tok.kind = ISURUS_GQL_TOK_FALSE;
        } else if (tok.len == 4U && memcmp(tok.start, "null", 4U) == 0) {
            tok.kind = ISURUS_GQL_TOK_NULL;
        } else {
            tok.kind = ISURUS_GQL_TOK_NAME;
        }
        return tok;
    }

    return isurus_gql_lexer_err(lex, start_pos, start_line, start_col,
                                "unexpected character");

single:
    tok.start = lex->src + start_pos;
    tok.len = lex->pos - start_pos;
    tok.offset = start_pos;
    tok.line = start_line;
    tok.col = start_col;
    return tok;
}

/* === Internal Fragment / Operation Graph === */
typedef struct {
    char name[ISURUS_GQL_MAX_NAME_LEN];
    size_t rel_depth; /* relative depth of the spread within enclosing node */
    size_t line;
    size_t col;
    size_t offset;
} isurus_gql_spread_ref;

typedef struct {
    char name[ISURUS_GQL_MAX_NAME_LEN];
    size_t def_line;
    size_t def_col;
    size_t def_offset;
    size_t local_max_depth;
    size_t local_fields;
    size_t local_aliases;
    size_t local_complexity;
    bool has_introspection;
    size_t intro_line;
    size_t intro_col;
    size_t intro_offset;
    size_t spread_start;
    size_t spread_count;
    /* Resolution memoization (0=unvisited, 1=visiting, 2=done) */
    uint8_t state;
    size_t resolved_depth;
    size_t resolved_fields;
    size_t resolved_aliases;
    size_t resolved_complexity;
} isurus_gql_node_info;

typedef struct {
    isurus_gql_lexer lex;
    isurus_gql_token cur;
    const isurus_gql_policy *policy;
    isurus_gql_error *err;
    isurus_gql_stats *stats;
    size_t token_count;
    bool failed;
    isurus_gql_spread_ref spreads[ISURUS_GQL_MAX_TOTAL_SPREADS];
    size_t spread_count;
    isurus_gql_node_info frags[ISURUS_GQL_MAX_FRAGMENTS];
    size_t frag_count;
    isurus_gql_node_info ops[ISURUS_GQL_MAX_OPERATIONS];
    size_t op_count;
} isurus_gql_parser;

static inline bool isurus_gql_copy_name(char dst[ISURUS_GQL_MAX_NAME_LEN],
                                        const isurus_gql_token *tok) {
    if (tok->len >= ISURUS_GQL_MAX_NAME_LEN) {
        return false;
    }
    memcpy(dst, tok->start, tok->len);
    dst[tok->len] = '\0';
    return true;
}

static inline void isurus_gql_fail(isurus_gql_parser *p, int code,
                                   const isurus_gql_token *tok,
                                   const char *msg) {
    if (p->failed) {
        return;
    }
    p->failed = true;
    isurus_gql_set_error(p->err, code, tok->line, tok->col, tok->offset, msg);
}

static inline void isurus_gql_advance(isurus_gql_parser *p) {
    if (p->failed) {
        return;
    }
    if (p->policy->max_tokens > 0U &&
        p->token_count >= p->policy->max_tokens) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_LIMIT_EXCEEDED, &p->cur,
                        "token limit exceeded");
        return;
    }
    p->cur = isurus_gql_lexer_next(&p->lex);
    p->token_count++;
    if (p->cur.kind == ISURUS_GQL_TOK_ERROR) {
        p->failed = true;
    }
}

static inline bool isurus_gql_expect(isurus_gql_parser *p,
                                     isurus_gql_token_kind kind,
                                     const char *msg) {
    if (p->failed) {
        return false;
    }
    if (p->cur.kind != kind) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur, msg);
        return false;
    }
    isurus_gql_advance(p);
    return !p->failed;
}

static inline bool isurus_gql_parse_value(isurus_gql_parser *p,
                                          bool allow_vars, size_t val_depth);

static inline bool isurus_gql_parse_arguments(isurus_gql_parser *p,
                                              bool allow_vars,
                                              size_t val_depth) {
    size_t count = 0U;
    if (p->cur.kind != ISURUS_GQL_TOK_LPAREN) {
        return true;
    }
    isurus_gql_advance(p);
    while (!p->failed && p->cur.kind != ISURUS_GQL_TOK_RPAREN &&
           p->cur.kind != ISURUS_GQL_TOK_EOF) {
        if (!isurus_gql_tok_is_name(&p->cur)) {
            isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                            "expected argument name");
            return false;
        }
        isurus_gql_advance(p);
        if (!isurus_gql_expect(p, ISURUS_GQL_TOK_COLON,
                               "expected ':' after argument name")) {
            return false;
        }
        if (!isurus_gql_parse_value(p, allow_vars, val_depth + 1U)) {
            return false;
        }
        count++;
    }
    if (p->failed) {
        return false;
    }
    if (count == 0U) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                        "empty argument list");
        return false;
    }
    return isurus_gql_expect(p, ISURUS_GQL_TOK_RPAREN,
                             "expected ')' closing arguments");
}

static inline bool isurus_gql_parse_value(isurus_gql_parser *p,
                                          bool allow_vars, size_t val_depth) {
    if (p->failed) {
        return false;
    }
    if (p->policy->max_value_depth > 0U &&
        val_depth > p->policy->max_value_depth) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_MAX_DEPTH, &p->cur,
                        "value nesting depth limit exceeded");
        return false;
    }
    switch (p->cur.kind) {
    case ISURUS_GQL_TOK_DOLLAR:
        if (!allow_vars) {
            isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                            "variable not allowed in constant value");
            return false;
        }
        isurus_gql_advance(p);
        if (!isurus_gql_tok_is_name(&p->cur)) {
            isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                            "expected variable name after '$'");
            return false;
        }
        p->stats->has_variables = true;
        isurus_gql_advance(p);
        return !p->failed;

    case ISURUS_GQL_TOK_INT:
    case ISURUS_GQL_TOK_FLOAT:
    case ISURUS_GQL_TOK_STRING:
    case ISURUS_GQL_TOK_TRUE:
    case ISURUS_GQL_TOK_FALSE:
    case ISURUS_GQL_TOK_NULL:
    case ISURUS_GQL_TOK_NAME: /* Enum value */
        isurus_gql_advance(p);
        return !p->failed;

    case ISURUS_GQL_TOK_LBRACKET:
        isurus_gql_advance(p);
        while (!p->failed && p->cur.kind != ISURUS_GQL_TOK_RBRACKET &&
               p->cur.kind != ISURUS_GQL_TOK_EOF) {
            if (!isurus_gql_parse_value(p, allow_vars, val_depth + 1U)) {
                return false;
            }
        }
        return isurus_gql_expect(p, ISURUS_GQL_TOK_RBRACKET,
                                 "expected ']' closing list value");

    case ISURUS_GQL_TOK_LBRACE:
        isurus_gql_advance(p);
        while (!p->failed && p->cur.kind != ISURUS_GQL_TOK_RBRACE &&
               p->cur.kind != ISURUS_GQL_TOK_EOF) {
            if (!isurus_gql_tok_is_name(&p->cur)) {
                isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                                "expected input object field name");
                return false;
            }
            isurus_gql_advance(p);
            if (!isurus_gql_expect(p, ISURUS_GQL_TOK_COLON,
                                   "expected ':' after input object field")) {
                return false;
            }
            if (!isurus_gql_parse_value(p, allow_vars, val_depth + 1U)) {
                return false;
            }
        }
        return isurus_gql_expect(p, ISURUS_GQL_TOK_RBRACE,
                                 "expected '}' closing input object");

    default:
        isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur, "expected value");
        return false;
    }
}

static inline bool isurus_gql_parse_directives(isurus_gql_parser *p,
                                               bool allow_vars) {
    while (!p->failed && p->cur.kind == ISURUS_GQL_TOK_AT) {
        isurus_gql_advance(p);
        if (!isurus_gql_tok_is_name(&p->cur)) {
            isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                            "expected directive name after '@'");
            return false;
        }
        isurus_gql_advance(p);
        if (!isurus_gql_parse_arguments(p, allow_vars, 0U)) {
            return false;
        }
    }
    return !p->failed;
}

static inline bool isurus_gql_parse_type(isurus_gql_parser *p,
                                         size_t type_depth) {
    if (p->failed) {
        return false;
    }
    if (p->policy->max_value_depth > 0U &&
        type_depth > p->policy->max_value_depth) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_MAX_DEPTH, &p->cur,
                        "type nesting depth limit exceeded");
        return false;
    }
    if (p->cur.kind == ISURUS_GQL_TOK_LBRACKET) {
        isurus_gql_advance(p);
        if (!isurus_gql_parse_type(p, type_depth + 1U)) {
            return false;
        }
        if (!isurus_gql_expect(p, ISURUS_GQL_TOK_RBRACKET,
                               "expected ']' closing list type")) {
            return false;
        }
    } else if (isurus_gql_tok_is_name(&p->cur)) {
        isurus_gql_advance(p);
    } else {
        isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                        "expected type name");
        return false;
    }
    if (!p->failed && p->cur.kind == ISURUS_GQL_TOK_BANG) {
        isurus_gql_advance(p);
    }
    return !p->failed;
}

static inline bool isurus_gql_parse_var_defs(isurus_gql_parser *p) {
    size_t count = 0U;
    if (p->cur.kind != ISURUS_GQL_TOK_LPAREN) {
        return true;
    }
    isurus_gql_advance(p);
    while (!p->failed && p->cur.kind != ISURUS_GQL_TOK_RPAREN &&
           p->cur.kind != ISURUS_GQL_TOK_EOF) {
        if (!isurus_gql_expect(p, ISURUS_GQL_TOK_DOLLAR,
                               "expected '$' starting variable definition")) {
            return false;
        }
        if (!isurus_gql_tok_is_name(&p->cur)) {
            isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                            "expected variable name");
            return false;
        }
        isurus_gql_advance(p);
        if (!isurus_gql_expect(p, ISURUS_GQL_TOK_COLON,
                               "expected ':' after variable name")) {
            return false;
        }
        if (!isurus_gql_parse_type(p, 0U)) {
            return false;
        }
        if (!p->failed && p->cur.kind == ISURUS_GQL_TOK_EQUALS) {
            isurus_gql_advance(p);
            if (!isurus_gql_parse_value(p, false, 0U)) {
                return false;
            }
        }
        if (!isurus_gql_parse_directives(p, false)) {
            return false;
        }
        p->stats->has_variables = true;
        count++;
    }
    if (p->failed) {
        return false;
    }
    if (count == 0U) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                        "empty variable definition list");
        return false;
    }
    return isurus_gql_expect(p, ISURUS_GQL_TOK_RPAREN,
                             "expected ')' closing variable definitions");
}

static inline bool isurus_gql_parse_selection_set(isurus_gql_parser *p,
                                                  isurus_gql_node_info *node,
                                                  size_t depth) {
    size_t count = 0U;
    if (p->failed) {
        return false;
    }
    if (p->policy->max_depth > 0U && depth > p->policy->max_depth) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_MAX_DEPTH, &p->cur,
                        "query nesting depth exceeds max_depth");
        return false;
    }
    if (!isurus_gql_expect(p, ISURUS_GQL_TOK_LBRACE,
                           "expected '{' starting selection set")) {
        return false;
    }

    while (!p->failed && p->cur.kind != ISURUS_GQL_TOK_RBRACE &&
           p->cur.kind != ISURUS_GQL_TOK_EOF) {
        if (p->cur.kind == ISURUS_GQL_TOK_SPREAD) {
            isurus_gql_token spread_tok = p->cur;
            isurus_gql_advance(p);
            if (p->failed) {
                return false;
            }
            if (p->cur.kind == ISURUS_GQL_TOK_NAME &&
                isurus_gql_tok_eq(&p->cur, "on")) {
                /* Inline fragment with type condition: ... on Type { ... } */
                isurus_gql_advance(p);
                if (!isurus_gql_tok_is_name(&p->cur)) {
                    isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                                    "expected type condition after 'on'");
                    return false;
                }
                isurus_gql_advance(p);
                if (!isurus_gql_parse_directives(p, true)) {
                    return false;
                }
                if (!isurus_gql_parse_selection_set(p, node, depth)) {
                    return false;
                }
            } else if (p->cur.kind == ISURUS_GQL_TOK_AT ||
                       p->cur.kind == ISURUS_GQL_TOK_LBRACE) {
                /* Inline fragment without type condition: ... @dir { ... } */
                if (!isurus_gql_parse_directives(p, true)) {
                    return false;
                }
                if (!isurus_gql_parse_selection_set(p, node, depth)) {
                    return false;
                }
            } else if (isurus_gql_tok_is_name(&p->cur)) {
                /* Named fragment spread: ...FragmentName [Directives] */
                isurus_gql_token name_tok = p->cur;
                isurus_gql_spread_ref *sp;
                if (p->spread_count >= ISURUS_GQL_MAX_TOTAL_SPREADS) {
                    isurus_gql_fail(p, ISURUS_GQL_ERR_LIMIT_EXCEEDED,
                                    &name_tok, "fragment spread limit exceeded");
                    return false;
                }
                sp = &p->spreads[p->spread_count];
                if (!isurus_gql_copy_name(sp->name, &name_tok)) {
                    isurus_gql_fail(p, ISURUS_GQL_ERR_LIMIT_EXCEEDED,
                                    &name_tok, "fragment name too long");
                    return false;
                }
                sp->rel_depth = depth;
                sp->line = spread_tok.line;
                sp->col = spread_tok.col;
                sp->offset = spread_tok.offset;
                p->spread_count++;
                node->spread_count++;

                isurus_gql_advance(p);
                if (!isurus_gql_parse_directives(p, true)) {
                    return false;
                }
            } else {
                isurus_gql_fail(
                    p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                    "expected fragment name, 'on', or '{' after '...'");
                return false;
            }
            count++;
        } else if (isurus_gql_tok_is_name(&p->cur)) {
            /* Field: [Alias :] Name [Arguments] [Directives] [SelectionSet] */
            isurus_gql_token first_tok = p->cur;
            isurus_gql_token field_tok = first_tok;
            size_t field_depth = depth + 1U;
            bool is_alias = false;

            if (p->policy->max_depth > 0U &&
                field_depth > p->policy->max_depth) {
                isurus_gql_fail(p, ISURUS_GQL_ERR_MAX_DEPTH, &field_tok,
                                "query nesting depth exceeds max_depth");
                return false;
            }

            isurus_gql_advance(p);
            if (!p->failed && p->cur.kind == ISURUS_GQL_TOK_COLON) {
                is_alias = true;
                node->local_aliases =
                    isurus_gql_sat_add(node->local_aliases, 1U);
                if (p->policy->max_aliases > 0U &&
                    node->local_aliases > p->policy->max_aliases) {
                    isurus_gql_fail(p, ISURUS_GQL_ERR_MAX_ALIASES, &first_tok,
                                    "alias count exceeds max_aliases");
                    return false;
                }
                isurus_gql_advance(p);
                if (!isurus_gql_tok_is_name(&p->cur)) {
                    isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                                    "expected field name after alias ':'");
                    return false;
                }
                field_tok = p->cur;
                isurus_gql_advance(p);
            }

            if (isurus_gql_tok_eq(&field_tok, "__schema") ||
                isurus_gql_tok_eq(&field_tok, "__type")) {
                p->stats->has_introspection = true;
                if (!node->has_introspection) {
                    node->has_introspection = true;
                    node->intro_line = field_tok.line;
                    node->intro_col = field_tok.col;
                    node->intro_offset = field_tok.offset;
                }
                if (!p->policy->allow_introspection) {
                    isurus_gql_fail(p, ISURUS_GQL_ERR_INTROSPECTION, &field_tok,
                                    "introspection query is disabled");
                    return false;
                }
            }

            node->local_fields = isurus_gql_sat_add(node->local_fields, 1U);
            if (p->policy->max_fields > 0U &&
                node->local_fields > p->policy->max_fields) {
                isurus_gql_fail(p, ISURUS_GQL_ERR_MAX_FIELDS, &field_tok,
                                "field count exceeds max_fields");
                return false;
            }

            if (field_depth > node->local_max_depth) {
                node->local_max_depth = field_depth;
            }
            /* Complexity estimator: depth-weighted field cost + alias surcharge. */
            node->local_complexity = isurus_gql_sat_add(
                node->local_complexity, field_depth + (is_alias ? 1U : 0U));

            if (!isurus_gql_parse_arguments(p, true, 0U)) {
                return false;
            }
            if (!isurus_gql_parse_directives(p, true)) {
                return false;
            }
            if (!p->failed && p->cur.kind == ISURUS_GQL_TOK_LBRACE) {
                if (!isurus_gql_parse_selection_set(p, node, field_depth)) {
                    return false;
                }
            }
            count++;
        } else {
            isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                            "expected field name or '...' in selection set");
            return false;
        }
    }

    if (p->failed) {
        return false;
    }
    if (count == 0U) {
        isurus_gql_fail(p, ISURUS_GQL_ERR_SYNTAX, &p->cur,
                        "empty selection set");
        return false;
    }
    return isurus_gql_expect(p, ISURUS_GQL_TOK_RBRACE,
                             "expected '}' closing selection set");
}

static inline int isurus_gql_find_fragment(const isurus_gql_parser *p,
                                           const char *name) {
    size_t i;
    for (i = 0U; i < p->frag_count; i++) {
        if (strcmp(p->frags[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline bool isurus_gql_resolve_fragment(isurus_gql_parser *p,
                                               size_t frag_idx) {
    isurus_gql_node_info *f = &p->frags[frag_idx];
    size_t i;
    size_t max_d;
    size_t total_f;
    size_t total_a;
    size_t total_c;

    if (f->state == 2U) {
        return true;
    }
    if (f->state == 1U) {
        isurus_gql_set_error(p->err, ISURUS_GQL_ERR_FRAGMENT_CYCLE, f->def_line,
                             f->def_col, f->def_offset,
                             "cyclic fragment spread detected");
        p->failed = true;
        return false;
    }

    f->state = 1U;
    max_d = f->local_max_depth;
    total_f = f->local_fields;
    total_a = f->local_aliases;
    total_c = f->local_complexity;

    for (i = 0U; i < f->spread_count; i++) {
        const isurus_gql_spread_ref *sp = &p->spreads[f->spread_start + i];
        int target_idx = isurus_gql_find_fragment(p, sp->name);
        isurus_gql_node_info *t;
        size_t spread_depth;

        if (target_idx < 0) {
            isurus_gql_set_error(p->err, ISURUS_GQL_ERR_UNKNOWN_FRAGMENT,
                                 sp->line, sp->col, sp->offset,
                                 "spread references undefined fragment");
            p->failed = true;
            return false;
        }
        t = &p->frags[(size_t)target_idx];
        if (t->state == 1U) {
            isurus_gql_set_error(p->err, ISURUS_GQL_ERR_FRAGMENT_CYCLE,
                                 sp->line, sp->col, sp->offset,
                                 "cyclic fragment spread detected");
            p->failed = true;
            return false;
        }
        if (!isurus_gql_resolve_fragment(p, (size_t)target_idx)) {
            return false;
        }
        spread_depth = isurus_gql_sat_add(sp->rel_depth, t->resolved_depth);
        if (spread_depth > max_d) {
            max_d = spread_depth;
        }
        if (p->policy->max_depth > 0U && max_d > p->policy->max_depth) {
            isurus_gql_set_error(p->err, ISURUS_GQL_ERR_MAX_DEPTH, sp->line,
                                 sp->col, sp->offset,
                                 "expanded fragment depth exceeds max_depth");
            p->failed = true;
            return false;
        }
        total_f = isurus_gql_sat_add(total_f, t->resolved_fields);
        total_a = isurus_gql_sat_add(total_a, t->resolved_aliases);
        total_c = isurus_gql_sat_add(
            total_c, isurus_gql_sat_add(t->resolved_complexity,
                                        sp->rel_depth * t->resolved_fields));
    }

    f->resolved_depth = max_d;
    f->resolved_fields = total_f;
    f->resolved_aliases = total_a;
    f->resolved_complexity = total_c;
    f->state = 2U;
    return true;
}

static inline bool isurus_gql_validate_graph(isurus_gql_parser *p) {
    size_t i, j;
    size_t total_fields = 0U;
    size_t total_aliases = 0U;
    size_t total_complexity = 0U;
    size_t global_max_depth = 0U;

    /* Resolve all named fragments first to catch unused cycles too. */
    for (i = 0U; i < p->frag_count; i++) {
        if (!isurus_gql_resolve_fragment(p, i)) {
            return false;
        }
    }

    for (i = 0U; i < p->op_count; i++) {
        const isurus_gql_node_info *op = &p->ops[i];
        size_t op_depth = op->local_max_depth;
        size_t op_fields = op->local_fields;
        size_t op_aliases = op->local_aliases;
        size_t op_complexity = op->local_complexity;

        for (j = 0U; j < op->spread_count; j++) {
            const isurus_gql_spread_ref *sp = &p->spreads[op->spread_start + j];
            int target_idx = isurus_gql_find_fragment(p, sp->name);
            const isurus_gql_node_info *t;
            size_t spread_depth;

            if (target_idx < 0) {
                isurus_gql_set_error(p->err, ISURUS_GQL_ERR_UNKNOWN_FRAGMENT,
                                     sp->line, sp->col, sp->offset,
                                     "spread references undefined fragment");
                p->failed = true;
                return false;
            }
            t = &p->frags[(size_t)target_idx];
            spread_depth = isurus_gql_sat_add(sp->rel_depth, t->resolved_depth);
            if (spread_depth > op_depth) {
                op_depth = spread_depth;
            }
            if (p->policy->max_depth > 0U && op_depth > p->policy->max_depth) {
                isurus_gql_set_error(
                    p->err, ISURUS_GQL_ERR_MAX_DEPTH, sp->line, sp->col,
                    sp->offset, "expanded query depth exceeds max_depth");
                p->failed = true;
                return false;
            }
            op_fields = isurus_gql_sat_add(op_fields, t->resolved_fields);
            op_aliases = isurus_gql_sat_add(op_aliases, t->resolved_aliases);
            op_complexity = isurus_gql_sat_add(
                op_complexity,
                isurus_gql_sat_add(t->resolved_complexity,
                                   sp->rel_depth * t->resolved_fields));
        }

        if (op_depth > global_max_depth) {
            global_max_depth = op_depth;
        }
        total_fields = isurus_gql_sat_add(total_fields, op_fields);
        total_aliases = isurus_gql_sat_add(total_aliases, op_aliases);
        total_complexity = isurus_gql_sat_add(total_complexity, op_complexity);

        if (p->policy->max_aliases > 0U &&
            total_aliases > p->policy->max_aliases) {
            isurus_gql_set_error(p->err, ISURUS_GQL_ERR_MAX_ALIASES,
                                 op->def_line, op->def_col, op->def_offset,
                                 "total alias count exceeds max_aliases");
            p->failed = true;
            return false;
        }
        if (p->policy->max_fields > 0U &&
            total_fields > p->policy->max_fields) {
            isurus_gql_set_error(p->err, ISURUS_GQL_ERR_MAX_FIELDS,
                                 op->def_line, op->def_col, op->def_offset,
                                 "total field count exceeds max_fields");
            p->failed = true;
            return false;
        }
        if (p->policy->max_complexity > 0U &&
            total_complexity > p->policy->max_complexity) {
            isurus_gql_set_error(p->err, ISURUS_GQL_ERR_MAX_COMPLEXITY,
                                 op->def_line, op->def_col, op->def_offset,
                                 "query complexity exceeds max_complexity");
            p->failed = true;
            return false;
        }
    }

    p->stats->max_depth = global_max_depth;
    p->stats->field_count = total_fields;
    p->stats->alias_count = total_aliases;
    p->stats->complexity = total_complexity;
    return true;
}

/* === Public API: Parse & Validate Executable GraphQL Document === */
static inline int isurus_gql_parse_and_validate(const char *src, size_t len,
                                                const isurus_gql_policy *policy,
                                                isurus_gql_stats *out_stats,
                                                isurus_gql_error *out_err) {
    isurus_gql_policy def_policy;
    isurus_gql_stats local_stats;
    isurus_gql_parser p;

    if (out_err) {
        memset(out_err, 0, sizeof(*out_err));
    }
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!src) {
        isurus_gql_set_error(out_err, ISURUS_GQL_ERR_ARG, 1U, 1U, 0U,
                             "null GraphQL input");
        return ISURUS_GQL_ERR_ARG;
    }

    def_policy = isurus_gql_default_policy();
    memset(&local_stats, 0, sizeof(local_stats));
    memset(&p, 0, sizeof(p));

    p.policy = policy ? policy : &def_policy;
    p.err = out_err;
    p.stats = out_stats ? out_stats : &local_stats;
    isurus_gql_lexer_init(&p.lex, src, len, out_err);

    isurus_gql_advance(&p);
    if (p.failed) {
        return out_err ? out_err->code : ISURUS_GQL_ERR_LEX;
    }
    if (p.cur.kind == ISURUS_GQL_TOK_EOF) {
        isurus_gql_fail(&p, ISURUS_GQL_ERR_SYNTAX, &p.cur,
                        "empty GraphQL document");
        return out_err ? out_err->code : ISURUS_GQL_ERR_SYNTAX;
    }

    while (!p.failed && p.cur.kind != ISURUS_GQL_TOK_EOF) {
        if (p.cur.kind == ISURUS_GQL_TOK_LBRACE) {
            /* Shorthand anonymous query: { ... } */
            isurus_gql_node_info *op;
            if (p.op_count >= ISURUS_GQL_MAX_OPERATIONS) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_LIMIT_EXCEEDED, &p.cur,
                                "operation limit exceeded");
                break;
            }
            op = &p.ops[p.op_count++];
            op->def_line = p.cur.line;
            op->def_col = p.cur.col;
            op->def_offset = p.cur.offset;
            op->spread_start = p.spread_count;
            p.stats->operation_count++;
            p.stats->query_count++;
            if (!isurus_gql_parse_selection_set(&p, op, 0U)) {
                break;
            }
        } else if (p.cur.kind == ISURUS_GQL_TOK_NAME &&
                   (isurus_gql_tok_eq(&p.cur, "query") ||
                    isurus_gql_tok_eq(&p.cur, "mutation") ||
                    isurus_gql_tok_eq(&p.cur, "subscription"))) {
            isurus_gql_token kw = p.cur;
            isurus_gql_node_info *op;
            if (p.op_count >= ISURUS_GQL_MAX_OPERATIONS) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_LIMIT_EXCEEDED, &kw,
                                "operation limit exceeded");
                break;
            }
            op = &p.ops[p.op_count++];
            op->def_line = kw.line;
            op->def_col = kw.col;
            op->def_offset = kw.offset;
            op->spread_start = p.spread_count;
            p.stats->operation_count++;
            if (isurus_gql_tok_eq(&kw, "query")) {
                p.stats->query_count++;
            } else if (isurus_gql_tok_eq(&kw, "mutation")) {
                p.stats->mutation_count++;
            } else {
                p.stats->subscription_count++;
            }
            isurus_gql_advance(&p);
            if (!p.failed && isurus_gql_tok_is_name(&p.cur)) {
                if (!isurus_gql_copy_name(op->name, &p.cur)) {
                    isurus_gql_fail(&p, ISURUS_GQL_ERR_LIMIT_EXCEEDED, &p.cur,
                                    "operation name too long");
                    break;
                }
                isurus_gql_advance(&p);
            }
            if (!isurus_gql_parse_var_defs(&p)) {
                break;
            }
            if (!isurus_gql_parse_directives(&p, false)) {
                break;
            }
            if (!isurus_gql_parse_selection_set(&p, op, 0U)) {
                break;
            }
        } else if (p.cur.kind == ISURUS_GQL_TOK_NAME &&
                   isurus_gql_tok_eq(&p.cur, "fragment")) {
            isurus_gql_token kw = p.cur;
            isurus_gql_node_info *frag;
            char fname[ISURUS_GQL_MAX_NAME_LEN];

            if (p.frag_count >= ISURUS_GQL_MAX_FRAGMENTS) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_LIMIT_EXCEEDED, &kw,
                                "fragment definition limit exceeded");
                break;
            }
            isurus_gql_advance(&p);
            if (!isurus_gql_tok_is_name(&p.cur) ||
                isurus_gql_tok_eq(&p.cur, "on")) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_SYNTAX, &p.cur,
                                "expected valid fragment name");
                break;
            }
            if (!isurus_gql_copy_name(fname, &p.cur)) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_LIMIT_EXCEEDED, &p.cur,
                                "fragment name too long");
                break;
            }
            if (isurus_gql_find_fragment(&p, fname) >= 0) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_DUPLICATE_FRAGMENT, &p.cur,
                                "duplicate fragment definition");
                break;
            }
            frag = &p.frags[p.frag_count++];
            memcpy(frag->name, fname, strlen(fname) + 1U);
            frag->def_line = kw.line;
            frag->def_col = kw.col;
            frag->def_offset = kw.offset;
            frag->spread_start = p.spread_count;
            p.stats->fragment_count++;

            isurus_gql_advance(&p);
            if (!(p.cur.kind == ISURUS_GQL_TOK_NAME &&
                  isurus_gql_tok_eq(&p.cur, "on"))) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_SYNTAX, &p.cur,
                                "expected 'on' in fragment definition");
                break;
            }
            isurus_gql_advance(&p);
            if (!isurus_gql_tok_is_name(&p.cur)) {
                isurus_gql_fail(&p, ISURUS_GQL_ERR_SYNTAX, &p.cur,
                                "expected type condition after 'on'");
                break;
            }
            isurus_gql_advance(&p);
            if (!isurus_gql_parse_directives(&p, false)) {
                break;
            }
            if (!isurus_gql_parse_selection_set(&p, frag, 0U)) {
                break;
            }
        } else {
            isurus_gql_fail(
                &p, ISURUS_GQL_ERR_SYNTAX, &p.cur,
                "expected 'query', 'mutation', 'subscription', 'fragment', or '{'");
            break;
        }
    }

    if (!p.failed && p.stats->operation_count == 0U) {
        isurus_gql_fail(&p, ISURUS_GQL_ERR_SYNTAX, &p.cur,
                        "document contains no executable operations");
    }

    if (!p.failed) {
        isurus_gql_validate_graph(&p);
    }

    if (p.failed) {
        return (out_err && out_err->code != ISURUS_GQL_OK)
                   ? out_err->code
                   : ISURUS_GQL_ERR_SYNTAX;
    }
    return ISURUS_GQL_OK;
}

static inline int isurus_gql_validate_cstr(const char *src,
                                           const isurus_gql_policy *policy,
                                           isurus_gql_stats *out_stats,
                                           isurus_gql_error *out_err) {
    if (!src) {
        isurus_gql_set_error(out_err, ISURUS_GQL_ERR_ARG, 1U, 1U, 0U,
                             "null GraphQL input");
        return ISURUS_GQL_ERR_ARG;
    }
    return isurus_gql_parse_and_validate(src, strlen(src), policy, out_stats,
                                         out_err);
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_GRAPHQL_H */
