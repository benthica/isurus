/*
 * test_multipart.c — Tests for runtime/isurus_multipart.h
 *
 * Covers:
 *   - Co-inclusion with runtime/isurus_rt.h
 *   - Content-Type boundary extraction (quoted/unquoted, RFC 2046 bounds)
 *   - Multi-part text + binary file upload (incl. NUL bytes & fake boundaries)
 *   - 1-byte-at-a-time and varied-chunk streaming across boundary splits
 *   - Path-traversal filename sanitization (../../etc/passwd, C:\evil\a.exe)
 *   - DoS limits (max_parts, max_header_bytes, max_part_bytes, max_total_bytes)
 *   - Strict application/x-www-form-urlencoded percent-decoding & limits
 *   - Incomplete stream handling
 */

#include "isurus_rt.h"
#include "isurus_multipart.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_REC_PARTS 16
#define MAX_REC_DATA  4096
#define MAX_REC_PAIRS 32

typedef struct {
    char name[128];
    char filename[128];
    bool has_filename;
    char content_type[128];
    bool has_ct;
    uint8_t data[MAX_REC_DATA];
    size_t data_len;
    bool ended;
} rec_part_t;

typedef struct {
    rec_part_t parts[MAX_REC_PARTS];
    size_t count;
    int active;
} rec_ctx_t;

static int rec_on_begin(void *ud,
                        const char *name,
                        const char *filename,
                        const char *content_type) {
    rec_ctx_t *ctx = (rec_ctx_t *)ud;
    rec_part_t *pt;
    assert(ctx->count < MAX_REC_PARTS);
    pt = &ctx->parts[ctx->count];
    memset(pt, 0, sizeof(*pt));
    strncpy(pt->name, name, sizeof(pt->name) - 1u);
    if (filename != NULL) {
        pt->has_filename = true;
        strncpy(pt->filename, filename, sizeof(pt->filename) - 1u);
    }
    if (content_type != NULL) {
        pt->has_ct = true;
        strncpy(pt->content_type, content_type, sizeof(pt->content_type) - 1u);
    }
    ctx->active = (int)ctx->count;
    ctx->count++;
    return 0;
}

static int rec_on_data(void *ud, const uint8_t *chunk, size_t len) {
    rec_ctx_t *ctx = (rec_ctx_t *)ud;
    rec_part_t *pt;
    assert(ctx->active >= 0 && ctx->active < (int)ctx->count);
    pt = &ctx->parts[ctx->active];
    assert(pt->data_len + len <= MAX_REC_DATA);
    memcpy(pt->data + pt->data_len, chunk, len);
    pt->data_len += len;
    return 0;
}

static int rec_on_end(void *ud) {
    rec_ctx_t *ctx = (rec_ctx_t *)ud;
    assert(ctx->active >= 0 && ctx->active < (int)ctx->count);
    ctx->parts[ctx->active].ended = true;
    ctx->active = -1;
    return 0;
}

typedef struct {
    char key[128];
    size_t key_len;
    char val[128];
    size_t val_len;
} rec_pair_t;

typedef struct {
    rec_pair_t pairs[MAX_REC_PAIRS];
    size_t count;
} form_ctx_t;

static int rec_on_pair(void *ud,
                       const char *key, size_t key_len,
                       const char *val, size_t val_len) {
    form_ctx_t *ctx = (form_ctx_t *)ud;
    rec_pair_t *pr;
    assert(ctx->count < MAX_REC_PAIRS);
    pr = &ctx->pairs[ctx->count++];
    assert(key_len < sizeof(pr->key));
    assert(val_len < sizeof(pr->val));
    memcpy(pr->key, key, key_len + 1u);
    pr->key_len = key_len;
    memcpy(pr->val, val, val_len + 1u);
    pr->val_len = val_len;
    return 0;
}

static void test_boundary_extraction(void) {
    char b[ISURUS_MP_MAX_BOUNDARY_LEN + 1u];
    size_t blen = 0;
    const char *s;
    char long_ok[128];
    char long_bad[128];
    size_t i;

    s = "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_OK);
    assert(strcmp(b, "----WebKitFormBoundary7MA4YWxkTrZu0gW") == 0);
    assert(blen == strlen("----WebKitFormBoundary7MA4YWxkTrZu0gW"));

    s = "MULTIPART/FORM-DATA; charset=utf-8; BOUNDARY=\"abc-123_XYZ\"";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_OK);
    assert(strcmp(b, "abc-123_XYZ") == 0);

    /* Exactly 70 chars (RFC 2046 max) should pass */
    strcpy(long_ok, "multipart/form-data; boundary=");
    for (i = 0; i < 70u; i++) long_ok[30u + i] = 'a';
    long_ok[100u] = '\0';
    assert(isurus_mp_extract_boundary(long_ok, strlen(long_ok), b, sizeof(b), &blen) == ISURUS_MP_OK);
    assert(blen == 70u);

    /* 71 chars must be rejected */
    strcpy(long_bad, "multipart/form-data; boundary=");
    for (i = 0; i < 71u; i++) long_bad[30u + i] = 'a';
    long_bad[101u] = '\0';
    assert(isurus_mp_extract_boundary(long_bad, strlen(long_bad), b, sizeof(b), &blen) == ISURUS_MP_ERR_BAD_BOUNDARY);

    /* Empty / missing / trailing space / duplicate / wrong media type */
    s = "multipart/form-data; boundary=";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_BAD_BOUNDARY);
    s = "multipart/form-data; boundary=\"\"";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_BAD_BOUNDARY);
    s = "multipart/form-data; boundary=\"abc \"";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_BAD_BOUNDARY);
    s = "multipart/form-data; boundary=a; boundary=b";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_BAD_BOUNDARY);
    s = "multipart/form-data; charset=utf-8";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_NO_BOUNDARY);
    s = "application/json; boundary=abc";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_NO_BOUNDARY);
    s = "multipart/form-data; boundary=bad@char";
    assert(isurus_mp_extract_boundary(s, strlen(s), b, sizeof(b), &blen) == ISURUS_MP_ERR_BAD_BOUNDARY);

    printf("  [PASS] test_boundary_extraction\n");
}

static void test_filename_sanitization(void) {
    char out[128];
    size_t out_len = 0;

    assert(isurus_mp_sanitize_filename("../../etc/passwd", 16u, out, sizeof(out), &out_len) == ISURUS_MP_OK);
    assert(strcmp(out, "passwd") == 0 && out_len == 6u);

    assert(isurus_mp_sanitize_filename("C:\\evil\\a.exe", 13u, out, sizeof(out), &out_len) == ISURUS_MP_OK);
    assert(strcmp(out, "a.exe") == 0 && out_len == 5u);

    assert(isurus_mp_sanitize_filename("/var/tmp/report.pdf", 19u, out, sizeof(out), &out_len) == ISURUS_MP_OK);
    assert(strcmp(out, "report.pdf") == 0 && out_len == 10u);

    assert(isurus_mp_sanitize_filename("C:foo.txt", 9u, out, sizeof(out), &out_len) == ISURUS_MP_OK);
    assert(strcmp(out, "foo.txt") == 0);

    /* Reject traversal-only, empty, trailing slash, control chars, NUL */
    assert(isurus_mp_sanitize_filename("..", 2u, out, sizeof(out), &out_len) != ISURUS_MP_OK);
    assert(isurus_mp_sanitize_filename("../../..", 8u, out, sizeof(out), &out_len) != ISURUS_MP_OK);
    assert(isurus_mp_sanitize_filename(".", 1u, out, sizeof(out), &out_len) != ISURUS_MP_OK);
    assert(isurus_mp_sanitize_filename("dir/", 4u, out, sizeof(out), &out_len) != ISURUS_MP_OK);
    assert(isurus_mp_sanitize_filename("bad\r\nname", 9u, out, sizeof(out), &out_len) == ISURUS_MP_ERR_SYNTAX);
    assert(isurus_mp_sanitize_filename("bad\0name", 8u, out, sizeof(out), &out_len) == ISURUS_MP_ERR_NUL_BYTE);

    printf("  [PASS] test_filename_sanitization\n");
}

static size_t build_sample_multipart(uint8_t *buf, const uint8_t *bin, size_t bin_len) {
    size_t pos = 0;
    const char *p1 =
        "ignored preamble\r\n"
        "--BOUND\r\n"
        "Content-Disposition: form-data; name=\"title\"\r\n"
        "\r\n"
        "hello world\r\n"
        "--BOUND\r\n"
        "Content-Disposition: form-data; name=\"file1\"; filename=\"../../etc/passwd\"\r\n"
        "Content-Type: application/octet-stream\r\n"
        "\r\n";
    const char *p2 =
        "\r\n--BOUND\r\n"
        "Content-Disposition: form-data; name=\"winfile\"; filename=\"C:\\evil\\a.exe\"\r\n"
        "Content-Type: application/x-msdownload\r\n"
        "\r\n"
        "MZ\r\n--BOU\r\r\n--BOUNX"
        "\r\n--BOUND--\r\n"
        "epilogue ignored";
    size_t l1 = strlen(p1);
    size_t l2 = strlen(p2);
    memcpy(buf + pos, p1, l1);
    pos += l1;
    memcpy(buf + pos, bin, bin_len);
    pos += bin_len;
    memcpy(buf + pos, p2, l2);
    pos += l2;
    return pos;
}

static void run_streaming_case(size_t chunk_size) {
    const uint8_t bin[] = {
        0x00, 0x01, 0x02, 0xFF, '\r', '\n', '-', '-', 'B', 'O', 'U', 'N',
        'X', '\r', '\n', 0x00, 0x7F, 0x80, '\r', '\r', '\n', '-', '-', 'B', 'Z'
    };
    uint8_t body[1024];
    size_t body_len = build_sample_multipart(body, bin, sizeof(bin));
    isurus_mp_parser_t parser;
    rec_ctx_t ctx;
    isurus_mp_callbacks_t cb;
    isurus_mp_err_t rc = ISURUS_MP_OK;
    size_t off = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.active = -1;
    cb.user_data = &ctx;
    cb.on_part_begin = rec_on_begin;
    cb.on_part_data = rec_on_data;
    cb.on_part_end = rec_on_end;

    assert(isurus_mp_init(&parser, "BOUND", 5u, &cb, NULL) == ISURUS_MP_OK);

    while (off < body_len) {
        size_t n = body_len - off;
        if (n > chunk_size) n = chunk_size;
        rc = isurus_mp_feed(&parser, body + off, n);
        off += n;
        if (rc == ISURUS_MP_DONE) break;
        assert(rc == ISURUS_MP_OK);
    }
    assert(isurus_mp_finish(&parser) == ISURUS_MP_DONE);
    isurus_mp_free(&parser);

    assert(ctx.count == 3u);

    assert(strcmp(ctx.parts[0].name, "title") == 0);
    assert(!ctx.parts[0].has_filename);
    assert(!ctx.parts[0].has_ct);
    assert(ctx.parts[0].data_len == 11u);
    assert(memcmp(ctx.parts[0].data, "hello world", 11u) == 0);
    assert(ctx.parts[0].ended);

    assert(strcmp(ctx.parts[1].name, "file1") == 0);
    assert(ctx.parts[1].has_filename);
    assert(strcmp(ctx.parts[1].filename, "passwd") == 0);
    assert(ctx.parts[1].has_ct);
    assert(strcmp(ctx.parts[1].content_type, "application/octet-stream") == 0);
    assert(ctx.parts[1].data_len == sizeof(bin));
    assert(memcmp(ctx.parts[1].data, bin, sizeof(bin)) == 0);
    assert(ctx.parts[1].ended);

    assert(strcmp(ctx.parts[2].name, "winfile") == 0);
    assert(ctx.parts[2].has_filename);
    assert(strcmp(ctx.parts[2].filename, "a.exe") == 0);
    assert(ctx.parts[2].data_len == strlen("MZ\r\n--BOU\r\r\n--BOUNX"));
    assert(memcmp(ctx.parts[2].data, "MZ\r\n--BOU\r\r\n--BOUNX", ctx.parts[2].data_len) == 0);
    assert(ctx.parts[2].ended);
}

static void test_streaming_multipart(void) {
    static const size_t sizes[] = { 1u, 2u, 3u, 5u, 7u, 13u, 64u, 1024u };
    size_t i;
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        run_streaming_case(sizes[i]);
    }
    printf("  [PASS] test_streaming_multipart (1B..1024B chunks)\n");
}

static void test_dos_limits(void) {
    const char *two_parts =
        "--B\r\n"
        "Content-Disposition: form-data; name=\"a\"\r\n\r\n"
        "123456\r\n"
        "--B\r\n"
        "Content-Disposition: form-data; name=\"b\"\r\n\r\n"
        "789\r\n"
        "--B--\r\n";
    isurus_mp_parser_t p;
    isurus_mp_limits_t lim;

    /* max_parts = 1 */
    memset(&lim, 0, sizeof(lim));
    lim.max_parts = 1u;
    assert(isurus_mp_init(&p, "B", 1u, NULL, &lim) == ISURUS_MP_OK);
    assert(isurus_mp_feed(&p, (const uint8_t *)two_parts, strlen(two_parts)) == ISURUS_MP_ERR_LIMIT_PARTS);
    isurus_mp_free(&p);

    /* max_header_bytes = 20 */
    memset(&lim, 0, sizeof(lim));
    lim.max_header_bytes = 20u;
    assert(isurus_mp_init(&p, "B", 1u, NULL, &lim) == ISURUS_MP_OK);
    assert(isurus_mp_feed(&p, (const uint8_t *)two_parts, strlen(two_parts)) == ISURUS_MP_ERR_LIMIT_HEADER);
    isurus_mp_free(&p);

    /* max_part_bytes = 4 */
    memset(&lim, 0, sizeof(lim));
    lim.max_part_bytes = 4u;
    assert(isurus_mp_init(&p, "B", 1u, NULL, &lim) == ISURUS_MP_OK);
    assert(isurus_mp_feed(&p, (const uint8_t *)two_parts, strlen(two_parts)) == ISURUS_MP_ERR_LIMIT_PART);
    isurus_mp_free(&p);

    /* max_total_bytes = 32 */
    memset(&lim, 0, sizeof(lim));
    lim.max_total_bytes = 32u;
    assert(isurus_mp_init(&p, "B", 1u, NULL, &lim) == ISURUS_MP_OK);
    assert(isurus_mp_feed(&p, (const uint8_t *)two_parts, strlen(two_parts)) == ISURUS_MP_ERR_LIMIT_TOTAL);
    isurus_mp_free(&p);

    /* Incomplete stream (missing closing --B--) */
    {
        const char *trunc = "--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nhi";
        assert(isurus_mp_init(&p, "B", 1u, NULL, NULL) == ISURUS_MP_OK);
        assert(isurus_mp_feed(&p, (const uint8_t *)trunc, strlen(trunc)) == ISURUS_MP_OK);
        assert(isurus_mp_finish(&p) == ISURUS_MP_ERR_INCOMPLETE);
        isurus_mp_free(&p);
    }

    printf("  [PASS] test_dos_limits\n");
}

static void test_urlencoded_form(void) {
    form_ctx_t ctx;
    isurus_form_opts_t opts;
    const char *body = "greeting=hello+world&pct=%41%62%2F&empty=&flag&";

    memset(&ctx, 0, sizeof(ctx));
    memset(&opts, 0, sizeof(opts));
    opts.reject_nul = true;

    assert(isurus_form_parse(body, strlen(body), &opts, rec_on_pair, &ctx) == ISURUS_MP_OK);
    assert(ctx.count == 4u);
    assert(strcmp(ctx.pairs[0].key, "greeting") == 0);
    assert(strcmp(ctx.pairs[0].val, "hello world") == 0);
    assert(strcmp(ctx.pairs[1].key, "pct") == 0);
    assert(strcmp(ctx.pairs[1].val, "Ab/") == 0);
    assert(strcmp(ctx.pairs[2].key, "empty") == 0);
    assert(strcmp(ctx.pairs[2].val, "") == 0);
    assert(strcmp(ctx.pairs[3].key, "flag") == 0);
    assert(strcmp(ctx.pairs[3].val, "") == 0);

    /* Invalid % escapes */
    assert(isurus_form_parse("a=%", 3u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_BAD_ENCODING);
    assert(isurus_form_parse("a=%2", 4u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_BAD_ENCODING);
    assert(isurus_form_parse("a=%ZZ", 5u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_BAD_ENCODING);
    assert(isurus_form_parse("a=%2G", 5u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_BAD_ENCODING);

    /* NUL %00 rejection vs allowance */
    assert(isurus_form_parse("a=hi%00x", 8u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_NUL_BYTE);

    memset(&ctx, 0, sizeof(ctx));
    opts.reject_nul = false;
    assert(isurus_form_parse("a=hi%00x", 8u, &opts, rec_on_pair, &ctx) == ISURUS_MP_OK);
    assert(ctx.count == 1u);
    assert(ctx.pairs[0].val_len == 4u);
    assert(memcmp(ctx.pairs[0].val, "hi\0x", 4u) == 0);

    /* Limits */
    opts.reject_nul = true;
    opts.max_pairs = 1u;
    assert(isurus_form_parse("a=1&b=2", 7u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_LIMIT_PARTS);
    opts.max_pairs = 0u;
    opts.max_input_bytes = 5u;
    assert(isurus_form_parse("a=1&b=2", 7u, &opts, rec_on_pair, &ctx) == ISURUS_MP_ERR_LIMIT_TOTAL);

    printf("  [PASS] test_urlencoded_form\n");
}

int main(void) {
    /* Verify runtime co-inclusion works */
    isurus_print("test_multipart:");
    test_boundary_extraction();
    test_filename_sanitization();
    test_streaming_multipart();
    test_dos_limits();
    test_urlencoded_form();
    printf("ALL MULTIPART TESTS PASSED\n");
    return 0;
}
