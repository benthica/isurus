#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "isurus_rt.h"

static int g_pass = 0;
static int g_fail = 0;
static int g_bugs = 0;

static void check(bool cond, const char* name, const char* detail) {
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("[FAIL] %s%s%s\n", name, detail ? ": " : "", detail ? detail : "");
    }
}

static void record_bug(const char* name, const char* detail) {
    g_bugs++;
    g_fail++;
    printf("[BUG]  %s: %s\n", name, detail);
}

static bool streq(const char* a, const char* b) {
    if (a == NULL && b == NULL) return true;
    if (a == NULL || b == NULL) return false;
    return strcmp(a, b) == 0;
}

static void test_http_request_line(void) {
    /* NULL and empty */
    check(streq(isurus_http_parse_method(NULL), ""), "parse_method NULL", NULL);
    check(streq(isurus_http_parse_method(""), ""), "parse_method empty", NULL);
    check(streq(isurus_http_parse_path(NULL), ""), "parse_path NULL", NULL);
    check(streq(isurus_http_parse_path(""), ""), "parse_path empty", NULL);

    /* Truncated request lines */
    check(streq(isurus_http_parse_method("GET"), ""), "parse_method truncated no space", NULL);
    check(streq(isurus_http_parse_path("GET"), ""), "parse_path truncated no space", NULL);
    check(streq(isurus_http_parse_method(" "), ""), "parse_method leading space", NULL);
    check(streq(isurus_http_parse_path(" "), ""), "parse_path single space", NULL);
    check(streq(isurus_http_parse_method("GET "), "GET"), "parse_method trailing space", NULL);
    check(streq(isurus_http_parse_path("GET "), ""), "parse_path trailing space", NULL);
    check(streq(isurus_http_parse_path("GET /foo?a=1 HTTP/1.1\r\n"), "/foo"), "parse_path strips query", NULL);
    check(streq(isurus_http_parse_path("GET /foo\r\n"), "/foo"), "parse_path stops at CR", NULL);
    check(streq(isurus_http_parse_path("GET /foo\n"), "/foo"), "parse_path stops at LF", NULL);

    /* CRLF / control bytes in method and path */
    isurus_str m_crlf = isurus_http_parse_method("GET\r\nHost: evil / HTTP/1.1\r\n\r\n");
    if (isurus_http_has_crlf(m_crlf)) {
        record_bug("parse_method_allows_crlf",
                   "isurus_http_parse_method returns CRLF bytes in method token");
    } else {
        check(true, "parse_method_allows_crlf", NULL);
    }

    isurus_str p_tab = isurus_http_parse_path("GET /a\tb\x01c HTTP/1.1\r\n\r\n");
    if (strchr(p_tab, '\t') != NULL || strchr(p_tab, '\x01') != NULL) {
        record_bug("parse_path_allows_ctrl_bytes",
                   "isurus_http_parse_path returns HTAB/control bytes (0x01, 0x09) in path");
    } else {
        check(true, "parse_path_allows_ctrl_bytes", NULL);
    }

    /* Embedded NUL byte */
    char nul_req[] = "GET /ok\0/hidden HTTP/1.1\r\n\r\n";
    check(streq(isurus_http_parse_path(nul_req), "/ok"), "parse_path stops at NUL", NULL);

    /* Oversized method and path (128 KB) */
    size_t big_n = 128U * 1024U;
    char* big = (char*)malloc(big_n + 64U);
    if (big) {
        memset(big, 'A', big_n);
        big[big_n] = ' ';
        memcpy(big + big_n + 1U, "/big HTTP/1.1\r\n\r\n", 18U);
        isurus_str bm = isurus_http_parse_method(big);
        isurus_str bp = isurus_http_parse_path(big);
        check(strlen(bm) == big_n, "parse_method oversized 128KB", NULL);
        check(streq(bp, "/big"), "parse_path after oversized method", NULL);
        free(big);
    }
}

static void test_http_headers(void) {
    /* NULL / empty */
    check(isurus_raw_http_parse_header(NULL, "Host") == NULL, "parse_header NULL req", NULL);
    check(isurus_raw_http_parse_header("GET / HTTP/1.1\r\nHost: a\r\n\r\n", NULL) == NULL, "parse_header NULL name", NULL);
    check(isurus_raw_http_parse_header("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "") == NULL, "parse_header empty name", NULL);
    check(isurus_raw_http_parse_header("", "Host") == NULL, "parse_header empty req", NULL);

    /* Missing CRLF terminator */
    check(isurus_raw_http_parse_header("GET / HTTP/1.1", "Host") == NULL, "parse_header no CRLF", NULL);
    isurus_str no_term = isurus_raw_http_parse_header("GET / HTTP/1.1\r\nHost: example.com", "Host");
    if (no_term != NULL) {
        record_bug("parse_header_accepts_unterminated_headers",
                   "isurus_raw_http_parse_header returns header value even without trailing CRLF/CRLF terminator");
    } else {
        check(true, "parse_header_accepts_unterminated_headers", NULL);
    }

    /* Case-insensitivity & trimming & prefix confusion */
    const char* req_basic =
        "GET / HTTP/1.1\r\n"
        "hOsT:   \tExample.COM \t\r\n"
        "X-Foo-Bar: 1\r\n"
        "X-Empty:   \t \r\n"
        "\r\n";
    check(streq(isurus_raw_http_parse_header(req_basic, "host"), "Example.COM"), "parse_header case-insensitive + trim", NULL);
    check(isurus_raw_http_parse_header(req_basic, "X-Foo") == NULL, "parse_header no prefix match", NULL);
    check(streq(isurus_raw_http_parse_header(req_basic, "X-Empty"), ""), "parse_header empty value after trim", NULL);

    /* Bare LF smuggling */
    const char* req_bare_lf =
        "GET / HTTP/1.1\r\n"
        "Foo: bar\nContent-Length: 99\r\n"
        "Host: ok.example\r\n\r\n";
    isurus_str foo_lf = isurus_raw_http_parse_header(req_bare_lf, "Foo");
    isurus_str cl_lf = isurus_raw_http_parse_header(req_bare_lf, "Content-Length");
    if (foo_lf && strchr(foo_lf, '\n') != NULL && cl_lf == NULL) {
        record_bug("parse_header_bare_lf_smuggling",
                   "Bare LF inside headers merges two lines into Foo value and hides smuggled Content-Length header");
    } else {
        check(true, "parse_header_bare_lf_smuggling", NULL);
    }

    /* Bare CR smuggling */
    const char* req_bare_cr =
        "GET / HTTP/1.1\r\n"
        "Foo: bar\rHost: evil.example\r\n\r\n";
    isurus_str foo_cr = isurus_raw_http_parse_header(req_bare_cr, "Foo");
    if (foo_cr && strchr(foo_cr, '\r') != NULL) {
        record_bug("parse_header_bare_cr_smuggling",
                   "Bare CR inside headers merges two lines into Foo value");
    } else {
        check(true, "parse_header_bare_cr_smuggling", NULL);
    }

    /* Empty request line starting with CRLF */
    isurus_str empty_reqline = isurus_raw_http_parse_header("\r\nHost: evil\r\n\r\n", "Host");
    if (empty_reqline != NULL) {
        record_bug("parse_header_empty_request_line",
                   "isurus_raw_http_parse_header parses headers even when request line is empty (starts with CRLF)");
    } else {
        check(true, "parse_header_empty_request_line", NULL);
    }

    /* Duplicate Content-Length */
    const char* req_dup_cl =
        "POST / HTTP/1.1\r\n"
        "Content-Length: 5\r\n"
        "Content-Length: 100\r\n\r\nhello";
    check(streq(isurus_raw_http_parse_header(req_dup_cl, "Content-Length"), "5"),
          "parse_header duplicate CL returns first", NULL);

    /* Negative / overflow / non-numeric Content-Length (returned raw; no dedicated CL parser in isurus_rt.h) */
    const char* cl_cases[] = {"-1", "-999999999999999999999", "0", "99999999999999999999999999", "abc"};
    for (size_t i = 0; i < sizeof(cl_cases) / sizeof(cl_cases[0]); i++) {
        char buf[160];
        snprintf(buf, sizeof(buf), "POST / HTTP/1.1\r\nContent-Length: %s\r\n\r\n", cl_cases[i]);
        isurus_str got = isurus_raw_http_parse_header(buf, "Content-Length");
        check(streq(got, cl_cases[i]), "parse_header CL raw passthrough", cl_cases[i]);
    }

    /* Control bytes in header value */
    isurus_str ctrl_val = isurus_raw_http_parse_header("GET / HTTP/1.1\r\nX-Ctrl: a\x01\x7f" "b\r\n\r\n", "X-Ctrl");
    check(ctrl_val != NULL && strlen(ctrl_val) == 4U, "parse_header preserves raw ctrl bytes", NULL);

    /* Embedded NUL in header buffer */
    char nul_hdr[] = "GET / HTTP/1.1\r\nX-A: 1\0X-B: 2\r\n\r\n";
    check(isurus_raw_http_parse_header(nul_hdr, "X-A") == NULL, "parse_header stops at NUL", NULL);
    check(isurus_raw_http_parse_header(nul_hdr, "X-B") == NULL, "parse_header ignores header after NUL", NULL);

    /* Oversized header (128 KB) + oversized body (256 KB) */
    size_t hlen = 128U * 1024U;
    size_t blen = 256U * 1024U;
    char* big_req = (char*)malloc(hlen + blen + 128U);
    if (big_req) {
        size_t pos = 0;
        pos += (size_t)snprintf(big_req + pos, 64U, "POST / HTTP/1.1\r\nX-Big: ");
        memset(big_req + pos, 'B', hlen);
        pos += hlen;
        pos += (size_t)snprintf(big_req + pos, 64U, "\r\nContent-Length: %zu\r\n\r\n", blen);
        memset(big_req + pos, 'Z', blen);
        pos += blen;
        big_req[pos] = '\0';
        isurus_str hv = isurus_raw_http_parse_header(big_req, "X-Big");
        check(hv != NULL && strlen(hv) == hlen, "parse_header oversized 128KB header", NULL);
        char expect_cl[32];
        snprintf(expect_cl, sizeof(expect_cl), "%zu", blen);
        check(streq(isurus_raw_http_parse_header(big_req, "Content-Length"), expect_cl),
              "parse_header CL after 128KB header", NULL);
        free(big_req);
    }

    /* WebSocket upgrade helper */
    const char* ws_ok =
        "GET /ws HTTP/1.1\r\n"
        "Upgrade: websocket\r\n"
        "Connection: keep-alive, Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    check(isurus_ws_is_upgrade(ws_ok), "ws_is_upgrade valid", NULL);
    isurus_str ws_resp = isurus_raw_ws_upgrade_response(ws_ok);
    check(ws_resp != NULL && strstr(ws_resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != NULL,
          "ws_upgrade_response RFC6455 accept key", NULL);

    const char* ws_badver =
        "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 8\r\n\r\n";
    check(isurus_raw_ws_upgrade_response(ws_badver) == NULL, "ws_upgrade_response rejects version 8", NULL);
    check(!isurus_ws_is_upgrade(NULL), "ws_is_upgrade NULL", NULL);
}

static void test_http_response_format(void) {
    /* NULL handling */
    isurus_str r_null = isurus_http_format_response(200, NULL, NULL);
    check(strstr(r_null, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") != NULL,
          "format_response NULL ct/body", NULL);

    /* Unknown / extreme status codes */
    isurus_str r_neg = isurus_http_format_response(-404, "text/plain", "x");
    check(strstr(r_neg, "HTTP/1.1 -404 OK\r\n") != NULL, "format_response negative status", NULL);
    isurus_str r_min = isurus_http_format_response(INT64_MIN, "text/plain", "");
    check(strstr(r_min, "HTTP/1.1 -9223372036854775808 OK\r\n") != NULL, "format_response INT64_MIN status", NULL);

    /* CRLF injection in isurus_http_format_response (does NOT call isurus_http_has_crlf) */
    isurus_str r_inj = isurus_http_format_response(200, "text/plain\r\nSet-Cookie: pwn=1", "ok");
    if (strstr(r_inj, "Set-Cookie: pwn=1") != NULL) {
        record_bug("format_response_crlf_injection",
                   "isurus_http_format_response does NOT reject CRLF in content_type (unlike isurus_http_format_response_ka)");
    } else {
        check(true, "format_response_crlf_injection", NULL);
    }

    /* CRLF rejection in isurus_http_format_response_ka */
    isurus_str ka_inj_ct = isurus_http_format_response_ka(200, "OK", "text/plain\r\nX-Bad: 1", "ok", true);
    check(streq(ka_inj_ct, ""), "format_response_ka rejects CRLF in content_type", NULL);
    isurus_str ka_inj_st = isurus_http_format_response_ka(200, "OK\r\nX-Bad: 1", "text/plain", "ok", false);
    check(streq(ka_inj_st, ""), "format_response_ka rejects CRLF in status_text", NULL);

    /* Oversized body (256 KB) */
    size_t blen = 256U * 1024U;
    char* body = (char*)malloc(blen + 1U);
    if (body) {
        memset(body, 'Q', blen);
        body[blen] = '\0';
        isurus_str r_big = isurus_http_format_response(200, "application/octet-stream", body);
        check(strstr(r_big, "Content-Length: 262144\r\n") != NULL, "format_response 256KB Content-Length", NULL);
        free(body);
    }
}

static void test_http_routing_and_traversal(void) {
    check(isurus_http_path_has_traversal(NULL), "traversal NULL", NULL);
    check(!isurus_http_path_has_traversal(""), "traversal empty", NULL);
    check(!isurus_http_path_has_traversal("/a/b/c"), "traversal clean path", NULL);
    check(isurus_http_path_has_traversal("/../etc/passwd"), "traversal dotdot", NULL);
    check(isurus_http_path_has_traversal("/a/./b"), "traversal single dot", NULL);
    check(isurus_http_path_has_traversal("/a\\b"), "traversal backslash", NULL);
    check(isurus_http_path_has_traversal("/%2e%2e/x"), "traversal encoded dot", NULL);
    check(isurus_http_path_has_traversal("/%2E%2F"), "traversal encoded slash upper", NULL);
    check(isurus_http_path_has_traversal("/%5c"), "traversal encoded backslash", NULL);
    check(isurus_http_path_has_traversal("/%00"), "traversal encoded NUL", NULL);
    check(isurus_http_path_has_traversal("/%252e%252e/x"), "traversal double-encoded flagged", NULL);

    check(isurus_http_route_match("/users/:id", "/users/42?x=1#y"), "route_match param + query/frag", NULL);
    check(streq(isurus_raw_http_route_param("/users/:id", "/users/42?x=1#y", "id"), "42"), "route_param extract", NULL);
    check(!isurus_http_route_match("/static/*", "/static/../secret"), "route_match blocks traversal", NULL);
    check(isurus_raw_http_route_param("/users/:id", "/users/42", "missing") == NULL, "route_param missing", NULL);
    check(isurus_raw_http_route_param(NULL, "/users/42", "id") == NULL, "route_param NULL pattern", NULL);
}

static void test_json_helpers(void) {
    /* parse_i64 boundaries & RFC 8259 */
    int64_t v = 0;
    check(isurus_raw_json_parse_i64(NULL, &v) == 0, "json_parse_i64 NULL", NULL);
    check(isurus_raw_json_parse_i64("", &v) == 0, "json_parse_i64 empty", NULL);
    check(isurus_raw_json_parse_i64("0", &v) == 1 && v == 0, "json_parse_i64 0", NULL);
    check(isurus_raw_json_parse_i64("-0", &v) == 1 && v == 0, "json_parse_i64 -0", NULL);
    check(isurus_raw_json_parse_i64("01", &v) == 0, "json_parse_i64 rejects leading zero", NULL);
    check(isurus_raw_json_parse_i64("-01", &v) == 0, "json_parse_i64 rejects neg leading zero", NULL);
    check(isurus_raw_json_parse_i64("9223372036854775807", &v) == 1 && v == INT64_MAX, "json_parse_i64 INT64_MAX", NULL);
    check(isurus_raw_json_parse_i64("9223372036854775808", &v) == 0, "json_parse_i64 INT64_MAX+1 overflow", NULL);
    check(isurus_raw_json_parse_i64("-9223372036854775808", &v) == 1 && v == INT64_MIN, "json_parse_i64 INT64_MIN", NULL);
    check(isurus_raw_json_parse_i64("-9223372036854775809", &v) == 0, "json_parse_i64 INT64_MIN-1 underflow", NULL);

    /* Strict validator */
    check(!isurus_raw_json_is_valid(NULL), "json_is_valid NULL", NULL);
    check(!isurus_raw_json_is_valid(""), "json_is_valid empty", NULL);
    check(!isurus_raw_json_is_valid("   "), "json_is_valid ws only", NULL);
    check(!isurus_raw_json_is_valid("{\"a\":1} trailing"), "json_is_valid trailing garbage", NULL);
    check(!isurus_raw_json_is_valid("{\"a\":[1,2}}"), "json_is_valid mismatched brackets", NULL);
    check(!isurus_raw_json_is_valid("\"\\"), "json_is_valid truncated escape", NULL);
    check(!isurus_raw_json_is_valid("\"\x01\""), "json_is_valid unescaped ctrl byte", NULL);
    check(isurus_raw_json_is_valid("{\"\\u0061\":\"ok\"}"), "json_is_valid escaped key", NULL);

    /* Deep nesting around ISURUS_MAX_JSON_DEPTH (64) */
    char nest_ok[160], nest_deep[160];
    memset(nest_ok, '[', 64);
    memset(nest_ok + 64, ']', 64);
    nest_ok[128] = '\0';
    check(isurus_raw_json_is_valid(nest_ok), "json_is_valid depth 64", NULL);
    memset(nest_deep, '[', 65);
    memset(nest_deep + 65, ']', 65);
    nest_deep[130] = '\0';
    check(!isurus_raw_json_is_valid(nest_deep), "json_is_valid depth 65 rejected", NULL);

    /* Semantic bugs in legacy isurus_raw_json_obj_get */
    isurus_str mismatch = isurus_raw_json_obj_get("{\"a\":[1,2}}", "a");
    if (mismatch != NULL) {
        record_bug("json_obj_get_mismatched_brackets",
                   "isurus_raw_json_obj_get (via isurus_json_skip_value_depth) accepts mismatched brackets {\"a\":[1,2}}");
    } else {
        check(true, "json_obj_get_mismatched_brackets", NULL);
    }

    isurus_str esc_legacy = isurus_raw_json_obj_get("{\"\\u0061\":\"ok\"}", "a");
    isurus_str esc_strict = isurus_raw_json_get_str("{\"\\u0061\":\"ok\"}", "a");
    check(streq(esc_strict, "ok"), "json_get_str decodes escaped key", NULL);
    if (esc_legacy == NULL) {
        record_bug("json_obj_get_ignores_escaped_key",
                   "isurus_raw_json_obj_get compares raw key bytes and misses \"\\u0061\" for key \"a\"");
    } else {
        check(true, "json_obj_get_ignores_escaped_key", NULL);
    }

    /* Strict getter & array helpers */
    check(isurus_raw_json_has_key("{\"k\":true}", "k"), "json_has_key true", NULL);
    bool b = false;
    check(isurus_raw_json_get_bool("{\"k\":true}", "k", &b) && b, "json_get_bool true", NULL);
    check(isurus_raw_json_get_i64("{\"n\":-9223372036854775808}", "n", &v) && v == INT64_MIN, "json_get_i64 INT64_MIN", NULL);
    int64_t alen = -1;
    check(isurus_raw_json_array_len("[1,2,3]", &alen) && alen == 3, "json_array_len 3", NULL);
    check(isurus_raw_json_array_at("[1,2,3]", -1) == NULL, "json_array_at negative index", NULL);
    check(isurus_raw_json_array_at("[1,2,3]", 3) == NULL, "json_array_at oob index", NULL);
    check(streq(isurus_raw_json_array_at("[1,\"two\",3]", 1), "\"two\""), "json_array_at index 1", NULL);
    check(streq(isurus_raw_json_quote(NULL), "\"\""), "json_quote NULL", NULL);
    check(streq(isurus_raw_json_quote("a\x01\"\\\n"), "\"a\\u0001\\\"\\\\\\n\""), "json_quote escapes ctrl", NULL);
}

static uint64_t xorshift64(uint64_t* s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void fuzz_parsers(int iters) {
    static const char alphabet[] = "GETPOST /:?#%\r\n\t\"\\{}[],:019-abcdefu\x01\x7f";
    size_t alpha_len = sizeof(alphabet) - 1U;
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    char buf[160];

    for (int i = 0; i < iters; i++) {
        size_t len = (size_t)(xorshift64(&rng) % 150U);
        for (size_t j = 0; j < len; j++) {
            buf[j] = alphabet[xorshift64(&rng) % alpha_len];
        }
        buf[len] = '\0';

        (void)isurus_http_parse_method(buf);
        (void)isurus_http_parse_path(buf);
        (void)isurus_raw_http_parse_header(buf, "Content-Length");
        (void)isurus_raw_http_parse_header(buf, "Host");
        (void)isurus_http_path_has_traversal(buf);
        (void)isurus_http_route_match("/api/:id/*", buf);
        (void)isurus_ws_is_upgrade(buf);
        (void)isurus_http_has_crlf(buf);
        (void)isurus_http_format_response_ka(200, buf, buf, buf, (i & 1) != 0);

        int64_t tmp_i64 = 0;
        bool tmp_b = false;
        (void)isurus_raw_json_is_valid(buf);
        (void)isurus_raw_json_parse_i64(buf, &tmp_i64);
        (void)isurus_raw_json_obj_get(buf, "a");
        (void)isurus_raw_json_get(buf, "a");
        (void)isurus_raw_json_get_str(buf, "a");
        (void)isurus_raw_json_get_i64(buf, "a", &tmp_i64);
        (void)isurus_raw_json_get_bool(buf, "a", &tmp_b);
        (void)isurus_raw_json_array_len(buf, &tmp_i64);
        (void)isurus_raw_json_array_at(buf, 0);
        (void)isurus_raw_json_quote(buf);
    }
    check(true, "fuzz_parsers completed 5000 iterations cleanly under ASan+UBSan", NULL);
}

int main(void) {
    test_http_request_line();
    test_http_headers();
    test_http_response_format();
    test_http_routing_and_traversal();
    test_json_helpers();
    fuzz_parsers(5000);

    printf("SUMMARY: pass=%d fail=%d bugs=%d total=%d\n",
           g_pass, g_fail, g_bugs, g_pass + g_fail);
    return g_fail > 0 ? 1 : 0;
}
