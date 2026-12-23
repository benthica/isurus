#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "isurus_rt.h"

int main(void) {
    assert(ISURUS_HTTP_MAX_HEADERS == 128);

    /* 1. CL + TE -> conflict (1) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 42\r\n"
        "Transfer-Encoding: chunked\r\n\r\n") == 1);

    /* 2. TE + CL -> conflict (1) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 42\r\n\r\n") == 1);

    /* 3. Duplicate conflicting CL -> conflict (1) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 10\r\n"
        "Content-Length: 20\r\n\r\n") == 1);

    /* 4. Identical duplicate CL -> OK (0) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 10\r\n"
        "Content-Length:  10 \t\r\n\r\n") == 0);

    /* 5. Case-insensitive cOnTeNt-LeNgTh + tRaNsFeR-eNcOdInG -> conflict (1) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "cOnTeNt-LeNgTh: 5\r\n"
        "tRaNsFeR-eNcOdInG: chunked\r\n\r\n") == 1);

    /* 5b. Case-insensitive duplicate conflicting cOnTeNt-LeNgTh -> conflict (1) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "cOnTeNt-LeNgTh: 5\r\n"
        "CONTENT-LENGTH: 6\r\n\r\n") == 1);

    /* 6. Normal single CL -> OK (0) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 12\r\n\r\nhello world!") == 0);

    /* 7. Normal single TE -> OK (0) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n") == 0);

    /* 8. Header-after-body (\r\n\r\n) ignored -> OK (0) */
    assert(isurus_http_has_cl_te_conflict(
        "POST / HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 60\r\n\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 999\r\n\r\n") == 0);

    /* 8b. Empty header block followed by fake headers in body -> OK (0) */
    assert(isurus_http_has_cl_te_conflict(
        "GET / HTTP/1.1\r\n\r\n"
        "Content-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n\r\n") == 0);

    /* 9. NULL / empty / no CRLF -> OK (0) */
    assert(isurus_http_has_cl_te_conflict(NULL) == 0);
    assert(isurus_http_has_cl_te_conflict("") == 0);
    assert(isurus_http_has_cl_te_conflict("GET / HTTP/1.1") == 0);

    /* 10. Max-header-count guard: CL at header #1, 128 dummy headers, TE after limit -> OK (0) */
    {
        char buf[8192];
        int off = snprintf(buf, sizeof(buf), "POST / HTTP/1.1\r\nContent-Length: 5\r\n");
        for (int i = 0; i < ISURUS_HTTP_MAX_HEADERS; i++) {
            off += snprintf(buf + off, sizeof(buf) - (size_t)off, "X-Pad-%d: v\r\n", i);
        }
        off += snprintf(buf + off, sizeof(buf) - (size_t)off, "Transfer-Encoding: chunked\r\n\r\n");
        assert(off < (int)sizeof(buf));
        assert(isurus_http_has_cl_te_conflict(buf) == 0);
    }

    printf("ALL s07 http_cl_te tests PASSED\n");
    return 0;
}
