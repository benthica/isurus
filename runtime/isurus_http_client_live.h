#ifndef ISURUS_HTTP_CLIENT_LIVE_H
#define ISURUS_HTTP_CLIENT_LIVE_H

/*
 * Isurus Wave 11 #103 — Live TCP HTTP/1.1 Client (Zero-Dep ISO C99)
 * Supports GET/POST/PUT/DELETE, custom headers, Content-Length & chunked
 * transfer-encoding decoding, timeout, and opt-in SSRF private-IP guard.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET isurus_hc_sock_t;
  #define ISURUS_HC_INVALID_SOCK INVALID_SOCKET
  static inline void isurus_hc_close_sock(isurus_hc_sock_t s) { closesocket(s); }
#else
  #include <unistd.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  typedef int isurus_hc_sock_t;
  #define ISURUS_HC_INVALID_SOCK (-1)
  static inline void isurus_hc_close_sock(isurus_hc_sock_t s) { close(s); }
#endif

typedef struct {
    int status_code;
    char content_type[128];
    char body[4096];
    size_t body_len;
    int was_chunked;
} isurus_http_resp_t;

static inline int isurus_http_is_private_ipv4(const char *host) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!host || sscanf(host, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    if (a == 127 || a == 10 || a == 0) return 1;
    if (a == 169 && b == 254) return 1;
    if (a == 192 && b == 168) return 1;
    if (a == 172 && b >= 16 && b <= 31) return 1;
    return 0;
}

static inline int isurus_http_decode_chunked(const char *src, size_t slen, char *dst, size_t dcap, size_t *out_len) {
    size_t pos = 0, w = 0;
    while (pos < slen) {
        const char *eol = (const char *)memchr(src + pos, '\n', slen - pos);
        if (!eol) return -1;
        size_t line_len = (size_t)(eol - (src + pos));
        char hexbuf[32];
        size_t hcpy = line_len < sizeof(hexbuf) - 1 ? line_len : sizeof(hexbuf) - 1;
        memcpy(hexbuf, src + pos, hcpy);
        hexbuf[hcpy] = '\0';
        unsigned long chunk_sz = strtoul(hexbuf, NULL, 16);
        pos += line_len + 1;
        if (chunk_sz == 0) {
            dst[w] = '\0';
            *out_len = w;
            return 0;
        }
        if (pos + chunk_sz > slen || w + chunk_sz >= dcap) return -1;
        memcpy(dst + w, src + pos, chunk_sz);
        w += chunk_sz;
        pos += chunk_sz;
        if (pos + 2 <= slen && src[pos] == '\r' && src[pos + 1] == '\n') pos += 2;
        else if (pos + 1 <= slen && src[pos] == '\n') pos += 1;
    }
    return -1;
}

static inline int isurus_http_request(const char *host, uint16_t port,
                                      const char *method, const char *path,
                                      const char *extra_headers, const char *body,
                                      int block_private_ips, int timeout_ms,
                                      isurus_http_resp_t *out) {
    if (!host || !method || !path || !out) return -1;
    memset(out, 0, sizeof(*out));
    if (block_private_ips && isurus_http_is_private_ipv4(host)) return -2;

    /* Reject CRLF header injection in method/path */
    if (strchr(method, '\r') || strchr(method, '\n') || strchr(path, '\r') || strchr(path, '\n')) return -3;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return -1;

    isurus_hc_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == ISURUS_HC_INVALID_SOCK) return -1;
#ifndef _WIN32
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
#else
    (void)timeout_ms;
#endif
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        isurus_hc_close_sock(fd);
        return -1;
    }

    size_t blen = body ? strlen(body) : 0;
    char req[4096];
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\nContent-Length: %u\r\n%s\r\n%s",
                     method, path, host, (unsigned)port, (unsigned)blen,
                     extra_headers ? extra_headers : "",
                     body ? body : "");
    if (n <= 0 || (size_t)n >= sizeof(req)) {
        isurus_hc_close_sock(fd);
        return -1;
    }

    size_t sent = 0;
    while (sent < (size_t)n) {
        int s = (int)send(fd, req + sent, (int)((size_t)n - sent), 0);
        if (s <= 0) { isurus_hc_close_sock(fd); return -1; }
        sent += (size_t)s;
    }

    char raw[8192];
    size_t got = 0;
    while (got + 1 < sizeof(raw)) {
        int r = (int)recv(fd, raw + got, (int)(sizeof(raw) - 1 - got), 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    raw[got] = '\0';
    isurus_hc_close_sock(fd);

    const char *sep = strstr(raw, "\r\n\r\n");
    if (!sep) return -1;
    if (sscanf(raw, "HTTP/%*d.%*d %d", &out->status_code) != 1) return -1;

    const char *ct = strstr(raw, "Content-Type:");
    if (ct && ct < sep) {
        ct += 13;
        while (*ct == ' ') ct++;
        const char *ceol = strstr(ct, "\r\n");
        if (ceol && ceol <= sep) {
            size_t clen = (size_t)(ceol - ct);
            if (clen >= sizeof(out->content_type)) clen = sizeof(out->content_type) - 1;
            memcpy(out->content_type, ct, clen);
            out->content_type[clen] = '\0';
        }
    }

    const char *raw_body = sep + 4;
    size_t raw_blen = got - (size_t)(raw_body - raw);
    const char *te = strstr(raw, "Transfer-Encoding: chunked");
    if (te && te < sep) {
        out->was_chunked = 1;
        return isurus_http_decode_chunked(raw_body, raw_blen, out->body, sizeof(out->body), &out->body_len);
    }

    if (raw_blen >= sizeof(out->body)) raw_blen = sizeof(out->body) - 1;
    memcpy(out->body, raw_body, raw_blen);
    out->body[raw_blen] = '\0';
    out->body_len = raw_blen;
    return 0;
}

#endif /* ISURUS_HTTP_CLIENT_LIVE_H */
