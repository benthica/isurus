#ifndef ISURUS_HTTP_SERVER_LIVE_H
#define ISURUS_HTTP_SERVER_LIVE_H

/*
 * Isurus Wave 14 Track 4 — Live HTTP/1.1 & WebSocket Server (Zero-Dep ISO C99)
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, no -lm required, cross-OS POSIX/Darwin/Win32 guards.
 *
 * Features:
 *   - Real TCP socket listener (SO_REUSEADDR, ephemeral port 0 + getsockname)
 *   - Safe bounded HTTP/1.1 request parser (method, path, query, headers, body)
 *     with slowloris timeout & header/body length limits
 *   - HTTP/1.1 response writer (status, Content-Type, Content-Length,
 *     Connection: close or keep-alive)
 *   - RFC 6455 WebSocket upgrade handshake (Sec-WebSocket-Accept) and
 *     text frame send/recv/echo helpers via isurus_ws_full.h
 *   - Bridge helper for `.isr` built-ins:
 *     http_server_bind / http_server_port / http_server_accept /
 *     http_server_respond / http_server_close
 */

#ifndef _WIN32
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
  #if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
    #define _DARWIN_C_SOURCE
  #endif
#endif

#ifndef ISURUS_WS_FULL_H
  #include "isurus_ws_full.h"
#endif

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET isurus_hs_sock_t;
  #define ISURUS_HS_INVALID_SOCK INVALID_SOCKET
  #define ISURUS_HS_SEND_FLAGS 0
  static inline void isurus_hs_close_sock(isurus_hs_sock_t s) { closesocket(s); }
  static inline int isurus_hs_wsa_init(void) {
      static int initialized = 0;
      if (!initialized) {
          WSADATA wsa;
          if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
          initialized = 1;
      }
      return 0;
  }
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <netinet/in.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <sys/types.h>
  #include <unistd.h>
  typedef int isurus_hs_sock_t;
  #define ISURUS_HS_INVALID_SOCK (-1)
  #ifdef MSG_NOSIGNAL
    #define ISURUS_HS_SEND_FLAGS MSG_NOSIGNAL
  #else
    #define ISURUS_HS_SEND_FLAGS 0
  #endif
  static inline void isurus_hs_close_sock(isurus_hs_sock_t s) { close(s); }
  static inline int isurus_hs_wsa_init(void) { return 0; }
#endif

/* Safety & capacity limits */
#define ISURUS_HTTP_SRV_MAX_SERVERS          64
#define ISURUS_HTTP_SRV_MAX_CONNS            256
#define ISURUS_HTTP_SRV_MAX_HEADER_BYTES     16384U
#define ISURUS_HTTP_SRV_MAX_HEADERS          64
#define ISURUS_HTTP_SRV_MAX_BODY_BYTES       (1024U * 1024U)
#define ISURUS_HTTP_SRV_MAX_RESP_BODY        (4U * 1024U * 1024U)
#define ISURUS_HTTP_SRV_MAX_METHOD           16U
#define ISURUS_HTTP_SRV_MAX_PATH             2048U
#define ISURUS_HTTP_SRV_MAX_QUERY            2048U
#define ISURUS_HTTP_SRV_DEFAULT_TIMEOUT_MS   5000

typedef struct {
    char name[64];
    char value[256];
} isurus_http_hdr_t;

typedef struct {
    int conn_id;
    char method[ISURUS_HTTP_SRV_MAX_METHOD];
    char path[ISURUS_HTTP_SRV_MAX_PATH];
    char query[ISURUS_HTTP_SRV_MAX_QUERY];
    char version[16];
    isurus_http_hdr_t headers[ISURUS_HTTP_SRV_MAX_HEADERS];
    int header_count;
    char *body;
    size_t body_len;
    size_t content_length;
    int keep_alive;
    int is_ws_upgrade;
    char ws_key[64];
} isurus_http_req_t;

typedef struct {
    int in_use;
    isurus_hs_sock_t fd;
    uint16_t port;
} isurus_http_srv_slot_t;

typedef struct {
    int in_use;
    isurus_hs_sock_t fd;
    int srv_id;
    int keep_alive;
    int is_ws;
} isurus_http_conn_slot_t;

/* ---------- Table accessors (strict C99, header-only) ---------- */

static inline isurus_http_srv_slot_t *isurus_http_srv_table(void) {
    static isurus_http_srv_slot_t tbl[ISURUS_HTTP_SRV_MAX_SERVERS];
    return tbl;
}

static inline isurus_http_conn_slot_t *isurus_http_conn_table(void) {
    static isurus_http_conn_slot_t tbl[ISURUS_HTTP_SRV_MAX_CONNS];
    return tbl;
}

/* ---------- String & socket helpers ---------- */

static inline char *isurus_hs_dup_len(const char *s, size_t len) {
    char *out = (char *)malloc(len + 1U);
    if (!out) return NULL;
    if (len > 0U && s) memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static inline char *isurus_hs_dup_cstr(const char *s) {
    if (!s) s = "";
    return isurus_hs_dup_len(s, strlen(s));
}

static inline int isurus_hs_streq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static inline int isurus_hs_has_crlf(const char *s) {
    if (!s) return 0;
    for (; *s; s++) {
        if (*s == '\r' || *s == '\n') return 1;
    }
    return 0;
}

static inline void isurus_hs_set_sock_timeout(isurus_hs_sock_t fd, int timeout_ms) {
    if (timeout_ms <= 0) return;
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, (int)sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, (int)sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static inline int isurus_hs_wait_readable(isurus_hs_sock_t fd, int timeout_ms) {
    fd_set rfds;
    struct timeval tv;
    struct timeval *tvp = NULL;
    int rc;

#ifndef _WIN32
    if (fd < 0 || fd >= FD_SETSIZE) return 0;
#endif
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    if (timeout_ms >= 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        tvp = &tv;
    }
#ifdef _WIN32
    rc = select(0, &rfds, NULL, NULL, tvp);
#else
    do {
        rc = select(fd + 1, &rfds, NULL, NULL, tvp);
    } while (rc < 0 && errno == EINTR);
#endif
    return (rc > 0 && FD_ISSET(fd, &rfds)) ? 1 : 0;
}

static inline int isurus_hs_send_all(isurus_hs_sock_t fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0U;
    while (sent < len) {
        size_t remain = len - sent;
        int chunk = (remain > (size_t)1048576U) ? 1048576 : (int)remain;
#ifdef _WIN32
        int s = send(fd, (const char *)(p + sent), chunk, ISURUS_HS_SEND_FLAGS);
#else
        ssize_t s = send(fd, p + sent, (size_t)chunk, ISURUS_HS_SEND_FLAGS);
        if (s < 0 && errno == EINTR) continue;
#endif
        if (s <= 0) return -1;
        sent += (size_t)s;
    }
    return 0;
}

static inline const char *isurus_hs_status_text(int64_t status) {
    switch (status) {
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 413: return "Payload Too Large";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default:  return "OK";
    }
}

/* ---------- Request helpers ---------- */

static inline void isurus_http_req_free(isurus_http_req_t *req) {
    if (!req) return;
    free(req->body);
    req->body = NULL;
    req->body_len = 0U;
}

static inline const char *isurus_http_req_header(const isurus_http_req_t *req, const char *name) {
    int i;
    if (!req || !name) return NULL;
    for (i = 0; i < req->header_count; i++) {
        if (isurus_hs_streq_ci(req->headers[i].name, name)) {
            return req->headers[i].value;
        }
    }
    return NULL;
}

/* ---------- Server lifecycle ---------- */

static inline int64_t isurus_http_srv_bind(const char *host, int64_t port) {
    isurus_http_srv_slot_t *tbl = isurus_http_srv_table();
    struct sockaddr_in addr;
    const char *bind_ip = host;
    int slot = -1;
    int i;
    isurus_hs_sock_t fd;
    int opt = 1;
#ifdef _WIN32
    int addr_len;
#else
    socklen_t addr_len;
#endif

    if (port < 0 || port > 65535) return -1;
    if (isurus_hs_wsa_init() != 0) return -1;

    if (!bind_ip || bind_ip[0] == '\0' || strcmp(bind_ip, "localhost") == 0) {
        bind_ip = "127.0.0.1";
    }

    for (i = 0; i < ISURUS_HTTP_SRV_MAX_SERVERS; i++) {
        if (!tbl[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        return -1;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == ISURUS_HS_INVALID_SOCK) return -1;

#ifdef _WIN32
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, (int)sizeof(opt));
#else
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        isurus_hs_close_sock(fd);
        return -1;
    }
    if (listen(fd, 64) != 0) {
        isurus_hs_close_sock(fd);
        return -1;
    }

    addr_len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &addr_len) != 0) {
        isurus_hs_close_sock(fd);
        return -1;
    }

    tbl[slot].in_use = 1;
    tbl[slot].fd = fd;
    tbl[slot].port = ntohs(addr.sin_port);
    return (int64_t)slot;
}

static inline int64_t isurus_http_srv_port(int64_t srv_id) {
    isurus_http_srv_slot_t *tbl = isurus_http_srv_table();
    if (srv_id < 0 || srv_id >= ISURUS_HTTP_SRV_MAX_SERVERS) return -1;
    if (!tbl[srv_id].in_use) return -1;
    return (int64_t)tbl[srv_id].port;
}

static inline int isurus_http_srv_conn_close(int64_t conn_id) {
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    if (conn_id < 0 || conn_id >= ISURUS_HTTP_SRV_MAX_CONNS) return 0;
    if (!ctbl[conn_id].in_use) return 0;
    isurus_hs_close_sock(ctbl[conn_id].fd);
    ctbl[conn_id].fd = ISURUS_HS_INVALID_SOCK;
    ctbl[conn_id].in_use = 0;
    ctbl[conn_id].srv_id = -1;
    ctbl[conn_id].keep_alive = 0;
    ctbl[conn_id].is_ws = 0;
    return 1;
}

static inline int isurus_http_srv_close(int64_t srv_id) {
    isurus_http_srv_slot_t *tbl = isurus_http_srv_table();
    if (srv_id < 0 || srv_id >= ISURUS_HTTP_SRV_MAX_SERVERS) return 0;
    if (!tbl[srv_id].in_use) return 0;
    isurus_hs_close_sock(tbl[srv_id].fd);
    tbl[srv_id].fd = ISURUS_HS_INVALID_SOCK;
    tbl[srv_id].port = 0;
    tbl[srv_id].in_use = 0;
    return 1;
}

static inline int isurus_http_srv_accept_conn(int64_t srv_id, int64_t timeout_ms) {
    isurus_http_srv_slot_t *tbl = isurus_http_srv_table();
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    isurus_hs_sock_t cfd;
    int wait_ms;
    int slot = -1;
    int i;

    if (srv_id < 0 || srv_id >= ISURUS_HTTP_SRV_MAX_SERVERS) return -1;
    if (!tbl[srv_id].in_use) return -1;

    wait_ms = (timeout_ms < 0) ? -1 : (timeout_ms > 2147483647 ? 2147483647 : (int)timeout_ms);
    if (!isurus_hs_wait_readable(tbl[srv_id].fd, wait_ms)) {
        return -1;
    }

    cfd = accept(tbl[srv_id].fd, NULL, NULL);
    if (cfd == ISURUS_HS_INVALID_SOCK) return -1;

    for (i = 0; i < ISURUS_HTTP_SRV_MAX_CONNS; i++) {
        if (!ctbl[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        isurus_hs_close_sock(cfd);
        return -1;
    }

    isurus_hs_set_sock_timeout(cfd, ISURUS_HTTP_SRV_DEFAULT_TIMEOUT_MS);
#if defined(__APPLE__)
    {
        int on = 1;
        setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
    }
#endif

    ctbl[slot].in_use = 1;
    ctbl[slot].fd = cfd;
    ctbl[slot].srv_id = (int)srv_id;
    ctbl[slot].keep_alive = 0;
    ctbl[slot].is_ws = 0;
    return slot;
}

/* ---------- HTTP/1.1 request parsing ---------- */

static inline int isurus_http_srv_parse_headers(
    const char *hdr_buf,
    size_t hdr_len,
    isurus_http_req_t *out
) {
    size_t pos = 0U;
    size_t line_end = 0U;
    const char *sp1;
    const char *sp2;
    size_t mlen;
    size_t tlen;
    size_t vlen;
    const char *qmark;
    int is_http11;

    /* Find request line end */
    while (line_end + 1U < hdr_len && !(hdr_buf[line_end] == '\r' && hdr_buf[line_end + 1U] == '\n')) {
        line_end++;
    }
    if (line_end + 1U >= hdr_len || line_end < 14U) return -1;

    sp1 = (const char *)memchr(hdr_buf, ' ', line_end);
    if (!sp1 || sp1 == hdr_buf) return -1;
    mlen = (size_t)(sp1 - hdr_buf);
    if (mlen >= sizeof(out->method)) return -1;
    memcpy(out->method, hdr_buf, mlen);
    out->method[mlen] = '\0';
    if (isurus_wsf_has_ctl(out->method, mlen)) return -1;

    sp2 = (const char *)memchr(sp1 + 1, ' ', line_end - (size_t)(sp1 + 1 - hdr_buf));
    if (!sp2 || sp2 == sp1 + 1) return -1;
    tlen = (size_t)(sp2 - (sp1 + 1));
    if (tlen >= ISURUS_HTTP_SRV_MAX_PATH + ISURUS_HTTP_SRV_MAX_QUERY) return -1;
    if (isurus_wsf_has_ctl(sp1 + 1, tlen)) return -1;

    qmark = (const char *)memchr(sp1 + 1, '?', tlen);
    if (qmark) {
        size_t plen = (size_t)(qmark - (sp1 + 1));
        size_t qlen = tlen - plen - 1U;
        if (plen >= sizeof(out->path) || qlen >= sizeof(out->query)) return -1;
        memcpy(out->path, sp1 + 1, plen);
        out->path[plen] = '\0';
        if (qlen > 0U) memcpy(out->query, qmark + 1, qlen);
        out->query[qlen] = '\0';
    } else {
        if (tlen >= sizeof(out->path)) return -1;
        memcpy(out->path, sp1 + 1, tlen);
        out->path[tlen] = '\0';
        out->query[0] = '\0';
    }

    vlen = line_end - (size_t)(sp2 + 1 - hdr_buf);
    if (vlen < 8U || vlen >= sizeof(out->version)) return -1;
    if (memcmp(sp2 + 1, "HTTP/", 5U) != 0) return -1;
    memcpy(out->version, sp2 + 1, vlen);
    out->version[vlen] = '\0';
    is_http11 = (strcmp(out->version, "HTTP/1.1") == 0);
    out->keep_alive = is_http11 ? 1 : 0;

    /* Parse header lines */
    pos = line_end + 2U;
    out->header_count = 0;
    out->content_length = 0U;
    while (pos < hdr_len) {
        size_t hend = pos;
        const char *colon;
        size_t nlen;
        size_t vs;
        size_t ve;
        size_t hval_len;

        if (pos + 1U < hdr_len && hdr_buf[pos] == '\r' && hdr_buf[pos + 1U] == '\n') {
            break;
        }
        while (hend + 1U < hdr_len && !(hdr_buf[hend] == '\r' && hdr_buf[hend + 1U] == '\n')) {
            hend++;
        }
        if (hend + 1U >= hdr_len) return -1;

        colon = (const char *)memchr(hdr_buf + pos, ':', hend - pos);
        if (!colon || colon == hdr_buf + pos) return -1;
        nlen = (size_t)(colon - (hdr_buf + pos));
        vs = (size_t)(colon - hdr_buf) + 1U;
        while (vs < hend && (hdr_buf[vs] == ' ' || hdr_buf[vs] == '\t')) vs++;
        ve = hend;
        while (ve > vs && (hdr_buf[ve - 1U] == ' ' || hdr_buf[ve - 1U] == '\t')) ve--;
        hval_len = ve - vs;

        if (isurus_wsf_has_ctl(hdr_buf + pos, nlen) || isurus_wsf_has_ctl(hdr_buf + vs, hval_len)) {
            return -1;
        }

        if (out->header_count < ISURUS_HTTP_SRV_MAX_HEADERS) {
            isurus_http_hdr_t *h = &out->headers[out->header_count];
            size_t cn = (nlen < sizeof(h->name) - 1U) ? nlen : (sizeof(h->name) - 1U);
            size_t cv = (hval_len < sizeof(h->value) - 1U) ? hval_len : (sizeof(h->value) - 1U);
            memcpy(h->name, hdr_buf + pos, cn);
            h->name[cn] = '\0';
            if (cv > 0U) memcpy(h->value, hdr_buf + vs, cv);
            h->value[cv] = '\0';
            out->header_count++;

            if (isurus_hs_streq_ci(h->name, "Content-Length")) {
                char *endp = NULL;
                unsigned long val = strtoul(h->value, &endp, 10);
                if (!endp || *endp != '\0' || val > ISURUS_HTTP_SRV_MAX_BODY_BYTES) {
                    return -1;
                }
                out->content_length = (size_t)val;
            } else if (isurus_hs_streq_ci(h->name, "Connection")) {
                if (isurus_wsf_contains_ci_token(h->value, strlen(h->value), "close")) {
                    out->keep_alive = 0;
                } else if (isurus_wsf_contains_ci_token(h->value, strlen(h->value), "keep-alive")) {
                    out->keep_alive = 1;
                }
            }
        }

        pos = hend + 2U;
    }

    /* Check RFC 6455 WebSocket upgrade request */
    out->is_ws_upgrade = 0;
    out->ws_key[0] = '\0';
    if (isurus_wsf_parse_client_handshake(hdr_buf, hdr_len, out->ws_key) == ISURUS_WSF_OK) {
        out->is_ws_upgrade = 1;
    }
    return 0;
}

static inline int isurus_http_srv_read_req(int64_t conn_id, isurus_http_req_t *out, int timeout_ms) {
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    isurus_hs_sock_t fd;
    char *raw = NULL;
    size_t got = 0U;
    size_t cap = 4096U;
    const char *sep = NULL;
    size_t hdr_total;
    size_t body_have;
    int eff_timeout = (timeout_ms > 0) ? timeout_ms : ISURUS_HTTP_SRV_DEFAULT_TIMEOUT_MS;

    if (!out || conn_id < 0 || conn_id >= ISURUS_HTTP_SRV_MAX_CONNS) return -1;
    if (!ctbl[conn_id].in_use) return -1;
    memset(out, 0, sizeof(*out));
    out->conn_id = (int)conn_id;
    fd = ctbl[conn_id].fd;

    raw = (char *)malloc(cap);
    if (!raw) return -1;

    while (!sep) {
        size_t avail;
        if (got + 1U >= cap) {
            size_t new_cap = cap * 2U;
            char *next;
            if (new_cap > ISURUS_HTTP_SRV_MAX_HEADER_BYTES + 1U) {
                new_cap = ISURUS_HTTP_SRV_MAX_HEADER_BYTES + 1U;
            }
            if (new_cap <= cap) {
                free(raw);
                return -1; /* headers exceed limit */
            }
            next = (char *)realloc(raw, new_cap);
            if (!next) {
                free(raw);
                return -1;
            }
            raw = next;
            cap = new_cap;
        }
        if (!isurus_hs_wait_readable(fd, eff_timeout)) {
            free(raw);
            return -1;
        }
        avail = cap - 1U - got;
        {
#ifdef _WIN32
            int r = recv(fd, raw + got, (int)avail, 0);
#else
            ssize_t r = recv(fd, raw + got, avail, 0);
            if (r < 0 && errno == EINTR) continue;
#endif
            if (r <= 0) {
                free(raw);
                return -1;
            }
            got += (size_t)r;
            raw[got] = '\0';
        }
        sep = strstr(raw, "\r\n\r\n");
    }

    hdr_total = (size_t)(sep - raw) + 4U;
    if (hdr_total > ISURUS_HTTP_SRV_MAX_HEADER_BYTES) {
        free(raw);
        return -1;
    }

    if (isurus_http_srv_parse_headers(raw, hdr_total, out) != 0) {
        free(raw);
        return -1;
    }

    body_have = got - hdr_total;
    if (out->content_length > 0U) {
        size_t need = out->content_length;
        size_t copied = (body_have < need) ? body_have : need;
        out->body = (char *)malloc(need + 1U);
        if (!out->body) {
            free(raw);
            return -1;
        }
        if (copied > 0U) memcpy(out->body, raw + hdr_total, copied);
        while (copied < need) {
            size_t rem = need - copied;
            if (!isurus_hs_wait_readable(fd, eff_timeout)) {
                isurus_http_req_free(out);
                free(raw);
                return -1;
            }
#ifdef _WIN32
            int r = recv(fd, out->body + copied, (int)(rem > 65536U ? 65536U : rem), 0);
#else
            ssize_t r = recv(fd, out->body + copied, rem > 65536U ? 65536U : rem, 0);
            if (r < 0 && errno == EINTR) continue;
#endif
            if (r <= 0) {
                isurus_http_req_free(out);
                free(raw);
                return -1;
            }
            copied += (size_t)r;
        }
        out->body[need] = '\0';
        out->body_len = need;
    } else {
        out->body = isurus_hs_dup_len("", 0U);
        out->body_len = 0U;
    }

    ctbl[conn_id].keep_alive = out->keep_alive;
    free(raw);
    return 0;
}

/* ---------- HTTP/1.1 response writer ---------- */

static inline int isurus_http_srv_respond_ex(
    int64_t conn_id,
    int64_t status,
    const char *content_type,
    const char *body,
    size_t body_len,
    int keep_alive
) {
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    char hdr[512];
    int hlen;
    const char *ct = (content_type && content_type[0] != '\0') ? content_type : "text/plain; charset=utf-8";
    const char *conn_val = keep_alive ? "keep-alive" : "close";
    int ok = 0;

    if (conn_id < 0 || conn_id >= ISURUS_HTTP_SRV_MAX_CONNS) return 0;
    if (!ctbl[conn_id].in_use) return 0;
    if (status < 100 || status > 599) status = 500;
    if (body_len > ISURUS_HTTP_SRV_MAX_RESP_BODY) return 0;
    if (isurus_hs_has_crlf(ct)) return 0;

    hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 %lld %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %lu\r\n"
        "Connection: %s\r\n\r\n",
        (long long)status,
        isurus_hs_status_text(status),
        ct,
        (unsigned long)body_len,
        conn_val
    );
    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
        if (isurus_hs_send_all(ctbl[conn_id].fd, hdr, (size_t)hlen) == 0) {
            if (body_len == 0U || (body && isurus_hs_send_all(ctbl[conn_id].fd, body, body_len) == 0)) {
                ok = 1;
            }
        }
    }

    if (!keep_alive || !ok) {
        isurus_http_srv_conn_close(conn_id);
    }
    return ok;
}

static inline int isurus_http_srv_respond(
    int64_t conn_id,
    int64_t status,
    const char *content_type,
    const char *body
) {
    const char *b = body ? body : "";
    return isurus_http_srv_respond_ex(conn_id, status, content_type, b, strlen(b), 0);
}

/* ---------- WebSocket RFC 6455 server helpers ---------- */

static inline int isurus_http_srv_ws_accept(int64_t conn_id, const char *client_key) {
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    char resp[256];
    size_t resp_len = 0U;

    if (conn_id < 0 || conn_id >= ISURUS_HTTP_SRV_MAX_CONNS || !client_key) return 0;
    if (!ctbl[conn_id].in_use) return 0;

    if (isurus_wsf_build_server_handshake(client_key, resp, sizeof(resp), &resp_len) != ISURUS_WSF_OK) {
        return 0;
    }
    if (isurus_hs_send_all(ctbl[conn_id].fd, resp, resp_len) != 0) {
        isurus_http_srv_conn_close(conn_id);
        return 0;
    }
    ctbl[conn_id].is_ws = 1;
    ctbl[conn_id].keep_alive = 1;
    return 1;
}

static inline int isurus_http_srv_ws_send_text(int64_t conn_id, const char *text, size_t len) {
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    uint8_t *frame;
    size_t cap;
    size_t flen = 0U;
    int rc;

    if (conn_id < 0 || conn_id >= ISURUS_HTTP_SRV_MAX_CONNS) return 0;
    if (!ctbl[conn_id].in_use) return 0;
    if (!text && len > 0U) return 0;
    if (len > ISURUS_HTTP_SRV_MAX_BODY_BYTES) return 0;

    cap = len + 16U;
    frame = (uint8_t *)malloc(cap);
    if (!frame) return 0;

    rc = isurus_wsf_encode_frame(
        ISURUS_WSF_OP_TEXT,
        true,
        false,
        NULL,
        (const uint8_t *)text,
        len,
        frame,
        cap,
        &flen
    );
    if (rc != ISURUS_WSF_OK) {
        free(frame);
        return 0;
    }

    rc = isurus_hs_send_all(ctbl[conn_id].fd, frame, flen);
    free(frame);
    return (rc == 0) ? 1 : 0;
}

static inline int isurus_http_srv_ws_recv_text(
    int64_t conn_id,
    char *out,
    size_t out_cap,
    size_t *out_len,
    int timeout_ms
) {
    isurus_http_conn_slot_t *ctbl = isurus_http_conn_table();
    uint8_t buf[4096];
    size_t got = 0U;
    int eff_timeout = (timeout_ms > 0) ? timeout_ms : ISURUS_HTTP_SRV_DEFAULT_TIMEOUT_MS;

    if (!out || out_cap == 0U || conn_id < 0 || conn_id >= ISURUS_HTTP_SRV_MAX_CONNS) return -1;
    if (!ctbl[conn_id].in_use) return -1;

    for (;;) {
        isurus_wsf_frame_header hdr;
        int prc;

        if (!isurus_hs_wait_readable(ctbl[conn_id].fd, eff_timeout)) {
            return -1;
        }
        if (got >= sizeof(buf)) return -1;
        {
#ifdef _WIN32
            int r = recv(ctbl[conn_id].fd, (char *)(buf + got), (int)(sizeof(buf) - got), 0);
#else
            ssize_t r = recv(ctbl[conn_id].fd, buf + got, sizeof(buf) - got, 0);
            if (r < 0 && errno == EINTR) continue;
#endif
            if (r <= 0) return -1;
            got += (size_t)r;
        }

        prc = isurus_wsf_parse_frame_header(buf, got, ISURUS_WSF_ROLE_SERVER, sizeof(buf), &hdr);
        if (prc == ISURUS_WSF_ERR_INCOMPLETE) {
            continue;
        }
        if (prc != ISURUS_WSF_OK) {
            return -1;
        }

        {
            uint8_t *payload = buf + hdr.header_len;
            size_t plen = (size_t)hdr.payload_len;
            if (hdr.masked) {
                isurus_wsf_apply_mask(payload, plen, hdr.mask);
            }
            if (hdr.opcode == ISURUS_WSF_OP_PING) {
                uint8_t pong[140];
                size_t pong_len = 0U;
                if (isurus_wsf_encode_frame(ISURUS_WSF_OP_PONG, true, false, NULL, payload, plen, pong, sizeof(pong), &pong_len) == ISURUS_WSF_OK) {
                    (void)isurus_hs_send_all(ctbl[conn_id].fd, pong, pong_len);
                }
                if (got > hdr.frame_len) {
                    memmove(buf, buf + hdr.frame_len, got - hdr.frame_len);
                }
                got -= hdr.frame_len;
                continue;
            }
            if (hdr.opcode == ISURUS_WSF_OP_CLOSE) {
                uint8_t close_f[140];
                size_t close_len = 0U;
                if (isurus_wsf_encode_close(false, NULL, ISURUS_WSF_CLOSE_NORMAL, "", close_f, sizeof(close_f), &close_len) == ISURUS_WSF_OK) {
                    (void)isurus_hs_send_all(ctbl[conn_id].fd, close_f, close_len);
                }
                if (out_len) *out_len = 0U;
                out[0] = '\0';
                return 0;
            }
            if (hdr.opcode == ISURUS_WSF_OP_TEXT) {
                if (plen >= out_cap) return -1;
                if (!isurus_wsf_is_valid_utf8(payload, plen)) return -1;
                if (plen > 0U) memcpy(out, payload, plen);
                out[plen] = '\0';
                if (out_len) *out_len = plen;
                return 1;
            }
            return -1;
        }
    }
}

static inline int isurus_http_srv_ws_echo_once(int64_t conn_id, int timeout_ms) {
    char msg[2048];
    size_t len = 0U;
    int rc = isurus_http_srv_ws_recv_text(conn_id, msg, sizeof(msg), &len, timeout_ms);
    if (rc <= 0) return rc;
    return isurus_http_srv_ws_send_text(conn_id, msg, len);
}

/* ---------- `.isr` built-in bridge helper ---------- */

/*
 * Accepts a connection on srv_id with timeout_ms, parses the HTTP/1.1 request,
 * and returns a malloc'd string formatted as "conn_id|METHOD|PATH|BODY".
 * Returns a malloc'd empty string "" on timeout or error.
 */
static inline char *isurus_http_srv_accept_str(int64_t srv_id, int64_t timeout_ms) {
    int conn_id;
    isurus_http_req_t req;
    char prefix[32];
    size_t total;
    char *out;

    conn_id = isurus_http_srv_accept_conn(srv_id, timeout_ms);
    if (conn_id < 0) {
        return isurus_hs_dup_cstr("");
    }
    if (isurus_http_srv_read_req((int64_t)conn_id, &req, ISURUS_HTTP_SRV_DEFAULT_TIMEOUT_MS) != 0) {
        isurus_http_srv_conn_close((int64_t)conn_id);
        return isurus_hs_dup_cstr("");
    }

    snprintf(prefix, sizeof(prefix), "%d", conn_id);
    total = strlen(prefix) + 1U + strlen(req.method) + 1U + strlen(req.path) + 1U + req.body_len;
    out = (char *)malloc(total + 1U);
    if (!out) {
        isurus_http_req_free(&req);
        isurus_http_srv_conn_close((int64_t)conn_id);
        return isurus_hs_dup_cstr("");
    }

    {
        size_t p = 0U;
        size_t n;

        n = strlen(prefix);
        memcpy(out + p, prefix, n); p += n;
        out[p++] = '|';
        n = strlen(req.method);
        memcpy(out + p, req.method, n); p += n;
        out[p++] = '|';
        n = strlen(req.path);
        memcpy(out + p, req.path, n); p += n;
        out[p++] = '|';
        if (req.body_len > 0U && req.body) {
            memcpy(out + p, req.body, req.body_len); p += req.body_len;
        }
        out[p] = '\0';
    }

    isurus_http_req_free(&req);
    return out;
}

#endif /* ISURUS_HTTP_SERVER_LIVE_H */
