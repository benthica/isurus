#ifndef ISURUS_HTTPS_CLIENT_H
#define ISURUS_HTTPS_CLIENT_H

/*
 * isurus_https_client.h - Persistent Keep-Alive HTTP/1.1 & TLS 1.3 HTTPS Client
 *
 * Strict ISO C99, header-only (all static inline), zero -lm, cross-OS
 * POSIX/Win32 guards. Backed by runtime/isurus_conn_pool.h.
 *
 * Dual-mode:
 *   - Default (zero-dep): cleartext HTTP/1.1 keep-alive over pooled TCP.
 *     Attempting is_tls=1 returns ISURUS_HTTPS_ERR_TLS_DISABLED.
 *   - OpenSSL mode (-DISURUS_TLS_OPENSSL, linked with -lssl -lcrypto):
 *     Real TLS 1.3 client transport with SNI, ALPN ("http/1.1"), strict
 *     certificate & hostname verification by default, and optional custom
 *     CA bundle path for self-signed/private PKI testing.
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET isurus_https_sock_t;
#define ISURUS_HTTPS_INVALID_SOCK INVALID_SOCKET
static inline void isurus_https_close_sock(isurus_https_sock_t s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
typedef int isurus_https_sock_t;
#define ISURUS_HTTPS_INVALID_SOCK (-1)
static inline void isurus_https_close_sock(isurus_https_sock_t s) { close(s); }
#endif

#include "isurus_conn_pool.h"

#ifdef ISURUS_TLS_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants & Error Codes
 * ============================================================================ */

#define ISURUS_HTTPS_MAX_HOST     256u
#define ISURUS_HTTPS_MAX_PATH     1024u
#define ISURUS_HTTPS_MAX_CT       128u
#define ISURUS_HTTPS_MAX_BODY     65536u
#define ISURUS_HTTPS_MAX_HDR_BUF  8192u

enum {
    ISURUS_HTTPS_OK               =  0,
    ISURUS_HTTPS_ERR_BAD_ARG      = -1,
    ISURUS_HTTPS_ERR_URL          = -2,
    ISURUS_HTTPS_ERR_SSRF         = -3,
    ISURUS_HTTPS_ERR_CRLF         = -4,
    ISURUS_HTTPS_ERR_CONNECT      = -5,
    ISURUS_HTTPS_ERR_TLS_DISABLED = -6,
    ISURUS_HTTPS_ERR_TLS          = -7,
    ISURUS_HTTPS_ERR_POOL         = -8,
    ISURUS_HTTPS_ERR_IO           = -9,
    ISURUS_HTTPS_ERR_PROTOCOL     = -10,
    ISURUS_HTTPS_ERR_TOO_LARGE    = -11,
    ISURUS_HTTPS_ERR_OOM          = -12
};

static inline const char *isurus_https_strerror(int rc) {
    switch (rc) {
    case ISURUS_HTTPS_OK:               return "ok";
    case ISURUS_HTTPS_ERR_BAD_ARG:      return "invalid argument";
    case ISURUS_HTTPS_ERR_URL:          return "invalid URL";
    case ISURUS_HTTPS_ERR_SSRF:         return "blocked private/loopback IP (SSRF guard)";
    case ISURUS_HTTPS_ERR_CRLF:         return "rejected CRLF header injection";
    case ISURUS_HTTPS_ERR_CONNECT:      return "TCP connect failed";
    case ISURUS_HTTPS_ERR_TLS_DISABLED: return "TLS requested but built without ISURUS_TLS_OPENSSL";
    case ISURUS_HTTPS_ERR_TLS:          return "TLS handshake/verification failed";
    case ISURUS_HTTPS_ERR_POOL:         return "connection pool error/timeout";
    case ISURUS_HTTPS_ERR_IO:           return "socket/TLS I/O error";
    case ISURUS_HTTPS_ERR_PROTOCOL:     return "HTTP protocol parse error";
    case ISURUS_HTTPS_ERR_TOO_LARGE:    return "response exceeded buffer limit";
    case ISURUS_HTTPS_ERR_OOM:          return "out of memory";
    default:                            return "unknown https client error";
    }
}

static inline int isurus_https_is_openssl(void) {
#ifdef ISURUS_TLS_OPENSSL
    return 1;
#else
    return 0;
#endif
}

/* ============================================================================
 * Public Structs
 * ============================================================================ */

typedef struct {
    int is_tls;
    char host[ISURUS_HTTPS_MAX_HOST];
    uint16_t port;
    char path[ISURUS_HTTPS_MAX_PATH];
} isurus_https_url_t;

typedef struct {
    const char *name;
    const char *value;
} isurus_https_header_t;

typedef struct {
    int status_code;
    char content_type[ISURUS_HTTPS_MAX_CT];
    char body[ISURUS_HTTPS_MAX_BODY];
    size_t body_len;
    int was_chunked;
    int keep_alive;
    int tls_version;
    char alpn[32];
} isurus_https_resp_t;

typedef struct {
    size_t max_conns;
    size_t min_idle;
    uint64_t idle_timeout_ms;
    uint64_t acquire_timeout_ms;
    uint64_t max_lifetime_ms;
    int io_timeout_ms;
    int allow_loopback;       /* Default 0 (blocked by SSRF guard). */
    int block_private_ips;    /* Default 1 when initialized via defaults. */
    int disable_verify_peer;  /* Default 0 (strict cert + hostname verify). */
    const char *ca_bundle_path;   /* Optional custom CA PEM for TLS testing. */
    const char *verify_hostname;  /* Optional SNI/cert hostname override. */
} isurus_https_config_t;

typedef struct {
    isurus_https_sock_t fd;
#ifdef ISURUS_TLS_OPENSSL
    SSL *ssl;
#endif
    int is_tls;
    int tls_version;
    char alpn[32];
} isurus_https_conn_t;

typedef struct {
    char host[ISURUS_HTTPS_MAX_HOST];
    char verify_host[ISURUS_HTTPS_MAX_HOST];
    uint16_t port;
    int is_tls;
    isurus_https_config_t cfg;
    isurus_conn_pool_t pool;
#ifdef ISURUS_TLS_OPENSSL
    SSL_CTX *ssl_ctx;
#endif
    int initialized;
} isurus_https_client_t;

static inline isurus_https_config_t isurus_https_default_config(void) {
    isurus_https_config_t c;
    memset(&c, 0, sizeof(c));
    c.max_conns = 16u;
    c.min_idle = 0u;
    c.idle_timeout_ms = 60000ULL;
    c.acquire_timeout_ms = 5000ULL;
    c.max_lifetime_ms = 300000ULL;
    c.io_timeout_ms = 5000;
    c.allow_loopback = 0;
    c.block_private_ips = 1;
    c.disable_verify_peer = 0;
    c.ca_bundle_path = NULL;
    c.verify_hostname = NULL;
    return c;
}

/* ============================================================================
 * String, CRLF & SSRF Guards
 * ============================================================================ */

static inline int isurus_https_has_crlf(const char *s) {
    if (!s) return 0;
    for (; *s != '\0'; s++) {
        if (*s == '\r' || *s == '\n') return 1;
    }
    return 0;
}

static inline int isurus_https_str_ieq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (tolower(ca) != tolower(cb)) return 0;
        if (ca == '\0') return 1;
    }
    return 1;
}

static inline const char *isurus_https_str_ifind_hdr(
    const char *hdrs,
    size_t hdrs_len,
    const char *name
) {
    size_t nlen = strlen(name);
    size_t i = 0;
    while (i < hdrs_len) {
        size_t line_start = i;
        while (i < hdrs_len && hdrs[i] != '\n') i++;
        size_t line_end = i;
        if (line_end > line_start && hdrs[line_end - 1] == '\r') line_end--;
        if (i < hdrs_len) i++; /* skip '\n' */

        if (line_end - line_start > nlen &&
            isurus_https_str_ieq_n(hdrs + line_start, name, nlen) &&
            hdrs[line_start + nlen] == ':') {
            const char *v = hdrs + line_start + nlen + 1;
            const char *vend = hdrs + line_end;
            while (v < vend && (*v == ' ' || *v == '\t')) v++;
            return v;
        }
    }
    return NULL;
}

static inline int isurus_https_is_ip_literal(const char *host) {
    unsigned char buf[16];
    if (!host || host[0] == '\0') return 0;
    if (inet_pton(AF_INET, host, buf) == 1) return 1;
    if (inet_pton(AF_INET6, host, buf) == 1) return 1;
    return 0;
}

static inline int isurus_https_is_private_ipv4_bytes(const unsigned char b[4], int allow_loopback) {
    if (b[0] == 127u) return allow_loopback ? 0 : 1;
    if (b[0] == 0u || b[0] == 10u) return 1;
    if (b[0] == 169u && b[1] == 254u) return 1;
    if (b[0] == 192u && b[1] == 168u) return 1;
    if (b[0] == 172u && b[1] >= 16u && b[1] <= 31u) return 1;
    return 0;
}

/* Returns 1 if host is a blocked private/loopback target, 0 if allowed. */
static inline int isurus_https_is_blocked_host(const char *host, int allow_loopback) {
    unsigned char b4[4];
    unsigned char b6[16];
    if (!host || host[0] == '\0') return 1;

    if (strlen(host) == 9u && isurus_https_str_ieq_n(host, "localhost", 9u)) {
        return allow_loopback ? 0 : 1;
    }
    if (inet_pton(AF_INET, host, b4) == 1) {
        return isurus_https_is_private_ipv4_bytes(b4, allow_loopback);
    }
    if (inet_pton(AF_INET6, host, b6) == 1) {
        int all_zero = 1;
        for (int i = 0; i < 15; i++) {
            if (b6[i] != 0u) { all_zero = 0; break; }
        }
        /* :: (unspecified) */
        if (all_zero && b6[15] == 0u) return 1;
        /* ::1 (loopback) */
        if (all_zero && b6[15] == 1u) return allow_loopback ? 0 : 1;
        /* fe80::/10 (link-local) */
        if (b6[0] == 0xFEu && (b6[1] & 0xC0u) == 0x80u) return 1;
        /* fc00::/7 (unique local address) */
        if ((b6[0] & 0xFEu) == 0xFCu) return 1;
        /* ::ffff:0:0/96 (IPv4-mapped IPv6) */
        {
            int v4mapped = 1;
            for (int i = 0; i < 10; i++) {
                if (b6[i] != 0u) { v4mapped = 0; break; }
            }
            if (v4mapped && b6[10] == 0xFFu && b6[11] == 0xFFu) {
                return isurus_https_is_private_ipv4_bytes(b6 + 12, allow_loopback);
            }
        }
    }
    return 0;
}

/* ============================================================================
 * URL Parser
 * ============================================================================ */

static inline int isurus_https_parse_url(const char *url, isurus_https_url_t *out) {
    const char *p;
    const char *host_start;
    const char *host_end;
    const char *path_start;
    size_t hlen;
    size_t plen;

    if (!url || !out) return ISURUS_HTTPS_ERR_BAD_ARG;
    if (isurus_https_has_crlf(url)) return ISURUS_HTTPS_ERR_CRLF;
    memset(out, 0, sizeof(*out));

    if (strncmp(url, "https://", 8) == 0) {
        out->is_tls = 1;
        out->port = 443u;
        p = url + 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        out->is_tls = 0;
        out->port = 80u;
        p = url + 7;
    } else {
        return ISURUS_HTTPS_ERR_URL;
    }

    if (*p == '\0') return ISURUS_HTTPS_ERR_URL;

    if (*p == '[') {
        /* IPv6 literal */
        host_start = p + 1;
        host_end = strchr(host_start, ']');
        if (!host_end || host_end == host_start) return ISURUS_HTTPS_ERR_URL;
        p = host_end + 1;
    } else {
        host_start = p;
        while (*p != '\0' && *p != ':' && *p != '/' && *p != '?') p++;
        host_end = p;
        if (host_end == host_start) return ISURUS_HTTPS_ERR_URL;
    }

    hlen = (size_t)(host_end - host_start);
    if (hlen >= sizeof(out->host)) return ISURUS_HTTPS_ERR_URL;
    memcpy(out->host, host_start, hlen);
    out->host[hlen] = '\0';

    if (*p == ':') {
        char *endp = NULL;
        unsigned long pv;
        p++;
        if (*p < '0' || *p > '9') return ISURUS_HTTPS_ERR_URL;
        pv = strtoul(p, &endp, 10);
        if (endp == p || pv == 0UL || pv > 65535UL) return ISURUS_HTTPS_ERR_URL;
        out->port = (uint16_t)pv;
        p = endp;
    }

    if (*p == '\0') {
        out->path[0] = '/';
        out->path[1] = '\0';
        return ISURUS_HTTPS_OK;
    }
    if (*p == '?') {
        plen = strlen(p);
        if (plen + 1u >= sizeof(out->path)) return ISURUS_HTTPS_ERR_URL;
        out->path[0] = '/';
        memcpy(out->path + 1, p, plen + 1u);
        return ISURUS_HTTPS_OK;
    }
    if (*p != '/') return ISURUS_HTTPS_ERR_URL;

    path_start = p;
    plen = strlen(path_start);
    if (plen >= sizeof(out->path)) return ISURUS_HTTPS_ERR_URL;
    memcpy(out->path, path_start, plen + 1u);
    return ISURUS_HTTPS_OK;
}

static inline int isurus_https_validate_url(
    const char *url,
    int allow_loopback,
    isurus_https_url_t *out
) {
    int rc = isurus_https_parse_url(url, out);
    if (rc != ISURUS_HTTPS_OK) return rc;
    if (isurus_https_is_blocked_host(out->host, allow_loopback)) {
        return ISURUS_HTTPS_ERR_SSRF;
    }
    return ISURUS_HTTPS_OK;
}

/* ============================================================================
 * Low-Level TCP + TLS I/O Helpers
 * ============================================================================ */

static inline isurus_https_sock_t isurus_https_tcp_connect(
    const char *host,
    uint16_t port,
    int timeout_ms
) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *it;
    char port_str[16];
    isurus_https_sock_t fd = ISURUS_HTTPS_INVALID_SOCK;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    (void)snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return ISURUS_HTTPS_INVALID_SOCK;
    }

    for (it = res; it != NULL; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd == ISURUS_HTTPS_INVALID_SOCK) continue;
#ifndef _WIN32
        if (timeout_ms > 0) {
            struct timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }
#else
        if (timeout_ms > 0) {
            DWORD tv = (DWORD)timeout_ms;
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
            (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        }
#endif
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }
        isurus_https_close_sock(fd);
        fd = ISURUS_HTTPS_INVALID_SOCK;
    }

    freeaddrinfo(res);
    return fd;
}

static inline int isurus_https_conn_write_all(
    isurus_https_conn_t *c,
    const char *buf,
    size_t len
) {
    size_t sent = 0;
    while (sent < len) {
#ifdef ISURUS_TLS_OPENSSL
        if (c->is_tls) {
            int n = SSL_write(c->ssl, buf + sent, (int)(len - sent));
            if (n <= 0) return -1;
            sent += (size_t)n;
            continue;
        }
#endif
        {
            int flags = 0;
#if !defined(_WIN32) && defined(MSG_NOSIGNAL)
            flags |= MSG_NOSIGNAL;
#endif
#ifdef _WIN32
            int n = send(c->fd, buf + sent, (int)(len - sent), flags);
#else
            ssize_t n = send(c->fd, buf + sent, len - sent, flags);
#endif
            if (n > 0) {
                sent += (size_t)n;
            }
#ifndef _WIN32
            else if (n < 0 && errno == EINTR) {
                continue;
            }
#endif
            else {
                return -1;
            }
        }
    }
    return 0;
}

static inline int64_t isurus_https_conn_read_some(
    isurus_https_conn_t *c,
    char *buf,
    size_t cap
) {
    if (cap == 0u) return 0;
#ifdef ISURUS_TLS_OPENSSL
    if (c->is_tls) {
        int n = SSL_read(c->ssl, buf, (int)cap);
        if (n > 0) return (int64_t)n;
        if (SSL_get_error(c->ssl, n) == SSL_ERROR_ZERO_RETURN) return 0;
        return -1;
    }
#endif
    for (;;) {
#ifdef _WIN32
        int n = recv(c->fd, buf, (int)cap, 0);
        return (int64_t)n;
#else
        ssize_t n = recv(c->fd, buf, cap, 0);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        return -1;
#endif
    }
}

/* ============================================================================
 * Pool Adapter Callbacks
 * ============================================================================ */

static inline int isurus_https_pool_connect_cb(void *user_ctx, void **out_conn, int *out_fd) {
    isurus_https_client_t *cl = (isurus_https_client_t *)user_ctx;
    isurus_https_sock_t fd;
    isurus_https_conn_t *conn;

    if (!cl || !out_conn || !out_fd) return -1;
    if (cl->is_tls && !isurus_https_is_openssl()) return -1;

    fd = isurus_https_tcp_connect(cl->host, cl->port, cl->cfg.io_timeout_ms);
    if (fd == ISURUS_HTTPS_INVALID_SOCK) return -1;

    conn = (isurus_https_conn_t *)calloc(1u, sizeof(isurus_https_conn_t));
    if (!conn) {
        isurus_https_close_sock(fd);
        return -1;
    }
    conn->fd = fd;
    conn->is_tls = cl->is_tls;

#ifdef ISURUS_TLS_OPENSSL
    if (cl->is_tls) {
        const char *vh = cl->verify_host[0] != '\0' ? cl->verify_host : cl->host;
        int is_ip = isurus_https_is_ip_literal(vh);
        static const unsigned char alpn_h11[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
        const unsigned char *alpn_sel = NULL;
        unsigned int alpn_len = 0;

        conn->ssl = SSL_new(cl->ssl_ctx);
        if (!conn->ssl) {
            isurus_https_close_sock(fd);
            free(conn);
            return -1;
        }
        (void)SSL_set_alpn_protos(conn->ssl, alpn_h11, (unsigned int)sizeof(alpn_h11));

        /* RFC 6066: send SNI only for DNS hostnames, not IP literals. */
        if (vh[0] != '\0' && !is_ip) {
            (void)SSL_set_tlsext_host_name(conn->ssl, vh);
        }

        if (!cl->cfg.disable_verify_peer && vh[0] != '\0') {
            X509_VERIFY_PARAM *param = SSL_get0_param(conn->ssl);
            if (is_ip) {
                if (X509_VERIFY_PARAM_set1_ip_asc(param, vh) != 1) {
                    SSL_free(conn->ssl);
                    isurus_https_close_sock(fd);
                    free(conn);
                    return -1;
                }
            } else {
                if (X509_VERIFY_PARAM_set1_host(param, vh, strlen(vh)) != 1) {
                    SSL_free(conn->ssl);
                    isurus_https_close_sock(fd);
                    free(conn);
                    return -1;
                }
            }
        }

        if (SSL_set_fd(conn->ssl, (int)fd) != 1 || SSL_connect(conn->ssl) != 1) {
            SSL_free(conn->ssl);
            isurus_https_close_sock(fd);
            free(conn);
            return -1;
        }

        if (!cl->cfg.disable_verify_peer) {
            if (SSL_get_verify_result(conn->ssl) != X509_V_OK) {
                SSL_free(conn->ssl);
                isurus_https_close_sock(fd);
                free(conn);
                return -1;
            }
        }

        conn->tls_version = SSL_version(conn->ssl);
        SSL_get0_alpn_selected(conn->ssl, &alpn_sel, &alpn_len);
        if (alpn_sel && alpn_len > 0u) {
            size_t n = alpn_len;
            if (n >= sizeof(conn->alpn)) n = sizeof(conn->alpn) - 1u;
            memcpy(conn->alpn, alpn_sel, n);
            conn->alpn[n] = '\0';
        }
    }
#endif

    *out_conn = conn;
    *out_fd = (int)fd;
    return 0;
}

static inline void isurus_https_pool_close_cb(void *user_ctx, void *conn_ptr) {
    isurus_https_conn_t *conn = (isurus_https_conn_t *)conn_ptr;
    (void)user_ctx;
    if (!conn) return;
#ifdef ISURUS_TLS_OPENSSL
    if (conn->ssl) {
        (void)SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
#endif
    if (conn->fd != ISURUS_HTTPS_INVALID_SOCK) {
        isurus_https_close_sock(conn->fd);
        conn->fd = ISURUS_HTTPS_INVALID_SOCK;
    }
    free(conn);
}

/* ============================================================================
 * Client Lifecycle API
 * ============================================================================ */

static inline int isurus_https_client_init(
    isurus_https_client_t *cl,
    const char *host,
    uint16_t port,
    int is_tls,
    const isurus_https_config_t *cfg
) {
    isurus_https_config_t eff;
    isurus_conn_pool_config_t pcfg;

    if (!cl || !host || host[0] == '\0' || port == 0u) {
        return ISURUS_HTTPS_ERR_BAD_ARG;
    }
    if (isurus_https_has_crlf(host)) {
        return ISURUS_HTTPS_ERR_CRLF;
    }
    if (strlen(host) >= ISURUS_HTTPS_MAX_HOST) {
        return ISURUS_HTTPS_ERR_BAD_ARG;
    }

    eff = cfg ? *cfg : isurus_https_default_config();
    if (eff.block_private_ips && isurus_https_is_blocked_host(host, eff.allow_loopback)) {
        return ISURUS_HTTPS_ERR_SSRF;
    }
    if (is_tls && !isurus_https_is_openssl()) {
        return ISURUS_HTTPS_ERR_TLS_DISABLED;
    }

    memset(cl, 0, sizeof(*cl));
    memcpy(cl->host, host, strlen(host) + 1u);
    cl->port = port;
    cl->is_tls = is_tls ? 1 : 0;
    cl->cfg = eff;
    if (eff.verify_hostname && eff.verify_hostname[0] != '\0') {
        size_t vh_len = strlen(eff.verify_hostname);
        if (vh_len >= sizeof(cl->verify_host)) return ISURUS_HTTPS_ERR_BAD_ARG;
        memcpy(cl->verify_host, eff.verify_hostname, vh_len + 1u);
    }

#ifdef ISURUS_TLS_OPENSSL
    if (cl->is_tls) {
        cl->ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!cl->ssl_ctx) return ISURUS_HTTPS_ERR_TLS;
        if (SSL_CTX_set_min_proto_version(cl->ssl_ctx, TLS1_3_VERSION) != 1) {
            SSL_CTX_free(cl->ssl_ctx);
            cl->ssl_ctx = NULL;
            return ISURUS_HTTPS_ERR_TLS;
        }
        SSL_CTX_set_verify(
            cl->ssl_ctx,
            eff.disable_verify_peer ? SSL_VERIFY_NONE : SSL_VERIFY_PEER,
            NULL
        );
        if (eff.ca_bundle_path && eff.ca_bundle_path[0] != '\0') {
            if (SSL_CTX_load_verify_locations(cl->ssl_ctx, eff.ca_bundle_path, NULL) != 1) {
                SSL_CTX_free(cl->ssl_ctx);
                cl->ssl_ctx = NULL;
                return ISURUS_HTTPS_ERR_TLS;
            }
        } else {
            (void)SSL_CTX_set_default_verify_paths(cl->ssl_ctx);
        }
    }
#endif

    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.max_conns = eff.max_conns > 0u ? eff.max_conns : 16u;
    pcfg.min_idle = eff.min_idle;
    pcfg.idle_timeout_ms = eff.idle_timeout_ms;
    pcfg.acquire_timeout_ms = eff.acquire_timeout_ms;
    pcfg.max_lifetime_ms = eff.max_lifetime_ms;
    pcfg.connect_fn = isurus_https_pool_connect_cb;
    pcfg.close_fn = isurus_https_pool_close_cb;
    pcfg.health_check_fn = NULL; /* default dead-socket MSG_PEEK | MSG_DONTWAIT */
    pcfg.user_ctx = cl;

    if (isurus_conn_pool_init(&cl->pool, &pcfg) != ISURUS_CP_OK) {
#ifdef ISURUS_TLS_OPENSSL
        if (cl->ssl_ctx) {
            SSL_CTX_free(cl->ssl_ctx);
            cl->ssl_ctx = NULL;
        }
#endif
        return ISURUS_HTTPS_ERR_POOL;
    }

    cl->initialized = 1;
    return ISURUS_HTTPS_OK;
}

static inline void isurus_https_client_get_stats(
    isurus_https_client_t *cl,
    isurus_conn_pool_stats_t *out
) {
    if (!cl || !cl->initialized || !out) return;
    isurus_conn_pool_get_stats(&cl->pool, out);
}

static inline void isurus_https_client_destroy(isurus_https_client_t *cl) {
    if (!cl || !cl->initialized) return;
    isurus_conn_pool_destroy(&cl->pool);
#ifdef ISURUS_TLS_OPENSSL
    if (cl->ssl_ctx) {
        SSL_CTX_free(cl->ssl_ctx);
        cl->ssl_ctx = NULL;
    }
#endif
    cl->initialized = 0;
}

/* ============================================================================
 * Buffered HTTP/1.1 Keep-Alive Reader (Content-Length & Chunked)
 * ============================================================================ */

typedef struct {
    isurus_https_conn_t *conn;
    char buf[4096];
    size_t pos;
    size_t len;
} isurus_https_reader_t;

static inline int isurus_https_reader_fill(isurus_https_reader_t *r) {
    if (r->pos < r->len) return 1;
    r->pos = 0u;
    r->len = 0u;
    int64_t n = isurus_https_conn_read_some(r->conn, r->buf, sizeof(r->buf));
    if (n <= 0) return (int)n;
    r->len = (size_t)n;
    return 1;
}

static inline int isurus_https_reader_read_exact(
    isurus_https_reader_t *r,
    char *dst,
    size_t need
) {
    size_t got = 0u;
    while (got < need) {
        if (r->pos == r->len) {
            int f = isurus_https_reader_fill(r);
            if (f <= 0) return -1;
        }
        size_t avail = r->len - r->pos;
        size_t take = (need - got < avail) ? (need - got) : avail;
        memcpy(dst + got, r->buf + r->pos, take);
        r->pos += take;
        got += take;
    }
    return 0;
}

static inline int isurus_https_reader_read_line(
    isurus_https_reader_t *r,
    char *dst,
    size_t cap,
    size_t *out_len
) {
    size_t w = 0u;
    for (;;) {
        if (r->pos == r->len) {
            int f = isurus_https_reader_fill(r);
            if (f <= 0) return -1;
        }
        char ch = r->buf[r->pos++];
        if (ch == '\n') {
            if (w > 0u && dst[w - 1u] == '\r') w--;
            dst[w] = '\0';
            if (out_len) *out_len = w;
            return 0;
        }
        if (w + 1u >= cap) return -1;
        dst[w++] = ch;
    }
}

static inline int isurus_https_reader_read_chunked(
    isurus_https_reader_t *r,
    char *dst,
    size_t dcap,
    size_t *out_len
) {
    size_t w = 0u;
    char line[128];
    for (;;) {
        size_t llen = 0u;
        char *endp = NULL;
        unsigned long chunk_sz;
        if (isurus_https_reader_read_line(r, line, sizeof(line), &llen) != 0) {
            return ISURUS_HTTPS_ERR_PROTOCOL;
        }
        chunk_sz = strtoul(line, &endp, 16);
        if (endp == line) return ISURUS_HTTPS_ERR_PROTOCOL;
        if (chunk_sz == 0UL) {
            /* Consume trailer headers until empty line. */
            for (;;) {
                if (isurus_https_reader_read_line(r, line, sizeof(line), &llen) != 0) {
                    return ISURUS_HTTPS_ERR_PROTOCOL;
                }
                if (llen == 0u) break;
            }
            dst[w] = '\0';
            *out_len = w;
            return ISURUS_HTTPS_OK;
        }
        if (w + chunk_sz >= dcap) return ISURUS_HTTPS_ERR_TOO_LARGE;
        if (isurus_https_reader_read_exact(r, dst + w, (size_t)chunk_sz) != 0) {
            return ISURUS_HTTPS_ERR_IO;
        }
        w += (size_t)chunk_sz;
        /* Consume trailing CRLF after chunk data. */
        if (isurus_https_reader_read_line(r, line, sizeof(line), &llen) != 0) {
            return ISURUS_HTTPS_ERR_PROTOCOL;
        }
    }
}

/* ============================================================================
 * HTTP/1.1 Keep-Alive Request Execution
 * ============================================================================ */

static inline int isurus_https_do_exchange(
    isurus_https_client_t *cl,
    isurus_https_conn_t *conn,
    const char *method,
    const char *path,
    const isurus_https_header_t *headers,
    size_t header_count,
    const char *body,
    size_t body_len,
    isurus_https_resp_t *out,
    int *out_keep_alive
) {
    char req[ISURUS_HTTPS_MAX_HDR_BUF];
    size_t rpos = 0u;
    int n;
    isurus_https_reader_t rdr;
    char hdr_buf[ISURUS_HTTPS_MAX_HDR_BUF];
    size_t hlen = 0u;
    int minor = 1;
    int content_length = -1;
    int is_chunked = 0;
    int keep_alive = 1;
    const char *v;

    *out_keep_alive = 0;
    memset(out, 0, sizeof(*out));
    out->tls_version = conn->tls_version;
    memcpy(out->alpn, conn->alpn, sizeof(out->alpn));

    n = snprintf(req, sizeof(req),
                 "%s %s HTTP/1.1\r\n"
                 "Host: %s:%u\r\n"
                 "Connection: keep-alive\r\n"
                 "Content-Length: %lu\r\n",
                 method, path, cl->host, (unsigned)cl->port,
                 (unsigned long)body_len);
    if (n <= 0 || (size_t)n >= sizeof(req)) return ISURUS_HTTPS_ERR_TOO_LARGE;
    rpos = (size_t)n;

    for (size_t i = 0; i < header_count; i++) {
        int hn = snprintf(req + rpos, sizeof(req) - rpos, "%s: %s\r\n",
                          headers[i].name, headers[i].value);
        if (hn <= 0 || rpos + (size_t)hn >= sizeof(req)) {
            return ISURUS_HTTPS_ERR_TOO_LARGE;
        }
        rpos += (size_t)hn;
    }

    if (rpos + 2u >= sizeof(req)) return ISURUS_HTTPS_ERR_TOO_LARGE;
    req[rpos++] = '\r';
    req[rpos++] = '\n';

    if (isurus_https_conn_write_all(conn, req, rpos) != 0) {
        return ISURUS_HTTPS_ERR_IO;
    }
    if (body && body_len > 0u) {
        if (isurus_https_conn_write_all(conn, body, body_len) != 0) {
            return ISURUS_HTTPS_ERR_IO;
        }
    }

    /* Read response headers line-by-line (safe for pipelined/keep-alive). */
    memset(&rdr, 0, sizeof(rdr));
    rdr.conn = conn;
    for (;;) {
        char line[1024];
        size_t llen = 0u;
        if (isurus_https_reader_read_line(&rdr, line, sizeof(line), &llen) != 0) {
            return ISURUS_HTTPS_ERR_IO;
        }
        if (llen == 0u) break;
        if (hlen + llen + 2u >= sizeof(hdr_buf)) return ISURUS_HTTPS_ERR_TOO_LARGE;
        memcpy(hdr_buf + hlen, line, llen);
        hlen += llen;
        hdr_buf[hlen++] = '\r';
        hdr_buf[hlen++] = '\n';
    }
    hdr_buf[hlen] = '\0';

    if (sscanf(hdr_buf, "HTTP/%*d.%d %d", &minor, &out->status_code) != 2) {
        return ISURUS_HTTPS_ERR_PROTOCOL;
    }
    if (minor == 0) {
        keep_alive = 0;
    }

    v = isurus_https_str_ifind_hdr(hdr_buf, hlen, "Content-Type");
    if (v) {
        const char *eol = strstr(v, "\r\n");
        size_t clen = eol ? (size_t)(eol - v) : strlen(v);
        if (clen >= sizeof(out->content_type)) clen = sizeof(out->content_type) - 1u;
        memcpy(out->content_type, v, clen);
        out->content_type[clen] = '\0';
    }

    v = isurus_https_str_ifind_hdr(hdr_buf, hlen, "Connection");
    if (v) {
        if (isurus_https_str_ieq_n(v, "close", 5u)) {
            keep_alive = 0;
        } else if (isurus_https_str_ieq_n(v, "keep-alive", 10u)) {
            keep_alive = 1;
        }
    }

    v = isurus_https_str_ifind_hdr(hdr_buf, hlen, "Transfer-Encoding");
    if (v && isurus_https_str_ieq_n(v, "chunked", 7u)) {
        is_chunked = 1;
    }

    v = isurus_https_str_ifind_hdr(hdr_buf, hlen, "Content-Length");
    if (v) {
        content_length = (int)strtol(v, NULL, 10);
        if (content_length < 0) return ISURUS_HTTPS_ERR_PROTOCOL;
    }

    if (is_chunked) {
        int rc = isurus_https_reader_read_chunked(
            &rdr, out->body, sizeof(out->body), &out->body_len
        );
        if (rc != ISURUS_HTTPS_OK) return rc;
        out->was_chunked = 1;
    } else if (content_length >= 0) {
        if ((size_t)content_length >= sizeof(out->body)) return ISURUS_HTTPS_ERR_TOO_LARGE;
        if (content_length > 0 &&
            isurus_https_reader_read_exact(&rdr, out->body, (size_t)content_length) != 0) {
            return ISURUS_HTTPS_ERR_IO;
        }
        out->body[content_length] = '\0';
        out->body_len = (size_t)content_length;
    } else {
        /* No Content-Length or chunked: read until EOF (connection not reusable). */
        keep_alive = 0;
        size_t w = 0u;
        while (w + 1u < sizeof(out->body)) {
            if (rdr.pos == rdr.len) {
                int f = isurus_https_reader_fill(&rdr);
                if (f <= 0) break;
            }
            size_t avail = rdr.len - rdr.pos;
            size_t space = sizeof(out->body) - 1u - w;
            size_t take = avail < space ? avail : space;
            memcpy(out->body + w, rdr.buf + rdr.pos, take);
            rdr.pos += take;
            w += take;
        }
        out->body[w] = '\0';
        out->body_len = w;
    }

    out->keep_alive = keep_alive;
    *out_keep_alive = keep_alive;
    return ISURUS_HTTPS_OK;
}

static inline int isurus_https_client_request(
    isurus_https_client_t *cl,
    const char *method,
    const char *path,
    const isurus_https_header_t *headers,
    size_t header_count,
    const char *body,
    size_t body_len,
    isurus_https_resp_t *out
) {
    int attempt;

    if (!cl || !cl->initialized || !method || !path || !out) {
        return ISURUS_HTTPS_ERR_BAD_ARG;
    }
    if (isurus_https_has_crlf(method) || isurus_https_has_crlf(path)) {
        return ISURUS_HTTPS_ERR_CRLF;
    }
    for (size_t i = 0; i < header_count; i++) {
        if (!headers[i].name || !headers[i].value ||
            isurus_https_has_crlf(headers[i].name) ||
            isurus_https_has_crlf(headers[i].value)) {
            return ISURUS_HTTPS_ERR_CRLF;
        }
    }

    for (attempt = 0; attempt < 2; attempt++) {
        void *conn_ptr = NULL;
        isurus_https_conn_t *conn;
        int prc = isurus_conn_pool_acquire(&cl->pool, &conn_ptr);
        int keep_alive = 0;
        int rc;

        if (prc != ISURUS_CP_OK) {
            return ISURUS_HTTPS_ERR_POOL;
        }
        conn = (isurus_https_conn_t *)conn_ptr;
        rc = isurus_https_do_exchange(
            cl, conn, method, path, headers, header_count,
            body, body_len, out, &keep_alive
        );
        if (rc == ISURUS_HTTPS_OK) {
            isurus_conn_pool_release(&cl->pool, conn_ptr, keep_alive ? 0 : 1);
            return ISURUS_HTTPS_OK;
        }
        /* Evict broken connection. Retry once transparently if I/O failed. */
        isurus_conn_pool_release(&cl->pool, conn_ptr, 1);
        if (rc != ISURUS_HTTPS_ERR_IO || attempt == 1) {
            return rc;
        }
    }
    return ISURUS_HTTPS_ERR_IO;
}

static inline int isurus_https_client_request_url(
    isurus_https_client_t *cl,
    const char *method,
    const char *url,
    const isurus_https_header_t *headers,
    size_t header_count,
    const char *body,
    size_t body_len,
    isurus_https_resp_t *out
) {
    isurus_https_url_t parsed;
    int rc;

    if (!cl || !cl->initialized || !url) return ISURUS_HTTPS_ERR_BAD_ARG;
    rc = isurus_https_validate_url(url, cl->cfg.allow_loopback, &parsed);
    if (rc != ISURUS_HTTPS_OK) return rc;
    return isurus_https_client_request(
        cl, method, parsed.path, headers, header_count, body, body_len, out
    );
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_HTTPS_CLIENT_H */
