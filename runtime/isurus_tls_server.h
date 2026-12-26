#ifndef ISURUS_TLS_SERVER_H
#define ISURUS_TLS_SERVER_H

/*
 * isurus_tls_server.h - Native TLS 1.2/1.3 Server & Custom-CA Client helper
 * in strict ISO C99.
 *
 * Features (when compiled with -DISURUS_TLS_ENABLE_OPENSSL):
 *   - TLS 1.2/1.3 server context via TLS_server_method()
 *   - PEM certificate chain & private key loading with consistency check
 *   - ALPN server selection callback supporting "h2" and "http/1.1"
 *   - Client connect helper with custom CA bundle verification
 *     (isurus_tls_client_connect_ca), SNI, hostname/IP SAN verification,
 *     and ALPN offer
 *   - Negotiated ALPN getter (isurus_tls_negotiated_alpn)
 *   - Clean accept, read, write, shutdown, and zero-leak cleanup
 *
 * When ISURUS_TLS_ENABLE_OPENSSL is not defined, all functions fail closed
 * with ISURUS_TLS_ERR_DISABLED.
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET isurus_tls_sock_t;
#define ISURUS_TLS_INVALID_SOCK INVALID_SOCKET
static inline void isurus_tls_close_sock(isurus_tls_sock_t s) {
    closesocket(s);
}
static inline int isurus_tls_net_init(void) {
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? 0 : -1;
}
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int isurus_tls_sock_t;
#define ISURUS_TLS_INVALID_SOCK (-1)
static inline void isurus_tls_close_sock(isurus_tls_sock_t s) {
    (void)close(s);
}
static inline int isurus_tls_net_init(void) {
    return 0;
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol version constants (wire values matching OpenSSL) */
#define ISURUS_TLS_PROTO_TLS1_2 0x0303 /* 771 */
#define ISURUS_TLS_PROTO_TLS1_3 0x0304 /* 772 */

/* ALPN bitmask flags */
#define ISURUS_TLS_ALPN_NONE   0x00U
#define ISURUS_TLS_ALPN_H2     0x01U
#define ISURUS_TLS_ALPN_HTTP11 0x02U
#define ISURUS_TLS_ALPN_DEFAULT (ISURUS_TLS_ALPN_H2 | ISURUS_TLS_ALPN_HTTP11)

/* Status / error codes */
enum {
    ISURUS_TLS_OK            =  0,
    ISURUS_TLS_ERR_DISABLED  = -1,
    ISURUS_TLS_ERR_BAD_ARG   = -2,
    ISURUS_TLS_ERR_CTX       = -3,
    ISURUS_TLS_ERR_CERT      = -4,
    ISURUS_TLS_ERR_KEY       = -5,
    ISURUS_TLS_ERR_SOCKET    = -6,
    ISURUS_TLS_ERR_HANDSHAKE = -7,
    ISURUS_TLS_ERR_IO        = -8,
    ISURUS_TLS_ERR_OOM       = -9
};

/*
 * Encodes an array of NUL-terminated ALPN protocol names into the RFC 7301
 * length-prefixed wire format expected by OpenSSL.
 */
static inline int isurus_tls_alpn_encode_list(
    const char* const* protos,
    size_t count,
    unsigned char* out,
    size_t out_cap,
    size_t* out_len
) {
    size_t pos = 0U;
    if (!out || !out_len) return ISURUS_TLS_ERR_BAD_ARG;
    if (count > 0U && !protos) return ISURUS_TLS_ERR_BAD_ARG;
    for (size_t i = 0U; i < count; i++) {
        size_t n;
        if (!protos[i]) return ISURUS_TLS_ERR_BAD_ARG;
        n = strlen(protos[i]);
        if (n == 0U || n > 255U) return ISURUS_TLS_ERR_BAD_ARG;
        if (pos + 1U + n > out_cap) return ISURUS_TLS_ERR_BAD_ARG;
        out[pos++] = (unsigned char)n;
        memcpy(out + pos, protos[i], n);
        pos += n;
    }
    *out_len = pos;
    return ISURUS_TLS_OK;
}

#ifdef ISURUS_TLS_ENABLE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

typedef struct {
    SSL_CTX* ctx;
    unsigned int alpn_mask;
    int prefer_h2;
    int min_version;
} isurus_tls_server_ctx_t;

typedef struct {
    SSL_CTX* owned_ctx; /* Non-NULL for client connections */
    SSL* ssl;
    isurus_tls_sock_t sock;
    int own_sock;
    int verify_peer;
} isurus_tls_conn_t;

static inline int isurus_tls_alpn_select_cb(
    SSL* ssl,
    const unsigned char** out,
    unsigned char* outlen,
    const unsigned char* in,
    unsigned int inlen,
    void* arg
) {
    static const unsigned char list_h2_h1[] = {
        2, 'h', '2',
        8, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };
    static const unsigned char list_h1_h2[] = {
        8, 'h', 't', 't', 'p', '/', '1', '.', '1',
        2, 'h', '2'
    };
    static const unsigned char list_h2_only[] = { 2, 'h', '2' };
    static const unsigned char list_h1_only[] = {
        8, 'h', 't', 't', 'p', '/', '1', '.', '1'
    };
    const unsigned char* server_list = NULL;
    unsigned int server_len = 0U;
    isurus_tls_server_ctx_t* srv_ctx = (isurus_tls_server_ctx_t*)arg;
    unsigned char* chosen = NULL;
    unsigned char chosen_len = 0U;

    (void)ssl;
    if (!srv_ctx) return SSL_TLSEXT_ERR_NOACK;

    switch (srv_ctx->alpn_mask & (ISURUS_TLS_ALPN_H2 | ISURUS_TLS_ALPN_HTTP11)) {
        case (ISURUS_TLS_ALPN_H2 | ISURUS_TLS_ALPN_HTTP11):
            server_list = srv_ctx->prefer_h2 ? list_h2_h1 : list_h1_h2;
            server_len = (unsigned int)sizeof(list_h2_h1);
            break;
        case ISURUS_TLS_ALPN_H2:
            server_list = list_h2_only;
            server_len = (unsigned int)sizeof(list_h2_only);
            break;
        case ISURUS_TLS_ALPN_HTTP11:
            server_list = list_h1_only;
            server_len = (unsigned int)sizeof(list_h1_only);
            break;
        default:
            return SSL_TLSEXT_ERR_NOACK;
    }

    if (SSL_select_next_proto(
            &chosen,
            &chosen_len,
            server_list,
            server_len,
            in,
            inlen
        ) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }

    *out = chosen;
    *outlen = chosen_len;
    return SSL_TLSEXT_ERR_OK;
}

static inline int isurus_tls_server_ctx_new(
    const char* cert_pem_path,
    const char* key_pem_path,
    int min_version,
    int prefer_h2,
    isurus_tls_server_ctx_t** out_ctx
) {
    isurus_tls_server_ctx_t* srv_ctx;
    SSL_CTX* ctx;
    int proto;

    if (!out_ctx) return ISURUS_TLS_ERR_BAD_ARG;
    *out_ctx = NULL;
    if (!cert_pem_path || cert_pem_path[0] == '\0' ||
        !key_pem_path || key_pem_path[0] == '\0') {
        return ISURUS_TLS_ERR_BAD_ARG;
    }

    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return ISURUS_TLS_ERR_CTX;

    proto = (min_version >= ISURUS_TLS_PROTO_TLS1_3) ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (SSL_CTX_set_min_proto_version(ctx, proto) != 1) {
        SSL_CTX_free(ctx);
        return ISURUS_TLS_ERR_CTX;
    }

    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_pem_path) != 1) {
        SSL_CTX_free(ctx);
        return ISURUS_TLS_ERR_CERT;
    }

    if (SSL_CTX_use_PrivateKey_file(ctx, key_pem_path, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return ISURUS_TLS_ERR_KEY;
    }

    if (SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return ISURUS_TLS_ERR_KEY;
    }

    srv_ctx = (isurus_tls_server_ctx_t*)calloc(1U, sizeof(isurus_tls_server_ctx_t));
    if (!srv_ctx) {
        SSL_CTX_free(ctx);
        return ISURUS_TLS_ERR_OOM;
    }

    srv_ctx->ctx = ctx;
    srv_ctx->alpn_mask = ISURUS_TLS_ALPN_DEFAULT;
    srv_ctx->prefer_h2 = prefer_h2 ? 1 : 0;
    srv_ctx->min_version = proto;
    SSL_CTX_set_alpn_select_cb(ctx, isurus_tls_alpn_select_cb, srv_ctx);

    *out_ctx = srv_ctx;
    return ISURUS_TLS_OK;
}

static inline int isurus_tls_server_ctx_set_alpn(
    isurus_tls_server_ctx_t* srv_ctx,
    unsigned int alpn_mask,
    int prefer_h2
) {
    if (!srv_ctx) return ISURUS_TLS_ERR_BAD_ARG;
    srv_ctx->alpn_mask = alpn_mask & (ISURUS_TLS_ALPN_H2 | ISURUS_TLS_ALPN_HTTP11);
    srv_ctx->prefer_h2 = prefer_h2 ? 1 : 0;
    return ISURUS_TLS_OK;
}

static inline void isurus_tls_server_ctx_free(isurus_tls_server_ctx_t* srv_ctx) {
    if (!srv_ctx) return;
    if (srv_ctx->ctx) {
        SSL_CTX_free(srv_ctx->ctx);
        srv_ctx->ctx = NULL;
    }
    free(srv_ctx);
}

/*
 * Performs a server-side TLS handshake on an already-accepted TCP socket.
 * Caller retains ownership of client_sock (own_sock = 0).
 */
static inline int isurus_tls_server_accept(
    isurus_tls_server_ctx_t* srv_ctx,
    isurus_tls_sock_t client_sock,
    isurus_tls_conn_t** out_conn
) {
    SSL* ssl;
    isurus_tls_conn_t* conn;

    if (!out_conn) return ISURUS_TLS_ERR_BAD_ARG;
    *out_conn = NULL;
    if (!srv_ctx || !srv_ctx->ctx || client_sock == ISURUS_TLS_INVALID_SOCK) {
        return ISURUS_TLS_ERR_BAD_ARG;
    }

    ssl = SSL_new(srv_ctx->ctx);
    if (!ssl) return ISURUS_TLS_ERR_CTX;

    if (SSL_set_fd(ssl, (int)client_sock) != 1) {
        SSL_free(ssl);
        return ISURUS_TLS_ERR_SOCKET;
    }

    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        return ISURUS_TLS_ERR_HANDSHAKE;
    }

    conn = (isurus_tls_conn_t*)calloc(1U, sizeof(isurus_tls_conn_t));
    if (!conn) {
        SSL_free(ssl);
        return ISURUS_TLS_ERR_OOM;
    }
    conn->owned_ctx = NULL;
    conn->ssl = ssl;
    conn->sock = client_sock;
    conn->own_sock = 0;
    conn->verify_peer = 0;

    *out_conn = conn;
    return ISURUS_TLS_OK;
}

static inline int isurus_tls_client_connect_ca(
    const char* host,
    int port,
    const char* ca_bundle_path,
    const char* const* alpn_protos,
    size_t alpn_count,
    int verify_peer,
    int min_version,
    isurus_tls_conn_t** out_conn
) {
    char port_str[16];
    struct addrinfo hints;
    struct addrinfo* res = NULL;
    struct addrinfo* rp;
    isurus_tls_sock_t sock = ISURUS_TLS_INVALID_SOCK;
    SSL_CTX* ctx = NULL;
    SSL* ssl = NULL;
    isurus_tls_conn_t* conn = NULL;
    int proto;
    unsigned char ip_buf[16];

    if (!out_conn) return ISURUS_TLS_ERR_BAD_ARG;
    *out_conn = NULL;
    if (!host || host[0] == '\0' || port < 1 || port > 65535) {
        return ISURUS_TLS_ERR_BAD_ARG;
    }

    if (isurus_tls_net_init() != 0) return ISURUS_TLS_ERR_SOCKET;

    snprintf(port_str, sizeof(port_str), "%d", port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return ISURUS_TLS_ERR_SOCKET;
    }

    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == ISURUS_TLS_INVALID_SOCK) continue;
        if (connect(sock, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        isurus_tls_close_sock(sock);
        sock = ISURUS_TLS_INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (sock == ISURUS_TLS_INVALID_SOCK) return ISURUS_TLS_ERR_SOCKET;

    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        isurus_tls_close_sock(sock);
        return ISURUS_TLS_ERR_CTX;
    }

    proto = (min_version >= ISURUS_TLS_PROTO_TLS1_3) ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (SSL_CTX_set_min_proto_version(ctx, proto) != 1) {
        SSL_CTX_free(ctx);
        isurus_tls_close_sock(sock);
        return ISURUS_TLS_ERR_CTX;
    }

    if (verify_peer) {
        if (ca_bundle_path && ca_bundle_path[0] != '\0') {
            if (SSL_CTX_load_verify_locations(ctx, ca_bundle_path, NULL) != 1) {
                SSL_CTX_free(ctx);
                isurus_tls_close_sock(sock);
                return ISURUS_TLS_ERR_CERT;
            }
        } else {
            if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
                SSL_CTX_free(ctx);
                isurus_tls_close_sock(sock);
                return ISURUS_TLS_ERR_CERT;
            }
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    if (alpn_protos && alpn_count > 0U) {
        unsigned char wire[512];
        size_t wire_len = 0U;
        if (isurus_tls_alpn_encode_list(alpn_protos, alpn_count, wire, sizeof(wire), &wire_len) != ISURUS_TLS_OK) {
            SSL_CTX_free(ctx);
            isurus_tls_close_sock(sock);
            return ISURUS_TLS_ERR_BAD_ARG;
        }
        /* OpenSSL returns 0 on success for SSL_CTX_set_alpn_protos. */
        if (SSL_CTX_set_alpn_protos(ctx, wire, (unsigned int)wire_len) != 0) {
            SSL_CTX_free(ctx);
            isurus_tls_close_sock(sock);
            return ISURUS_TLS_ERR_CTX;
        }
    }

    ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        isurus_tls_close_sock(sock);
        return ISURUS_TLS_ERR_CTX;
    }

    /* Set SNI only for DNS names (RFC 6066 prohibits IP literals in SNI). */
    if (inet_pton(AF_INET, host, ip_buf) != 1 &&
        inet_pton(AF_INET6, host, ip_buf) != 1) {
        (void)SSL_set_tlsext_host_name(ssl, host);
    }

    if (verify_peer) {
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
        if (inet_pton(AF_INET, host, ip_buf) == 1 ||
            inet_pton(AF_INET6, host, ip_buf) == 1) {
            if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                isurus_tls_close_sock(sock);
                return ISURUS_TLS_ERR_CERT;
            }
        } else {
            if (X509_VERIFY_PARAM_set1_host(param, host, strlen(host)) != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                isurus_tls_close_sock(sock);
                return ISURUS_TLS_ERR_CERT;
            }
        }
    }

    if (SSL_set_fd(ssl, (int)sock) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        isurus_tls_close_sock(sock);
        return ISURUS_TLS_ERR_SOCKET;
    }

    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        isurus_tls_close_sock(sock);
        return ISURUS_TLS_ERR_HANDSHAKE;
    }

    conn = (isurus_tls_conn_t*)calloc(1U, sizeof(isurus_tls_conn_t));
    if (!conn) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        isurus_tls_close_sock(sock);
        return ISURUS_TLS_ERR_OOM;
    }
    conn->owned_ctx = ctx;
    conn->ssl = ssl;
    conn->sock = sock;
    conn->own_sock = 1;
    conn->verify_peer = verify_peer ? 1 : 0;

    *out_conn = conn;
    return ISURUS_TLS_OK;
}

/*
 * Copies the negotiated ALPN protocol name into out_buf (NUL-terminated).
 * Returns the length of the negotiated protocol (0 if none), or negative on error.
 */
static inline int isurus_tls_negotiated_alpn(
    const isurus_tls_conn_t* conn,
    char* out_buf,
    size_t out_cap
) {
    const unsigned char* data = NULL;
    unsigned int len = 0U;

    if (!conn || !conn->ssl) return ISURUS_TLS_ERR_BAD_ARG;
    SSL_get0_alpn_selected(conn->ssl, &data, &len);
    if (!data || len == 0U) {
        if (out_buf && out_cap > 0U) out_buf[0] = '\0';
        return 0;
    }
    if (out_buf) {
        if (out_cap <= (size_t)len) return ISURUS_TLS_ERR_BAD_ARG;
        memcpy(out_buf, data, (size_t)len);
        out_buf[len] = '\0';
    }
    return (int)len;
}

static inline int isurus_tls_protocol_version(const isurus_tls_conn_t* conn) {
    if (!conn || !conn->ssl) return 0;
    return SSL_version(conn->ssl);
}

static inline int isurus_tls_verify_result(const isurus_tls_conn_t* conn) {
    if (!conn || !conn->ssl || !conn->verify_peer) return ISURUS_TLS_ERR_CERT;
    return SSL_get_verify_result(conn->ssl) == X509_V_OK
        ? ISURUS_TLS_OK
        : ISURUS_TLS_ERR_CERT;
}

static inline int64_t isurus_tls_read(
    isurus_tls_conn_t* conn,
    void* buf,
    size_t len
) {
    int n;
    int chunk;
    if (!conn || !conn->ssl || (!buf && len > 0U)) return ISURUS_TLS_ERR_BAD_ARG;
    if (len == 0U) return 0;
    chunk = len > (size_t)INT_MAX ? INT_MAX : (int)len;
    n = SSL_read(conn->ssl, buf, chunk);
    if (n > 0) return (int64_t)n;
    if (SSL_get_error(conn->ssl, n) == SSL_ERROR_ZERO_RETURN) return 0;
    return ISURUS_TLS_ERR_IO;
}

static inline int64_t isurus_tls_write(
    isurus_tls_conn_t* conn,
    const void* buf,
    size_t len
) {
    size_t total = 0U;
    const unsigned char* p = (const unsigned char*)buf;
    if (!conn || !conn->ssl || (!buf && len > 0U)) return ISURUS_TLS_ERR_BAD_ARG;
    while (total < len) {
        size_t rem = len - total;
        int chunk = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
        int n = SSL_write(conn->ssl, p + total, chunk);
        if (n <= 0) return ISURUS_TLS_ERR_IO;
        total += (size_t)n;
    }
    return (int64_t)total;
}

static inline int isurus_tls_shutdown(isurus_tls_conn_t* conn) {
    int rc;
    if (!conn || !conn->ssl) return ISURUS_TLS_ERR_BAD_ARG;
    rc = SSL_shutdown(conn->ssl);
    if (rc == 0) {
        rc = SSL_shutdown(conn->ssl);
    }
    return rc >= 0 ? ISURUS_TLS_OK : ISURUS_TLS_ERR_IO;
}

static inline void isurus_tls_conn_free(isurus_tls_conn_t* conn) {
    if (!conn) return;
    if (conn->ssl) {
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
    if (conn->owned_ctx) {
        SSL_CTX_free(conn->owned_ctx);
        conn->owned_ctx = NULL;
    }
    if (conn->own_sock && conn->sock != ISURUS_TLS_INVALID_SOCK) {
        isurus_tls_close_sock(conn->sock);
        conn->sock = ISURUS_TLS_INVALID_SOCK;
    }
    free(conn);
}

#else /* !ISURUS_TLS_ENABLE_OPENSSL: fail-closed stubs */

typedef struct {
    int unused;
} isurus_tls_server_ctx_t;

typedef struct {
    int unused;
} isurus_tls_conn_t;

static inline int isurus_tls_server_ctx_new(
    const char* cert_pem_path,
    const char* key_pem_path,
    int min_version,
    int prefer_h2,
    isurus_tls_server_ctx_t** out_ctx
) {
    (void)cert_pem_path;
    (void)key_pem_path;
    (void)min_version;
    (void)prefer_h2;
    if (out_ctx) *out_ctx = NULL;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int isurus_tls_server_ctx_set_alpn(
    isurus_tls_server_ctx_t* srv_ctx,
    unsigned int alpn_mask,
    int prefer_h2
) {
    (void)srv_ctx;
    (void)alpn_mask;
    (void)prefer_h2;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline void isurus_tls_server_ctx_free(isurus_tls_server_ctx_t* srv_ctx) {
    (void)srv_ctx;
}

static inline int isurus_tls_server_accept(
    isurus_tls_server_ctx_t* srv_ctx,
    isurus_tls_sock_t client_sock,
    isurus_tls_conn_t** out_conn
) {
    (void)srv_ctx;
    (void)client_sock;
    if (out_conn) *out_conn = NULL;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int isurus_tls_client_connect_ca(
    const char* host,
    int port,
    const char* ca_bundle_path,
    const char* const* alpn_protos,
    size_t alpn_count,
    int verify_peer,
    int min_version,
    isurus_tls_conn_t** out_conn
) {
    (void)host;
    (void)port;
    (void)ca_bundle_path;
    (void)alpn_protos;
    (void)alpn_count;
    (void)verify_peer;
    (void)min_version;
    if (out_conn) *out_conn = NULL;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int isurus_tls_negotiated_alpn(
    const isurus_tls_conn_t* conn,
    char* out_buf,
    size_t out_cap
) {
    (void)conn;
    if (out_buf && out_cap > 0U) out_buf[0] = '\0';
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int isurus_tls_protocol_version(const isurus_tls_conn_t* conn) {
    (void)conn;
    return 0;
}

static inline int isurus_tls_verify_result(const isurus_tls_conn_t* conn) {
    (void)conn;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int64_t isurus_tls_read(
    isurus_tls_conn_t* conn,
    void* buf,
    size_t len
) {
    (void)conn;
    (void)buf;
    (void)len;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int64_t isurus_tls_write(
    isurus_tls_conn_t* conn,
    const void* buf,
    size_t len
) {
    (void)conn;
    (void)buf;
    (void)len;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline int isurus_tls_shutdown(isurus_tls_conn_t* conn) {
    (void)conn;
    return ISURUS_TLS_ERR_DISABLED;
}

static inline void isurus_tls_conn_free(isurus_tls_conn_t* conn) {
    (void)conn;
}

#endif /* ISURUS_TLS_ENABLE_OPENSSL */

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_TLS_SERVER_H */
