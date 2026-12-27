#ifndef ISURUS_TLS_TRANSPORT_H
#define ISURUS_TLS_TRANSPORT_H

/*
 * isurus_tls_transport.h - Unified Live TLS 1.2/1.3 & mTLS Transport Layer
 * in strict ISO C99.
 *
 * Dual-mode header-only library (all static inline, NO -lm):
 *   1. OpenSSL mode (-DISURUS_TLS_OPENSSL, linked with -lssl -lcrypto):
 *      - Real OpenSSL 3.x TLS 1.2/1.3 server & client handshakes over TCP
 *      - ALPN negotiation ("h2", "http/1.1", or custom CSV list)
 *      - SNI (RFC 6066 DNS-only client extension + server capture callback)
 *      - Optional mTLS client-certificate verification (trust CA + peer verify)
 *      - Thread-safe atomic hot certificate reload (rwlock swap of SSL_CTX)
 *   2. Zero-dependency mode (default, no OpenSSL headers required):
 *      - Cleartext/passthrough loopback transport over POSIX/Win32 TCP sockets
 *      - X.509 PEM/DER certificate inspection via runtime/isurus_x509_der.h
 *      - Thread-safe hot certificate metadata reload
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
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET isurus_tls_tr_sock_t;
#define ISURUS_TLS_TR_INVALID_SOCK INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int isurus_tls_tr_sock_t;
#define ISURUS_TLS_TR_INVALID_SOCK (-1)
#endif

#include "isurus_x509_der.h"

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

#define ISURUS_TLS_TR_V1_2 0x0303
#define ISURUS_TLS_TR_V1_3 0x0304

#define ISURUS_TLS_TR_ALPN_NONE   0x00u
#define ISURUS_TLS_TR_ALPN_H2     0x01u
#define ISURUS_TLS_TR_ALPN_HTTP11 0x02u

#define ISURUS_TLS_TR_MAX_PATH      512u
#define ISURUS_TLS_TR_MAX_ALPN      64u
#define ISURUS_TLS_TR_MAX_ALPN_WIRE 128u
#define ISURUS_TLS_TR_MAX_SNI       256u
#define ISURUS_TLS_TR_MAX_PEM_BYTES (64u * 1024u)
#define ISURUS_TLS_TR_MAX_DER_BYTES (16u * 1024u)

enum {
    ISURUS_TLS_TR_OK            =  0,
    ISURUS_TLS_TR_ERR_BAD_ARG   = -1,
    ISURUS_TLS_TR_ERR_OOM       = -2,
    ISURUS_TLS_TR_ERR_CTX       = -3,
    ISURUS_TLS_TR_ERR_CERT      = -4,
    ISURUS_TLS_TR_ERR_KEY       = -5,
    ISURUS_TLS_TR_ERR_SOCKET    = -6,
    ISURUS_TLS_TR_ERR_HANDSHAKE = -7,
    ISURUS_TLS_TR_ERR_IO        = -8,
    ISURUS_TLS_TR_ERR_VERIFY    = -9,
    ISURUS_TLS_TR_ERR_UNSUP     = -10
};

static inline const char *isurus_tls_tr_strerror(int rc) {
    switch (rc) {
    case ISURUS_TLS_TR_OK:            return "ok";
    case ISURUS_TLS_TR_ERR_BAD_ARG:   return "invalid argument";
    case ISURUS_TLS_TR_ERR_OOM:       return "out of memory";
    case ISURUS_TLS_TR_ERR_CTX:       return "tls context error";
    case ISURUS_TLS_TR_ERR_CERT:      return "certificate error";
    case ISURUS_TLS_TR_ERR_KEY:       return "private key error";
    case ISURUS_TLS_TR_ERR_SOCKET:    return "socket error";
    case ISURUS_TLS_TR_ERR_HANDSHAKE: return "tls handshake failed";
    case ISURUS_TLS_TR_ERR_IO:        return "tls i/o error";
    case ISURUS_TLS_TR_ERR_VERIFY:    return "peer certificate verification failed";
    case ISURUS_TLS_TR_ERR_UNSUP:     return "unsupported operation";
    default:                          return "unknown tls transport error";
    }
}

static inline int isurus_tls_is_openssl(void) {
#ifdef ISURUS_TLS_OPENSSL
    return 1;
#else
    return 0;
#endif
}

/* ============================================================================
 * Portable RWLock Helpers (used for atomic hot cert reload)
 * ============================================================================ */

#ifdef _WIN32
typedef SRWLOCK isurus_tls_tr_rwlock_t;
static inline int isurus_tls_tr_rwlock_init(isurus_tls_tr_rwlock_t *l) {
    InitializeSRWLock(l);
    return 0;
}
static inline void isurus_tls_tr_rwlock_destroy(isurus_tls_tr_rwlock_t *l) {
    (void)l;
}
static inline void isurus_tls_tr_rdlock(isurus_tls_tr_rwlock_t *l) {
    AcquireSRWLockShared(l);
}
static inline void isurus_tls_tr_rdunlock(isurus_tls_tr_rwlock_t *l) {
    ReleaseSRWLockShared(l);
}
static inline void isurus_tls_tr_wrlock(isurus_tls_tr_rwlock_t *l) {
    AcquireSRWLockExclusive(l);
}
static inline void isurus_tls_tr_wrunlock(isurus_tls_tr_rwlock_t *l) {
    ReleaseSRWLockExclusive(l);
}
#else
typedef pthread_rwlock_t isurus_tls_tr_rwlock_t;
static inline int isurus_tls_tr_rwlock_init(isurus_tls_tr_rwlock_t *l) {
    return pthread_rwlock_init(l, NULL) == 0 ? 0 : -1;
}
static inline void isurus_tls_tr_rwlock_destroy(isurus_tls_tr_rwlock_t *l) {
    (void)pthread_rwlock_destroy(l);
}
static inline void isurus_tls_tr_rdlock(isurus_tls_tr_rwlock_t *l) {
    (void)pthread_rwlock_rdlock(l);
}
static inline void isurus_tls_tr_rdunlock(isurus_tls_tr_rwlock_t *l) {
    (void)pthread_rwlock_unlock(l);
}
static inline void isurus_tls_tr_wrlock(isurus_tls_tr_rwlock_t *l) {
    (void)pthread_rwlock_wrlock(l);
}
static inline void isurus_tls_tr_wrunlock(isurus_tls_tr_rwlock_t *l) {
    (void)pthread_rwlock_unlock(l);
}
#endif

/* ============================================================================
 * String, ALPN Wire Encoding & X.509 Inspection Helpers
 * ============================================================================ */

static inline int isurus_tls_tr_copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (!dst || dst_cap == 0u) return ISURUS_TLS_TR_ERR_BAD_ARG;
    if (!src) {
        dst[0] = '\0';
        return ISURUS_TLS_TR_OK;
    }
    n = strlen(src);
    if (n >= dst_cap) return ISURUS_TLS_TR_ERR_BAD_ARG;
    memcpy(dst, src, n + 1u);
    return ISURUS_TLS_TR_OK;
}

static inline int isurus_tls_tr_encode_alpn_csv(
    const char *csv,
    unsigned char *out,
    size_t out_cap,
    size_t *out_len
) {
    const char *p = csv;
    size_t pos = 0u;
    if (!out || !out_len) return ISURUS_TLS_TR_ERR_BAD_ARG;
    *out_len = 0u;
    if (!csv || csv[0] == '\0') return ISURUS_TLS_TR_OK;

    while (*p != '\0') {
        const char *tok_start;
        const char *tok_end;
        size_t len;

        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;

        tok_start = p;
        while (*p != '\0' && *p != ',') p++;
        tok_end = p;
        while (tok_end > tok_start && (tok_end[-1] == ' ' || tok_end[-1] == '\t')) {
            tok_end--;
        }
        len = (size_t)(tok_end - tok_start);
        if (len == 0u || len > 255u) return ISURUS_TLS_TR_ERR_BAD_ARG;
        if (pos + 1u + len > out_cap) return ISURUS_TLS_TR_ERR_BAD_ARG;
        out[pos++] = (unsigned char)len;
        memcpy(out + pos, tok_start, len);
        pos += len;
    }

    *out_len = pos;
    return ISURUS_TLS_TR_OK;
}

static inline int isurus_tls_tr_is_ip_literal(const char *host) {
    unsigned char buf[16];
    if (!host || host[0] == '\0') return 0;
    if (inet_pton(AF_INET, host, buf) == 1) return 1;
    if (inet_pton(AF_INET6, host, buf) == 1) return 1;
    return 0;
}

typedef struct {
    int loaded;
    uint8_t version;
    uint8_t is_ca;
    int64_t not_before;
    int64_t not_after;
    size_t san_dns_count;
    size_t san_ip_count;
    size_t der_len;
    char subject_cn[ISURUS_X509_MAX_CN_LEN];
    char issuer_cn[ISURUS_X509_MAX_CN_LEN];
} isurus_tls_cert_info_t;

static inline int isurus_tls_tr_inspect_pem_file(
    const char *path,
    isurus_tls_cert_info_t *info
) {
    FILE *fp;
    char *pem = NULL;
    uint8_t *der = NULL;
    size_t pem_len = 0u;
    size_t der_len = 0u;
    size_t got;
    isurus_x509_cert cert;
    int rc;

    if (!path || path[0] == '\0' || !info) return ISURUS_TLS_TR_ERR_BAD_ARG;
    memset(info, 0, sizeof(*info));

    fp = fopen(path, "rb");
    if (!fp) return ISURUS_TLS_TR_ERR_CERT;

    pem = (char *)malloc(ISURUS_TLS_TR_MAX_PEM_BYTES + 1u);
    der = (uint8_t *)malloc(ISURUS_TLS_TR_MAX_DER_BYTES);
    if (!pem || !der) {
        free(pem);
        free(der);
        (void)fclose(fp);
        return ISURUS_TLS_TR_ERR_OOM;
    }

    got = fread(pem, 1u, ISURUS_TLS_TR_MAX_PEM_BYTES, fp);
    (void)fclose(fp);
    if (got == 0u) {
        free(pem);
        free(der);
        return ISURUS_TLS_TR_ERR_CERT;
    }
    pem_len = got;
    pem[pem_len] = '\0';

    rc = isurus_x509_parse_pem(
        pem, pem_len, der, ISURUS_TLS_TR_MAX_DER_BYTES, &der_len, &cert
    );
    if (rc != ISURUS_X509_OK) {
        free(pem);
        free(der);
        return ISURUS_TLS_TR_ERR_CERT;
    }

    info->loaded = 1;
    info->version = cert.version;
    info->is_ca = cert.is_ca;
    info->not_before = cert.not_before;
    info->not_after = cert.not_after;
    info->san_dns_count = cert.san_dns_count;
    info->san_ip_count = cert.san_ip_count;
    info->der_len = der_len;

    if (cert.subject_cn.ptr && cert.subject_cn.len > 0u) {
        size_t n = cert.subject_cn.len;
        if (n >= sizeof(info->subject_cn)) n = sizeof(info->subject_cn) - 1u;
        memcpy(info->subject_cn, cert.subject_cn.ptr, n);
        info->subject_cn[n] = '\0';
    }
    if (cert.issuer_cn.ptr && cert.issuer_cn.len > 0u) {
        size_t n = cert.issuer_cn.len;
        if (n >= sizeof(info->issuer_cn)) n = sizeof(info->issuer_cn) - 1u;
        memcpy(info->issuer_cn, cert.issuer_cn.ptr, n);
        info->issuer_cn[n] = '\0';
    }

    free(pem);
    free(der);
    return ISURUS_TLS_TR_OK;
}

/* ============================================================================
 * Public Structs
 * ============================================================================ */

typedef struct {
    int initialized;
    int is_server;
    int verify_peer;
    int require_client_cert;
    int min_version;
    uint64_t reload_gen;
    char cert_path[ISURUS_TLS_TR_MAX_PATH];
    char key_path[ISURUS_TLS_TR_MAX_PATH];
    char ca_cert_path[ISURUS_TLS_TR_MAX_PATH];
    unsigned char alpn_wire[ISURUS_TLS_TR_MAX_ALPN_WIRE];
    size_t alpn_wire_len;
    isurus_tls_cert_info_t cert_info;
    isurus_tls_tr_rwlock_t lock;
#ifdef ISURUS_TLS_OPENSSL
    SSL_CTX *ssl_ctx;
#endif
} isurus_tls_ctx_t;

typedef struct {
    int initialized;
    int is_server;
    int peer_verified;
    int proto_version;
    isurus_tls_tr_sock_t fd;
    char alpn[ISURUS_TLS_TR_MAX_ALPN];
    char sni_hostname[ISURUS_TLS_TR_MAX_SNI];
#ifdef ISURUS_TLS_OPENSSL
    SSL *ssl;
#endif
} isurus_tls_conn_t;

/* ============================================================================
 * OpenSSL 3.x Backend
 * ============================================================================ */

#ifdef ISURUS_TLS_OPENSSL

static inline int isurus_tls_tr_alpn_select_cb(
    SSL *ssl,
    const unsigned char **out,
    unsigned char *outlen,
    const unsigned char *in,
    unsigned int inlen,
    void *arg
) {
    const isurus_tls_ctx_t *ctx = (const isurus_tls_ctx_t *)arg;
    unsigned char *chosen = NULL;
    unsigned char chosen_len = 0u;
    (void)ssl;
    if (!ctx || ctx->alpn_wire_len == 0u) return SSL_TLSEXT_ERR_NOACK;

    if (SSL_select_next_proto(
            &chosen,
            &chosen_len,
            ctx->alpn_wire,
            (unsigned int)ctx->alpn_wire_len,
            in,
            inlen
        ) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }

    *out = chosen;
    *outlen = chosen_len;
    return SSL_TLSEXT_ERR_OK;
}

static inline int isurus_tls_tr_sni_cb(SSL *ssl, int *ad, void *arg) {
    isurus_tls_conn_t *conn;
    const char *servername;
    (void)ad;
    (void)arg;
    if (!ssl) return SSL_TLSEXT_ERR_OK;
    conn = (isurus_tls_conn_t *)SSL_get_app_data(ssl);
    servername = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (conn && servername && servername[0] != '\0') {
        size_t n = strlen(servername);
        if (n >= sizeof(conn->sni_hostname)) n = sizeof(conn->sni_hostname) - 1u;
        memcpy(conn->sni_hostname, servername, n);
        conn->sni_hostname[n] = '\0';
    }
    return SSL_TLSEXT_ERR_OK;
}

static inline int isurus_tls_tr_build_ossl_ctx(
    isurus_tls_ctx_t *ctx,
    const char *cert_path,
    const char *key_path,
    const char *ca_cert_path,
    SSL_CTX **out_ssl_ctx
) {
    SSL_CTX *sc;
    int proto;

    if (!ctx || !out_ssl_ctx) return ISURUS_TLS_TR_ERR_BAD_ARG;
    *out_ssl_ctx = NULL;

    sc = SSL_CTX_new(ctx->is_server ? TLS_server_method() : TLS_client_method());
    if (!sc) return ISURUS_TLS_TR_ERR_CTX;

    proto = (ctx->min_version >= ISURUS_TLS_TR_V1_3) ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (SSL_CTX_set_min_proto_version(sc, proto) != 1) {
        SSL_CTX_free(sc);
        return ISURUS_TLS_TR_ERR_CTX;
    }

    SSL_CTX_set_options(sc, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);

    if (cert_path && cert_path[0] != '\0') {
        if (SSL_CTX_use_certificate_chain_file(sc, cert_path) != 1) {
            SSL_CTX_free(sc);
            return ISURUS_TLS_TR_ERR_CERT;
        }
        if (!key_path || key_path[0] == '\0') {
            SSL_CTX_free(sc);
            return ISURUS_TLS_TR_ERR_KEY;
        }
        if (SSL_CTX_use_PrivateKey_file(sc, key_path, SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(sc);
            return ISURUS_TLS_TR_ERR_KEY;
        }
        if (SSL_CTX_check_private_key(sc) != 1) {
            SSL_CTX_free(sc);
            return ISURUS_TLS_TR_ERR_KEY;
        }
    } else if (ctx->is_server) {
        SSL_CTX_free(sc);
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }

    if (ca_cert_path && ca_cert_path[0] != '\0') {
        if (SSL_CTX_load_verify_locations(sc, ca_cert_path, NULL) != 1) {
            SSL_CTX_free(sc);
            return ISURUS_TLS_TR_ERR_CERT;
        }
    } else if (!ctx->is_server && ctx->verify_peer) {
        if (SSL_CTX_set_default_verify_paths(sc) != 1) {
            SSL_CTX_free(sc);
            return ISURUS_TLS_TR_ERR_CERT;
        }
    }

    if (ctx->is_server) {
        if (ctx->require_client_cert) {
            SSL_CTX_set_verify(
                sc,
                SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                NULL
            );
        } else if (ca_cert_path && ca_cert_path[0] != '\0') {
            SSL_CTX_set_verify(sc, SSL_VERIFY_PEER, NULL);
        } else {
            SSL_CTX_set_verify(sc, SSL_VERIFY_NONE, NULL);
        }
        SSL_CTX_set_tlsext_servername_callback(sc, isurus_tls_tr_sni_cb);
        SSL_CTX_set_tlsext_servername_arg(sc, ctx);
        if (ctx->alpn_wire_len > 0u) {
            SSL_CTX_set_alpn_select_cb(sc, isurus_tls_tr_alpn_select_cb, ctx);
        }
    } else {
        SSL_CTX_set_verify(
            sc,
            ctx->verify_peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
            NULL
        );
        if (ctx->alpn_wire_len > 0u) {
            if (SSL_CTX_set_alpn_protos(
                    sc, ctx->alpn_wire, (unsigned int)ctx->alpn_wire_len
                ) != 0) {
                SSL_CTX_free(sc);
                return ISURUS_TLS_TR_ERR_CTX;
            }
        }
    }

    *out_ssl_ctx = sc;
    return ISURUS_TLS_TR_OK;
}

#endif /* ISURUS_TLS_OPENSSL */

/* ============================================================================
 * Context Lifecycle & Hot Reload API
 * ============================================================================ */

static inline int isurus_tls_ctx_init_server(
    isurus_tls_ctx_t *ctx,
    const char *cert_path,
    const char *key_path,
    const char *ca_cert_path,
    int require_client_cert,
    const char *alpn_csv,
    int min_version
) {
    const char *alpn = (alpn_csv && alpn_csv[0] != '\0') ? alpn_csv : "h2,http/1.1";
    int rc;

    if (!ctx) return ISURUS_TLS_TR_ERR_BAD_ARG;
    memset(ctx, 0, sizeof(*ctx));
    ctx->is_server = 1;
    ctx->require_client_cert = require_client_cert ? 1 : 0;
    ctx->verify_peer = (require_client_cert || (ca_cert_path && ca_cert_path[0] != '\0')) ? 1 : 0;
    ctx->min_version = (min_version >= ISURUS_TLS_TR_V1_3)
        ? ISURUS_TLS_TR_V1_3
        : ISURUS_TLS_TR_V1_2;

    if (isurus_tls_tr_copy_str(ctx->cert_path, sizeof(ctx->cert_path), cert_path) != 0 ||
        isurus_tls_tr_copy_str(ctx->key_path, sizeof(ctx->key_path), key_path) != 0 ||
        isurus_tls_tr_copy_str(ctx->ca_cert_path, sizeof(ctx->ca_cert_path), ca_cert_path) != 0) {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }

    rc = isurus_tls_tr_encode_alpn_csv(
        alpn, ctx->alpn_wire, sizeof(ctx->alpn_wire), &ctx->alpn_wire_len
    );
    if (rc != ISURUS_TLS_TR_OK) return rc;

    if (cert_path && cert_path[0] != '\0') {
        rc = isurus_tls_tr_inspect_pem_file(cert_path, &ctx->cert_info);
        if (rc != ISURUS_TLS_TR_OK) return rc;
    }

#ifdef ISURUS_TLS_OPENSSL
    if (!cert_path || cert_path[0] == '\0' || !key_path || key_path[0] == '\0') {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }
    rc = isurus_tls_tr_build_ossl_ctx(ctx, cert_path, key_path, ca_cert_path, &ctx->ssl_ctx);
    if (rc != ISURUS_TLS_TR_OK) return rc;
#endif

    if (isurus_tls_tr_rwlock_init(&ctx->lock) != 0) {
#ifdef ISURUS_TLS_OPENSSL
        SSL_CTX_free(ctx->ssl_ctx);
        ctx->ssl_ctx = NULL;
#endif
        return ISURUS_TLS_TR_ERR_CTX;
    }

    ctx->reload_gen = 1u;
    ctx->initialized = 1;
    return ISURUS_TLS_TR_OK;
}

static inline int isurus_tls_ctx_init_client(
    isurus_tls_ctx_t *ctx,
    const char *ca_cert_path,
    const char *client_cert_path,
    const char *client_key_path,
    const char *alpn_csv,
    int verify_peer,
    int min_version
) {
    int rc;

    if (!ctx) return ISURUS_TLS_TR_ERR_BAD_ARG;
    memset(ctx, 0, sizeof(*ctx));
    ctx->is_server = 0;
    ctx->verify_peer = verify_peer ? 1 : 0;
    ctx->min_version = (min_version >= ISURUS_TLS_TR_V1_3)
        ? ISURUS_TLS_TR_V1_3
        : ISURUS_TLS_TR_V1_2;

    if (isurus_tls_tr_copy_str(ctx->cert_path, sizeof(ctx->cert_path), client_cert_path) != 0 ||
        isurus_tls_tr_copy_str(ctx->key_path, sizeof(ctx->key_path), client_key_path) != 0 ||
        isurus_tls_tr_copy_str(ctx->ca_cert_path, sizeof(ctx->ca_cert_path), ca_cert_path) != 0) {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }

    if (alpn_csv && alpn_csv[0] != '\0') {
        rc = isurus_tls_tr_encode_alpn_csv(
            alpn_csv, ctx->alpn_wire, sizeof(ctx->alpn_wire), &ctx->alpn_wire_len
        );
        if (rc != ISURUS_TLS_TR_OK) return rc;
    }

    if (client_cert_path && client_cert_path[0] != '\0') {
        rc = isurus_tls_tr_inspect_pem_file(client_cert_path, &ctx->cert_info);
        if (rc != ISURUS_TLS_TR_OK) return rc;
    } else if (ca_cert_path && ca_cert_path[0] != '\0') {
        rc = isurus_tls_tr_inspect_pem_file(ca_cert_path, &ctx->cert_info);
        if (rc != ISURUS_TLS_TR_OK) return rc;
    }

#ifdef ISURUS_TLS_OPENSSL
    rc = isurus_tls_tr_build_ossl_ctx(
        ctx, client_cert_path, client_key_path, ca_cert_path, &ctx->ssl_ctx
    );
    if (rc != ISURUS_TLS_TR_OK) return rc;
#endif

    if (isurus_tls_tr_rwlock_init(&ctx->lock) != 0) {
#ifdef ISURUS_TLS_OPENSSL
        SSL_CTX_free(ctx->ssl_ctx);
        ctx->ssl_ctx = NULL;
#endif
        return ISURUS_TLS_TR_ERR_CTX;
    }

    ctx->reload_gen = 1u;
    ctx->initialized = 1;
    return ISURUS_TLS_TR_OK;
}

static inline int isurus_tls_ctx_reload_certs(
    isurus_tls_ctx_t *ctx,
    const char *cert_path,
    const char *key_path,
    const char *ca_cert_path
) {
    char next_ca[ISURUS_TLS_TR_MAX_PATH];
    isurus_tls_cert_info_t next_info;
    int rc;
#ifdef ISURUS_TLS_OPENSSL
    SSL_CTX *new_sc = NULL;
    SSL_CTX *old_sc = NULL;
#endif

    if (!ctx || !ctx->initialized) return ISURUS_TLS_TR_ERR_BAD_ARG;
    if (!cert_path || cert_path[0] == '\0' || !key_path || key_path[0] == '\0') {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }
    memset(&next_info, 0, sizeof(next_info));

    isurus_tls_tr_rdlock(&ctx->lock);
    if (ca_cert_path && ca_cert_path[0] != '\0') {
        rc = isurus_tls_tr_copy_str(next_ca, sizeof(next_ca), ca_cert_path);
    } else {
        rc = isurus_tls_tr_copy_str(next_ca, sizeof(next_ca), ctx->ca_cert_path);
    }
    isurus_tls_tr_rdunlock(&ctx->lock);
    if (rc != ISURUS_TLS_TR_OK) return rc;

    /* Validate new certificate PEM outside the write lock. */
    rc = isurus_tls_tr_inspect_pem_file(cert_path, &next_info);
    if (rc != ISURUS_TLS_TR_OK) return rc;

#ifdef ISURUS_TLS_OPENSSL
    rc = isurus_tls_tr_build_ossl_ctx(
        ctx, cert_path, key_path, next_ca[0] != '\0' ? next_ca : NULL, &new_sc
    );
    if (rc != ISURUS_TLS_TR_OK) return rc;
#endif

    /* Atomically swap context & metadata under write lock. */
    isurus_tls_tr_wrlock(&ctx->lock);
#ifdef ISURUS_TLS_OPENSSL
    old_sc = ctx->ssl_ctx;
    ctx->ssl_ctx = new_sc;
#endif
    (void)isurus_tls_tr_copy_str(ctx->cert_path, sizeof(ctx->cert_path), cert_path);
    (void)isurus_tls_tr_copy_str(ctx->key_path, sizeof(ctx->key_path), key_path);
    (void)isurus_tls_tr_copy_str(ctx->ca_cert_path, sizeof(ctx->ca_cert_path), next_ca);
    ctx->cert_info = next_info;
    ctx->reload_gen++;
    isurus_tls_tr_wrunlock(&ctx->lock);

#ifdef ISURUS_TLS_OPENSSL
    /* OpenSSL refcounts SSL_CTX; in-flight connections stay alive safely. */
    if (old_sc) SSL_CTX_free(old_sc);
#endif
    return ISURUS_TLS_TR_OK;
}

static inline void isurus_tls_ctx_free(isurus_tls_ctx_t *ctx) {
    if (!ctx || !ctx->initialized) return;
#ifdef ISURUS_TLS_OPENSSL
    if (ctx->ssl_ctx) {
        SSL_CTX_free(ctx->ssl_ctx);
        ctx->ssl_ctx = NULL;
    }
#endif
    isurus_tls_tr_rwlock_destroy(&ctx->lock);
    memset(ctx, 0, sizeof(*ctx));
}

/* ============================================================================
 * Handshake & Connection API
 * ============================================================================ */

static inline int isurus_tls_accept(
    isurus_tls_ctx_t *ctx,
    isurus_tls_tr_sock_t fd,
    isurus_tls_conn_t *conn
) {
    if (!ctx || !ctx->initialized || !ctx->is_server ||
        fd == ISURUS_TLS_TR_INVALID_SOCK || !conn) {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }
    memset(conn, 0, sizeof(*conn));
    conn->fd = fd;
    conn->is_server = 1;

#ifdef ISURUS_TLS_OPENSSL
    {
        SSL *ssl;
        const unsigned char *alpn_data = NULL;
        unsigned int alpn_len = 0u;
        const char *sni;
        X509 *peer_cert;

        isurus_tls_tr_rdlock(&ctx->lock);
        ssl = ctx->ssl_ctx ? SSL_new(ctx->ssl_ctx) : NULL;
        isurus_tls_tr_rdunlock(&ctx->lock);
        if (!ssl) return ISURUS_TLS_TR_ERR_CTX;

        (void)SSL_set_app_data(ssl, conn);
        if (SSL_set_fd(ssl, (int)fd) != 1) {
            SSL_free(ssl);
            return ISURUS_TLS_TR_ERR_SOCKET;
        }
        if (SSL_accept(ssl) != 1) {
            SSL_free(ssl);
            return ISURUS_TLS_TR_ERR_HANDSHAKE;
        }

        SSL_get0_alpn_selected(ssl, &alpn_data, &alpn_len);
        if (alpn_data && alpn_len > 0u) {
            size_t n = alpn_len;
            if (n >= sizeof(conn->alpn)) n = sizeof(conn->alpn) - 1u;
            memcpy(conn->alpn, alpn_data, n);
            conn->alpn[n] = '\0';
        }

        if (conn->sni_hostname[0] == '\0') {
            sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
            if (sni && sni[0] != '\0') {
                size_t n = strlen(sni);
                if (n >= sizeof(conn->sni_hostname)) n = sizeof(conn->sni_hostname) - 1u;
                memcpy(conn->sni_hostname, sni, n);
                conn->sni_hostname[n] = '\0';
            }
        }

        peer_cert = SSL_get1_peer_certificate(ssl);
        if (peer_cert) {
            conn->peer_verified = (SSL_get_verify_result(ssl) == X509_V_OK) ? 1 : 0;
            X509_free(peer_cert);
        } else {
            conn->peer_verified = 0;
        }

        conn->proto_version = SSL_version(ssl);
        conn->ssl = ssl;
    }
#else
    conn->peer_verified = 0;
    conn->proto_version = 0;
#endif

    conn->initialized = 1;
    return ISURUS_TLS_TR_OK;
}

static inline int isurus_tls_connect(
    isurus_tls_ctx_t *ctx,
    isurus_tls_tr_sock_t fd,
    const char *sni_hostname,
    isurus_tls_conn_t *conn
) {
    if (!ctx || !ctx->initialized || ctx->is_server ||
        fd == ISURUS_TLS_TR_INVALID_SOCK || !conn) {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }
    memset(conn, 0, sizeof(*conn));
    conn->fd = fd;
    conn->is_server = 0;
    if (sni_hostname && sni_hostname[0] != '\0') {
        if (isurus_tls_tr_copy_str(
                conn->sni_hostname, sizeof(conn->sni_hostname), sni_hostname
            ) != ISURUS_TLS_TR_OK) {
            return ISURUS_TLS_TR_ERR_BAD_ARG;
        }
    }

#ifdef ISURUS_TLS_OPENSSL
    {
        SSL *ssl;
        const unsigned char *alpn_data = NULL;
        unsigned int alpn_len = 0u;
        int is_ip = isurus_tls_tr_is_ip_literal(sni_hostname);

        isurus_tls_tr_rdlock(&ctx->lock);
        ssl = ctx->ssl_ctx ? SSL_new(ctx->ssl_ctx) : NULL;
        isurus_tls_tr_rdunlock(&ctx->lock);
        if (!ssl) return ISURUS_TLS_TR_ERR_CTX;

        /* RFC 6066: send SNI only for DNS hostnames, not IP literals. */
        if (sni_hostname && sni_hostname[0] != '\0' && !is_ip) {
            (void)SSL_set_tlsext_host_name(ssl, sni_hostname);
        }

        if (ctx->verify_peer) {
            if (!sni_hostname || sni_hostname[0] == '\0') {
                SSL_free(ssl);
                return ISURUS_TLS_TR_ERR_VERIFY;
            }
            X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
            if (is_ip) {
                if (X509_VERIFY_PARAM_set1_ip_asc(param, sni_hostname) != 1) {
                    SSL_free(ssl);
                    return ISURUS_TLS_TR_ERR_VERIFY;
                }
            } else {
                if (X509_VERIFY_PARAM_set1_host(
                        param, sni_hostname, strlen(sni_hostname)
                    ) != 1) {
                    SSL_free(ssl);
                    return ISURUS_TLS_TR_ERR_VERIFY;
                }
            }
        }

        if (SSL_set_fd(ssl, (int)fd) != 1) {
            SSL_free(ssl);
            return ISURUS_TLS_TR_ERR_SOCKET;
        }
        if (SSL_connect(ssl) != 1) {
            SSL_free(ssl);
            return ISURUS_TLS_TR_ERR_HANDSHAKE;
        }

        SSL_get0_alpn_selected(ssl, &alpn_data, &alpn_len);
        if (alpn_data && alpn_len > 0u) {
            size_t n = alpn_len;
            if (n >= sizeof(conn->alpn)) n = sizeof(conn->alpn) - 1u;
            memcpy(conn->alpn, alpn_data, n);
            conn->alpn[n] = '\0';
        }

        if (ctx->verify_peer) {
            X509 *peer_cert = SSL_get1_peer_certificate(ssl);
            if (peer_cert) {
                conn->peer_verified = (SSL_get_verify_result(ssl) == X509_V_OK) ? 1 : 0;
                X509_free(peer_cert);
            } else {
                conn->peer_verified = 0;
            }
        } else {
            conn->peer_verified = 0;
        }

        conn->proto_version = SSL_version(ssl);
        conn->ssl = ssl;
    }
#else
    conn->peer_verified = 0;
    conn->proto_version = 0;
#endif

    conn->initialized = 1;
    return ISURUS_TLS_TR_OK;
}

/* ============================================================================
 * Read / Write / Shutdown / Cleanup
 * ============================================================================ */

static inline int64_t isurus_tls_read(
    isurus_tls_conn_t *conn,
    void *buf,
    size_t len
) {
    if (!conn || !conn->initialized || (!buf && len > 0u)) {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }
    if (len == 0u) return 0;

#ifdef ISURUS_TLS_OPENSSL
    {
        int chunk = (len > (size_t)INT_MAX) ? INT_MAX : (int)len;
        int n = SSL_read(conn->ssl, buf, chunk);
        if (n > 0) return (int64_t)n;
        if (SSL_get_error(conn->ssl, n) == SSL_ERROR_ZERO_RETURN) return 0;
        return ISURUS_TLS_TR_ERR_IO;
    }
#else
    for (;;) {
#ifdef _WIN32
        int n = recv(conn->fd, (char *)buf,
                     (len > (size_t)INT_MAX) ? INT_MAX : (int)len, 0);
        if (n >= 0) return (int64_t)n;
        return ISURUS_TLS_TR_ERR_IO;
#else
        ssize_t n = recv(conn->fd, buf, len, 0);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        return ISURUS_TLS_TR_ERR_IO;
#endif
    }
#endif
}

static inline int64_t isurus_tls_write(
    isurus_tls_conn_t *conn,
    const void *buf,
    size_t len
) {
    size_t total = 0u;
    const unsigned char *p = (const unsigned char *)buf;
    if (!conn || !conn->initialized || (!buf && len > 0u)) {
        return ISURUS_TLS_TR_ERR_BAD_ARG;
    }

    while (total < len) {
        size_t rem = len - total;
#ifdef ISURUS_TLS_OPENSSL
        int chunk = (rem > (size_t)INT_MAX) ? INT_MAX : (int)rem;
        int n = SSL_write(conn->ssl, p + total, chunk);
        if (n <= 0) return ISURUS_TLS_TR_ERR_IO;
        total += (size_t)n;
#else
#ifdef _WIN32
        int chunk = (rem > (size_t)INT_MAX) ? INT_MAX : (int)rem;
        int n = send(conn->fd, (const char *)(p + total), chunk, 0);
        if (n <= 0) return ISURUS_TLS_TR_ERR_IO;
        total += (size_t)n;
#else
        int flags = 0;
        ssize_t n;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        n = send(conn->fd, p + total, rem, flags);
        if (n > 0) {
            total += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return ISURUS_TLS_TR_ERR_IO;
        }
#endif
#endif
    }
    return (int64_t)total;
}

static inline int isurus_tls_shutdown(isurus_tls_conn_t *conn) {
    if (!conn || !conn->initialized) return ISURUS_TLS_TR_ERR_BAD_ARG;
#ifdef ISURUS_TLS_OPENSSL
    if (conn->ssl) {
        int rc = SSL_shutdown(conn->ssl);
        if (rc == 0) {
            rc = SSL_shutdown(conn->ssl);
        }
        return rc >= 0 ? ISURUS_TLS_TR_OK : ISURUS_TLS_TR_ERR_IO;
    }
    return ISURUS_TLS_TR_OK;
#else
#ifdef _WIN32
    (void)shutdown(conn->fd, SD_SEND);
#else
    (void)shutdown(conn->fd, SHUT_WR);
#endif
    return ISURUS_TLS_TR_OK;
#endif
}

static inline void isurus_tls_conn_free(isurus_tls_conn_t *conn) {
    if (!conn) return;
#ifdef ISURUS_TLS_OPENSSL
    if (conn->ssl) {
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
#endif
    conn->initialized = 0;
    conn->fd = ISURUS_TLS_TR_INVALID_SOCK;
}

/* ============================================================================
 * Connection Metadata Getters
 * ============================================================================ */

static inline int isurus_tls_peer_verified(const isurus_tls_conn_t *conn) {
    if (!conn || !conn->initialized) return 0;
    return conn->peer_verified ? 1 : 0;
}

static inline const char *isurus_tls_alpn_selected(const isurus_tls_conn_t *conn) {
    if (!conn || !conn->initialized) return "";
    return conn->alpn;
}

static inline const char *isurus_tls_sni_hostname(const isurus_tls_conn_t *conn) {
    if (!conn || !conn->initialized) return "";
    return conn->sni_hostname;
}

static inline int isurus_tls_version(const isurus_tls_conn_t *conn) {
    if (!conn || !conn->initialized) return 0;
    return conn->proto_version;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_TLS_TRANSPORT_H */
