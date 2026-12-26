/*
 * test_tls_transport.c - Tests for runtime/isurus_tls_transport.h
 *
 * Dual-mode:
 *   - Default (zero-dep): context init, cert/key config, error handling,
 *     ALPN CSV encoding, TCP loopback passthrough roundtrip.
 *   - OpenSSL (-DISURUS_TLS_OPENSSL -lssl -lcrypto): real ephemeral CA +
 *     server + client cert generation, loopback TLS 1.3 handshake, ALPN "h2",
 *     SNI capture, mTLS verification, unauthenticated client rejection,
 *     encrypted read/write, and atomic hot cert reload.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "isurus_tls_transport.h"

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST_ASSERT(cond, msg) do {                                      \
    if (!(cond)) {                                                       \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);  \
        g_tests_failed++;                                                \
        return;                                                          \
    }                                                                    \
} while (0)

#define TEST_PASS(name) do {                                             \
    g_tests_passed++;                                                    \
    printf("PASS: %s\n", (name));                                        \
} while (0)

/* ============================================================================
 * Loopback TCP Socket Helpers
 * ============================================================================ */

static int make_listener(uint16_t *out_port) {
    int fd;
    struct sockaddr_in addr;
    socklen_t len = (socklen_t)sizeof(addr);
    int yes = 1;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, (socklen_t)sizeof(yes));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0 ||
        listen(fd, 8) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        (void)close(fd);
        return -1;
    }

    *out_port = ntohs(addr.sin_port);
    return fd;
}

static int connect_loopback(uint16_t port) {
    int fd;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int64_t read_exact(isurus_tls_conn_t *conn, void *buf, size_t n) {
    size_t got = 0u;
    unsigned char *p = (unsigned char *)buf;
    while (got < n) {
        int64_t r = isurus_tls_read(conn, p + got, n - got);
        if (r <= 0) return r;
        got += (size_t)r;
    }
    return (int64_t)got;
}

/* ============================================================================
 * Unit Tests (Both Modes)
 * ============================================================================ */

static void test_alpn_csv_encoding(void) {
    unsigned char wire[64];
    size_t wire_len = 0u;
    int rc;

    rc = isurus_tls_tr_encode_alpn_csv("h2, http/1.1", wire, sizeof(wire), &wire_len);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "encode h2,http/1.1 failed");
    TEST_ASSERT(wire_len == 12u, "unexpected wire length");
    TEST_ASSERT(wire[0] == 2u && wire[1] == 'h' && wire[2] == '2', "bad h2 entry");
    TEST_ASSERT(wire[3] == 8u && memcmp(wire + 4, "http/1.1", 8u) == 0, "bad http/1.1 entry");

    rc = isurus_tls_tr_encode_alpn_csv("", wire, sizeof(wire), &wire_len);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK && wire_len == 0u, "empty csv should yield 0 bytes");

    rc = isurus_tls_tr_encode_alpn_csv("h2,http/1.1", wire, 4u, &wire_len);
    TEST_ASSERT(rc == ISURUS_TLS_TR_ERR_BAD_ARG, "small buffer should fail");

    TEST_PASS("alpn_csv_encoding");
}

static void test_bad_args_and_errors(void) {
    isurus_tls_ctx_t ctx;
    isurus_tls_conn_t conn;
    char buf[16];

    TEST_ASSERT(isurus_tls_ctx_init_server(NULL, NULL, NULL, NULL, 0, NULL, 0) == ISURUS_TLS_TR_ERR_BAD_ARG,
                "null server ctx should fail");
    TEST_ASSERT(isurus_tls_ctx_init_client(NULL, NULL, NULL, NULL, NULL, 0, 0) == ISURUS_TLS_TR_ERR_BAD_ARG,
                "null client ctx should fail");
    TEST_ASSERT(isurus_tls_ctx_init_server(&ctx, "/nonexistent/cert.pem", "/nonexistent/key.pem",
                                           NULL, 0, "h2", ISURUS_TLS_TR_V1_3) == ISURUS_TLS_TR_ERR_CERT,
                "missing cert should return ERR_CERT");

    memset(&conn, 0, sizeof(conn));
    TEST_ASSERT(isurus_tls_read(&conn, buf, sizeof(buf)) == ISURUS_TLS_TR_ERR_BAD_ARG,
                "read on uninit conn should fail");
    TEST_ASSERT(isurus_tls_write(&conn, "hi", 2u) == ISURUS_TLS_TR_ERR_BAD_ARG,
                "write on uninit conn should fail");
    TEST_ASSERT(isurus_tls_shutdown(&conn) == ISURUS_TLS_TR_ERR_BAD_ARG,
                "shutdown on uninit conn should fail");
    TEST_ASSERT(isurus_tls_peer_verified(&conn) == 0, "uninit conn peer_verified should be 0");
    TEST_ASSERT(strcmp(isurus_tls_alpn_selected(&conn), "") == 0, "uninit conn alpn should be empty");
    TEST_ASSERT(strcmp(isurus_tls_sni_hostname(&conn), "") == 0, "uninit conn sni should be empty");

    TEST_PASS("bad_args_and_errors");
}

/* ============================================================================
 * Zero-Dependency Mode Tests
 * ============================================================================ */

#ifndef ISURUS_TLS_OPENSSL

typedef struct {
    int listen_fd;
    isurus_tls_ctx_t *srv_ctx;
    int server_rc;
    char received[128];
} nodep_srv_args_t;

static void *nodep_server_thread(void *arg) {
    nodep_srv_args_t *a = (nodep_srv_args_t *)arg;
    int cfd;
    isurus_tls_conn_t conn;
    static const char msg[] = "pong-nodep";

    cfd = accept(a->listen_fd, NULL, NULL);
    if (cfd < 0) {
        a->server_rc = -1;
        return NULL;
    }
    a->server_rc = isurus_tls_accept(a->srv_ctx, cfd, &conn);
    if (a->server_rc != ISURUS_TLS_TR_OK) {
        (void)close(cfd);
        return NULL;
    }
    if (read_exact(&conn, a->received, 10u) == 10) {
        a->received[10] = '\0';
        (void)isurus_tls_write(&conn, msg, strlen(msg));
    } else {
        a->server_rc = -2;
    }
    (void)isurus_tls_shutdown(&conn);
    isurus_tls_conn_free(&conn);
    (void)close(cfd);
    return NULL;
}

static void test_nodep_loopback_passthrough(void) {
    isurus_tls_ctx_t srv_ctx;
    isurus_tls_ctx_t cli_ctx;
    isurus_tls_conn_t cli_conn;
    nodep_srv_args_t args;
    pthread_t th;
    uint16_t port = 0u;
    int cfd;
    char resp[32];
    int rc;

    TEST_ASSERT(isurus_tls_is_openssl() == 0, "expected zero-dep mode");

    rc = isurus_tls_ctx_init_server(&srv_ctx, NULL, NULL, NULL, 0, "h2,http/1.1", ISURUS_TLS_TR_V1_3);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "nodep server init failed");
    TEST_ASSERT(srv_ctx.reload_gen == 1u, "initial reload_gen should be 1");

    rc = isurus_tls_ctx_init_client(&cli_ctx, NULL, NULL, NULL, "h2,http/1.1", 0, ISURUS_TLS_TR_V1_3);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "nodep client init failed");

    memset(&args, 0, sizeof(args));
    args.listen_fd = make_listener(&port);
    TEST_ASSERT(args.listen_fd >= 0, "make_listener failed");
    args.srv_ctx = &srv_ctx;

    TEST_ASSERT(pthread_create(&th, NULL, nodep_server_thread, &args) == 0, "pthread_create failed");

    cfd = connect_loopback(port);
    TEST_ASSERT(cfd >= 0, "connect_loopback failed");

    rc = isurus_tls_connect(&cli_ctx, cfd, "localhost", &cli_conn);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "nodep connect failed");
    TEST_ASSERT(isurus_tls_peer_verified(&cli_conn) == 0, "nodep peer_verified must be 0");
    TEST_ASSERT(strcmp(isurus_tls_sni_hostname(&cli_conn), "localhost") == 0, "sni mismatch");

    TEST_ASSERT(isurus_tls_write(&cli_conn, "ping-nodep", 10u) == 10, "write failed");
    memset(resp, 0, sizeof(resp));
    TEST_ASSERT(read_exact(&cli_conn, resp, 10u) == 10, "read failed");
    TEST_ASSERT(strcmp(resp, "pong-nodep") == 0, "response mismatch");

    (void)isurus_tls_shutdown(&cli_conn);
    isurus_tls_conn_free(&cli_conn);
    (void)close(cfd);

    (void)pthread_join(th, NULL);
    (void)close(args.listen_fd);

    TEST_ASSERT(args.server_rc == ISURUS_TLS_TR_OK, "server thread failed");
    TEST_ASSERT(strcmp(args.received, "ping-nodep") == 0, "server received mismatch");

    isurus_tls_ctx_free(&cli_ctx);
    isurus_tls_ctx_free(&srv_ctx);
    TEST_PASS("nodep_loopback_passthrough");
}

#endif /* !ISURUS_TLS_OPENSSL */

/* ============================================================================
 * OpenSSL 3.x Live TLS 1.3 + ALPN + SNI + mTLS + Hot Reload Tests
 * ============================================================================ */

#ifdef ISURUS_TLS_OPENSSL

static int run_cmd(const char *cmd) {
    return system(cmd);
}

static int generate_ephemeral_certs(const char *dir) {
    char cmd[2048];
    FILE *ext;
    char ext_path[512];

    snprintf(ext_path, sizeof(ext_path), "%s/srv_ext.cnf", dir);
    ext = fopen(ext_path, "wb");
    if (!ext) return -1;
    fputs("subjectAltName=DNS:localhost,IP:127.0.0.1\n", ext);
    fputs("extendedKeyUsage=serverAuth\n", ext);
    (void)fclose(ext);

    /* CA key + self-signed CA cert */
    snprintf(cmd, sizeof(cmd),
             "openssl req -x509 -newkey rsa:2048 -nodes "
             "-keyout '%s/ca.key' -out '%s/ca.crt' -days 2 "
             "-subj '/CN=IsurusTestCA' >/dev/null 2>&1", dir, dir);
    if (run_cmd(cmd) != 0) return -1;

    /* Server cert #1 */
    snprintf(cmd, sizeof(cmd),
             "openssl req -newkey rsa:2048 -nodes "
             "-keyout '%s/srv1.key' -out '%s/srv1.csr' "
             "-subj '/CN=localhost' >/dev/null 2>&1", dir, dir);
    if (run_cmd(cmd) != 0) return -1;
    snprintf(cmd, sizeof(cmd),
             "openssl x509 -req -in '%s/srv1.csr' -CA '%s/ca.crt' -CAkey '%s/ca.key' "
             "-CAcreateserial -out '%s/srv1.crt' -days 2 -extfile '%s/srv_ext.cnf' >/dev/null 2>&1",
             dir, dir, dir, dir, dir);
    if (run_cmd(cmd) != 0) return -1;

    /* Server cert #2 (for hot reload test) */
    snprintf(cmd, sizeof(cmd),
             "openssl req -newkey rsa:2048 -nodes "
             "-keyout '%s/srv2.key' -out '%s/srv2.csr' "
             "-subj '/CN=localhost' >/dev/null 2>&1", dir, dir);
    if (run_cmd(cmd) != 0) return -1;
    snprintf(cmd, sizeof(cmd),
             "openssl x509 -req -in '%s/srv2.csr' -CA '%s/ca.crt' -CAkey '%s/ca.key' "
             "-CAcreateserial -out '%s/srv2.crt' -days 2 -extfile '%s/srv_ext.cnf' >/dev/null 2>&1",
             dir, dir, dir, dir, dir);
    if (run_cmd(cmd) != 0) return -1;

    /* Client cert for mTLS */
    snprintf(cmd, sizeof(cmd),
             "openssl req -newkey rsa:2048 -nodes "
             "-keyout '%s/cli.key' -out '%s/cli.csr' "
             "-subj '/CN=isurus-client' >/dev/null 2>&1", dir, dir);
    if (run_cmd(cmd) != 0) return -1;
    snprintf(cmd, sizeof(cmd),
             "openssl x509 -req -in '%s/cli.csr' -CA '%s/ca.crt' -CAkey '%s/ca.key' "
             "-CAcreateserial -out '%s/cli.crt' -days 2 >/dev/null 2>&1",
             dir, dir, dir, dir);
    if (run_cmd(cmd) != 0) return -1;

    return 0;
}

typedef struct {
    int listen_fd;
    isurus_tls_ctx_t *srv_ctx;
    int server_rc;
    int peer_verified;
    int proto_version;
    char alpn[ISURUS_TLS_TR_MAX_ALPN];
    char sni[ISURUS_TLS_TR_MAX_SNI];
    char received[128];
} ossl_srv_args_t;

static void *ossl_server_accept_once(void *arg) {
    ossl_srv_args_t *a = (ossl_srv_args_t *)arg;
    int cfd;
    isurus_tls_conn_t conn;
    static const char reply[] = "tls13-pong";

    cfd = accept(a->listen_fd, NULL, NULL);
    if (cfd < 0) {
        a->server_rc = -1;
        return NULL;
    }

    a->server_rc = isurus_tls_accept(a->srv_ctx, cfd, &conn);
    if (a->server_rc != ISURUS_TLS_TR_OK) {
        (void)close(cfd);
        return NULL;
    }

    a->peer_verified = isurus_tls_peer_verified(&conn);
    a->proto_version = isurus_tls_version(&conn);
    snprintf(a->alpn, sizeof(a->alpn), "%s", isurus_tls_alpn_selected(&conn));
    snprintf(a->sni, sizeof(a->sni), "%s", isurus_tls_sni_hostname(&conn));

    if (read_exact(&conn, a->received, 10u) == 10) {
        a->received[10] = '\0';
        (void)isurus_tls_write(&conn, reply, strlen(reply));
    } else {
        a->server_rc = ISURUS_TLS_TR_ERR_IO;
    }

    (void)isurus_tls_shutdown(&conn);
    isurus_tls_conn_free(&conn);
    (void)close(cfd);
    return NULL;
}

static void test_openssl_tls13_mtls_alpn_sni_and_reload(void) {
    char dir_tmpl[] = "/tmp/tls_test_XXXXXX";
    char *dir;
    char ca_crt[512], srv1_crt[512], srv1_key[512];
    char srv2_crt[512], srv2_key[512], cli_crt[512], cli_key[512];
    char rm_cmd[600];
    isurus_tls_ctx_t srv_ctx;
    isurus_tls_ctx_t cli_ctx;
    isurus_tls_ctx_t no_cert_cli;
    isurus_tls_conn_t cli_conn;
    ossl_srv_args_t args;
    pthread_t th;
    uint16_t port = 0u;
    int listen_fd;
    int cfd;
    char resp[32];
    int rc;

    TEST_ASSERT(isurus_tls_is_openssl() == 1, "expected OpenSSL mode");

    dir = mkdtemp(dir_tmpl);
    TEST_ASSERT(dir != NULL, "mkdtemp failed");
    TEST_ASSERT(generate_ephemeral_certs(dir) == 0, "ephemeral cert generation failed");

    snprintf(ca_crt, sizeof(ca_crt), "%s/ca.crt", dir);
    snprintf(srv1_crt, sizeof(srv1_crt), "%s/srv1.crt", dir);
    snprintf(srv1_key, sizeof(srv1_key), "%s/srv1.key", dir);
    snprintf(srv2_crt, sizeof(srv2_crt), "%s/srv2.crt", dir);
    snprintf(srv2_key, sizeof(srv2_key), "%s/srv2.key", dir);
    snprintf(cli_crt, sizeof(cli_crt), "%s/cli.crt", dir);
    snprintf(cli_key, sizeof(cli_key), "%s/cli.key", dir);

    rc = isurus_tls_ctx_init_server(
        &srv_ctx, srv1_crt, srv1_key, ca_crt, 1, "h2,http/1.1", ISURUS_TLS_TR_V1_3
    );
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "server ctx init failed");
    TEST_ASSERT(srv_ctx.cert_info.loaded == 1, "server cert_info should be loaded");

    rc = isurus_tls_ctx_init_client(
        &cli_ctx, ca_crt, cli_crt, cli_key, "h2,http/1.1", 1, ISURUS_TLS_TR_V1_3
    );
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "client ctx init failed");

    listen_fd = make_listener(&port);
    TEST_ASSERT(listen_fd >= 0, "make_listener failed");

    /* 1. Full mTLS TLS 1.3 + ALPN h2 + SNI handshake */
    memset(&args, 0, sizeof(args));
    args.listen_fd = listen_fd;
    args.srv_ctx = &srv_ctx;
    TEST_ASSERT(pthread_create(&th, NULL, ossl_server_accept_once, &args) == 0, "pthread_create 1 failed");

    cfd = connect_loopback(port);
    TEST_ASSERT(cfd >= 0, "connect_loopback 1 failed");
    rc = isurus_tls_connect(&cli_ctx, cfd, "localhost", &cli_conn);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "mTLS connect failed");
    TEST_ASSERT(isurus_tls_version(&cli_conn) == ISURUS_TLS_TR_V1_3, "expected TLS 1.3");
    TEST_ASSERT(isurus_tls_peer_verified(&cli_conn) == 1, "client should verify server cert");
    TEST_ASSERT(strcmp(isurus_tls_alpn_selected(&cli_conn), "h2") == 0, "client ALPN should be h2");
    TEST_ASSERT(strcmp(isurus_tls_sni_hostname(&cli_conn), "localhost") == 0, "client SNI mismatch");

    TEST_ASSERT(isurus_tls_write(&cli_conn, "tls13-ping", 10u) == 10, "encrypted write failed");
    memset(resp, 0, sizeof(resp));
    TEST_ASSERT(read_exact(&cli_conn, resp, 10u) == 10, "encrypted read failed");
    TEST_ASSERT(strcmp(resp, "tls13-pong") == 0, "decrypted payload mismatch");

    (void)isurus_tls_shutdown(&cli_conn);
    isurus_tls_conn_free(&cli_conn);
    (void)close(cfd);
    (void)pthread_join(th, NULL);

    TEST_ASSERT(args.server_rc == ISURUS_TLS_TR_OK, "server accept 1 failed");
    TEST_ASSERT(args.proto_version == ISURUS_TLS_TR_V1_3, "server expected TLS 1.3");
    TEST_ASSERT(args.peer_verified == 1, "server should verify client mTLS cert");
    TEST_ASSERT(strcmp(args.alpn, "h2") == 0, "server ALPN should be h2");
    TEST_ASSERT(strcmp(args.sni, "localhost") == 0, "server SNI should capture localhost");
    TEST_ASSERT(strcmp(args.received, "tls13-ping") == 0, "server decrypted payload mismatch");

    /* 2. Reject client without mTLS certificate */
    rc = isurus_tls_ctx_init_client(&no_cert_cli, ca_crt, NULL, NULL, "h2", 1, ISURUS_TLS_TR_V1_3);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "no-cert client ctx init failed");

    memset(&args, 0, sizeof(args));
    args.listen_fd = listen_fd;
    args.srv_ctx = &srv_ctx;
    TEST_ASSERT(pthread_create(&th, NULL, ossl_server_accept_once, &args) == 0, "pthread_create 2 failed");

    cfd = connect_loopback(port);
    TEST_ASSERT(cfd >= 0, "connect_loopback 2 failed");
    rc = isurus_tls_connect(&no_cert_cli, cfd, "localhost", &cli_conn);
    if (rc == ISURUS_TLS_TR_OK) {
        /* In TLS 1.3, server alert for missing client cert arrives after client finishes flight. */
        char tmp[8];
        int64_t r = isurus_tls_read(&cli_conn, tmp, sizeof(tmp));
        TEST_ASSERT(r < 0, "expected server to reject client without mTLS cert");
        isurus_tls_conn_free(&cli_conn);
    }
    (void)close(cfd);
    (void)pthread_join(th, NULL);
    TEST_ASSERT(args.server_rc != ISURUS_TLS_TR_OK, "server must reject unauthenticated client");
    isurus_tls_ctx_free(&no_cert_cli);

    /* 3. Atomic hot cert reload (srv1 -> srv2) + new TLS 1.3 mTLS handshake */
    TEST_ASSERT(srv_ctx.reload_gen == 1u, "reload_gen before reload should be 1");
    rc = isurus_tls_ctx_reload_certs(&srv_ctx, srv2_crt, srv2_key, NULL);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "hot cert reload failed");
    TEST_ASSERT(srv_ctx.reload_gen == 2u, "reload_gen after reload should be 2");

    memset(&args, 0, sizeof(args));
    args.listen_fd = listen_fd;
    args.srv_ctx = &srv_ctx;
    TEST_ASSERT(pthread_create(&th, NULL, ossl_server_accept_once, &args) == 0, "pthread_create 3 failed");

    cfd = connect_loopback(port);
    TEST_ASSERT(cfd >= 0, "connect_loopback 3 failed");
    rc = isurus_tls_connect(&cli_ctx, cfd, "localhost", &cli_conn);
    TEST_ASSERT(rc == ISURUS_TLS_TR_OK, "post-reload mTLS connect failed");
    TEST_ASSERT(isurus_tls_version(&cli_conn) == ISURUS_TLS_TR_V1_3, "post-reload expected TLS 1.3");
    TEST_ASSERT(isurus_tls_peer_verified(&cli_conn) == 1, "post-reload verify failed");
    TEST_ASSERT(isurus_tls_write(&cli_conn, "tls13-ping", 10u) == 10, "post-reload write failed");
    memset(resp, 0, sizeof(resp));
    TEST_ASSERT(read_exact(&cli_conn, resp, 10u) == 10, "post-reload read failed");
    TEST_ASSERT(strcmp(resp, "tls13-pong") == 0, "post-reload payload mismatch");

    (void)isurus_tls_shutdown(&cli_conn);
    isurus_tls_conn_free(&cli_conn);
    (void)close(cfd);
    (void)pthread_join(th, NULL);
    TEST_ASSERT(args.server_rc == ISURUS_TLS_TR_OK && args.peer_verified == 1,
                "post-reload server accept failed");

    (void)close(listen_fd);
    isurus_tls_ctx_free(&cli_ctx);
    isurus_tls_ctx_free(&srv_ctx);

    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", dir);
    (void)run_cmd(rm_cmd);

    TEST_PASS("openssl_tls13_mtls_alpn_sni_and_reload");
}

#endif /* ISURUS_TLS_OPENSSL */

int main(void) {
    printf("=== isurus_tls_transport tests (%s mode) ===\n",
           isurus_tls_is_openssl() ? "OpenSSL" : "zero-dep");

    test_alpn_csv_encoding();
    test_bad_args_and_errors();

#ifdef ISURUS_TLS_OPENSSL
    test_openssl_tls13_mtls_alpn_sni_and_reload();
#else
    test_nodep_loopback_passthrough();
#endif

    printf("=== Results: %d passed, %d failed ===\n", g_tests_passed, g_tests_failed);
    return g_tests_failed == 0 ? 0 : 1;
}
