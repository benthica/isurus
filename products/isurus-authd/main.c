/*
 * main.c — isurus-authd: Turnkey Zero-Trust Identity Provider Daemon
 *
 * Usage:
 *   ./isurus-authd --self-test
 *   ./isurus-authd --port 8080 [--data-dir /var/lib/isurus-authd]
 *
 * HTTP/1.1 Endpoints:
 *   GET  /                                  Service metadata JSON
 *   GET  /health                            Health check + runtime counters
 *   GET  /.well-known/jwks.json             RFC 7517 Ed25519 JWKS public keyring
 *   GET  /.well-known/openid-configuration  OIDC Discovery metadata
 *   POST /oauth/refresh                     RFC 9700 refresh token rotation & reuse detection
 *   POST /oauth/revoke                      Revoke refresh token family or JWT JTI
 *   POST /oauth/introspect                  RFC 7662 token introspection
 *   POST /token/verify                      Validate JWT in request body (raw or "Bearer ...")
 *   POST /mtls/verify?host=...              Verify PEM X.509 certificate in request body
 *   GET  /authz/check?tenant=...&user=...&role=...&dept=...&rtenant=...&resource=...&action=...&env=...&mtls=...
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "authd_core.h"

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void send_http_response(
    int fd,
    int status,
    const char *reason,
    const char *content_type,
    const char *body,
    size_t body_len
) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n"
                        "X-Content-Type-Options: nosniff\r\n"
                        "Cache-Control: no-store\r\n\r\n",
                        status, reason, content_type, body_len);
    if (hlen > 0) {
        ssize_t w;
        size_t sent = 0u;
        while (sent < (size_t)hlen) {
            w = write(fd, hdr + sent, (size_t)hlen - sent);
            if (w <= 0) return;
            sent += (size_t)w;
        }
    }
    if (body && body_len > 0u) {
        ssize_t w;
        size_t sent = 0u;
        while (sent < body_len) {
            w = write(fd, body + sent, body_len - sent);
            if (w <= 0) return;
            sent += (size_t)w;
        }
    }
}

static int query_get(const char *query, const char *key, char *out, size_t cap) {
    size_t klen;
    const char *p = query;
    if (!query || !key || !out || cap == 0u) return 0;
    out[0] = '\0';
    klen = strlen(key);
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1u;
            size_t i = 0u;
            while (val[i] && val[i] != '&' && i + 1u < cap) {
                out[i] = val[i];
                i++;
            }
            out[i] = '\0';
            return 1;
        }
        while (*p && *p != '&') p++;
        if (*p == '&') p++;
    }
    return 0;
}

static void trim_ws_inplace(const char **ptr, size_t *len) {
    const char *p = *ptr;
    size_t n = *len;
    while (n > 0u && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
        n--;
    }
    while (n > 0u && (p[n - 1u] == ' ' || p[n - 1u] == '\t' ||
                      p[n - 1u] == '\r' || p[n - 1u] == '\n')) {
        n--;
    }
    *ptr = p;
    *len = n;
}

static void handle_client(int fd, authd_state_t *s) {
    char req[16384];
    ssize_t nread = read(fd, req, sizeof(req) - 1u);
    char method[16], target[512], path[256], query[256];
    const char *hdr_end;
    const char *body = "";
    size_t body_len = 0u;
    const char *qmark;
    char resp[AUTHD_MAX_JWKS_LEN];
    int n;

    if (nread <= 0) return;
    req[nread] = '\0';

    method[0] = '\0';
    target[0] = '\0';
    if (sscanf(req, "%15s %511s", method, target) != 2) {
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"error\":\"malformed request line\"}", 34u);
        return;
    }

    qmark = strchr(target, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - target);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1u;
        memcpy(path, target, plen);
        path[plen] = '\0';
        authd_str_copy(query, sizeof(query), qmark + 1);
    } else {
        authd_str_copy(path, sizeof(path), target);
        query[0] = '\0';
    }

    hdr_end = strstr(req, "\r\n\r\n");
    if (hdr_end) {
        body = hdr_end + 4;
        body_len = (size_t)(req + nread - body);
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        n = snprintf(resp, sizeof(resp),
                     "{\"service\":\"isurus-authd\",\"issuer\":\"%s\",\"rp_id\":\"%s\","
                     "\"active_kid\":\"%s\",\"persistent\":%s,\"endpoints\":[\"/health\","
                     "\"/.well-known/jwks.json\",\"/.well-known/openid-configuration\","
                     "\"/oauth/refresh\",\"/oauth/revoke\",\"/oauth/introspect\","
                     "\"/token/verify\",\"/mtls/verify\",\"/authz/check\"]}",
                     s->issuer, s->rp_id, s->active_kid,
                     s->store.persistent ? "true" : "false");
        send_http_response(fd, 200, "OK", "application/json", resp, (n > 0) ? (size_t)n : 0u);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        n = snprintf(resp, sizeof(resp),
                     "{\"status\":\"ok\",\"logins_passkey\":%llu,"
                     "\"logins_oauth_pkce\":%llu,\"totp_verifications\":%llu,"
                     "\"mtls_verifications\":%llu,\"tokens_issued\":%llu,"
                     "\"tokens_verified\":%llu,\"authz_allows\":%llu,\"authz_denies\":%llu,"
                     "\"refresh_issued\":%llu,\"refresh_rotated\":%llu,"
                     "\"refresh_reuse_attacks\":%llu,\"jtis_revoked\":%llu,"
                     "\"lockouts_triggered\":%llu}",
                     (unsigned long long)s->stats.logins_passkey,
                     (unsigned long long)s->stats.logins_oauth_pkce,
                     (unsigned long long)s->stats.totp_verifications,
                     (unsigned long long)s->stats.mtls_verifications,
                     (unsigned long long)s->stats.tokens_issued,
                     (unsigned long long)s->stats.tokens_verified,
                     (unsigned long long)s->stats.authz_allows,
                     (unsigned long long)s->stats.authz_denies,
                     (unsigned long long)s->store.refresh_issued,
                     (unsigned long long)s->store.refresh_rotated,
                     (unsigned long long)s->store.refresh_reuse_attacks,
                     (unsigned long long)s->store.jtis_revoked,
                     (unsigned long long)s->store.lockouts_triggered);
        send_http_response(fd, 200, "OK", "application/json", resp, (n > 0) ? (size_t)n : 0u);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/.well-known/jwks.json") == 0) {
        size_t jlen = 0u;
        int rc = authd_jwks_json(s, resp, sizeof(resp), &jlen);
        if (rc != AUTHD_OK) {
            send_http_response(fd, 500, "Internal Server Error", "application/json",
                               "{\"error\":\"jwks serialization failed\"}", 37u);
            return;
        }
        send_http_response(fd, 200, "OK", "application/json", resp, jlen);
        return;
    }

    {
        int status = 200;
        const char *reason = "OK";
        size_t rlen = 0u;
        trim_ws_inplace(&body, &body_len);
        if (authd_http_handle_oauth_route(s, method, path, body, (int64_t)time(NULL),
                                          &status, &reason, resp, sizeof(resp), &rlen)) {
            send_http_response(fd, status, reason, "application/json", resp, rlen);
            return;
        }
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/token/verify") == 0) {
        isurus_jwt_header hdr;
        isurus_jwt_claims cl;
        char aud[128];
        int rc;
        trim_ws_inplace(&body, &body_len);
        if (body_len > 7u && strncmp(body, "Bearer ", 7u) == 0) {
            body += 7u;
            body_len -= 7u;
        }
        if (!query_get(query, "aud", aud, sizeof(aud))) aud[0] = '\0';
        rc = authd_verify_jwt(s, body, body_len, aud[0] ? aud : NULL,
                              (int64_t)time(NULL), &hdr, &cl);
        if (rc != AUTHD_OK) {
            n = snprintf(resp, sizeof(resp), "{\"valid\":false,\"error\":\"%s\"}",
                         authd_strerror(rc));
            send_http_response(fd, 401, "Unauthorized", "application/json", resp, (size_t)n);
            return;
        }
        n = snprintf(resp, sizeof(resp),
                     "{\"valid\":true,\"kid\":\"%s\",\"alg\":\"%s\",\"sub\":\"%s\",\"iss\":\"%s\"}",
                     hdr.kid, hdr.alg_str, cl.sub, cl.iss);
        send_http_response(fd, 200, "OK", "application/json", resp, (size_t)n);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/mtls/verify") == 0) {
        uint8_t der[4096];
        size_t der_len = 0u;
        char host[256];
        isurus_x509_cert cert;
        int rc;
        if (!query_get(query, "host", host, sizeof(host))) host[0] = '\0';
        rc = authd_verify_mtls_pem(s, body, body_len, der, sizeof(der), &der_len,
                                   (int64_t)time(NULL), host[0] ? host : NULL,
                                   NULL, 0u, &cert);
        if (rc != AUTHD_OK) {
            n = snprintf(resp, sizeof(resp), "{\"verified\":false,\"error\":\"%s\"}",
                         authd_strerror(rc));
            send_http_response(fd, 403, "Forbidden", "application/json", resp, (size_t)n);
            return;
        }
        n = snprintf(resp, sizeof(resp),
                     "{\"verified\":true,\"der_len\":%zu,\"not_before\":%lld,\"not_after\":%lld}",
                     der_len, (long long)cert.not_before, (long long)cert.not_after);
        send_http_response(fd, 200, "OK", "application/json", resp, (size_t)n);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/authz/check") == 0) {
        char tenant[64], user[64], role[64], dept[64];
        char rtenant[64], res_name[64], action[64], res_env[32], mtls[16];
        isurus_authz_decision_t dec;
        query_get(query, "tenant", tenant, sizeof(tenant));
        query_get(query, "user", user, sizeof(user));
        query_get(query, "role", role, sizeof(role));
        query_get(query, "dept", dept, sizeof(dept));
        query_get(query, "rtenant", rtenant, sizeof(rtenant));
        query_get(query, "resource", res_name, sizeof(res_name));
        query_get(query, "action", action, sizeof(action));
        query_get(query, "env", res_env, sizeof(res_env));
        query_get(query, "mtls", mtls, sizeof(mtls));
        dec = authd_authorize(s, tenant, user, role, dept,
                              rtenant[0] ? rtenant : tenant,
                              res_name, user, res_env, action, mtls);
        n = snprintf(resp, sizeof(resp),
                     "{\"allowed\":%s,\"reason\":\"%s\",\"matched_role\":\"%s\","
                     "\"matched_rule\":\"%s\"}",
                     dec.allowed ? "true" : "false",
                     isurus_authz_reason_name(dec.reason_code),
                     dec.matched_role, dec.matched_rule_id);
        send_http_response(fd, dec.allowed ? 200 : 403,
                           dec.allowed ? "OK" : "Forbidden",
                           "application/json", resp, (size_t)n);
        return;
    }

    send_http_response(fd, 404, "Not Found", "application/json",
                       "{\"error\":\"not found\"}", 21u);
}

int main(int argc, char **argv) {
    int port = 8080;
    int self_test = 0;
    const char *data_dir = NULL;
    int i;
    authd_state_t *s;
    int lfd, opt = 1;
    struct sockaddr_in addr;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
            if (port <= 0 || port > 65535) {
                fprintf(stderr, "invalid port: %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--self-test] [--port <N>] [--data-dir <path>]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (self_test) {
        int rc = authd_self_test();
        if (rc == 0) {
            printf("isurus-authd --self-test: PASS (passkey+signCount, oauth2+pkce+csrf+totp, jwt+jwks, x509-mtls, rbac+abac)\n");
            return 0;
        }
        fprintf(stderr, "isurus-authd --self-test: FAIL (step %d)\n", rc);
        return 1;
    }

    s = (authd_state_t *)calloc(1u, sizeof(*s));
    if (!s) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (authd_demo_seed(s) != AUTHD_OK) {
        fprintf(stderr, "failed to initialize authd state\n");
        free(s);
        return 1;
    }
    if (data_dir) {
        int rc = authd_open_store(s, data_dir);
        if (rc != AUTHD_OK) {
            fprintf(stderr, "failed to open data-dir %s: %s\n", data_dir, authd_strerror(rc));
            authd_wipe(s);
            free(s);
            return 1;
        }
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGPIPE, SIG_IGN);

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket");
        authd_wipe(s);
        free(s);
        return 1;
    }
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, (socklen_t)sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(lfd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) < 0) {
        perror("bind");
        close(lfd);
        authd_wipe(s);
        free(s);
        return 1;
    }
    if (listen(lfd, 32) < 0) {
        perror("listen");
        close(lfd);
        authd_wipe(s);
        free(s);
        return 1;
    }

    printf("isurus-authd listening on http://127.0.0.1:%d (kid=%s, data_dir=%s)\n",
           port, s->active_kid, data_dir ? data_dir : "memory");
    fflush(stdout);

    while (!g_stop) {
        struct sockaddr_in caddr;
        socklen_t clen = (socklen_t)sizeof(caddr);
        int cfd = accept(lfd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_client(cfd, s);
        close(cfd);
    }

    if (s->store.persistent) {
        (void)authd_save_snapshot(s);
    }
    close(lfd);
    authd_wipe(s);
    free(s);
    return 0;
}
