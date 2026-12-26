#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "kv_server.h"

static volatile sig_atomic_t g_kv_stop = 0;

static void kv_on_signal(int sig) {
    (void)sig;
    g_kv_stop = 1;
}

static int kv_write_all(int fd, const char* buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void kv_handle_client(isurus_kv_server_t* srv, int cfd) {
    uint8_t* in_buf = NULL;
    size_t in_len = 0u;
    size_t in_cap = 0u;
    uint8_t tmp[4096];

    while (!g_kv_stop) {
        ssize_t n = recv(cfd, tmp, sizeof(tmp), 0);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (in_len + (size_t)n > in_cap) {
            size_t new_cap = (in_cap == 0u) ? 4096u : in_cap * 2u;
            uint8_t* next;
            while (new_cap < in_len + (size_t)n) {
                new_cap *= 2u;
            }
            next = (uint8_t*)realloc(in_buf, new_cap);
            if (!next) {
                break;
            }
            in_buf = next;
            in_cap = new_cap;
        }
        memcpy(in_buf + in_len, tmp, (size_t)n);
        in_len += (size_t)n;

        while (in_len > 0u) {
            isurus_kv_outbuf_t out;
            size_t consumed = 0u;
            int rc;
            isurus_kv_outbuf_init(&out);
            rc = isurus_kv_dispatch_resp(srv, in_buf, in_len, &consumed, &out);
            if (rc == ISURUS_RESP_INCOMPLETE) {
                isurus_kv_outbuf_free(&out);
                break;
            }
            if (out.len > 0u) {
                if (kv_write_all(cfd, out.data, out.len) != 0) {
                    isurus_kv_outbuf_free(&out);
                    free(in_buf);
                    return;
                }
            }
            isurus_kv_outbuf_free(&out);
            if (consumed == 0u || consumed > in_len) {
                in_len = 0u;
                break;
            }
            if (consumed < in_len) {
                memmove(in_buf, in_buf + consumed, in_len - consumed);
            }
            in_len -= consumed;
        }
    }
    free(in_buf);
}

static int kv_run_tcp_server(int port) {
    isurus_kv_server_t srv;
    struct sockaddr_in addr;
    int sfd;
    int opt = 1;

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "isurus-kv: invalid port %d\n", port);
        return 1;
    }
    if (isurus_kv_server_init(&srv, ISURUS_KV_DEFAULT_LZ4_THRESH, NULL, 0u) != ISURUS_KV_OK) {
        fprintf(stderr, "isurus-kv: failed to initialize server\n");
        return 1;
    }

    sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        isurus_kv_server_free(&srv);
        return 1;
    }
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, (socklen_t)sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr*)&addr, (socklen_t)sizeof(addr)) != 0) {
        perror("bind");
        close(sfd);
        isurus_kv_server_free(&srv);
        return 1;
    }
    if (listen(sfd, 16) != 0) {
        perror("listen");
        close(sfd);
        isurus_kv_server_free(&srv);
        return 1;
    }

    signal(SIGINT, kv_on_signal);
    signal(SIGTERM, kv_on_signal);
    printf("isurus-kv listening on 127.0.0.1:%d (RESP3)\n", port);
    fflush(stdout);

    while (!g_kv_stop) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        kv_handle_client(&srv, cfd);
        close(cfd);
    }

    close(sfd);
    isurus_kv_server_free(&srv);
    return 0;
}

static int kv_encode_resp_cmd(const char* const* parts,
                              size_t nparts,
                              isurus_kv_outbuf_t* out) {
    size_t i;
    int rc = isurus_kv_resp_array_hdr(out, nparts);
    if (rc != ISURUS_KV_OK) return rc;
    for (i = 0u; i < nparts; i++) {
        rc = isurus_kv_resp_bulk(out, parts[i], strlen(parts[i]));
        if (rc != ISURUS_KV_OK) return rc;
    }
    return ISURUS_KV_OK;
}

static int kv_self_test_exec(isurus_kv_server_t* srv,
                             const char* const* parts,
                             size_t nparts,
                             isurus_kv_outbuf_t* resp) {
    isurus_kv_outbuf_t req;
    size_t consumed = 0u;
    int rc;

    isurus_kv_outbuf_init(&req);
    isurus_kv_outbuf_init(resp);
    if (kv_encode_resp_cmd(parts, nparts, &req) != ISURUS_KV_OK) {
        isurus_kv_outbuf_free(&req);
        return -1;
    }
    rc = isurus_kv_dispatch_resp(srv, (const uint8_t*)req.data, req.len,
                                 &consumed, resp);
    if (rc != ISURUS_KV_OK || consumed != req.len) {
        isurus_kv_outbuf_free(&req);
        return -1;
    }
    isurus_kv_outbuf_free(&req);
    return 0;
}

static int kv_run_self_test(void) {
    isurus_kv_server_t srv;
    isurus_kv_server_t recovered;
    isurus_kv_outbuf_t resp;
    isurus_lsm_wal_replay_report_t rep;
    memset(&rep, 0, sizeof(rep));
    char large_val[2048];
    uint8_t* got = NULL;
    size_t got_len = 0u;
    size_t i;
    const char* ping_cmd[1] = {"PING"};
    const char* set_a[3] = {"SET", "user:1", "alice"};
    const char* set_b[3] = {"SET", "user:2", "bob"};
    const char* set_c[3] = {"SET", "user:3", "carol"};
    const char* get_a[2] = {"GET", "user:1"};
    const char* del_b[2] = {"DEL", "user:2"};
    const char* get_b[2] = {"GET", "user:2"};
    const char* scan_u[3] = {"SCAN", "user:1", "user:3"};
    const char* compact_cmd[1] = {"COMPACT"};
    const char* shard_cmd[2] = {"SHARD", "user:1"};
    const char* info_cmd[1] = {"INFO"};
    const char* set_big[3];

    for (i = 0u; i + 1u < sizeof(large_val); i++) {
        large_val[i] = (char)('A' + (i % 16u));
    }
    large_val[sizeof(large_val) - 1u] = '\0';
    set_big[0] = "SET";
    set_big[1] = "blob:lz4";
    set_big[2] = large_val;

    if (isurus_kv_server_init(&srv, 64u, NULL, 0u) != ISURUS_KV_OK) {
        fprintf(stderr, "self-test: init failed\n");
        return 1;
    }

    if (kv_self_test_exec(&srv, ping_cmd, 1u, &resp) != 0 ||
        !resp.data || strcmp(resp.data, "+PONG\r\n") != 0) {
        fprintf(stderr, "self-test: PING failed (len=%lu data='%s')\n",
                (unsigned long)resp.len, resp.data ? resp.data : "(null)");
        isurus_kv_outbuf_free(&resp);
        isurus_kv_server_free(&srv);
        return 1;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, set_a, 3u, &resp) != 0 || strcmp(resp.data, "+OK\r\n") != 0) goto fail;
    isurus_kv_outbuf_free(&resp);
    if (kv_self_test_exec(&srv, set_b, 3u, &resp) != 0 || strcmp(resp.data, "+OK\r\n") != 0) goto fail;
    isurus_kv_outbuf_free(&resp);
    if (kv_self_test_exec(&srv, set_c, 3u, &resp) != 0 || strcmp(resp.data, "+OK\r\n") != 0) goto fail;
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, set_big, 3u, &resp) != 0 ||
        strcmp(resp.data, "+OK\r\n") != 0 ||
        srv.compressed_puts == 0u || srv.bytes_saved == 0u) {
        fprintf(stderr, "self-test: LZ4 SET failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, get_a, 2u, &resp) != 0 ||
        strcmp(resp.data, "$5\r\nalice\r\n") != 0) {
        fprintf(stderr, "self-test: GET user:1 failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, del_b, 2u, &resp) != 0 ||
        strcmp(resp.data, ":1\r\n") != 0) {
        fprintf(stderr, "self-test: DEL user:2 failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, get_b, 2u, &resp) != 0 ||
        strcmp(resp.data, "_\r\n") != 0) {
        fprintf(stderr, "self-test: GET deleted user:2 failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, scan_u, 3u, &resp) != 0 ||
        strstr(resp.data, "*4\r\n") != resp.data ||
        !strstr(resp.data, "alice") || !strstr(resp.data, "carol") ||
        strstr(resp.data, "bob")) {
        fprintf(stderr, "self-test: SCAN failed: %s\n", resp.data ? resp.data : "(null)");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, compact_cmd, 1u, &resp) != 0 ||
        strcmp(resp.data, "+OK\r\n") != 0) {
        fprintf(stderr, "self-test: COMPACT failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, shard_cmd, 2u, &resp) != 0 ||
        !strstr(resp.data, "shard-")) {
        fprintf(stderr, "self-test: SHARD failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    if (kv_self_test_exec(&srv, info_cmd, 1u, &resp) != 0 ||
        !strstr(resp.data, "isurus_kv_commands_total") ||
        !strstr(resp.data, "isurus_kv_lz4_bytes_saved_total")) {
        fprintf(stderr, "self-test: INFO failed\n");
        goto fail;
    }
    isurus_kv_outbuf_free(&resp);

    /* WAL crash-recovery replay into fresh instance */
    if (isurus_kv_server_init(&recovered, 64u, NULL, 0u) != ISURUS_KV_OK) {
        fprintf(stderr, "self-test: recovered init failed\n");
        isurus_kv_server_free(&srv);
        return 1;
    }
    if (isurus_kv_recover_from_wal(&recovered, srv.db.wal.data, srv.db.wal.len, &rep) != ISURUS_KV_OK ||
        rep.records_replayed != 5u || rep.max_seq != 5u || rep.had_torn_tail) {
        fprintf(stderr, "self-test: WAL recovery failed (replayed=%lu max_seq=%llu)\n",
                (unsigned long)rep.records_replayed,
                (unsigned long long)rep.max_seq);
        isurus_kv_server_free(&recovered);
        isurus_kv_server_free(&srv);
        return 1;
    }
    if (isurus_kv_get(&recovered, (const uint8_t*)"blob:lz4", 8u, &got, &got_len) != ISURUS_KV_OK ||
        got_len != strlen(large_val) || memcmp(got, large_val, got_len) != 0) {
        fprintf(stderr, "self-test: recovered LZ4 GET mismatch\n");
        free(got);
        isurus_kv_server_free(&recovered);
        isurus_kv_server_free(&srv);
        return 1;
    }
    free(got);
    if (isurus_kv_get(&recovered, (const uint8_t*)"user:2", 6u, &got, &got_len) != ISURUS_KV_NOT_FOUND) {
        fprintf(stderr, "self-test: recovered tombstone not honored\n");
        free(got);
        isurus_kv_server_free(&recovered);
        isurus_kv_server_free(&srv);
        return 1;
    }

    printf("isurus-kv self-test PASS (replayed=%lu max_seq=%llu lz4_saved=%llu bytes compactions=%llu)\n",
           (unsigned long)rep.records_replayed,
           (unsigned long long)rep.max_seq,
           (unsigned long long)srv.bytes_saved,
           (unsigned long long)srv.compactions_done);

    isurus_kv_server_free(&recovered);
    isurus_kv_server_free(&srv);
    return 0;

fail:
    isurus_kv_outbuf_free(&resp);
    isurus_kv_server_free(&srv);
    return 1;
}

int main(int argc, char** argv) {
    int port = 6379;
    int self_test = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: isurus-kv [--port <N>] [--self-test]\n");
            return 0;
        } else {
            fprintf(stderr, "isurus-kv: unknown argument '%s'\n", argv[i]);
            return 1;
        }
    }

    if (self_test) {
        return kv_run_self_test();
    }
    return kv_run_tcp_server(port);
}
