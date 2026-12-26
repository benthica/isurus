#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "kv_server.h"

#define KV_MAX_CLIENTS 64

static volatile sig_atomic_t g_kv_stop = 0;

static void kv_on_signal(int sig) {
    (void)sig;
    g_kv_stop = 1;
}

static int kv_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

typedef struct {
    int      fd;
    uint8_t* in_buf;
    size_t   in_len;
    size_t   in_cap;
    char*    out_buf;
    size_t   out_len;
    size_t   out_off;
    size_t   out_cap;
} kv_client_t;

static void kv_client_reset(kv_client_t* c) {
    if (c->fd >= 0) {
        close(c->fd);
    }
    free(c->in_buf);
    free(c->out_buf);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static int kv_client_append_out(kv_client_t* c, const char* data, size_t len) {
    if (len == 0u) {
        return 0;
    }
    if (c->out_len + len > c->out_cap) {
        size_t new_cap = (c->out_cap == 0u) ? 4096u : c->out_cap * 2u;
        char* next;
        while (new_cap < c->out_len + len) {
            new_cap *= 2u;
        }
        next = (char*)realloc(c->out_buf, new_cap);
        if (!next) {
            return -1;
        }
        c->out_buf = next;
        c->out_cap = new_cap;
    }
    memcpy(c->out_buf + c->out_len, data, len);
    c->out_len += len;
    return 0;
}

static int kv_client_flush_out(kv_client_t* c) {
    while (c->out_off < c->out_len) {
        ssize_t n = send(c->fd, c->out_buf + c->out_off, c->out_len - c->out_off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            return -1;
        }
        c->out_off += (size_t)n;
    }
    c->out_off = 0u;
    c->out_len = 0u;
    return 0;
}

static int kv_client_on_read(isurus_kv_server_t* srv, kv_client_t* c) {
    uint8_t tmp[4096];

    for (;;) {
        ssize_t n = recv(c->fd, tmp, sizeof(tmp), 0);
        if (n == 0) {
            return -1;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            return -1;
        }
        if (c->in_len + (size_t)n > c->in_cap) {
            size_t new_cap = (c->in_cap == 0u) ? 4096u : c->in_cap * 2u;
            uint8_t* next;
            while (new_cap < c->in_len + (size_t)n) {
                new_cap *= 2u;
            }
            next = (uint8_t*)realloc(c->in_buf, new_cap);
            if (!next) {
                return -1;
            }
            c->in_buf = next;
            c->in_cap = new_cap;
        }
        memcpy(c->in_buf + c->in_len, tmp, (size_t)n);
        c->in_len += (size_t)n;
    }

    while (c->in_len > 0u) {
        isurus_kv_outbuf_t out;
        size_t consumed = 0u;
        int rc;
        isurus_kv_outbuf_init(&out);
        rc = isurus_kv_dispatch_resp(srv, c->in_buf, c->in_len, &consumed, &out);
        if (rc == ISURUS_RESP_INCOMPLETE) {
            isurus_kv_outbuf_free(&out);
            break;
        }
        if (out.len > 0u) {
            if (kv_client_append_out(c, out.data, out.len) != 0) {
                isurus_kv_outbuf_free(&out);
                return -1;
            }
        }
        isurus_kv_outbuf_free(&out);
        if (consumed == 0u || consumed > c->in_len) {
            c->in_len = 0u;
            break;
        }
        if (consumed < c->in_len) {
            memmove(c->in_buf, c->in_buf + consumed, c->in_len - consumed);
        }
        c->in_len -= consumed;
    }

    return kv_client_flush_out(c);
}

static int kv_run_tcp_server(int port, const char* data_dir) {
    isurus_kv_server_t srv;
    isurus_lsm_wal_replay_report_t rep;
    struct sockaddr_in addr;
    kv_client_t clients[KV_MAX_CLIENTS];
    struct pollfd pfds[KV_MAX_CLIENTS + 1];
    int pfd_to_client[KV_MAX_CLIENTS + 1];
    int sfd;
    int opt = 1;
    int i;

    memset(&rep, 0, sizeof(rep));
    for (i = 0; i < KV_MAX_CLIENTS; i++) {
        memset(&clients[i], 0, sizeof(clients[i]));
        clients[i].fd = -1;
    }

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "isurus-kv: invalid port %d\n", port);
        return 1;
    }
    if (isurus_kv_server_init_disk(&srv, data_dir, ISURUS_KV_DEFAULT_LZ4_THRESH,
                                   NULL, 0u, &rep) != ISURUS_KV_OK) {
        fprintf(stderr, "isurus-kv: failed to initialize server (data_dir=%s)\n",
                data_dir ? data_dir : "(memory)");
        return 1;
    }

    sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        isurus_kv_server_free(&srv);
        return 1;
    }
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, (socklen_t)sizeof(opt));
    if (kv_set_nonblock(sfd) != 0) {
        perror("fcntl");
        close(sfd);
        isurus_kv_server_free(&srv);
        return 1;
    }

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
    if (listen(sfd, 32) != 0) {
        perror("listen");
        close(sfd);
        isurus_kv_server_free(&srv);
        return 1;
    }

    signal(SIGINT, kv_on_signal);
    signal(SIGTERM, kv_on_signal);
    if (data_dir && data_dir[0]) {
        printf("isurus-kv listening on 127.0.0.1:%d (RESP3, poll, data_dir=%s, replayed=%lu, truncated=%lu)\n",
               port, data_dir,
               (unsigned long)rep.records_replayed,
               (unsigned long)srv.disk.last_truncated_bytes);
    } else {
        printf("isurus-kv listening on 127.0.0.1:%d (RESP3, poll, in-memory)\n", port);
    }
    fflush(stdout);

    while (!g_kv_stop) {
        nfds_t nfds = 0u;
        int ready;

        pfds[nfds].fd = sfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_to_client[nfds] = -1;
        nfds++;

        for (i = 0; i < KV_MAX_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = POLLIN;
                if (clients[i].out_off < clients[i].out_len) {
                    pfds[nfds].events |= POLLOUT;
                }
                pfds[nfds].revents = 0;
                pfd_to_client[nfds] = i;
                nfds++;
            }
        }

        ready = poll(pfds, nfds, 200);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        /* Periodic TTL sweep on each poll cycle */
        (void)isurus_kv_sweep_expired(&srv, 64u);

        if (ready == 0) {
            continue;
        }

        /* Accept new clients */
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int cfd = accept(sfd, NULL, NULL);
                int slot = -1;
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    break;
                }
                for (i = 0; i < KV_MAX_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        slot = i;
                        break;
                    }
                }
                if (slot < 0 || kv_set_nonblock(cfd) != 0) {
                    close(cfd);
                    continue;
                }
                clients[slot].fd = cfd;
            }
        }

        /* Service active clients */
        for (i = 1; i < (int)nfds; i++) {
            int ci = pfd_to_client[i];
            short rev = pfds[i].revents;
            if (ci < 0 || clients[ci].fd < 0) {
                continue;
            }
            if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                kv_client_reset(&clients[ci]);
                continue;
            }
            if (rev & POLLIN) {
                if (kv_client_on_read(&srv, &clients[ci]) != 0) {
                    kv_client_reset(&clients[ci]);
                    continue;
                }
            }
            if ((rev & POLLOUT) && clients[ci].fd >= 0) {
                if (kv_client_flush_out(&clients[ci]) != 0) {
                    kv_client_reset(&clients[ci]);
                }
            }
        }
    }

    for (i = 0; i < KV_MAX_CLIENTS; i++) {
        kv_client_reset(&clients[i]);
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
    const char* data_dir = NULL;
    int self_test = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: isurus-kv [--port <N>] [--data-dir <dir>] [--self-test]\n");
            return 0;
        } else {
            fprintf(stderr, "isurus-kv: unknown argument '%s'\n", argv[i]);
            return 1;
        }
    }

    if (self_test) {
        return kv_run_self_test();
    }
    return kv_run_tcp_server(port, data_dir);
}
