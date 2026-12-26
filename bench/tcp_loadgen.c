/*
 * tcp_loadgen.c — Zero-dependency ISO C99 multi-threaded TCP load generator
 *
 * Supports:
 *   --mode http      HTTP/1.1 GET requests (Connection: close)
 *   --mode resp3     RESP3 PING / SET / GET / MIX commands over TCP
 *   --host <IP>      Target IPv4/host address (default: 127.0.0.1)
 *   --port <P>       Target TCP port (required)
 *   --path <PATH>    HTTP request path (default: /healthz)
 *   --cmd <CMD>      RESP3 command mode: ping | set | get | mix (default: mix)
 *   --threads <T>    Worker thread count (default: 1)
 *   --requests <N>   Total requests across all threads (default: 1000)
 *
 * Build:
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread bench/tcp_loadgen.c -o bench/tcp_loadgen
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum load_mode {
    MODE_HTTP = 0,
    MODE_RESP3 = 1
};

enum resp_cmd_mode {
    RESP_CMD_PING = 0,
    RESP_CMD_SET = 1,
    RESP_CMD_GET = 2,
    RESP_CMD_MIX = 3
};

struct bench_config {
    enum load_mode mode;
    enum resp_cmd_mode resp_cmd;
    const char *host;
    int port;
    const char *path;
    int threads;
    int total_requests;
};

struct worker_ctx {
    const struct bench_config *cfg;
    int tid;
    int req_count;
    int ok_count;
    int err_count;
    uint64_t *latencies_us;
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int connect_tcp(const char *host, int port) {
    int fd;
    struct sockaddr_in addr;
    int nodelay = 1;
    struct timeval tv;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        char port_str[16];
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        snprintf(port_str, sizeof(port_str), "%d", port);
        if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
            close(fd);
            return -1;
        }
        memcpy(&addr, res->ai_addr, sizeof(addr));
        freeaddrinfo(res);
    }

    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, (socklen_t)sizeof(nodelay));
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int do_http_request(const struct bench_config *cfg) {
    char req[1024];
    char buf[4096];
    int rlen;
    int fd;
    size_t total_read = 0u;
    char head[128];
    size_t head_len = 0u;

    rlen = snprintf(req, sizeof(req),
                    "GET %s HTTP/1.1\r\n"
                    "Host: %s:%d\r\n"
                    "User-Agent: isurus-tcp-loadgen/1.0\r\n"
                    "Connection: close\r\n\r\n",
                    cfg->path, cfg->host, cfg->port);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
        return -1;
    }

    fd = connect_tcp(cfg->host, cfg->port);
    if (fd < 0) {
        return -1;
    }
    if (write_all(fd, req, (size_t)rlen) != 0) {
        close(fd);
        return -1;
    }

    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        if (head_len < sizeof(head) - 1u) {
            size_t copy = (size_t)n;
            if (copy > (sizeof(head) - 1u) - head_len) {
                copy = (sizeof(head) - 1u) - head_len;
            }
            memcpy(head + head_len, buf, copy);
            head_len += copy;
            head[head_len] = '\0';
        }
        total_read += (size_t)n;
    }
    close(fd);

    if (total_read < 12u) {
        return -1;
    }
    if (strncmp(head, "HTTP/1.1 200", 12) == 0 || strncmp(head, "HTTP/1.0 200", 12) == 0) {
        return 0;
    }
    return -1;
}

static int build_resp_cmd(enum resp_cmd_mode mode, int tid, int seq, char *out, size_t cap) {
    char key[64];
    char val[64];
    int klen;
    int vlen;
    enum resp_cmd_mode actual = mode;

    if (actual == RESP_CMD_MIX) {
        int m = seq % 3;
        if (m == 0) {
            actual = RESP_CMD_PING;
        } else if (m == 1) {
            actual = RESP_CMD_SET;
        } else {
            actual = RESP_CMD_GET;
        }
    }

    if (actual == RESP_CMD_PING) {
        return snprintf(out, cap, "*1\r\n$4\r\nPING\r\n");
    }

    klen = snprintf(key, sizeof(key), "bench:%d:%d", tid, (actual == RESP_CMD_SET) ? seq : (seq > 0 ? seq - 1 : 0));
    if (klen < 0) {
        return -1;
    }

    if (actual == RESP_CMD_SET) {
        vlen = snprintf(val, sizeof(val), "val-%d-%d", tid, seq);
        if (vlen < 0) {
            return -1;
        }
        return snprintf(out, cap,
                        "*3\r\n$3\r\nSET\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                        klen, key, vlen, val);
    }

    return snprintf(out, cap, "*2\r\n$3\r\nGET\r\n$%d\r\n%s\r\n", klen, key);
}

static int read_resp3_reply(int fd) {
    char buf[1024];
    ssize_t n = recv(fd, buf, sizeof(buf) - 1u, 0);
    if (n <= 0) {
        return -1;
    }
    buf[n] = '\0';

    /* Simple replies: +PONG\r\n, +OK\r\n, _\r\n, :1\r\n */
    if (buf[0] == '+' || buf[0] == '_' || buf[0] == ':') {
        while (strstr(buf, "\r\n") == NULL) {
            ssize_t m = recv(fd, buf + n, sizeof(buf) - 1u - (size_t)n, 0);
            if (m <= 0) {
                return -1;
            }
            n += m;
            buf[n] = '\0';
        }
        return 0;
    }
    /* Bulk string: $<len>\r\n<payload>\r\n */
    if (buf[0] == '$') {
        char *crlf = strstr(buf, "\r\n");
        while (!crlf && (size_t)n < sizeof(buf) - 1u) {
            ssize_t m = recv(fd, buf + n, sizeof(buf) - 1u - (size_t)n, 0);
            if (m <= 0) {
                return -1;
            }
            n += m;
            buf[n] = '\0';
            crlf = strstr(buf, "\r\n");
        }
        if (!crlf) {
            return -1;
        }
        long blen = strtol(buf + 1, NULL, 10);
        if (blen < 0) {
            return 0;
        }
        size_t need = (size_t)(crlf + 2 - buf) + (size_t)blen + 2u;
        size_t got = (size_t)n;
        while (got < need) {
            char drain[1024];
            ssize_t m = recv(fd, drain, sizeof(drain), 0);
            if (m <= 0) {
                return -1;
            }
            got += (size_t)m;
        }
        return 0;
    }
    return -1;
}

static void *worker_main(void *arg) {
    struct worker_ctx *w = (struct worker_ctx *)arg;
    const struct bench_config *cfg = w->cfg;
    int i;

    if (cfg->mode == MODE_HTTP) {
        for (i = 0; i < w->req_count; i++) {
            uint64_t t0 = now_ns();
            int rc = do_http_request(cfg);
            uint64_t t1 = now_ns();
            if (rc == 0) {
                w->latencies_us[w->ok_count++] = (t1 - t0) / 1000ULL;
            } else {
                w->err_count++;
            }
        }
    } else {
        int fd = connect_tcp(cfg->host, cfg->port);
        for (i = 0; i < w->req_count; i++) {
            char cmd[256];
            int clen = build_resp_cmd(cfg->resp_cmd, w->tid, i, cmd, sizeof(cmd));
            uint64_t t0;
            uint64_t t1;
            int rc = -1;

            if (fd < 0) {
                fd = connect_tcp(cfg->host, cfg->port);
            }
            t0 = now_ns();
            if (fd >= 0 && clen > 0 && (size_t)clen < sizeof(cmd)) {
                if (write_all(fd, cmd, (size_t)clen) == 0 && read_resp3_reply(fd) == 0) {
                    rc = 0;
                } else {
                    close(fd);
                    fd = -1;
                }
            }
            t1 = now_ns();
            if (rc == 0) {
                w->latencies_us[w->ok_count++] = (t1 - t0) / 1000ULL;
            } else {
                w->err_count++;
            }
        }
        if (fd >= 0) {
            close(fd);
        }
    }
    return NULL;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    if (ua < ub) return -1;
    if (ua > ub) return 1;
    return 0;
}

static uint64_t percentile_u64(const uint64_t *sorted, size_t n, int pct) {
    size_t idx;
    if (n == 0u) return 0ULL;
    idx = (size_t)(((unsigned long long)n * (unsigned long long)pct + 99ULL) / 100ULL);
    if (idx == 0u) idx = 1u;
    if (idx > n) idx = n;
    return sorted[idx - 1u];
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s --mode <http|resp3> --port <P> [--host 127.0.0.1] "
            "[--path /healthz] [--cmd <ping|set|get|mix>] "
            "[--threads <T>] [--requests <N>]\n",
            prog);
}

int main(int argc, char **argv) {
    struct bench_config cfg;
    struct worker_ctx *workers;
    pthread_t *threads;
    uint64_t *all_lat = NULL;
    size_t total_ok = 0u;
    int total_err = 0;
    uint64_t t_start;
    uint64_t t_end;
    double elapsed_ms;
    double rps;
    uint64_t p50 = 0ULL, p95 = 0ULL, p99 = 0ULL, pmax = 0ULL;
    int i;
    int base_reqs;
    int rem_reqs;

    cfg.mode = MODE_HTTP;
    cfg.resp_cmd = RESP_CMD_MIX;
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.path = "/healthz";
    cfg.threads = 1;
    cfg.total_requests = 1000;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "http") == 0) {
                cfg.mode = MODE_HTTP;
            } else if (strcmp(argv[i], "resp3") == 0) {
                cfg.mode = MODE_RESP3;
            } else {
                fprintf(stderr, "invalid mode: %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            cfg.host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            cfg.port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) {
            cfg.path = argv[++i];
        } else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "ping") == 0) {
                cfg.resp_cmd = RESP_CMD_PING;
            } else if (strcmp(argv[i], "set") == 0) {
                cfg.resp_cmd = RESP_CMD_SET;
            } else if (strcmp(argv[i], "get") == 0) {
                cfg.resp_cmd = RESP_CMD_GET;
            } else if (strcmp(argv[i], "mix") == 0) {
                cfg.resp_cmd = RESP_CMD_MIX;
            } else {
                fprintf(stderr, "invalid resp3 cmd: %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            cfg.threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--requests") == 0 && i + 1 < argc) {
            cfg.total_requests = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (cfg.port <= 0 || cfg.port > 65535 || cfg.threads <= 0 || cfg.total_requests <= 0) {
        print_usage(argv[0]);
        return 2;
    }
    if (cfg.threads > cfg.total_requests) {
        cfg.threads = cfg.total_requests;
    }

    signal(SIGPIPE, SIG_IGN);

    workers = (struct worker_ctx *)calloc((size_t)cfg.threads, sizeof(*workers));
    threads = (pthread_t *)calloc((size_t)cfg.threads, sizeof(*threads));
    if (!workers || !threads) {
        fprintf(stderr, "out of memory\n");
        free(workers);
        free(threads);
        return 1;
    }

    base_reqs = cfg.total_requests / cfg.threads;
    rem_reqs = cfg.total_requests % cfg.threads;

    for (i = 0; i < cfg.threads; i++) {
        int rc = base_reqs + (i < rem_reqs ? 1 : 0);
        workers[i].cfg = &cfg;
        workers[i].tid = i;
        workers[i].req_count = rc;
        workers[i].ok_count = 0;
        workers[i].err_count = 0;
        workers[i].latencies_us = (uint64_t *)calloc((size_t)rc, sizeof(uint64_t));
        if (!workers[i].latencies_us) {
            fprintf(stderr, "out of memory\n");
            while (i-- > 0) free(workers[i].latencies_us);
            free(workers);
            free(threads);
            return 1;
        }
    }

    t_start = now_ns();
    for (i = 0; i < cfg.threads; i++) {
        if (pthread_create(&threads[i], NULL, worker_main, &workers[i]) != 0) {
            fprintf(stderr, "pthread_create failed for thread %d\n", i);
            workers[i].req_count = 0;
        }
    }
    for (i = 0; i < cfg.threads; i++) {
        pthread_join(threads[i], NULL);
        total_ok += (size_t)workers[i].ok_count;
        total_err += workers[i].err_count;
    }
    t_end = now_ns();

    elapsed_ms = (double)(t_end - t_start) / 1000000.0;
    if (elapsed_ms < 0.001) elapsed_ms = 0.001;
    rps = (double)total_ok / (elapsed_ms / 1000.0);

    if (total_ok > 0u) {
        size_t pos = 0u;
        all_lat = (uint64_t *)malloc(total_ok * sizeof(uint64_t));
        if (!all_lat) {
            fprintf(stderr, "out of memory\n");
            for (i = 0; i < cfg.threads; i++) free(workers[i].latencies_us);
            free(workers);
            free(threads);
            return 1;
        }
        for (i = 0; i < cfg.threads; i++) {
            if (workers[i].ok_count > 0) {
                memcpy(all_lat + pos, workers[i].latencies_us,
                       (size_t)workers[i].ok_count * sizeof(uint64_t));
                pos += (size_t)workers[i].ok_count;
            }
        }
        qsort(all_lat, total_ok, sizeof(uint64_t), cmp_u64);
        p50 = percentile_u64(all_lat, total_ok, 50);
        p95 = percentile_u64(all_lat, total_ok, 95);
        p99 = percentile_u64(all_lat, total_ok, 99);
        pmax = all_lat[total_ok - 1u];
        free(all_lat);
    }

    printf("mode=%s host=%s port=%d threads=%d requests=%d ok=%zu errors=%d "
           "elapsed_ms=%.2f rps=%.2f p50_us=%llu p95_us=%llu p99_us=%llu max_us=%llu\n",
           (cfg.mode == MODE_HTTP) ? "http" : "resp3",
           cfg.host, cfg.port, cfg.threads, cfg.total_requests,
           total_ok, total_err, elapsed_ms, rps,
           (unsigned long long)p50,
           (unsigned long long)p95,
           (unsigned long long)p99,
           (unsigned long long)pmax);

    for (i = 0; i < cfg.threads; i++) {
        free(workers[i].latencies_us);
    }
    free(workers);
    free(threads);
    return (total_ok > 0u) ? 0 : 1;
}
