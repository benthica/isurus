/*
 * bench/soak/soak_server.c
 *
 * Strict ISO C99 load & soak test server exercising Isurus runtime helpers:
 *   - HTTP/1.1 keep-alive & Transfer-Encoding: chunked (isurus_http_decode_chunked)
 *   - CL/TE request-smuggling rejection (isurus_http_has_cl_te_conflict)
 *   - HTTP/2 prior-knowledge framing (isurus_h2_is_preface, isurus_h2_parse_frame_hdr,
 *     isurus_h2_encode_frame_hdr, isurus_h2_settings_ack)
 *   - Optional native OpenSSL TLS 1.3 termination (-DISURUS_TLS_ENABLE_OPENSSL)
 *   - Per-request Perceus/arena cleanup (isurus_arena_mark / isurus_arena_reset)
 *
 * Build (plain HTTP/1.1 + h2c):
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -I runtime \
 *      bench/soak/soak_server.c -o soak_server
 *
 * Build (with native OpenSSL TLS):
 *   cc -std=c99 -O2 -Wall -Wextra -Werror -pthread -DISURUS_TLS_ENABLE_OPENSSL \
 *      -I runtime bench/soak/soak_server.c -lssl -lcrypto -o soak_server_tls
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "isurus_rt.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef ISURUS_TLS_ENABLE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#define SOAK_DEFAULT_PORT 18080
#define SOAK_BACKLOG 256
#define SOAK_MAX_REQ_BYTES 65536U
#define SOAK_IO_TIMEOUT_SEC 5
#define SOAK_MAX_WORKERS 128

static volatile sig_atomic_t g_stop = 0;
static pthread_mutex_t g_workers_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_workers_cv = PTHREAD_COND_INITIALIZER;
static int g_active_workers = 0;

static void worker_release(void) {
    pthread_mutex_lock(&g_workers_mu);
    if (g_active_workers > 0) g_active_workers--;
    pthread_cond_broadcast(&g_workers_cv);
    pthread_mutex_unlock(&g_workers_mu);
}

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

typedef struct {
    int fd;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    SSL_CTX* ssl_ctx;
#endif
} conn_ctx_t;

typedef struct {
    int fd;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    SSL* ssl;
#endif
} io_handle_t;

static ssize_t io_read(io_handle_t* io, void* buf, size_t n) {
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    if (io->ssl) {
        int r = SSL_read(io->ssl, buf, (int)n);
        if (r <= 0) {
            return (r == 0) ? 0 : -1;
        }
        return (ssize_t)r;
    }
#endif
    for (;;) {
        ssize_t r = recv(io->fd, buf, n, 0);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

static bool io_write_all(io_handle_t* io, const void* buf, size_t len) {
    const uint8_t* p = (const uint8_t*)buf;
    size_t sent = 0U;
    while (sent < len) {
#ifdef ISURUS_TLS_ENABLE_OPENSSL
        if (io->ssl) {
            int w = SSL_write(io->ssl, p + sent, (int)(len - sent));
            if (w <= 0) return false;
            sent += (size_t)w;
            continue;
        }
#endif
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t w = send(io->fd, p + sent, len - sent, flags);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        sent += (size_t)w;
    }
    return true;
}

static bool io_read_exact(io_handle_t* io, uint8_t* dst, size_t len) {
    size_t got = 0U;
    while (got < len) {
        ssize_t r = io_read(io, dst + got, len - got);
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

static bool send_chunked_response(io_handle_t* io, const char* content_type, const char* const* chunks, size_t nchunks, bool keep_alive) {
    char hdr[256];
    int hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Connection: %s\r\n"
        "\r\n",
        content_type,
        keep_alive ? "keep-alive" : "close"
    );
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) return false;
    if (!io_write_all(io, hdr, (size_t)hlen)) return false;

    for (size_t i = 0U; i < nchunks; i++) {
        size_t clen = strlen(chunks[i]);
        if (clen == 0U) continue;
        char prefix[32];
        int plen = snprintf(prefix, sizeof(prefix), "%zx\r\n", clen);
        if (plen <= 0) return false;
        if (!io_write_all(io, prefix, (size_t)plen)) return false;
        if (!io_write_all(io, chunks[i], clen)) return false;
        if (!io_write_all(io, "\r\n", 2U)) return false;
    }
    return io_write_all(io, "0\r\n\r\n", 5U);
}

static bool send_simple_response(io_handle_t* io, int status, const char* reason, const char* ctype, const char* body, bool keep_alive) {
    size_t blen = strlen(body);
    char hdr[256];
    int hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n"
        "\r\n",
        status,
        reason,
        ctype,
        blen,
        keep_alive ? "keep-alive" : "close"
    );
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) return false;
    if (!io_write_all(io, hdr, (size_t)hlen)) return false;
    return blen == 0U || io_write_all(io, body, blen);
}

static bool header_contains_ci(const char* hdrs, size_t hdr_len, const char* name, const char* value_sub) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(value_sub);
    size_t pos = 0U;
    while (pos < hdr_len) {
        const char* line = hdrs + pos;
        const char* eol = (const char*)memchr(line, '\n', hdr_len - pos);
        size_t llen = eol ? (size_t)(eol - line) : (hdr_len - pos);
        pos += eol ? (llen + 1U) : llen;
        if (llen > 0U && line[llen - 1U] == '\r') llen--;
        if (llen > nlen + 1U && strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
            const char* val = line + nlen + 1U;
            size_t rem = llen - (nlen + 1U);
            while (rem > 0U && (*val == ' ' || *val == '\t')) {
                val++;
                rem--;
            }
            if (rem >= vlen) {
                for (size_t i = 0U; i + vlen <= rem; i++) {
                    if (strncasecmp(val + i, value_sub, vlen) == 0) return true;
                }
            }
        }
    }
    return false;
}

static bool header_parse_content_length(const char* hdrs, size_t hdr_len, size_t* out_cl) {
    const char* name = "content-length";
    size_t nlen = strlen(name);
    size_t pos = 0U;
    while (pos < hdr_len) {
        const char* line = hdrs + pos;
        const char* eol = (const char*)memchr(line, '\n', hdr_len - pos);
        size_t llen = eol ? (size_t)(eol - line) : (hdr_len - pos);
        pos += eol ? (llen + 1U) : llen;
        if (llen > 0U && line[llen - 1U] == '\r') llen--;
        if (llen > nlen + 1U && strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
            const char* val = line + nlen + 1U;
            size_t rem = llen - (nlen + 1U);
            while (rem > 0U && (*val == ' ' || *val == '\t')) {
                val++;
                rem--;
            }
            if (rem == 0U) return false;
            size_t v = 0U;
            for (size_t i = 0U; i < rem; i++) {
                if (val[i] < '0' || val[i] > '9') return false;
                if (v > (SOAK_MAX_REQ_BYTES - (size_t)(val[i] - '0')) / 10U) return false;
                v = v * 10U + (size_t)(val[i] - '0');
            }
            *out_cl = v;
            return true;
        }
    }
    return false;
}

static void handle_h2_connection(io_handle_t* io, const uint8_t* initial, size_t initial_len) {
    /* Verify the caller already matched ISURUS_H2_PREFACE (24 bytes). */
    size_t off = ISURUS_H2_PREFACE_LEN;

    /* Send empty server SETTINGS frame (type=0x04, flags=0, stream_id=0, len=0). */
    isurus_h2_frame_hdr srv_settings = { 0U, ISURUS_H2_FRAME_SETTINGS, 0U, 0U };
    uint8_t frame_buf[ISURUS_H2_FRAME_HDR_LEN];
    if (isurus_h2_encode_frame_hdr(frame_buf, sizeof(frame_buf), &srv_settings) != 0) return;
    if (!io_write_all(io, frame_buf, ISURUS_H2_FRAME_HDR_LEN)) return;

    /* Scratch buffer for frame header + payload (capped at default 16 KiB). */
    uint8_t payload[ISURUS_H2_DEFAULT_MAX_FRAME_SIZE];
    uint8_t pending[ISURUS_H2_DEFAULT_MAX_FRAME_SIZE + ISURUS_H2_FRAME_HDR_LEN];
    size_t pending_len = 0U;
    if (initial_len > off) {
        size_t copy_n = initial_len - off;
        if (copy_n > sizeof(pending)) return;
        memcpy(pending, initial + off, copy_n);
        pending_len = copy_n;
    }

    size_t pending_pos = 0U;
    for (;;) {
        uint8_t hdr_raw[ISURUS_H2_FRAME_HDR_LEN];
        size_t avail = pending_len - pending_pos;
        if (avail >= ISURUS_H2_FRAME_HDR_LEN) {
            memcpy(hdr_raw, pending + pending_pos, ISURUS_H2_FRAME_HDR_LEN);
            pending_pos += ISURUS_H2_FRAME_HDR_LEN;
        } else {
            if (avail > 0U) {
                memcpy(hdr_raw, pending + pending_pos, avail);
                pending_pos = pending_len;
            }
            if (!io_read_exact(io, hdr_raw + avail, ISURUS_H2_FRAME_HDR_LEN - avail)) break;
        }

        isurus_h2_frame_hdr hdr;
        if (isurus_h2_parse_frame_hdr(hdr_raw, ISURUS_H2_FRAME_HDR_LEN, ISURUS_H2_DEFAULT_MAX_FRAME_SIZE, &hdr) != 0) {
            break;
        }

        if (hdr.length > 0U) {
            avail = pending_len - pending_pos;
            if (avail >= hdr.length) {
                memcpy(payload, pending + pending_pos, hdr.length);
                pending_pos += hdr.length;
            } else {
                if (avail > 0U) {
                    memcpy(payload, pending + pending_pos, avail);
                    pending_pos = pending_len;
                }
                if (!io_read_exact(io, payload + avail, hdr.length - avail)) break;
            }
        }

        if (hdr.type == ISURUS_H2_FRAME_SETTINGS) {
            if ((hdr.flags & ISURUS_H2_FLAG_ACK) == 0U) {
                uint8_t ack[ISURUS_H2_FRAME_HDR_LEN];
                int n = isurus_h2_settings_ack(ack, sizeof(ack));
                if (n <= 0 || !io_write_all(io, ack, (size_t)n)) break;
            }
        } else if (hdr.type == ISURUS_H2_FRAME_PING) {
            if (hdr.length != 8U) break;
            if ((hdr.flags & ISURUS_H2_FLAG_ACK) == 0U) {
                isurus_h2_frame_hdr pong = { 8U, ISURUS_H2_FRAME_PING, ISURUS_H2_FLAG_ACK, 0U };
                uint8_t pong_hdr[ISURUS_H2_FRAME_HDR_LEN];
                if (isurus_h2_encode_frame_hdr(pong_hdr, sizeof(pong_hdr), &pong) != 0) break;
                if (!io_write_all(io, pong_hdr, ISURUS_H2_FRAME_HDR_LEN)) break;
                if (!io_write_all(io, payload, 8U)) break;
            }
        } else if (hdr.type == ISURUS_H2_FRAME_HEADERS && hdr.stream_id > 0U) {
            /* Minimal static HPACK literal: :status 200 (indexed representation 0x88). */
            static const uint8_t hpack_200[] = { 0x88U };
            static const char h2_body[] = "{\"proto\":\"h2\",\"status\":\"ok\"}";
            size_t blen = sizeof(h2_body) - 1U;

            isurus_h2_frame_hdr rhdr = {
                (uint32_t)sizeof(hpack_200),
                ISURUS_H2_FRAME_HEADERS,
                ISURUS_H2_FLAG_END_HEADERS,
                hdr.stream_id
            };
            isurus_h2_frame_hdr dframe = {
                (uint32_t)blen,
                ISURUS_H2_FRAME_DATA,
                ISURUS_H2_FLAG_END_STREAM,
                hdr.stream_id
            };
            uint8_t enc[ISURUS_H2_FRAME_HDR_LEN];
            if (isurus_h2_encode_frame_hdr(enc, sizeof(enc), &rhdr) != 0) break;
            if (!io_write_all(io, enc, ISURUS_H2_FRAME_HDR_LEN)) break;
            if (!io_write_all(io, hpack_200, sizeof(hpack_200))) break;

            if (isurus_h2_encode_frame_hdr(enc, sizeof(enc), &dframe) != 0) break;
            if (!io_write_all(io, enc, ISURUS_H2_FRAME_HDR_LEN)) break;
            if (!io_write_all(io, h2_body, blen)) break;
        } else if (hdr.type == ISURUS_H2_FRAME_GOAWAY) {
            break;
        }
    }
}

static bool has_chunked_terminator(const char* buf, size_t len) {
    if (len < 5U) return false;
    for (size_t i = 0U; i + 5U <= len; i++) {
        if (buf[i] == '0' && buf[i + 1U] == '\r' && buf[i + 2U] == '\n' &&
            buf[i + 3U] == '\r' && buf[i + 4U] == '\n') {
            if (i == 0U || (buf[i - 1U] == '\n')) return true;
        }
    }
    return false;
}

static void handle_connection(io_handle_t* io) {
    char* req = (char*)malloc(SOAK_MAX_REQ_BYTES + 1U);
    if (!req) return;

    size_t buffered = 0U;
    bool first_read = true;
    int reqs_handled = 0;

    while (!g_stop && reqs_handled < 1000) {
        uint64_t mark = isurus_arena_mark();
        const char* hdr_end = NULL;
        while (buffered < SOAK_MAX_REQ_BYTES) {
            if (buffered >= 4U) {
                for (size_t i = 0U; i + 4U <= buffered; i++) {
                    if (req[i] == '\r' && req[i + 1U] == '\n' && req[i + 2U] == '\r' && req[i + 3U] == '\n') {
                        hdr_end = req + i;
                        break;
                    }
                }
            }
            if (hdr_end) break;

            if (first_read && buffered >= ISURUS_H2_PREFACE_LEN) {
                if (isurus_h2_is_preface((const uint8_t*)req, buffered)) {
                    handle_h2_connection(io, (const uint8_t*)req, buffered);
                    isurus_arena_reset(mark);
                    free(req);
                    return;
                }
                first_read = false;
            }

            ssize_t r = io_read(io, req + buffered, SOAK_MAX_REQ_BYTES - buffered);
            if (r <= 0) {
                isurus_arena_reset(mark);
                free(req);
                return;
            }
            buffered += (size_t)r;
            req[buffered] = '\0';

            if (first_read && buffered >= ISURUS_H2_PREFACE_LEN) {
                if (isurus_h2_is_preface((const uint8_t*)req, buffered)) {
                    handle_h2_connection(io, (const uint8_t*)req, buffered);
                    isurus_arena_reset(mark);
                    free(req);
                    return;
                }
                first_read = false;
            }
        }

        if (!hdr_end) {
            (void)send_simple_response(io, 400, "Bad Request", "text/plain", "header too large", false);
            isurus_arena_reset(mark);
            break;
        }

        size_t hdr_len = (size_t)(hdr_end - req);
        size_t body_off = hdr_len + 4U;

        /* Null-terminate headers temporarily for isurus_http_has_cl_te_conflict. */
        char saved = req[hdr_len];
        req[hdr_len] = '\0';
        int cl_te_conflict = isurus_http_has_cl_te_conflict(req);
        req[hdr_len] = saved;
        if (cl_te_conflict) {
            (void)send_simple_response(io, 400, "Bad Request", "text/plain", "CL/TE conflict", false);
            isurus_arena_reset(mark);
            break;
        }

        bool is_chunked = header_contains_ci(req, hdr_len, "transfer-encoding", "chunked");
        bool wants_close = header_contains_ci(req, hdr_len, "connection", "close");
        bool keep_alive = !wants_close;

        /* Parse request line. */
        const char* sp1 = (const char*)memchr(req, ' ', hdr_len);
        const char* sp2 = sp1 ? (const char*)memchr(sp1 + 1U, ' ', hdr_len - (size_t)(sp1 + 1U - req)) : NULL;
        if (!sp1 || !sp2) {
            (void)send_simple_response(io, 400, "Bad Request", "text/plain", "bad request line", false);
            isurus_arena_reset(mark);
            break;
        }

        size_t mlen = (size_t)(sp1 - req);
        size_t plen = (size_t)(sp2 - (sp1 + 1U));
        char method[16];
        char path[256];
        if (mlen >= sizeof(method) || plen >= sizeof(path)) {
            (void)send_simple_response(io, 400, "Bad Request", "text/plain", "line too long", false);
            isurus_arena_reset(mark);
            break;
        }
        memcpy(method, req, mlen);
        method[mlen] = '\0';
        memcpy(path, sp1 + 1U, plen);
        path[plen] = '\0';

        /* Read body if chunked or Content-Length present. */
        size_t body_len = 0U;
        char* decoded = NULL;
        size_t decoded_len = 0U;

        if (is_chunked) {
            while (!has_chunked_terminator(req + body_off, buffered - body_off)) {
                if (buffered >= SOAK_MAX_REQ_BYTES) {
                    (void)send_simple_response(io, 413, "Payload Too Large", "text/plain", "chunked body too large", false);
                    isurus_arena_reset(mark);
                    free(req);
                    return;
                }
                ssize_t r = io_read(io, req + buffered, SOAK_MAX_REQ_BYTES - buffered);
                if (r <= 0) {
                    isurus_arena_reset(mark);
                    free(req);
                    return;
                }
                buffered += (size_t)r;
                req[buffered] = '\0';
            }
            /* Find exact end of chunked stream (first 0\r\n\r\n at line start). */
            const char* bstart = req + body_off;
            size_t bavail = buffered - body_off;
            size_t raw_chunk_len = 0U;
            for (size_t i = 0U; i + 5U <= bavail; i++) {
                if (bstart[i] == '0' && bstart[i + 1U] == '\r' && bstart[i + 2U] == '\n' &&
                    bstart[i + 3U] == '\r' && bstart[i + 4U] == '\n' &&
                    (i == 0U || bstart[i - 1U] == '\n')) {
                    raw_chunk_len = i + 5U;
                    break;
                }
            }
            if (isurus_http_decode_chunked(bstart, raw_chunk_len, &decoded, &decoded_len) != 0) {
                (void)send_simple_response(io, 400, "Bad Request", "text/plain", "invalid chunked body", false);
                isurus_arena_reset(mark);
                free(req);
                return;
            }
            body_len = raw_chunk_len;
        } else {
            size_t cl = 0U;
            if (header_parse_content_length(req, hdr_len, &cl)) {
                while (buffered - body_off < cl) {
                    if (buffered >= SOAK_MAX_REQ_BYTES) {
                        (void)send_simple_response(io, 413, "Payload Too Large", "text/plain", "body too large", false);
                        isurus_arena_reset(mark);
                        free(req);
                        return;
                    }
                    ssize_t r = io_read(io, req + buffered, SOAK_MAX_REQ_BYTES - buffered);
                    if (r <= 0) {
                        isurus_arena_reset(mark);
                        free(req);
                        return;
                    }
                    buffered += (size_t)r;
                    req[buffered] = '\0';
                }
                body_len = cl;
            }
        }

        bool ok = false;
        if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
            ok = send_simple_response(io, 200, "OK", "application/json", "{\"status\":\"ok\"}", keep_alive);
        } else if (strcmp(method, "GET") == 0 && strcmp(path, "/json") == 0) {
            ok = send_simple_response(io, 200, "OK", "application/json", "{\"status\":\"ok\",\"msg\":\"hello\"}", keep_alive);
        } else if (strcmp(method, "GET") == 0 && strcmp(path, "/chunked") == 0) {
            static const char* const chunks[] = {
                "{\"part\":1,",
                "\"proto\":\"http/1.1\",",
                "\"encoding\":\"chunked\",",
                "\"status\":\"ok\"}"
            };
            ok = send_chunked_response(io, "application/json", chunks, 4U, keep_alive);
        } else if (strcmp(method, "POST") == 0 && strcmp(path, "/echo-chunked") == 0 && decoded) {
            char meta[64];
            snprintf(meta, sizeof(meta), "{\"len\":%zu,\"echo\":\"", decoded_len);
            const char* parts[3] = { meta, decoded, "\"}" };
            ok = send_chunked_response(io, "application/json", parts, 3U, keep_alive);
        } else {
            ok = send_simple_response(io, 404, "Not Found", "text/plain", "Not Found", keep_alive);
        }

        if (decoded) {
            free(decoded);
            decoded = NULL;
        }
        isurus_arena_reset(mark);
        reqs_handled++;

        if (!ok || !keep_alive) break;

        size_t consumed = body_off + body_len;
        if (consumed < buffered) {
            memmove(req, req + consumed, buffered - consumed);
            buffered -= consumed;
        } else {
            buffered = 0U;
        }
        req[buffered] = '\0';
    }

    free(req);
}

static void* worker_main(void* arg) {
    conn_ctx_t* ctx = (conn_ctx_t*)arg;
    int fd = ctx->fd;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    SSL_CTX* ssl_ctx = ctx->ssl_ctx;
#endif
    free(ctx);

    struct timeval tv;
    tv.tv_sec = SOAK_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    io_handle_t io;
    memset(&io, 0, sizeof(io));
    io.fd = fd;

#ifdef ISURUS_TLS_ENABLE_OPENSSL
    if (ssl_ctx) {
        SSL* ssl = SSL_new(ssl_ctx);
        if (!ssl) {
            close(fd);
            worker_release();
            return NULL;
        }
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) != 1) {
            SSL_free(ssl);
            close(fd);
            return NULL;
        }
        io.ssl = ssl;
    }
#endif

    handle_connection(&io);

#ifdef ISURUS_TLS_ENABLE_OPENSSL
    if (io.ssl) {
        SSL_shutdown(io.ssl);
        SSL_free(io.ssl);
    }
#endif
    close(fd);
    worker_release();
    return NULL;
}

static void usage(const char* prog) {
    fprintf(stderr, "Usage: %s [--port N] [--tls-cert FILE --tls-key FILE]\n", prog);
}

int main(int argc, char** argv) {
    int port = SOAK_DEFAULT_PORT;
    const char* tls_cert = NULL;
    const char* tls_key = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--tls-cert") == 0 && i + 1 < argc) {
            tls_cert = argv[++i];
        } else if (strcmp(argv[i], "--tls-key") == 0 && i + 1 < argc) {
            tls_key = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (argv[i][0] != '-') {
            port = atoi(argv[i]);
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (port < 0 || port > 65535) {
        fprintf(stderr, "invalid port: %d\n", port);
        return 2;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

#ifdef ISURUS_TLS_ENABLE_OPENSSL
    SSL_CTX* ssl_ctx = NULL;
    if (tls_cert || tls_key) {
        if (!tls_cert || !tls_key) {
            fprintf(stderr, "both --tls-cert and --tls-key are required\n");
            return 2;
        }
        ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!ssl_ctx) {
            fprintf(stderr, "SSL_CTX_new failed\n");
            return 1;
        }
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        if (SSL_CTX_use_certificate_file(ssl_ctx, tls_cert, SSL_FILETYPE_PEM) <= 0 ||
            SSL_CTX_use_PrivateKey_file(ssl_ctx, tls_key, SSL_FILETYPE_PEM) <= 0 ||
            SSL_CTX_check_private_key(ssl_ctx) <= 0) {
            fprintf(stderr, "failed to load TLS cert/key\n");
            SSL_CTX_free(ssl_ctx);
            return 1;
        }
    }
#else
    if (tls_cert || tls_key) {
        fprintf(stderr, "TLS requested but binary was compiled without -DISURUS_TLS_ENABLE_OPENSSL\n");
        return 3;
    }
#endif

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }
    int opt = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(listen_fd);
        return 1;
    }
    if (listen(listen_fd, SOAK_BACKLOG) != 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(listen_fd, (struct sockaddr*)&addr, &alen) == 0) {
        port = ntohs(addr.sin_port);
    }

    int tls_on = 0;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    tls_on = (ssl_ctx != NULL) ? 1 : 0;
#endif
    printf("READY port=%d tls=%d\n", port, tls_on);
    fflush(stdout);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256U * 1024U);

    while (!g_stop) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(listen_fd, (struct sockaddr*)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        conn_ctx_t* ctx = (conn_ctx_t*)calloc(1U, sizeof(conn_ctx_t));
        if (!ctx) {
            close(cfd);
            continue;
        }
        ctx->fd = cfd;
#ifdef ISURUS_TLS_ENABLE_OPENSSL
        ctx->ssl_ctx = ssl_ctx;
#endif
        pthread_mutex_lock(&g_workers_mu);
        if (g_active_workers >= SOAK_MAX_WORKERS) {
            pthread_mutex_unlock(&g_workers_mu);
            free(ctx);
            close(cfd);
            continue;
        }
        g_active_workers++;
        pthread_mutex_unlock(&g_workers_mu);
        pthread_t th;
        if (pthread_create(&th, &attr, worker_main, ctx) != 0) {
            worker_release();
            free(ctx);
            close(cfd);
        }
    }

    pthread_mutex_lock(&g_workers_mu);
    while (g_active_workers > 0) {
        pthread_cond_wait(&g_workers_cv, &g_workers_mu);
    }
    pthread_mutex_unlock(&g_workers_mu);
    pthread_attr_destroy(&attr);
    close(listen_fd);
#ifdef ISURUS_TLS_ENABLE_OPENSSL
    if (ssl_ctx) SSL_CTX_free(ssl_ctx);
#endif
    return 0;
}
