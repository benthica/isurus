#ifndef ISURUS_REDIS_CLIENT_H
#define ISURUS_REDIS_CLIENT_H

/*
 * Isurus Wave 11 #102 — Live TCP Redis/RESP3 Client (Zero-Dep ISO C99)
 * Connects over TCP to isurus-kv or any Redis/RESP2/RESP3 server.
 * Supports PING, SET, GET, EXPIRE, TTL, INCR, HSET, HGET, DEL.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET isurus_rc_sock_t;
  #define ISURUS_RC_INVALID_SOCK INVALID_SOCKET
  static inline void isurus_rc_close_sock(isurus_rc_sock_t s) { closesocket(s); }
#else
  #include <unistd.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  typedef int isurus_rc_sock_t;
  #define ISURUS_RC_INVALID_SOCK (-1)
  static inline void isurus_rc_close_sock(isurus_rc_sock_t s) { close(s); }
#endif

typedef enum {
    ISURUS_RESP_SIMPLE = 1,
    ISURUS_RESP_ERROR  = 2,
    ISURUS_RESP_INT    = 3,
    ISURUS_RESP_BULK   = 4,
    ISURUS_RESP_NULL   = 5
} isurus_resp_kind_t;

typedef struct {
    isurus_resp_kind_t kind;
    int64_t int_val;
    char str_val[512];
} isurus_redis_reply_t;

typedef struct {
    isurus_rc_sock_t fd;
    int connected;
} isurus_redis_conn_t;

static inline int isurus_rc_send_all(isurus_rc_sock_t fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send(fd, buf + sent, (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static inline int isurus_rc_read_line(isurus_rc_sock_t fd, char *out, size_t cap) {
    size_t pos = 0;
    while (pos + 1 < cap) {
        char c = 0;
        int n = (int)recv(fd, &c, 1, 0);
        if (n <= 0) return -1;
        out[pos++] = c;
        if (pos >= 2 && out[pos - 2] == '\r' && out[pos - 1] == '\n') {
            out[pos - 2] = '\0';
            return (int)(pos - 2);
        }
    }
    return -1;
}

static inline int isurus_rc_recv_exact(isurus_rc_sock_t fd, char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = (int)recv(fd, buf + got, (int)(len - got), 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static inline int isurus_redis_connect(isurus_redis_conn_t *c, const char *host, uint16_t port, int timeout_ms) {
    if (!c || !host) return -1;
    memset(c, 0, sizeof(*c));
    c->fd = ISURUS_RC_INVALID_SOCK;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return -1;
    isurus_rc_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == ISURUS_RC_INVALID_SOCK) return -1;
#ifndef _WIN32
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
#else
    (void)timeout_ms;
#endif
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        isurus_rc_close_sock(fd);
        return -1;
    }
    c->fd = fd;
    c->connected = 1;
    return 0;
}

static inline int isurus_redis_cmd_argv(isurus_redis_conn_t *c, int argc, const char **argv, isurus_redis_reply_t *rep) {
    if (!c || !c->connected || argc <= 0 || !argv || !rep) return -1;
    memset(rep, 0, sizeof(*rep));
    char wire[2048];
    int n = snprintf(wire, sizeof(wire), "*%d\r\n", argc);
    if (n <= 0 || (size_t)n >= sizeof(wire)) return -1;
    size_t pos = (size_t)n;
    for (int i = 0; i < argc; i++) {
        size_t alen = strlen(argv[i]);
        int h = snprintf(wire + pos, sizeof(wire) - pos, "$%u\r\n", (unsigned)alen);
        if (h <= 0 || pos + (size_t)h + alen + 2 >= sizeof(wire)) return -1;
        pos += (size_t)h;
        memcpy(wire + pos, argv[i], alen); pos += alen;
        wire[pos++] = '\r'; wire[pos++] = '\n';
    }
    if (isurus_rc_send_all(c->fd, wire, pos) != 0) return -1;

    char line[512];
    int llen = isurus_rc_read_line(c->fd, line, sizeof(line));
    if (llen < 1) return -1;
    char prefix = line[0];
    if (prefix == '+') {
        rep->kind = ISURUS_RESP_SIMPLE;
        snprintf(rep->str_val, sizeof(rep->str_val), "%s", line + 1);
        return 0;
    } else if (prefix == '-') {
        rep->kind = ISURUS_RESP_ERROR;
        snprintf(rep->str_val, sizeof(rep->str_val), "%s", line + 1);
        return 0;
    } else if (prefix == ':') {
        rep->kind = ISURUS_RESP_INT;
        rep->int_val = strtoll(line + 1, NULL, 10);
        return 0;
    } else if (prefix == '_') {
        rep->kind = ISURUS_RESP_NULL;
        return 0;
    } else if (prefix == '$') {
        long blen = strtol(line + 1, NULL, 10);
        if (blen < 0) {
            rep->kind = ISURUS_RESP_NULL;
            return 0;
        }
        if ((size_t)blen >= sizeof(rep->str_val)) return -1;
        if (blen > 0 && isurus_rc_recv_exact(c->fd, rep->str_val, (size_t)blen) != 0) return -1;
        rep->str_val[blen] = '\0';
        char crlf[2];
        if (isurus_rc_recv_exact(c->fd, crlf, 2) != 0) return -1;
        rep->kind = ISURUS_RESP_BULK;
        return 0;
    }
    return -1;
}

static inline int isurus_redis_ping(isurus_redis_conn_t *c, isurus_redis_reply_t *rep) {
    const char *argv[1] = { "PING" };
    return isurus_redis_cmd_argv(c, 1, argv, rep);
}

static inline int isurus_redis_set(isurus_redis_conn_t *c, const char *key, const char *val, isurus_redis_reply_t *rep) {
    const char *argv[3] = { "SET", key, val };
    return isurus_redis_cmd_argv(c, 3, argv, rep);
}

static inline int isurus_redis_get(isurus_redis_conn_t *c, const char *key, isurus_redis_reply_t *rep) {
    const char *argv[2] = { "GET", key };
    return isurus_redis_cmd_argv(c, 2, argv, rep);
}

static inline int isurus_redis_incr(isurus_redis_conn_t *c, const char *key, isurus_redis_reply_t *rep) {
    const char *argv[2] = { "INCR", key };
    return isurus_redis_cmd_argv(c, 2, argv, rep);
}

static inline int isurus_redis_hset(isurus_redis_conn_t *c, const char *key, const char *field, const char *val, isurus_redis_reply_t *rep) {
    const char *argv[4] = { "HSET", key, field, val };
    return isurus_redis_cmd_argv(c, 4, argv, rep);
}

static inline int isurus_redis_hget(isurus_redis_conn_t *c, const char *key, const char *field, isurus_redis_reply_t *rep) {
    const char *argv[3] = { "HGET", key, field };
    return isurus_redis_cmd_argv(c, 3, argv, rep);
}

static inline void isurus_redis_close(isurus_redis_conn_t *c) {
    if (!c || !c->connected) return;
    isurus_rc_close_sock(c->fd);
    c->fd = ISURUS_RC_INVALID_SOCK;
    c->connected = 0;
}

#endif /* ISURUS_REDIS_CLIENT_H */
