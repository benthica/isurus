#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <pthread.h>
#include "isurus_redis_client.h"

static void *mock_redis_server(void *arg) {
    int lfd = *(int *)arg;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return NULL;
    char line[256];
    for (;;) {
        if (isurus_rc_read_line(cfd, line, sizeof(line)) < 1) break;
        if (line[0] != '*') break;
        int argc = atoi(line + 1);
        char argv[4][128];
        memset(argv, 0, sizeof(argv));
        for (int i = 0; i < argc && i < 4; i++) {
            if (isurus_rc_read_line(cfd, line, sizeof(line)) < 1) { close(cfd); return NULL; }
            int blen = atoi(line + 1);
            if (blen < 0 || blen >= 127) { close(cfd); return NULL; }
            if (isurus_rc_recv_exact(cfd, argv[i], (size_t)blen) != 0) { close(cfd); return NULL; }
            argv[i][blen] = '\0';
            char crlf[2];
            (void)isurus_rc_recv_exact(cfd, crlf, 2);
        }
        if (strcmp(argv[0], "PING") == 0) {
            const char *r = "+PONG\r\n";
            (void)isurus_rc_send_all(cfd, r, strlen(r));
        } else if (strcmp(argv[0], "SET") == 0) {
            const char *r = "+OK\r\n";
            (void)isurus_rc_send_all(cfd, r, strlen(r));
        } else if (strcmp(argv[0], "GET") == 0) {
            const char *r = "$11\r\nhello-world\r\n";
            (void)isurus_rc_send_all(cfd, r, strlen(r));
        } else if (strcmp(argv[0], "INCR") == 0) {
            const char *r = ":42\r\n";
            (void)isurus_rc_send_all(cfd, r, strlen(r));
        } else if (strcmp(argv[0], "HSET") == 0) {
            const char *r = ":1\r\n";
            (void)isurus_rc_send_all(cfd, r, strlen(r));
        } else if (strcmp(argv[0], "HGET") == 0) {
            const char *r = "$4\r\npaid\r\n";
            (void)isurus_rc_send_all(cfd, r, strlen(r));
        }
    }
    close(cfd);
    return NULL;
}

int main(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);

    pthread_t th;
    assert(pthread_create(&th, NULL, mock_redis_server, &lfd) == 0);

    isurus_redis_conn_t c;
    isurus_redis_reply_t rep;
    assert(isurus_redis_connect(&c, "127.0.0.1", port, 3000) == 0);
    assert(isurus_redis_ping(&c, &rep) == 0 && rep.kind == ISURUS_RESP_SIMPLE && strcmp(rep.str_val, "PONG") == 0);
    assert(isurus_redis_set(&c, "k1", "hello-world", &rep) == 0 && strcmp(rep.str_val, "OK") == 0);
    assert(isurus_redis_get(&c, "k1", &rep) == 0 && rep.kind == ISURUS_RESP_BULK && strcmp(rep.str_val, "hello-world") == 0);
    assert(isurus_redis_incr(&c, "ctr", &rep) == 0 && rep.kind == ISURUS_RESP_INT && rep.int_val == 42);
    assert(isurus_redis_hset(&c, "ord:1", "status", "paid", &rep) == 0 && rep.int_val == 1);
    assert(isurus_redis_hget(&c, "ord:1", "status", &rep) == 0 && strcmp(rep.str_val, "paid") == 0);

    isurus_redis_close(&c);
    pthread_join(th, NULL);
    close(lfd);
    printf("PASS: test_redis_client_live (PING/SET/GET/INCR/HSET/HGET over loopback TCP)\n");
    return 0;
}
