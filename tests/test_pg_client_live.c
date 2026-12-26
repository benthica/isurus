#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <pthread.h>
#include "isurus_pg_client.h"

static void send_pg_frame(int fd, char type, const uint8_t *body, size_t blen) {
    uint8_t hdr[5];
    hdr[0] = (uint8_t)type;
    isurus_pg_put_be32(hdr + 1, (uint32_t)(blen + 4u));
    (void)isurus_pg_send_all(fd, hdr, 5);
    if (blen > 0) (void)isurus_pg_send_all(fd, body, blen);
}

static void *mock_pg_server(void *arg) {
    int lfd = *(int *)arg;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return NULL;

    /* 1. Read StartupMessage */
    uint8_t lenbuf[4];
    if (isurus_pg_recv_exact(cfd, lenbuf, 4) != 0) { close(cfd); return NULL; }
    uint32_t slen = isurus_pg_get_be32(lenbuf);
    uint8_t sbody[512];
    if (slen > 4 && slen - 4 <= sizeof(sbody)) {
        (void)isurus_pg_recv_exact(cfd, sbody, slen - 4);
    }

    /* Request Cleartext password (auth_kind=3), read 'p', reply AuthOk + ReadyForQuery */
    uint8_t auth3[4]; isurus_pg_put_be32(auth3, 3u);
    send_pg_frame(cfd, 'R', auth3, 4);
    char mtype = 0; uint8_t pbuf[512]; size_t plen = 0;
    if (isurus_pg_read_msg(cfd, &mtype, pbuf, sizeof(pbuf), &plen) != 0 || mtype != 'p') {
        close(cfd); return NULL;
    }
    uint8_t auth0[4]; isurus_pg_put_be32(auth0, 0u);
    send_pg_frame(cfd, 'R', auth0, 4);
    uint8_t rfq[1] = { 'I' };
    send_pg_frame(cfd, 'Z', rfq, 1);

    /* Loop queries until Terminate ('X') */
    while (isurus_pg_read_msg(cfd, &mtype, pbuf, sizeof(pbuf), &plen) == 0) {
        if (mtype == 'X') break;
        if (mtype == 'Q' || mtype == 'S') {
            /* Send RowDescription: 2 columns ("id", "status") */
            uint8_t rowdesc[128]; size_t p = 0;
            isurus_pg_put_be16(rowdesc + p, 2u); p += 2;
            memcpy(rowdesc + p, "id", 3); p += 3; memset(rowdesc + p, 0, 18); p += 18;
            memcpy(rowdesc + p, "status", 7); p += 7; memset(rowdesc + p, 0, 18); p += 18;
            send_pg_frame(cfd, 'T', rowdesc, p);

            /* Send DataRow: ("ord-101", "paid") */
            uint8_t drow[128]; p = 0;
            isurus_pg_put_be16(drow + p, 2u); p += 2;
            isurus_pg_put_be32(drow + p, 7u); p += 4; memcpy(drow + p, "ord-101", 7); p += 7;
            isurus_pg_put_be32(drow + p, 4u); p += 4; memcpy(drow + p, "paid", 4); p += 4;
            send_pg_frame(cfd, 'D', drow, p);

            const char *tag = "SELECT 1";
            send_pg_frame(cfd, 'C', (const uint8_t *)tag, strlen(tag) + 1);
            send_pg_frame(cfd, 'Z', rfq, 1);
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
    assert(pthread_create(&th, NULL, mock_pg_server, &lfd) == 0);

    isurus_pg_conn_t conn;
    assert(isurus_pg_connect(&conn, "127.0.0.1", port, "isurus", "orders_db", "s3cr3t", 3000) == 0);
    assert(conn.connected == 1);
    assert(conn.tx_status == 'I');

    isurus_pg_result_t res;
    assert(isurus_pg_query(&conn, "SELECT id, status FROM orders LIMIT 1", &res) == 0);
    assert(res.col_count == 2);
    assert(strcmp(res.cols[0].name, "id") == 0);
    assert(strcmp(res.cols[1].name, "status") == 0);
    assert(res.row_count == 1);
    assert(strcmp(res.rows[0].cells[0], "ord-101") == 0);
    assert(strcmp(res.rows[0].cells[1], "paid") == 0);
    assert(strcmp(res.command_tag, "SELECT 1") == 0);

    const char *params[1] = { "ord-101" };
    assert(isurus_pg_exec_params(&conn, "SELECT id, status FROM orders WHERE id = $1", 1, params, &res) == 0);
    assert(res.row_count == 1);
    assert(strcmp(res.rows[0].cells[0], "ord-101") == 0);

    isurus_pg_close(&conn);
    pthread_join(th, NULL);
    close(lfd);
    printf("PASS: test_pg_client_live (auth + simple query + extended params over loopback TCP)\n");
    return 0;
}
