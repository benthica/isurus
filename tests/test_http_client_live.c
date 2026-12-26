#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <pthread.h>
#include "isurus_http_client_live.h"

static void *mock_http_server(void *arg) {
    int lfd = *(int *)arg;
    for (int i = 0; i < 2; i++) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) break;
        char buf[2048];
        int n = (int)recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            if (strstr(buf, "GET /chunked ")) {
                const char *resp =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    "8\r\n{\"ok\":tr\r\n"
                    "3\r\nue}\r\n"
                    "0\r\n\r\n";
                (void)send(cfd, resp, strlen(resp), 0);
            } else {
                const char *resp =
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
                    "Content-Length: 16\r\nConnection: close\r\n\r\n"
                    "{\"id\":\"ord-901\"}";
                (void)send(cfd, resp, strlen(resp), 0);
            }
        }
        close(cfd);
    }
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
    assert(pthread_create(&th, NULL, mock_http_server, &lfd) == 0);

    isurus_http_resp_t resp;
    /* 1. SSRF private-IP block test */
    assert(isurus_http_request("127.0.0.1", port, "GET", "/", NULL, NULL, 1, 2000, &resp) == -2);
    /* 2. CRLF header injection block test */
    assert(isurus_http_request("127.0.0.1", port, "GET", "/bad\r\nX-Inject: 1", NULL, NULL, 0, 2000, &resp) == -3);
    /* 3. Live POST JSON test */
    assert(isurus_http_request("127.0.0.1", port, "POST", "/v1/orders",
                               "Content-Type: application/json\r\n", "{\"qty\":2}", 0, 3000, &resp) == 0);
    assert(resp.status_code == 201);
    assert(strcmp(resp.content_type, "application/json") == 0);
    assert(strcmp(resp.body, "{\"id\":\"ord-901\"}") == 0);
    /* 4. Live chunked Transfer-Encoding test */
    assert(isurus_http_request("127.0.0.1", port, "GET", "/chunked", NULL, NULL, 0, 3000, &resp) == 0);
    assert(resp.status_code == 200);
    assert(resp.was_chunked == 1);
    assert(strncmp(resp.body, "{\"ok\":true}", 11) == 0);

    pthread_join(th, NULL);
    close(lfd);
    printf("PASS: test_http_client_live (SSRF guard + CRLF block + POST + chunked decoding)\n");
    return 0;
}
