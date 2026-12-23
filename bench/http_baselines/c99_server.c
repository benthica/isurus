#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DEFAULT_PORT 8080
#define BACKLOG 128
#define MAX_REQ_BUF 4096

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static bool write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static ssize_t read_request(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap - 1) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL || strstr(buf, "\n\n") != NULL) {
            break;
        }
    }
    buf[total] = '\0';
    return (ssize_t)total;
}

static int parse_port(const char *str) {
    char *end = NULL;
    long val;
    if (str == NULL || *str == '\0') {
        return DEFAULT_PORT;
    }
    errno = 0;
    val = strtol(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0' || val < 1 || val > 65535) {
        return -1;
    }
    return (int)val;
}

static void handle_client(int client_fd) {
    static const char RESP_HEALTH[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 15\r\n"
        "Connection: close\r\n"
        "\r\n"
        "{\"status\":\"ok\"}";

    static const char RESP_JSON[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 29\r\n"
        "Connection: close\r\n"
        "\r\n"
        "{\"status\":\"ok\",\"msg\":\"hello\"}";

    static const char RESP_404[] =
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 9\r\n"
        "Connection: close\r\n"
        "\r\n"
        "Not Found";

    char req[MAX_REQ_BUF];
    ssize_t nread = read_request(client_fd, req, sizeof(req));
    if (nread <= 0) {
        return;
    }

    char *line_end = strstr(req, "\r\n");
    if (line_end == NULL) {
        line_end = strchr(req, '\n');
    }
    if (line_end != NULL) {
        *line_end = '\0';
    }

    char *sp1 = strchr(req, ' ');
    if (sp1 == NULL) {
        (void)write_all(client_fd, RESP_404, sizeof(RESP_404) - 1);
        return;
    }
    *sp1 = '\0';

    char *path = sp1 + 1;
    char *sp2 = strchr(path, ' ');
    if (sp2 != NULL) {
        *sp2 = '\0';
    }

    if (strcmp(req, "GET") == 0) {
        if (strcmp(path, "/health") == 0) {
            (void)write_all(client_fd, RESP_HEALTH, sizeof(RESP_HEALTH) - 1);
            return;
        }
        if (strcmp(path, "/json") == 0) {
            (void)write_all(client_fd, RESP_JSON, sizeof(RESP_JSON) - 1);
            return;
        }
    }

    (void)write_all(client_fd, RESP_404, sizeof(RESP_404) - 1);
}

int main(int argc, char **argv) {
    int port = DEFAULT_PORT;
    if (argc > 1) {
        port = parse_port(argv[1]);
    } else {
        const char *env_port = getenv("PORT");
        if (env_port != NULL) {
            port = parse_port(env_port);
        }
    }
    if (port < 1 || port > 65535) {
        fprintf(stderr, "invalid port\n");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    struct sigaction sa_pipe;
    memset(&sa_pipe, 0, sizeof(sa_pipe));
    sa_pipe.sa_handler = SIG_IGN;
    sigemptyset(&sa_pipe.sa_mask);
    (void)sigaction(SIGPIPE, &sa_pipe, NULL);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
        close(server_fd);
        return 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, BACKLOG) < 0) {
        perror("listen");
        close(server_fd);
        return 1;
    }

    while (!g_stop) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("accept");
            break;
        }
        handle_client(client_fd);
        close(client_fd);
    }

    close(server_fd);
    return 0;
}
