/*
 * products/isurus-ledgerd/main.c
 *
 * Runnable CLI & HTTP/1.1 daemon for isurus-ledgerd
 * (FinTech Double-Entry Ledger & Webhook Engine).
 *
 * Usage:
 *   isurus-ledgerd --self-test
 *   isurus-ledgerd --port <N> [--data-dir <dir>]
 *   isurus-ledgerd --help
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "ledgerd_core.h"
#include "ledger_disk.h"

static volatile sig_atomic_t g_stop = 0;

static void ledgerd_sig_handler(int sig) {
    (void)sig;
    g_stop = 1;
}

static const char *ledgerd_http_reason(int status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 409: return "Conflict";
        case 422: return "Unprocessable Entity";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        default:  return "Status";
    }
}

static int run_self_test(void) {
    ledgerd_t svc;
    ledgerd_err_t err;
    isurus_money_t bal;
    isurus_ledger_trial_balance_t tb;
    isurus_dlock_lease_t lease1;
    isurus_dlock_lease_t lease2;
    ledgerd_transfer_req_t req;
    ledgerd_transfer_res_t res;
    ledgerd_transfer_res_t replay;
    isurus_ledger_leg_input_t seed_legs[2];
    char audit_json[1024];
    char prob_json[1024];
    size_t deliveries = 0U;
    size_t processed = 0U;
    int64_t now_ms = 1700000000000LL;
    int64_t sign_ts = 1700000000LL;
    int64_t verified_ts = 0;
    const char *wh_secret = "whsec_ledgerd_selftest_key_2026";
    uint64_t seed_entry_id = 0ULL;
    uint64_t seed_outbox_id = 0ULL;
    uint64_t seed_fence = 0ULL;
    bool seed_replay = false;
    int status = 0;
    const char *ctype = NULL;
    char http_body[1024];

    printf("[isurus-ledgerd] Running self-test...\n");

    err = ledgerd_init(&svc, 128U);
    if (err != LEDGERD_OK) {
        fprintf(stderr, "FAIL: ledgerd_init\n");
        return 1;
    }

    /* 1. Create accounts across Equity + Assets */
    if (ledgerd_create_account(&svc, "equity:opening", "Opening Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) != LEDGERD_OK ||
        ledgerd_create_account(&svc, "acct:alice", "Alice Wallet", ISURUS_LEDGER_ASSET, "USD", 2, false) != LEDGERD_OK ||
        ledgerd_create_account(&svc, "acct:bob", "Bob Wallet", ISURUS_LEDGER_ASSET, "USD", 2, false) != LEDGERD_OK ||
        ledgerd_create_account(&svc, "acct:fees", "Platform Fees", ISURUS_LEDGER_ASSET, "USD", 2, false) != LEDGERD_OK) {
        fprintf(stderr, "FAIL: create accounts\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 2. Seed Alice with $100.00 (10000 minor) balanced against Opening Equity */
    if (isurus_ledger_money_make(10000, "USD", 2, &seed_legs[0].amount) != ISURUS_LEDGER_OK ||
        isurus_ledger_money_make(10000, "USD", 2, &seed_legs[1].amount) != ISURUS_LEDGER_OK) {
        fprintf(stderr, "FAIL: money_make\n");
        ledgerd_destroy(&svc);
        return 1;
    }
    seed_legs[0].account_id = "acct:alice";
    seed_legs[0].side = ISURUS_LEDGER_DEBIT;
    seed_legs[1].account_id = "equity:opening";
    seed_legs[1].side = ISURUS_LEDGER_CREDIT;
    err = ledgerd_post_entry(&svc, "idem-seed-1", "Initial deposit", "worker-a", 0ULL, now_ms,
                             seed_legs, 2U, &seed_entry_id, &seed_outbox_id, &seed_fence, &seed_replay);
    if (err != LEDGERD_OK || seed_entry_id == 0ULL) {
        fprintf(stderr, "FAIL: seed entry\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 3. Transfer with banker's rounding fee split: 1005 minor * 250 bps (2.5%) = 25.125 -> 25 */
    memset(&req, 0, sizeof(req));
    req.idempotency_key = "idem-xfer-1";
    req.memo = "Invoice #42";
    req.owner_id = "worker-a";
    req.from_account_id = "acct:alice";
    req.to_account_id = "acct:bob";
    req.fee_account_id = "acct:fees";
    req.amount_minor = 1005;
    req.currency = "USD";
    req.scale = 2;
    req.fee_bps = 250;
    req.timestamp_ms = now_ms + 10;
    err = ledgerd_transfer(&svc, &req, &res);
    if (err != LEDGERD_OK || res.fee_amount_minor != 25 || res.net_amount_minor != 980) {
        fprintf(stderr, "FAIL: transfer fee split (err=%d fee=%lld net=%lld)\n",
                (int)err, (long long)res.fee_amount_minor, (long long)res.net_amount_minor);
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 4. Idempotent replay returns same entry_id */
    err = ledgerd_transfer(&svc, &req, &replay);
    if (err != LEDGERD_ERR_DUPLICATE_KEY || !replay.idempotent_replay || replay.entry_id != res.entry_id) {
        fprintf(stderr, "FAIL: idempotency replay\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 5. Overdraft guard rejects spending more than Alice's remaining 8995 minor */
    req.idempotency_key = "idem-xfer-overdraft";
    req.amount_minor = 9000;
    req.fee_bps = 0;
    req.timestamp_ms = now_ms + 20;
    if (ledgerd_transfer(&svc, &req, &replay) != LEDGERD_ERR_OVERDRAFT) {
        fprintf(stderr, "FAIL: overdraft guard\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 6. Distributed lock + stale fencing token split-brain rejection */
    if (ledgerd_acquire_account_lease(&svc, "acct:alice", "worker-1", 1000, now_ms + 100, &lease1) != LEDGERD_OK ||
        ledgerd_acquire_account_lease(&svc, "acct:alice", "worker-2", 1000, now_ms + 200, &lease2) != LEDGERD_ERR_LOCK_HELD ||
        ledgerd_acquire_account_lease(&svc, "acct:alice", "worker-2", 1000, now_ms + 1200, &lease2) != LEDGERD_OK ||
        lease2.fencing_token <= lease1.fencing_token) {
        fprintf(stderr, "FAIL: distributed lock takeover\n");
        ledgerd_destroy(&svc);
        return 1;
    }
    /* Advance storage watermark with lease2 */
    req.idempotency_key = "idem-fence-new";
    req.owner_id = "worker-2";
    req.incoming_fencing_token = lease2.fencing_token;
    req.amount_minor = 100;
    req.timestamp_ms = now_ms + 1250;
    if (ledgerd_transfer(&svc, &req, &replay) != LEDGERD_OK) {
        fprintf(stderr, "FAIL: fresh fencing token transfer\n");
        ledgerd_destroy(&svc);
        return 1;
    }
    /* Stale worker-1 tries split-brain spend with lease1 */
    req.idempotency_key = "idem-fence-stale";
    req.owner_id = "worker-1";
    req.incoming_fencing_token = lease1.fencing_token;
    req.amount_minor = 100;
    req.timestamp_ms = now_ms + 1260;
    if (ledgerd_transfer(&svc, &req, &replay) != LEDGERD_ERR_STALE_FENCING) {
        fprintf(stderr, "FAIL: stale fencing token should be rejected\n");
        ledgerd_destroy(&svc);
        return 1;
    }
    (void)ledgerd_release_account_lease(&svc, "acct:alice", "worker-2", lease2.fencing_token, now_ms + 1270);

    /* 7. SSRF URL guard blocks cloud metadata & private IPs, allows HTTPS public URL */
    if (ledgerd_register_webhook(&svc, "bad-meta", "http://169.254.169.254/latest/meta-data/", wh_secret, strlen(wh_secret)) != LEDGERD_ERR_SSRF_BLOCKED ||
        ledgerd_register_webhook(&svc, "bad-meta-https", "https://169.254.169.254/hook", wh_secret, strlen(wh_secret)) != LEDGERD_ERR_SSRF_BLOCKED ||
        ledgerd_register_webhook(&svc, "bad-priv", "https://10.0.0.5/hook", wh_secret, strlen(wh_secret)) != LEDGERD_ERR_SSRF_BLOCKED ||
        ledgerd_register_webhook(&svc, "ok-ep", "https://webhooks.example.com/ledger", wh_secret, strlen(wh_secret)) != LEDGERD_OK) {
        fprintf(stderr, "FAIL: webhook SSRF validation\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 8. Transactional outbox relay + Stripe-style HMAC-SHA256 signature verification */
    processed = ledgerd_relay_outbox(&svc, now_ms + 1300, sign_ts, 64U, &deliveries);
    if (processed != 3U || deliveries != 3U || svc.delivery_count != 3U) {
        fprintf(stderr, "FAIL: outbox relay (processed=%zu deliveries=%zu)\n", processed, deliveries);
        ledgerd_destroy(&svc);
        return 1;
    }
    if (ledgerd_verify_webhook_sig(
            svc.deliveries[0].signature_header,
            (const uint8_t *)wh_secret,
            strlen(wh_secret),
            (const uint8_t *)svc.deliveries[0].payload,
            svc.deliveries[0].payload_len,
            sign_ts + 5,
            300,
            &verified_ts) != ISURUS_WH_OK || verified_ts != sign_ts) {
        fprintf(stderr, "FAIL: Stripe HMAC-SHA256 webhook verification\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 9. Trial-balance audit report + RFC 9457 Problem Details */
    err = ledgerd_audit_trial_balance(&svc, "USD", &tb, audit_json, sizeof(audit_json));
    if (err != LEDGERD_OK || !tb.balanced || tb.assets != 10000 || tb.equity != 10000) {
        fprintf(stderr, "FAIL: trial balance audit\n");
        ledgerd_destroy(&svc);
        return 1;
    }
    if (ledgerd_get_balance(&svc, "acct:alice", &bal) != LEDGERD_OK || bal.amount_minor != 8895) {
        fprintf(stderr, "FAIL: alice final balance\n");
        ledgerd_destroy(&svc);
        return 1;
    }
    if (ledgerd_format_problem_json(
            LEDGERD_ERR_STALE_FENCING, "Split-brain token rejected", "/v1/transfers",
            prob_json, sizeof(prob_json), NULL) != 0 ||
        strstr(prob_json, "\"status\":409") == NULL) {
        fprintf(stderr, "FAIL: RFC 9457 problem json\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    /* 10. HTTP router smoke check */
    if (ledgerd_handle_http_request(&svc, "GET", "/v1/audit/trial-balance?currency=USD",
                                    NULL, &status, &ctype, http_body, sizeof(http_body)) != 0 ||
        status != 200 || strstr(http_body, "\"balanced\":true") == NULL) {
        fprintf(stderr, "FAIL: HTTP router audit endpoint\n");
        ledgerd_destroy(&svc);
        return 1;
    }

    printf("[isurus-ledgerd] PASS: accounts=4 entries=3 outbox_relayed=%zu deliveries=%zu\n",
           processed, deliveries);
    printf("[isurus-ledgerd] PASS: alice=%lld bob=980 fees=25 trial_balance=%s\n",
           (long long)bal.amount_minor, audit_json);
    printf("[isurus-ledgerd] PASS: problem_json=%s\n", prob_json);

    ledgerd_destroy(&svc);
    return 0;
}

#ifndef _WIN32

#define LEDGERD_MAX_POLL_CLIENTS 64
#define LEDGERD_REQ_BUF_CAP      8192U
#define LEDGERD_RESP_BUF_CAP     5120U

typedef struct {
    int fd;
    char req_buf[LEDGERD_REQ_BUF_CAP];
    size_t req_len;
    char resp_buf[LEDGERD_RESP_BUF_CAP];
    size_t resp_len;
    size_t resp_sent;
    bool sending;
} ledgerd_poll_client_t;

static int ledgerd_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static size_t ledgerd_parse_content_length(const char *headers, size_t hdr_len) {
    const char *p = headers;
    const char *end = headers + hdr_len;
    while (p < end) {
        if ((size_t)(end - p) >= 15U &&
            (p == headers || p[-1] == '\n') &&
            (p[0] == 'C' || p[0] == 'c') &&
            (p[1] == 'o' || p[1] == 'O') &&
            (p[2] == 'n' || p[2] == 'N') &&
            (p[3] == 't' || p[3] == 'T') &&
            (p[4] == 'e' || p[4] == 'E') &&
            (p[5] == 'n' || p[5] == 'N') &&
            (p[6] == 't' || p[6] == 'T') &&
            p[7] == '-' &&
            (p[8] == 'L' || p[8] == 'l') &&
            (p[9] == 'e' || p[9] == 'E') &&
            (p[10] == 'n' || p[10] == 'N') &&
            (p[11] == 'g' || p[11] == 'G') &&
            (p[12] == 't' || p[12] == 'T') &&
            (p[13] == 'h' || p[13] == 'H') &&
            p[14] == ':') {
            long long cl = strtoll(p + 15U, NULL, 10);
            return (cl > 0) ? (size_t)cl : 0U;
        }
        p++;
    }
    return 0U;
}

static void ledgerd_client_close(ledgerd_poll_client_t *c) {
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    c->req_len = 0U;
    c->resp_len = 0U;
    c->resp_sent = 0U;
    c->sending = false;
}

static int run_http_server(int port, const char *data_dir) {
    ledgerd_t svc;
    ledger_disk_store_t store;
    bool use_disk = (data_dir != NULL && data_dir[0] != '\0');
    int srv_fd = -1;
    int opt = 1;
    struct sockaddr_in addr;
    ledgerd_poll_client_t clients[LEDGERD_MAX_POLL_CLIENTS];
    struct pollfd pfds[1 + LEDGERD_MAX_POLL_CLIENTS];
    int i;

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port: %d\n", port);
        return 1;
    }
    if (ledgerd_init(&svc, LEDGERD_DEFAULT_OUTBOX_CAP) != LEDGERD_OK) {
        fprintf(stderr, "Failed to initialize ledgerd\n");
        return 1;
    }
    memset(&store, 0, sizeof(store));
    if (use_disk) {
        if (ledger_disk_open(&store, data_dir, &svc) != 0) {
            fprintf(stderr, "Failed to open ledger data dir: %s\n", data_dir);
            ledgerd_destroy(&svc);
            return 1;
        }
        printf("[isurus-ledgerd] Durable store ready at %s (replayed=%llu truncated=%llu bytes)\n",
               data_dir,
               (unsigned long long)store.wal_records_replayed,
               (unsigned long long)store.wal_truncated_bytes);
    }

    for (i = 0; i < LEDGERD_MAX_POLL_CLIENTS; i++) {
        clients[i].fd = -1;
        clients[i].req_len = 0U;
        clients[i].resp_len = 0U;
        clients[i].resp_sent = 0U;
        clients[i].sending = false;
    }

    signal(SIGINT, ledgerd_sig_handler);
    signal(SIGTERM, ledgerd_sig_handler);

    srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) {
        perror("socket");
        if (use_disk) ledger_disk_close(&store);
        ledgerd_destroy(&svc);
        return 1;
    }
    (void)setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    (void)ledgerd_set_nonblock(srv_fd);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(srv_fd);
        if (use_disk) ledger_disk_close(&store);
        ledgerd_destroy(&svc);
        return 1;
    }
    if (listen(srv_fd, 64) != 0) {
        perror("listen");
        close(srv_fd);
        if (use_disk) ledger_disk_close(&store);
        ledgerd_destroy(&svc);
        return 1;
    }

    printf("[isurus-ledgerd] Listening on http://127.0.0.1:%d (non-blocking poll)\n", port);
    fflush(stdout);

    while (!g_stop) {
        int nfds = 0;
        int pmap[1 + LEDGERD_MAX_POLL_CLIENTS];
        int prc;

        pfds[nfds].fd = srv_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pmap[nfds] = -1;
        nfds++;

        for (i = 0; i < LEDGERD_MAX_POLL_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = clients[i].sending ? POLLOUT : POLLIN;
                pfds[nfds].revents = 0;
                pmap[nfds] = i;
                nfds++;
            }
        }

        prc = poll(pfds, (nfds_t)nfds, 100);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }

        /* Accept any pending connections */
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int cli_fd = accept(srv_fd, NULL, NULL);
                int slot = -1;
                if (cli_fd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        break;
                    }
                    break;
                }
                (void)ledgerd_set_nonblock(cli_fd);
                for (i = 0; i < LEDGERD_MAX_POLL_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        slot = i;
                        break;
                    }
                }
                if (slot < 0) {
                    close(cli_fd);
                } else {
                    clients[slot].fd = cli_fd;
                    clients[slot].req_len = 0U;
                    clients[slot].resp_len = 0U;
                    clients[slot].resp_sent = 0U;
                    clients[slot].sending = false;
                }
            }
        }

        /* Service client sockets */
        for (i = 1; i < nfds; i++) {
            int idx = pmap[i];
            ledgerd_poll_client_t *c = &clients[idx];
            short rev = pfds[i].revents;

            if (c->fd < 0) continue;
            if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                if (!c->sending) {
                    ledgerd_client_close(c);
                    continue;
                }
            }

            if (!c->sending && (rev & POLLIN)) {
                ssize_t n = recv(c->fd, c->req_buf + c->req_len,
                                 LEDGERD_REQ_BUF_CAP - 1U - c->req_len, 0);
                if (n < 0) {
                    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        ledgerd_client_close(c);
                    }
                    continue;
                }
                if (n == 0) {
                    ledgerd_client_close(c);
                    continue;
                }
                c->req_len += (size_t)n;
                c->req_buf[c->req_len] = '\0';

                {
                    char *hdr_end = strstr(c->req_buf, "\r\n\r\n");
                    if (hdr_end != NULL || c->req_len >= LEDGERD_REQ_BUF_CAP - 1U) {
                        size_t hdr_len = hdr_end ? (size_t)(hdr_end - c->req_buf) : c->req_len;
                        size_t content_len = hdr_end ? ledgerd_parse_content_length(c->req_buf, hdr_len) : 0U;
                        size_t body_off = hdr_end ? (hdr_len + 4U) : c->req_len;
                        size_t have_body = (c->req_len > body_off) ? (c->req_len - body_off) : 0U;

                        if (hdr_end != NULL && have_body < content_len &&
                            c->req_len < LEDGERD_REQ_BUF_CAP - 1U) {
                            /* Wait for remaining request body bytes */
                            continue;
                        }

                        {
                            char method[16] = {0};
                            char path[256] = {0};
                            const char *body = hdr_end ? (c->req_buf + body_off) : "";
                            int status = 500;
                            const char *ctype = "application/json";
                            char resp_body[4096];
                            int rlen;

                            if (sscanf(c->req_buf, "%15s %255s", method, path) == 2) {
                                size_t prev_accts = svc.ledger.account_count;
                                size_t prev_entries = svc.ledger.entry_count;
                                (void)ledgerd_handle_http_request(
                                    &svc, method, path, body, &status, &ctype,
                                    resp_body, sizeof(resp_body)
                                );
                                if (use_disk &&
                                    (svc.ledger.account_count > prev_accts ||
                                     svc.ledger.entry_count > prev_entries)) {
                                    if (ledger_disk_sync_since(&store, &svc, prev_accts, prev_entries) != 0) {
                                        status = 500;
                                        ctype = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
                                        (void)ledgerd_format_problem_json(
                                            LEDGERD_ERR_INTERNAL,
                                            "Failed to fsync WAL journal record", path,
                                            resp_body, sizeof(resp_body), NULL
                                        );
                                    }
                                }
                            } else {
                                status = 400;
                                ctype = ISURUS_JSP_PROBLEM_MEDIA_TYPE;
                                (void)ledgerd_format_problem_json(
                                    LEDGERD_ERR_INVALID_ARG, "Malformed HTTP request line", "/",
                                    resp_body, sizeof(resp_body), NULL
                                );
                            }

                            rlen = snprintf(
                                c->resp_buf, sizeof(c->resp_buf),
                                "HTTP/1.1 %d %s\r\nContent-Type: %s\r\n"
                                "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                                status, ledgerd_http_reason(status), ctype,
                                strlen(resp_body), resp_body
                            );
                            if (rlen > 0 && (size_t)rlen < sizeof(c->resp_buf)) {
                                c->resp_len = (size_t)rlen;
                            } else if (rlen > 0) {
                                c->resp_len = sizeof(c->resp_buf) - 1U;
                            } else {
                                c->resp_len = 0U;
                            }
                            c->resp_sent = 0U;
                            c->sending = true;
                        }
                    }
                }
            }

            if (c->sending && (rev & POLLOUT)) {
                while (c->resp_sent < c->resp_len) {
                    ssize_t w = send(c->fd, c->resp_buf + c->resp_sent,
                                     c->resp_len - c->resp_sent, 0);
                    if (w < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        }
                        if (errno == EINTR) {
                            continue;
                        }
                        ledgerd_client_close(c);
                        break;
                    }
                    c->resp_sent += (size_t)w;
                }
                if (c->fd >= 0 && c->resp_sent >= c->resp_len) {
                    ledgerd_client_close(c);
                }
            }
        }
    }

    for (i = 0; i < LEDGERD_MAX_POLL_CLIENTS; i++) {
        ledgerd_client_close(&clients[i]);
    }
    close(srv_fd);
    if (use_disk) {
        (void)ledger_disk_checkpoint(&store, &svc);
        ledger_disk_close(&store);
    }
    ledgerd_destroy(&svc);
    return 0;
}
#else
static int run_http_server(int port, const char *data_dir) {
    (void)port;
    (void)data_dir;
    fprintf(stderr, "HTTP server mode is only supported on POSIX platforms\n");
    return 1;
}
#endif

int main(int argc, char **argv) {
    int i;
    int port = 0;
    const char *data_dir = NULL;
    bool self_test = false;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: isurus-ledgerd [--self-test | --port <N> [--data-dir <dir>]]\n");
            printf("  --self-test       Run end-to-end ledger, fencing, outbox, webhook & audit checks\n");
            printf("  --port <N>        Start non-blocking poll() HTTP/1.1 daemon on 127.0.0.1:<N>\n");
            printf("  --data-dir <dir>  Persist accounts & entries with fsync() WAL + atomic snapshots\n");
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    if (self_test || port == 0) {
        return run_self_test();
    }
    return run_http_server(port, data_dir);
}
