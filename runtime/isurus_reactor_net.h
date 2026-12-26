#ifndef ISURUS_REACTOR_NET_H
#define ISURUS_REACTOR_NET_H

/*
 * High-Concurrency Non-Blocking Network Reactor — Strict ISO C99
 *
 * Part of benthica/isurus Wave 9 #81.
 * Features:
 *   - Multi-platform multiplexer: Linux epoll, macOS/BSD kqueue, POSIX poll, Win32 WSAPoll
 *   - Non-blocking TCP listener (O_NONBLOCK / FIONBIO, SO_REUSEADDR, TCP_NODELAY)
 *   - Bounded connection table with O(1) free-list & configurable max_conns backpressure (503/drop)
 *   - Per-connection power-of-two read/write ring buffers
 *   - Monotonic idle-timeout sweeping
 *   - HTTP/1.1 Keep-Alive multi-request parsing & response helpers
 *   - Thread-safe graceful shutdown draining (isurus_reactor_initiate_drain)
 *   - Callback API: on_accept, on_read, on_close, on_tick
 *   - Header-only, all static inline, zero external dependencies, NO -lm
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
typedef SOCKET isurus_rnet_sock_t;
#define ISURUS_RNET_INVALID_SOCK INVALID_SOCKET
#define ISURUS_RNET_BACKEND_WSAPOLL 1
#define ISURUS_RNET_BACKEND_NAME "WSAPoll"
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int isurus_rnet_sock_t;
#define ISURUS_RNET_INVALID_SOCK (-1)
#if defined(__linux__)
#include <sys/epoll.h>
#define ISURUS_RNET_BACKEND_EPOLL 1
#define ISURUS_RNET_BACKEND_NAME "epoll"
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <sys/event.h>
#include <sys/time.h>
#define ISURUS_RNET_BACKEND_KQUEUE 1
#define ISURUS_RNET_BACKEND_NAME "kqueue"
#else
#include <poll.h>
#define ISURUS_RNET_BACKEND_POLL 1
#define ISURUS_RNET_BACKEND_NAME "poll"
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants & Event Flags
 * ============================================================================ */

#define ISURUS_RNET_EV_READ  0x01
#define ISURUS_RNET_EV_WRITE 0x02
#define ISURUS_RNET_EV_ERR   0x04
#define ISURUS_RNET_EV_HUP   0x08

#define ISURUS_RNET_DEFAULT_MAX_CONNS      1024U
#define ISURUS_RNET_DEFAULT_BACKLOG        128
#define ISURUS_RNET_DEFAULT_READ_BUF       16384U
#define ISURUS_RNET_DEFAULT_WRITE_BUF      16384U
#define ISURUS_RNET_DEFAULT_IDLE_MS        30000
#define ISURUS_RNET_DEFAULT_SWEEP_MS       100
#define ISURUS_RNET_DEFAULT_TICK_MS        100
#define ISURUS_RNET_DEFAULT_BATCH_EVENTS   64
#define ISURUS_RNET_SENTINEL_LISTEN        UINT64_MAX
#define ISURUS_RNET_SENTINEL_WAKE          (UINT64_MAX - 1ULL)

typedef enum {
    ISURUS_RNET_STATE_RUNNING  = 0,
    ISURUS_RNET_STATE_DRAINING = 1,
    ISURUS_RNET_STATE_STOPPED  = 2
} isurus_rnet_state_t;

typedef enum {
    ISURUS_RNET_CLOSE_CLIENT   = 0,
    ISURUS_RNET_CLOSE_LOCAL    = 1,
    ISURUS_RNET_CLOSE_IDLE     = 2,
    ISURUS_RNET_CLOSE_ERROR    = 3,
    ISURUS_RNET_CLOSE_DRAIN    = 4,
    ISURUS_RNET_CLOSE_SHUTDOWN = 5
} isurus_rnet_close_reason_t;

/* Callback return actions */
#define ISURUS_RNET_OK    0
#define ISURUS_RNET_CLOSE 1

/* ============================================================================
 * Monotonic Time & Socket Helpers
 * ============================================================================ */

static inline int64_t isurus_rnet_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return 0;
#endif
}

static inline void isurus_rnet_close_sock(isurus_rnet_sock_t fd) {
    if (fd == ISURUS_RNET_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

static inline int isurus_rnet_set_nonblock(isurus_rnet_sock_t fd) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    return 0;
#endif
}

static inline void isurus_rnet_set_cloexec(isurus_rnet_sock_t fd) {
#ifndef _WIN32
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    }
#else
    (void)fd;
#endif
}

static inline void isurus_rnet_set_nodelay(isurus_rnet_sock_t fd) {
    int yes = 1;
#ifdef _WIN32
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char*)&yes, (int)sizeof(yes));
#else
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, (socklen_t)sizeof(yes));
#endif
}

static inline void isurus_rnet_set_reuseaddr(isurus_rnet_sock_t fd) {
    int yes = 1;
#ifdef _WIN32
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, (int)sizeof(yes));
#else
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, (socklen_t)sizeof(yes));
#endif
}

static inline void isurus_rnet_set_nosigpipe(isurus_rnet_sock_t fd) {
#if defined(SO_NOSIGPIPE) && !defined(_WIN32)
    int yes = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, (socklen_t)sizeof(yes));
#else
    (void)fd;
#endif
}

static inline bool isurus_rnet_would_block(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static inline int isurus_rnet_net_init(void) {
#ifdef _WIN32
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? 0 : -1;
#else
    return 0;
#endif
}

/* ============================================================================
 * Per-Connection Ring Buffer (power-of-two capacity)
 * ============================================================================ */

typedef struct {
    uint8_t* data;
    size_t   cap;
    size_t   mask;
    size_t   head;
    size_t   tail;
    size_t   len;
} isurus_rnet_ring_t;

static inline size_t isurus_rnet_next_pow2(size_t n) {
    size_t p = 64U;
    while (p < n) {
        if (p > SIZE_MAX / 2U) return p;
        p *= 2U;
    }
    return p;
}

static inline int isurus_rnet_ring_init(isurus_rnet_ring_t* rb, size_t min_cap) {
    size_t cap;
    if (!rb) return -1;
    cap = isurus_rnet_next_pow2(min_cap == 0 ? ISURUS_RNET_DEFAULT_READ_BUF : min_cap);
    rb->data = (uint8_t*)malloc(cap);
    if (!rb->data) {
        rb->cap = 0;
        rb->mask = 0;
        rb->head = 0;
        rb->tail = 0;
        rb->len = 0;
        return -1;
    }
    rb->cap = cap;
    rb->mask = cap - 1U;
    rb->head = 0;
    rb->tail = 0;
    rb->len = 0;
    return 0;
}

static inline void isurus_rnet_ring_free(isurus_rnet_ring_t* rb) {
    if (!rb) return;
    free(rb->data);
    rb->data = NULL;
    rb->cap = 0;
    rb->mask = 0;
    rb->head = 0;
    rb->tail = 0;
    rb->len = 0;
}

static inline void isurus_rnet_ring_reset(isurus_rnet_ring_t* rb) {
    if (!rb) return;
    rb->head = 0;
    rb->tail = 0;
    rb->len = 0;
}

static inline size_t isurus_rnet_ring_readable(const isurus_rnet_ring_t* rb) {
    return rb ? rb->len : 0U;
}

static inline size_t isurus_rnet_ring_writable(const isurus_rnet_ring_t* rb) {
    return (rb && rb->cap >= rb->len) ? (rb->cap - rb->len) : 0U;
}

static inline size_t isurus_rnet_ring_write(isurus_rnet_ring_t* rb, const void* src, size_t n) {
    const uint8_t* p = (const uint8_t*)src;
    size_t avail, to_write, first, second;
    if (!rb || !rb->data || !src || n == 0) return 0U;
    avail = rb->cap - rb->len;
    to_write = (n < avail) ? n : avail;
    if (to_write == 0) return 0U;
    first = rb->cap - rb->tail;
    if (first > to_write) first = to_write;
    memcpy(rb->data + rb->tail, p, first);
    second = to_write - first;
    if (second > 0) {
        memcpy(rb->data, p + first, second);
    }
    rb->tail = (rb->tail + to_write) & rb->mask;
    rb->len += to_write;
    return to_write;
}

static inline size_t isurus_rnet_ring_peek_at(
    const isurus_rnet_ring_t* rb,
    size_t offset,
    void* dst,
    size_t n
) {
    uint8_t* p = (uint8_t*)dst;
    size_t avail, to_read, start, first, second;
    if (!rb || !rb->data || !dst || offset >= rb->len || n == 0) return 0U;
    avail = rb->len - offset;
    to_read = (n < avail) ? n : avail;
    start = (rb->head + offset) & rb->mask;
    first = rb->cap - start;
    if (first > to_read) first = to_read;
    memcpy(p, rb->data + start, first);
    second = to_read - first;
    if (second > 0) {
        memcpy(p + first, rb->data, second);
    }
    return to_read;
}

static inline size_t isurus_rnet_ring_peek(const isurus_rnet_ring_t* rb, void* dst, size_t n) {
    return isurus_rnet_ring_peek_at(rb, 0U, dst, n);
}

static inline size_t isurus_rnet_ring_consume(isurus_rnet_ring_t* rb, size_t n) {
    size_t drop;
    if (!rb || n == 0) return 0U;
    drop = (n < rb->len) ? n : rb->len;
    rb->head = (rb->head + drop) & rb->mask;
    rb->len -= drop;
    if (rb->len == 0) {
        rb->head = 0;
        rb->tail = 0;
    }
    return drop;
}

static inline size_t isurus_rnet_ring_read(isurus_rnet_ring_t* rb, void* dst, size_t n) {
    size_t got = isurus_rnet_ring_peek(rb, dst, n);
    (void)isurus_rnet_ring_consume(rb, got);
    return got;
}

/* Search for a byte sequence in the ring buffer starting at offset.
 * Returns offset of first byte if found, or SIZE_MAX if not found. */
static inline size_t isurus_rnet_ring_find_seq(
    const isurus_rnet_ring_t* rb,
    const void* needle,
    size_t needle_len
) {
    const uint8_t* nd = (const uint8_t*)needle;
    size_t i, j;
    if (!rb || !rb->data || !needle || needle_len == 0 || rb->len < needle_len) {
        return SIZE_MAX;
    }
    for (i = 0; i <= rb->len - needle_len; i++) {
        size_t idx = (rb->head + i) & rb->mask;
        if (rb->data[idx] != nd[0]) continue;
        for (j = 1; j < needle_len; j++) {
            if (rb->data[(rb->head + i + j) & rb->mask] != nd[j]) break;
        }
        if (j == needle_len) return i;
    }
    return SIZE_MAX;
}

/* Read directly from non-blocking socket into ring buffer.
 * Returns bytes read (>0), 0 on EAGAIN, -1 on EOF, -2 on fatal error. */
static inline int64_t isurus_rnet_ring_recv_sock(isurus_rnet_ring_t* rb, isurus_rnet_sock_t fd) {
    size_t total = 0;
    while (rb->len < rb->cap) {
        size_t space = rb->cap - rb->len;
        size_t contig = rb->cap - rb->tail;
        if (contig > space) contig = space;
#ifdef _WIN32
        int got = recv(fd, (char*)(rb->data + rb->tail), (int)contig, 0);
#else
        ssize_t got = recv(fd, rb->data + rb->tail, contig, 0);
#endif
        if (got > 0) {
            rb->tail = (rb->tail + (size_t)got) & rb->mask;
            rb->len += (size_t)got;
            total += (size_t)got;
            if ((size_t)got < contig) break;
        } else if (got == 0) {
            return total > 0 ? (int64_t)total : -1;
        } else {
            if (isurus_rnet_would_block()) {
                return (int64_t)total;
            }
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return total > 0 ? (int64_t)total : -2;
        }
    }
    return (int64_t)total;
}

/* Flush ring buffer directly to non-blocking socket.
 * Returns bytes sent (>=0), or -1 on fatal error. */
static inline int64_t isurus_rnet_ring_send_sock(isurus_rnet_ring_t* rb, isurus_rnet_sock_t fd) {
    size_t total = 0;
    while (rb->len > 0) {
        size_t contig = rb->cap - rb->head;
        if (contig > rb->len) contig = rb->len;
#ifdef _WIN32
        int sent = send(fd, (const char*)(rb->data + rb->head), (int)contig, 0);
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t sent = send(fd, rb->data + rb->head, contig, flags);
#endif
        if (sent > 0) {
            rb->head = (rb->head + (size_t)sent) & rb->mask;
            rb->len -= (size_t)sent;
            total += (size_t)sent;
            if (rb->len == 0) {
                rb->head = 0;
                rb->tail = 0;
                break;
            }
            if ((size_t)sent < contig) break;
        } else if (sent == 0) {
            break;
        } else {
            if (isurus_rnet_would_block()) {
                break;
            }
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return -1;
        }
    }
    return (int64_t)total;
}

/* ============================================================================
 * Forward Declarations & Types
 * ============================================================================ */

typedef struct isurus_rnet isurus_rnet_t;
typedef struct isurus_rnet_conn isurus_rnet_conn_t;

typedef int (*isurus_rnet_on_accept_fn)(isurus_rnet_t* r, isurus_rnet_conn_t* c, void* user_ctx);
typedef int (*isurus_rnet_on_read_fn)(isurus_rnet_t* r, isurus_rnet_conn_t* c, void* user_ctx);
typedef void (*isurus_rnet_on_close_fn)(isurus_rnet_t* r, isurus_rnet_conn_t* c,
                                        isurus_rnet_close_reason_t reason, void* user_ctx);
typedef void (*isurus_rnet_on_tick_fn)(isurus_rnet_t* r, int64_t now_ms, void* user_ctx);

typedef struct {
    isurus_rnet_on_accept_fn on_accept;
    isurus_rnet_on_read_fn   on_read;
    isurus_rnet_on_close_fn  on_close;
    isurus_rnet_on_tick_fn   on_tick;
    void*                    user_ctx;
} isurus_rnet_callbacks_t;

typedef struct {
    size_t  max_conns;
    int     listen_backlog;
    size_t  read_buf_size;
    size_t  write_buf_size;
    int64_t idle_timeout_ms;
    int64_t sweep_interval_ms;
    int64_t tick_interval_ms;
    int     batch_events;
    bool    backpressure_send_503;
} isurus_rnet_config_t;

typedef struct {
    uint64_t accepted;
    uint64_t closed;
    uint64_t closed_idle;
    uint64_t rejected_backpressure;
    uint64_t rejected_drain;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t requests_handled;
    size_t   active_conns;
    size_t   active_requests;
    isurus_rnet_state_t state;
} isurus_rnet_stats_t;

struct isurus_rnet_conn {
    isurus_rnet_sock_t fd;
    uint32_t           slot;
    uint32_t           gen;
    bool               in_use;
    bool               closing;
    bool               want_write;
    bool               keep_alive;
    bool               request_active;
    bool               drain_close_after_flush;
    int64_t            created_ms;
    int64_t            last_activity_ms;
    uint64_t           requests_served;
    isurus_rnet_ring_t rbuf;
    isurus_rnet_ring_t wbuf;
    void*              conn_ctx;
};

#if defined(ISURUS_RNET_BACKEND_POLL) || defined(ISURUS_RNET_BACKEND_WSAPOLL)
typedef struct {
    isurus_rnet_sock_t fd;
    uint64_t           tag;
    int                events;
} isurus_rnet_poll_entry_t;
#endif

struct isurus_rnet {
    isurus_rnet_config_t    cfg;
    isurus_rnet_callbacks_t cb;
    isurus_rnet_sock_t      listen_fd;
    uint16_t                bound_port;

#if defined(ISURUS_RNET_BACKEND_EPOLL)
    int epoll_fd;
    struct epoll_event* ev_buf;
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    int kq_fd;
    struct kevent* ev_buf;
#else
    isurus_rnet_poll_entry_t* poll_entries;
    size_t                    poll_count;
    size_t                    poll_cap;
#ifdef _WIN32
    WSAPOLLFD*                poll_fds;
#else
    struct pollfd*            poll_fds;
#endif
#endif

#ifdef _WIN32
    isurus_rnet_sock_t wake_rfd;
    isurus_rnet_sock_t wake_wfd;
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE drain_cv;
#else
    int wake_rfd;
    int wake_wfd;
    pthread_mutex_t mu;
    pthread_cond_t  drain_cv;
#endif

    isurus_rnet_conn_t* conns;
    uint32_t*           free_stack;
    size_t              free_top;
    size_t              active_conns;
    size_t              active_requests;
    uint32_t            next_gen;

    isurus_rnet_state_t state;
    bool                stop_requested;
    bool                listen_detached;
    bool                drain_done;
    bool                init_ok;
    int64_t             last_sweep_ms;
    int64_t             last_tick_ms;

    /* Stats */
    uint64_t stats_accepted;
    uint64_t stats_closed;
    uint64_t stats_closed_idle;
    uint64_t stats_rejected_bp;
    uint64_t stats_rejected_drain;
    uint64_t stats_bytes_read;
    uint64_t stats_bytes_written;
    uint64_t stats_requests_handled;
};

static inline uint64_t isurus_rnet_pack_tag(uint32_t slot, uint32_t gen) {
    return ((uint64_t)gen << 32) | (uint64_t)slot;
}

static inline uint32_t isurus_rnet_tag_slot(uint64_t tag) {
    return (uint32_t)(tag & 0xFFFFFFFFU);
}

static inline uint32_t isurus_rnet_tag_gen(uint64_t tag) {
    return (uint32_t)(tag >> 32);
}

static inline void isurus_rnet_lock(isurus_rnet_t* r) {
#ifdef _WIN32
    EnterCriticalSection(&r->mu);
#else
    pthread_mutex_lock(&r->mu);
#endif
}

static inline void isurus_rnet_unlock(isurus_rnet_t* r) {
#ifdef _WIN32
    LeaveCriticalSection(&r->mu);
#else
    pthread_mutex_unlock(&r->mu);
#endif
}

static inline void isurus_rnet_drain_broadcast(isurus_rnet_t* r) {
#ifdef _WIN32
    WakeAllConditionVariable(&r->drain_cv);
#else
    pthread_cond_broadcast(&r->drain_cv);
#endif
}

static inline isurus_rnet_config_t isurus_rnet_config_default(void) {
    isurus_rnet_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_conns = ISURUS_RNET_DEFAULT_MAX_CONNS;
    cfg.listen_backlog = ISURUS_RNET_DEFAULT_BACKLOG;
    cfg.read_buf_size = ISURUS_RNET_DEFAULT_READ_BUF;
    cfg.write_buf_size = ISURUS_RNET_DEFAULT_WRITE_BUF;
    cfg.idle_timeout_ms = ISURUS_RNET_DEFAULT_IDLE_MS;
    cfg.sweep_interval_ms = ISURUS_RNET_DEFAULT_SWEEP_MS;
    cfg.tick_interval_ms = ISURUS_RNET_DEFAULT_TICK_MS;
    cfg.batch_events = ISURUS_RNET_DEFAULT_BATCH_EVENTS;
    cfg.backpressure_send_503 = true;
    return cfg;
}

/* ============================================================================
 * Self-Pipe / Wakeup Helpers
 * ============================================================================ */

static inline int isurus_rnet_wake_init(isurus_rnet_t* r) {
#ifdef _WIN32
    /* Loopback TCP socket pair for Win32 wake notification */
    isurus_rnet_sock_t lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr;
    int alen = (int)sizeof(addr);
    if (lst == ISURUS_RNET_INVALID_SOCK) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lst, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        listen(lst, 1) != 0 ||
        getsockname(lst, (struct sockaddr*)&addr, &alen) != 0) {
        isurus_rnet_close_sock(lst);
        return -1;
    }
    r->wake_wfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (r->wake_wfd == ISURUS_RNET_INVALID_SOCK) {
        isurus_rnet_close_sock(lst);
        return -1;
    }
    if (connect(r->wake_wfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        isurus_rnet_close_sock(r->wake_wfd);
        isurus_rnet_close_sock(lst);
        r->wake_wfd = ISURUS_RNET_INVALID_SOCK;
        return -1;
    }
    r->wake_rfd = accept(lst, NULL, NULL);
    isurus_rnet_close_sock(lst);
    if (r->wake_rfd == ISURUS_RNET_INVALID_SOCK) {
        isurus_rnet_close_sock(r->wake_wfd);
        r->wake_wfd = ISURUS_RNET_INVALID_SOCK;
        return -1;
    }
    (void)isurus_rnet_set_nonblock(r->wake_rfd);
    (void)isurus_rnet_set_nonblock(r->wake_wfd);
    return 0;
#else
    int fds[2];
    if (pipe(fds) != 0) return -1;
    isurus_rnet_set_cloexec(fds[0]);
    isurus_rnet_set_cloexec(fds[1]);
    (void)isurus_rnet_set_nonblock(fds[0]);
    (void)isurus_rnet_set_nonblock(fds[1]);
    r->wake_rfd = fds[0];
    r->wake_wfd = fds[1];
    return 0;
#endif
}

static inline void isurus_rnet_wake(isurus_rnet_t* r) {
    unsigned char b = 1;
    if (!r || !r->init_ok) return;
#ifdef _WIN32
    if (r->wake_wfd != ISURUS_RNET_INVALID_SOCK) {
        (void)send(r->wake_wfd, (const char*)&b, 1, 0);
    }
#else
    if (r->wake_wfd >= 0) {
        ssize_t n = write(r->wake_wfd, &b, 1);
        (void)n;
    }
#endif
}

static inline void isurus_rnet_wake_drain(isurus_rnet_t* r) {
    unsigned char buf[64];
    if (!r) return;
#ifdef _WIN32
    while (r->wake_rfd != ISURUS_RNET_INVALID_SOCK &&
           recv(r->wake_rfd, (char*)buf, (int)sizeof(buf), 0) > 0) {
    }
#else
    while (r->wake_rfd >= 0 && read(r->wake_rfd, buf, sizeof(buf)) > 0) {
    }
#endif
}

/* ============================================================================
 * Multiplexer Backend Operations (epoll / kqueue / poll / WSAPoll)
 * ============================================================================ */

static inline int isurus_rnet_mux_init(isurus_rnet_t* r) {
#if defined(ISURUS_RNET_BACKEND_EPOLL)
    r->epoll_fd = epoll_create(64);
    if (r->epoll_fd < 0) return -1;
    isurus_rnet_set_cloexec(r->epoll_fd);
    r->ev_buf = (struct epoll_event*)calloc((size_t)r->cfg.batch_events, sizeof(struct epoll_event));
    if (!r->ev_buf) {
        close(r->epoll_fd);
        r->epoll_fd = -1;
        return -1;
    }
    return 0;
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    r->kq_fd = kqueue();
    if (r->kq_fd < 0) return -1;
    isurus_rnet_set_cloexec(r->kq_fd);
    r->ev_buf = (struct kevent*)calloc((size_t)r->cfg.batch_events, sizeof(struct kevent));
    if (!r->ev_buf) {
        close(r->kq_fd);
        r->kq_fd = -1;
        return -1;
    }
    return 0;
#else
    size_t cap = r->cfg.max_conns + 4U;
    r->poll_entries = (isurus_rnet_poll_entry_t*)calloc(cap, sizeof(isurus_rnet_poll_entry_t));
#ifdef _WIN32
    r->poll_fds = (WSAPOLLFD*)calloc(cap, sizeof(WSAPOLLFD));
#else
    r->poll_fds = (struct pollfd*)calloc(cap, sizeof(struct pollfd));
#endif
    if (!r->poll_entries || !r->poll_fds) {
        free(r->poll_entries);
        free(r->poll_fds);
        r->poll_entries = NULL;
        r->poll_fds = NULL;
        return -1;
    }
    r->poll_cap = cap;
    r->poll_count = 0;
    return 0;
#endif
}

static inline void isurus_rnet_mux_destroy(isurus_rnet_t* r) {
#if defined(ISURUS_RNET_BACKEND_EPOLL)
    if (r->epoll_fd >= 0) {
        close(r->epoll_fd);
        r->epoll_fd = -1;
    }
    free(r->ev_buf);
    r->ev_buf = NULL;
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    if (r->kq_fd >= 0) {
        close(r->kq_fd);
        r->kq_fd = -1;
    }
    free(r->ev_buf);
    r->ev_buf = NULL;
#else
    free(r->poll_entries);
    free(r->poll_fds);
    r->poll_entries = NULL;
    r->poll_fds = NULL;
    r->poll_count = 0;
    r->poll_cap = 0;
#endif
}

static inline int isurus_rnet_mux_add(isurus_rnet_t* r, isurus_rnet_sock_t fd, uint64_t tag, int events) {
#if defined(ISURUS_RNET_BACKEND_EPOLL)
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & ISURUS_RNET_EV_READ) ev.events |= EPOLLIN;
    if (events & ISURUS_RNET_EV_WRITE) ev.events |= EPOLLOUT;
    ev.data.u64 = tag;
    return epoll_ctl(r->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == 0 ? 0 : -1;
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    struct kevent ch[2];
    int n = 0;
    if (events & ISURUS_RNET_EV_READ) {
        EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)tag);
    }
    if (events & ISURUS_RNET_EV_WRITE) {
        EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)tag);
    }
    if (n == 0) return 0;
    return kevent(r->kq_fd, ch, n, NULL, 0, NULL) == 0 ? 0 : -1;
#else
    size_t i;
    for (i = 0; i < r->poll_count; i++) {
        if (r->poll_entries[i].fd == fd) {
            r->poll_entries[i].tag = tag;
            r->poll_entries[i].events = events;
            return 0;
        }
    }
    if (r->poll_count >= r->poll_cap) return -1;
    r->poll_entries[r->poll_count].fd = fd;
    r->poll_entries[r->poll_count].tag = tag;
    r->poll_entries[r->poll_count].events = events;
    r->poll_count++;
    return 0;
#endif
}

static inline int isurus_rnet_mux_mod(isurus_rnet_t* r, isurus_rnet_sock_t fd, uint64_t tag, int events) {
#if defined(ISURUS_RNET_BACKEND_EPOLL)
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & ISURUS_RNET_EV_READ) ev.events |= EPOLLIN;
    if (events & ISURUS_RNET_EV_WRITE) ev.events |= EPOLLOUT;
    ev.data.u64 = tag;
    return epoll_ctl(r->epoll_fd, EPOLL_CTL_MOD, fd, &ev) == 0 ? 0 : -1;
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    struct kevent ch;
    if (events & ISURUS_RNET_EV_READ) {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)tag);
        if (kevent(r->kq_fd, &ch, 1, NULL, 0, NULL) != 0) return -1;
    } else {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        if (kevent(r->kq_fd, &ch, 1, NULL, 0, NULL) != 0 && errno != ENOENT) return -1;
    }
    if (events & ISURUS_RNET_EV_WRITE) {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, (void*)(uintptr_t)tag);
        if (kevent(r->kq_fd, &ch, 1, NULL, 0, NULL) != 0) return -1;
    } else {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        if (kevent(r->kq_fd, &ch, 1, NULL, 0, NULL) != 0 && errno != ENOENT) return -1;
    }
    return 0;
#else
    size_t i;
    for (i = 0; i < r->poll_count; i++) {
        if (r->poll_entries[i].fd == fd) {
            r->poll_entries[i].tag = tag;
            r->poll_entries[i].events = events;
            return 0;
        }
    }
    return -1;
#endif
}

static inline void isurus_rnet_mux_del(isurus_rnet_t* r, isurus_rnet_sock_t fd) {
#if defined(ISURUS_RNET_BACKEND_EPOLL)
    (void)epoll_ctl(r->epoll_fd, EPOLL_CTL_DEL, fd, NULL);
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    struct kevent ch[2];
    EV_SET(&ch[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&ch[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(r->kq_fd, &ch[0], 1, NULL, 0, NULL);
    (void)kevent(r->kq_fd, &ch[1], 1, NULL, 0, NULL);
#else
    size_t i;
    for (i = 0; i < r->poll_count; i++) {
        if (r->poll_entries[i].fd == fd) {
            r->poll_entries[i] = r->poll_entries[r->poll_count - 1U];
            r->poll_count--;
            return;
        }
    }
#endif
}

/* ============================================================================
 * Lifecycle: Init, Listen, Destroy
 * ============================================================================ */

static inline int isurus_rnet_init(
    isurus_rnet_t* r,
    const isurus_rnet_config_t* cfg,
    const isurus_rnet_callbacks_t* cb
) {
    size_t i;
    if (!r) return -1;
    memset(r, 0, sizeof(*r));
    r->listen_fd = ISURUS_RNET_INVALID_SOCK;
    r->wake_rfd = ISURUS_RNET_INVALID_SOCK;
    r->wake_wfd = ISURUS_RNET_INVALID_SOCK;
#if defined(ISURUS_RNET_BACKEND_EPOLL)
    r->epoll_fd = -1;
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    r->kq_fd = -1;
#endif

    if (isurus_rnet_net_init() != 0) return -1;

    r->cfg = cfg ? *cfg : isurus_rnet_config_default();
    if (r->cfg.max_conns == 0) r->cfg.max_conns = ISURUS_RNET_DEFAULT_MAX_CONNS;
    if (r->cfg.listen_backlog <= 0) r->cfg.listen_backlog = ISURUS_RNET_DEFAULT_BACKLOG;
    if (r->cfg.read_buf_size == 0) r->cfg.read_buf_size = ISURUS_RNET_DEFAULT_READ_BUF;
    if (r->cfg.write_buf_size == 0) r->cfg.write_buf_size = ISURUS_RNET_DEFAULT_WRITE_BUF;
    if (r->cfg.sweep_interval_ms <= 0) r->cfg.sweep_interval_ms = ISURUS_RNET_DEFAULT_SWEEP_MS;
    if (r->cfg.batch_events <= 0) r->cfg.batch_events = ISURUS_RNET_DEFAULT_BATCH_EVENTS;

    if (cb) r->cb = *cb;

    r->conns = (isurus_rnet_conn_t*)calloc(r->cfg.max_conns, sizeof(isurus_rnet_conn_t));
    r->free_stack = (uint32_t*)calloc(r->cfg.max_conns, sizeof(uint32_t));
    if (!r->conns || !r->free_stack) {
        free(r->conns);
        free(r->free_stack);
        r->conns = NULL;
        r->free_stack = NULL;
        return -1;
    }
    for (i = 0; i < r->cfg.max_conns; i++) {
        r->conns[i].fd = ISURUS_RNET_INVALID_SOCK;
        r->conns[i].slot = (uint32_t)i;
        r->free_stack[i] = (uint32_t)(r->cfg.max_conns - 1U - i);
    }
    r->free_top = r->cfg.max_conns;
    r->next_gen = 1U;

#ifdef _WIN32
    InitializeCriticalSection(&r->mu);
    InitializeConditionVariable(&r->drain_cv);
#else
    if (pthread_mutex_init(&r->mu, NULL) != 0) {
        free(r->conns);
        free(r->free_stack);
        r->conns = NULL;
        r->free_stack = NULL;
        return -1;
    }
    if (pthread_cond_init(&r->drain_cv, NULL) != 0) {
        pthread_mutex_destroy(&r->mu);
        free(r->conns);
        free(r->free_stack);
        r->conns = NULL;
        r->free_stack = NULL;
        return -1;
    }
#endif

    if (isurus_rnet_mux_init(r) != 0) {
#ifdef _WIN32
        DeleteCriticalSection(&r->mu);
#else
        pthread_cond_destroy(&r->drain_cv);
        pthread_mutex_destroy(&r->mu);
#endif
        free(r->conns);
        free(r->free_stack);
        r->conns = NULL;
        r->free_stack = NULL;
        return -1;
    }

    if (isurus_rnet_wake_init(r) != 0) {
        isurus_rnet_mux_destroy(r);
#ifdef _WIN32
        DeleteCriticalSection(&r->mu);
#else
        pthread_cond_destroy(&r->drain_cv);
        pthread_mutex_destroy(&r->mu);
#endif
        free(r->conns);
        free(r->free_stack);
        r->conns = NULL;
        r->free_stack = NULL;
        return -1;
    }

    if (isurus_rnet_mux_add(r, r->wake_rfd, ISURUS_RNET_SENTINEL_WAKE, ISURUS_RNET_EV_READ) != 0) {
        isurus_rnet_close_sock(r->wake_rfd);
        isurus_rnet_close_sock(r->wake_wfd);
        r->wake_rfd = ISURUS_RNET_INVALID_SOCK;
        r->wake_wfd = ISURUS_RNET_INVALID_SOCK;
        isurus_rnet_mux_destroy(r);
#ifdef _WIN32
        DeleteCriticalSection(&r->mu);
#else
        pthread_cond_destroy(&r->drain_cv);
        pthread_mutex_destroy(&r->mu);
#endif
        free(r->conns);
        free(r->free_stack);
        r->conns = NULL;
        r->free_stack = NULL;
        return -1;
    }

    r->state = ISURUS_RNET_STATE_RUNNING;
    r->last_sweep_ms = isurus_rnet_now_ms();
    r->last_tick_ms = r->last_sweep_ms;
    r->init_ok = true;
    return 0;
}

static inline int isurus_rnet_listen(isurus_rnet_t* r, const char* bind_ip, uint16_t port) {
    isurus_rnet_sock_t sfd;
    struct sockaddr_in addr;
#ifdef _WIN32
    int alen = (int)sizeof(addr);
#else
    socklen_t alen = (socklen_t)sizeof(addr);
#endif
    if (!r || !r->init_ok) return -1;
    if (r->listen_fd != ISURUS_RNET_INVALID_SOCK) return -1;

    sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == ISURUS_RNET_INVALID_SOCK) return -1;
    isurus_rnet_set_cloexec(sfd);
    isurus_rnet_set_reuseaddr(sfd);
    isurus_rnet_set_nodelay(sfd);
    if (isurus_rnet_set_nonblock(sfd) != 0) {
        isurus_rnet_close_sock(sfd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (!bind_ip || bind_ip[0] == '\0') {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        isurus_rnet_close_sock(sfd);
        return -1;
    }

    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        isurus_rnet_close_sock(sfd);
        return -1;
    }
    if (listen(sfd, r->cfg.listen_backlog) != 0) {
        isurus_rnet_close_sock(sfd);
        return -1;
    }
    if (getsockname(sfd, (struct sockaddr*)&addr, &alen) != 0) {
        isurus_rnet_close_sock(sfd);
        return -1;
    }
    if (isurus_rnet_mux_add(r, sfd, ISURUS_RNET_SENTINEL_LISTEN, ISURUS_RNET_EV_READ) != 0) {
        isurus_rnet_close_sock(sfd);
        return -1;
    }

    r->listen_fd = sfd;
    r->bound_port = ntohs(addr.sin_port);
    r->listen_detached = false;
    return 0;
}

static inline uint16_t isurus_rnet_port(const isurus_rnet_t* r) {
    return r ? r->bound_port : 0U;
}

static inline void isurus_rnet_update_conn_interest(isurus_rnet_t* r, isurus_rnet_conn_t* c) {
    int want = ISURUS_RNET_EV_READ;
    if (c->wbuf.len > 0) {
        want |= ISURUS_RNET_EV_WRITE;
        c->want_write = true;
    } else {
        c->want_write = false;
    }
    (void)isurus_rnet_mux_mod(r, c->fd, isurus_rnet_pack_tag(c->slot, c->gen), want);
}

static inline void isurus_rnet_set_request_active(isurus_rnet_t* r, isurus_rnet_conn_t* c, bool active) {
    if (!r || !c || c->request_active == active) return;
    c->request_active = active;
    isurus_rnet_lock(r);
    if (active) {
        r->active_requests++;
    } else if (r->active_requests > 0) {
        r->active_requests--;
    }
    isurus_rnet_unlock(r);
}

static inline void isurus_rnet_force_close_conn(
    isurus_rnet_t* r,
    isurus_rnet_conn_t* c,
    isurus_rnet_close_reason_t reason
) {
    uint32_t slot;
    if (!r || !c || !c->in_use) return;
    slot = c->slot;
    if (c->request_active) {
        isurus_rnet_set_request_active(r, c, false);
    }
    if (r->cb.on_close) {
        r->cb.on_close(r, c, reason, r->cb.user_ctx);
    }
    if (c->fd != ISURUS_RNET_INVALID_SOCK) {
        isurus_rnet_mux_del(r, c->fd);
        isurus_rnet_close_sock(c->fd);
        c->fd = ISURUS_RNET_INVALID_SOCK;
    }
    isurus_rnet_ring_free(&c->rbuf);
    isurus_rnet_ring_free(&c->wbuf);
    c->in_use = false;
    c->closing = false;
    c->want_write = false;
    c->keep_alive = false;
    c->drain_close_after_flush = false;
    c->conn_ctx = NULL;

    isurus_rnet_lock(r);
    if (r->active_conns > 0) r->active_conns--;
    r->stats_closed++;
    if (reason == ISURUS_RNET_CLOSE_IDLE) r->stats_closed_idle++;
    isurus_rnet_unlock(r);

    r->free_stack[r->free_top++] = slot;
}

static inline void isurus_rnet_destroy(isurus_rnet_t* r) {
    size_t i;
    if (!r || !r->init_ok) return;
    for (i = 0; i < r->cfg.max_conns; i++) {
        if (r->conns[i].in_use) {
            isurus_rnet_force_close_conn(r, &r->conns[i], ISURUS_RNET_CLOSE_SHUTDOWN);
        }
    }
    if (r->listen_fd != ISURUS_RNET_INVALID_SOCK) {
        if (!r->listen_detached) {
            isurus_rnet_mux_del(r, r->listen_fd);
        }
        isurus_rnet_close_sock(r->listen_fd);
        r->listen_fd = ISURUS_RNET_INVALID_SOCK;
    }
    if (r->wake_rfd != ISURUS_RNET_INVALID_SOCK) {
        isurus_rnet_mux_del(r, r->wake_rfd);
        isurus_rnet_close_sock(r->wake_rfd);
        r->wake_rfd = ISURUS_RNET_INVALID_SOCK;
    }
    if (r->wake_wfd != ISURUS_RNET_INVALID_SOCK) {
        isurus_rnet_close_sock(r->wake_wfd);
        r->wake_wfd = ISURUS_RNET_INVALID_SOCK;
    }
    isurus_rnet_mux_destroy(r);
    free(r->conns);
    free(r->free_stack);
    r->conns = NULL;
    r->free_stack = NULL;
#ifdef _WIN32
    DeleteCriticalSection(&r->mu);
#else
    pthread_cond_destroy(&r->drain_cv);
    pthread_mutex_destroy(&r->mu);
#endif
    r->init_ok = false;
}

/* ============================================================================
 * Connection I/O Helpers
 * ============================================================================ */

static inline int isurus_rnet_send(isurus_rnet_t* r, isurus_rnet_conn_t* c, const void* data, size_t len) {
    size_t queued;
    int64_t sent;
    if (!r || !c || !c->in_use || !data) return -1;
    if (len == 0) return 0;

    if (c->wbuf.len == 0) {
        /* Try immediate non-blocking write first to avoid ring copy on fast path */
#ifdef _WIN32
        int n = send(c->fd, (const char*)data, (int)len, 0);
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(c->fd, data, len, flags);
#endif
        if (n > 0) {
            isurus_rnet_lock(r);
            r->stats_bytes_written += (uint64_t)n;
            isurus_rnet_unlock(r);
            c->last_activity_ms = isurus_rnet_now_ms();
            if ((size_t)n == len) return 0;
            data = (const uint8_t*)data + (size_t)n;
            len -= (size_t)n;
        } else if (n < 0 && !isurus_rnet_would_block()) {
#ifndef _WIN32
            if (errno != EINTR) return -1;
#else
            return -1;
#endif
        }
    }

    queued = isurus_rnet_ring_write(&c->wbuf, data, len);
    if (queued < len) {
        /* Output ring buffer full -> try flushing once */
        sent = isurus_rnet_ring_send_sock(&c->wbuf, c->fd);
        if (sent < 0) return -1;
        if (sent > 0) {
            isurus_rnet_lock(r);
            r->stats_bytes_written += (uint64_t)sent;
            isurus_rnet_unlock(r);
        }
        queued += isurus_rnet_ring_write(&c->wbuf, (const uint8_t*)data + queued, len - queued);
        if (queued < len) return -1;
    }
    if (c->wbuf.len > 0 && !c->want_write) {
        isurus_rnet_update_conn_interest(r, c);
    }
    return 0;
}

static inline void isurus_rnet_close_conn(isurus_rnet_t* r, isurus_rnet_conn_t* c) {
    if (!r || !c || !c->in_use) return;
    if (c->wbuf.len == 0) {
        isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_LOCAL);
    } else {
        c->closing = true;
        isurus_rnet_update_conn_interest(r, c);
    }
}

/* ============================================================================
 * Backpressure 503 Rejection
 * ============================================================================ */

static inline void isurus_rnet_reject_503(isurus_rnet_sock_t fd, bool send_503) {
    if (send_503) {
        static const char resp[] =
            "HTTP/1.1 503 Service Unavailable\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 19\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Service Unavailable";
#ifdef _WIN32
        (void)send(fd, resp, (int)(sizeof(resp) - 1U), 0);
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        (void)send(fd, resp, sizeof(resp) - 1U, flags);
#endif
    }
    isurus_rnet_close_sock(fd);
}

/* ============================================================================
 * Accept / Read / Write / Sweep Event Handlers
 * ============================================================================ */

static inline void isurus_rnet_handle_accept(isurus_rnet_t* r, int64_t now_ms) {
    isurus_rnet_state_t st;
    isurus_rnet_lock(r);
    st = r->state;
    isurus_rnet_unlock(r);

    for (;;) {
        isurus_rnet_sock_t cfd = accept(r->listen_fd, NULL, NULL);
        if (cfd == ISURUS_RNET_INVALID_SOCK) {
            if (isurus_rnet_would_block()) break;
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            break;
        }
        isurus_rnet_set_cloexec(cfd);
        (void)isurus_rnet_set_nonblock(cfd);
        isurus_rnet_set_nodelay(cfd);
        isurus_rnet_set_nosigpipe(cfd);

        if (st != ISURUS_RNET_STATE_RUNNING) {
            isurus_rnet_reject_503(cfd, r->cfg.backpressure_send_503);
            isurus_rnet_lock(r);
            r->stats_rejected_drain++;
            isurus_rnet_unlock(r);
            continue;
        }

        if (r->free_top == 0) {
            isurus_rnet_reject_503(cfd, r->cfg.backpressure_send_503);
            isurus_rnet_lock(r);
            r->stats_rejected_bp++;
            isurus_rnet_unlock(r);
            continue;
        }

        {
            uint32_t slot = r->free_stack[--r->free_top];
            isurus_rnet_conn_t* c = &r->conns[slot];
            if (isurus_rnet_ring_init(&c->rbuf, r->cfg.read_buf_size) != 0) {
                r->free_stack[r->free_top++] = slot;
                isurus_rnet_reject_503(cfd, r->cfg.backpressure_send_503);
                continue;
            }
            if (isurus_rnet_ring_init(&c->wbuf, r->cfg.write_buf_size) != 0) {
                isurus_rnet_ring_free(&c->rbuf);
                r->free_stack[r->free_top++] = slot;
                isurus_rnet_reject_503(cfd, r->cfg.backpressure_send_503);
                continue;
            }
            c->fd = cfd;
            c->gen = r->next_gen++;
            if (c->gen == 0) c->gen = r->next_gen++;
            c->in_use = true;
            c->closing = false;
            c->want_write = false;
            c->keep_alive = true;
            c->request_active = false;
            c->drain_close_after_flush = false;
            c->created_ms = now_ms;
            c->last_activity_ms = now_ms;
            c->requests_served = 0;
            c->conn_ctx = NULL;

            if (isurus_rnet_mux_add(r, cfd, isurus_rnet_pack_tag(slot, c->gen), ISURUS_RNET_EV_READ) != 0) {
                isurus_rnet_ring_free(&c->rbuf);
                isurus_rnet_ring_free(&c->wbuf);
                c->in_use = false;
                c->fd = ISURUS_RNET_INVALID_SOCK;
                r->free_stack[r->free_top++] = slot;
                isurus_rnet_close_sock(cfd);
                continue;
            }

            isurus_rnet_lock(r);
            r->active_conns++;
            r->stats_accepted++;
            isurus_rnet_unlock(r);

            if (r->cb.on_accept) {
                if (r->cb.on_accept(r, c, r->cb.user_ctx) != ISURUS_RNET_OK) {
                    isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_LOCAL);
                }
            }
        }
    }
}

static inline void isurus_rnet_handle_conn_event(
    isurus_rnet_t* r,
    uint64_t tag,
    int revents,
    int64_t now_ms
) {
    uint32_t slot = isurus_rnet_tag_slot(tag);
    uint32_t gen = isurus_rnet_tag_gen(tag);
    isurus_rnet_conn_t* c;
    if (slot >= r->cfg.max_conns) return;
    c = &r->conns[slot];
    if (!c->in_use || c->gen != gen) return;

    if (revents & ISURUS_RNET_EV_ERR) {
        isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_ERROR);
        return;
    }

    if (revents & ISURUS_RNET_EV_READ) {
        int64_t n = isurus_rnet_ring_recv_sock(&c->rbuf, c->fd);
        if (n > 0) {
            c->last_activity_ms = now_ms;
            isurus_rnet_lock(r);
            r->stats_bytes_read += (uint64_t)n;
            isurus_rnet_unlock(r);
            if (r->cb.on_read) {
                if (r->cb.on_read(r, c, r->cb.user_ctx) != ISURUS_RNET_OK) {
                    isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_LOCAL);
                    return;
                }
                if (!c->in_use || c->gen != gen) return;
            }
        } else if (n == -1) {
            /* Peer closed read side; flush pending writes if any, then close */
            if (c->wbuf.len == 0) {
                isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_CLIENT);
                return;
            }
            c->closing = true;
        } else if (n == -2) {
            isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_ERROR);
            return;
        }
    }

    if ((revents & ISURUS_RNET_EV_WRITE) && c->in_use && c->gen == gen && c->wbuf.len > 0) {
        int64_t sent = isurus_rnet_ring_send_sock(&c->wbuf, c->fd);
        if (sent < 0) {
            isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_ERROR);
            return;
        }
        if (sent > 0) {
            c->last_activity_ms = now_ms;
            isurus_rnet_lock(r);
            r->stats_bytes_written += (uint64_t)sent;
            isurus_rnet_unlock(r);
        }
        if (c->wbuf.len == 0) {
            if (c->closing || c->drain_close_after_flush) {
                isurus_rnet_force_close_conn(
                    r, c, c->drain_close_after_flush ? ISURUS_RNET_CLOSE_DRAIN : ISURUS_RNET_CLOSE_LOCAL);
                return;
            }
            if (c->want_write) {
                isurus_rnet_update_conn_interest(r, c);
            }
        }
    }

    if ((revents & ISURUS_RNET_EV_HUP) && c->in_use && c->gen == gen) {
        if (c->wbuf.len == 0) {
            isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_CLIENT);
        } else {
            c->closing = true;
        }
    }
}

static inline void isurus_rnet_sweep_idle(isurus_rnet_t* r, int64_t now_ms) {
    size_t i;
    if (r->cfg.idle_timeout_ms <= 0) return;
    for (i = 0; i < r->cfg.max_conns; i++) {
        isurus_rnet_conn_t* c = &r->conns[i];
        if (!c->in_use) continue;
        if ((now_ms - c->last_activity_ms) >= r->cfg.idle_timeout_ms) {
            isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_IDLE);
        }
    }
}

static inline void isurus_rnet_check_drain(isurus_rnet_t* r) {
    size_t i;
    size_t pending_work = 0;
    isurus_rnet_state_t st;

    isurus_rnet_lock(r);
    st = r->state;
    isurus_rnet_unlock(r);

    if (st != ISURUS_RNET_STATE_DRAINING) return;

    /* Detach listener once we begin draining so no new connections enter */
    if (r->listen_fd != ISURUS_RNET_INVALID_SOCK && !r->listen_detached) {
        isurus_rnet_mux_del(r, r->listen_fd);
        r->listen_detached = true;
    }

    for (i = 0; i < r->cfg.max_conns; i++) {
        isurus_rnet_conn_t* c = &r->conns[i];
        if (!c->in_use) continue;
        if (c->request_active || c->wbuf.len > 0 || c->rbuf.len > 0) {
            pending_work++;
            if (!c->request_active && c->wbuf.len > 0) {
                c->drain_close_after_flush = true;
            }
        } else {
            /* Idle keep-alive connection with no in-flight work: close cleanly */
            isurus_rnet_force_close_conn(r, c, ISURUS_RNET_CLOSE_DRAIN);
        }
    }

    if (pending_work == 0) {
        isurus_rnet_lock(r);
        r->drain_done = true;
        r->state = ISURUS_RNET_STATE_STOPPED;
        r->stop_requested = true;
        isurus_rnet_drain_broadcast(r);
        isurus_rnet_unlock(r);
    }
}

/* ============================================================================
 * HTTP/1.1 Keep-Alive Helpers
 * ============================================================================ */

typedef struct {
    char   method[16];
    char   path[256];
    int    minor_version; /* 0 for HTTP/1.0, 1 for HTTP/1.1 */
    bool   keep_alive;
    size_t content_length;
    size_t header_len;
    size_t total_len;
} isurus_rnet_http_req_t;

static inline bool isurus_rnet_ascii_ieq(const char* a, const char* b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return true;
}

/* Inspect ring buffer for the next complete HTTP/1.1 request.
 * Returns:
 *   1  = complete request parsed into *out (caller reads body at offset header_len,
 *        then calls isurus_rnet_ring_consume(&c->rbuf, out->total_len))
 *   0  = incomplete (need more bytes)
 *  -1  = malformed request
 */
static inline int isurus_rnet_http_parse_next(
    const isurus_rnet_ring_t* rb,
    isurus_rnet_http_req_t* out
) {
    size_t hdr_end, hdr_len, line_start, line_end;
    char hdr_buf[8192];
    char* p;
    char* sp1;
    char* sp2;

    if (!rb || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->minor_version = 1;
    out->keep_alive = true;

    hdr_end = isurus_rnet_ring_find_seq(rb, "\r\n\r\n", 4U);
    if (hdr_end == SIZE_MAX) {
        if (rb->len >= sizeof(hdr_buf) - 1U) return -1;
        return 0;
    }
    hdr_len = hdr_end + 4U;
    if (hdr_len >= sizeof(hdr_buf)) return -1;
    (void)isurus_rnet_ring_peek(rb, hdr_buf, hdr_len);
    hdr_buf[hdr_len] = '\0';

    /* Parse request line */
    p = strstr(hdr_buf, "\r\n");
    if (!p) return -1;
    *p = '\0';
    sp1 = strchr(hdr_buf, ' ');
    if (!sp1) return -1;
    *sp1 = '\0';
    sp2 = strchr(sp1 + 1, ' ');
    if (!sp2) return -1;
    *sp2 = '\0';

    if (strlen(hdr_buf) >= sizeof(out->method) || strlen(sp1 + 1) >= sizeof(out->path)) {
        return -1;
    }
    strcpy(out->method, hdr_buf);
    strcpy(out->path, sp1 + 1);
    if (strncmp(sp2 + 1, "HTTP/1.0", 8) == 0) {
        out->minor_version = 0;
        out->keep_alive = false;
    } else if (strncmp(sp2 + 1, "HTTP/1.1", 8) == 0) {
        out->minor_version = 1;
        out->keep_alive = true;
    } else {
        return -1;
    }

    /* Parse Content-Length and Connection headers */
    line_start = (size_t)((p + 2) - hdr_buf);
    while (line_start < hdr_end) {
        char* le = strstr(hdr_buf + line_start, "\r\n");
        size_t len;
        const char* line = hdr_buf + line_start;
        if (!le) break;
        line_end = (size_t)(le - hdr_buf);
        len = line_end - line_start;
        if (len > 15U && isurus_rnet_ascii_ieq(line, "content-length:", 15U)) {
            const char* v = line + 15U;
            size_t cl = 0;
            while (*v == ' ' || *v == '\t') v++;
            if (*v < '0' || *v > '9') return -1;
            while (*v >= '0' && *v <= '9') {
                size_t d = (size_t)(*v - '0');
                if (cl > (SIZE_MAX - d) / 10U) return -1;
                cl = cl * 10U + d;
                v++;
            }
            out->content_length = cl;
        } else if (len > 11U && isurus_rnet_ascii_ieq(line, "connection:", 11U)) {
            const char* v = line + 11U;
            while (*v == ' ' || *v == '\t') v++;
            if (isurus_rnet_ascii_ieq(v, "close", 5U)) {
                out->keep_alive = false;
            } else if (isurus_rnet_ascii_ieq(v, "keep-alive", 10U)) {
                out->keep_alive = true;
            }
        }
        line_start = line_end + 2U;
    }

    if (out->content_length > SIZE_MAX - hdr_len) return -1;
    out->header_len = hdr_len;
    out->total_len = hdr_len + out->content_length;
    if (rb->len < out->total_len) return 0;
    return 1;
}

static inline int isurus_rnet_http_send_response(
    isurus_rnet_t* r,
    isurus_rnet_conn_t* c,
    int status_code,
    const char* status_text,
    const char* content_type,
    const void* body,
    size_t body_len,
    bool keep_alive
) {
    char hdr[512];
    int hlen;
    isurus_rnet_state_t st;

    if (!r || !c || !c->in_use) return -1;
    isurus_rnet_lock(r);
    st = r->state;
    isurus_rnet_unlock(r);

    if (st != ISURUS_RNET_STATE_RUNNING) {
        keep_alive = false;
    }
    hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %lu\r\n"
        "Connection: %s\r\n"
        "\r\n",
        status_code,
        status_text ? status_text : "OK",
        content_type ? content_type : "text/plain",
        (unsigned long)body_len,
        keep_alive ? "keep-alive" : "close"
    );
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) return -1;
    if (isurus_rnet_send(r, c, hdr, (size_t)hlen) != 0) return -1;
    if (body && body_len > 0) {
        if (isurus_rnet_send(r, c, body, body_len) != 0) return -1;
    }
    c->requests_served++;
    c->keep_alive = keep_alive;
    isurus_rnet_lock(r);
    r->stats_requests_handled++;
    isurus_rnet_unlock(r);

    if (!keep_alive) {
        if (st != ISURUS_RNET_STATE_RUNNING) {
            c->drain_close_after_flush = true;
        } else {
            c->closing = true;
        }
        if (c->wbuf.len == 0) {
            return ISURUS_RNET_CLOSE;
        }
    }
    return ISURUS_RNET_OK;
}

/* ============================================================================
 * Event Loop: Step, Run, Stop, Graceful Drain
 * ============================================================================ */

static inline int isurus_rnet_step(isurus_rnet_t* r, int timeout_ms) {
    int64_t now_ms;
    int eff_timeout = timeout_ms;

    if (!r || !r->init_ok) return -1;
    if (r->cfg.sweep_interval_ms > 0 &&
        (eff_timeout < 0 || eff_timeout > (int)r->cfg.sweep_interval_ms)) {
        eff_timeout = (int)r->cfg.sweep_interval_ms;
    }
    if (r->cfg.tick_interval_ms > 0 &&
        (eff_timeout < 0 || eff_timeout > (int)r->cfg.tick_interval_ms)) {
        eff_timeout = (int)r->cfg.tick_interval_ms;
    }

#if defined(ISURUS_RNET_BACKEND_EPOLL)
    {
        int n = epoll_wait(r->epoll_fd, r->ev_buf, r->cfg.batch_events, eff_timeout);
        int i;
        now_ms = isurus_rnet_now_ms();
        if (n < 0 && errno != EINTR) return -1;
        for (i = 0; i < n; i++) {
            uint64_t tag = r->ev_buf[i].data.u64;
            uint32_t ev = r->ev_buf[i].events;
            int mask = 0;
            if (ev & EPOLLIN) mask |= ISURUS_RNET_EV_READ;
            if (ev & EPOLLOUT) mask |= ISURUS_RNET_EV_WRITE;
            if (ev & EPOLLERR) mask |= ISURUS_RNET_EV_ERR;
            if (ev & (EPOLLHUP | EPOLLRDHUP)) mask |= ISURUS_RNET_EV_HUP;
            if (tag == ISURUS_RNET_SENTINEL_WAKE) {
                isurus_rnet_wake_drain(r);
            } else if (tag == ISURUS_RNET_SENTINEL_LISTEN) {
                isurus_rnet_handle_accept(r, now_ms);
            } else {
                isurus_rnet_handle_conn_event(r, tag, mask, now_ms);
            }
        }
    }
#elif defined(ISURUS_RNET_BACKEND_KQUEUE)
    {
        struct timespec ts;
        struct timespec* tsp = NULL;
        int n, i;
        if (eff_timeout >= 0) {
            ts.tv_sec = (time_t)(eff_timeout / 1000);
            ts.tv_nsec = (long)((eff_timeout % 1000) * 1000000L);
            tsp = &ts;
        }
        n = kevent(r->kq_fd, NULL, 0, r->ev_buf, r->cfg.batch_events, tsp);
        now_ms = isurus_rnet_now_ms();
        if (n < 0 && errno != EINTR) return -1;
        for (i = 0; i < n; i++) {
            uint64_t tag = (uint64_t)(uintptr_t)r->ev_buf[i].udata;
            int mask = 0;
            if (r->ev_buf[i].filter == EVFILT_READ) mask |= ISURUS_RNET_EV_READ;
            if (r->ev_buf[i].filter == EVFILT_WRITE) mask |= ISURUS_RNET_EV_WRITE;
            if (r->ev_buf[i].flags & EV_EOF) mask |= ISURUS_RNET_EV_HUP;
            if (r->ev_buf[i].flags & EV_ERROR) mask |= ISURUS_RNET_EV_ERR;
            if (tag == ISURUS_RNET_SENTINEL_WAKE) {
                isurus_rnet_wake_drain(r);
            } else if (tag == ISURUS_RNET_SENTINEL_LISTEN) {
                isurus_rnet_handle_accept(r, now_ms);
            } else {
                isurus_rnet_handle_conn_event(r, tag, mask, now_ms);
            }
        }
    }
#else
    {
        size_t i, count = r->poll_count;
        int n;
        for (i = 0; i < count; i++) {
            short ev = 0;
            if (r->poll_entries[i].events & ISURUS_RNET_EV_READ) ev |= POLLIN;
            if (r->poll_entries[i].events & ISURUS_RNET_EV_WRITE) ev |= POLLOUT;
            r->poll_fds[i].fd = r->poll_entries[i].fd;
            r->poll_fds[i].events = ev;
            r->poll_fds[i].revents = 0;
        }
#ifdef _WIN32
        n = WSAPoll(r->poll_fds, (ULONG)count, (INT)eff_timeout);
#else
        n = poll(r->poll_fds, (nfds_t)count, eff_timeout);
#endif
        now_ms = isurus_rnet_now_ms();
        if (n < 0) {
#ifndef _WIN32
            if (errno != EINTR) return -1;
#else
            return -1;
#endif
        } else if (n > 0) {
            /* Snapshot ready tags before callbacks mutate poll_entries */
            size_t snap_n = 0;
            uint64_t stack_tags[128];
            int stack_masks[128];
            for (i = 0; i < count && snap_n < 128U; i++) {
                short re = r->poll_fds[i].revents;
                if (re != 0) {
                    int mask = 0;
                    if (re & POLLIN) mask |= ISURUS_RNET_EV_READ;
                    if (re & POLLOUT) mask |= ISURUS_RNET_EV_WRITE;
                    if (re & POLLERR) mask |= ISURUS_RNET_EV_ERR;
                    if (re & POLLHUP) mask |= ISURUS_RNET_EV_HUP;
                    stack_tags[snap_n] = r->poll_entries[i].tag;
                    stack_masks[snap_n] = mask;
                    snap_n++;
                }
            }
            for (i = 0; i < snap_n; i++) {
                uint64_t tag = stack_tags[i];
                if (tag == ISURUS_RNET_SENTINEL_WAKE) {
                    isurus_rnet_wake_drain(r);
                } else if (tag == ISURUS_RNET_SENTINEL_LISTEN) {
                    isurus_rnet_handle_accept(r, now_ms);
                } else {
                    isurus_rnet_handle_conn_event(r, tag, stack_masks[i], now_ms);
                }
            }
        }
    }
#endif

    if (now_ms - r->last_sweep_ms >= r->cfg.sweep_interval_ms) {
        r->last_sweep_ms = now_ms;
        isurus_rnet_sweep_idle(r, now_ms);
    }

    if (r->cb.on_tick && r->cfg.tick_interval_ms > 0 &&
        (now_ms - r->last_tick_ms >= r->cfg.tick_interval_ms)) {
        r->last_tick_ms = now_ms;
        r->cb.on_tick(r, now_ms, r->cb.user_ctx);
    }

    isurus_rnet_check_drain(r);
    return 0;
}

static inline int isurus_rnet_run(isurus_rnet_t* r) {
    if (!r || !r->init_ok) return -1;
    for (;;) {
        bool stop;
        isurus_rnet_lock(r);
        stop = r->stop_requested;
        isurus_rnet_unlock(r);
        if (stop) break;
        if (isurus_rnet_step(r, 50) != 0) return -1;
    }
    isurus_rnet_lock(r);
    r->state = ISURUS_RNET_STATE_STOPPED;
    r->drain_done = true;
    isurus_rnet_drain_broadcast(r);
    isurus_rnet_unlock(r);
    return 0;
}

static inline void isurus_rnet_stop(isurus_rnet_t* r) {
    if (!r || !r->init_ok) return;
    isurus_rnet_lock(r);
    r->stop_requested = true;
    r->state = ISURUS_RNET_STATE_STOPPED;
    r->drain_done = true;
    isurus_rnet_drain_broadcast(r);
    isurus_rnet_unlock(r);
    isurus_rnet_wake(r);
}

/* Thread-safe graceful shutdown drain:
 * Transitions reactor to DRAINING, wakes event loop to stop accepting new
 * connections, and waits for all active requests & pending write buffers to
 * complete up to drain_timeout_ms.
 * Returns 0 if drained cleanly before timeout, -1 on timeout or error. */
static inline int isurus_reactor_initiate_drain(isurus_rnet_t* r, int64_t drain_timeout_ms) {
    int64_t deadline_ms;
    bool ok = true;

    if (!r || !r->init_ok) return -1;
    if (drain_timeout_ms < 0) drain_timeout_ms = 0;
    deadline_ms = isurus_rnet_now_ms() + drain_timeout_ms;

    isurus_rnet_lock(r);
    if (r->state == ISURUS_RNET_STATE_RUNNING) {
        r->state = ISURUS_RNET_STATE_DRAINING;
    }
    isurus_rnet_unlock(r);

    isurus_rnet_wake(r);

    isurus_rnet_lock(r);
    while (!r->drain_done && r->state != ISURUS_RNET_STATE_STOPPED) {
        int64_t now = isurus_rnet_now_ms();
        int64_t rem = deadline_ms - now;
        if (rem <= 0) {
            ok = false;
            r->stop_requested = true;
            break;
        }
#ifdef _WIN32
        DWORD wms = (rem > (int64_t)INFINITE - 1) ? ((DWORD)INFINITE - 1) : (DWORD)rem;
        if (wms == 0) wms = 1;
        (void)SleepConditionVariableCS(&r->drain_cv, &r->mu, wms);
#else
        struct timespec ts;
        int64_t slice = (rem > 50LL) ? 50LL : rem;
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
            ok = false;
            break;
        }
        ts.tv_sec += (time_t)(slice / 1000LL);
        ts.tv_nsec += (long)((slice % 1000LL) * 1000000LL);
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&r->drain_cv, &r->mu, &ts);
#endif
    }
    isurus_rnet_unlock(r);

    if (!ok) isurus_rnet_wake(r);
    return ok ? 0 : -1;
}

static inline void isurus_rnet_get_stats(isurus_rnet_t* r, isurus_rnet_stats_t* out) {
    if (!r || !out) return;
    isurus_rnet_lock(r);
    out->accepted = r->stats_accepted;
    out->closed = r->stats_closed;
    out->closed_idle = r->stats_closed_idle;
    out->rejected_backpressure = r->stats_rejected_bp;
    out->rejected_drain = r->stats_rejected_drain;
    out->bytes_read = r->stats_bytes_read;
    out->bytes_written = r->stats_bytes_written;
    out->requests_handled = r->stats_requests_handled;
    out->active_conns = r->active_conns;
    out->active_requests = r->active_requests;
    out->state = r->state;
    isurus_rnet_unlock(r);
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_REACTOR_NET_H */
