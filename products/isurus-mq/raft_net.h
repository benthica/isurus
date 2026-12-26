#ifndef ISURUS_MQ_RAFT_NET_H
#define ISURUS_MQ_RAFT_NET_H

/*
 * Isurus MQ: Multi-Node TCP Raft Transport & Disk-Backed Consumer Group Offsets
 *
 * Strict ISO C99, header-only (static inline), zero external dependencies, no -lm.
 * Uses non-blocking poll() TCP sockets with length-prefixed binary framing for
 * RequestVote / RequestVoteResp / AppendEntries / AppendEntriesResp RPCs,
 * randomized election timeouts, leader heartbeats, and atomic disk-backed
 * consumer group offset persistence.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "isurus_raft_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- Framing constants --- */
#define ISURUS_RAFT_NET_MAGIC           0x49524654u /* "IRFT" */
#define ISURUS_RAFT_NET_HEADER_LEN      8u          /* magic(4) + frame_len(4) */
#define ISURUS_RAFT_NET_MAX_FRAME_LEN   8192u
#define ISURUS_RAFT_NET_BUF_CAP         32768u
#define ISURUS_RAFT_NET_MAX_HOST        64u
#define ISURUS_RAFT_NET_MAX_INBOUND     (ISURUS_RAFT_MAX_NODES * 2u)

/* --- Return codes --- */
#define ISURUS_RAFT_NET_OK              0
#define ISURUS_RAFT_NET_NEED_MORE       1
#define ISURUS_RAFT_NET_ERR_ARG        (-1)
#define ISURUS_RAFT_NET_ERR_BUF_SMALL  (-2)
#define ISURUS_RAFT_NET_ERR_MAGIC      (-3)
#define ISURUS_RAFT_NET_ERR_MALFORMED  (-4)
#define ISURUS_RAFT_NET_ERR_IO         (-5)
#define ISURUS_RAFT_NET_ERR_NOT_FOUND  (-6)
#define ISURUS_RAFT_NET_ERR_FULL       (-7)

/* --- Big-endian wire helpers --- */
static inline void isurus_rnet_put_u32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFu);
    dst[1] = (uint8_t)((v >> 16) & 0xFFu);
    dst[2] = (uint8_t)((v >> 8)  & 0xFFu);
    dst[3] = (uint8_t)( v        & 0xFFu);
}

static inline uint32_t isurus_rnet_get_u32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8)  |
           ((uint32_t)src[3]);
}

static inline void isurus_rnet_put_u64(uint8_t *dst, uint64_t v) {
    isurus_rnet_put_u32(dst,      (uint32_t)(v >> 32));
    isurus_rnet_put_u32(dst + 4u, (uint32_t)(v & 0xFFFFFFFFu));
}

static inline uint64_t isurus_rnet_get_u64(const uint8_t *src) {
    return ((uint64_t)isurus_rnet_get_u32(src) << 32) |
           ((uint64_t)isurus_rnet_get_u32(src + 4u));
}

static inline uint64_t isurus_rnet_now_ms(void) {
    struct timespec ts;
#if defined(CLOCK_MONOTONIC)
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return 0u;
}

static inline uint64_t isurus_rnet_xorshift64(uint64_t *state) {
    uint64_t x = *state;
    if (x == 0u) x = 0x9E3779B97F4A7C15ULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static inline uint32_t isurus_rnet_rand_range(uint64_t *state, uint32_t min_v, uint32_t max_v) {
    if (max_v <= min_v) return min_v;
    return min_v + (uint32_t)(isurus_rnet_xorshift64(state) % (uint64_t)(max_v - min_v + 1u));
}

/* --- Length-prefixed binary RPC framing --- */
static inline int isurus_raft_net_encode_msg(
    const isurus_raft_msg_t *msg,
    uint8_t *buf,
    size_t cap,
    size_t *out_len
) {
    size_t pos = ISURUS_RAFT_NET_HEADER_LEN;
    uint32_t i;
    uint32_t body_len;

    if (msg == NULL || buf == NULL || out_len == NULL) {
        return ISURUS_RAFT_NET_ERR_ARG;
    }
    if (cap < ISURUS_RAFT_NET_HEADER_LEN + 12u) {
        return ISURUS_RAFT_NET_ERR_BUF_SMALL;
    }

    /* Common RPC header: msg_type(1) + reserved(3) + from_id(4) + to_id(4) */
    buf[pos++] = (uint8_t)msg->type;
    buf[pos++] = 0u;
    buf[pos++] = 0u;
    buf[pos++] = 0u;
    isurus_rnet_put_u32(buf + pos, msg->from_id); pos += 4u;
    isurus_rnet_put_u32(buf + pos, msg->to_id);   pos += 4u;

    switch (msg->type) {
    case ISURUS_RAFT_MSG_REQUEST_VOTE:
        if (pos + 28u > cap) return ISURUS_RAFT_NET_ERR_BUF_SMALL;
        isurus_rnet_put_u64(buf + pos, msg->body.req_vote.term);           pos += 8u;
        isurus_rnet_put_u32(buf + pos, msg->body.req_vote.candidate_id);   pos += 4u;
        isurus_rnet_put_u64(buf + pos, msg->body.req_vote.last_log_index); pos += 8u;
        isurus_rnet_put_u64(buf + pos, msg->body.req_vote.last_log_term);  pos += 8u;
        break;

    case ISURUS_RAFT_MSG_REQUEST_VOTE_RESP:
        if (pos + 9u > cap) return ISURUS_RAFT_NET_ERR_BUF_SMALL;
        isurus_rnet_put_u64(buf + pos, msg->body.req_vote_resp.term); pos += 8u;
        buf[pos++] = msg->body.req_vote_resp.vote_granted ? 1u : 0u;
        break;

    case ISURUS_RAFT_MSG_APPEND_ENTRIES:
        if (msg->body.append_entries.entry_count > ISURUS_RAFT_MAX_APPEND_ENTRIES) {
            return ISURUS_RAFT_NET_ERR_ARG;
        }
        if (pos + 40u > cap) return ISURUS_RAFT_NET_ERR_BUF_SMALL;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries.term);           pos += 8u;
        isurus_rnet_put_u32(buf + pos, msg->body.append_entries.leader_id);      pos += 4u;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries.prev_log_index); pos += 8u;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries.prev_log_term);  pos += 8u;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries.leader_commit);  pos += 8u;
        isurus_rnet_put_u32(buf + pos, msg->body.append_entries.entry_count);    pos += 4u;
        for (i = 0u; i < msg->body.append_entries.entry_count; i++) {
            const isurus_raft_entry_t *e = &msg->body.append_entries.entries[i];
            if (e->cmd_len > ISURUS_RAFT_MAX_CMD_SIZE) {
                return ISURUS_RAFT_NET_ERR_ARG;
            }
            if (pos + 20u + (size_t)e->cmd_len > cap) {
                return ISURUS_RAFT_NET_ERR_BUF_SMALL;
            }
            isurus_rnet_put_u64(buf + pos, e->term);    pos += 8u;
            isurus_rnet_put_u64(buf + pos, e->index);   pos += 8u;
            isurus_rnet_put_u32(buf + pos, e->cmd_len); pos += 4u;
            if (e->cmd_len > 0u) {
                memcpy(buf + pos, e->cmd_data, (size_t)e->cmd_len);
                pos += (size_t)e->cmd_len;
            }
        }
        break;

    case ISURUS_RAFT_MSG_APPEND_ENTRIES_RESP:
        if (pos + 33u > cap) return ISURUS_RAFT_NET_ERR_BUF_SMALL;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries_resp.term);           pos += 8u;
        buf[pos++] = msg->body.append_entries_resp.success ? 1u : 0u;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries_resp.match_index);    pos += 8u;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries_resp.conflict_index); pos += 8u;
        isurus_rnet_put_u64(buf + pos, msg->body.append_entries_resp.conflict_term);  pos += 8u;
        break;

    default:
        return ISURUS_RAFT_NET_ERR_ARG;
    }

    body_len = (uint32_t)(pos - ISURUS_RAFT_NET_HEADER_LEN);
    if (body_len > ISURUS_RAFT_NET_MAX_FRAME_LEN) {
        return ISURUS_RAFT_NET_ERR_BUF_SMALL;
    }

    isurus_rnet_put_u32(buf,      ISURUS_RAFT_NET_MAGIC);
    isurus_rnet_put_u32(buf + 4u, body_len);
    *out_len = pos;
    return ISURUS_RAFT_NET_OK;
}

static inline int isurus_raft_net_decode_msg(
    const uint8_t *buf,
    size_t len,
    isurus_raft_msg_t *out_msg,
    size_t *out_consumed
) {
    uint32_t magic;
    uint32_t body_len;
    size_t total_len;
    size_t pos;
    uint8_t msg_type;
    uint32_t i;

    if (buf == NULL || out_msg == NULL || out_consumed == NULL) {
        return ISURUS_RAFT_NET_ERR_ARG;
    }
    *out_consumed = 0u;
    if (len < ISURUS_RAFT_NET_HEADER_LEN) {
        return ISURUS_RAFT_NET_NEED_MORE;
    }

    magic = isurus_rnet_get_u32(buf);
    if (magic != ISURUS_RAFT_NET_MAGIC) {
        return ISURUS_RAFT_NET_ERR_MAGIC;
    }
    body_len = isurus_rnet_get_u32(buf + 4u);
    if (body_len < 12u || body_len > ISURUS_RAFT_NET_MAX_FRAME_LEN) {
        return ISURUS_RAFT_NET_ERR_MALFORMED;
    }
    total_len = ISURUS_RAFT_NET_HEADER_LEN + (size_t)body_len;
    if (len < total_len) {
        return ISURUS_RAFT_NET_NEED_MORE;
    }

    memset(out_msg, 0, sizeof(*out_msg));
    pos = ISURUS_RAFT_NET_HEADER_LEN;
    msg_type = buf[pos];
    pos += 4u; /* type + reserved(3) */
    out_msg->type    = (isurus_raft_msg_type_t)msg_type;
    out_msg->from_id = isurus_rnet_get_u32(buf + pos); pos += 4u;
    out_msg->to_id   = isurus_rnet_get_u32(buf + pos); pos += 4u;

    switch (msg_type) {
    case ISURUS_RAFT_MSG_REQUEST_VOTE:
        if (pos + 28u != total_len) return ISURUS_RAFT_NET_ERR_MALFORMED;
        out_msg->body.req_vote.term           = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.req_vote.candidate_id   = isurus_rnet_get_u32(buf + pos); pos += 4u;
        out_msg->body.req_vote.last_log_index = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.req_vote.last_log_term  = isurus_rnet_get_u64(buf + pos); pos += 8u;
        break;

    case ISURUS_RAFT_MSG_REQUEST_VOTE_RESP:
        if (pos + 9u != total_len) return ISURUS_RAFT_NET_ERR_MALFORMED;
        out_msg->body.req_vote_resp.term         = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.req_vote_resp.vote_granted = (buf[pos++] != 0u);
        break;

    case ISURUS_RAFT_MSG_APPEND_ENTRIES: {
        uint32_t ecount;
        if (pos + 40u > total_len) return ISURUS_RAFT_NET_ERR_MALFORMED;
        out_msg->body.append_entries.term           = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.append_entries.leader_id      = isurus_rnet_get_u32(buf + pos); pos += 4u;
        out_msg->body.append_entries.prev_log_index = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.append_entries.prev_log_term  = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.append_entries.leader_commit  = isurus_rnet_get_u64(buf + pos); pos += 8u;
        ecount                                      = isurus_rnet_get_u32(buf + pos); pos += 4u;
        if (ecount > ISURUS_RAFT_MAX_APPEND_ENTRIES) {
            return ISURUS_RAFT_NET_ERR_MALFORMED;
        }
        out_msg->body.append_entries.entry_count = ecount;
        for (i = 0u; i < ecount; i++) {
            isurus_raft_entry_t *e = &out_msg->body.append_entries.entries[i];
            if (pos + 20u > total_len) return ISURUS_RAFT_NET_ERR_MALFORMED;
            e->term    = isurus_rnet_get_u64(buf + pos); pos += 8u;
            e->index   = isurus_rnet_get_u64(buf + pos); pos += 8u;
            e->cmd_len = isurus_rnet_get_u32(buf + pos); pos += 4u;
            if (e->cmd_len > ISURUS_RAFT_MAX_CMD_SIZE || pos + (size_t)e->cmd_len > total_len) {
                return ISURUS_RAFT_NET_ERR_MALFORMED;
            }
            if (e->cmd_len > 0u) {
                memcpy(e->cmd_data, buf + pos, (size_t)e->cmd_len);
                pos += (size_t)e->cmd_len;
            }
        }
        if (pos != total_len) return ISURUS_RAFT_NET_ERR_MALFORMED;
        break;
    }

    case ISURUS_RAFT_MSG_APPEND_ENTRIES_RESP:
        if (pos + 33u != total_len) return ISURUS_RAFT_NET_ERR_MALFORMED;
        out_msg->body.append_entries_resp.term           = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.append_entries_resp.success        = (buf[pos++] != 0u);
        out_msg->body.append_entries_resp.match_index    = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.append_entries_resp.conflict_index = isurus_rnet_get_u64(buf + pos); pos += 8u;
        out_msg->body.append_entries_resp.conflict_term  = isurus_rnet_get_u64(buf + pos); pos += 8u;
        break;

    default:
        return ISURUS_RAFT_NET_ERR_MALFORMED;
    }

    *out_consumed = total_len;
    return ISURUS_RAFT_NET_OK;
}

/* --- Non-blocking socket helpers --- */
static inline int isurus_rnet_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static inline void isurus_rnet_set_nodelay(int fd) {
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

/* --- Peer endpoint parsing: "host:port,host:port,..." --- */
static inline int isurus_raft_net_parse_peers(
    const char *spec,
    char hosts[][ISURUS_RAFT_NET_MAX_HOST],
    uint16_t *ports,
    size_t max_peers,
    size_t *out_count
) {
    const char *p = spec;
    size_t count = 0u;

    if (spec == NULL || hosts == NULL || ports == NULL || out_count == NULL || max_peers == 0u) {
        return ISURUS_RAFT_NET_ERR_ARG;
    }

    while (*p != '\0') {
        const char *comma;
        const char *colon;
        size_t entry_len;
        size_t host_len;
        char port_buf[16];
        size_t port_len;
        long port_val;

        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') break;
        if (count >= max_peers) return ISURUS_RAFT_NET_ERR_FULL;

        comma = strchr(p, ',');
        entry_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        while (entry_len > 0u && (p[entry_len - 1u] == ' ' || p[entry_len - 1u] == '\t')) {
            entry_len--;
        }

        colon = NULL;
        {
            size_t k;
            for (k = entry_len; k > 0u; k--) {
                if (p[k - 1u] == ':') {
                    colon = p + (k - 1u);
                    break;
                }
            }
        }
        if (colon == NULL) return ISURUS_RAFT_NET_ERR_MALFORMED;

        host_len = (size_t)(colon - p);
        port_len = entry_len - host_len - 1u;
        if (host_len == 0u || host_len >= ISURUS_RAFT_NET_MAX_HOST ||
            port_len == 0u || port_len >= sizeof(port_buf)) {
            return ISURUS_RAFT_NET_ERR_MALFORMED;
        }

        memcpy(hosts[count], p, host_len);
        hosts[count][host_len] = '\0';
        memcpy(port_buf, colon + 1u, port_len);
        port_buf[port_len] = '\0';
        port_val = strtol(port_buf, NULL, 10);
        if (port_val <= 0 || port_val > 65535) {
            return ISURUS_RAFT_NET_ERR_MALFORMED;
        }
        ports[count] = (uint16_t)port_val;
        count++;

        if (comma == NULL) break;
        p = comma + 1u;
    }

    *out_count = count;
    return (count > 0u) ? ISURUS_RAFT_NET_OK : ISURUS_RAFT_NET_ERR_MALFORMED;
}

/* --- Multi-node TCP Raft Transport --- */
typedef struct {
    char     host[ISURUS_RAFT_NET_MAX_HOST];
    uint16_t port;
    int      fd;
    bool     connecting;
    uint64_t next_reconnect_ms;
    uint8_t  tx_buf[ISURUS_RAFT_NET_BUF_CAP];
    size_t   tx_len;
    uint8_t  rx_buf[ISURUS_RAFT_NET_BUF_CAP];
    size_t   rx_len;
} isurus_raft_peer_t;

typedef struct {
    int     fd;
    uint8_t rx_buf[ISURUS_RAFT_NET_BUF_CAP];
    size_t  rx_len;
} isurus_raft_inbound_t;

typedef struct {
    isurus_raft_node_t    *raft;
    uint32_t               node_id;
    uint32_t               cluster_size;
    int                    listen_fd;
    uint16_t               listen_port;
    bool                   active;

    isurus_raft_peer_t     peers[ISURUS_RAFT_MAX_NODES];
    isurus_raft_inbound_t  inbounds[ISURUS_RAFT_NET_MAX_INBOUND];

    /* Randomized election timeout & heartbeat timers (ms) */
    uint64_t rng_state;
    uint32_t election_timeout_min_ms;
    uint32_t election_timeout_max_ms;
    uint32_t heartbeat_interval_ms;
    uint64_t election_deadline_ms;
    uint64_t heartbeat_deadline_ms;

    /* Diagnostics */
    uint64_t frames_sent;
    uint64_t frames_recv;
} isurus_raft_net_t;

static inline void isurus_rnet_reset_election_deadline(isurus_raft_net_t *net, uint64_t now_ms) {
    uint32_t tmo = isurus_rnet_rand_range(&net->rng_state,
                                          net->election_timeout_min_ms,
                                          net->election_timeout_max_ms);
    net->election_deadline_ms = now_ms + (uint64_t)tmo;
}

static inline int isurus_raft_net_listen(
    isurus_raft_net_t *net,
    isurus_raft_node_t *raft,
    const char *bind_host,
    uint16_t bind_port,
    uint32_t election_min_ms,
    uint32_t election_max_ms,
    uint32_t heartbeat_ms
) {
    int fd;
    int opt = 1;
    struct sockaddr_in addr;
    socklen_t alen;
    size_t i;
    uint64_t now;

    if (net == NULL || raft == NULL) return ISURUS_RAFT_NET_ERR_ARG;

    memset(net, 0, sizeof(*net));
    net->raft = raft;
    net->node_id = raft->node_id;
    net->cluster_size = raft->cluster_size;
    net->listen_fd = -1;
    net->election_timeout_min_ms = (election_min_ms > 0u) ? election_min_ms : 150u;
    net->election_timeout_max_ms = (election_max_ms >= net->election_timeout_min_ms)
                                       ? election_max_ms
                                       : (net->election_timeout_min_ms + 150u);
    net->heartbeat_interval_ms = (heartbeat_ms > 0u) ? heartbeat_ms : 40u;

    for (i = 0u; i < ISURUS_RAFT_MAX_NODES; i++) {
        net->peers[i].fd = -1;
    }
    for (i = 0u; i < ISURUS_RAFT_NET_MAX_INBOUND; i++) {
        net->inbounds[i].fd = -1;
    }

    now = isurus_rnet_now_ms();
    net->rng_state = now ^ ((uint64_t)(net->node_id + 1u) * 0x9E3779B97F4A7C15ULL) ^
                     ((uint64_t)getpid() * 0xBF58476D1CE4E5B9ULL);
    isurus_rnet_reset_election_deadline(net, now);
    net->heartbeat_deadline_ms = now + (uint64_t)net->heartbeat_interval_ms;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return ISURUS_RAFT_NET_ERR_IO;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (isurus_rnet_set_nonblock(fd) < 0) {
        close(fd);
        return ISURUS_RAFT_NET_ERR_IO;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bind_port);
    if (bind_host == NULL || bind_host[0] == '\0' || strcmp(bind_host, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_host, &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return ISURUS_RAFT_NET_ERR_IO;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return ISURUS_RAFT_NET_ERR_IO;
    }

    alen = (socklen_t)sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
        net->listen_port = ntohs(addr.sin_port);
    } else {
        net->listen_port = bind_port;
    }
    net->listen_fd = fd;
    net->active = true;
    return ISURUS_RAFT_NET_OK;
}

static inline void isurus_raft_net_set_peer(
    isurus_raft_net_t *net,
    uint32_t peer_id,
    const char *host,
    uint16_t port
) {
    size_t n;
    if (net == NULL || host == NULL || peer_id >= ISURUS_RAFT_MAX_NODES) return;
    n = strlen(host);
    if (n >= ISURUS_RAFT_NET_MAX_HOST) n = ISURUS_RAFT_NET_MAX_HOST - 1u;
    memcpy(net->peers[peer_id].host, host, n);
    net->peers[peer_id].host[n] = '\0';
    net->peers[peer_id].port = port;
}

static inline uint16_t isurus_raft_net_get_port(const isurus_raft_net_t *net) {
    return (net != NULL) ? net->listen_port : 0u;
}

static inline void isurus_rnet_close_peer(isurus_raft_peer_t *p, uint64_t now_ms) {
    if (p->fd >= 0) {
        close(p->fd);
        p->fd = -1;
    }
    p->connecting = false;
    p->tx_len = 0u;
    p->rx_len = 0u;
    p->next_reconnect_ms = now_ms + 25u;
}

static inline void isurus_rnet_close_inbound(isurus_raft_inbound_t *ib) {
    if (ib->fd >= 0) {
        close(ib->fd);
        ib->fd = -1;
    }
    ib->rx_len = 0u;
}

static inline void isurus_raft_net_close(isurus_raft_net_t *net) {
    size_t i;
    if (net == NULL) return;
    if (net->listen_fd >= 0) {
        close(net->listen_fd);
        net->listen_fd = -1;
    }
    for (i = 0u; i < ISURUS_RAFT_MAX_NODES; i++) {
        if (net->peers[i].fd >= 0) {
            close(net->peers[i].fd);
            net->peers[i].fd = -1;
        }
        net->peers[i].connecting = false;
        net->peers[i].tx_len = 0u;
        net->peers[i].rx_len = 0u;
    }
    for (i = 0u; i < ISURUS_RAFT_NET_MAX_INBOUND; i++) {
        isurus_rnet_close_inbound(&net->inbounds[i]);
    }
    net->active = false;
}

static inline void isurus_rnet_try_connect(isurus_raft_net_t *net, uint32_t peer_id, uint64_t now_ms) {
    isurus_raft_peer_t *p = &net->peers[peer_id];
    struct sockaddr_in addr;
    int fd;
    int rc;

    if (p->fd >= 0 || p->port == 0u || p->host[0] == '\0') return;
    if (now_ms < p->next_reconnect_ms) return;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(p->port);
    if (inet_pton(AF_INET, p->host, &addr.sin_addr) != 1) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(p->host, NULL, &hints, &res) != 0 || res == NULL) {
            p->next_reconnect_ms = now_ms + 50u;
            return;
        }
        addr.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
        freeaddrinfo(res);
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        p->next_reconnect_ms = now_ms + 50u;
        return;
    }
    if (isurus_rnet_set_nonblock(fd) < 0) {
        close(fd);
        p->next_reconnect_ms = now_ms + 50u;
        return;
    }
    isurus_rnet_set_nodelay(fd);

    rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == 0) {
        p->fd = fd;
        p->connecting = false;
    } else if (errno == EINPROGRESS) {
        p->fd = fd;
        p->connecting = true;
    } else {
        close(fd);
        p->next_reconnect_ms = now_ms + 30u;
    }
}

static inline void isurus_rnet_flush_peer_tx(isurus_raft_net_t *net, uint32_t peer_id, uint64_t now_ms) {
    isurus_raft_peer_t *p = &net->peers[peer_id];
    if (p->fd < 0 || p->connecting || p->tx_len == 0u) return;

    while (p->tx_len > 0u) {
        ssize_t n = send(p->fd, p->tx_buf, p->tx_len,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (n > 0) {
            size_t sent = (size_t)n;
            if (sent < p->tx_len) {
                memmove(p->tx_buf, p->tx_buf + sent, p->tx_len - sent);
            }
            p->tx_len -= sent;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            isurus_rnet_close_peer(p, now_ms);
            break;
        }
    }
}

static inline void isurus_rnet_drain_outbox(isurus_raft_net_t *net, uint64_t now_ms) {
    isurus_raft_msg_t msg;
    while (isurus_raft_outbox_pop(net->raft, &msg) == ISURUS_RAFT_OK) {
        uint8_t frame[ISURUS_RAFT_NET_HEADER_LEN + ISURUS_RAFT_NET_MAX_FRAME_LEN];
        size_t flen = 0u;
        isurus_raft_peer_t *p;

        if (msg.to_id >= net->cluster_size || msg.to_id == net->node_id) {
            continue;
        }
        p = &net->peers[msg.to_id];
        if (p->fd < 0) {
            isurus_rnet_try_connect(net, msg.to_id, now_ms);
        }
        if (isurus_raft_net_encode_msg(&msg, frame, sizeof(frame), &flen) == ISURUS_RAFT_NET_OK) {
            if (p->tx_len + flen <= sizeof(p->tx_buf)) {
                memcpy(p->tx_buf + p->tx_len, frame, flen);
                p->tx_len += flen;
                net->frames_sent++;
                isurus_rnet_flush_peer_tx(net, msg.to_id, now_ms);
            }
        }
    }
}

static inline void isurus_rnet_process_rx(
    isurus_raft_net_t *net,
    uint8_t *rx_buf,
    size_t *rx_len,
    uint64_t now_ms,
    bool *out_error
) {
    while (*rx_len > 0u) {
        isurus_raft_msg_t msg;
        size_t consumed = 0u;
        int rc = isurus_raft_net_decode_msg(rx_buf, *rx_len, &msg, &consumed);
        if (rc == ISURUS_RAFT_NET_NEED_MORE) {
            break;
        }
        if (rc != ISURUS_RAFT_NET_OK) {
            *out_error = true;
            return;
        }
        if (consumed < *rx_len) {
            memmove(rx_buf, rx_buf + consumed, *rx_len - consumed);
        }
        *rx_len -= consumed;
        net->frames_recv++;

        /* Step state machine and reset election timer if Raft cleared elapsed */
        {
            uint32_t prev_elapsed = net->raft->election_elapsed;
            (void)isurus_raft_step(net->raft, &msg);
            if (net->raft->election_elapsed == 0u &&
                (prev_elapsed != 0u ||
                 msg.type == ISURUS_RAFT_MSG_APPEND_ENTRIES ||
                 (msg.type == ISURUS_RAFT_MSG_REQUEST_VOTE &&
                  net->raft->voted_for == msg.body.req_vote.candidate_id))) {
                isurus_rnet_reset_election_deadline(net, now_ms);
            }
        }
    }
}

static inline int isurus_raft_net_poll(isurus_raft_net_t *net, int timeout_ms) {
    struct pollfd pfds[1u + ISURUS_RAFT_MAX_NODES + ISURUS_RAFT_NET_MAX_INBOUND];
    int pmap_kind[1u + ISURUS_RAFT_MAX_NODES + ISURUS_RAFT_NET_MAX_INBOUND];
    size_t pmap_idx[1u + ISURUS_RAFT_MAX_NODES + ISURUS_RAFT_NET_MAX_INBOUND];
    nfds_t nfds = 0u;
    uint64_t now;
    size_t i;
    int prc;

    if (net == NULL || !net->active) return ISURUS_RAFT_NET_ERR_ARG;

    now = isurus_rnet_now_ms();

    /* 1. Drive election & heartbeat timers */
    if (net->raft->role == ISURUS_RAFT_LEADER) {
        if (now >= net->heartbeat_deadline_ms) {
            isurus_raft_broadcast_append(net->raft);
            net->heartbeat_deadline_ms = now + (uint64_t)net->heartbeat_interval_ms;
        }
    } else if (now >= net->election_deadline_ms) {
        (void)isurus_raft_start_election(net->raft);
        isurus_rnet_reset_election_deadline(net, now);
    }

    /* 2. Drain outbox & kick non-blocking connects */
    isurus_rnet_drain_outbox(net, now);

    /* 3. Build pollfd set */
    if (net->listen_fd >= 0) {
        pfds[nfds].fd = net->listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pmap_kind[nfds] = 0;
        pmap_idx[nfds] = 0u;
        nfds++;
    }
    for (i = 0u; i < net->cluster_size; i++) {
        if ((uint32_t)i == net->node_id) continue;
        if (net->peers[i].fd >= 0) {
            short ev = POLLIN;
            if (net->peers[i].connecting || net->peers[i].tx_len > 0u) {
                ev |= POLLOUT;
            }
            pfds[nfds].fd = net->peers[i].fd;
            pfds[nfds].events = ev;
            pfds[nfds].revents = 0;
            pmap_kind[nfds] = 1;
            pmap_idx[nfds] = i;
            nfds++;
        }
    }
    for (i = 0u; i < ISURUS_RAFT_NET_MAX_INBOUND; i++) {
        if (net->inbounds[i].fd >= 0) {
            pfds[nfds].fd = net->inbounds[i].fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            pmap_kind[nfds] = 2;
            pmap_idx[nfds] = i;
            nfds++;
        }
    }

    prc = poll(pfds, nfds, timeout_ms);
    if (prc < 0) {
        if (errno == EINTR) return ISURUS_RAFT_NET_OK;
        return ISURUS_RAFT_NET_ERR_IO;
    }

    now = isurus_rnet_now_ms();
    for (i = 0u; i < (size_t)nfds; i++) {
        short rev = pfds[i].revents;
        if (rev == 0) continue;

        if (pmap_kind[i] == 0) {
            /* Accept inbound peer connections */
            for (;;) {
                int cfd = accept(net->listen_fd, NULL, NULL);
                size_t slot;
                if (cfd < 0) break;
                if (isurus_rnet_set_nonblock(cfd) < 0) {
                    close(cfd);
                    continue;
                }
                isurus_rnet_set_nodelay(cfd);
                for (slot = 0u; slot < ISURUS_RAFT_NET_MAX_INBOUND; slot++) {
                    if (net->inbounds[slot].fd < 0) {
                        net->inbounds[slot].fd = cfd;
                        net->inbounds[slot].rx_len = 0u;
                        break;
                    }
                }
                if (slot >= ISURUS_RAFT_NET_MAX_INBOUND) {
                    close(cfd);
                }
            }
        } else if (pmap_kind[i] == 1) {
            isurus_raft_peer_t *p = &net->peers[pmap_idx[i]];
            if (rev & (POLLERR | POLLNVAL)) {
                isurus_rnet_close_peer(p, now);
                continue;
            }
            if (p->connecting && (rev & POLLOUT)) {
                int so_err = 0;
                socklen_t slen = (socklen_t)sizeof(so_err);
                if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
                    isurus_rnet_close_peer(p, now);
                    continue;
                }
                p->connecting = false;
            }
            if (rev & POLLOUT) {
                isurus_rnet_flush_peer_tx(net, (uint32_t)pmap_idx[i], now);
            }
            if (p->fd >= 0 && (rev & (POLLIN | POLLHUP))) {
                bool err = false;
                for (;;) {
                    size_t avail = sizeof(p->rx_buf) - p->rx_len;
                    ssize_t n;
                    if (avail == 0u) {
                        err = true;
                        break;
                    }
                    n = recv(p->fd, p->rx_buf + p->rx_len, avail, 0);
                    if (n > 0) {
                        p->rx_len += (size_t)n;
                        isurus_rnet_process_rx(net, p->rx_buf, &p->rx_len, now, &err);
                        if (err) break;
                    } else if (n == 0) {
                        err = true;
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else {
                        err = true;
                        break;
                    }
                }
                if (err) {
                    isurus_rnet_close_peer(p, now);
                }
            }
        } else if (pmap_kind[i] == 2) {
            isurus_raft_inbound_t *ib = &net->inbounds[pmap_idx[i]];
            if (rev & (POLLERR | POLLNVAL)) {
                isurus_rnet_close_inbound(ib);
                continue;
            }
            if (rev & (POLLIN | POLLHUP)) {
                bool err = false;
                for (;;) {
                    size_t avail = sizeof(ib->rx_buf) - ib->rx_len;
                    ssize_t n;
                    if (avail == 0u) {
                        err = true;
                        break;
                    }
                    n = recv(ib->fd, ib->rx_buf + ib->rx_len, avail, 0);
                    if (n > 0) {
                        ib->rx_len += (size_t)n;
                        isurus_rnet_process_rx(net, ib->rx_buf, &ib->rx_len, now, &err);
                        if (err) break;
                    } else if (n == 0) {
                        err = true;
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else {
                        err = true;
                        break;
                    }
                }
                if (err) {
                    isurus_rnet_close_inbound(ib);
                }
            }
        }
    }

    /* 4. Flush any responses generated by stepping inbound RPCs */
    isurus_rnet_drain_outbox(net, now);
    return ISURUS_RAFT_NET_OK;
}

/* --- Disk-Backed Consumer Group Offset Store (atomic rename) --- */
#ifndef ISURUS_MQ_MAX_GROUP_OFFSETS
#define ISURUS_MQ_MAX_GROUP_OFFSETS 256u
#endif

#define ISURUS_MQ_GROUP_NAME_MAX 64u
#define ISURUS_MQ_OFF_TOPIC_MAX  128u
#define ISURUS_MQ_OFF_PATH_MAX   512u
#define ISURUS_MQ_OFF_MAGIC      "ISURUS_OFFSETS_V1\n"

typedef struct {
    bool     active;
    char     group[ISURUS_MQ_GROUP_NAME_MAX];
    char     topic[ISURUS_MQ_OFF_TOPIC_MAX];
    uint32_t partition;
    int64_t  offset;
    uint64_t updated_ms;
} isurus_mq_group_offset_t;

typedef struct {
    bool                     initialized;
    char                     path[ISURUS_MQ_OFF_PATH_MAX];
    isurus_mq_group_offset_t entries[ISURUS_MQ_MAX_GROUP_OFFSETS];
    size_t                   count;
} isurus_mq_offset_store_t;

static inline bool isurus_mq_off_valid_token(const char *s, size_t max_len) {
    size_t i;
    if (s == NULL || s[0] == '\0') return false;
    for (i = 0u; s[i] != '\0'; i++) {
        if (i + 1u >= max_len) return false;
        if (s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == ' ') return false;
    }
    return true;
}

static inline void isurus_rnet_copy_cstr(char *dst, size_t cap, const char *src) {
    size_t n;
    if (dst == NULL || cap == 0u) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline int isurus_mq_offset_store_load(isurus_mq_offset_store_t *store) {
    FILE *fp;
    char line[512];

    if (store == NULL || !store->initialized) return ISURUS_RAFT_NET_ERR_ARG;

    memset(store->entries, 0, sizeof(store->entries));
    store->count = 0u;

    fp = fopen(store->path, "rb");
    if (fp == NULL) {
        return ISURUS_RAFT_NET_OK; /* Fresh store; file not yet created */
    }

    if (fgets(line, (int)sizeof(line), fp) == NULL || strcmp(line, ISURUS_MQ_OFF_MAGIC) != 0) {
        fclose(fp);
        return ISURUS_RAFT_NET_ERR_MALFORMED;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL && store->count < ISURUS_MQ_MAX_GROUP_OFFSETS) {
        char *t1, *t2, *t3, *t4;
        size_t len = strlen(line);
        isurus_mq_group_offset_t *e;

        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0u) continue;

        t1 = strchr(line, '\t'); if (t1 == NULL) continue; *t1++ = '\0';
        t2 = strchr(t1, '\t');   if (t2 == NULL) continue; *t2++ = '\0';
        t3 = strchr(t2, '\t');   if (t3 == NULL) continue; *t3++ = '\0';
        t4 = strchr(t3, '\t');   if (t4 == NULL) continue; *t4++ = '\0';

        if (!isurus_mq_off_valid_token(line, ISURUS_MQ_GROUP_NAME_MAX) ||
            !isurus_mq_off_valid_token(t1, ISURUS_MQ_OFF_TOPIC_MAX)) {
            continue;
        }

        e = &store->entries[store->count++];
        memset(e, 0, sizeof(*e));
        e->active = true;
        isurus_rnet_copy_cstr(e->group, sizeof(e->group), line);
        isurus_rnet_copy_cstr(e->topic, sizeof(e->topic), t1);
        e->partition = (uint32_t)strtoul(t2, NULL, 10);
        e->offset = (int64_t)strtoll(t3, NULL, 10);
        e->updated_ms = (uint64_t)strtoull(t4, NULL, 10);
    }

    fclose(fp);
    return ISURUS_RAFT_NET_OK;
}

static inline int isurus_mq_offset_store_save(const isurus_mq_offset_store_t *store) {
    char tmp_path[ISURUS_MQ_OFF_PATH_MAX + 32u];
    int n;
    FILE *fp;
    size_t i;

    if (store == NULL || !store->initialized) return ISURUS_RAFT_NET_ERR_ARG;

    n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lu",
                 store->path, (unsigned long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return ISURUS_RAFT_NET_ERR_BUF_SMALL;
    }

    fp = fopen(tmp_path, "wb");
    if (fp == NULL) {
        return ISURUS_RAFT_NET_ERR_IO;
    }
    if (fputs(ISURUS_MQ_OFF_MAGIC, fp) == EOF) {
        fclose(fp);
        (void)unlink(tmp_path);
        return ISURUS_RAFT_NET_ERR_IO;
    }
    for (i = 0u; i < ISURUS_MQ_MAX_GROUP_OFFSETS; i++) {
        const isurus_mq_group_offset_t *e = &store->entries[i];
        if (!e->active) continue;
        if (fprintf(fp, "%s\t%s\t%u\t%lld\t%llu\n",
                    e->group,
                    e->topic,
                    (unsigned)e->partition,
                    (long long)e->offset,
                    (unsigned long long)e->updated_ms) < 0) {
            fclose(fp);
            (void)unlink(tmp_path);
            return ISURUS_RAFT_NET_ERR_IO;
        }
    }
    if (fflush(fp) != 0) {
        fclose(fp);
        (void)unlink(tmp_path);
        return ISURUS_RAFT_NET_ERR_IO;
    }
    (void)fsync(fileno(fp));
    if (fclose(fp) != 0) {
        (void)unlink(tmp_path);
        return ISURUS_RAFT_NET_ERR_IO;
    }
    if (rename(tmp_path, store->path) != 0) {
        (void)unlink(tmp_path);
        return ISURUS_RAFT_NET_ERR_IO;
    }
    return ISURUS_RAFT_NET_OK;
}

static inline int isurus_mq_offset_store_init(
    isurus_mq_offset_store_t *store,
    const char *data_dir
) {
    int n;
    if (store == NULL || data_dir == NULL || data_dir[0] == '\0') {
        return ISURUS_RAFT_NET_ERR_ARG;
    }
    memset(store, 0, sizeof(*store));
    (void)mkdir(data_dir, 0755);

    n = snprintf(store->path, sizeof(store->path), "%s/consumer_offsets.db", data_dir);
    if (n <= 0 || (size_t)n >= sizeof(store->path)) {
        return ISURUS_RAFT_NET_ERR_BUF_SMALL;
    }
    store->initialized = true;
    return isurus_mq_offset_store_load(store);
}

static inline int isurus_mq_offset_commit(
    isurus_mq_offset_store_t *store,
    const char *group,
    const char *topic,
    uint32_t partition,
    int64_t offset,
    uint64_t now_ms
) {
    size_t i;
    size_t free_idx = ISURUS_MQ_MAX_GROUP_OFFSETS;

    if (store == NULL || !store->initialized) return ISURUS_RAFT_NET_ERR_ARG;
    if (!isurus_mq_off_valid_token(group, ISURUS_MQ_GROUP_NAME_MAX) ||
        !isurus_mq_off_valid_token(topic, ISURUS_MQ_OFF_TOPIC_MAX)) {
        return ISURUS_RAFT_NET_ERR_ARG;
    }

    for (i = 0u; i < ISURUS_MQ_MAX_GROUP_OFFSETS; i++) {
        isurus_mq_group_offset_t *e = &store->entries[i];
        if (e->active) {
            if (e->partition == partition &&
                strcmp(e->group, group) == 0 &&
                strcmp(e->topic, topic) == 0) {
                e->offset = offset;
                e->updated_ms = now_ms;
                return isurus_mq_offset_store_save(store);
            }
        } else if (free_idx == ISURUS_MQ_MAX_GROUP_OFFSETS) {
            free_idx = i;
        }
    }

    if (free_idx >= ISURUS_MQ_MAX_GROUP_OFFSETS) {
        return ISURUS_RAFT_NET_ERR_FULL;
    }
    {
        isurus_mq_group_offset_t *e = &store->entries[free_idx];
        memset(e, 0, sizeof(*e));
        e->active = true;
        isurus_rnet_copy_cstr(e->group, sizeof(e->group), group);
        isurus_rnet_copy_cstr(e->topic, sizeof(e->topic), topic);
        e->partition = partition;
        e->offset = offset;
        e->updated_ms = now_ms;
        store->count++;
    }
    return isurus_mq_offset_store_save(store);
}

static inline int isurus_mq_offset_fetch(
    const isurus_mq_offset_store_t *store,
    const char *group,
    const char *topic,
    uint32_t partition,
    int64_t *out_offset
) {
    size_t i;
    if (store == NULL || !store->initialized || group == NULL || topic == NULL || out_offset == NULL) {
        return ISURUS_RAFT_NET_ERR_ARG;
    }
    for (i = 0u; i < ISURUS_MQ_MAX_GROUP_OFFSETS; i++) {
        const isurus_mq_group_offset_t *e = &store->entries[i];
        if (e->active &&
            e->partition == partition &&
            strcmp(e->group, group) == 0 &&
            strcmp(e->topic, topic) == 0) {
            *out_offset = e->offset;
            return ISURUS_RAFT_NET_OK;
        }
    }
    return ISURUS_RAFT_NET_ERR_NOT_FOUND;
}

/*
 * Parse and execute text protocol commands:
 *   COMMIT <group> <topic> <partition> <offset>
 *   FETCH_OFFSET <group> <topic> <partition>
 */
static inline int isurus_mq_offset_handle_cmd(
    isurus_mq_offset_store_t *store,
    const char *line,
    uint64_t now_ms,
    char *out_resp,
    size_t resp_cap
) {
    char buf[384];
    size_t len;
    char *cmd, *group, *topic, *part_s, *off_s, *save = NULL;

    if (store == NULL || !store->initialized || line == NULL || out_resp == NULL || resp_cap == 0u) {
        return ISURUS_RAFT_NET_ERR_ARG;
    }
    len = strlen(line);
    if (len >= sizeof(buf)) len = sizeof(buf) - 1u;
    memcpy(buf, line, len);
    buf[len] = '\0';
    while (len > 0u && (buf[len - 1u] == '\n' || buf[len - 1u] == '\r')) {
        buf[--len] = '\0';
    }

    cmd = strtok_r(buf, " \t", &save);
    if (cmd == NULL) return ISURUS_RAFT_NET_ERR_MALFORMED;

    if (strcmp(cmd, "COMMIT") == 0) {
        int rc;
        group  = strtok_r(NULL, " \t", &save);
        topic  = strtok_r(NULL, " \t", &save);
        part_s = strtok_r(NULL, " \t", &save);
        off_s  = strtok_r(NULL, " \t", &save);
        if (group == NULL || topic == NULL || part_s == NULL || off_s == NULL) {
            (void)snprintf(out_resp, resp_cap, "-ERR 'usage: COMMIT <group> <topic> <partition> <offset>'\r\n");
            return ISURUS_RAFT_NET_ERR_MALFORMED;
        }
        rc = isurus_mq_offset_commit(store, group, topic,
                                     (uint32_t)strtoul(part_s, NULL, 10),
                                     (int64_t)strtoll(off_s, NULL, 10),
                                     now_ms);
        if (rc == ISURUS_RAFT_NET_OK) {
            (void)snprintf(out_resp, resp_cap, "+OK\r\n");
        } else {
            (void)snprintf(out_resp, resp_cap, "-ERR 'commit failed'\r\n");
        }
        return rc;
    } else if (strcmp(cmd, "FETCH_OFFSET") == 0) {
        int64_t off = 0;
        int rc;
        group  = strtok_r(NULL, " \t", &save);
        topic  = strtok_r(NULL, " \t", &save);
        part_s = strtok_r(NULL, " \t", &save);
        if (group == NULL || topic == NULL || part_s == NULL) {
            (void)snprintf(out_resp, resp_cap, "-ERR 'usage: FETCH_OFFSET <group> <topic> <partition>'\r\n");
            return ISURUS_RAFT_NET_ERR_MALFORMED;
        }
        rc = isurus_mq_offset_fetch(store, group, topic,
                                    (uint32_t)strtoul(part_s, NULL, 10), &off);
        if (rc == ISURUS_RAFT_NET_OK) {
            (void)snprintf(out_resp, resp_cap, "%lld\r\n", (long long)off);
        } else {
            (void)snprintf(out_resp, resp_cap, "-ERR NOT_FOUND\r\n");
        }
        return rc;
    }

    (void)snprintf(out_resp, resp_cap, "-ERR 'unknown offset command'\r\n");
    return ISURUS_RAFT_NET_ERR_MALFORMED;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_MQ_RAFT_NET_H */
