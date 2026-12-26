#ifndef ISURUS_RAFT_CORE_H
#define ISURUS_RAFT_CORE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Compile-time bounded capacities (caller may override before include) --- */
#ifndef ISURUS_RAFT_MAX_NODES
#define ISURUS_RAFT_MAX_NODES 16u
#endif

#ifndef ISURUS_RAFT_MAX_LOG
#define ISURUS_RAFT_MAX_LOG 256u
#endif

#ifndef ISURUS_RAFT_MAX_CMD_SIZE
#define ISURUS_RAFT_MAX_CMD_SIZE 128u
#endif

#ifndef ISURUS_RAFT_MAX_OUTBOX
#define ISURUS_RAFT_MAX_OUTBOX 128u
#endif

#ifndef ISURUS_RAFT_MAX_APPEND_ENTRIES
#define ISURUS_RAFT_MAX_APPEND_ENTRIES 16u
#endif

#define ISURUS_RAFT_NO_VOTE   ((uint32_t)0xFFFFFFFFu)
#define ISURUS_RAFT_NO_LEADER ((uint32_t)0xFFFFFFFFu)

/* --- Status codes --- */
typedef enum {
    ISURUS_RAFT_OK              = 0,
    ISURUS_RAFT_ERR_INVALID_ARG = -1,
    ISURUS_RAFT_ERR_NOT_LEADER  = -2,
    ISURUS_RAFT_ERR_LOG_FULL    = -3,
    ISURUS_RAFT_ERR_OUTBOX_FULL = -4,
    ISURUS_RAFT_ERR_CMD_TOO_BIG = -5,
    ISURUS_RAFT_ERR_NO_MSG      = -6,
    ISURUS_RAFT_ERR_STALE_TERM  = -7
} isurus_raft_status_t;

/* --- Server roles --- */
typedef enum {
    ISURUS_RAFT_FOLLOWER  = 0,
    ISURUS_RAFT_CANDIDATE = 1,
    ISURUS_RAFT_LEADER    = 2
} isurus_raft_role_t;

/* --- Replicated log entry (1-based index; index 0 is virtual sentinel term 0) --- */
typedef struct {
    uint64_t term;
    uint64_t index;
    uint32_t cmd_len;
    uint8_t  cmd_data[ISURUS_RAFT_MAX_CMD_SIZE];
} isurus_raft_entry_t;

/* --- RPC message types --- */
typedef enum {
    ISURUS_RAFT_MSG_REQUEST_VOTE        = 1,
    ISURUS_RAFT_MSG_REQUEST_VOTE_RESP   = 2,
    ISURUS_RAFT_MSG_APPEND_ENTRIES      = 3,
    ISURUS_RAFT_MSG_APPEND_ENTRIES_RESP = 4
} isurus_raft_msg_type_t;

typedef struct {
    uint64_t term;
    uint32_t candidate_id;
    uint64_t last_log_index;
    uint64_t last_log_term;
} isurus_raft_request_vote_t;

typedef struct {
    uint64_t term;
    bool     vote_granted;
} isurus_raft_request_vote_resp_t;

typedef struct {
    uint64_t            term;
    uint32_t            leader_id;
    uint64_t            prev_log_index;
    uint64_t            prev_log_term;
    uint64_t            leader_commit;
    uint32_t            entry_count;
    isurus_raft_entry_t entries[ISURUS_RAFT_MAX_APPEND_ENTRIES];
} isurus_raft_append_entries_t;

typedef struct {
    uint64_t term;
    bool     success;
    uint64_t match_index;    /* Highest index known replicated on follower */
    uint64_t conflict_index; /* Rollback hint on failure */
    uint64_t conflict_term;  /* Conflicting entry term (0 if follower log too short) */
} isurus_raft_append_entries_resp_t;

typedef struct {
    isurus_raft_msg_type_t type;
    uint32_t               from_id;
    uint32_t               to_id;
    union {
        isurus_raft_request_vote_t        req_vote;
        isurus_raft_request_vote_resp_t   req_vote_resp;
        isurus_raft_append_entries_t      append_entries;
        isurus_raft_append_entries_resp_t append_entries_resp;
    } body;
} isurus_raft_msg_t;

/* --- Initialization configuration --- */
typedef struct {
    uint32_t node_id;
    uint32_t cluster_size;
    uint32_t election_timeout_ticks;
    uint32_t heartbeat_interval_ticks;
} isurus_raft_config_t;

/* --- Core Sans-I/O Raft node state machine --- */
typedef struct {
    /* Static configuration */
    uint32_t node_id;
    uint32_t cluster_size;
    uint32_t election_timeout_ticks;
    uint32_t heartbeat_interval_ticks;

    /* Role & timers */
    isurus_raft_role_t role;
    uint32_t           leader_id;
    uint32_t           election_elapsed;
    uint32_t           heartbeat_elapsed;
    uint32_t           votes_granted;
    bool               votes_received[ISURUS_RAFT_MAX_NODES];

    /* Persistent state */
    uint64_t            current_term;
    uint32_t            voted_for;
    uint32_t            log_len;
    isurus_raft_entry_t log[ISURUS_RAFT_MAX_LOG];

    /* Volatile state on all servers */
    uint64_t commit_index;
    uint64_t last_applied;

    /* Volatile state on leaders */
    uint64_t next_index[ISURUS_RAFT_MAX_NODES];
    uint64_t match_index[ISURUS_RAFT_MAX_NODES];

    /* Outbound RPC queue (ring buffer drained by caller) */
    uint32_t          outbox_head;
    uint32_t          outbox_tail;
    uint32_t          outbox_count;
    uint32_t          outbox_dropped;
    isurus_raft_msg_t outbox[ISURUS_RAFT_MAX_OUTBOX];
} isurus_raft_node_t;

/* --- Small inline helpers --- */
static inline uint64_t isurus_raft_last_log_index(const isurus_raft_node_t* node) {
    if (!node) {
        return 0u;
    }
    return (uint64_t)node->log_len;
}

static inline uint64_t isurus_raft_last_log_term(const isurus_raft_node_t* node) {
    if (!node || node->log_len == 0u) {
        return 0u;
    }
    return node->log[node->log_len - 1u].term;
}

static inline uint64_t isurus_raft_term_at(const isurus_raft_node_t* node, uint64_t index) {
    if (!node || index == 0u || index > (uint64_t)node->log_len) {
        return 0u;
    }
    return node->log[index - 1u].term;
}

static inline bool isurus_raft_log_is_up_to_date(
    const isurus_raft_node_t* node,
    uint64_t                  cand_last_index,
    uint64_t                  cand_last_term
) {
    uint64_t my_last_term  = isurus_raft_last_log_term(node);
    uint64_t my_last_index = isurus_raft_last_log_index(node);
    if (cand_last_term != my_last_term) {
        return cand_last_term > my_last_term;
    }
    return cand_last_index >= my_last_index;
}

static inline isurus_raft_status_t isurus_raft_outbox_push(
    isurus_raft_node_t*      node,
    const isurus_raft_msg_t* msg
) {
    if (!node || !msg) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (node->outbox_count >= ISURUS_RAFT_MAX_OUTBOX) {
        node->outbox_dropped++;
        return ISURUS_RAFT_ERR_OUTBOX_FULL;
    }
    node->outbox[node->outbox_tail] = *msg;
    node->outbox_tail = (node->outbox_tail + 1u) % ISURUS_RAFT_MAX_OUTBOX;
    node->outbox_count++;
    return ISURUS_RAFT_OK;
}

static inline isurus_raft_status_t isurus_raft_outbox_pop(
    isurus_raft_node_t* node,
    isurus_raft_msg_t*  out_msg
) {
    if (!node || !out_msg) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (node->outbox_count == 0u) {
        return ISURUS_RAFT_ERR_NO_MSG;
    }
    *out_msg = node->outbox[node->outbox_head];
    node->outbox_head = (node->outbox_head + 1u) % ISURUS_RAFT_MAX_OUTBOX;
    node->outbox_count--;
    return ISURUS_RAFT_OK;
}

static inline void isurus_raft_step_down(isurus_raft_node_t* node, uint64_t new_term) {
    if (new_term > node->current_term) {
        node->current_term = new_term;
        node->voted_for    = ISURUS_RAFT_NO_VOTE;
    }
    node->role              = ISURUS_RAFT_FOLLOWER;
    node->leader_id         = ISURUS_RAFT_NO_LEADER;
    node->votes_granted     = 0u;
    node->heartbeat_elapsed = 0u;
    memset(node->votes_received, 0, sizeof(node->votes_received));
}

/* --- Initialization --- */
static inline isurus_raft_status_t isurus_raft_init(
    isurus_raft_node_t*         node,
    const isurus_raft_config_t* cfg
) {
    uint32_t i;
    if (!node || !cfg) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (cfg->cluster_size == 0u || cfg->cluster_size > ISURUS_RAFT_MAX_NODES) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (cfg->node_id >= cfg->cluster_size) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (cfg->election_timeout_ticks == 0u || cfg->heartbeat_interval_ticks == 0u) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    memset(node, 0, sizeof(*node));
    node->node_id                  = cfg->node_id;
    node->cluster_size             = cfg->cluster_size;
    node->election_timeout_ticks   = cfg->election_timeout_ticks;
    node->heartbeat_interval_ticks = cfg->heartbeat_interval_ticks;
    node->role                     = ISURUS_RAFT_FOLLOWER;
    node->leader_id                = ISURUS_RAFT_NO_LEADER;
    node->voted_for                = ISURUS_RAFT_NO_VOTE;

    for (i = 0u; i < cfg->cluster_size; i++) {
        node->next_index[i]  = 1u;
        node->match_index[i] = 0u;
    }
    return ISURUS_RAFT_OK;
}

/* --- Internal leader helpers --- */
static inline void isurus_raft_send_append_to(isurus_raft_node_t* node, uint32_t peer_id) {
    isurus_raft_msg_t msg;
    uint64_t next_idx;
    uint64_t prev_idx;
    uint32_t count = 0u;

    if (peer_id >= node->cluster_size || peer_id == node->node_id) {
        return;
    }

    next_idx = node->next_index[peer_id];
    if (next_idx < 1u) {
        next_idx = 1u;
        node->next_index[peer_id] = 1u;
    }
    prev_idx = next_idx - 1u;

    memset(&msg, 0, sizeof(msg));
    msg.type    = ISURUS_RAFT_MSG_APPEND_ENTRIES;
    msg.from_id = node->node_id;
    msg.to_id   = peer_id;

    msg.body.append_entries.term           = node->current_term;
    msg.body.append_entries.leader_id      = node->node_id;
    msg.body.append_entries.prev_log_index = prev_idx;
    msg.body.append_entries.prev_log_term  = isurus_raft_term_at(node, prev_idx);
    msg.body.append_entries.leader_commit  = node->commit_index;

    while (next_idx + count <= (uint64_t)node->log_len &&
           count < ISURUS_RAFT_MAX_APPEND_ENTRIES) {
        msg.body.append_entries.entries[count] = node->log[next_idx + count - 1u];
        count++;
    }
    msg.body.append_entries.entry_count = count;

    (void)isurus_raft_outbox_push(node, &msg);
}

static inline void isurus_raft_broadcast_append(isurus_raft_node_t* node) {
    uint32_t peer;
    for (peer = 0u; peer < node->cluster_size; peer++) {
        if (peer != node->node_id) {
            isurus_raft_send_append_to(node, peer);
        }
    }
}

static inline void isurus_raft_become_leader(isurus_raft_node_t* node) {
    uint32_t i;
    uint64_t last_idx = isurus_raft_last_log_index(node);

    node->role              = ISURUS_RAFT_LEADER;
    node->leader_id         = node->node_id;
    node->heartbeat_elapsed = 0u;
    node->election_elapsed  = 0u;

    for (i = 0u; i < node->cluster_size; i++) {
        node->next_index[i]  = last_idx + 1u;
        node->match_index[i] = (i == node->node_id) ? last_idx : 0u;
    }

    isurus_raft_broadcast_append(node);
}

/*
 * Raft Figure 2 safety invariant:
 * A leader may ONLY advance commit_index to an index N if:
 *   1. N > commit_index and N <= log_len
 *   2. log[N].term == current_term  (never directly commit entries from prior terms)
 *   3. A strict majority (> cluster_size / 2) have match_index[i] >= N.
 */
static inline void isurus_raft_leader_advance_commit(isurus_raft_node_t* node) {
    uint64_t n;
    uint32_t majority;

    if (node->role != ISURUS_RAFT_LEADER) {
        return;
    }
    majority = (node->cluster_size / 2u) + 1u;

    for (n = (uint64_t)node->log_len; n > node->commit_index; n--) {
        uint32_t replicated = 0u;
        uint32_t i;

        if (node->log[n - 1u].term != node->current_term) {
            /* Do not directly commit entries from previous terms. */
            continue;
        }
        for (i = 0u; i < node->cluster_size; i++) {
            if (i == node->node_id || node->match_index[i] >= n) {
                replicated++;
            }
        }
        if (replicated >= majority) {
            node->commit_index = n;
            break;
        }
    }
}

/* --- Election trigger --- */
static inline isurus_raft_status_t isurus_raft_start_election(isurus_raft_node_t* node) {
    uint32_t peer;
    uint32_t majority;

    if (!node) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    node->current_term++;
    node->role              = ISURUS_RAFT_CANDIDATE;
    node->voted_for         = node->node_id;
    node->leader_id         = ISURUS_RAFT_NO_LEADER;
    node->election_elapsed  = 0u;
    node->heartbeat_elapsed = 0u;
    node->votes_granted     = 1u;
    memset(node->votes_received, 0, sizeof(node->votes_received));
    node->votes_received[node->node_id] = true;

    majority = (node->cluster_size / 2u) + 1u;
    if (node->votes_granted >= majority) {
        isurus_raft_become_leader(node);
        return ISURUS_RAFT_OK;
    }

    for (peer = 0u; peer < node->cluster_size; peer++) {
        isurus_raft_msg_t msg;
        if (peer == node->node_id) {
            continue;
        }
        memset(&msg, 0, sizeof(msg));
        msg.type                         = ISURUS_RAFT_MSG_REQUEST_VOTE;
        msg.from_id                      = node->node_id;
        msg.to_id                        = peer;
        msg.body.req_vote.term           = node->current_term;
        msg.body.req_vote.candidate_id   = node->node_id;
        msg.body.req_vote.last_log_index = isurus_raft_last_log_index(node);
        msg.body.req_vote.last_log_term  = isurus_raft_last_log_term(node);
        (void)isurus_raft_outbox_push(node, &msg);
    }

    return ISURUS_RAFT_OK;
}

/* --- Logical clock tick --- */
static inline isurus_raft_status_t isurus_raft_tick(isurus_raft_node_t* node) {
    if (!node) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    if (node->role == ISURUS_RAFT_LEADER) {
        node->heartbeat_elapsed++;
        if (node->heartbeat_elapsed >= node->heartbeat_interval_ticks) {
            node->heartbeat_elapsed = 0u;
            isurus_raft_broadcast_append(node);
        }
    } else {
        node->election_elapsed++;
        if (node->election_elapsed >= node->election_timeout_ticks) {
            return isurus_raft_start_election(node);
        }
    }
    return ISURUS_RAFT_OK;
}

/* --- Client command proposal (leader only) --- */
static inline isurus_raft_status_t isurus_raft_propose(
    isurus_raft_node_t* node,
    const uint8_t*      cmd_data,
    uint32_t            cmd_len,
    uint64_t*           out_index
) {
    isurus_raft_entry_t* entry;
    uint64_t new_index;

    if (!node) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (cmd_len > 0u && !cmd_data) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (node->role != ISURUS_RAFT_LEADER) {
        return ISURUS_RAFT_ERR_NOT_LEADER;
    }
    if (cmd_len > ISURUS_RAFT_MAX_CMD_SIZE) {
        return ISURUS_RAFT_ERR_CMD_TOO_BIG;
    }
    if (node->log_len >= ISURUS_RAFT_MAX_LOG) {
        return ISURUS_RAFT_ERR_LOG_FULL;
    }

    new_index = (uint64_t)node->log_len + 1u;
    entry     = &node->log[node->log_len];
    entry->term    = node->current_term;
    entry->index   = new_index;
    entry->cmd_len = cmd_len;
    if (cmd_len > 0u) {
        memcpy(entry->cmd_data, cmd_data, cmd_len);
    } else {
        memset(entry->cmd_data, 0, sizeof(entry->cmd_data));
    }
    node->log_len++;

    node->match_index[node->node_id] = new_index;
    node->next_index[node->node_id]  = new_index + 1u;

    if (out_index) {
        *out_index = new_index;
    }

    isurus_raft_leader_advance_commit(node);
    isurus_raft_broadcast_append(node);
    return ISURUS_RAFT_OK;
}

/* --- Drain next committed, unapplied entry --- */
static inline bool isurus_raft_next_applied(
    isurus_raft_node_t*  node,
    isurus_raft_entry_t* out_entry
) {
    if (!node || !out_entry) {
        return false;
    }
    if (node->last_applied >= node->commit_index) {
        return false;
    }
    if (node->last_applied >= (uint64_t)node->log_len) {
        return false;
    }
    *out_entry = node->log[node->last_applied];
    node->last_applied++;
    return true;
}

/* --- RPC Handlers --- */
static inline isurus_raft_status_t isurus_raft_handle_request_vote(
    isurus_raft_node_t*                node,
    uint32_t                           from_id,
    const isurus_raft_request_vote_t*  req
) {
    isurus_raft_msg_t resp;
    bool can_vote;
    bool up_to_date;

    if (!node || !req || from_id >= node->cluster_size) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    memset(&resp, 0, sizeof(resp));
    resp.type    = ISURUS_RAFT_MSG_REQUEST_VOTE_RESP;
    resp.from_id = node->node_id;
    resp.to_id   = from_id;

    if (req->term < node->current_term) {
        resp.body.req_vote_resp.term         = node->current_term;
        resp.body.req_vote_resp.vote_granted = false;
        (void)isurus_raft_outbox_push(node, &resp);
        return ISURUS_RAFT_ERR_STALE_TERM;
    }

    if (req->term > node->current_term) {
        isurus_raft_step_down(node, req->term);
    }

    can_vote = (node->voted_for == ISURUS_RAFT_NO_VOTE ||
                node->voted_for == req->candidate_id);
    up_to_date = isurus_raft_log_is_up_to_date(
        node, req->last_log_index, req->last_log_term
    );

    resp.body.req_vote_resp.term = node->current_term;
    if (can_vote && up_to_date) {
        node->voted_for                      = req->candidate_id;
        node->election_elapsed               = 0u;
        resp.body.req_vote_resp.vote_granted = true;
    } else {
        resp.body.req_vote_resp.vote_granted = false;
    }

    return isurus_raft_outbox_push(node, &resp);
}

static inline isurus_raft_status_t isurus_raft_handle_request_vote_resp(
    isurus_raft_node_t*                    node,
    uint32_t                               from_id,
    const isurus_raft_request_vote_resp_t* resp
) {
    uint32_t majority;

    if (!node || !resp || from_id >= node->cluster_size) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    if (resp->term > node->current_term) {
        isurus_raft_step_down(node, resp->term);
        return ISURUS_RAFT_OK;
    }

    if (node->role != ISURUS_RAFT_CANDIDATE || resp->term < node->current_term) {
        return ISURUS_RAFT_OK;
    }

    if (resp->vote_granted && !node->votes_received[from_id]) {
        node->votes_received[from_id] = true;
        node->votes_granted++;
        majority = (node->cluster_size / 2u) + 1u;
        if (node->votes_granted >= majority) {
            isurus_raft_become_leader(node);
        }
    }

    return ISURUS_RAFT_OK;
}

static inline isurus_raft_status_t isurus_raft_handle_append_entries(
    isurus_raft_node_t*                 node,
    uint32_t                            from_id,
    const isurus_raft_append_entries_t* req
) {
    isurus_raft_msg_t resp;
    uint32_t i;
    uint64_t last_new_index;

    if (!node || !req || from_id >= node->cluster_size) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    if (req->entry_count > ISURUS_RAFT_MAX_APPEND_ENTRIES) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    memset(&resp, 0, sizeof(resp));
    resp.type    = ISURUS_RAFT_MSG_APPEND_ENTRIES_RESP;
    resp.from_id = node->node_id;
    resp.to_id   = from_id;

    /* 1. Reject stale term */
    if (req->term < node->current_term) {
        resp.body.append_entries_resp.term    = node->current_term;
        resp.body.append_entries_resp.success = false;
        (void)isurus_raft_outbox_push(node, &resp);
        return ISURUS_RAFT_ERR_STALE_TERM;
    }

    /* 2. Step down on higher term or if candidate discovers leader in same term */
    if (req->term > node->current_term) {
        isurus_raft_step_down(node, req->term);
    } else if (node->role == ISURUS_RAFT_CANDIDATE) {
        node->role = ISURUS_RAFT_FOLLOWER;
    }

    node->leader_id        = req->leader_id;
    node->election_elapsed = 0u;

    /* 3. Log consistency check at (prev_log_index, prev_log_term) */
    if (req->prev_log_index > 0u) {
        if (req->prev_log_index > (uint64_t)node->log_len) {
            resp.body.append_entries_resp.term           = node->current_term;
            resp.body.append_entries_resp.success        = false;
            resp.body.append_entries_resp.conflict_index = (uint64_t)node->log_len + 1u;
            resp.body.append_entries_resp.conflict_term  = 0u;
            return isurus_raft_outbox_push(node, &resp);
        }
        if (node->log[req->prev_log_index - 1u].term != req->prev_log_term) {
            uint64_t conf_term  = node->log[req->prev_log_index - 1u].term;
            uint64_t conf_index = req->prev_log_index;
            while (conf_index > 1u && node->log[conf_index - 2u].term == conf_term) {
                conf_index--;
            }
            resp.body.append_entries_resp.term           = node->current_term;
            resp.body.append_entries_resp.success        = false;
            resp.body.append_entries_resp.conflict_index = conf_index;
            resp.body.append_entries_resp.conflict_term  = conf_term;
            return isurus_raft_outbox_push(node, &resp);
        }
    }

    /* 4. Append new entries & truncate any conflicting suffix */
    for (i = 0u; i < req->entry_count; i++) {
        uint64_t idx = req->prev_log_index + 1u + (uint64_t)i;
        if (idx > ISURUS_RAFT_MAX_LOG) {
            resp.body.append_entries_resp.term    = node->current_term;
            resp.body.append_entries_resp.success = false;
            (void)isurus_raft_outbox_push(node, &resp);
            return ISURUS_RAFT_ERR_LOG_FULL;
        }
        if (idx <= (uint64_t)node->log_len) {
            if (node->log[idx - 1u].term != req->entries[i].term) {
                /* Conflict: delete existing entry and all that follow it */
                node->log_len          = (uint32_t)(idx - 1u);
                node->log[idx - 1u]    = req->entries[i];
                node->log[idx - 1u].index = idx;
                node->log_len          = (uint32_t)idx;
            }
            /* Else entry already matches: do not overwrite or truncate suffix */
        } else {
            node->log[idx - 1u]       = req->entries[i];
            node->log[idx - 1u].index = idx;
            node->log_len             = (uint32_t)idx;
        }
    }

    /* 5. Advance commit_index up to min(leader_commit, last_new_index) */
    last_new_index = req->prev_log_index + (uint64_t)req->entry_count;
    if (last_new_index > (uint64_t)node->log_len) {
        last_new_index = (uint64_t)node->log_len;
    }
    if (req->leader_commit > node->commit_index) {
        uint64_t new_commit = req->leader_commit < last_new_index
                                  ? req->leader_commit
                                  : last_new_index;
        if (new_commit > node->commit_index) {
            node->commit_index = new_commit;
        }
    }

    resp.body.append_entries_resp.term        = node->current_term;
    resp.body.append_entries_resp.success     = true;
    resp.body.append_entries_resp.match_index = last_new_index;
    return isurus_raft_outbox_push(node, &resp);
}

static inline isurus_raft_status_t isurus_raft_handle_append_entries_resp(
    isurus_raft_node_t*                      node,
    uint32_t                                 from_id,
    const isurus_raft_append_entries_resp_t* resp
) {
    if (!node || !resp || from_id >= node->cluster_size) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }

    if (resp->term > node->current_term) {
        isurus_raft_step_down(node, resp->term);
        return ISURUS_RAFT_OK;
    }

    if (node->role != ISURUS_RAFT_LEADER || resp->term < node->current_term) {
        return ISURUS_RAFT_OK;
    }

    if (resp->success) {
        if (resp->match_index > node->match_index[from_id]) {
            node->match_index[from_id] = resp->match_index;
        }
        if (resp->match_index + 1u > node->next_index[from_id]) {
            node->next_index[from_id] = resp->match_index + 1u;
        }
        isurus_raft_leader_advance_commit(node);
    } else {
        uint64_t old_next = node->next_index[from_id];
        uint64_t new_next = old_next;

        if (resp->conflict_term == 0u && resp->conflict_index > 0u) {
            new_next = resp->conflict_index;
        } else if (resp->conflict_term > 0u) {
            uint64_t idx = (uint64_t)node->log_len;
            bool found   = false;
            while (idx > 0u) {
                if (node->log[idx - 1u].term == resp->conflict_term) {
                    new_next = idx + 1u;
                    found    = true;
                    break;
                }
                idx--;
            }
            if (!found && resp->conflict_index > 0u) {
                new_next = resp->conflict_index;
            }
        }

        if (new_next >= old_next && old_next > 1u) {
            new_next = old_next - 1u;
        }
        if (new_next < 1u) {
            new_next = 1u;
        }
        node->next_index[from_id] = new_next;
        isurus_raft_send_append_to(node, from_id);
    }

    return ISURUS_RAFT_OK;
}

/* --- Unified inbound RPC dispatcher --- */
static inline isurus_raft_status_t isurus_raft_step(
    isurus_raft_node_t*      node,
    const isurus_raft_msg_t* msg
) {
    if (!node || !msg) {
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
    switch (msg->type) {
    case ISURUS_RAFT_MSG_REQUEST_VOTE:
        return isurus_raft_handle_request_vote(node, msg->from_id, &msg->body.req_vote);
    case ISURUS_RAFT_MSG_REQUEST_VOTE_RESP:
        return isurus_raft_handle_request_vote_resp(node, msg->from_id, &msg->body.req_vote_resp);
    case ISURUS_RAFT_MSG_APPEND_ENTRIES:
        return isurus_raft_handle_append_entries(node, msg->from_id, &msg->body.append_entries);
    case ISURUS_RAFT_MSG_APPEND_ENTRIES_RESP:
        return isurus_raft_handle_append_entries_resp(node, msg->from_id, &msg->body.append_entries_resp);
    default:
        return ISURUS_RAFT_ERR_INVALID_ARG;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_RAFT_CORE_H */
