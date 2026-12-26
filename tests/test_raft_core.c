#include "isurus_rt.h"
#include "isurus_raft_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define RAFT_CHECK(cond, msg)                                                 \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

/* --- Deterministic in-memory cluster simulator --- */
typedef struct {
    uint32_t           n;
    isurus_raft_node_t nodes[ISURUS_RAFT_MAX_NODES];
    bool               crashed[ISURUS_RAFT_MAX_NODES];
    bool               reachable[ISURUS_RAFT_MAX_NODES][ISURUS_RAFT_MAX_NODES];
} sim_cluster_t;

static void sim_init(sim_cluster_t* c, uint32_t n) {
    uint32_t i, j;
    memset(c, 0, sizeof(*c));
    c->n = n;
    for (i = 0u; i < n; i++) {
        isurus_raft_config_t cfg;
        cfg.node_id                  = i;
        cfg.cluster_size             = n;
        /* Staggered deterministic election timeouts to avoid perpetual split votes */
        cfg.election_timeout_ticks   = 5u + i * 3u;
        cfg.heartbeat_interval_ticks = 2u;
        RAFT_CHECK(isurus_raft_init(&c->nodes[i], &cfg) == ISURUS_RAFT_OK,
                   "isurus_raft_init should succeed");
        c->crashed[i] = false;
        for (j = 0u; j < n; j++) {
            c->reachable[i][j] = true;
        }
    }
}

static uint32_t sim_deliver_all(sim_cluster_t* c) {
    uint32_t delivered = 0u;
    uint32_t rounds    = 0u;
    bool progress      = true;

    while (progress && rounds < 200u) {
        uint32_t i;
        progress = false;
        rounds++;
        for (i = 0u; i < c->n; i++) {
            isurus_raft_msg_t msg;
            if (c->crashed[i]) {
                /* Drain crashed node's outbox without delivering */
                while (isurus_raft_outbox_pop(&c->nodes[i], &msg) == ISURUS_RAFT_OK) {
                }
                continue;
            }
            while (isurus_raft_outbox_pop(&c->nodes[i], &msg) == ISURUS_RAFT_OK) {
                progress = true;
                if (msg.to_id < c->n && !c->crashed[msg.to_id] &&
                    c->reachable[msg.from_id][msg.to_id]) {
                    isurus_raft_status_t st = isurus_raft_step(&c->nodes[msg.to_id], &msg);
                    RAFT_CHECK(st == ISURUS_RAFT_OK || st == ISURUS_RAFT_ERR_STALE_TERM,
                               "unexpected error in isurus_raft_step");
                    delivered++;
                }
            }
        }
    }
    return delivered;
}

static void sim_tick_all(sim_cluster_t* c, uint32_t ticks) {
    uint32_t t, i;
    for (t = 0u; t < ticks; t++) {
        for (i = 0u; i < c->n; i++) {
            if (!c->crashed[i]) {
                RAFT_CHECK(isurus_raft_tick(&c->nodes[i]) == ISURUS_RAFT_OK,
                           "isurus_raft_tick should succeed");
            }
        }
        (void)sim_deliver_all(c);
    }
}

static int sim_find_leader(const sim_cluster_t* c, uint32_t* out_id) {
    uint32_t i;
    int count = 0;
    for (i = 0u; i < c->n; i++) {
        if (!c->crashed[i] && c->nodes[i].role == ISURUS_RAFT_LEADER) {
            if (out_id) {
                *out_id = i;
            }
            count++;
        }
    }
    return count;
}

static int sim_find_leader_in_subset(
    const sim_cluster_t* c,
    const bool*          in_subset,
    uint32_t*            out_id
) {
    uint32_t i;
    int count = 0;
    for (i = 0u; i < c->n; i++) {
        if (!c->crashed[i] && in_subset[i] && c->nodes[i].role == ISURUS_RAFT_LEADER) {
            if (out_id) {
                *out_id = i;
            }
            count++;
        }
    }
    return count;
}

static void sim_check_log_match(const sim_cluster_t* c, uint32_t a, uint32_t b, uint64_t up_to) {
    uint64_t idx;
    RAFT_CHECK(c->nodes[a].log_len >= up_to, "node a log too short");
    RAFT_CHECK(c->nodes[b].log_len >= up_to, "node b log too short");
    for (idx = 1u; idx <= up_to; idx++) {
        const isurus_raft_entry_t* ea = &c->nodes[a].log[idx - 1u];
        const isurus_raft_entry_t* eb = &c->nodes[b].log[idx - 1u];
        RAFT_CHECK(ea->term == eb->term, "entry term mismatch");
        RAFT_CHECK(ea->index == idx && eb->index == idx, "entry index mismatch");
        RAFT_CHECK(ea->cmd_len == eb->cmd_len, "entry cmd_len mismatch");
        if (ea->cmd_len > 0u) {
            RAFT_CHECK(memcmp(ea->cmd_data, eb->cmd_data, ea->cmd_len) == 0,
                       "entry cmd_data mismatch");
        }
    }
}

/* --- Test 1: 3-node initial election, replication, apply, and leader crash --- */
static void test_three_node_lifecycle(void) {
    sim_cluster_t c;
    uint32_t leader = 0u;
    uint32_t new_leader = 0u;
    uint32_t i;
    uint64_t idx1 = 0u, idx2 = 0u, idx3 = 0u, idx4 = 0u;
    uint64_t term1;
    const char* cmds[] = {"SET a=1", "SET b=2", "SET c=3"};

    sim_init(&c, 3u);
    sim_tick_all(&c, 10u);

    RAFT_CHECK(sim_find_leader(&c, &leader) == 1, "3-node must elect exactly 1 leader");
    term1 = c.nodes[leader].current_term;
    RAFT_CHECK(term1 >= 1u, "leader term must be >= 1");

    /* Non-leader must reject propose */
    for (i = 0u; i < 3u; i++) {
        if (i != leader) {
            RAFT_CHECK(isurus_raft_propose(&c.nodes[i], (const uint8_t*)"x", 1u, NULL) ==
                           ISURUS_RAFT_ERR_NOT_LEADER,
                       "follower must reject propose");
        }
    }

    /* Propose 3 commands and replicate */
    RAFT_CHECK(isurus_raft_propose(&c.nodes[leader], (const uint8_t*)cmds[0],
                                   (uint32_t)strlen(cmds[0]), &idx1) == ISURUS_RAFT_OK,
               "propose 1");
    RAFT_CHECK(isurus_raft_propose(&c.nodes[leader], (const uint8_t*)cmds[1],
                                   (uint32_t)strlen(cmds[1]), &idx2) == ISURUS_RAFT_OK,
               "propose 2");
    RAFT_CHECK(isurus_raft_propose(&c.nodes[leader], (const uint8_t*)cmds[2],
                                   (uint32_t)strlen(cmds[2]), &idx3) == ISURUS_RAFT_OK,
               "propose 3");
    RAFT_CHECK(idx1 == 1u && idx2 == 2u && idx3 == 3u, "indices must be 1,2,3");

    (void)sim_deliver_all(&c);
    /* One extra heartbeat round so followers receive updated leader_commit */
    sim_tick_all(&c, 3u);

    for (i = 0u; i < 3u; i++) {
        isurus_raft_entry_t applied;
        uint32_t k;
        RAFT_CHECK(c.nodes[i].commit_index == 3u, "all 3 nodes must commit index 3");
        sim_check_log_match(&c, leader, i, 3u);
        for (k = 0u; k < 3u; k++) {
            RAFT_CHECK(isurus_raft_next_applied(&c.nodes[i], &applied),
                       "must drain applied entry");
            RAFT_CHECK(applied.index == (uint64_t)(k + 1u), "applied order");
            RAFT_CHECK(applied.cmd_len == strlen(cmds[k]) &&
                           memcmp(applied.cmd_data, cmds[k], applied.cmd_len) == 0,
                       "applied payload mismatch");
        }
        RAFT_CHECK(!isurus_raft_next_applied(&c.nodes[i], &applied),
                   "no more entries to apply");
    }

    /* Crash the leader and verify re-election */
    c.crashed[leader] = true;
    sim_tick_all(&c, 20u);

    RAFT_CHECK(sim_find_leader(&c, &new_leader) == 1,
               "surviving 2 nodes must elect a new leader");
    RAFT_CHECK(new_leader != leader, "new leader must differ from crashed leader");
    RAFT_CHECK(c.nodes[new_leader].current_term > term1,
               "new leader term must exceed old term");

    RAFT_CHECK(isurus_raft_propose(&c.nodes[new_leader], (const uint8_t*)"SET d=4", 7u, &idx4) ==
                   ISURUS_RAFT_OK,
               "propose on new leader");
    RAFT_CHECK(idx4 == 4u, "new entry index must be 4");
    (void)sim_deliver_all(&c);
    sim_tick_all(&c, 3u);

    for (i = 0u; i < 3u; i++) {
        if (!c.crashed[i]) {
            RAFT_CHECK(c.nodes[i].commit_index == 4u,
                       "surviving nodes must commit index 4");
            sim_check_log_match(&c, new_leader, i, 4u);
        }
    }

    printf("PASS test_three_node_lifecycle (term %lu -> %lu, leader %u -> %u)\n",
           (unsigned long)term1, (unsigned long)c.nodes[new_leader].current_term,
           leader, new_leader);
}

/* --- Test 2: 5-node network partition, split-brain safety, and heal --- */
static void test_five_node_partition_and_heal(void) {
    sim_cluster_t c;
    uint32_t old_leader = 0u;
    uint32_t new_leader = 0u;
    uint32_t min_partner = 0u;
    uint32_t i, j;
    bool minority[ISURUS_RAFT_MAX_NODES];
    bool majority[ISURUS_RAFT_MAX_NODES];
    uint64_t stale_idx = 0u, maj_idx = 0u;
    uint64_t old_term, new_term;

    sim_init(&c, 5u);
    sim_tick_all(&c, 12u);

    RAFT_CHECK(sim_find_leader(&c, &old_leader) == 1, "5-node must elect 1 leader");
    old_term = c.nodes[old_leader].current_term;

    /* Commit baseline entry 1 across all 5 nodes */
    RAFT_CHECK(isurus_raft_propose(&c.nodes[old_leader], (const uint8_t*)"BASE=1", 6u, NULL) ==
                   ISURUS_RAFT_OK,
               "propose BASE=1");
    (void)sim_deliver_all(&c);
    sim_tick_all(&c, 3u);
    for (i = 0u; i < 5u; i++) {
        RAFT_CHECK(c.nodes[i].commit_index == 1u, "all 5 nodes must commit index 1");
    }

    /* Partition into minority (2 nodes: old_leader + 1 follower) vs majority (3 nodes) */
    min_partner = (old_leader + 1u) % 5u;
    memset(minority, 0, sizeof(minority));
    memset(majority, 0, sizeof(majority));
    for (i = 0u; i < 5u; i++) {
        if (i == old_leader || i == min_partner) {
            minority[i] = true;
        } else {
            majority[i] = true;
        }
    }
    for (i = 0u; i < 5u; i++) {
        for (j = 0u; j < 5u; j++) {
            c.reachable[i][j] = (minority[i] && minority[j]) || (majority[i] && majority[j]);
        }
    }

    /* Propose on isolated minority leader: MUST NOT commit (only 2/5 nodes) */
    RAFT_CHECK(isurus_raft_propose(&c.nodes[old_leader], (const uint8_t*)"STALE=99", 8u, &stale_idx) ==
                   ISURUS_RAFT_OK,
               "minority leader accepts local append");
    RAFT_CHECK(stale_idx == 2u, "stale entry at index 2");
    (void)sim_deliver_all(&c);
    RAFT_CHECK(c.nodes[old_leader].log_len == 2u, "stale leader has uncommitted entry");
    RAFT_CHECK(c.nodes[old_leader].commit_index == 1u,
               "minority leader MUST NOT commit with only 2/5 votes");
    RAFT_CHECK(c.nodes[min_partner].log_len == 2u, "minority partner received stale entry");
    RAFT_CHECK(c.nodes[min_partner].commit_index == 1u,
               "minority partner MUST NOT commit");

    /* Tick cluster so majority elects a new leader in higher term */
    sim_tick_all(&c, 25u);
    RAFT_CHECK(sim_find_leader_in_subset(&c, majority, &new_leader) == 1,
               "majority (3/5) must elect exactly 1 leader");
    new_term = c.nodes[new_leader].current_term;
    RAFT_CHECK(new_term > old_term, "majority leader term must be higher than stale leader");

    /* Commit a conflicting entry on the majority at index 2 */
    RAFT_CHECK(isurus_raft_propose(&c.nodes[new_leader], (const uint8_t*)"GOOD=42", 7u, &maj_idx) ==
                   ISURUS_RAFT_OK,
               "majority leader propose GOOD=42");
    RAFT_CHECK(maj_idx == 2u, "majority entry at index 2");
    (void)sim_deliver_all(&c);
    sim_tick_all(&c, 3u);

    for (i = 0u; i < 5u; i++) {
        if (majority[i]) {
            RAFT_CHECK(c.nodes[i].commit_index == 2u, "majority must commit index 2");
            RAFT_CHECK(c.nodes[i].log[1].term == new_term, "majority index 2 has new term");
            RAFT_CHECK(memcmp(c.nodes[i].log[1].cmd_data, "GOOD=42", 7u) == 0,
                       "majority index 2 has GOOD=42");
        }
    }

    /* Old leader still stuck with uncommitted STALE=99 before heal */
    RAFT_CHECK(c.nodes[old_leader].role == ISURUS_RAFT_LEADER,
               "old leader still thinks it is leader before heal");
    RAFT_CHECK(c.nodes[old_leader].commit_index == 1u,
               "old leader commit_index still 1 before heal");

    /* Heal the network partition */
    for (i = 0u; i < 5u; i++) {
        for (j = 0u; j < 5u; j++) {
            c.reachable[i][j] = true;
        }
    }
    sim_tick_all(&c, 5u);

    /* Verify stale leader stepped down, truncated STALE=99, and converged on GOOD=42 */
    RAFT_CHECK(c.nodes[old_leader].role == ISURUS_RAFT_FOLLOWER,
               "stale leader must step down to FOLLOWER on heal");
    RAFT_CHECK(c.nodes[old_leader].current_term == new_term,
               "stale leader must adopt higher term");
    RAFT_CHECK(sim_find_leader(&c, NULL) == 1,
               "cluster must have exactly 1 leader after heal");

    for (i = 0u; i < 5u; i++) {
        RAFT_CHECK(c.nodes[i].commit_index == 2u, "all 5 nodes must commit index 2 after heal");
        RAFT_CHECK(c.nodes[i].log_len == 2u, "all 5 nodes must have log_len == 2");
        sim_check_log_match(&c, new_leader, i, 2u);
        RAFT_CHECK(memcmp(c.nodes[i].log[1].cmd_data, "GOOD=42", 7u) == 0,
                   "conflicting uncommitted entry must be overwritten with GOOD=42");
    }

    printf("PASS test_five_node_partition_and_heal (old_leader %u t%lu -> new_leader %u t%lu)\n",
           old_leader, (unsigned long)old_term, new_leader, (unsigned long)new_term);
}

/* --- Test 3: Direct unit tests for Raft safety invariants --- */
static void test_safety_invariants(void) {
    isurus_raft_node_t node;
    isurus_raft_config_t cfg;
    isurus_raft_msg_t msg, resp;
    isurus_raft_entry_t e;

    /* 3a. Single vote per term & up-to-date log check */
    cfg.node_id                  = 0u;
    cfg.cluster_size             = 3u;
    cfg.election_timeout_ticks   = 10u;
    cfg.heartbeat_interval_ticks = 2u;
    RAFT_CHECK(isurus_raft_init(&node, &cfg) == ISURUS_RAFT_OK, "init unit node");

    /* Seed node log with entry (index=1, term=3) */
    node.current_term = 3u;
    node.log[0].term  = 3u;
    node.log[0].index = 1u;
    node.log[0].cmd_len = 1u;
    node.log[0].cmd_data[0] = 'A';
    node.log_len = 1u;

    /* Reject candidate with stale term (2 < 3) */
    memset(&msg, 0, sizeof(msg));
    msg.type                         = ISURUS_RAFT_MSG_REQUEST_VOTE;
    msg.from_id                      = 1u;
    msg.to_id                        = 0u;
    msg.body.req_vote.term           = 2u;
    msg.body.req_vote.candidate_id   = 1u;
    msg.body.req_vote.last_log_index = 10u;
    msg.body.req_vote.last_log_term  = 2u;
    RAFT_CHECK(isurus_raft_step(&node, &msg) == ISURUS_RAFT_ERR_STALE_TERM,
               "RequestVote must reject stale term");
    RAFT_CHECK(isurus_raft_outbox_pop(&node, &resp) == ISURUS_RAFT_OK, "pop vote resp 1");
    RAFT_CHECK(!resp.body.req_vote_resp.vote_granted, "stale term must deny vote");
    RAFT_CHECK(resp.body.req_vote_resp.term == 3u, "resp must carry current term");

    /* Reject candidate with higher term (4) but LESS up-to-date log (last_term=2 < 3, even longer) */
    msg.body.req_vote.term           = 4u;
    msg.body.req_vote.candidate_id   = 1u;
    msg.body.req_vote.last_log_index = 99u;
    msg.body.req_vote.last_log_term  = 2u;
    RAFT_CHECK(isurus_raft_step(&node, &msg) == ISURUS_RAFT_OK, "step higher term RV");
    RAFT_CHECK(isurus_raft_outbox_pop(&node, &resp) == ISURUS_RAFT_OK, "pop vote resp 2");
    RAFT_CHECK(!resp.body.req_vote_resp.vote_granted,
               "must deny vote when candidate last_log_term < local last_log_term");
    RAFT_CHECK(node.current_term == 4u, "must still update current_term to 4");
    RAFT_CHECK(node.voted_for == ISURUS_RAFT_NO_VOTE, "must not record vote on denial");

    /* Grant vote to candidate 2 with equal last_log_term=3 and equal last_log_index=1 */
    msg.from_id                      = 2u;
    msg.body.req_vote.term           = 4u;
    msg.body.req_vote.candidate_id   = 2u;
    msg.body.req_vote.last_log_index = 1u;
    msg.body.req_vote.last_log_term  = 3u;
    RAFT_CHECK(isurus_raft_step(&node, &msg) == ISURUS_RAFT_OK, "step valid RV");
    RAFT_CHECK(isurus_raft_outbox_pop(&node, &resp) == ISURUS_RAFT_OK, "pop vote resp 3");
    RAFT_CHECK(resp.body.req_vote_resp.vote_granted, "must grant vote to up-to-date candidate");
    RAFT_CHECK(node.voted_for == 2u, "voted_for must be 2");

    /* Deny vote to candidate 1 in same term 4 (single vote per term) */
    msg.from_id                      = 1u;
    msg.body.req_vote.term           = 4u;
    msg.body.req_vote.candidate_id   = 1u;
    msg.body.req_vote.last_log_index = 5u;
    msg.body.req_vote.last_log_term  = 4u;
    RAFT_CHECK(isurus_raft_step(&node, &msg) == ISURUS_RAFT_OK, "step second RV same term");
    RAFT_CHECK(isurus_raft_outbox_pop(&node, &resp) == ISURUS_RAFT_OK, "pop vote resp 4");
    RAFT_CHECK(!resp.body.req_vote_resp.vote_granted, "must enforce single vote per term");

    /* 3b. Figure 2 rule: leader MUST NOT directly commit entry from prior term */
    RAFT_CHECK(isurus_raft_init(&node, &cfg) == ISURUS_RAFT_OK, "re-init for Fig 2 test");
    node.current_term   = 5u;
    node.role           = ISURUS_RAFT_LEADER;
    node.leader_id      = 0u;
    /* Prior-term entry at index 1 (term 4) */
    node.log[0].term    = 4u;
    node.log[0].index   = 1u;
    node.log[0].cmd_len = 1u;
    node.log[0].cmd_data[0] = 'P';
    node.log_len        = 1u;
    node.match_index[0] = 1u;
    node.match_index[1] = 1u;
    node.next_index[1]  = 2u;
    node.next_index[2]  = 2u;

    /* Simulate AE success from peer 1 confirming index 1 (replicated on 2/3 majority) */
    memset(&msg, 0, sizeof(msg));
    msg.type                                 = ISURUS_RAFT_MSG_APPEND_ENTRIES_RESP;
    msg.from_id                              = 1u;
    msg.to_id                                = 0u;
    msg.body.append_entries_resp.term        = 5u;
    msg.body.append_entries_resp.success     = true;
    msg.body.append_entries_resp.match_index = 1u;
    RAFT_CHECK(isurus_raft_step(&node, &msg) == ISURUS_RAFT_OK, "step AE resp for prior term");
    RAFT_CHECK(node.commit_index == 0u,
               "leader MUST NOT commit prior-term entry directly even on strict majority");

    /* Now propose a current-term (term 5) entry at index 2 and replicate to peer 1 */
    RAFT_CHECK(isurus_raft_propose(&node, (const uint8_t*)"C", 1u, NULL) == ISURUS_RAFT_OK,
               "propose current term entry");
    msg.body.append_entries_resp.match_index = 2u;
    RAFT_CHECK(isurus_raft_step(&node, &msg) == ISURUS_RAFT_OK, "step AE resp for current term");
    RAFT_CHECK(node.commit_index == 2u,
               "current-term entry on majority commits index 2 and indirectly index 1");

    /* 3c. Single-node cluster immediate election and commit */
    cfg.cluster_size = 1u;
    RAFT_CHECK(isurus_raft_init(&node, &cfg) == ISURUS_RAFT_OK, "init 1-node");
    RAFT_CHECK(isurus_raft_start_election(&node) == ISURUS_RAFT_OK, "start 1-node election");
    RAFT_CHECK(node.role == ISURUS_RAFT_LEADER, "1-node becomes leader immediately");
    RAFT_CHECK(isurus_raft_propose(&node, (const uint8_t*)"solo", 4u, NULL) == ISURUS_RAFT_OK,
               "1-node propose");
    RAFT_CHECK(node.commit_index == 1u, "1-node commits immediately");
    RAFT_CHECK(isurus_raft_next_applied(&node, &e) && e.index == 1u, "1-node applies");

    /* 3d. Co-inclusion smoke check with isurus_rt.h */
    isurus_print("co-include isurus_rt.h ok");

    printf("PASS test_safety_invariants\n");
}

int main(void) {
    test_three_node_lifecycle();
    test_five_node_partition_and_heal();
    test_safety_invariants();
    printf("ALL RAFT CORE TESTS PASSED (%d checks)\n", g_checks);
    return 0;
}
