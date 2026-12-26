/* Native Consistent Hashing Ring for Isurus (strict ISO C99).
 *
 * Algorithms:
 *   - Jump Consistent Hash (Lamping & Veach, 2014): O(ln N) time, O(1) memory,
 *     minimal key movement on bucket growth N -> N+1.
 *   - Weighted Ketama Virtual-Node Ring (isurus_chash_ring_t):
 *       add / remove weighted physical nodes, binary-search lookup (O(log V)),
 *       and get_replicas(key, k) returning up to k distinct physical nodes.
 *   - Rendezvous (HRW - Highest Random Weight) Hashing:
 *       isurus_chash_hrw_pick and isurus_chash_hrw_top_k over arbitrary
 *       node-name sets with permutation-independent tie-breaking.
 *
 * Constraints:
 *   - Header-only, ALL functions static inline
 *   - Zero external dependencies, NO -lm required
 *   - Strict ISO C99 (-std=c99 -Wall -Wextra -Werror)
 *   - Co-includable with isurus_rt.h
 */

#ifndef ISURUS_CONSISTENT_HASH_H
#define ISURUS_CONSISTENT_HASH_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Status codes ---- */

#define ISURUS_CHASH_OK            0
#define ISURUS_CHASH_ERR_ARG      (-1)
#define ISURUS_CHASH_ERR_NOMEM    (-2)
#define ISURUS_CHASH_ERR_EMPTY    (-3)
#define ISURUS_CHASH_ERR_EXISTS   (-4)
#define ISURUS_CHASH_ERR_NOT_FOUND (-5)

#ifndef ISURUS_CHASH_DEFAULT_VNODES
#define ISURUS_CHASH_DEFAULT_VNODES 160U
#endif

/* ---- Deterministic 64-bit hashing helpers ---- */

static inline uint64_t isurus_chash_splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline uint64_t isurus_chash_fnv1a_update_(uint64_t h, const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static inline uint64_t isurus_chash_hash64(const void* data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (data && len > 0) {
        h = isurus_chash_fnv1a_update_(h, data, len);
    }
    return isurus_chash_splitmix64(h);
}

static inline uint64_t isurus_chash_hash_str(const char* s) {
    if (!s) {
        return isurus_chash_splitmix64(0xcbf29ce484222325ULL);
    }
    return isurus_chash_hash64(s, strlen(s));
}

/* ---- 1. Jump Consistent Hash (Lamping & Veach, 2014) ---- */

/* Maps a 64-bit key to a bucket in [0, num_buckets - 1].
 * Returns -1 if num_buckets <= 0. */
static inline int32_t isurus_chash_jump(uint64_t key, int32_t num_buckets) {
    int64_t b = -1;
    int64_t j = 0;
    if (num_buckets <= 0) {
        return -1;
    }
    while (j < (int64_t)num_buckets) {
        b = j;
        key = key * 2862933555777941757ULL + 1ULL;
        j = (int64_t)((double)(b + 1) *
                      ((double)(1LL << 31) / (double)((key >> 33) + 1ULL)));
    }
    return (int32_t)b;
}

/* ---- 2. Weighted Ketama Virtual-Node Ring ---- */

typedef struct isurus_chash_node {
    char* id;
    size_t id_len;
    uint32_t weight;
    uint32_t vnode_count;
} isurus_chash_node_t;

typedef struct isurus_chash_vnode {
    uint64_t hash;
    size_t node_idx;
} isurus_chash_vnode_t;

typedef struct isurus_chash_ring {
    isurus_chash_node_t* nodes;
    size_t node_count;
    size_t node_cap;
    isurus_chash_vnode_t* vnodes;
    size_t vnode_count;
    size_t vnode_cap;
    uint32_t vnodes_per_weight;
} isurus_chash_ring_t;

static inline uint64_t isurus_chash_vnode_hash_(const char* node_id, size_t id_len, uint32_t replica) {
    unsigned char buf[5];
    uint64_t h = 0xcbf29ce484222325ULL;
    buf[0] = (unsigned char)'#';
    buf[1] = (unsigned char)(replica & 0xFFU);
    buf[2] = (unsigned char)((replica >> 8) & 0xFFU);
    buf[3] = (unsigned char)((replica >> 16) & 0xFFU);
    buf[4] = (unsigned char)((replica >> 24) & 0xFFU);
    h = isurus_chash_fnv1a_update_(h, node_id, id_len);
    h = isurus_chash_fnv1a_update_(h, buf, sizeof(buf));
    return isurus_chash_splitmix64(h);
}

static inline int isurus_chash_vnode_cmp_(const void* a, const void* b) {
    const isurus_chash_vnode_t* va = (const isurus_chash_vnode_t*)a;
    const isurus_chash_vnode_t* vb = (const isurus_chash_vnode_t*)b;
    if (va->hash < vb->hash) {
        return -1;
    }
    if (va->hash > vb->hash) {
        return 1;
    }
    if (va->node_idx < vb->node_idx) {
        return -1;
    }
    if (va->node_idx > vb->node_idx) {
        return 1;
    }
    return 0;
}

static inline size_t isurus_chash_lower_bound_(const isurus_chash_vnode_t* vnodes,
                                               size_t count,
                                               uint64_t key_hash) {
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vnodes[mid].hash < key_hash) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return (lo < count) ? lo : 0;
}

static inline int isurus_chash_ring_init(isurus_chash_ring_t* ring, uint32_t vnodes_per_weight) {
    if (!ring) {
        return ISURUS_CHASH_ERR_ARG;
    }
    ring->nodes = NULL;
    ring->node_count = 0;
    ring->node_cap = 0;
    ring->vnodes = NULL;
    ring->vnode_count = 0;
    ring->vnode_cap = 0;
    ring->vnodes_per_weight = (vnodes_per_weight == 0U)
                                  ? ISURUS_CHASH_DEFAULT_VNODES
                                  : vnodes_per_weight;
    return ISURUS_CHASH_OK;
}

static inline void isurus_chash_ring_free(isurus_chash_ring_t* ring) {
    size_t i;
    if (!ring) {
        return;
    }
    for (i = 0; i < ring->node_count; i++) {
        free(ring->nodes[i].id);
    }
    free(ring->nodes);
    free(ring->vnodes);
    ring->nodes = NULL;
    ring->node_count = 0;
    ring->node_cap = 0;
    ring->vnodes = NULL;
    ring->vnode_count = 0;
    ring->vnode_cap = 0;
}

static inline size_t isurus_chash_ring_node_count(const isurus_chash_ring_t* ring) {
    return ring ? ring->node_count : 0;
}

static inline size_t isurus_chash_ring_vnode_count(const isurus_chash_ring_t* ring) {
    return ring ? ring->vnode_count : 0;
}

static inline int isurus_chash_ring_find_node_(const isurus_chash_ring_t* ring,
                                               const char* node_id,
                                               size_t id_len,
                                               size_t* out_idx) {
    size_t i;
    for (i = 0; i < ring->node_count; i++) {
        if (ring->nodes[i].id_len == id_len &&
            memcmp(ring->nodes[i].id, node_id, id_len) == 0) {
            if (out_idx) {
                *out_idx = i;
            }
            return 1;
        }
    }
    return 0;
}

static inline int isurus_chash_ring_add(isurus_chash_ring_t* ring,
                                        const char* node_id,
                                        uint32_t weight) {
    size_t id_len;
    uint32_t add_vnodes;
    size_t new_node_cap;
    size_t new_vnode_count;
    size_t new_vnode_cap;
    isurus_chash_node_t* new_nodes;
    isurus_chash_vnode_t* new_vnodes;
    char* id_copy;
    size_t node_idx;
    uint32_t v;

    if (!ring || !node_id || node_id[0] == '\0' || weight == 0U) {
        return ISURUS_CHASH_ERR_ARG;
    }
    id_len = strlen(node_id);
    if (isurus_chash_ring_find_node_(ring, node_id, id_len, NULL)) {
        return ISURUS_CHASH_ERR_EXISTS;
    }
    if (ring->vnodes_per_weight == 0U) {
        return ISURUS_CHASH_ERR_ARG;
    }
    if (weight > UINT32_MAX / ring->vnodes_per_weight) {
        return ISURUS_CHASH_ERR_ARG;
    }
    add_vnodes = weight * ring->vnodes_per_weight;
    if (ring->vnode_count > ((size_t)-1) - (size_t)add_vnodes) {
        return ISURUS_CHASH_ERR_NOMEM;
    }
    new_vnode_count = ring->vnode_count + (size_t)add_vnodes;

    id_copy = (char*)malloc(id_len + 1);
    if (!id_copy) {
        return ISURUS_CHASH_ERR_NOMEM;
    }
    memcpy(id_copy, node_id, id_len + 1);

    if (ring->node_count == ring->node_cap) {
        new_node_cap = (ring->node_cap == 0) ? 8 : ring->node_cap * 2;
        if (new_node_cap < ring->node_cap ||
            new_node_cap > ((size_t)-1) / sizeof(isurus_chash_node_t)) {
            free(id_copy);
            return ISURUS_CHASH_ERR_NOMEM;
        }
        new_nodes = (isurus_chash_node_t*)realloc(ring->nodes,
                                                  new_node_cap * sizeof(isurus_chash_node_t));
        if (!new_nodes) {
            free(id_copy);
            return ISURUS_CHASH_ERR_NOMEM;
        }
        ring->nodes = new_nodes;
        ring->node_cap = new_node_cap;
    }

    if (new_vnode_count > ring->vnode_cap) {
        new_vnode_cap = (ring->vnode_cap == 0) ? 16 : ring->vnode_cap;
        while (new_vnode_cap < new_vnode_count) {
            if (new_vnode_cap > ((size_t)-1) / 2) {
                new_vnode_cap = new_vnode_count;
                break;
            }
            new_vnode_cap *= 2;
        }
        if (new_vnode_cap > ((size_t)-1) / sizeof(isurus_chash_vnode_t)) {
            free(id_copy);
            return ISURUS_CHASH_ERR_NOMEM;
        }
        new_vnodes = (isurus_chash_vnode_t*)realloc(ring->vnodes,
                                                    new_vnode_cap * sizeof(isurus_chash_vnode_t));
        if (!new_vnodes) {
            free(id_copy);
            return ISURUS_CHASH_ERR_NOMEM;
        }
        ring->vnodes = new_vnodes;
        ring->vnode_cap = new_vnode_cap;
    }

    node_idx = ring->node_count++;
    ring->nodes[node_idx].id = id_copy;
    ring->nodes[node_idx].id_len = id_len;
    ring->nodes[node_idx].weight = weight;
    ring->nodes[node_idx].vnode_count = add_vnodes;

    for (v = 0; v < add_vnodes; v++) {
        ring->vnodes[ring->vnode_count + (size_t)v].hash =
            isurus_chash_vnode_hash_(id_copy, id_len, v);
        ring->vnodes[ring->vnode_count + (size_t)v].node_idx = node_idx;
    }
    ring->vnode_count = new_vnode_count;

    qsort(ring->vnodes, ring->vnode_count, sizeof(isurus_chash_vnode_t),
          isurus_chash_vnode_cmp_);
    return ISURUS_CHASH_OK;
}

static inline int isurus_chash_ring_remove(isurus_chash_ring_t* ring, const char* node_id) {
    size_t id_len;
    size_t rem_idx = 0;
    size_t last_idx;
    size_t i;
    size_t w = 0;

    if (!ring || !node_id || node_id[0] == '\0') {
        return ISURUS_CHASH_ERR_ARG;
    }
    id_len = strlen(node_id);
    if (!isurus_chash_ring_find_node_(ring, node_id, id_len, &rem_idx)) {
        return ISURUS_CHASH_ERR_NOT_FOUND;
    }

    last_idx = ring->node_count - 1;
    free(ring->nodes[rem_idx].id);
    if (rem_idx != last_idx) {
        ring->nodes[rem_idx] = ring->nodes[last_idx];
    }
    ring->node_count--;

    /* Compact vnodes in place (preserves sorted hash order). */
    for (i = 0; i < ring->vnode_count; i++) {
        isurus_chash_vnode_t vn = ring->vnodes[i];
        if (vn.node_idx == rem_idx) {
            continue;
        }
        if (vn.node_idx == last_idx) {
            vn.node_idx = rem_idx;
        }
        ring->vnodes[w++] = vn;
    }
    ring->vnode_count = w;
    return ISURUS_CHASH_OK;
}

static inline int isurus_chash_ring_get_hash(const isurus_chash_ring_t* ring,
                                             uint64_t key_hash,
                                             const char** out_node_id) {
    size_t pos;
    if (!ring || !out_node_id) {
        return ISURUS_CHASH_ERR_ARG;
    }
    if (ring->vnode_count == 0 || ring->node_count == 0) {
        *out_node_id = NULL;
        return ISURUS_CHASH_ERR_EMPTY;
    }
    pos = isurus_chash_lower_bound_(ring->vnodes, ring->vnode_count, key_hash);
    *out_node_id = ring->nodes[ring->vnodes[pos].node_idx].id;
    return ISURUS_CHASH_OK;
}

static inline int isurus_chash_ring_get(const isurus_chash_ring_t* ring,
                                        const void* key,
                                        size_t key_len,
                                        const char** out_node_id) {
    if (!ring || !out_node_id || (!key && key_len > 0)) {
        return ISURUS_CHASH_ERR_ARG;
    }
    return isurus_chash_ring_get_hash(ring, isurus_chash_hash64(key, key_len), out_node_id);
}

static inline int isurus_chash_ring_get_str(const isurus_chash_ring_t* ring,
                                            const char* key,
                                            const char** out_node_id) {
    if (!ring || !out_node_id || !key) {
        return ISURUS_CHASH_ERR_ARG;
    }
    return isurus_chash_ring_get_hash(ring, isurus_chash_hash_str(key), out_node_id);
}

static inline int isurus_chash_ring_get_replicas_hash(const isurus_chash_ring_t* ring,
                                                      uint64_t key_hash,
                                                      size_t k,
                                                      const char** out_nodes,
                                                      size_t* out_count) {
    size_t want;
    size_t start;
    size_t step;
    size_t found = 0;

    if (!ring || !out_count) {
        return ISURUS_CHASH_ERR_ARG;
    }
    *out_count = 0;
    if (k == 0) {
        return ISURUS_CHASH_OK;
    }
    if (!out_nodes) {
        return ISURUS_CHASH_ERR_ARG;
    }
    if (ring->vnode_count == 0 || ring->node_count == 0) {
        return ISURUS_CHASH_ERR_EMPTY;
    }

    want = (k < ring->node_count) ? k : ring->node_count;
    start = isurus_chash_lower_bound_(ring->vnodes, ring->vnode_count, key_hash);

    for (step = 0; step < ring->vnode_count && found < want; step++) {
        size_t pos = start + step;
        const char* cand;
        size_t j;
        int dup = 0;

        if (pos >= ring->vnode_count) {
            pos -= ring->vnode_count;
        }
        cand = ring->nodes[ring->vnodes[pos].node_idx].id;
        for (j = 0; j < found; j++) {
            if (out_nodes[j] == cand) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            out_nodes[found++] = cand;
        }
    }

    *out_count = found;
    return ISURUS_CHASH_OK;
}

static inline int isurus_chash_ring_get_replicas(const isurus_chash_ring_t* ring,
                                                 const void* key,
                                                 size_t key_len,
                                                 size_t k,
                                                 const char** out_nodes,
                                                 size_t* out_count) {
    if (!ring || !out_count || (!key && key_len > 0)) {
        return ISURUS_CHASH_ERR_ARG;
    }
    return isurus_chash_ring_get_replicas_hash(ring, isurus_chash_hash64(key, key_len),
                                               k, out_nodes, out_count);
}

static inline int isurus_chash_ring_get_replicas_str(const isurus_chash_ring_t* ring,
                                                     const char* key,
                                                     size_t k,
                                                     const char** out_nodes,
                                                     size_t* out_count) {
    if (!ring || !out_count || !key) {
        return ISURUS_CHASH_ERR_ARG;
    }
    return isurus_chash_ring_get_replicas_hash(ring, isurus_chash_hash_str(key),
                                               k, out_nodes, out_count);
}

/* ---- 3. Rendezvous (HRW - Highest Random Weight) Hashing ---- */

static inline uint64_t isurus_chash_hrw_score(const void* key,
                                              size_t key_len,
                                              const char* node,
                                              size_t node_len) {
    static const unsigned char sep[1] = {0xFFU};
    uint64_t h = 0xcbf29ce484222325ULL;
    if (key && key_len > 0) {
        h = isurus_chash_fnv1a_update_(h, key, key_len);
    }
    h = isurus_chash_fnv1a_update_(h, sep, sizeof(sep));
    if (node && node_len > 0) {
        h = isurus_chash_fnv1a_update_(h, node, node_len);
    }
    return isurus_chash_splitmix64(h);
}

/* Returns >0 if candidate (score_a, name_a) strictly outranks (score_b, name_b).
 * Tie-break is lexicographical ascending on node name for permutation invariance. */
static inline int isurus_chash_hrw_beats_(uint64_t score_a, const char* name_a,
                                          uint64_t score_b, const char* name_b) {
    if (score_a != score_b) {
        return score_a > score_b;
    }
    return strcmp(name_a, name_b) < 0;
}

static inline int isurus_chash_hrw_pick(const void* key,
                                        size_t key_len,
                                        const char* const* nodes,
                                        size_t node_count,
                                        size_t* out_idx,
                                        const char** out_node) {
    size_t i;
    size_t best_idx = 0;
    uint64_t best_score = 0;

    if (!key && key_len > 0) {
        return ISURUS_CHASH_ERR_ARG;
    }
    if (!nodes || node_count == 0) {
        if (out_node) {
            *out_node = NULL;
        }
        return ISURUS_CHASH_ERR_EMPTY;
    }
    if (!nodes[0]) {
        return ISURUS_CHASH_ERR_ARG;
    }

    best_score = isurus_chash_hrw_score(key, key_len, nodes[0], strlen(nodes[0]));
    for (i = 1; i < node_count; i++) {
        uint64_t s;
        if (!nodes[i]) {
            return ISURUS_CHASH_ERR_ARG;
        }
        s = isurus_chash_hrw_score(key, key_len, nodes[i], strlen(nodes[i]));
        if (isurus_chash_hrw_beats_(s, nodes[i], best_score, nodes[best_idx])) {
            best_score = s;
            best_idx = i;
        }
    }

    if (out_idx) {
        *out_idx = best_idx;
    }
    if (out_node) {
        *out_node = nodes[best_idx];
    }
    return ISURUS_CHASH_OK;
}

static inline int isurus_chash_hrw_top_k(const void* key,
                                         size_t key_len,
                                         const char* const* nodes,
                                         size_t node_count,
                                         size_t k,
                                         size_t* out_indices,
                                         const char** out_nodes,
                                         size_t* out_count) {
    size_t want;
    uint64_t stack_scores[64];
    size_t stack_idx[64];
    uint64_t* top_scores;
    size_t* top_idx;
    int heap_used = 0;
    size_t filled = 0;
    size_t i;

    if (!out_count || (!key && key_len > 0)) {
        return ISURUS_CHASH_ERR_ARG;
    }
    *out_count = 0;
    if (k == 0) {
        return ISURUS_CHASH_OK;
    }
    if (!out_indices && !out_nodes) {
        return ISURUS_CHASH_ERR_ARG;
    }
    if (!nodes || node_count == 0) {
        return ISURUS_CHASH_ERR_EMPTY;
    }

    want = (k < node_count) ? k : node_count;
    if (want <= 64) {
        top_scores = stack_scores;
        top_idx = stack_idx;
    } else {
        top_scores = (uint64_t*)malloc(want * sizeof(uint64_t));
        top_idx = (size_t*)malloc(want * sizeof(size_t));
        if (!top_scores || !top_idx) {
            free(top_scores);
            free(top_idx);
            return ISURUS_CHASH_ERR_NOMEM;
        }
        heap_used = 1;
    }

    for (i = 0; i < node_count; i++) {
        uint64_t s;
        size_t pos;
        if (!nodes[i]) {
            if (heap_used) {
                free(top_scores);
                free(top_idx);
            }
            return ISURUS_CHASH_ERR_ARG;
        }
        s = isurus_chash_hrw_score(key, key_len, nodes[i], strlen(nodes[i]));

        if (filled < want) {
            pos = filled++;
        } else if (isurus_chash_hrw_beats_(s, nodes[i],
                                           top_scores[want - 1],
                                           nodes[top_idx[want - 1]])) {
            pos = want - 1;
        } else {
            continue;
        }

        while (pos > 0 &&
               isurus_chash_hrw_beats_(s, nodes[i],
                                       top_scores[pos - 1],
                                       nodes[top_idx[pos - 1]])) {
            top_scores[pos] = top_scores[pos - 1];
            top_idx[pos] = top_idx[pos - 1];
            pos--;
        }
        top_scores[pos] = s;
        top_idx[pos] = i;
    }

    for (i = 0; i < filled; i++) {
        if (out_indices) {
            out_indices[i] = top_idx[i];
        }
        if (out_nodes) {
            out_nodes[i] = nodes[top_idx[i]];
        }
    }
    *out_count = filled;

    if (heap_used) {
        free(top_scores);
        free(top_idx);
    }
    return ISURUS_CHASH_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_CONSISTENT_HASH_H */
