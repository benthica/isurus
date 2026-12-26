#ifndef ISURUS_CRDT_H
#define ISURUS_CRDT_H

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
#ifndef ISURUS_CRDT_MAX_NODES
#define ISURUS_CRDT_MAX_NODES 16u
#endif

#ifndef ISURUS_CRDT_MAX_VAL_SIZE
#define ISURUS_CRDT_MAX_VAL_SIZE 128u
#endif

#ifndef ISURUS_CRDT_MAX_ELEM_SIZE
#define ISURUS_CRDT_MAX_ELEM_SIZE 64u
#endif

#ifndef ISURUS_CRDT_ORSET_MAX_TAGS
#define ISURUS_CRDT_ORSET_MAX_TAGS 64u
#endif

/* --- Status codes --- */
typedef enum {
    ISURUS_CRDT_OK              = 0,
    ISURUS_CRDT_ERR_INVALID_ARG = -1,
    ISURUS_CRDT_ERR_NODE_ID     = -2,
    ISURUS_CRDT_ERR_TOO_BIG     = -3,
    ISURUS_CRDT_ERR_FULL        = -4,
    ISURUS_CRDT_ERR_OVERFLOW    = -5,
    ISURUS_CRDT_ERR_EMPTY       = -6
} isurus_crdt_status_t;

/* ============================================================================
 * 1. Hybrid Logical Clock (HLC) — Kulkarni et al. (2014)
 *    Total order: (physical_ms, logical, node_id)
 * ============================================================================ */
typedef struct {
    uint64_t physical_ms;
    uint32_t logical;
    uint32_t node_id;
} isurus_hlc_t;

static inline isurus_crdt_status_t isurus_hlc_init(
    isurus_hlc_t* hlc,
    uint64_t      physical_ms,
    uint32_t      node_id
) {
    if (!hlc) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    hlc->physical_ms = physical_ms;
    hlc->logical     = 0u;
    hlc->node_id     = node_id;
    return ISURUS_CRDT_OK;
}

static inline int isurus_hlc_compare(
    const isurus_hlc_t* a,
    const isurus_hlc_t* b
) {
    if (a->physical_ms != b->physical_ms) {
        return (a->physical_ms < b->physical_ms) ? -1 : 1;
    }
    if (a->logical != b->logical) {
        return (a->logical < b->logical) ? -1 : 1;
    }
    if (a->node_id != b->node_id) {
        return (a->node_id < b->node_id) ? -1 : 1;
    }
    return 0;
}

static inline isurus_crdt_status_t isurus_hlc_tick(
    isurus_hlc_t* hlc,
    uint64_t      wall_ms
) {
    uint64_t l_old;
    uint64_t l_new;

    if (!hlc) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }

    l_old = hlc->physical_ms;
    l_new = (wall_ms > l_old) ? wall_ms : l_old;
    if (l_new == l_old) {
        if (hlc->logical == UINT32_MAX) {
            return ISURUS_CRDT_ERR_OVERFLOW;
        }
        hlc->logical++;
    } else {
        hlc->logical = 0u;
    }
    hlc->physical_ms = l_new;
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_hlc_receive(
    isurus_hlc_t*       hlc,
    const isurus_hlc_t* remote,
    uint64_t            wall_ms
) {
    uint64_t l_old;
    uint64_t l_msg;
    uint64_t l_new;
    uint32_t c_new;

    if (!hlc || !remote) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }

    l_old = hlc->physical_ms;
    l_msg = remote->physical_ms;
    l_new = l_old;
    if (l_msg > l_new) {
        l_new = l_msg;
    }
    if (wall_ms > l_new) {
        l_new = wall_ms;
    }

    if (l_new == l_old && l_new == l_msg) {
        uint32_t c_max = (hlc->logical > remote->logical) ? hlc->logical : remote->logical;
        if (c_max == UINT32_MAX) {
            return ISURUS_CRDT_ERR_OVERFLOW;
        }
        c_new = c_max + 1u;
    } else if (l_new == l_old) {
        if (hlc->logical == UINT32_MAX) {
            return ISURUS_CRDT_ERR_OVERFLOW;
        }
        c_new = hlc->logical + 1u;
    } else if (l_new == l_msg) {
        if (remote->logical == UINT32_MAX) {
            return ISURUS_CRDT_ERR_OVERFLOW;
        }
        c_new = remote->logical + 1u;
    } else {
        c_new = 0u;
    }

    hlc->physical_ms = l_new;
    hlc->logical     = c_new;
    return ISURUS_CRDT_OK;
}

/* ============================================================================
 * 2. G-Counter (Grow-only distributed counter)
 *    Join-semilattice: component-wise max
 * ============================================================================ */
typedef struct {
    uint64_t counts[ISURUS_CRDT_MAX_NODES];
} isurus_gcounter_t;

static inline isurus_crdt_status_t isurus_gcounter_init(isurus_gcounter_t* c) {
    if (!c) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    memset(c, 0, sizeof(*c));
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_gcounter_inc(
    isurus_gcounter_t* c,
    uint32_t           node_id,
    uint64_t           delta
) {
    if (!c) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (node_id >= ISURUS_CRDT_MAX_NODES) {
        return ISURUS_CRDT_ERR_NODE_ID;
    }
    if (c->counts[node_id] > UINT64_MAX - delta) {
        return ISURUS_CRDT_ERR_OVERFLOW;
    }
    c->counts[node_id] += delta;
    return ISURUS_CRDT_OK;
}

static inline uint64_t isurus_gcounter_value(const isurus_gcounter_t* c) {
    uint64_t sum = 0u;
    uint32_t i;
    if (!c) {
        return 0u;
    }
    for (i = 0u; i < ISURUS_CRDT_MAX_NODES; i++) {
        sum += c->counts[i];
    }
    return sum;
}

static inline isurus_crdt_status_t isurus_gcounter_merge(
    isurus_gcounter_t*       dst,
    const isurus_gcounter_t* src
) {
    uint32_t i;
    if (!dst || !src) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    for (i = 0u; i < ISURUS_CRDT_MAX_NODES; i++) {
        if (src->counts[i] > dst->counts[i]) {
            dst->counts[i] = src->counts[i];
        }
    }
    return ISURUS_CRDT_OK;
}

static inline bool isurus_gcounter_equal(
    const isurus_gcounter_t* a,
    const isurus_gcounter_t* b
) {
    uint32_t i;
    if (!a || !b) {
        return false;
    }
    for (i = 0u; i < ISURUS_CRDT_MAX_NODES; i++) {
        if (a->counts[i] != b->counts[i]) {
            return false;
        }
    }
    return true;
}

/* ============================================================================
 * 3. PN-Counter (Positive-Negative distributed counter)
 *    Join-semilattice: product of two G-Counters (p, n)
 * ============================================================================ */
typedef struct {
    isurus_gcounter_t p;
    isurus_gcounter_t n;
} isurus_pncounter_t;

static inline isurus_crdt_status_t isurus_pncounter_init(isurus_pncounter_t* c) {
    if (!c) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    memset(c, 0, sizeof(*c));
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_pncounter_inc(
    isurus_pncounter_t* c,
    uint32_t            node_id,
    uint64_t            delta
) {
    if (!c) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    return isurus_gcounter_inc(&c->p, node_id, delta);
}

static inline isurus_crdt_status_t isurus_pncounter_dec(
    isurus_pncounter_t* c,
    uint32_t            node_id,
    uint64_t            delta
) {
    if (!c) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    return isurus_gcounter_inc(&c->n, node_id, delta);
}

static inline int64_t isurus_pncounter_value(const isurus_pncounter_t* c) {
    uint64_t pv;
    uint64_t nv;
    if (!c) {
        return 0;
    }
    pv = isurus_gcounter_value(&c->p);
    nv = isurus_gcounter_value(&c->n);
    if (pv >= nv) {
        return (int64_t)(pv - nv);
    }
    return -(int64_t)(nv - pv);
}

static inline isurus_crdt_status_t isurus_pncounter_merge(
    isurus_pncounter_t*       dst,
    const isurus_pncounter_t* src
) {
    if (!dst || !src) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    (void)isurus_gcounter_merge(&dst->p, &src->p);
    (void)isurus_gcounter_merge(&dst->n, &src->n);
    return ISURUS_CRDT_OK;
}

static inline bool isurus_pncounter_equal(
    const isurus_pncounter_t* a,
    const isurus_pncounter_t* b
) {
    if (!a || !b) {
        return false;
    }
    return isurus_gcounter_equal(&a->p, &b->p) &&
           isurus_gcounter_equal(&a->n, &b->n);
}

/* ============================================================================
 * 4. LWW-Register (Last-Write-Wins Register ordered by HLC total order)
 *    Payload tie-breaker guarantees strict commutativity even if two writes
 *    illegitimately share the exact same (physical_ms, logical, node_id).
 * ============================================================================ */
typedef struct {
    bool         has_value;
    isurus_hlc_t ts;
    uint32_t     val_len;
    uint8_t      val[ISURUS_CRDT_MAX_VAL_SIZE];
} isurus_lww_reg_t;

static inline isurus_crdt_status_t isurus_lww_init(isurus_lww_reg_t* r) {
    if (!r) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    memset(r, 0, sizeof(*r));
    return ISURUS_CRDT_OK;
}

static inline int isurus_lww_bytes_compare(
    const uint8_t* a,
    uint32_t       a_len,
    const uint8_t* b,
    uint32_t       b_len
) {
    uint32_t min_len = (a_len < b_len) ? a_len : b_len;
    if (min_len > 0u) {
        int cmp = memcmp(a, b, min_len);
        if (cmp != 0) {
            return (cmp < 0) ? -1 : 1;
        }
    }
    if (a_len != b_len) {
        return (a_len < b_len) ? -1 : 1;
    }
    return 0;
}

static inline isurus_crdt_status_t isurus_lww_set(
    isurus_lww_reg_t*   r,
    const uint8_t*      data,
    uint32_t            len,
    const isurus_hlc_t* ts
) {
    bool replace = false;

    if (!r || !ts) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (len > 0u && !data) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (len > ISURUS_CRDT_MAX_VAL_SIZE) {
        return ISURUS_CRDT_ERR_TOO_BIG;
    }

    if (!r->has_value) {
        replace = true;
    } else {
        int cmp = isurus_hlc_compare(ts, &r->ts);
        if (cmp > 0) {
            replace = true;
        } else if (cmp == 0) {
            if (isurus_lww_bytes_compare(data, len, r->val, r->val_len) > 0) {
                replace = true;
            }
        }
    }

    if (replace) {
        r->has_value = true;
        r->ts        = *ts;
        r->val_len   = len;
        memset(r->val, 0, sizeof(r->val));
        if (len > 0u) {
            memcpy(r->val, data, len);
        }
    }
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_lww_get(
    const isurus_lww_reg_t* r,
    uint8_t*                out_data,
    uint32_t                out_cap,
    uint32_t*               out_len
) {
    if (!r) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (!r->has_value) {
        if (out_len) {
            *out_len = 0u;
        }
        return ISURUS_CRDT_ERR_EMPTY;
    }
    if (out_len) {
        *out_len = r->val_len;
    }
    if (out_data) {
        if (out_cap < r->val_len) {
            return ISURUS_CRDT_ERR_TOO_BIG;
        }
        if (r->val_len > 0u) {
            memcpy(out_data, r->val, r->val_len);
        }
    }
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_lww_merge(
    isurus_lww_reg_t*       dst,
    const isurus_lww_reg_t* src
) {
    if (!dst || !src) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (!src->has_value) {
        return ISURUS_CRDT_OK;
    }
    return isurus_lww_set(dst, src->val, src->val_len, &src->ts);
}

static inline bool isurus_lww_equal(
    const isurus_lww_reg_t* a,
    const isurus_lww_reg_t* b
) {
    if (!a || !b) {
        return false;
    }
    if (a->has_value != b->has_value) {
        return false;
    }
    if (!a->has_value) {
        return true;
    }
    if (isurus_hlc_compare(&a->ts, &b->ts) != 0) {
        return false;
    }
    if (a->val_len != b->val_len) {
        return false;
    }
    if (a->val_len > 0u && memcmp(a->val, b->val, a->val_len) != 0) {
        return false;
    }
    return true;
}

/* ============================================================================
 * 5. OR-Set (Observed-Remove Set, add-wins over concurrent remove)
 *    State: (adds: sorted set of (tag, elem), removes: sorted set of tag)
 *    Join:  (A1 U A2, R1 U R2), next_seq[i] = max(next_seq1[i], next_seq2[i])
 * ============================================================================ */
typedef struct {
    uint32_t node_id;
    uint64_t seq;
} isurus_crdt_tag_t;

typedef struct {
    isurus_crdt_tag_t tag;
    uint32_t          elem_len;
    uint8_t           elem[ISURUS_CRDT_MAX_ELEM_SIZE];
} isurus_orset_entry_t;

typedef struct {
    uint64_t             next_seq[ISURUS_CRDT_MAX_NODES];
    uint32_t             add_count;
    isurus_orset_entry_t adds[ISURUS_CRDT_ORSET_MAX_TAGS];
    uint32_t             remove_count;
    isurus_crdt_tag_t    removes[ISURUS_CRDT_ORSET_MAX_TAGS];
} isurus_orset_t;

static inline int isurus_crdt_tag_compare(
    const isurus_crdt_tag_t* a,
    const isurus_crdt_tag_t* b
) {
    if (a->node_id != b->node_id) {
        return (a->node_id < b->node_id) ? -1 : 1;
    }
    if (a->seq != b->seq) {
        return (a->seq < b->seq) ? -1 : 1;
    }
    return 0;
}

static inline int isurus_orset_entry_compare(
    const isurus_orset_entry_t* a,
    const isurus_orset_entry_t* b
) {
    int cmp = isurus_crdt_tag_compare(&a->tag, &b->tag);
    if (cmp != 0) {
        return cmp;
    }
    return isurus_lww_bytes_compare(a->elem, a->elem_len, b->elem, b->elem_len);
}

static inline isurus_crdt_status_t isurus_orset_init(isurus_orset_t* s) {
    if (!s) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    memset(s, 0, sizeof(*s));
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_orset_insert_add(
    isurus_orset_t*             s,
    const isurus_orset_entry_t* entry
) {
    uint32_t pos = 0u;
    uint32_t i;

    while (pos < s->add_count) {
        int cmp = isurus_orset_entry_compare(&s->adds[pos], entry);
        if (cmp == 0) {
            return ISURUS_CRDT_OK; /* Already present (idempotent) */
        }
        if (cmp > 0) {
            break;
        }
        pos++;
    }
    if (s->add_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
        return ISURUS_CRDT_ERR_FULL;
    }
    for (i = s->add_count; i > pos; i--) {
        s->adds[i] = s->adds[i - 1u];
    }
    s->adds[pos] = *entry;
    s->add_count++;
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_orset_insert_remove(
    isurus_orset_t*          s,
    const isurus_crdt_tag_t* tag
) {
    uint32_t pos = 0u;
    uint32_t i;

    while (pos < s->remove_count) {
        int cmp = isurus_crdt_tag_compare(&s->removes[pos], tag);
        if (cmp == 0) {
            return ISURUS_CRDT_OK; /* Already tombstoned (idempotent) */
        }
        if (cmp > 0) {
            break;
        }
        pos++;
    }
    if (s->remove_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
        return ISURUS_CRDT_ERR_FULL;
    }
    for (i = s->remove_count; i > pos; i--) {
        s->removes[i] = s->removes[i - 1u];
    }
    s->removes[pos] = *tag;
    s->remove_count++;
    return ISURUS_CRDT_OK;
}

static inline bool isurus_orset_tag_is_removed(
    const isurus_orset_t*    s,
    const isurus_crdt_tag_t* tag
) {
    uint32_t i;
    for (i = 0u; i < s->remove_count; i++) {
        int cmp = isurus_crdt_tag_compare(&s->removes[i], tag);
        if (cmp == 0) {
            return true;
        }
        if (cmp > 0) {
            break;
        }
    }
    return false;
}

static inline isurus_crdt_status_t isurus_orset_add_with_tag(
    isurus_orset_t*   s,
    isurus_crdt_tag_t tag,
    const uint8_t*    elem,
    uint32_t          len
) {
    isurus_orset_entry_t entry;
    isurus_crdt_status_t st;

    if (!s) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (tag.node_id >= ISURUS_CRDT_MAX_NODES) {
        return ISURUS_CRDT_ERR_NODE_ID;
    }
    if (len > 0u && !elem) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (len > ISURUS_CRDT_MAX_ELEM_SIZE) {
        return ISURUS_CRDT_ERR_TOO_BIG;
    }

    memset(&entry, 0, sizeof(entry));
    entry.tag      = tag;
    entry.elem_len = len;
    if (len > 0u) {
        memcpy(entry.elem, elem, len);
    }

    st = isurus_orset_insert_add(s, &entry);
    if (st != ISURUS_CRDT_OK) {
        return st;
    }
    if (tag.seq > s->next_seq[tag.node_id]) {
        s->next_seq[tag.node_id] = tag.seq;
    }
    return ISURUS_CRDT_OK;
}

static inline isurus_crdt_status_t isurus_orset_add(
    isurus_orset_t*    s,
    uint32_t           node_id,
    const uint8_t*     elem,
    uint32_t           len,
    isurus_crdt_tag_t* out_tag
) {
    isurus_crdt_tag_t tag;
    isurus_crdt_status_t st;

    if (!s) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (node_id >= ISURUS_CRDT_MAX_NODES) {
        return ISURUS_CRDT_ERR_NODE_ID;
    }
    if (s->next_seq[node_id] == UINT64_MAX) {
        return ISURUS_CRDT_ERR_OVERFLOW;
    }

    tag.node_id = node_id;
    tag.seq     = s->next_seq[node_id] + 1u;

    st = isurus_orset_add_with_tag(s, tag, elem, len);
    if (st == ISURUS_CRDT_OK && out_tag) {
        *out_tag = tag;
    }
    return st;
}

static inline isurus_crdt_status_t isurus_orset_remove(
    isurus_orset_t* s,
    const uint8_t*  elem,
    uint32_t        len
) {
    uint32_t i;
    if (!s) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (len > 0u && !elem) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }
    if (len > ISURUS_CRDT_MAX_ELEM_SIZE) {
        return ISURUS_CRDT_ERR_TOO_BIG;
    }

    for (i = 0u; i < s->add_count; i++) {
        if (s->adds[i].elem_len == len &&
            (len == 0u || memcmp(s->adds[i].elem, elem, len) == 0)) {
            isurus_crdt_status_t st = isurus_orset_insert_remove(s, &s->adds[i].tag);
            if (st != ISURUS_CRDT_OK) {
                return st;
            }
        }
    }
    return ISURUS_CRDT_OK;
}

static inline bool isurus_orset_contains(
    const isurus_orset_t* s,
    const uint8_t*        elem,
    uint32_t              len
) {
    uint32_t i;
    if (!s) {
        return false;
    }
    if (len > 0u && !elem) {
        return false;
    }
    for (i = 0u; i < s->add_count; i++) {
        if (s->adds[i].elem_len == len &&
            (len == 0u || memcmp(s->adds[i].elem, elem, len) == 0)) {
            if (!isurus_orset_tag_is_removed(s, &s->adds[i].tag)) {
                return true;
            }
        }
    }
    return false;
}

static inline isurus_crdt_status_t isurus_orset_merge(
    isurus_orset_t*       dst,
    const isurus_orset_t* src
) {
    isurus_orset_t merged;
    uint32_t i;
    uint32_t j;
    isurus_crdt_status_t st;

    if (!dst || !src) {
        return ISURUS_CRDT_ERR_INVALID_ARG;
    }

    memset(&merged, 0, sizeof(merged));

    for (i = 0u; i < ISURUS_CRDT_MAX_NODES; i++) {
        merged.next_seq[i] = (dst->next_seq[i] > src->next_seq[i])
                                 ? dst->next_seq[i]
                                 : src->next_seq[i];
    }

    /* Sorted set union of adds */
    i = 0u;
    j = 0u;
    while (i < dst->add_count && j < src->add_count) {
        int cmp = isurus_orset_entry_compare(&dst->adds[i], &src->adds[j]);
        if (merged.add_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
            return ISURUS_CRDT_ERR_FULL;
        }
        if (cmp < 0) {
            merged.adds[merged.add_count++] = dst->adds[i++];
        } else if (cmp > 0) {
            merged.adds[merged.add_count++] = src->adds[j++];
        } else {
            merged.adds[merged.add_count++] = dst->adds[i++];
            j++;
        }
    }
    while (i < dst->add_count) {
        if (merged.add_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
            return ISURUS_CRDT_ERR_FULL;
        }
        merged.adds[merged.add_count++] = dst->adds[i++];
    }
    while (j < src->add_count) {
        if (merged.add_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
            return ISURUS_CRDT_ERR_FULL;
        }
        merged.adds[merged.add_count++] = src->adds[j++];
    }

    /* Sorted set union of removes */
    i = 0u;
    j = 0u;
    while (i < dst->remove_count && j < src->remove_count) {
        int cmp = isurus_crdt_tag_compare(&dst->removes[i], &src->removes[j]);
        if (merged.remove_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
            return ISURUS_CRDT_ERR_FULL;
        }
        if (cmp < 0) {
            merged.removes[merged.remove_count++] = dst->removes[i++];
        } else if (cmp > 0) {
            merged.removes[merged.remove_count++] = src->removes[j++];
        } else {
            merged.removes[merged.remove_count++] = dst->removes[i++];
            j++;
        }
    }
    while (i < dst->remove_count) {
        if (merged.remove_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
            return ISURUS_CRDT_ERR_FULL;
        }
        merged.removes[merged.remove_count++] = dst->removes[i++];
    }
    while (j < src->remove_count) {
        if (merged.remove_count >= ISURUS_CRDT_ORSET_MAX_TAGS) {
            return ISURUS_CRDT_ERR_FULL;
        }
        merged.removes[merged.remove_count++] = src->removes[j++];
    }

    /* Avoid unused warning if helper isn't called directly in some TUs */
    st = ISURUS_CRDT_OK;
    *dst = merged;
    return st;
}

static inline bool isurus_orset_equal(
    const isurus_orset_t* a,
    const isurus_orset_t* b
) {
    uint32_t i;
    if (!a || !b) {
        return false;
    }
    for (i = 0u; i < ISURUS_CRDT_MAX_NODES; i++) {
        if (a->next_seq[i] != b->next_seq[i]) {
            return false;
        }
    }
    if (a->add_count != b->add_count || a->remove_count != b->remove_count) {
        return false;
    }
    for (i = 0u; i < a->add_count; i++) {
        if (isurus_orset_entry_compare(&a->adds[i], &b->adds[i]) != 0) {
            return false;
        }
    }
    for (i = 0u; i < a->remove_count; i++) {
        if (isurus_crdt_tag_compare(&a->removes[i], &b->removes[i]) != 0) {
            return false;
        }
    }
    return true;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_CRDT_H */
