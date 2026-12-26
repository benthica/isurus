#ifndef ISURUS_RBAC_ABAC_H
#define ISURUS_RBAC_ABAC_H

/*
 * isurus_rbac_abac.h — Multi-Tenant RBAC + ABAC Policy Decision Engine for Isurus.
 *
 * Strict ISO C99, header-only, zero external dependencies, co-includable
 * with runtime/isurus_rt.h.
 *
 * Features:
 *   - Multi-tenant hierarchical RBAC with DFS cycle detection on role inheritance.
 *   - Wildcard resource:action matching (*:*, orders:*, *:read, orders:read).
 *   - Strict fail-closed tenant isolation (ISURUS_AUTHZ_DENY_TENANT_MISMATCH)
 *     unless subject explicitly carries is_super_tenant = true.
 *   - ABAC policy rules with EQ, NEQ, PREFIX, IN_CSV, and OWNER_MATCH predicates.
 *   - Explicit deny-overrides-allow precedence across RBAC and ABAC (default deny).
 *   - Structured isurus_authz_decision with reason code, matched rule/role,
 *     and human-readable audit trace.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Configuration limits (overridable before #include)                        */
/* ------------------------------------------------------------------------- */

#ifndef ISURUS_AUTHZ_MAX_ROLES
#define ISURUS_AUTHZ_MAX_ROLES 64u
#endif

#ifndef ISURUS_AUTHZ_MAX_PARENTS
#define ISURUS_AUTHZ_MAX_PARENTS 16u
#endif

#ifndef ISURUS_AUTHZ_MAX_PERMS
#define ISURUS_AUTHZ_MAX_PERMS 256u
#endif

#ifndef ISURUS_AUTHZ_MAX_RULES
#define ISURUS_AUTHZ_MAX_RULES 64u
#endif

#ifndef ISURUS_AUTHZ_MAX_PREDS
#define ISURUS_AUTHZ_MAX_PREDS 8u
#endif

#ifndef ISURUS_AUTHZ_MAX_ATTRS
#define ISURUS_AUTHZ_MAX_ATTRS 16u
#endif

#ifndef ISURUS_AUTHZ_MAX_SUBJECT_ROLES
#define ISURUS_AUTHZ_MAX_SUBJECT_ROLES 16u
#endif

#ifndef ISURUS_AUTHZ_MAX_ID
#define ISURUS_AUTHZ_MAX_ID 64u
#endif

#ifndef ISURUS_AUTHZ_MAX_NAME
#define ISURUS_AUTHZ_MAX_NAME 64u
#endif

#ifndef ISURUS_AUTHZ_MAX_VAL
#define ISURUS_AUTHZ_MAX_VAL 128u
#endif

#ifndef ISURUS_AUTHZ_MAX_PATTERN
#define ISURUS_AUTHZ_MAX_PATTERN 128u
#endif

#ifndef ISURUS_AUTHZ_MAX_TRACE
#define ISURUS_AUTHZ_MAX_TRACE 512u
#endif

/* ------------------------------------------------------------------------- */
/* Enumerations                                                              */
/* ------------------------------------------------------------------------- */

typedef enum {
    ISURUS_AUTHZ_OK              = 0,
    ISURUS_AUTHZ_ERR_INVALID_ARG = -1,
    ISURUS_AUTHZ_ERR_FULL        = -2,
    ISURUS_AUTHZ_ERR_CYCLE       = -3,
    ISURUS_AUTHZ_ERR_NOT_FOUND   = -4,
    ISURUS_AUTHZ_ERR_BAD_PATTERN = -5
} isurus_authz_err_t;

typedef enum {
    ISURUS_AUTHZ_EFFECT_ALLOW = 0,
    ISURUS_AUTHZ_EFFECT_DENY  = 1
} isurus_authz_effect_t;

typedef enum {
    ISURUS_AUTHZ_DENY_DEFAULT         = 0,
    ISURUS_AUTHZ_ALLOW_RBAC           = 1,
    ISURUS_AUTHZ_ALLOW_ABAC           = 2,
    ISURUS_AUTHZ_DENY_TENANT_MISMATCH = 3,
    ISURUS_AUTHZ_DENY_EXPLICIT_RBAC   = 4,
    ISURUS_AUTHZ_DENY_EXPLICIT_ABAC   = 5,
    ISURUS_AUTHZ_DENY_INVALID_INPUT   = 6
} isurus_authz_reason_t;

typedef enum {
    ISURUS_ABAC_OP_EQ          = 0,
    ISURUS_ABAC_OP_NEQ         = 1,
    ISURUS_ABAC_OP_PREFIX      = 2,
    ISURUS_ABAC_OP_IN_CSV      = 3,
    ISURUS_ABAC_OP_OWNER_MATCH = 4
} isurus_abac_op_t;

typedef enum {
    ISURUS_ATTR_SRC_SUBJECT  = 0,
    ISURUS_ATTR_SRC_RESOURCE = 1,
    ISURUS_ATTR_SRC_ENV      = 2
} isurus_attr_src_t;

/* ------------------------------------------------------------------------- */
/* Core data structures                                                      */
/* ------------------------------------------------------------------------- */

typedef struct {
    char key[ISURUS_AUTHZ_MAX_NAME];
    char value[ISURUS_AUTHZ_MAX_VAL];
} isurus_authz_attr_t;

typedef struct {
    char tenant_id[ISURUS_AUTHZ_MAX_ID];
    char user_id[ISURUS_AUTHZ_MAX_ID];
    bool is_super_tenant;
    char roles[ISURUS_AUTHZ_MAX_SUBJECT_ROLES][ISURUS_AUTHZ_MAX_NAME];
    size_t role_count;
    isurus_authz_attr_t attrs[ISURUS_AUTHZ_MAX_ATTRS];
    size_t attr_count;
} isurus_authz_subject_t;

typedef struct {
    char tenant_id[ISURUS_AUTHZ_MAX_ID];
    char resource_name[ISURUS_AUTHZ_MAX_NAME];
    char owner_id[ISURUS_AUTHZ_MAX_ID];
    isurus_authz_attr_t attrs[ISURUS_AUTHZ_MAX_ATTRS];
    size_t attr_count;
} isurus_authz_resource_t;

typedef struct {
    isurus_authz_attr_t attrs[ISURUS_AUTHZ_MAX_ATTRS];
    size_t attr_count;
} isurus_authz_env_t;

typedef struct {
    char tenant_id[ISURUS_AUTHZ_MAX_ID];
    char name[ISURUS_AUTHZ_MAX_NAME];
    size_t parent_indices[ISURUS_AUTHZ_MAX_PARENTS];
    size_t parent_count;
} isurus_authz_role_t;

typedef struct {
    char tenant_id[ISURUS_AUTHZ_MAX_ID];
    char role_name[ISURUS_AUTHZ_MAX_NAME];
    char resource_pattern[ISURUS_AUTHZ_MAX_NAME];
    char action_pattern[ISURUS_AUTHZ_MAX_NAME];
    isurus_authz_effect_t effect;
} isurus_authz_perm_t;

typedef struct {
    isurus_attr_src_t source;
    isurus_abac_op_t op;
    char attr_key[ISURUS_AUTHZ_MAX_NAME];
    char expected[ISURUS_AUTHZ_MAX_VAL];
} isurus_abac_pred_t;

typedef struct {
    char rule_id[ISURUS_AUTHZ_MAX_ID];
    char tenant_id[ISURUS_AUTHZ_MAX_ID]; /* exact tenant_id or "*" for global */
    isurus_authz_effect_t effect;
    char resource_pattern[ISURUS_AUTHZ_MAX_NAME];
    char action_pattern[ISURUS_AUTHZ_MAX_NAME];
    isurus_abac_pred_t preds[ISURUS_AUTHZ_MAX_PREDS];
    size_t pred_count;
    bool enabled;
} isurus_abac_rule_t;

typedef struct {
    isurus_authz_role_t roles[ISURUS_AUTHZ_MAX_ROLES];
    size_t role_count;
    isurus_authz_perm_t perms[ISURUS_AUTHZ_MAX_PERMS];
    size_t perm_count;
    isurus_abac_rule_t rules[ISURUS_AUTHZ_MAX_RULES];
    size_t rule_count;
} isurus_authz_store_t;

typedef struct {
    bool allowed;
    isurus_authz_reason_t reason_code;
    char matched_rule_id[ISURUS_AUTHZ_MAX_ID];
    char matched_role[ISURUS_AUTHZ_MAX_NAME];
    char audit_trace[ISURUS_AUTHZ_MAX_TRACE];
} isurus_authz_decision_t;

/* ------------------------------------------------------------------------- */
/* Internal string, wildcard & trace helpers                                 */
/* ------------------------------------------------------------------------- */

static inline bool isurus_authz_str_empty(const char *s) {
    return (s == NULL || s[0] == '\0');
}

static inline void isurus_authz_str_copy(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline void isurus_authz_trace_append(isurus_authz_decision_t *dec,
                                             const char *text) {
    size_t cur;
    size_t rem;
    size_t add;
    if (dec == NULL || text == NULL) {
        return;
    }
    cur = strlen(dec->audit_trace);
    if (cur + 1u >= sizeof(dec->audit_trace)) {
        return;
    }
    rem = sizeof(dec->audit_trace) - cur - 1u;
    add = strlen(text);
    if (add > rem) {
        add = rem;
    }
    memcpy(dec->audit_trace + cur, text, add);
    dec->audit_trace[cur + add] = '\0';
}

/* Linear-time glob matcher supporting '*' wildcard (no backtracking blowup). */
static inline bool isurus_authz_glob_match(const char *pat, const char *val) {
    const char *p = pat;
    const char *v = val;
    const char *star_p = NULL;
    const char *star_v = NULL;

    if (pat == NULL || val == NULL) {
        return false;
    }

    while (*v != '\0') {
        if (*p == '*') {
            star_p = p++;
            star_v = v;
        } else if (*p == *v) {
            p++;
            v++;
        } else if (star_p != NULL) {
            p = star_p + 1;
            v = ++star_v;
        } else {
            return false;
        }
    }

    while (*p == '*') {
        p++;
    }
    return (*p == '\0');
}

/* Splits a "resource:action" pattern into separate components. */
static inline isurus_authz_err_t isurus_authz_split_perm(const char *perm_pattern,
                                                         char *res_out,
                                                         size_t res_cap,
                                                         char *act_out,
                                                         size_t act_cap) {
    const char *colon;
    size_t res_len;
    size_t act_len;

    if (isurus_authz_str_empty(perm_pattern)) {
        return ISURUS_AUTHZ_ERR_BAD_PATTERN;
    }

    if (strcmp(perm_pattern, "*") == 0) {
        isurus_authz_str_copy(res_out, res_cap, "*");
        isurus_authz_str_copy(act_out, act_cap, "*");
        return ISURUS_AUTHZ_OK;
    }

    colon = strchr(perm_pattern, ':');
    if (colon == NULL) {
        return ISURUS_AUTHZ_ERR_BAD_PATTERN;
    }

    res_len = (size_t)(colon - perm_pattern);
    act_len = strlen(colon + 1);
    if (res_len == 0u || act_len == 0u ||
        res_len >= res_cap || act_len >= act_cap) {
        return ISURUS_AUTHZ_ERR_BAD_PATTERN;
    }

    memcpy(res_out, perm_pattern, res_len);
    res_out[res_len] = '\0';
    memcpy(act_out, colon + 1, act_len);
    act_out[act_len] = '\0';
    return ISURUS_AUTHZ_OK;
}

static inline bool isurus_authz_csv_contains(const char *csv, const char *target) {
    const char *p = csv;
    size_t target_len;

    if (csv == NULL || target == NULL) {
        return false;
    }
    target_len = strlen(target);

    for (;;) {
        const char *start;
        const char *end;
        const char *comma;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        comma = strchr(p, ',');
        end = (comma != NULL) ? comma : (p + strlen(p));
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        if ((size_t)(end - start) == target_len &&
            memcmp(start, target, target_len) == 0) {
            return true;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }

    return false;
}

static inline const char *isurus_authz_find_attr(const isurus_authz_attr_t *attrs,
                                                 size_t count,
                                                 const char *key) {
    size_t i;
    if (attrs == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0u; i < count; i++) {
        if (strcmp(attrs[i].key, key) == 0) {
            return attrs[i].value;
        }
    }
    return NULL;
}

static inline const char *isurus_authz_reason_name(isurus_authz_reason_t reason) {
    switch (reason) {
        case ISURUS_AUTHZ_DENY_DEFAULT:         return "DENY_DEFAULT";
        case ISURUS_AUTHZ_ALLOW_RBAC:           return "ALLOW_RBAC";
        case ISURUS_AUTHZ_ALLOW_ABAC:           return "ALLOW_ABAC";
        case ISURUS_AUTHZ_DENY_TENANT_MISMATCH: return "DENY_TENANT_MISMATCH";
        case ISURUS_AUTHZ_DENY_EXPLICIT_RBAC:   return "DENY_EXPLICIT_RBAC";
        case ISURUS_AUTHZ_DENY_EXPLICIT_ABAC:   return "DENY_EXPLICIT_ABAC";
        case ISURUS_AUTHZ_DENY_INVALID_INPUT:   return "DENY_INVALID_INPUT";
        default:                                return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------------- */
/* Store initialization & entity builders                                    */
/* ------------------------------------------------------------------------- */

static inline void isurus_authz_store_init(isurus_authz_store_t *store) {
    if (store == NULL) {
        return;
    }
    memset(store, 0, sizeof(*store));
}

static inline void isurus_authz_subject_init(isurus_authz_subject_t *subject,
                                             const char *tenant_id,
                                             const char *user_id,
                                             bool is_super_tenant) {
    if (subject == NULL) {
        return;
    }
    memset(subject, 0, sizeof(*subject));
    isurus_authz_str_copy(subject->tenant_id, sizeof(subject->tenant_id), tenant_id);
    isurus_authz_str_copy(subject->user_id, sizeof(subject->user_id), user_id);
    subject->is_super_tenant = is_super_tenant;
}

static inline isurus_authz_err_t isurus_authz_subject_add_role(
    isurus_authz_subject_t *subject,
    const char *role_name) {
    size_t i;
    if (subject == NULL || isurus_authz_str_empty(role_name)) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    for (i = 0u; i < subject->role_count; i++) {
        if (strcmp(subject->roles[i], role_name) == 0) {
            return ISURUS_AUTHZ_OK;
        }
    }
    if (subject->role_count >= ISURUS_AUTHZ_MAX_SUBJECT_ROLES) {
        return ISURUS_AUTHZ_ERR_FULL;
    }
    isurus_authz_str_copy(subject->roles[subject->role_count],
                          sizeof(subject->roles[0]), role_name);
    subject->role_count++;
    return ISURUS_AUTHZ_OK;
}

static inline isurus_authz_err_t isurus_authz_set_attr(isurus_authz_attr_t *attrs,
                                                       size_t *count,
                                                       size_t max_count,
                                                       const char *key,
                                                       const char *value) {
    size_t i;
    if (attrs == NULL || count == NULL || isurus_authz_str_empty(key) || value == NULL) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    for (i = 0u; i < *count; i++) {
        if (strcmp(attrs[i].key, key) == 0) {
            isurus_authz_str_copy(attrs[i].value, sizeof(attrs[i].value), value);
            return ISURUS_AUTHZ_OK;
        }
    }
    if (*count >= max_count) {
        return ISURUS_AUTHZ_ERR_FULL;
    }
    isurus_authz_str_copy(attrs[*count].key, sizeof(attrs[0].key), key);
    isurus_authz_str_copy(attrs[*count].value, sizeof(attrs[0].value), value);
    (*count)++;
    return ISURUS_AUTHZ_OK;
}

static inline isurus_authz_err_t isurus_authz_subject_set_attr(
    isurus_authz_subject_t *subject,
    const char *key,
    const char *value) {
    if (subject == NULL) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    return isurus_authz_set_attr(subject->attrs, &subject->attr_count,
                                 ISURUS_AUTHZ_MAX_ATTRS, key, value);
}

static inline void isurus_authz_resource_init(isurus_authz_resource_t *resource,
                                              const char *tenant_id,
                                              const char *resource_name,
                                              const char *owner_id) {
    if (resource == NULL) {
        return;
    }
    memset(resource, 0, sizeof(*resource));
    isurus_authz_str_copy(resource->tenant_id, sizeof(resource->tenant_id), tenant_id);
    isurus_authz_str_copy(resource->resource_name,
                          sizeof(resource->resource_name), resource_name);
    isurus_authz_str_copy(resource->owner_id, sizeof(resource->owner_id), owner_id);
}

static inline isurus_authz_err_t isurus_authz_resource_set_attr(
    isurus_authz_resource_t *resource,
    const char *key,
    const char *value) {
    if (resource == NULL) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    return isurus_authz_set_attr(resource->attrs, &resource->attr_count,
                                 ISURUS_AUTHZ_MAX_ATTRS, key, value);
}

static inline void isurus_authz_env_init(isurus_authz_env_t *env) {
    if (env == NULL) {
        return;
    }
    memset(env, 0, sizeof(*env));
}

static inline isurus_authz_err_t isurus_authz_env_set_attr(
    isurus_authz_env_t *env,
    const char *key,
    const char *value) {
    if (env == NULL) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    return isurus_authz_set_attr(env->attrs, &env->attr_count,
                                 ISURUS_AUTHZ_MAX_ATTRS, key, value);
}

/* ------------------------------------------------------------------------- */
/* RBAC: role registry, inheritance (DFS cycle check), and permissions       */
/* ------------------------------------------------------------------------- */

static inline int isurus_authz_find_role(const isurus_authz_store_t *store,
                                         const char *tenant_id,
                                         const char *role_name) {
    size_t i;
    if (store == NULL || isurus_authz_str_empty(tenant_id) ||
        isurus_authz_str_empty(role_name)) {
        return -1;
    }
    for (i = 0u; i < store->role_count; i++) {
        if (strcmp(store->roles[i].tenant_id, tenant_id) == 0 &&
            strcmp(store->roles[i].name, role_name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline int isurus_authz_ensure_role(isurus_authz_store_t *store,
                                           const char *tenant_id,
                                           const char *role_name) {
    int idx;
    if (store == NULL || isurus_authz_str_empty(tenant_id) ||
        isurus_authz_str_empty(role_name)) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    idx = isurus_authz_find_role(store, tenant_id, role_name);
    if (idx >= 0) {
        return idx;
    }
    if (store->role_count >= ISURUS_AUTHZ_MAX_ROLES) {
        return ISURUS_AUTHZ_ERR_FULL;
    }
    idx = (int)store->role_count;
    isurus_authz_str_copy(store->roles[idx].tenant_id,
                          sizeof(store->roles[idx].tenant_id), tenant_id);
    isurus_authz_str_copy(store->roles[idx].name,
                          sizeof(store->roles[idx].name), role_name);
    store->roles[idx].parent_count = 0u;
    store->role_count++;
    return idx;
}

static inline isurus_authz_err_t isurus_authz_add_role(isurus_authz_store_t *store,
                                                       const char *tenant_id,
                                                       const char *role_name) {
    int idx = isurus_authz_ensure_role(store, tenant_id, role_name);
    return (idx >= 0) ? ISURUS_AUTHZ_OK : (isurus_authz_err_t)idx;
}

/* DFS reachability check: returns true if `target_idx` is reachable from `cur_idx`. */
static inline bool isurus_authz_dfs_reaches(const isurus_authz_store_t *store,
                                            size_t cur_idx,
                                            size_t target_idx,
                                            uint8_t visited[ISURUS_AUTHZ_MAX_ROLES]) {
    size_t i;
    if (cur_idx == target_idx) {
        return true;
    }
    if (visited[cur_idx]) {
        return false;
    }
    visited[cur_idx] = 1u;

    for (i = 0u; i < store->roles[cur_idx].parent_count; i++) {
        size_t next_idx = store->roles[cur_idx].parent_indices[i];
        if (next_idx < store->role_count &&
            isurus_authz_dfs_reaches(store, next_idx, target_idx, visited)) {
            return true;
        }
    }
    return false;
}

/*
 * Declares `child_role` inherits permissions from `parent_role` inside `tenant_id`.
 * Rejects self-inheritance and any direct or transitive cycle via DFS.
 */
static inline isurus_authz_err_t isurus_authz_role_inherits(
    isurus_authz_store_t *store,
    const char *tenant_id,
    const char *child_role,
    const char *parent_role) {
    int child_idx;
    int parent_idx;
    size_t i;
    uint8_t visited[ISURUS_AUTHZ_MAX_ROLES];

    if (store == NULL || isurus_authz_str_empty(tenant_id) ||
        isurus_authz_str_empty(child_role) ||
        isurus_authz_str_empty(parent_role)) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    if (strcmp(child_role, parent_role) == 0) {
        return ISURUS_AUTHZ_ERR_CYCLE;
    }

    child_idx = isurus_authz_ensure_role(store, tenant_id, child_role);
    if (child_idx < 0) {
        return (isurus_authz_err_t)child_idx;
    }
    parent_idx = isurus_authz_ensure_role(store, tenant_id, parent_role);
    if (parent_idx < 0) {
        return (isurus_authz_err_t)parent_idx;
    }

    /* Idempotent if edge already exists. */
    for (i = 0u; i < store->roles[child_idx].parent_count; i++) {
        if (store->roles[child_idx].parent_indices[i] == (size_t)parent_idx) {
            return ISURUS_AUTHZ_OK;
        }
    }

    /* Adding child -> parent creates a cycle iff parent can already reach child. */
    memset(visited, 0, sizeof(visited));
    if (isurus_authz_dfs_reaches(store, (size_t)parent_idx, (size_t)child_idx, visited)) {
        return ISURUS_AUTHZ_ERR_CYCLE;
    }

    if (store->roles[child_idx].parent_count >= ISURUS_AUTHZ_MAX_PARENTS) {
        return ISURUS_AUTHZ_ERR_FULL;
    }

    store->roles[child_idx].parent_indices[store->roles[child_idx].parent_count] =
        (size_t)parent_idx;
    store->roles[child_idx].parent_count++;
    return ISURUS_AUTHZ_OK;
}

static inline isurus_authz_err_t isurus_authz_grant_role_perm(
    isurus_authz_store_t *store,
    const char *tenant_id,
    const char *role_name,
    const char *perm_pattern,
    isurus_authz_effect_t effect) {
    char res_pat[ISURUS_AUTHZ_MAX_NAME];
    char act_pat[ISURUS_AUTHZ_MAX_NAME];
    isurus_authz_err_t err;
    int role_idx;
    isurus_authz_perm_t *perm;

    if (store == NULL || isurus_authz_str_empty(tenant_id) ||
        isurus_authz_str_empty(role_name)) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    if (effect != ISURUS_AUTHZ_EFFECT_ALLOW && effect != ISURUS_AUTHZ_EFFECT_DENY) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }

    err = isurus_authz_split_perm(perm_pattern, res_pat, sizeof(res_pat),
                                  act_pat, sizeof(act_pat));
    if (err != ISURUS_AUTHZ_OK) {
        return err;
    }

    role_idx = isurus_authz_ensure_role(store, tenant_id, role_name);
    if (role_idx < 0) {
        return (isurus_authz_err_t)role_idx;
    }

    if (store->perm_count >= ISURUS_AUTHZ_MAX_PERMS) {
        return ISURUS_AUTHZ_ERR_FULL;
    }

    perm = &store->perms[store->perm_count++];
    isurus_authz_str_copy(perm->tenant_id, sizeof(perm->tenant_id), tenant_id);
    isurus_authz_str_copy(perm->role_name, sizeof(perm->role_name), role_name);
    isurus_authz_str_copy(perm->resource_pattern,
                          sizeof(perm->resource_pattern), res_pat);
    isurus_authz_str_copy(perm->action_pattern,
                          sizeof(perm->action_pattern), act_pat);
    perm->effect = effect;
    return ISURUS_AUTHZ_OK;
}

/* ------------------------------------------------------------------------- */
/* ABAC: rule registration and predicate evaluation                          */
/* ------------------------------------------------------------------------- */

static inline isurus_authz_err_t isurus_authz_add_abac_rule(
    isurus_authz_store_t *store,
    const char *rule_id,
    const char *tenant_id,
    isurus_authz_effect_t effect,
    const char *resource_pattern,
    const char *action_pattern,
    size_t *out_rule_idx) {
    isurus_abac_rule_t *rule;
    size_t idx;

    if (store == NULL || isurus_authz_str_empty(rule_id) ||
        isurus_authz_str_empty(tenant_id) ||
        isurus_authz_str_empty(resource_pattern) ||
        isurus_authz_str_empty(action_pattern)) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    if (effect != ISURUS_AUTHZ_EFFECT_ALLOW && effect != ISURUS_AUTHZ_EFFECT_DENY) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    if (store->rule_count >= ISURUS_AUTHZ_MAX_RULES) {
        return ISURUS_AUTHZ_ERR_FULL;
    }

    idx = store->rule_count++;
    rule = &store->rules[idx];
    memset(rule, 0, sizeof(*rule));
    isurus_authz_str_copy(rule->rule_id, sizeof(rule->rule_id), rule_id);
    isurus_authz_str_copy(rule->tenant_id, sizeof(rule->tenant_id), tenant_id);
    rule->effect = effect;
    isurus_authz_str_copy(rule->resource_pattern,
                          sizeof(rule->resource_pattern), resource_pattern);
    isurus_authz_str_copy(rule->action_pattern,
                          sizeof(rule->action_pattern), action_pattern);
    rule->enabled = true;

    if (out_rule_idx != NULL) {
        *out_rule_idx = idx;
    }
    return ISURUS_AUTHZ_OK;
}

static inline isurus_authz_err_t isurus_authz_rule_add_pred(
    isurus_authz_store_t *store,
    size_t rule_idx,
    isurus_attr_src_t source,
    isurus_abac_op_t op,
    const char *attr_key,
    const char *expected) {
    isurus_abac_rule_t *rule;
    isurus_abac_pred_t *pred;

    if (store == NULL || rule_idx >= store->rule_count) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }
    if (op != ISURUS_ABAC_OP_OWNER_MATCH &&
        (isurus_authz_str_empty(attr_key) || expected == NULL)) {
        return ISURUS_AUTHZ_ERR_INVALID_ARG;
    }

    rule = &store->rules[rule_idx];
    if (rule->pred_count >= ISURUS_AUTHZ_MAX_PREDS) {
        return ISURUS_AUTHZ_ERR_FULL;
    }

    pred = &rule->preds[rule->pred_count++];
    pred->source = source;
    pred->op = op;
    isurus_authz_str_copy(pred->attr_key, sizeof(pred->attr_key), attr_key);
    isurus_authz_str_copy(pred->expected, sizeof(pred->expected), expected);
    return ISURUS_AUTHZ_OK;
}

static inline bool isurus_authz_eval_pred(const isurus_abac_pred_t *pred,
                                          const isurus_authz_subject_t *subject,
                                          const isurus_authz_resource_t *resource,
                                          const isurus_authz_env_t *env) {
    const char *actual = NULL;

    if (pred->op == ISURUS_ABAC_OP_OWNER_MATCH) {
        if (isurus_authz_str_empty(subject->user_id) ||
            isurus_authz_str_empty(resource->owner_id)) {
            return false;
        }
        return (strcmp(subject->user_id, resource->owner_id) == 0);
    }

    switch (pred->source) {
        case ISURUS_ATTR_SRC_SUBJECT:
            actual = isurus_authz_find_attr(subject->attrs,
                                            subject->attr_count,
                                            pred->attr_key);
            break;
        case ISURUS_ATTR_SRC_RESOURCE:
            actual = isurus_authz_find_attr(resource->attrs,
                                            resource->attr_count,
                                            pred->attr_key);
            break;
        case ISURUS_ATTR_SRC_ENV:
            if (env != NULL) {
                actual = isurus_authz_find_attr(env->attrs,
                                                env->attr_count,
                                                pred->attr_key);
            }
            break;
        default:
            return false;
    }

    if (actual == NULL) {
        return false;
    }

    switch (pred->op) {
        case ISURUS_ABAC_OP_EQ:
            return (strcmp(actual, pred->expected) == 0);
        case ISURUS_ABAC_OP_NEQ:
            return (strcmp(actual, pred->expected) != 0);
        case ISURUS_ABAC_OP_PREFIX:
            return (strncmp(actual, pred->expected, strlen(pred->expected)) == 0);
        case ISURUS_ABAC_OP_IN_CSV:
            return isurus_authz_csv_contains(pred->expected, actual);
        case ISURUS_ABAC_OP_OWNER_MATCH:
        default:
            return false;
    }
}

/* ------------------------------------------------------------------------- */
/* Policy Decision Point (PDP)                                               */
/* ------------------------------------------------------------------------- */

static inline void isurus_authz_collect_role_closure(
    const isurus_authz_store_t *store,
    size_t role_idx,
    uint8_t active_roles[ISURUS_AUTHZ_MAX_ROLES]) {
    size_t i;
    if (role_idx >= store->role_count || active_roles[role_idx]) {
        return;
    }
    active_roles[role_idx] = 1u;
    for (i = 0u; i < store->roles[role_idx].parent_count; i++) {
        isurus_authz_collect_role_closure(store,
                                          store->roles[role_idx].parent_indices[i],
                                          active_roles);
    }
}

static inline isurus_authz_decision_t isurus_authz_evaluate(
    const isurus_authz_store_t *store,
    const isurus_authz_subject_t *subject,
    const isurus_authz_resource_t *resource,
    const char *action,
    const isurus_authz_env_t *env) {
    isurus_authz_decision_t dec;
    uint8_t active_roles[ISURUS_AUTHZ_MAX_ROLES];
    bool rbac_allow = false;
    bool rbac_deny = false;
    bool abac_allow = false;
    bool abac_deny = false;
    char rbac_allow_role[ISURUS_AUTHZ_MAX_NAME];
    char rbac_deny_role[ISURUS_AUTHZ_MAX_NAME];
    char abac_allow_rule[ISURUS_AUTHZ_MAX_ID];
    char abac_deny_rule[ISURUS_AUTHZ_MAX_ID];
    char buf[256];
    const char *eval_tenant;
    size_t i;
    size_t j;

    memset(&dec, 0, sizeof(dec));
    rbac_allow_role[0] = '\0';
    rbac_deny_role[0] = '\0';
    abac_allow_rule[0] = '\0';
    abac_deny_rule[0] = '\0';

    if (store == NULL || subject == NULL || resource == NULL ||
        isurus_authz_str_empty(action) ||
        isurus_authz_str_empty(resource->resource_name) ||
        isurus_authz_str_empty(resource->tenant_id) ||
        (!subject->is_super_tenant && isurus_authz_str_empty(subject->tenant_id))) {
        dec.allowed = false;
        dec.reason_code = ISURUS_AUTHZ_DENY_INVALID_INPUT;
        isurus_authz_str_copy(dec.audit_trace, sizeof(dec.audit_trace),
                              "input=invalid -> DENY_INVALID_INPUT");
        return dec;
    }

    /* Step 1: Strict fail-closed tenant isolation boundary. */
    if (!subject->is_super_tenant &&
        strcmp(subject->tenant_id, resource->tenant_id) != 0) {
        dec.allowed = false;
        dec.reason_code = ISURUS_AUTHZ_DENY_TENANT_MISMATCH;
        snprintf(dec.audit_trace, sizeof(dec.audit_trace),
                 "tenant_check=FAIL(subj=%s,res=%s) -> DENY_TENANT_MISMATCH",
                 subject->tenant_id, resource->tenant_id);
        return dec;
    }

    eval_tenant = resource->tenant_id;
    snprintf(buf, sizeof(buf),
             "tenant_check=OK(subj=%s,res=%s,super=%d); ",
             subject->tenant_id[0] ? subject->tenant_id : "-",
             resource->tenant_id,
             subject->is_super_tenant ? 1 : 0);
    isurus_authz_trace_append(&dec, buf);

    /* Step 2: Expand RBAC role hierarchy within target tenant. */
    memset(active_roles, 0, sizeof(active_roles));
    for (i = 0u; i < subject->role_count; i++) {
        int role_idx = isurus_authz_find_role(store, eval_tenant, subject->roles[i]);
        if (role_idx >= 0) {
            isurus_authz_collect_role_closure(store, (size_t)role_idx, active_roles);
        }
    }

    /* Evaluate all RBAC permission grants for active roles. */
    for (i = 0u; i < store->perm_count; i++) {
        const isurus_authz_perm_t *perm = &store->perms[i];
        int role_idx;

        if (strcmp(perm->tenant_id, eval_tenant) != 0) {
            continue;
        }
        role_idx = isurus_authz_find_role(store, eval_tenant, perm->role_name);
        if (role_idx < 0 || !active_roles[role_idx]) {
            continue;
        }
        if (!isurus_authz_glob_match(perm->resource_pattern, resource->resource_name) ||
            !isurus_authz_glob_match(perm->action_pattern, action)) {
            continue;
        }

        if (perm->effect == ISURUS_AUTHZ_EFFECT_DENY && !rbac_deny) {
            rbac_deny = true;
            isurus_authz_str_copy(rbac_deny_role, sizeof(rbac_deny_role),
                                  perm->role_name);
        } else if (perm->effect == ISURUS_AUTHZ_EFFECT_ALLOW && !rbac_allow) {
            rbac_allow = true;
            isurus_authz_str_copy(rbac_allow_role, sizeof(rbac_allow_role),
                                  perm->role_name);
        }
    }

    /* Step 3: Evaluate ABAC policy rules (matching tenant or global "*"). */
    for (i = 0u; i < store->rule_count; i++) {
        const isurus_abac_rule_t *rule = &store->rules[i];
        bool all_match = true;

        if (!rule->enabled) {
            continue;
        }
        if (strcmp(rule->tenant_id, eval_tenant) != 0 &&
            strcmp(rule->tenant_id, "*") != 0) {
            continue;
        }
        if (!isurus_authz_glob_match(rule->resource_pattern, resource->resource_name) ||
            !isurus_authz_glob_match(rule->action_pattern, action)) {
            continue;
        }

        for (j = 0u; j < rule->pred_count; j++) {
            if (!isurus_authz_eval_pred(&rule->preds[j], subject, resource, env)) {
                all_match = false;
                break;
            }
        }
        if (!all_match) {
            continue;
        }

        if (rule->effect == ISURUS_AUTHZ_EFFECT_DENY && !abac_deny) {
            abac_deny = true;
            isurus_authz_str_copy(abac_deny_rule, sizeof(abac_deny_rule),
                                  rule->rule_id);
        } else if (rule->effect == ISURUS_AUTHZ_EFFECT_ALLOW && !abac_allow) {
            abac_allow = true;
            isurus_authz_str_copy(abac_allow_rule, sizeof(abac_allow_rule),
                                  rule->rule_id);
        }
    }

    /* Step 4: Deny-overrides-allow precedence (default deny). */
    if (abac_deny) {
        dec.allowed = false;
        dec.reason_code = ISURUS_AUTHZ_DENY_EXPLICIT_ABAC;
        isurus_authz_str_copy(dec.matched_rule_id, sizeof(dec.matched_rule_id),
                              abac_deny_rule);
        snprintf(buf, sizeof(buf), "rbac=%s abac=DENY(%s) -> %s",
                 rbac_deny ? "DENY" : (rbac_allow ? "ALLOW" : "NONE"),
                 abac_deny_rule,
                 isurus_authz_reason_name(dec.reason_code));
    } else if (rbac_deny) {
        dec.allowed = false;
        dec.reason_code = ISURUS_AUTHZ_DENY_EXPLICIT_RBAC;
        isurus_authz_str_copy(dec.matched_role, sizeof(dec.matched_role),
                              rbac_deny_role);
        snprintf(buf, sizeof(buf), "rbac=DENY(%s) abac=%s -> %s",
                 rbac_deny_role,
                 abac_allow ? "ALLOW" : "NONE",
                 isurus_authz_reason_name(dec.reason_code));
    } else if (abac_allow) {
        dec.allowed = true;
        dec.reason_code = ISURUS_AUTHZ_ALLOW_ABAC;
        isurus_authz_str_copy(dec.matched_rule_id, sizeof(dec.matched_rule_id),
                              abac_allow_rule);
        snprintf(buf, sizeof(buf), "rbac=%s abac=ALLOW(%s) -> %s",
                 rbac_allow ? "ALLOW" : "NONE",
                 abac_allow_rule,
                 isurus_authz_reason_name(dec.reason_code));
    } else if (rbac_allow) {
        dec.allowed = true;
        dec.reason_code = ISURUS_AUTHZ_ALLOW_RBAC;
        isurus_authz_str_copy(dec.matched_role, sizeof(dec.matched_role),
                              rbac_allow_role);
        snprintf(buf, sizeof(buf), "rbac=ALLOW(%s) abac=NONE -> %s",
                 rbac_allow_role,
                 isurus_authz_reason_name(dec.reason_code));
    } else {
        dec.allowed = false;
        dec.reason_code = ISURUS_AUTHZ_DENY_DEFAULT;
        snprintf(buf, sizeof(buf), "rbac=NONE abac=NONE -> %s",
                 isurus_authz_reason_name(dec.reason_code));
    }

    isurus_authz_trace_append(&dec, buf);
    return dec;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_RBAC_ABAC_H */
