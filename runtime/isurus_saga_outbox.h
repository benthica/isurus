#ifndef ISURUS_SAGA_OUTBOX_H
#define ISURUS_SAGA_OUTBOX_H

/*
 * isurus_saga_outbox.h — Self-contained, strict ISO C99 Saga Workflow
 * Orchestrator and Transactional Outbox Engine (zero external dependencies).
 *
 * Part of benthica/isurus Wave 6 #59.
 * Co-includable with runtime/isurus_rt.h.
 *
 * Components:
 *   1. Saga Orchestrator
 *      - Register ordered steps (name, action_fn, compensate_fn)
 *      - Execute forward; on any step k failure, automatically execute
 *        compensations in strict reverse order (k - 1 .. 0)
 *      - Record per-step status (PENDING, COMPLETED, FAILED, COMPENSATED,
 *        COMPENSATION_FAILED)
 *      - Return final saga outcome (SUCCEEDED, ROLLED_BACK,
 *        PARTIAL_ROLLBACK_ERROR)
 *
 *   2. Transactional Outbox Engine
 *      - Bounded outbox store with idempotency key deduplication
 *      - State machine: PENDING -> IN_FLIGHT -> PUBLISHED
 *                       or IN_FLIGHT -> RETRY_WAIT -> (IN_FLIGHT ... | DEAD_LETTER)
 *      - Deterministic exponential backoff retry scheduling with injectable now_ms
 *      - Lease-expiry recovery for crashed relays
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants ─────────────────────────────────────────────────────────────── */

#define ISURUS_SAGA_MAX_STEPS        64
#define ISURUS_SAGA_MAX_NAME_LEN     64

#define ISURUS_OUTBOX_MAX_KEY_LEN    128
#define ISURUS_OUTBOX_MAX_TOPIC_LEN  128
#define ISURUS_OUTBOX_MAX_ERR_LEN    128

/* ── Internal Helpers ──────────────────────────────────────────────────────── */

static inline int64_t isurus_so_add_ms_sat(int64_t base, int64_t delta) {
    if (delta <= 0) {
        return base;
    }
    if (base > INT64_MAX - delta) {
        return INT64_MAX;
    }
    return base + delta;
}

static inline void isurus_so_copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t len;
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* ── 1. Saga Orchestrator ──────────────────────────────────────────────────── */

typedef enum {
    ISURUS_SAGA_OK                   =  0,
    ISURUS_SAGA_ERR_INVALID_ARG      = -1,
    ISURUS_SAGA_ERR_CAPACITY         = -2,
    ISURUS_SAGA_ERR_ALREADY_EXECUTED = -3
} isurus_saga_err_t;

typedef enum {
    ISURUS_SAGA_STEP_PENDING             = 0,
    ISURUS_SAGA_STEP_COMPLETED           = 1,
    ISURUS_SAGA_STEP_FAILED              = 2,
    ISURUS_SAGA_STEP_COMPENSATED         = 3,
    ISURUS_SAGA_STEP_COMPENSATION_FAILED = 4
} isurus_saga_step_status_t;

typedef enum {
    ISURUS_SAGA_OUTCOME_PENDING                = 0,
    ISURUS_SAGA_OUTCOME_SUCCEEDED              = 1,
    ISURUS_SAGA_OUTCOME_ROLLED_BACK            = 2,
    ISURUS_SAGA_OUTCOME_PARTIAL_ROLLBACK_ERROR = 3
} isurus_saga_outcome_t;

/* Step callback: returns 0 on success, non-zero on failure. */
typedef int (*isurus_saga_fn_t)(void *ctx);

typedef struct {
    char name[ISURUS_SAGA_MAX_NAME_LEN];
    isurus_saga_fn_t action_fn;
    isurus_saga_fn_t compensate_fn; /* Optional; NULL means no-op on rollback. */
    isurus_saga_step_status_t status;
    int action_rc;
    int compensate_rc;
} isurus_saga_step_t;

typedef struct {
    isurus_saga_step_t steps[ISURUS_SAGA_MAX_STEPS];
    size_t step_count;
    bool executed;
    isurus_saga_outcome_t outcome;
    size_t failed_step_index;
    size_t completed_count;
    size_t compensated_count;
    size_t compensation_failed_count;
} isurus_saga_t;

static inline const char *isurus_saga_step_status_str(isurus_saga_step_status_t st) {
    switch (st) {
    case ISURUS_SAGA_STEP_PENDING:             return "PENDING";
    case ISURUS_SAGA_STEP_COMPLETED:           return "COMPLETED";
    case ISURUS_SAGA_STEP_FAILED:              return "FAILED";
    case ISURUS_SAGA_STEP_COMPENSATED:         return "COMPENSATED";
    case ISURUS_SAGA_STEP_COMPENSATION_FAILED: return "COMPENSATION_FAILED";
    default:                                   return "UNKNOWN";
    }
}

static inline const char *isurus_saga_outcome_str(isurus_saga_outcome_t outcome) {
    switch (outcome) {
    case ISURUS_SAGA_OUTCOME_PENDING:                return "PENDING";
    case ISURUS_SAGA_OUTCOME_SUCCEEDED:              return "SUCCEEDED";
    case ISURUS_SAGA_OUTCOME_ROLLED_BACK:            return "ROLLED_BACK";
    case ISURUS_SAGA_OUTCOME_PARTIAL_ROLLBACK_ERROR: return "PARTIAL_ROLLBACK_ERROR";
    default:                                         return "UNKNOWN";
    }
}

static inline void isurus_saga_init(isurus_saga_t *saga) {
    if (!saga) {
        return;
    }
    memset(saga, 0, sizeof(*saga));
    saga->outcome = ISURUS_SAGA_OUTCOME_PENDING;
}

static inline void isurus_saga_reset(isurus_saga_t *saga) {
    size_t i;
    if (!saga) {
        return;
    }
    for (i = 0; i < saga->step_count; i++) {
        saga->steps[i].status = ISURUS_SAGA_STEP_PENDING;
        saga->steps[i].action_rc = 0;
        saga->steps[i].compensate_rc = 0;
    }
    saga->executed = false;
    saga->outcome = ISURUS_SAGA_OUTCOME_PENDING;
    saga->failed_step_index = 0;
    saga->completed_count = 0;
    saga->compensated_count = 0;
    saga->compensation_failed_count = 0;
}

static inline isurus_saga_err_t isurus_saga_add_step(
    isurus_saga_t *saga,
    const char *name,
    isurus_saga_fn_t action_fn,
    isurus_saga_fn_t compensate_fn
) {
    isurus_saga_step_t *step;
    if (!saga || !name || name[0] == '\0' || !action_fn) {
        return ISURUS_SAGA_ERR_INVALID_ARG;
    }
    if (saga->executed) {
        return ISURUS_SAGA_ERR_ALREADY_EXECUTED;
    }
    if (saga->step_count >= ISURUS_SAGA_MAX_STEPS) {
        return ISURUS_SAGA_ERR_CAPACITY;
    }
    step = &saga->steps[saga->step_count];
    memset(step, 0, sizeof(*step));
    isurus_so_copy_str(step->name, sizeof(step->name), name);
    step->action_fn = action_fn;
    step->compensate_fn = compensate_fn;
    step->status = ISURUS_SAGA_STEP_PENDING;
    saga->step_count++;
    return ISURUS_SAGA_OK;
}

static inline isurus_saga_outcome_t isurus_saga_execute(isurus_saga_t *saga, void *ctx) {
    size_t i;
    size_t j;
    if (!saga) {
        return ISURUS_SAGA_OUTCOME_PENDING;
    }
    if (saga->executed) {
        return saga->outcome;
    }
    saga->executed = true;
    saga->failed_step_index = 0;
    saga->completed_count = 0;
    saga->compensated_count = 0;
    saga->compensation_failed_count = 0;

    for (i = 0; i < saga->step_count; i++) {
        isurus_saga_step_t *step = &saga->steps[i];
        int rc = step->action_fn(ctx);
        step->action_rc = rc;
        if (rc == 0) {
            step->status = ISURUS_SAGA_STEP_COMPLETED;
            saga->completed_count++;
        } else {
            step->status = ISURUS_SAGA_STEP_FAILED;
            saga->failed_step_index = i;

            /* Compensate all previously completed steps in strict reverse order: i-1 .. 0. */
            j = i;
            while (j > 0) {
                isurus_saga_step_t *prev;
                j--;
                prev = &saga->steps[j];
                if (prev->compensate_fn) {
                    int crc = prev->compensate_fn(ctx);
                    prev->compensate_rc = crc;
                    if (crc == 0) {
                        prev->status = ISURUS_SAGA_STEP_COMPENSATED;
                        saga->compensated_count++;
                    } else {
                        prev->status = ISURUS_SAGA_STEP_COMPENSATION_FAILED;
                        saga->compensation_failed_count++;
                    }
                } else {
                    prev->compensate_rc = 0;
                    prev->status = ISURUS_SAGA_STEP_COMPENSATED;
                    saga->compensated_count++;
                }
            }

            if (saga->compensation_failed_count > 0) {
                saga->outcome = ISURUS_SAGA_OUTCOME_PARTIAL_ROLLBACK_ERROR;
            } else {
                saga->outcome = ISURUS_SAGA_OUTCOME_ROLLED_BACK;
            }
            return saga->outcome;
        }
    }

    saga->outcome = ISURUS_SAGA_OUTCOME_SUCCEEDED;
    return saga->outcome;
}

static inline isurus_saga_step_status_t isurus_saga_step_status(
    const isurus_saga_t *saga,
    size_t index
) {
    if (!saga || index >= saga->step_count) {
        return ISURUS_SAGA_STEP_PENDING;
    }
    return saga->steps[index].status;
}

/* ── 2. Transactional Outbox Engine ────────────────────────────────────────── */

typedef enum {
    ISURUS_OUTBOX_OK            =  0,
    ISURUS_OUTBOX_ERR_DUP       =  1, /* Idempotency key already exists. */
    ISURUS_OUTBOX_EMPTY         =  2, /* No eligible event available. */
    ISURUS_OUTBOX_DLQ           =  3, /* Event exhausted retries -> DEAD_LETTER. */
    ISURUS_OUTBOX_ERR_ARG       = -1,
    ISURUS_OUTBOX_ERR_FULL      = -2,
    ISURUS_OUTBOX_ERR_NOT_FOUND = -3,
    ISURUS_OUTBOX_ERR_BAD_STATE = -4,
    ISURUS_OUTBOX_ERR_BAD_LEASE = -5,
    ISURUS_OUTBOX_ERR_NO_MEM    = -6
} isurus_outbox_err_t;

typedef enum {
    ISURUS_OUTBOX_STATE_PENDING     = 0,
    ISURUS_OUTBOX_STATE_IN_FLIGHT   = 1,
    ISURUS_OUTBOX_STATE_PUBLISHED   = 2,
    ISURUS_OUTBOX_STATE_RETRY_WAIT  = 3,
    ISURUS_OUTBOX_STATE_DEAD_LETTER = 4
} isurus_outbox_state_t;

typedef struct {
    size_t   capacity;
    uint32_t default_max_attempts;
    int64_t  base_backoff_ms;
    int64_t  max_backoff_ms;
    int64_t  default_lease_ms;
} isurus_outbox_config_t;

typedef struct {
    uint64_t id;
    uint64_t lease_token;
    isurus_outbox_state_t state;
    uint32_t attempts;
    uint32_t max_attempts;
    int64_t  created_at_ms;
    int64_t  next_attempt_at_ms;
    int64_t  lease_expires_at_ms;
    char     idem_key[ISURUS_OUTBOX_MAX_KEY_LEN];
    char     topic[ISURUS_OUTBOX_MAX_TOPIC_LEN];
    char    *payload;
    size_t   payload_len;
    char     last_error[ISURUS_OUTBOX_MAX_ERR_LEN];
} isurus_outbox_event_t;

typedef struct {
    uint64_t    id;
    uint64_t    lease_token;
    uint32_t    attempts;
    uint32_t    max_attempts;
    int64_t     lease_expires_at_ms;
    const char *idem_key;
    const char *topic;
    const char *payload;
    size_t      payload_len;
} isurus_outbox_claim_t;

typedef struct {
    isurus_outbox_event_t *events;
    size_t   count;
    size_t   capacity;
    uint64_t next_id;
    uint64_t next_lease_token;
    uint32_t default_max_attempts;
    int64_t  base_backoff_ms;
    int64_t  max_backoff_ms;
    int64_t  default_lease_ms;
} isurus_outbox_t;

/* Relay publish callback: returns 0 on success, non-zero on failure. */
typedef int (*isurus_outbox_publish_fn)(
    void *ctx,
    const isurus_outbox_claim_t *claim,
    char *err_buf,
    size_t err_buf_len
);

static inline const char *isurus_outbox_state_str(isurus_outbox_state_t st) {
    switch (st) {
    case ISURUS_OUTBOX_STATE_PENDING:     return "PENDING";
    case ISURUS_OUTBOX_STATE_IN_FLIGHT:   return "IN_FLIGHT";
    case ISURUS_OUTBOX_STATE_PUBLISHED:   return "PUBLISHED";
    case ISURUS_OUTBOX_STATE_RETRY_WAIT:  return "RETRY_WAIT";
    case ISURUS_OUTBOX_STATE_DEAD_LETTER: return "DEAD_LETTER";
    default:                              return "UNKNOWN";
    }
}

/*
 * Computes deterministic capped exponential backoff:
 *   delay = min(max_ms, base_ms * 2^(attempt - 1)) for attempt >= 1.
 */
static inline int64_t isurus_outbox_backoff_ms(
    int64_t base_ms,
    int64_t max_ms,
    uint32_t attempt
) {
    uint64_t base;
    uint64_t ceiling;
    uint64_t delay;
    uint32_t shift;

    if (base_ms <= 0 || max_ms <= 0) {
        return 0;
    }
    if (base_ms > max_ms) {
        base_ms = max_ms;
    }
    base = (uint64_t)base_ms;
    ceiling = (uint64_t)max_ms;
    shift = (attempt > 0U) ? (attempt - 1U) : 0U;

    if (shift >= 63U) {
        return (int64_t)ceiling;
    }
    delay = base;
    while (shift > 0U && delay < ceiling) {
        if (delay > ceiling / 2ULL) {
            delay = ceiling;
            break;
        }
        delay *= 2ULL;
        shift--;
    }
    return (int64_t)delay;
}

static inline isurus_outbox_config_t isurus_outbox_default_config(size_t capacity) {
    isurus_outbox_config_t cfg;
    cfg.capacity = capacity;
    cfg.default_max_attempts = 5U;
    cfg.base_backoff_ms = 100LL;
    cfg.max_backoff_ms = 30000LL;
    cfg.default_lease_ms = 5000LL;
    return cfg;
}

static inline isurus_outbox_err_t isurus_outbox_init(
    isurus_outbox_t *ob,
    const isurus_outbox_config_t *cfg
) {
    if (!ob || !cfg || cfg->capacity == 0 || cfg->default_max_attempts == 0U) {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    if (cfg->base_backoff_ms < 0 || cfg->max_backoff_ms < 0 || cfg->default_lease_ms <= 0) {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    memset(ob, 0, sizeof(*ob));
    ob->events = (isurus_outbox_event_t *)calloc(cfg->capacity, sizeof(isurus_outbox_event_t));
    if (!ob->events) {
        return ISURUS_OUTBOX_ERR_NO_MEM;
    }
    ob->capacity = cfg->capacity;
    ob->next_id = 1ULL;
    ob->next_lease_token = 1ULL;
    ob->default_max_attempts = cfg->default_max_attempts;
    ob->base_backoff_ms = cfg->base_backoff_ms;
    ob->max_backoff_ms = cfg->max_backoff_ms;
    ob->default_lease_ms = cfg->default_lease_ms;
    return ISURUS_OUTBOX_OK;
}

static inline void isurus_outbox_destroy(isurus_outbox_t *ob) {
    size_t i;
    if (!ob) {
        return;
    }
    if (ob->events) {
        for (i = 0; i < ob->count; i++) {
            free(ob->events[i].payload);
            ob->events[i].payload = NULL;
        }
        free(ob->events);
        ob->events = NULL;
    }
    ob->count = 0;
    ob->capacity = 0;
}

static inline isurus_outbox_event_t *isurus_outbox_find_by_id_mut(
    isurus_outbox_t *ob,
    uint64_t event_id
) {
    size_t i;
    for (i = 0; i < ob->count; i++) {
        if (ob->events[i].id == event_id) {
            return &ob->events[i];
        }
    }
    return NULL;
}

static inline const isurus_outbox_event_t *isurus_outbox_get_event(
    const isurus_outbox_t *ob,
    uint64_t event_id
) {
    size_t i;
    if (!ob || !ob->events || event_id == 0ULL) {
        return NULL;
    }
    for (i = 0; i < ob->count; i++) {
        if (ob->events[i].id == event_id) {
            return &ob->events[i];
        }
    }
    return NULL;
}

static inline isurus_outbox_err_t isurus_outbox_append_event(
    isurus_outbox_t *ob,
    const char *idem_key,
    const char *topic,
    const void *payload,
    size_t payload_len,
    int64_t now_ms,
    uint64_t *out_event_id
) {
    size_t i;
    isurus_outbox_event_t *ev;
    char *copy = NULL;

    if (!ob || !ob->events || !idem_key || idem_key[0] == '\0' || !topic || topic[0] == '\0') {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    if (strlen(idem_key) >= ISURUS_OUTBOX_MAX_KEY_LEN ||
        strlen(topic) >= ISURUS_OUTBOX_MAX_TOPIC_LEN) {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    if (payload_len > 0 && !payload) {
        return ISURUS_OUTBOX_ERR_ARG;
    }

    /* Idempotency deduplication across all stored events regardless of state. */
    for (i = 0; i < ob->count; i++) {
        if (strcmp(ob->events[i].idem_key, idem_key) == 0) {
            if (out_event_id) {
                *out_event_id = ob->events[i].id;
            }
            return ISURUS_OUTBOX_ERR_DUP;
        }
    }

    if (ob->count >= ob->capacity) {
        return ISURUS_OUTBOX_ERR_FULL;
    }

    copy = (char *)malloc(payload_len + 1U);
    if (!copy) {
        return ISURUS_OUTBOX_ERR_NO_MEM;
    }
    if (payload_len > 0) {
        memcpy(copy, payload, payload_len);
    }
    copy[payload_len] = '\0';

    ev = &ob->events[ob->count];
    memset(ev, 0, sizeof(*ev));
    ev->id = ob->next_id++;
    ev->lease_token = 0ULL;
    ev->state = ISURUS_OUTBOX_STATE_PENDING;
    ev->attempts = 0U;
    ev->max_attempts = ob->default_max_attempts;
    ev->created_at_ms = now_ms;
    ev->next_attempt_at_ms = now_ms;
    ev->lease_expires_at_ms = 0LL;
    isurus_so_copy_str(ev->idem_key, sizeof(ev->idem_key), idem_key);
    isurus_so_copy_str(ev->topic, sizeof(ev->topic), topic);
    ev->payload = copy;
    ev->payload_len = payload_len;
    ob->count++;

    if (out_event_id) {
        *out_event_id = ev->id;
    }
    return ISURUS_OUTBOX_OK;
}

static inline isurus_outbox_err_t isurus_outbox_claim_next(
    isurus_outbox_t *ob,
    int64_t now_ms,
    int64_t lease_ms,
    isurus_outbox_claim_t *out_claim
) {
    size_t i;
    size_t best_idx = 0;
    bool found = false;
    isurus_outbox_event_t *ev;

    if (!ob || !ob->events || !out_claim) {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    if (lease_ms <= 0) {
        lease_ms = ob->default_lease_ms;
    }

    /* Choose eligible PENDING or RETRY_WAIT event with earliest next_attempt_at_ms, FIFO on id. */
    for (i = 0; i < ob->count; i++) {
        const isurus_outbox_event_t *cand = &ob->events[i];
        if (cand->state != ISURUS_OUTBOX_STATE_PENDING &&
            cand->state != ISURUS_OUTBOX_STATE_RETRY_WAIT) {
            continue;
        }
        if (cand->next_attempt_at_ms > now_ms) {
            continue;
        }
        if (!found ||
            cand->next_attempt_at_ms < ob->events[best_idx].next_attempt_at_ms ||
            (cand->next_attempt_at_ms == ob->events[best_idx].next_attempt_at_ms &&
             cand->id < ob->events[best_idx].id)) {
            best_idx = i;
            found = true;
        }
    }

    if (!found) {
        return ISURUS_OUTBOX_EMPTY;
    }

    ev = &ob->events[best_idx];
    ev->state = ISURUS_OUTBOX_STATE_IN_FLIGHT;
    ev->attempts++;
    ev->lease_token = ob->next_lease_token++;
    ev->lease_expires_at_ms = isurus_so_add_ms_sat(now_ms, lease_ms);

    out_claim->id = ev->id;
    out_claim->lease_token = ev->lease_token;
    out_claim->attempts = ev->attempts;
    out_claim->max_attempts = ev->max_attempts;
    out_claim->lease_expires_at_ms = ev->lease_expires_at_ms;
    out_claim->idem_key = ev->idem_key;
    out_claim->topic = ev->topic;
    out_claim->payload = ev->payload;
    out_claim->payload_len = ev->payload_len;
    return ISURUS_OUTBOX_OK;
}

static inline isurus_outbox_err_t isurus_outbox_mark_published(
    isurus_outbox_t *ob,
    uint64_t event_id,
    uint64_t lease_token
) {
    isurus_outbox_event_t *ev;
    if (!ob || !ob->events || event_id == 0ULL || lease_token == 0ULL) {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    ev = isurus_outbox_find_by_id_mut(ob, event_id);
    if (!ev) {
        return ISURUS_OUTBOX_ERR_NOT_FOUND;
    }
    if (ev->state != ISURUS_OUTBOX_STATE_IN_FLIGHT) {
        return ISURUS_OUTBOX_ERR_BAD_STATE;
    }
    if (ev->lease_token != lease_token) {
        return ISURUS_OUTBOX_ERR_BAD_LEASE;
    }
    ev->state = ISURUS_OUTBOX_STATE_PUBLISHED;
    ev->lease_token = 0ULL;
    ev->lease_expires_at_ms = 0LL;
    ev->last_error[0] = '\0';
    return ISURUS_OUTBOX_OK;
}

static inline isurus_outbox_err_t isurus_outbox_mark_failed(
    isurus_outbox_t *ob,
    uint64_t event_id,
    uint64_t lease_token,
    int64_t now_ms,
    const char *err_msg
) {
    isurus_outbox_event_t *ev;
    int64_t delay;

    if (!ob || !ob->events || event_id == 0ULL || lease_token == 0ULL) {
        return ISURUS_OUTBOX_ERR_ARG;
    }
    ev = isurus_outbox_find_by_id_mut(ob, event_id);
    if (!ev) {
        return ISURUS_OUTBOX_ERR_NOT_FOUND;
    }
    if (ev->state != ISURUS_OUTBOX_STATE_IN_FLIGHT) {
        return ISURUS_OUTBOX_ERR_BAD_STATE;
    }
    if (ev->lease_token != lease_token) {
        return ISURUS_OUTBOX_ERR_BAD_LEASE;
    }

    isurus_so_copy_str(ev->last_error, sizeof(ev->last_error), err_msg);
    ev->lease_token = 0ULL;
    ev->lease_expires_at_ms = 0LL;

    if (ev->attempts >= ev->max_attempts) {
        ev->state = ISURUS_OUTBOX_STATE_DEAD_LETTER;
        return ISURUS_OUTBOX_DLQ;
    }

    delay = isurus_outbox_backoff_ms(ob->base_backoff_ms, ob->max_backoff_ms, ev->attempts);
    ev->next_attempt_at_ms = isurus_so_add_ms_sat(now_ms, delay);
    ev->state = ISURUS_OUTBOX_STATE_RETRY_WAIT;
    return ISURUS_OUTBOX_OK;
}

/*
 * Recovers IN_FLIGHT events whose lease has expired (lease_expires_at_ms <= now_ms).
 * Exhausted events move to DEAD_LETTER; others move to RETRY_WAIT with
 * next_attempt_at_ms = now_ms so a healthy relay can immediately reclaim them.
 */
static inline size_t isurus_outbox_recover_expired_leases(
    isurus_outbox_t *ob,
    int64_t now_ms
) {
    size_t i;
    size_t recovered = 0;

    if (!ob || !ob->events) {
        return 0;
    }
    for (i = 0; i < ob->count; i++) {
        isurus_outbox_event_t *ev = &ob->events[i];
        if (ev->state != ISURUS_OUTBOX_STATE_IN_FLIGHT) {
            continue;
        }
        if (ev->lease_expires_at_ms > now_ms) {
            continue;
        }
        ev->lease_token = 0ULL;
        ev->lease_expires_at_ms = 0LL;
        if (ev->attempts >= ev->max_attempts) {
            ev->state = ISURUS_OUTBOX_STATE_DEAD_LETTER;
            isurus_so_copy_str(ev->last_error, sizeof(ev->last_error),
                               "lease expired (max attempts reached)");
        } else {
            ev->state = ISURUS_OUTBOX_STATE_RETRY_WAIT;
            ev->next_attempt_at_ms = now_ms;
            isurus_so_copy_str(ev->last_error, sizeof(ev->last_error),
                               "lease expired");
        }
        recovered++;
    }
    return recovered;
}

static inline size_t isurus_outbox_count_by_state(
    const isurus_outbox_t *ob,
    isurus_outbox_state_t state
) {
    size_t i;
    size_t n = 0;
    if (!ob || !ob->events) {
        return 0;
    }
    for (i = 0; i < ob->count; i++) {
        if (ob->events[i].state == state) {
            n++;
        }
    }
    return n;
}

static inline size_t isurus_outbox_relay_step(
    isurus_outbox_t *ob,
    int64_t now_ms,
    int64_t lease_ms,
    isurus_outbox_publish_fn pub_fn,
    void *ctx,
    size_t max_batch
) {
    size_t processed = 0;
    isurus_outbox_claim_t claim;
    char err_buf[ISURUS_OUTBOX_MAX_ERR_LEN];

    if (!ob || !ob->events || !pub_fn || max_batch == 0) {
        return 0;
    }

    (void)isurus_outbox_recover_expired_leases(ob, now_ms);

    while (processed < max_batch) {
        isurus_outbox_err_t rc = isurus_outbox_claim_next(ob, now_ms, lease_ms, &claim);
        int pub_rc;
        if (rc != ISURUS_OUTBOX_OK) {
            break;
        }
        err_buf[0] = '\0';
        pub_rc = pub_fn(ctx, &claim, err_buf, sizeof(err_buf));
        if (pub_rc == 0) {
            (void)isurus_outbox_mark_published(ob, claim.id, claim.lease_token);
        } else {
            (void)isurus_outbox_mark_failed(
                ob, claim.id, claim.lease_token, now_ms,
                err_buf[0] != '\0' ? err_buf : "publish failed"
            );
        }
        processed++;
    }
    return processed;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_SAGA_OUTBOX_H */
