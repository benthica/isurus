#ifndef ISURUS_GATEWAY_CORE_H
#define ISURUS_GATEWAY_CORE_H

/*
 * Turnkey Product 1: Isurus API Gateway & Edge Proxy (products/isurus-gateway)
 *
 * Strict ISO C99, header-only core, all static inline, zero external deps,
 * NO -lm required. Wires together:
 *   - runtime/isurus_config.h            (12-factor config & secret wiping)
 *   - runtime/isurus_jwt_jwks.h          (RFC 7519 JWT HS256 / Ed25519 + JWKS)
 *   - runtime/isurus_ratelimit_cb.h      (thread-safe token-bucket rate limiter)
 *   - runtime/isurus_rbac_abac.h         (multi-tenant RBAC + ABAC policy engine)
 *   - runtime/isurus_metrics.h           (Prometheus counter registry & exposition)
 *   - runtime/isurus_log_otel.h          (PII-redacted JSON logs + W3C traceparent)
 *   - runtime/isurus_json_schema_patch.h (JSON Schema validation + RFC 9457 Problem Details)
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "isurus_config.h"
#include "isurus_json_schema_patch.h"
#include "isurus_jwt_jwks.h"
#include "isurus_log_otel.h"
#include "isurus_metrics.h"
#include "isurus_ratelimit_cb.h"
#include "isurus_rbac_abac.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_GW_MAX_ORDERS      64u
#define ISURUS_GW_RESP_BODY_CAP   16384u
#define ISURUS_GW_MAX_HDR_VAL     512u
#define ISURUS_GW_DEFAULT_PORT    8080
#define ISURUS_GW_DEFAULT_ISS     "https://auth.isurus.local"
#define ISURUS_GW_DEFAULT_AUD     "isurus-gateway"
#define ISURUS_GW_DEFAULT_HS_KID  "gw-hs256-1"
#define ISURUS_GW_DEFAULT_ED_KID  "gw-ed25519-1"
#define ISURUS_GW_DEFAULT_SECRET  "isurus-gateway-dev-hmac-secret-32b!"

/* ---- In-memory order record ---- */

typedef struct {
    int    active;
    char   id[64];
    char   tenant_id[64];
    char   owner_id[64];
    char   item[128];
    int64_t amount_cents;
    char   currency[8];
} isurus_gw_order_t;

/* ---- HTTP request / response abstractions ---- */

typedef struct {
    char        method[16];
    char        path[256];
    char        authorization[ISURUS_GW_MAX_HDR_VAL];
    char        tenant_id[64];
    char        role[64];
    char        traceparent[ISURUS_TRACEPARENT_BUF_LEN];
    char        content_type[128];
    char        client_ip[64];
    const char *body;
    size_t      body_len;
    int64_t     now_ms;     /* 0 => use system wall clock */
} isurus_gw_request_t;

typedef struct {
    int    status;
    char   reason[32];
    char   content_type[64];
    char   traceparent[ISURUS_TRACEPARENT_BUF_LEN];
    int    retry_after_sec;
    int    rate_limit_remaining;
    char   body[ISURUS_GW_RESP_BODY_CAP];
    size_t body_len;
} isurus_gw_response_t;

/* ---- Gateway runtime state ---- */

typedef struct {
    isurus_cfg_t          cfg;
    isurus_jwks_keyring   keyring;
    isurus_authz_store_t  authz;
    isurus_token_bucket  *limiter;
    isurus_metrics_reg_t  metrics;
    isurus_metric_t      *m_requests_total;
    isurus_metric_t      *m_errors_total;
    isurus_metric_t      *m_auth_failures_total;
    isurus_metric_t      *m_ratelimited_total;
    isurus_logger_t       logger;
    isurus_log_ring_t     log_ring;
    char                 *log_ring_buf;
    isurus_jsp_value_t   *order_schema;
    isurus_gw_order_t     orders[ISURUS_GW_MAX_ORDERS];
    size_t                order_count;
    int                   port;
    const char           *expected_iss;
    const char           *expected_aud;
    uint8_t               hs256_secret[64];
    size_t                hs256_secret_len;
    uint8_t               ed25519_seed[32];
    uint8_t               ed25519_pk[32];
    int                   emit_stderr_logs;
    int                   initialized;
} isurus_gw_state_t;

/* ---- Internal helpers ---- */

static inline void isurus_gw_copy_str(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline int isurus_gw_ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') return c + ('a' - 'A');
    return c;
}

static inline int isurus_gw_ieq_n(const char *a, const char *b, size_t n) {
    size_t i;
    for (i = 0u; i < n; i++) {
        if (isurus_gw_ascii_tolower((unsigned char)a[i]) !=
            isurus_gw_ascii_tolower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

static inline int64_t isurus_gw_resolve_now_ms(const isurus_gw_request_t *req) {
    if (req && req->now_ms > 0) return req->now_ms;
    return (int64_t)time(NULL) * 1000;
}

static inline void isurus_gw_log_sink(isurus_log_level_t level,
                                      const char *json_line,
                                      size_t len,
                                      void *user_data) {
    isurus_gw_state_t *gw = (isurus_gw_state_t *)user_data;
    (void)level;
    if (gw && gw->emit_stderr_logs && json_line && len > 0u) {
        (void)fwrite(json_line, 1u, len, stderr);
        if (json_line[len - 1u] != '\n') {
            (void)fputc('\n', stderr);
        }
    }
}

static inline const char *isurus_gw_openapi_spec(void) {
    return
        "{"
        "\"openapi\":\"3.1.0\","
        "\"info\":{\"title\":\"Isurus API Gateway\",\"version\":\"1.0.0\"},"
        "\"paths\":{"
          "\"/healthz\":{\"get\":{\"summary\":\"Liveness probe\",\"responses\":{\"200\":{\"description\":\"OK\"}}}},"
          "\"/readyz\":{\"get\":{\"summary\":\"Readiness probe\",\"responses\":{\"200\":{\"description\":\"Ready\"}}}},"
          "\"/metrics\":{\"get\":{\"summary\":\"Prometheus metrics exposition\",\"responses\":{\"200\":{\"description\":\"Metrics\"}}}},"
          "\"/openapi.json\":{\"get\":{\"summary\":\"OpenAPI 3.1 document\",\"responses\":{\"200\":{\"description\":\"Spec\"}}}},"
          "\"/v1/orders/{id}\":{\"get\":{\"summary\":\"Get order by ID\",\"security\":[{\"bearerAuth\":[]}],\"responses\":{\"200\":{\"description\":\"Order\"},\"401\":{\"description\":\"Unauthorized (RFC 9457)\"},\"403\":{\"description\":\"Forbidden (RFC 9457)\"},\"404\":{\"description\":\"Not Found (RFC 9457)\"},\"429\":{\"description\":\"Rate Limited (RFC 9457)\"}}}},"
          "\"/v1/orders\":{\"post\":{\"summary\":\"Create order\",\"security\":[{\"bearerAuth\":[]}],\"responses\":{\"201\":{\"description\":\"Created\"},\"400\":{\"description\":\"Validation Error (RFC 9457)\"},\"401\":{\"description\":\"Unauthorized (RFC 9457)\"},\"403\":{\"description\":\"Forbidden (RFC 9457)\"},\"429\":{\"description\":\"Rate Limited (RFC 9457)\"}}}}"
        "},"
        "\"components\":{\"securitySchemes\":{\"bearerAuth\":{\"type\":\"http\",\"scheme\":\"bearer\",\"bearerFormat\":\"JWT\"}}}"
        "}";
}

static inline const char *isurus_gw_order_schema_json(void) {
    return
        "{"
        "\"type\":\"object\","
        "\"required\":[\"id\",\"item\",\"amount_cents\",\"currency\"],"
        "\"additionalProperties\":false,"
        "\"properties\":{"
          "\"id\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":63},"
          "\"item\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":127},"
          "\"amount_cents\":{\"type\":\"integer\",\"minimum\":1},"
          "\"currency\":{\"type\":\"string\",\"minLength\":3,\"maxLength\":3}"
        "}"
        "}";
}

static inline void isurus_gw_set_response(isurus_gw_response_t *resp,
                                          int status,
                                          const char *reason,
                                          const char *content_type,
                                          const char *body,
                                          size_t body_len) {
    resp->status = status;
    isurus_gw_copy_str(resp->reason, sizeof(resp->reason), reason);
    isurus_gw_copy_str(resp->content_type, sizeof(resp->content_type), content_type);
    if (body_len >= ISURUS_GW_RESP_BODY_CAP) {
        body_len = ISURUS_GW_RESP_BODY_CAP - 1u;
    }
    if (body && body_len > 0u) {
        memcpy(resp->body, body, body_len);
    }
    resp->body[body_len] = '\0';
    resp->body_len = body_len;
}

static inline void isurus_gw_set_problem(isurus_gw_response_t *resp,
                                         int status,
                                         const char *reason,
                                         const char *type_uri,
                                         const char *title,
                                         const char *detail,
                                         const char *instance,
                                         const isurus_jsp_validation_t *val) {
    isurus_jsp_problem_t prob;
    size_t written = 0u;
    char buf[ISURUS_GW_RESP_BODY_CAP];

    memset(&prob, 0, sizeof(prob));
    prob.type = type_uri;
    prob.title = title;
    prob.status = status;
    prob.detail = detail;
    prob.instance = instance;
    prob.validation = val;

    if (isurus_jsp_problem_serialize(&prob, buf, sizeof(buf), &written) != ISURUS_JSP_OK) {
        int n = snprintf(buf, sizeof(buf),
                         "{\"type\":\"about:blank\",\"title\":\"%s\",\"status\":%d}",
                         title ? title : "Error", status);
        written = (n > 0 && (size_t)n < sizeof(buf)) ? (size_t)n : 0u;
    }
    isurus_gw_set_response(resp, status, reason, "application/problem+json", buf, written);
}

static inline int isurus_gw_seed_order(isurus_gw_state_t *gw,
                                       const char *id,
                                       const char *tenant_id,
                                       const char *owner_id,
                                       const char *item,
                                       int64_t amount_cents,
                                       const char *currency) {
    size_t i;
    isurus_gw_order_t *o = NULL;
    if (!gw || !id || !tenant_id) return -1;
    for (i = 0u; i < ISURUS_GW_MAX_ORDERS; i++) {
        if (gw->orders[i].active && strcmp(gw->orders[i].id, id) == 0) {
            o = &gw->orders[i];
            break;
        }
    }
    if (!o) {
        for (i = 0u; i < ISURUS_GW_MAX_ORDERS; i++) {
            if (!gw->orders[i].active) {
                o = &gw->orders[i];
                gw->order_count++;
                break;
            }
        }
    }
    if (!o) return -1;
    memset(o, 0, sizeof(*o));
    o->active = 1;
    isurus_gw_copy_str(o->id, sizeof(o->id), id);
    isurus_gw_copy_str(o->tenant_id, sizeof(o->tenant_id), tenant_id);
    isurus_gw_copy_str(o->owner_id, sizeof(o->owner_id), owner_id ? owner_id : "system");
    isurus_gw_copy_str(o->item, sizeof(o->item), item ? item : "item");
    o->amount_cents = amount_cents;
    isurus_gw_copy_str(o->currency, sizeof(o->currency), currency ? currency : "USD");
    return 0;
}

static inline const isurus_gw_order_t *isurus_gw_find_order(const isurus_gw_state_t *gw,
                                                            const char *id) {
    size_t i;
    if (!gw || !id) return NULL;
    for (i = 0u; i < ISURUS_GW_MAX_ORDERS; i++) {
        if (gw->orders[i].active && strcmp(gw->orders[i].id, id) == 0) {
            return &gw->orders[i];
        }
    }
    return NULL;
}

/* ---- Lifecycle ---- */

static inline int isurus_gw_init(isurus_gw_state_t *gw,
                                 double rate_per_sec,
                                 double burst_capacity,
                                 int emit_stderr_logs) {
    const char *env_secret = NULL;
    int64_t cfg_port = ISURUS_GW_DEFAULT_PORT;
    isurus_jsp_parse_error_t perr;
    size_t slot_count = 64u;
    size_t slot_size = 1024u;
    isurus_metric_label_t lbl_req[1]  = {{"service", "isurus-gateway"}};
    isurus_metric_label_t lbl_err[1]  = {{"service", "isurus-gateway"}};
    isurus_metric_label_t lbl_auth[1] = {{"reason", "jwt"}};
    isurus_metric_label_t lbl_rl[1]   = {{"reason", "rate_limit"}};

    if (!gw) return -1;
    memset(gw, 0, sizeof(*gw));
    gw->emit_stderr_logs = emit_stderr_logs;
    gw->expected_iss = ISURUS_GW_DEFAULT_ISS;
    gw->expected_aud = ISURUS_GW_DEFAULT_AUD;

    /* 1. 12-Factor config */
    isurus_cfg_init(&gw->cfg);
    (void)isurus_cfg_set_default(&gw->cfg, "ISURUS_GW_PORT", "8080");
    (void)isurus_cfg_set_default_secret(&gw->cfg, "ISURUS_GW_JWT_SECRET", ISURUS_GW_DEFAULT_SECRET);
    (void)isurus_cfg_load_env_var(&gw->cfg, "ISURUS_GW_PORT");
    (void)isurus_cfg_load_env_var(&gw->cfg, "ISURUS_GW_JWT_SECRET");
    if (isurus_cfg_get_i64(&gw->cfg, "ISURUS_GW_PORT", 1, 65535, &cfg_port) == ISURUS_CFG_OK) {
        gw->port = (int)cfg_port;
    } else {
        gw->port = ISURUS_GW_DEFAULT_PORT;
    }
    if (isurus_cfg_get_str(&gw->cfg, "ISURUS_GW_JWT_SECRET", &env_secret) == ISURUS_CFG_OK &&
        env_secret && env_secret[0] != '\0') {
        size_t slen = strlen(env_secret);
        if (slen > sizeof(gw->hs256_secret)) slen = sizeof(gw->hs256_secret);
        memcpy(gw->hs256_secret, env_secret, slen);
        gw->hs256_secret_len = slen;
    }

    /* 2. JWKS keyring: HS256 + Ed25519 */
    isurus_jwks_init(&gw->keyring);
    if (isurus_jwks_add_hs256(&gw->keyring, ISURUS_GW_DEFAULT_HS_KID,
                              gw->hs256_secret, gw->hs256_secret_len) != ISURUS_JWT_OK) {
        return -1;
    }
    {
        static const uint8_t seed[32] = {
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
            0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
            0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
            0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
        };
        memcpy(gw->ed25519_seed, seed, 32u);
        isurus_jwt_ed25519_keypair(gw->ed25519_pk, gw->ed25519_seed, seed);
        if (isurus_jwks_add_ed25519(&gw->keyring, ISURUS_GW_DEFAULT_ED_KID,
                                    gw->ed25519_pk) != ISURUS_JWT_OK) {
            return -1;
        }
    }

    /* 3. RBAC / ABAC policy store (tenant-isolated) */
    isurus_authz_store_init(&gw->authz);
    (void)isurus_authz_add_role(&gw->authz, "tenant-a", "reader");
    (void)isurus_authz_add_role(&gw->authz, "tenant-a", "writer");
    (void)isurus_authz_role_inherits(&gw->authz, "tenant-a", "writer", "reader");
    (void)isurus_authz_grant_role_perm(&gw->authz, "tenant-a", "reader",
                                       "orders/*:read", ISURUS_AUTHZ_EFFECT_ALLOW);
    (void)isurus_authz_grant_role_perm(&gw->authz, "tenant-a", "writer",
                                       "orders/*:write", ISURUS_AUTHZ_EFFECT_ALLOW);

    (void)isurus_authz_add_role(&gw->authz, "tenant-b", "reader");
    (void)isurus_authz_add_role(&gw->authz, "tenant-b", "writer");
    (void)isurus_authz_role_inherits(&gw->authz, "tenant-b", "writer", "reader");
    (void)isurus_authz_grant_role_perm(&gw->authz, "tenant-b", "reader",
                                       "orders/*:read", ISURUS_AUTHZ_EFFECT_ALLOW);
    (void)isurus_authz_grant_role_perm(&gw->authz, "tenant-b", "writer",
                                       "orders/*:write", ISURUS_AUTHZ_EFFECT_ALLOW);

    /* 4. Rate limiter (token bucket) */
    if (rate_per_sec <= 0.0) rate_per_sec = 5.0;
    if (burst_capacity <= 0.0) burst_capacity = 5.0;
    gw->limiter = isurus_tb_create(1024u, rate_per_sec, burst_capacity);
    if (!gw->limiter) return -1;

    /* 5. Prometheus metrics */
    if (isurus_metrics_init(&gw->metrics) != 0) return -1;
    gw->m_requests_total = isurus_metrics_counter(
        &gw->metrics, "gateway_requests_total",
        "Total HTTP requests handled by isurus-gateway", lbl_req, 1u);
    gw->m_errors_total = isurus_metrics_counter(
        &gw->metrics, "gateway_errors_total",
        "Total HTTP 4xx/5xx error responses returned by isurus-gateway", lbl_err, 1u);
    gw->m_auth_failures_total = isurus_metrics_counter(
        &gw->metrics, "gateway_auth_failures_total",
        "Total authentication failures (401)", lbl_auth, 1u);
    gw->m_ratelimited_total = isurus_metrics_counter(
        &gw->metrics, "gateway_ratelimited_total",
        "Total rate-limited requests (429)", lbl_rl, 1u);

    /* 6. Structured JSON logger + ring buffer */
    gw->log_ring_buf = (char *)calloc(slot_count, slot_size);
    if (!gw->log_ring_buf) return -1;
    if (isurus_log_init(&gw->logger, ISURUS_LOG_INFO, isurus_gw_log_sink, gw) != ISURUS_LOG_OK) {
        return -1;
    }
    if (isurus_log_ring_init(&gw->log_ring, gw->log_ring_buf, slot_count, slot_size) == ISURUS_LOG_OK) {
        isurus_log_set_ring(&gw->logger, &gw->log_ring);
    }

    /* 7. Compiled JSON Schema for POST /v1/orders */
    if (isurus_jsp_parse(isurus_gw_order_schema_json(), &gw->order_schema, &perr) != ISURUS_JSP_OK) {
        return -1;
    }

    /* 8. Seed initial orders */
    (void)isurus_gw_seed_order(gw, "ord-100", "tenant-a", "alice", "edge-appliance-s1", 129900, "USD");
    (void)isurus_gw_seed_order(gw, "ord-200", "tenant-b", "bob",   "gateway-license-pro", 49900, "USD");

    gw->initialized = 1;
    return 0;
}

static inline void isurus_gw_destroy(isurus_gw_state_t *gw) {
    if (!gw) return;
    if (gw->order_schema) {
        isurus_jsp_value_free(gw->order_schema);
        gw->order_schema = NULL;
    }
    if (gw->limiter) {
        isurus_tb_destroy(gw->limiter);
        gw->limiter = NULL;
    }
    isurus_metrics_destroy(&gw->metrics);
    isurus_log_destroy(&gw->logger);
    free(gw->log_ring_buf);
    gw->log_ring_buf = NULL;
    isurus_jwks_wipe(&gw->keyring);
    isurus_jwt_wipe(gw->hs256_secret, sizeof(gw->hs256_secret));
    isurus_jwt_wipe(gw->ed25519_seed, sizeof(gw->ed25519_seed));
    isurus_cfg_destroy(&gw->cfg);
    gw->initialized = 0;
}

/* ---- Token helper for self-test / E2E ---- */

static inline int isurus_gw_mint_hs256_token(const isurus_gw_state_t *gw,
                                             const char *sub,
                                             int64_t now_sec,
                                             int64_t ttl_sec,
                                             char *out,
                                             size_t out_cap) {
    char payload[512];
    int n = snprintf(payload, sizeof(payload),
                     "{\"iss\":\"%s\",\"aud\":\"%s\",\"sub\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
                     gw->expected_iss, gw->expected_aud, sub,
                     (long long)now_sec, (long long)(now_sec + ttl_sec));
    if (n <= 0 || (size_t)n >= sizeof(payload)) return -1;
    return isurus_jwt_sign_hs256(ISURUS_GW_DEFAULT_HS_KID,
                                 gw->hs256_secret, gw->hs256_secret_len,
                                 payload, out, out_cap, NULL);
}

static inline int isurus_gw_mint_ed25519_token(const isurus_gw_state_t *gw,
                                               const char *sub,
                                               int64_t now_sec,
                                               int64_t ttl_sec,
                                               char *out,
                                               size_t out_cap) {
    char payload[512];
    int n = snprintf(payload, sizeof(payload),
                     "{\"iss\":\"%s\",\"aud\":\"%s\",\"sub\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
                     gw->expected_iss, gw->expected_aud, sub,
                     (long long)now_sec, (long long)(now_sec + ttl_sec));
    if (n <= 0 || (size_t)n >= sizeof(payload)) return -1;
    return isurus_jwt_sign_eddsa(ISURUS_GW_DEFAULT_ED_KID,
                                 gw->ed25519_seed,
                                 payload, out, out_cap, NULL);
}

/* ---- Core request pipeline ---- */

static inline void isurus_gw_log_access(isurus_gw_state_t *gw,
                                        const isurus_gw_request_t *req,
                                        const isurus_gw_response_t *resp,
                                        const isurus_trace_ctx_t *trace,
                                        const char *sub) {
    isurus_log_field_t fields[6];
    isurus_log_level_t lvl = resp->status >= 500 ? ISURUS_LOG_ERROR :
                             resp->status >= 400 ? ISURUS_LOG_WARN  :
                                                   ISURUS_LOG_INFO;
    fields[0] = isurus_log_str("method", req->method);
    fields[1] = isurus_log_str("path", req->path);
    fields[2] = isurus_log_i64("status", (int64_t)resp->status);
    fields[3] = isurus_log_str("sub", (sub && sub[0]) ? sub : "anonymous");
    fields[4] = isurus_log_str("authorization", req->authorization[0] ? req->authorization : "");
    fields[5] = isurus_log_str("tenant", req->tenant_id[0] ? req->tenant_id : "none");
    (void)isurus_log_write(&gw->logger, lvl, trace, "http_access", fields, 6u);
}

static inline int isurus_gw_auth_check(isurus_gw_state_t *gw,
                                       const isurus_gw_request_t *req,
                                       isurus_gw_response_t *resp,
                                       isurus_jwt_claims *claims_out,
                                       int64_t now_ms) {
    const char *auth = req->authorization;
    const char *tok;
    isurus_jwt_validate_opts opts;
    isurus_jwt_header hdr;
    int rc;

    if (!auth || !isurus_gw_ieq_n(auth, "Bearer ", 7u) || auth[7] == '\0') {
        if (gw->m_auth_failures_total) (void)isurus_counter_inc(gw->m_auth_failures_total);
        isurus_gw_set_problem(resp, 401, "Unauthorized",
                              "https://isurus.local/problems/unauthorized",
                              "Unauthorized",
                              "Missing or malformed Bearer Authorization header",
                              req->path, NULL);
        return -1;
    }
    tok = auth + 7u;
    memset(&opts, 0, sizeof(opts));
    opts.now_sec = now_ms / 1000;
    opts.clock_skew_sec = 30;
    opts.required_iss = gw->expected_iss;
    opts.required_aud = gw->expected_aud;
    opts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_HS256 | ISURUS_JWT_ALG_MASK_EDDSA;
    opts.require_exp = 1;
    opts.require_kid = 1;

    rc = isurus_jwt_validate(tok, strlen(tok), &gw->keyring, &opts, &hdr, claims_out);
    if (rc != ISURUS_JWT_OK) {
        if (gw->m_auth_failures_total) (void)isurus_counter_inc(gw->m_auth_failures_total);
        isurus_gw_set_problem(resp, 401, "Unauthorized",
                              "https://isurus.local/problems/invalid-token",
                              "Unauthorized",
                              isurus_jwt_strerror(rc),
                              req->path, NULL);
        return -1;
    }
    return 0;
}

static inline int isurus_gw_ratelimit_check(isurus_gw_state_t *gw,
                                            const isurus_gw_request_t *req,
                                            isurus_gw_response_t *resp,
                                            const char *key,
                                            int64_t now_ms) {
    isurus_tb_result rl;
    int rc;
    memset(&rl, 0, sizeof(rl));
    rc = isurus_tb_allow(gw->limiter, key, 1.0, now_ms, &rl);
    if (rc == ISURUS_RLCB_ERR) {
        return 0;
    }
    resp->rate_limit_remaining = rl.remaining > 0.0 ? (int)rl.remaining : 0;
    if (rc == ISURUS_RLCB_DENIED || !rl.allowed) {
        int sec = rl.retry_after_ms > 0 ? (int)((rl.retry_after_ms + 999) / 1000) : 1;
        resp->retry_after_sec = sec;
        if (gw->m_ratelimited_total) (void)isurus_counter_inc(gw->m_ratelimited_total);
        isurus_gw_set_problem(resp, 429, "Too Many Requests",
                              "https://isurus.local/problems/rate-limited",
                              "Too Many Requests",
                              "Token-bucket rate limit exceeded",
                              req->path, NULL);
        return -1;
    }
    return 0;
}

static inline int isurus_gw_authz_check(isurus_gw_state_t *gw,
                                        const isurus_gw_request_t *req,
                                        isurus_gw_response_t *resp,
                                        const char *sub,
                                        const char *res_tenant,
                                        const char *res_name,
                                        const char *action) {
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_env_t env;
    isurus_authz_decision_t dec;
    const char *subj_tenant = req->tenant_id[0] ? req->tenant_id : "tenant-a";
    const char *role = req->role[0] ? req->role : "writer";

    isurus_authz_subject_init(&subj, subj_tenant, sub, false);
    (void)isurus_authz_subject_add_role(&subj, role);
    isurus_authz_resource_init(&res, res_tenant, res_name, sub);
    isurus_authz_env_init(&env);

    dec = isurus_authz_evaluate(&gw->authz, &subj, &res, action, &env);
    if (!dec.allowed) {
        isurus_gw_set_problem(resp, 403, "Forbidden",
                              "https://isurus.local/problems/forbidden",
                              "Forbidden",
                              isurus_authz_reason_name(dec.reason_code),
                              req->path, NULL);
        return -1;
    }
    return 0;
}

static inline void isurus_gw_handle_request(isurus_gw_state_t *gw,
                                            const isurus_gw_request_t *req,
                                            isurus_gw_response_t *resp) {
    isurus_trace_ctx_t trace;
    int64_t now_ms;
    const char *sub_for_log = "anonymous";
    isurus_jwt_claims claims;

    memset(resp, 0, sizeof(*resp));
    resp->retry_after_sec = 0;
    resp->rate_limit_remaining = -1;
    now_ms = isurus_gw_resolve_now_ms(req);

    if (req->traceparent[0] != '\0' && isurus_trace_parse(req->traceparent, &trace) == ISURUS_LOG_OK) {
        /* keep incoming W3C traceparent */
    } else {
        (void)isurus_trace_new(&trace, 0x01u);
    }
    (void)isurus_trace_format(&trace, resp->traceparent);

    if (gw->m_requests_total) (void)isurus_counter_inc(gw->m_requests_total);

    /* Public endpoints */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/healthz") == 0) {
        const char *b = "{\"status\":\"ok\"}";
        isurus_gw_set_response(resp, 200, "OK", "application/json", b, strlen(b));
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/readyz") == 0) {
        char b[128];
        int n = snprintf(b, sizeof(b), "{\"status\":\"ready\",\"jwks_keys\":%lu,\"orders\":%lu}",
                         (unsigned long)gw->keyring.count, (unsigned long)gw->order_count);
        isurus_gw_set_response(resp, 200, "OK", "application/json", b, n > 0 ? (size_t)n : 0u);
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/metrics") == 0) {
        char b[ISURUS_GW_RESP_BODY_CAP];
        size_t n = isurus_metrics_render(&gw->metrics, b, sizeof(b));
        if (n >= sizeof(b)) n = sizeof(b) - 1u;
        isurus_gw_set_response(resp, 200, "OK", "text/plain; version=0.0.4", b, n);
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/openapi.json") == 0) {
        const char *spec = isurus_gw_openapi_spec();
        isurus_gw_set_response(resp, 200, "OK", "application/json", spec, strlen(spec));
    } else if (strcmp(req->method, "GET") == 0 && strncmp(req->path, "/v1/orders/", 11u) == 0) {
        const char *order_id = req->path + 11u;
        const isurus_gw_order_t *ord;
        char rl_key[192];
        char res_name[128];

        if (isurus_gw_auth_check(gw, req, resp, &claims, now_ms) == 0) {
            sub_for_log = claims.has_sub ? claims.sub : "unknown";
            snprintf(rl_key, sizeof(rl_key), "tenant:%s", req->tenant_id[0] ? req->tenant_id : sub_for_log);
            if (isurus_gw_ratelimit_check(gw, req, resp, rl_key, now_ms) == 0) {
                ord = isurus_gw_find_order(gw, order_id);
                if (!ord) {
                    isurus_gw_set_problem(resp, 404, "Not Found",
                                          "https://isurus.local/problems/not-found",
                                          "Not Found", "Order not found", req->path, NULL);
                } else {
                    snprintf(res_name, sizeof(res_name), "orders/%s", ord->id);
                    if (isurus_gw_authz_check(gw, req, resp, sub_for_log,
                                              ord->tenant_id, res_name, "read") == 0) {
                        char b[512];
                        int n = snprintf(b, sizeof(b),
                                         "{\"id\":\"%s\",\"tenant_id\":\"%s\",\"owner_id\":\"%s\","
                                         "\"item\":\"%s\",\"amount_cents\":%lld,\"currency\":\"%s\"}",
                                         ord->id, ord->tenant_id, ord->owner_id,
                                         ord->item, (long long)ord->amount_cents, ord->currency);
                        isurus_gw_set_response(resp, 200, "OK", "application/json",
                                               b, n > 0 ? (size_t)n : 0u);
                    }
                }
            }
        }
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/v1/orders") == 0) {
        char rl_key[128];
        const char *tenant = req->tenant_id[0] ? req->tenant_id : "tenant-a";

        if (isurus_gw_auth_check(gw, req, resp, &claims, now_ms) == 0) {
            sub_for_log = claims.has_sub ? claims.sub : "unknown";
            snprintf(rl_key, sizeof(rl_key), "tenant:%s", tenant);
            if (isurus_gw_ratelimit_check(gw, req, resp, rl_key, now_ms) == 0 &&
                isurus_gw_authz_check(gw, req, resp, sub_for_log, tenant, "orders/new", "write") == 0) {
                isurus_jsp_value_t *doc = NULL;
                isurus_jsp_parse_error_t perr;
                isurus_jsp_validation_t val;

                if (!req->body || req->body_len == 0u ||
                    isurus_jsp_parse_n(req->body, req->body_len, &doc, &perr) != ISURUS_JSP_OK) {
                    isurus_gw_set_problem(resp, 400, "Bad Request",
                                          "https://isurus.local/problems/invalid-json",
                                          "Invalid JSON",
                                          "Request body must be valid JSON",
                                          req->path, NULL);
                } else {
                    if (isurus_jsp_validate(gw->order_schema, doc, &val) != ISURUS_JSP_OK) {
                        isurus_gw_set_problem(resp, 400, "Bad Request",
                                              "https://isurus.local/problems/schema-validation",
                                              "Validation Failed",
                                              "Order payload does not satisfy JSON Schema",
                                              req->path, &val);
                    } else {
                        isurus_jsp_value_t *v_id   = isurus_jsp_object_get(doc, "id");
                        isurus_jsp_value_t *v_item = isurus_jsp_object_get(doc, "item");
                        isurus_jsp_value_t *v_amt  = isurus_jsp_object_get(doc, "amount_cents");
                        isurus_jsp_value_t *v_cur  = isurus_jsp_object_get(doc, "currency");
                        const char *id   = (v_id && v_id->as.string.data) ? v_id->as.string.data : "ord-new";
                        const char *item = (v_item && v_item->as.string.data) ? v_item->as.string.data : "item";
                        const char *cur  = (v_cur && v_cur->as.string.data) ? v_cur->as.string.data : "USD";
                        int64_t amt      = v_amt ? (v_amt->as.number.is_int_repr ? v_amt->as.number.int_value : (int64_t)v_amt->as.number.value) : 0;
                        char b[512];
                        int n;
                        (void)isurus_gw_seed_order(gw, id, tenant, sub_for_log, item, amt, cur);
                        n = snprintf(b, sizeof(b),
                                     "{\"id\":\"%s\",\"tenant_id\":\"%s\",\"owner_id\":\"%s\","
                                     "\"item\":\"%s\",\"amount_cents\":%lld,\"currency\":\"%s\"}",
                                     id, tenant, sub_for_log, item, (long long)amt, cur);
                        isurus_gw_set_response(resp, 200, "OK", "application/json",
                                               b, n > 0 ? (size_t)n : 0u);
                    }
                    isurus_jsp_value_free(doc);
                }
            }
        }
    } else {
        isurus_gw_set_problem(resp, 404, "Not Found",
                              "https://isurus.local/problems/not-found",
                              "Not Found", "Route not found", req->path, NULL);
    }

    if (resp->status >= 400 && gw->m_errors_total) {
        (void)isurus_counter_inc(gw->m_errors_total);
    }
    isurus_gw_log_access(gw, req, resp, &trace, sub_for_log);
}

/* ---- HTTP/1.1 wire parsing & formatting ---- */

static inline int isurus_gw_parse_http_request(const char *raw,
                                               size_t raw_len,
                                               isurus_gw_request_t *req) {
    const char *line_end;
    const char *sp1;
    const char *sp2;
    const char *hdr_cur;
    const char *hdr_end;

    if (!raw || raw_len == 0u || !req) return -1;
    memset(req, 0, sizeof(*req));

    line_end = strstr(raw, "\r\n");
    if (!line_end) return -1;
    sp1 = (const char *)memchr(raw, ' ', (size_t)(line_end - raw));
    if (!sp1) return -1;
    sp2 = (const char *)memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
    if (!sp2) return -1;

    {
        size_t mlen = (size_t)(sp1 - raw);
        size_t plen = (size_t)(sp2 - (sp1 + 1));
        if (mlen >= sizeof(req->method)) mlen = sizeof(req->method) - 1u;
        if (plen >= sizeof(req->path)) plen = sizeof(req->path) - 1u;
        memcpy(req->method, raw, mlen);
        req->method[mlen] = '\0';
        memcpy(req->path, sp1 + 1, plen);
        req->path[plen] = '\0';
        /* strip query string */
        {
            char *q = strchr(req->path, '?');
            if (q) *q = '\0';
        }
    }

    hdr_cur = line_end + 2;
    hdr_end = strstr(hdr_cur, "\r\n\r\n");
    if (!hdr_end) {
        req->body = NULL;
        req->body_len = 0u;
        return 0;
    }

    while (hdr_cur < hdr_end) {
        const char *next = strstr(hdr_cur, "\r\n");
        const char *colon;
        size_t klen, vlen;
        const char *val;
        if (!next || next > hdr_end) break;
        colon = (const char *)memchr(hdr_cur, ':', (size_t)(next - hdr_cur));
        if (colon) {
            klen = (size_t)(colon - hdr_cur);
            val = colon + 1;
            while (val < next && (*val == ' ' || *val == '\t')) val++;
            vlen = (size_t)(next - val);
            if (klen == 13u && isurus_gw_ieq_n(hdr_cur, "authorization", 13u)) {
                if (vlen >= sizeof(req->authorization)) vlen = sizeof(req->authorization) - 1u;
                memcpy(req->authorization, val, vlen);
                req->authorization[vlen] = '\0';
            } else if (klen == 11u && isurus_gw_ieq_n(hdr_cur, "x-tenant-id", 11u)) {
                if (vlen >= sizeof(req->tenant_id)) vlen = sizeof(req->tenant_id) - 1u;
                memcpy(req->tenant_id, val, vlen);
                req->tenant_id[vlen] = '\0';
            } else if (klen == 6u && isurus_gw_ieq_n(hdr_cur, "x-role", 6u)) {
                if (vlen >= sizeof(req->role)) vlen = sizeof(req->role) - 1u;
                memcpy(req->role, val, vlen);
                req->role[vlen] = '\0';
            } else if (klen == 11u && isurus_gw_ieq_n(hdr_cur, "traceparent", 11u)) {
                if (vlen >= sizeof(req->traceparent)) vlen = sizeof(req->traceparent) - 1u;
                memcpy(req->traceparent, val, vlen);
                req->traceparent[vlen] = '\0';
            } else if (klen == 12u && isurus_gw_ieq_n(hdr_cur, "content-type", 12u)) {
                if (vlen >= sizeof(req->content_type)) vlen = sizeof(req->content_type) - 1u;
                memcpy(req->content_type, val, vlen);
                req->content_type[vlen] = '\0';
            }
        }
        hdr_cur = next + 2;
    }

    req->body = hdr_end + 4;
    req->body_len = (size_t)((raw + raw_len) - req->body);
    return 0;
}

static inline size_t isurus_gw_format_http_response(const isurus_gw_response_t *resp,
                                                    char *out,
                                                    size_t out_cap) {
    int n;
    size_t hdr_len;
    if (!resp || !out || out_cap == 0u) return 0u;
    if (resp->retry_after_sec > 0) {
        n = snprintf(out, out_cap,
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %lu\r\n"
                     "Traceparent: %s\r\n"
                     "Retry-After: %d\r\n"
                     "Connection: close\r\n\r\n",
                     resp->status, resp->reason, resp->content_type,
                     (unsigned long)resp->body_len, resp->traceparent,
                     resp->retry_after_sec);
    } else {
        n = snprintf(out, out_cap,
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %lu\r\n"
                     "Traceparent: %s\r\n"
                     "Connection: close\r\n\r\n",
                     resp->status, resp->reason, resp->content_type,
                     (unsigned long)resp->body_len, resp->traceparent);
    }
    if (n <= 0 || (size_t)n >= out_cap) return 0u;
    hdr_len = (size_t)n;
    if (hdr_len + resp->body_len >= out_cap) return hdr_len;
    if (resp->body_len > 0u) {
        memcpy(out + hdr_len, resp->body, resp->body_len);
    }
    out[hdr_len + resp->body_len] = '\0';
    return hdr_len + resp->body_len;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_GATEWAY_CORE_H */
