/*
 * Full-Stack Integrated Production Backend E2E Test (benthica/isurus Wave 5 #50).
 *
 * Exercises a complete production backend request lifecycle in a single strict
 * ISO C99 binary across 12 runtime headers:
 *   1. isurus_config.h       - 12-factor config loading, schema validation, redaction
 *   2. isurus_migrate.h      - Transactional DB migrations + SHA-256 drift detection
 *   3. isurus_db_pool.h      - Thread-safe DB connection pooling
 *   4. isurus_jwt_jwks.h     - HS256 & EdDSA JWT mint/validate + JWKS keyring + forgery rejection
 *   5. isurus_ratelimit_cb.h - Token bucket rate limit + Circuit breaker + Bulkhead
 *   6. isurus_graphql.h      - GraphQL query validation + deep-nesting DoS rejection
 *   7. isurus_cache_resp.h   - LRU+TTL cache + RESP3 encoding/parsing
 *   8. isurus_jobs.h         - Priority background job queue + idempotency + lease/ack
 *   9. isurus_sse.h          - Real-time SSE pub/sub broker fan-out + wire encoding
 *  10. isurus_metrics.h      - Prometheus Counter & Histogram registry + exposition
 *  11. isurus_log_otel.h     - W3C Trace Context + redacted structured JSON logs
 *  12. isurus_shutdown.h     - Graceful shutdown drain + prioritized hook ordering
 *
 * Compile & run:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime tests/test_full_backend_e2e.c -o /tmp/test_full_backend_e2e \
 *      && /tmp/test_full_backend_e2e
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_config.h"
#include "isurus_jwt_jwks.h"
#include "isurus_ratelimit_cb.h"
#include "isurus_graphql.h"
#include "isurus_db_pool.h"
#include "isurus_migrate.h"
#include "isurus_cache_resp.h"
#include "isurus_jobs.h"
#include "isurus_sse.h"
#include "isurus_metrics.h"
#include "isurus_log_otel.h"
#include "isurus_shutdown.h"

/* ---- Mock DB connection & migration ledger state ---- */

typedef struct {
    int id;
    int queries_run;
    int healthy;
} mock_db_conn_t;

typedef struct {
    int next_id;
    int opened;
    int closed;
} mock_db_backend_t;

static int mock_db_open(void* user_ctx, void** out_conn) {
    mock_db_backend_t* be = (mock_db_backend_t*)user_ctx;
    mock_db_conn_t* c = (mock_db_conn_t*)malloc(sizeof(mock_db_conn_t));
    if (!c) return -1;
    c->id = ++be->next_id;
    c->queries_run = 0;
    c->healthy = 1;
    be->opened++;
    *out_conn = c;
    return 0;
}

static void mock_db_close(void* user_ctx, void* conn) {
    mock_db_backend_t* be = (mock_db_backend_t*)user_ctx;
    free(conn);
    be->closed++;
}

static int mock_db_ping(void* user_ctx, void* conn) {
    mock_db_conn_t* c = (mock_db_conn_t*)conn;
    (void)user_ctx;
    return c && c->healthy ? 0 : -1;
}

typedef struct {
    mock_db_conn_t* conn;
    int in_tx;
    int tx_begins;
    int tx_commits;
    int tx_rollbacks;
    int sql_execs;
    size_t applied_count;
    uint64_t applied_versions[8];
    char applied_checksums[8][ISURUS_MIG_SHA256_HEX_LEN];
} mock_mig_ctx_t;

static int mock_mig_begin_tx(void* ctx) {
    mock_mig_ctx_t* m = (mock_mig_ctx_t*)ctx;
    m->in_tx = 1;
    m->tx_begins++;
    return 0;
}

static int mock_mig_exec_sql(void* ctx, uint64_t version, const char* sql, isurus_mig_dir_t dir) {
    mock_mig_ctx_t* m = (mock_mig_ctx_t*)ctx;
    (void)version;
    (void)sql;
    (void)dir;
    if (!m->in_tx || !m->conn) return -1;
    m->conn->queries_run++;
    m->sql_execs++;
    return 0;
}

static int mock_mig_record(void* ctx, uint64_t version, const char* filename,
                           const char* checksum_hex, isurus_mig_dir_t dir) {
    mock_mig_ctx_t* m = (mock_mig_ctx_t*)ctx;
    (void)filename;
    if (dir == ISURUS_MIG_DIR_UP && m->applied_count < 8) {
        size_t idx = m->applied_count++;
        m->applied_versions[idx] = version;
        memcpy(m->applied_checksums[idx], checksum_hex, ISURUS_MIG_SHA256_HEX_LEN);
    }
    return 0;
}

static int mock_mig_commit_tx(void* ctx) {
    mock_mig_ctx_t* m = (mock_mig_ctx_t*)ctx;
    m->in_tx = 0;
    m->tx_commits++;
    return 0;
}

static int mock_mig_rollback_tx(void* ctx) {
    mock_mig_ctx_t* m = (mock_mig_ctx_t*)ctx;
    m->in_tx = 0;
    m->tx_rollbacks++;
    return 0;
}

/* ---- Deterministic clock for LRU+TTL cache ---- */

static uint64_t mock_lru_clock(void* ctx) {
    return *(uint64_t*)ctx;
}

/* ---- Log sink collector ---- */

typedef struct {
    char buf[4096];
    size_t len;
    int count;
} mock_log_sink_t;

static void mock_log_sink(isurus_log_level_t level, const char* json_line,
                          size_t len, void* user_data) {
    mock_log_sink_t* s = (mock_log_sink_t*)user_data;
    (void)level;
    if (len < sizeof(s->buf)) {
        memcpy(s->buf, json_line, len);
        s->buf[len] = '\0';
        s->len = len;
    }
    s->count++;
}

/* ---- Graceful shutdown hook recorder ---- */

typedef struct {
    int order[8];
    int count;
} hook_trace_t;

typedef struct {
    hook_trace_t* trace;
    int id;
    isurus_db_pool_t* pool;
} hook_arg_t;

static void shutdown_hook_cb(void* ctx) {
    hook_arg_t* arg = (hook_arg_t*)ctx;
    if (arg->trace->count < 8) {
        arg->trace->order[arg->trace->count++] = arg->id;
    }
    if (arg->pool) {
        isurus_db_pool_close(arg->pool);
    }
}

int main(void) {
    printf("[e2e] starting full-stack production backend lifecycle test\n");

    /* ---------------------------------------------------------------------- */
    /* 1. 12-Factor Configuration + Secret Redaction                          */
    /* ---------------------------------------------------------------------- */
    isurus_cfg_t cfg;
    isurus_cfg_init(&cfg);
    assert(isurus_cfg_set_default(&cfg, "APP_ENV", "staging") == ISURUS_CFG_OK);
    assert(isurus_cfg_set_default(&cfg, "PORT", "8080") == ISURUS_CFG_OK);
    assert(isurus_cfg_set_default_secret(&cfg, "JWT_SECRET", "default-unused-secret") == ISURUS_CFG_OK);
    assert(isurus_cfg_mark_secret(&cfg, "DB_PASSWORD") == ISURUS_CFG_OK);

    const char* env_content =
        "APP_ENV=production\n"
        "PORT=8443\n"
        "REQUEST_TIMEOUT=250ms\n"
        "JWT_SECRET=super-secret-hs256-signing-key-32b!\n"
        "DB_PASSWORD=top-secret-db-password-999\n";
    isurus_cfg_error_t cfg_err;
    assert(isurus_cfg_load_env_str(&cfg, env_content, strlen(env_content), &cfg_err) == ISURUS_CFG_OK);

    const isurus_cfg_schema_field_t schema[] = {
        { "APP_ENV",         ISURUS_CFG_TYPE_STR,         true,  false, false, 0,    0     },
        { "PORT",            ISURUS_CFG_TYPE_I64,         true,  false, true,  1024, 65535 },
        { "REQUEST_TIMEOUT", ISURUS_CFG_TYPE_DURATION_MS, true,  false, true,  10,   60000 },
        { "JWT_SECRET",      ISURUS_CFG_TYPE_STR,         true,  true,  false, 0,    0     },
        { "DB_PASSWORD",     ISURUS_CFG_TYPE_STR,         true,  true,  false, 0,    0     },
    };
    isurus_cfg_diags_t diags;
    isurus_cfg_diags_init(&diags);
    assert(isurus_cfg_validate(&cfg, schema, sizeof(schema) / sizeof(schema[0]), &diags) == ISURUS_CFG_OK);
    assert(diags.count == 0);
    isurus_cfg_diags_destroy(&diags);

    const char* app_env = NULL;
    const char* jwt_secret = NULL;
    int64_t port = 0;
    int64_t req_timeout_ms = 0;
    assert(isurus_cfg_get_str(&cfg, "APP_ENV", &app_env) == ISURUS_CFG_OK);
    assert(strcmp(app_env, "production") == 0);
    assert(isurus_cfg_get_i64(&cfg, "PORT", 1024, 65535, &port) == ISURUS_CFG_OK);
    assert(port == 8443);
    assert(isurus_cfg_get_duration_ms(&cfg, "REQUEST_TIMEOUT", &req_timeout_ms) == ISURUS_CFG_OK);
    assert(req_timeout_ms == 250);
    assert(isurus_cfg_get_str(&cfg, "JWT_SECRET", &jwt_secret) == ISURUS_CFG_OK);

    char redacted[1024];
    size_t redacted_len = 0;
    assert(isurus_cfg_dump_redacted(&cfg, redacted, sizeof(redacted), &redacted_len) == ISURUS_CFG_OK);
    assert(strstr(redacted, "APP_ENV=production") != NULL);
    assert(strstr(redacted, "super-secret-hs256-signing-key-32b!") == NULL);
    assert(strstr(redacted, "top-secret-db-password-999") == NULL);
    assert(strstr(redacted, "[REDACTED]") != NULL);
    printf("  [ok] 1. config loaded, validated & redacted (%zu bytes)\n", redacted_len);

    /* ---------------------------------------------------------------------- */
    /* 2. DB Connection Pool + Transactional Migrations (SHA-256 drift check) */
    /* ---------------------------------------------------------------------- */
    mock_db_backend_t db_be;
    memset(&db_be, 0, sizeof(db_be));

    isurus_db_pool_config_t pool_cfg;
    memset(&pool_cfg, 0, sizeof(pool_cfg));
    pool_cfg.open_fn = mock_db_open;
    pool_cfg.close_fn = mock_db_close;
    pool_cfg.ping_fn = mock_db_ping;
    pool_cfg.user_ctx = &db_be;
    pool_cfg.min_idle = 1;
    pool_cfg.max_open = 4;
    pool_cfg.acquire_timeout_ms = 500;

    isurus_db_pool_t pool;
    assert(isurus_db_pool_init(&pool, &pool_cfg) == 0);

    void* raw_conn = NULL;
    assert(isurus_db_pool_acquire(&pool, 500, &raw_conn) == ISURUS_POOL_OK);
    assert(raw_conn != NULL);

    isurus_mig_t migs[2] = {
        {
            "V001__create_users.sql",
            "CREATE TABLE users (id BIGINT PRIMARY KEY, email TEXT NOT NULL);",
            "DROP TABLE users;"
        },
        {
            "V002__create_orders.sql",
            "CREATE TABLE orders (id BIGINT PRIMARY KEY, user_id BIGINT NOT NULL);",
            "DROP TABLE orders;"
        }
    };

    isurus_mig_step_t steps[4];
    isurus_mig_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    plan.steps = steps;
    plan.capacity = 4;

    uint64_t bad_ver = 0;
    assert(isurus_mig_plan_up(migs, 2, NULL, 0, 0, &plan, &bad_ver) == ISURUS_MIG_OK);
    assert(plan.count == 2);

    mock_mig_ctx_t mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.conn = (mock_db_conn_t*)raw_conn;

    isurus_mig_callbacks_t mcb = {
        mock_mig_begin_tx,
        mock_mig_exec_sql,
        mock_mig_record,
        mock_mig_commit_tx,
        mock_mig_rollback_tx
    };
    isurus_mig_exec_opts_t mopts = { false, false };
    isurus_mig_exec_result_t mres;
    memset(&mres, 0, sizeof(mres));
    assert(isurus_mig_execute(&plan, &mcb, &mctx, &mopts, &mres) == ISURUS_MIG_OK);
    assert(mres.applied_count == 2);
    assert(mctx.tx_begins == 1 && mctx.tx_commits == 1 && mctx.tx_rollbacks == 0);
    assert(mctx.conn->queries_run == 2);

    isurus_mig_ledger_entry_t ledger[2] = {
        { mctx.applied_versions[0], mctx.applied_checksums[0] },
        { mctx.applied_versions[1], mctx.applied_checksums[1] }
    };
    assert(isurus_mig_verify_ledger(migs, 2, ledger, 2, &bad_ver) == ISURUS_MIG_OK);

    /* Tamper with V001 SQL and verify SHA-256 drift detection catches it. */
    isurus_mig_t tampered_migs[2] = {
        {
            "V001__create_users.sql",
            "CREATE TABLE users (id BIGINT PRIMARY KEY, email TEXT);",
            "DROP TABLE users;"
        },
        migs[1]
    };
    assert(isurus_mig_verify_ledger(tampered_migs, 2, ledger, 2, &bad_ver) == ISURUS_MIG_ERR_CHECKSUM_MISMATCH);
    assert(bad_ver == 1);

    isurus_db_pool_release(&pool, raw_conn);
    isurus_db_pool_stats_t pstats;
    isurus_db_pool_get_stats(&pool, &pstats);
    assert(pstats.in_use == 0 && pstats.idle >= 1);
    printf("  [ok] 2. db migrations applied (2), drift detected on V001, pool released (idle=%zu)\n", pstats.idle);

    /* ---------------------------------------------------------------------- */
    /* 3. JWT Mint & Validate (HS256 + EdDSA) + JWKS Key-Ring + Forgery       */
    /* ---------------------------------------------------------------------- */
    isurus_jwks_keyring ring;
    isurus_jwks_init(&ring);
    assert(isurus_jwks_add_hs256(&ring, "hs-2026-01",
                                 (const uint8_t*)jwt_secret, strlen(jwt_secret)) == ISURUS_JWT_OK);

    static const uint8_t ed_seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    uint8_t ed_pk[32];
    uint8_t ed_sk_seed[32];
    isurus_jwt_ed25519_keypair(ed_pk, ed_sk_seed, ed_seed);
    assert(isurus_jwks_add_ed25519(&ring, "ed-2026-01", ed_pk) == ISURUS_JWT_OK);

    const char* payload =
        "{\"iss\":\"https://auth.isurus.dev\",\"aud\":\"isurus-api\","
        "\"sub\":\"usr_42\",\"jti\":\"jti_001\",\"iat\":1700000000,\"exp\":1700003600}";

    char hs_tok[1024];
    size_t hs_len = 0;
    assert(isurus_jwt_sign_hs256("hs-2026-01", (const uint8_t*)jwt_secret, strlen(jwt_secret),
                                 payload, hs_tok, sizeof(hs_tok), &hs_len) == ISURUS_JWT_OK);

    char ed_tok[1024];
    size_t ed_len = 0;
    assert(isurus_jwt_sign_eddsa("ed-2026-01", ed_seed, payload,
                                 ed_tok, sizeof(ed_tok), &ed_len) == ISURUS_JWT_OK);

    isurus_jwt_validate_opts vopts;
    memset(&vopts, 0, sizeof(vopts));
    vopts.now_sec = 1700000100;
    vopts.clock_skew_sec = 30;
    vopts.required_iss = "https://auth.isurus.dev";
    vopts.required_aud = "isurus-api";
    vopts.allowed_alg_mask = ISURUS_JWT_ALG_MASK_ALL;
    vopts.require_exp = 1;
    vopts.require_iat = 1;
    vopts.require_kid = 1;

    isurus_jwt_header hdr;
    isurus_jwt_claims claims;
    assert(isurus_jwt_validate(hs_tok, hs_len, &ring, &vopts, &hdr, &claims) == ISURUS_JWT_OK);
    assert(strcmp(claims.sub, "usr_42") == 0);
    assert(isurus_jwt_validate(ed_tok, ed_len, &ring, &vopts, &hdr, &claims) == ISURUS_JWT_OK);
    assert(hdr.alg == ISURUS_JWT_ALG_EDDSA);

    /* Forge signature by flipping the last base64url character. */
    char forged[1024];
    memcpy(forged, hs_tok, hs_len + 1);
    forged[hs_len - 1] = (forged[hs_len - 1] == 'A') ? 'B' : 'A';
    assert(isurus_jwt_validate(forged, hs_len, &ring, &vopts, &hdr, &claims) == ISURUS_JWT_ERR_SIG);

    /* Reject alg:none attack (both with non-empty signature and empty signature). */
    const char* none_tok = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.ZmFrZQ";
    assert(isurus_jwt_validate(none_tok, strlen(none_tok), &ring, &vopts, &hdr, &claims) == ISURUS_JWT_ERR_ALG_NONE);
    const char* empty_sig_tok = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";
    assert(isurus_jwt_validate(empty_sig_tok, strlen(empty_sig_tok), &ring, &vopts, &hdr, &claims) == ISURUS_JWT_ERR_FORMAT);

    isurus_jwks_wipe(&ring);
    printf("  [ok] 3. JWT HS256 + EdDSA verified; forged & alg:none tokens rejected\n");

    /* ---------------------------------------------------------------------- */
    /* 4. Token Bucket Rate Limit + Circuit Breaker + Bulkhead                */
    /* ---------------------------------------------------------------------- */
    isurus_token_bucket* tb = isurus_tb_create(64, 1.0, 2.0);
    assert(tb != NULL);
    isurus_tb_result tb_res;
    assert(isurus_tb_allow(tb, "usr_42", 1.0, 1000, &tb_res) == ISURUS_RLCB_OK && tb_res.allowed == 1);
    assert(isurus_tb_allow(tb, "usr_42", 1.0, 1000, &tb_res) == ISURUS_RLCB_OK && tb_res.allowed == 1);
    assert(isurus_tb_allow(tb, "usr_42", 1.0, 1000, &tb_res) == ISURUS_RLCB_DENIED && tb_res.allowed == 0);
    assert(tb_res.retry_after_ms > 0);
    assert(isurus_tb_allow(tb, "usr_42", 1.0, 2000, &tb_res) == ISURUS_RLCB_OK && tb_res.allowed == 1);

    isurus_cb_config cb_cfg = { 2, 0.0, 2, 5000, 1000, 1, 1 };
    isurus_circuit_breaker* cb = isurus_cb_create(&cb_cfg);
    assert(cb != NULL);
    assert(isurus_cb_state(cb, 1000) == ISURUS_CB_CLOSED);
    isurus_cb_record_failure(cb, 1000);
    isurus_cb_record_failure(cb, 1100);
    assert(isurus_cb_state(cb, 1100) == ISURUS_CB_OPEN);
    assert(isurus_cb_allow(cb, 1200) == 0);
    assert(isurus_cb_allow(cb, 2200) == 1);
    assert(isurus_cb_state(cb, 2200) == ISURUS_CB_HALF_OPEN);
    isurus_cb_record_success(cb, 2250);
    assert(isurus_cb_state(cb, 2250) == ISURUS_CB_CLOSED);

    isurus_bulkhead* bh = isurus_bulkhead_create(2);
    assert(bh != NULL);
    assert(isurus_bulkhead_try_acquire(bh) == 1);
    assert(isurus_bulkhead_try_acquire(bh) == 1);
    assert(isurus_bulkhead_try_acquire(bh) == 0);
    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_OK);
    assert(isurus_bulkhead_release(bh) == ISURUS_RLCB_OK);

    isurus_bulkhead_destroy(bh);
    isurus_cb_destroy(cb);
    isurus_tb_destroy(tb);
    printf("  [ok] 4. token bucket + circuit breaker + bulkhead enforced\n");

    /* ---------------------------------------------------------------------- */
    /* 5. GraphQL Validation + Deep-Nesting DoS Rejection                     */
    /* ---------------------------------------------------------------------- */
    isurus_gql_policy gql_policy = isurus_gql_default_policy();
    gql_policy.max_depth = 5;
    isurus_gql_stats gql_stats;
    isurus_gql_error gql_err;

    const char* valid_gql =
        "query GetUserOrders($id: ID!) {"
        "  user(id: $id) { id email orders { id total } }"
        "}";
    assert(isurus_gql_validate_cstr(valid_gql, &gql_policy, &gql_stats, &gql_err) == ISURUS_GQL_OK);
    assert(gql_stats.max_depth == 3);
    assert(gql_stats.has_variables);

    const char* dos_gql =
        "query DeepDos { a { b { c { d { e { f { g } } } } } } }";
    assert(isurus_gql_validate_cstr(dos_gql, &gql_policy, &gql_stats, &gql_err) == ISURUS_GQL_ERR_MAX_DEPTH);
    printf("  [ok] 5. GraphQL valid query accepted (depth=%zu); deep DoS rejected\n",
           (size_t)3);

    /* ---------------------------------------------------------------------- */
    /* 6. LRU+TTL Cache & RESP3 Codec                                         */
    /* ---------------------------------------------------------------------- */
    uint64_t lru_now_ms = 10000;
    isurus_lru_t cache;
    assert(isurus_lru_init(&cache, 16, 4096) == ISURUS_CACHE_OK);
    isurus_lru_set_clock(&cache, mock_lru_clock, &lru_now_ms);

    const char* cache_key = "gql:usr_42:orders";
    const char* cache_val = "{\"user\":{\"id\":\"usr_42\",\"orders\":[{\"id\":\"ord_1\",\"total\":4999}]}}";
    assert(isurus_lru_put(&cache, cache_key, strlen(cache_key),
                          cache_val, strlen(cache_val), 5000) == ISURUS_CACHE_OK);

    uint8_t got[256];
    size_t got_len = 0;
    assert(isurus_lru_get_copy(&cache, cache_key, strlen(cache_key),
                               got, sizeof(got), &got_len) == ISURUS_CACHE_OK);
    assert(got_len == strlen(cache_val));
    assert(memcmp(got, cache_val, got_len) == 0);

    lru_now_ms = 16000; /* past 5s TTL */
    assert(isurus_lru_get_copy(&cache, cache_key, strlen(cache_key),
                               got, sizeof(got), &got_len) == ISURUS_CACHE_MISS);

    uint8_t resp_buf[512];
    size_t resp_len = 0;
    assert(isurus_resp_encode_hello3(resp_buf, sizeof(resp_buf), &resp_len,
                                     NULL, NULL, "isurus-e2e") == ISURUS_CACHE_OK);
    isurus_resp_limits_t rlim = isurus_resp_default_limits();
    isurus_resp_value_t rval;
    size_t consumed = 0;
    assert(isurus_resp_parse(resp_buf, resp_len, &rlim, &rval, &consumed) == ISURUS_CACHE_OK);
    assert(consumed == resp_len);
    isurus_resp_value_free(&rval);

    assert(isurus_resp_encode_set(resp_buf, sizeof(resp_buf), &resp_len,
                                  cache_key, strlen(cache_key),
                                  cache_val, strlen(cache_val), 5000) == ISURUS_CACHE_OK);
    assert(isurus_resp_parse(resp_buf, resp_len, &rlim, &rval, &consumed) == ISURUS_CACHE_OK);
    assert(consumed == resp_len);
    isurus_resp_value_free(&rval);

    isurus_lru_destroy(&cache);
    printf("  [ok] 6. LRU+TTL hit/expiry verified; RESP3 HELLO 3 & SET round-tripped\n");

    /* ---------------------------------------------------------------------- */
    /* 7. Background Job Queue + Real-Time SSE Fan-Out                        */
    /* ---------------------------------------------------------------------- */
    isurus_jobq_config_t jq_cfg = isurus_jobq_default_config();
    isurus_jobq_t jq;
    assert(isurus_jobq_init(&jq, &jq_cfg) == 0);

    const char* job_payload = "{\"event\":\"order.created\",\"order_id\":\"ord_1\"}";
    uint64_t job_id = 0;
    assert(isurus_jobq_enqueue(&jq, 10, "idem-ord-1",
                               job_payload, strlen(job_payload),
                               3, 1000, &job_id) == ISURUS_JOB_OK);
    assert(isurus_jobq_enqueue(&jq, 10, "idem-ord-1",
                               job_payload, strlen(job_payload),
                               3, 1000, NULL) == ISURUS_JOB_DUP);

    isurus_sse_broker broker;
    assert(isurus_sse_broker_init(&broker, 16, 8) == ISURUS_SSE_OK);
    isurus_sse_sub* sub1 = NULL;
    isurus_sse_sub* sub2 = NULL;
    assert(isurus_sse_broker_subscribe(&broker, NULL, &sub1) == ISURUS_SSE_OK);
    assert(isurus_sse_broker_subscribe(&broker, NULL, &sub2) == ISURUS_SSE_OK);

    isurus_job_lease_t lease;
    assert(isurus_jobq_dequeue(&jq, 1000, 5000, &lease) == ISURUS_JOB_OK);
    assert(lease.id == job_id);

    char sse_id[32];
    assert(isurus_sse_broker_publish(&broker, "order.created",
                                     (const char*)lease.payload, lease.payload_len,
                                     sse_id, sizeof(sse_id)) == ISURUS_SSE_OK);
    assert(isurus_jobq_ack(&jq, lease.id, lease.lease_id) == ISURUS_JOB_OK);
    isurus_job_lease_free(&lease);

    isurus_sse_msg m1, m2;
    assert(isurus_sse_broker_poll(&broker, sub1, &m1) == ISURUS_SSE_OK);
    assert(isurus_sse_broker_poll(&broker, sub2, &m2) == ISURUS_SSE_OK);
    assert(strcmp(m1.event, "order.created") == 0);
    assert(strcmp(m2.event, "order.created") == 0);

    char sse_wire[256];
    size_t sse_wire_len = 0;
    assert(isurus_sse_encode_event(m1.event, m1.id, 3000, m1.data, m1.data_len,
                                   sse_wire, sizeof(sse_wire), &sse_wire_len) == ISURUS_SSE_OK);
    assert(strstr(sse_wire, "event: order.created\n") != NULL);
    assert(strstr(sse_wire, "data: {\"event\":\"order.created\"") != NULL);

    isurus_sse_msg_free(&m1);
    isurus_sse_msg_free(&m2);
    isurus_sse_broker_unsubscribe(&broker, sub1);
    isurus_sse_broker_unsubscribe(&broker, sub2);
    isurus_sse_broker_close(&broker);
    isurus_sse_broker_destroy(&broker);
    isurus_jobq_shutdown(&jq);
    isurus_jobq_destroy(&jq);
    printf("  [ok] 7. background job executed/acked; SSE fanned out to 2 subscribers\n");

    /* ---------------------------------------------------------------------- */
    /* 8. Prometheus Metrics + W3C-Traced Redacted JSON Logs + Shutdown Drain */
    /* ---------------------------------------------------------------------- */
    isurus_metrics_reg_t reg;
    assert(isurus_metrics_init(&reg) == ISURUS_METRICS_OK);

    isurus_metric_label_t labels[] = {
        { "method", "POST" },
        { "route",  "/graphql" },
        { "status", "200" }
    };
    isurus_metric_t* req_cnt = isurus_metrics_counter(
        &reg, "http_requests_total", "Total HTTP requests", labels, 3);
    assert(req_cnt != NULL);
    assert(isurus_counter_inc(req_cnt) == ISURUS_METRICS_OK);

    const double buckets[] = { 0.005, 0.01, 0.05, 0.1, 0.5 };
    isurus_metric_t* req_hist = isurus_metrics_histogram(
        &reg, "http_request_duration_seconds", "Request latency seconds",
        labels, 2, buckets, 5);
    assert(req_hist != NULL);
    assert(isurus_histogram_observe(req_hist, 0.023) == ISURUS_METRICS_OK);

    char prom[2048];
    size_t prom_len = isurus_metrics_render(&reg, prom, sizeof(prom));
    assert(prom_len > 0 && prom_len < sizeof(prom));
    assert(strstr(prom, "http_requests_total{") != NULL);
    assert(strstr(prom, "http_request_duration_seconds_bucket{") != NULL);
    assert(strstr(prom, "http_request_duration_seconds_count{") != NULL);
    isurus_metrics_destroy(&reg);

    isurus_trace_ctx_t root_trace, child_trace;
    assert(isurus_trace_new(&root_trace, 0x01) == ISURUS_LOG_OK);
    assert(isurus_trace_child(&root_trace, &child_trace) == ISURUS_LOG_OK);
    char traceparent[ISURUS_TRACEPARENT_BUF_LEN];
    assert(isurus_trace_format(&child_trace, traceparent) == ISURUS_LOG_OK);

    mock_log_sink_t lsink;
    memset(&lsink, 0, sizeof(lsink));
    isurus_logger_t logger;
    assert(isurus_log_init(&logger, ISURUS_LOG_INFO, mock_log_sink, &lsink) == ISURUS_LOG_OK);

    isurus_log_field_t log_fields[] = {
        isurus_log_str("sub", "usr_42"),
        isurus_log_str("authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig"),
        isurus_log_str("password", "hunter2-must-be-redacted"),
        isurus_log_f64("latency_ms", 23.0),
        isurus_log_bool("cache_hit", 1)
    };
    assert(isurus_log_write(&logger, ISURUS_LOG_INFO, &child_trace,
                            "graphql request completed", log_fields, 5) == ISURUS_LOG_OK);
    assert(lsink.count == 1);
    assert(strstr(lsink.buf, "\"trace_id\":\"") != NULL);
    assert(strstr(lsink.buf, "\"span_id\":\"") != NULL);
    assert(strstr(lsink.buf, "hunter2-must-be-redacted") == NULL);
    assert(strstr(lsink.buf, "eyJhbGciOiJIUzI1NiJ9.secret.sig") == NULL);
    assert(strstr(lsink.buf, "[REDACTED]") != NULL);
    isurus_log_destroy(&logger);

    /* Graceful shutdown drain + ordered hook execution (10 -> 50 -> 90). */
    isurus_shutdown_t sd;
    assert(isurus_shutdown_init(&sd) == 0);
    hook_trace_t htrace;
    memset(&htrace, 0, sizeof(htrace));
    hook_arg_t h_db       = { &htrace, 90, &pool };
    hook_arg_t h_listener = { &htrace, 10, NULL };
    hook_arg_t h_workers  = { &htrace, 50, NULL };
    assert(isurus_shutdown_register_hook(&sd, shutdown_hook_cb, &h_db,       90, "db_pool") == 0);
    assert(isurus_shutdown_register_hook(&sd, shutdown_hook_cb, &h_listener, 10, "listener") == 0);
    assert(isurus_shutdown_register_hook(&sd, shutdown_hook_cb, &h_workers,  50, "workers") == 0);

    assert(isurus_shutdown_enter(&sd) == true);
    assert(isurus_shutdown_in_flight(&sd) == 1);
    isurus_shutdown_begin(&sd);
    assert(isurus_shutdown_is_accepting(&sd) == false);
    assert(isurus_shutdown_enter(&sd) == false);
    isurus_shutdown_leave(&sd);
    assert(isurus_shutdown_drain(&sd, 1000) == true);
    assert(isurus_shutdown_run_hooks(&sd) == 3);
    assert(htrace.count == 3);
    assert(htrace.order[0] == 10 && htrace.order[1] == 50 && htrace.order[2] == 90);
    isurus_shutdown_destroy(&sd);

    /* Cleanup DB pool & config store. */
    isurus_db_pool_destroy(&pool);
    assert(db_be.opened == db_be.closed);
    isurus_cfg_destroy(&cfg);

    printf("  [ok] 8. metrics rendered, W3C redacted log emitted, shutdown drained (10->50->90)\n");
    printf("[e2e] PASS: all 12 production backend subsystems integrated with 0 errors\n");
    return 0;
}
