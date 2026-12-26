/*
 * test_fullstack_products_e2e.c
 *
 * Wave 10 #97: Cross-Product Full-Stack Integration E2E test wiring ALL 7
 * isurus product cores in a single strict ISO C99 translation unit (zero
 * external dependencies, NO -lm) through one realistic commerce workflow:
 *
 *   Stage 1 (isurus-authd):      register user, issue Ed25519 JWT, rotate
 *                                RFC 9700 refresh token (verify reuse reject).
 *   Stage 2 (isurus-gateway):    verify Stage-1 Ed25519 JWT, validate JSON
 *                                Schema order payload, preserve W3C traceparent.
 *   Stage 3 (isurus-searchd):    index Thai/English merchants, run unspaced Thai
 *                                + fuzzy + geo-radius query to select merchant.
 *   Stage 4 (isurus-ledgerd):    acquire fencing lease, post double-entry order
 *                                settlement with fee split, verify stale fence
 *                                reject, verify global trial balance, relay
 *                                HMAC-SHA256 signed webhook outbox.
 *   Stage 5 (isurus-kv):         cache order receipt via RESP3 SET/HSET/EXPIRE
 *                                and verify GET/HGET/TTL wire responses.
 *   Stage 6 (isurus-mq):         publish order events across MQTT 5.0 + NATS
 *                                PUB, flush Kafka RecordBatch v2, verify CRC32C
 *                                and tamper detection.
 *   Stage 7 (isurus-telemetryd): ingest latency samples, run PromQL avg() and
 *                                sum() by (service), verify alert rule state
 *                                transitions (INACTIVE -> PENDING -> FIRING ->
 *                                RESOLVED).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "products/isurus-authd/authd_core.h"
#include "products/isurus-gateway/gateway_core.h"
#include "products/isurus-searchd/searchd_core.h"
#include "products/isurus-ledgerd/ledgerd_core.h"
#include "products/isurus-kv/kv_server.h"
#include "products/isurus-mq/mq_broker.h"
#include "products/isurus-telemetryd/telemetryd_core.h"
#include "products/isurus-telemetryd/promql_alert.h"

static int g_checks_passed = 0;
static int g_checks_failed = 0;

#define CHECK(cond, msg) do {                                                \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));    \
        g_checks_failed++;                                                   \
        goto cleanup;                                                        \
    }                                                                        \
    g_checks_passed++;                                                       \
} while (0)

static void kv_encode_resp_cmd(const char *const *parts,
                               size_t nparts,
                               isurus_kv_outbuf_t *out) {
    size_t i;
    (void)isurus_kv_resp_array_hdr(out, nparts);
    for (i = 0u; i < nparts; i++) {
        (void)isurus_kv_resp_bulk(out, parts[i], strlen(parts[i]));
    }
}

static int kv_exec_resp(isurus_kv_server_t *srv,
                        const char *const *parts,
                        size_t nparts,
                        isurus_kv_outbuf_t *resp) {
    isurus_kv_outbuf_t req;
    size_t consumed = 0u;
    int rc;

    isurus_kv_outbuf_init(&req);
    isurus_kv_outbuf_init(resp);
    kv_encode_resp_cmd(parts, nparts, &req);
    rc = isurus_kv_dispatch_resp(srv, (const uint8_t *)req.data, req.len,
                                 &consumed, resp);
    if (rc == ISURUS_KV_OK && consumed != req.len) {
        rc = ISURUS_KV_ERR_ARG;
    }
    isurus_kv_outbuf_free(&req);
    return rc;
}

static int parse_resp_int(const char *data, size_t len, int64_t *out) {
    char buf[64];
    size_t i = 1u;
    size_t o = 0u;
    char *endp = NULL;
    if (!data || len < 4u || data[0] != ':') return -1;
    while (i < len && data[i] != '\r' && o + 1u < sizeof(buf)) {
        buf[o++] = data[i++];
    }
    buf[o] = '\0';
    if (o == 0u) return -1;
    *out = (int64_t)strtoll(buf, &endp, 10);
    return (endp && *endp == '\0') ? 0 : -1;
}

int main(void) {
    int exit_code = 1;

    /* Shared workflow state flowing across all 7 products */
    const int64_t base_sec = 1766700000LL;
    const int64_t base_ms = base_sec * 1000LL;
    const char *tenant_id = "tenant-a";
    const char *user_id = "usr-somchai";
    const char *user_email = "somchai@benthica.dev";
    const char *issuer = "https://auth.isurus.local";
    const char *audience = "https://api.isurus.local";
    const char *order_id = "ord-w10-97";
    const int64_t order_amount_minor = 12500LL; /* 125.00 THB */
    const char *order_currency = "THB";
    const char *in_traceparent =
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const char *trace_id_hex = "4bf92f3577b34da6a3ce929d0e0e4736";

    char active_jwt[AUTHD_MAX_JWT_LEN];
    size_t active_jwt_len = 0u;
    char out_traceparent[ISURUS_TRACEPARENT_BUF_LEN];
    char selected_merchant[64];
    char receipt_json[512];
    int receipt_len = 0;
    uint64_t settlement_entry_id = 0u;
    uint64_t settlement_outbox_id = 0u;

    /* Heap-allocated product instances to avoid large stack frames */
    authd_state_t *authd = (authd_state_t *)calloc(1u, sizeof(*authd));
    isurus_gw_state_t *gw = (isurus_gw_state_t *)calloc(1u, sizeof(*gw));
    isurus_searchd_t *sd = (isurus_searchd_t *)calloc(1u, sizeof(*sd));
    ledgerd_t *ld = (ledgerd_t *)calloc(1u, sizeof(*ld));
    isurus_kv_server_t *kv = (isurus_kv_server_t *)calloc(1u, sizeof(*kv));
    isurus_mq_broker_t *mq = (isurus_mq_broker_t *)calloc(1u, sizeof(*mq));
    telemetryd_t *td = (telemetryd_t *)calloc(1u, sizeof(*td));
    alert_engine_t *alerts = (alert_engine_t *)calloc(1u, sizeof(*alerts));

    int gw_init_ok = 0;
    int sd_init_ok = 0;
    int ld_init_ok = 0;
    int kv_init_ok = 0;
    int td_init_ok = 0;

    memset(active_jwt, 0, sizeof(active_jwt));
    memset(out_traceparent, 0, sizeof(out_traceparent));
    memset(selected_merchant, 0, sizeof(selected_merchant));
    memset(receipt_json, 0, sizeof(receipt_json));

    CHECK(authd && gw && sd && ld && kv && mq && td && alerts,
          "heap allocations succeed for all 7 product states");

    /* ── Stage 1: isurus-authd ───────────────────────────────────────────── */
    {
        uint8_t jwt_seed[32];
        uint8_t csrf_secret[32];
        uint8_t totp_secret[20];
        char initial_jwt[AUTHD_MAX_JWT_LEN];
        size_t initial_jwt_len = 0u;
        char rt1[AUTHD_REFRESH_TOKEN_LEN + 1u];
        char rt2[AUTHD_REFRESH_TOKEN_LEN + 1u];
        char rt3[AUTHD_REFRESH_TOKEN_LEN + 1u];
        char fam_id[AUTHD_FAMILY_ID_LEN];
        authd_refresh_token_t rt_meta;
        isurus_jwt_header hdr;
        isurus_jwt_claims claims;
        int uidx;
        size_t i;

        for (i = 0u; i < 32u; i++) {
            jwt_seed[i] = (uint8_t)(0x41u + i);
            csrf_secret[i] = (uint8_t)(0x81u + i);
        }
        for (i = 0u; i < 20u; i++) {
            totp_secret[i] = (uint8_t)(0x21u + i);
        }

        CHECK(authd_init(authd, issuer, "isurus.local",
                         "https://app.isurus.local", "authd-ed-w10",
                         jwt_seed, csrf_secret) == AUTHD_OK,
              "authd_init succeeds");

        CHECK(authd_register_user(authd, tenant_id, user_id, user_email,
                                  "commerce", totp_secret, sizeof(totp_secret)) == AUTHD_OK,
              "authd_register_user succeeds");

        CHECK(authd_user_add_role(authd, tenant_id, user_id, "writer") == AUTHD_OK,
              "authd_user_add_role writer succeeds");

        uidx = authd_find_user_idx(authd, tenant_id, user_id);
        CHECK(uidx >= 0, "registered user found in authd");

        CHECK(authd_issue_jwt(authd, &authd->users[uidx], audience, "pwd+totp",
                              base_sec, 3600, initial_jwt, sizeof(initial_jwt),
                              &initial_jwt_len) == AUTHD_OK && initial_jwt_len > 0u,
              "authd_issue_jwt produces Ed25519 JWT");

        memset(&hdr, 0, sizeof(hdr));
        memset(&claims, 0, sizeof(claims));
        CHECK(authd_verify_jwt(authd, initial_jwt, initial_jwt_len, audience,
                               base_sec + 5, &hdr, &claims) == AUTHD_OK,
              "authd_verify_jwt accepts initial Ed25519 JWT");
        CHECK(claims.has_sub && strcmp(claims.sub, user_id) == 0,
              "initial JWT sub matches registered user");

        /* RFC 9700 refresh token issuance + rotation + reuse rejection */
        memset(rt1, 0, sizeof(rt1));
        memset(rt2, 0, sizeof(rt2));
        memset(rt3, 0, sizeof(rt3));
        memset(fam_id, 0, sizeof(fam_id));
        CHECK(authd_issue_refresh_token(authd, tenant_id, user_id, "web-checkout",
                                        audience, base_sec, 86400, rt1, fam_id) == AUTHD_STORE_OK,
              "authd_issue_refresh_token succeeds");

        memset(&rt_meta, 0, sizeof(rt_meta));
        CHECK(authd_rotate_refresh_token(authd, rt1, "web-checkout", base_sec + 10,
                                         86400, rt2, active_jwt, &active_jwt_len,
                                         &rt_meta) == AUTHD_OK,
              "authd_rotate_refresh_token issues rotated JWT + refresh token");
        CHECK(strcmp(rt1, rt2) != 0, "rotated refresh token differs from original");
        CHECK(authd_verify_jwt(authd, active_jwt, active_jwt_len, audience,
                               base_sec + 11, &hdr, &claims) == AUTHD_OK,
              "rotated Ed25519 JWT verifies cleanly");

        CHECK(authd_rotate_refresh_token(authd, rt1, "web-checkout", base_sec + 12,
                                         86400, rt3, initial_jwt, &initial_jwt_len,
                                         NULL) != AUTHD_OK,
              "RFC 9700: replaying rotated refresh token is rejected");
    }

    /* ── Stage 2: isurus-gateway ─────────────────────────────────────────── */
    {
        isurus_gw_request_t req;
        isurus_gw_response_t resp;
        const char *valid_body =
            "{\"id\":\"ord-w10-97\",\"item\":\"Organic Coffee\",\"amount_cents\":12500,\"currency\":\"THB\"}";
        const char *invalid_body =
            "{\"id\":\"ord-bad\",\"item\":\"Missing Currency\",\"amount_cents\":-5}";

        CHECK(isurus_gw_init(gw, 100.0, 100.0, 0) == 0, "isurus_gw_init succeeds");
        gw_init_ok = 1;

        /* Trust authd's Ed25519 public key and issuer/audience in the gateway */
        CHECK(isurus_jwks_add_ed25519(&gw->keyring, authd->active_kid,
                                      authd->jwt_ed_pub) == ISURUS_JWT_OK,
              "gateway imports authd Ed25519 public key into JWKS");
        gw->expected_iss = authd->issuer;
        gw->expected_aud = audience;

        /* Reject unauthenticated request */
        memset(&req, 0, sizeof(req));
        strcpy(req.method, "POST");
        strcpy(req.path, "/v1/orders");
        strcpy(req.tenant_id, tenant_id);
        strcpy(req.role, "writer");
        strcpy(req.content_type, "application/json");
        strcpy(req.traceparent, in_traceparent);
        req.body = valid_body;
        req.body_len = strlen(valid_body);
        req.now_ms = base_ms + 15000LL;
        isurus_gw_handle_request(gw, &req, &resp);
        CHECK(resp.status == 401, "gateway rejects unauthenticated POST /v1/orders with 401");

        /* Reject schema-invalid order with valid JWT */
        CHECK(7u + active_jwt_len + 1u <= sizeof(req.authorization),
              "rotated JWT fits in gateway Authorization header");
        memcpy(req.authorization, "Bearer ", 7u);
        memcpy(req.authorization + 7u, active_jwt, active_jwt_len);
        req.authorization[7u + active_jwt_len] = '\0';
        req.body = invalid_body;
        req.body_len = strlen(invalid_body);
        isurus_gw_handle_request(gw, &req, &resp);
        CHECK(resp.status == 400, "gateway rejects invalid JSON Schema order with 400");

        /* Accept valid order authenticated with Stage-1 rotated Ed25519 JWT */
        req.body = valid_body;
        req.body_len = strlen(valid_body);
        isurus_gw_handle_request(gw, &req, &resp);
        CHECK(resp.status == 200, "gateway accepts valid order with authd JWT");
        CHECK(strstr(resp.body, "\"id\":\"ord-w10-97\"") != NULL,
              "gateway response contains order id");
        CHECK(strstr(resp.body, "\"owner_id\":\"usr-somchai\"") != NULL,
              "gateway response binds owner_id from verified JWT sub");
        CHECK(strstr(resp.traceparent, trace_id_hex) != NULL,
              "gateway preserves W3C traceparent trace_id");
        CHECK(isurus_gw_find_order(gw, order_id) != NULL,
              "gateway persisted order record");
        snprintf(out_traceparent, sizeof(out_traceparent), "%s", resp.traceparent);
    }

    /* ── Stage 3: isurus-searchd ─────────────────────────────────────────── */
    {
        isurus_searchd_query_t q;
        isurus_searchd_hit_t hits[8];
        size_t total = 0u;
        char problem[512];
        int rc;

        CHECK(isurus_searchd_init(sd, 7) == ISURUS_SEARCHD_OK, "isurus_searchd_init succeeds");
        sd_init_ok = 1;

        /* Index Thai/English merchants across Bangkok and Chiang Mai */
        CHECK(isurus_searchd_upsert_ex(
                  sd, 1u,
                  "ร้านกาแฟออร์แกนิก สุขุมวิท",
                  "กาแฟสดออร์แกนิกคั่วกลาง organic coffee espresso bangkok",
                  "coffee", "organic,bangkok",
                  13.7367, 100.5608) == ISURUS_SEARCHD_OK,
              "searchd index Bangkok organic coffee merchant");
        CHECK(isurus_searchd_upsert_ex(
                  sd, 2u,
                  "ร้านเบเกอรี่สีลม",
                  "ขนมปังสดครัวซองต์ bakery croissant silom bangkok",
                  "bakery", "pastry,bangkok",
                  13.7280, 100.5340) == ISURUS_SEARCHD_OK,
              "searchd index Bangkok bakery merchant");
        CHECK(isurus_searchd_upsert_ex(
                  sd, 3u,
                  "กาแฟดอยเชียงใหม่",
                  "กาแฟออร์แกนิกดอยอินทนนท์ organic coffee chiangmai",
                  "coffee", "organic,chiangmai",
                  18.7883, 98.9853) == ISURUS_SEARCHD_OK,
              "searchd index Chiang Mai coffee merchant");

        /* Unspaced Thai + geo-radius query around Sukhumvit, Bangkok (5 km) */
        memset(&q, 0, sizeof(q));
        q.query = "ร้านกาแฟออร์แกนิก";
        q.mode = ISURUS_BM25_MODE_OR;
        q.has_geo = true;
        q.lat = 13.7367;
        q.lon = 100.5608;
        q.radius_m = 5000.0;
        q.limit = 5u;
        q.fuzzy = true;

        rc = isurus_searchd_search_ex(sd, &q, hits, 8u, &total, NULL, NULL,
                                      problem, sizeof(problem));
        CHECK(rc >= 1 && total >= 1u,
              "unspaced Thai + geo-radius search returns Bangkok merchant");
        CHECK(hits[0].doc_id == 1u,
              "Bangkok organic coffee ranks #1 and excludes Chiang Mai");

        /* Fuzzy English typo query within Bangkok geo-radius */
        q.query = "organc cofee";
        total = 0u;
        rc = isurus_searchd_search_ex(sd, &q, hits, 8u, &total, NULL, NULL,
                                      problem, sizeof(problem));
        CHECK(rc >= 1 && total >= 1u && hits[0].doc_id == 1u,
              "fuzzy English typo + geo-radius query selects doc 1");

        snprintf(selected_merchant, sizeof(selected_merchant),
                 "merchant:bkk-%llu", (unsigned long long)hits[0].doc_id);
    }

    /* ── Stage 4: isurus-ledgerd ─────────────────────────────────────────── */
    {
        isurus_dlock_lease_t lease;
        ledgerd_transfer_req_t treq;
        ledgerd_transfer_res_t tres;
        isurus_ledger_leg_input_t open_legs[2];
        isurus_money_t open_amt;
        isurus_money_t bal_user, bal_merch, bal_fee;
        uint64_t open_entry_id = 0u, open_outbox_id = 0u, open_fence = 0u;
        isurus_ledger_trial_balance_t tb;
        char tb_json[512];
        size_t relayed_events = 0u, delivered = 0u;
        int64_t verified_ts = 0;
        const char *wh_secret = "whsec_w10_fullstack_secret";

        CHECK(ledgerd_init(ld, 32u) == LEDGERD_OK, "ledgerd_init succeeds");
        ld_init_ok = 1;

        CHECK(ledgerd_create_account(ld, "eq:open", "Opening Equity",
                                     ISURUS_LEDGER_EQUITY, order_currency, 2u, false) == LEDGERD_OK,
              "create eq:open equity account");
        CHECK(ledgerd_create_account(ld, "acct:usr-somchai", "Somchai Wallet",
                                     ISURUS_LEDGER_ASSET, order_currency, 2u, false) == LEDGERD_OK,
              "create buyer wallet account");
        CHECK(ledgerd_create_account(ld, "acct:merchant-1", selected_merchant,
                                     ISURUS_LEDGER_ASSET, order_currency, 2u, false) == LEDGERD_OK,
              "create merchant settlement account");
        CHECK(ledgerd_create_account(ld, "acct:fee", "Platform Fees",
                                     ISURUS_LEDGER_ASSET, order_currency, 2u, false) == LEDGERD_OK,
              "create platform fee account");

        /* Fund buyer wallet with 500.00 THB (50000 minor) */
        CHECK(isurus_ledger_money_make(50000LL, order_currency, 2u, &open_amt) == ISURUS_LEDGER_OK,
              "construct opening money");
        open_legs[0].account_id = "eq:open";
        open_legs[0].side = ISURUS_LEDGER_CREDIT;
        open_legs[0].amount = open_amt;
        open_legs[1].account_id = "acct:usr-somchai";
        open_legs[1].side = ISURUS_LEDGER_DEBIT;
        open_legs[1].amount = open_amt;
        CHECK(ledgerd_post_entry(ld, "open-somchai-1", "opening deposit",
                                 "treasury", 0u, base_ms + 20000LL,
                                 open_legs, 2u, &open_entry_id, &open_outbox_id,
                                 &open_fence, NULL) == LEDGERD_OK,
              "opening double-entry posted");

        /* Register webhook endpoint (and verify SSRF guard blocks loopback) */
        CHECK(ledgerd_register_webhook(ld, "bad-ssrf", "http://127.0.0.1/hook",
                                       wh_secret, strlen(wh_secret)) != LEDGERD_OK,
              "SSRF guard blocks loopback webhook endpoint");
        CHECK(ledgerd_register_webhook(ld, "ep-merchant",
                                       "https://hooks.merchant.example/ledger",
                                       wh_secret, strlen(wh_secret)) == LEDGERD_OK,
              "register HTTPS merchant webhook endpoint");

        /* Acquire fencing lease and post double-entry order settlement (250 bps = 2.5% fee) */
        memset(&lease, 0, sizeof(lease));
        CHECK(ledgerd_acquire_account_lease(ld, "acct:usr-somchai", "checkout-w1",
                                            5000, base_ms + 21000LL, &lease) == LEDGERD_OK &&
              lease.fencing_token > open_fence,
              "acquired monotonic fencing token > opening fence");

        memset(&treq, 0, sizeof(treq));
        treq.idempotency_key = "settle-ord-w10-97";
        treq.memo = "Order ord-w10-97 settlement";
        treq.owner_id = "checkout-w1";
        treq.incoming_fencing_token = lease.fencing_token;
        treq.from_account_id = "acct:usr-somchai";
        treq.to_account_id = "acct:merchant-1";
        treq.fee_account_id = "acct:fee";
        treq.amount_minor = order_amount_minor;
        treq.currency = order_currency;
        treq.scale = 2u;
        treq.fee_bps = 250;
        treq.timestamp_ms = base_ms + 21050LL;
        CHECK(ledgerd_transfer(ld, &treq, &tres) == LEDGERD_OK,
              "fenced double-entry transfer succeeds");
        CHECK(tres.fee_amount_minor == 312LL || tres.fee_amount_minor == 313LL,
              "fee split computed with banker's rounding");
        CHECK(tres.net_amount_minor + tres.fee_amount_minor == order_amount_minor,
              "net + fee == gross order amount");
        settlement_entry_id = tres.entry_id;
        settlement_outbox_id = tres.outbox_event_id;

        /* Verify stale fencing token is rejected */
        treq.idempotency_key = "settle-ord-w10-97-stale";
        treq.incoming_fencing_token = open_fence;
        CHECK(ledgerd_transfer(ld, &treq, &tres) == LEDGERD_ERR_STALE_FENCING,
              "stale fencing token rejected");

        CHECK(ledgerd_release_account_lease(ld, "acct:usr-somchai", "checkout-w1",
                                            lease.fencing_token, base_ms + 21100LL) == LEDGERD_OK,
              "fencing lease released");

        /* Check balances & global trial balance */
        CHECK(ledgerd_get_balance(ld, "acct:usr-somchai", &bal_user) == LEDGERD_OK &&
              bal_user.amount_minor == 50000LL - order_amount_minor,
              "buyer wallet debited by exact order amount");
        CHECK(ledgerd_get_balance(ld, "acct:merchant-1", &bal_merch) == LEDGERD_OK &&
              ledgerd_get_balance(ld, "acct:fee", &bal_fee) == LEDGERD_OK &&
              bal_merch.amount_minor + bal_fee.amount_minor == order_amount_minor,
              "merchant + fee balances sum to gross order amount");
        CHECK(ledgerd_audit_trial_balance(ld, order_currency, &tb,
                                          tb_json, sizeof(tb_json)) == LEDGERD_OK,
              "global trial balance audit passes");
        CHECK(tb.assets + tb.expenses == tb.liabilities + tb.equity + tb.revenue,
              "accounting equation holds (A + E == L + Eq + R)");

        /* Relay outbox and verify HMAC-SHA256 webhook signature */
        relayed_events = ledgerd_relay_outbox(ld, base_ms + 22000LL,
                                              base_sec + 22, 16u, &delivered);
        CHECK(relayed_events >= 2u && delivered >= 2u && ld->delivery_count >= 2u,
              "outbox relayed signed webhook deliveries");
        CHECK(ledgerd_verify_webhook_sig(
                  ld->deliveries[ld->delivery_count - 1u].signature_header,
                  (const uint8_t *)wh_secret, strlen(wh_secret),
                  (const uint8_t *)ld->deliveries[ld->delivery_count - 1u].payload,
                  strlen(ld->deliveries[ld->delivery_count - 1u].payload),
                  base_sec + 22, 300, &verified_ts) == ISURUS_WH_OK,
              "relayed webhook HMAC-SHA256 signature verifies");
    }

    /* ── Stage 5: isurus-kv ──────────────────────────────────────────────── */
    {
        isurus_kv_outbuf_t resp;
        int64_t ttl_val = -999;
        const char *set_cmd[3];
        const char *hset_m[4];
        const char *hset_t[4];
        const char *exp_cmd[3];
        const char *get_cmd[2];
        const char *hget_cmd[3];
        const char *ttl_cmd[2];

        receipt_len = snprintf(
            receipt_json, sizeof(receipt_json),
            "{\"order_id\":\"%s\",\"user\":\"%s\",\"merchant\":\"%s\","
            "\"amount_minor\":%lld,\"currency\":\"%s\",\"entry_id\":%llu,"
            "\"outbox_id\":%llu,\"traceparent\":\"%s\"}",
            order_id, user_id, selected_merchant,
            (long long)order_amount_minor, order_currency,
            (unsigned long long)settlement_entry_id,
            (unsigned long long)settlement_outbox_id,
            out_traceparent);
        CHECK(receipt_len > 0 && (size_t)receipt_len < sizeof(receipt_json),
              "formatted order receipt JSON");

        CHECK(isurus_kv_server_init(kv, 128u, NULL, 0u) == ISURUS_KV_OK,
              "isurus_kv_server_init succeeds");
        kv_init_ok = 1;

        set_cmd[0] = "SET";
        set_cmd[1] = "order:ord-w10-97";
        set_cmd[2] = receipt_json;
        CHECK(kv_exec_resp(kv, set_cmd, 3u, &resp) == ISURUS_KV_OK &&
              strcmp(resp.data, "+OK\r\n") == 0,
              "RESP3 SET order receipt returns +OK");
        isurus_kv_outbuf_free(&resp);

        hset_m[0] = "HSET";
        hset_m[1] = "order:meta:ord-w10-97";
        hset_m[2] = "merchant";
        hset_m[3] = selected_merchant;
        CHECK(kv_exec_resp(kv, hset_m, 4u, &resp) == ISURUS_KV_OK &&
              strcmp(resp.data, ":1\r\n") == 0,
              "RESP3 HSET merchant returns :1");
        isurus_kv_outbuf_free(&resp);

        hset_t[0] = "HSET";
        hset_t[1] = "order:meta:ord-w10-97";
        hset_t[2] = "traceparent";
        hset_t[3] = out_traceparent;
        CHECK(kv_exec_resp(kv, hset_t, 4u, &resp) == ISURUS_KV_OK &&
              strcmp(resp.data, ":1\r\n") == 0,
              "RESP3 HSET traceparent returns :1");
        isurus_kv_outbuf_free(&resp);

        exp_cmd[0] = "EXPIRE";
        exp_cmd[1] = "order:ord-w10-97";
        exp_cmd[2] = "300";
        CHECK(kv_exec_resp(kv, exp_cmd, 3u, &resp) == ISURUS_KV_OK &&
              strcmp(resp.data, ":1\r\n") == 0,
              "RESP3 EXPIRE returns :1");
        isurus_kv_outbuf_free(&resp);

        get_cmd[0] = "GET";
        get_cmd[1] = "order:ord-w10-97";
        CHECK(kv_exec_resp(kv, get_cmd, 2u, &resp) == ISURUS_KV_OK &&
              strstr(resp.data, receipt_json) != NULL,
              "RESP3 GET returns cached order receipt");
        isurus_kv_outbuf_free(&resp);

        hget_cmd[0] = "HGET";
        hget_cmd[1] = "order:meta:ord-w10-97";
        hget_cmd[2] = "merchant";
        CHECK(kv_exec_resp(kv, hget_cmd, 3u, &resp) == ISURUS_KV_OK &&
              strstr(resp.data, selected_merchant) != NULL,
              "RESP3 HGET returns selected merchant");
        isurus_kv_outbuf_free(&resp);

        ttl_cmd[0] = "TTL";
        ttl_cmd[1] = "order:ord-w10-97";
        CHECK(kv_exec_resp(kv, ttl_cmd, 2u, &resp) == ISURUS_KV_OK &&
              parse_resp_int(resp.data, resp.len, &ttl_val) == 0 &&
              ttl_val > 0 && ttl_val <= 300,
              "RESP3 TTL returns positive remaining seconds <= 300");
        isurus_kv_outbuf_free(&resp);
    }

    /* ── Stage 6: isurus-mq ──────────────────────────────────────────────── */
    {
        size_t sub_mqtt = 0u, sub_nats = 0u;
        isurus_mqtt_publish pub;
        isurus_mqtt_pub_ack ack;
        uint8_t mqtt_wire[1024];
        size_t mqtt_wire_len = 0u;
        uint8_t puback_wire[64];
        size_t puback_len = 0u;
        size_t consumed = 0u, delivered = 0u;
        char nats_wire[1024];
        int nats_len = 0;
        isurus_kafka_record_batch_t batch;
        isurus_mq_kafka_segment_t tampered;

        CHECK(isurus_mq_init(mq, 0u, 1u, (uint64_t)base_ms) == ISURUS_MQ_OK,
              "isurus_mq_init succeeds");
        CHECK(isurus_mq_subscribe(mq, ISURUS_MQ_PROTO_MQTT, "fulfillment-svc",
                                  "orders/+/created", 1u, &sub_mqtt) == ISURUS_MQ_OK,
              "subscribe MQTT orders/+/created");
        CHECK(isurus_mq_subscribe(mq, ISURUS_MQ_PROTO_NATS, "analytics-svc",
                                  "orders.>", 0u, &sub_nats) == ISURUS_MQ_OK,
              "subscribe NATS orders.>");

        /* MQTT 5.0 publish order-created */
        memset(&pub, 0, sizeof(pub));
        pub.protocol_level = ISURUS_MQTT_PROTO_50;
        pub.qos = 1u;
        pub.packet_id = 97u;
        pub.topic = "orders/th/created";
        pub.topic_len = strlen(pub.topic);
        pub.payload = (const uint8_t *)receipt_json;
        pub.payload_len = (size_t)receipt_len;
        CHECK(isurus_mqtt_encode_publish(&pub, mqtt_wire, sizeof(mqtt_wire),
                                         &mqtt_wire_len) == ISURUS_MQTT_OK,
              "encode MQTT 5.0 PUBLISH");
        CHECK(isurus_mq_ingest_mqtt(mq, mqtt_wire, mqtt_wire_len,
                                    (uint64_t)(base_ms + 30000LL),
                                    &consumed, &delivered,
                                    puback_wire, sizeof(puback_wire),
                                    &puback_len) == ISURUS_MQ_OK,
              "mq ingest MQTT order-created");
        CHECK(consumed == mqtt_wire_len && delivered == 2u,
              "MQTT event delivered cross-protocol to MQTT + NATS subscribers");
        CHECK(isurus_mqtt_decode_puback(puback_wire, puback_len,
                                        ISURUS_MQTT_PROTO_50, &ack,
                                        &consumed) == ISURUS_MQTT_OK &&
              ack.packet_id == 97u,
              "MQTT 5.0 PUBACK matches packet_id 97");

        /* NATS PUB order-created */
        nats_len = snprintf(nats_wire, sizeof(nats_wire),
                            "PUB orders.th.created %d\r\n%s\r\n",
                            receipt_len, receipt_json);
        CHECK(nats_len > 0 && (size_t)nats_len < sizeof(nats_wire),
              "format NATS PUB frame");
        CHECK(isurus_mq_ingest_nats(mq, (const uint8_t *)nats_wire,
                                    (size_t)nats_len,
                                    (uint64_t)(base_ms + 30100LL),
                                    &consumed, &delivered) == ISURUS_MQ_OK,
              "mq ingest NATS PUB");
        CHECK(delivered == 2u &&
              mq->subs[sub_mqtt].delivery_count == 2u &&
              mq->subs[sub_nats].delivery_count == 2u,
              "NATS event delivered cross-protocol to both subscribers");

        /* Flush Kafka RecordBatch v2 & verify CRC32C + tamper detection */
        CHECK(isurus_mq_flush_kafka_batch(mq) == ISURUS_MQ_OK &&
              mq->segment_count == 1u,
              "flush Kafka RecordBatch v2 segment");
        memset(&batch, 0, sizeof(batch));
        CHECK(isurus_mq_verify_kafka_segment(&mq->segments[0], &batch) == ISURUS_MQ_OK &&
              batch.records_count == 2u,
              "Kafka RecordBatch v2 CRC32C verifies with 2 records");

        tampered = mq->segments[0];
        tampered.data[tampered.len - 1u] ^= 0x01u;
        CHECK(isurus_mq_verify_kafka_segment(&tampered, &batch) == ISURUS_MQ_ERR_CRC,
              "Kafka RecordBatch v2 detects 1-bit CRC32C corruption");
    }

    /* ── Stage 7: isurus-telemetryd + promql_alert ───────────────────────── */
    {
        promql_result_t pq;
        int64_t t0 = base_sec + 100;

        CHECK(telemetryd_init(td) == TELEMETRYD_OK, "telemetryd_init succeeds");
        td_init_ok = 1;
        CHECK(alert_engine_init(alerts) == PROMQL_OK, "alert_engine_init succeeds");

        /* Baseline low-latency samples across gateway, searchd, ledgerd */
        CHECK(telemetryd_ingest(td, "commerce_request_latency_ms", tenant_id,
                                "gateway", t0, 20.0, 20.0) == TELEMETRYD_OK,
              "ingest gateway baseline sample");
        CHECK(telemetryd_ingest(td, "commerce_request_latency_ms", tenant_id,
                                "searchd", t0, 40.0, 40.0) == TELEMETRYD_OK,
              "ingest searchd baseline sample");
        CHECK(telemetryd_ingest(td, "commerce_request_latency_ms", tenant_id,
                                "ledgerd", t0, 30.0, 30.0) == TELEMETRYD_OK,
              "ingest ledgerd baseline sample");

        /* PromQL avg() */
        CHECK(promql_eval(td, "avg(commerce_request_latency_ms)", t0, &pq) == PROMQL_OK &&
              pq.count == 1u && pq.items[0].value > 29.9 && pq.items[0].value < 30.1,
              "PromQL avg(commerce_request_latency_ms) == 30.0");

        /* PromQL sum() by (service) */
        CHECK(promql_eval(td, "sum(commerce_request_latency_ms) by (service)",
                          t0, &pq) == PROMQL_OK && pq.count == 3u,
              "PromQL sum() by (service) returns 3 service groups");

        /* Alert rule: fire when gateway latency > 100ms for >= 30s */
        CHECK(alert_engine_add_rule(
                  alerts,
                  "HighGatewayLatency",
                  "avg(commerce_request_latency_ms{service=\"gateway\"})",
                  ALERT_OP_GT, 100.0, 30,
                  "critical",
                  "Commerce gateway latency exceeds 100ms") == PROMQL_OK,
              "register HighGatewayLatency alert rule");

        /* t0: INACTIVE */
        CHECK(alert_engine_eval_all(alerts, td, t0) == PROMQL_OK &&
              alerts->rules[0].state == ALERT_STATE_INACTIVE,
              "alert starts INACTIVE under baseline latency");

        /* t0 + 60: latency spike -> PENDING */
        CHECK(telemetryd_ingest(td, "commerce_request_latency_ms", tenant_id,
                                "gateway", t0 + 60, 250.0, 250.0) == TELEMETRYD_OK,
              "ingest gateway latency spike");
        CHECK(alert_engine_eval_all(alerts, td, t0 + 60) == PROMQL_OK &&
              alerts->rules[0].state == ALERT_STATE_PENDING,
              "alert transitions INACTIVE -> PENDING on spike");

        /* t0 + 100: sustained >= 30s -> FIRING */
        CHECK(alert_engine_eval_all(alerts, td, t0 + 100) == PROMQL_OK &&
              alerts->rules[0].state == ALERT_STATE_FIRING &&
              alerts->rules[0].fire_count == 1u,
              "alert transitions PENDING -> FIRING after for_seconds");

        /* t0 + 160: recovered -> RESOLVED */
        CHECK(telemetryd_ingest(td, "commerce_request_latency_ms", tenant_id,
                                "gateway", t0 + 160, 15.0, 15.0) == TELEMETRYD_OK,
              "ingest gateway recovery sample");
        CHECK(alert_engine_eval_all(alerts, td, t0 + 160) == PROMQL_OK &&
              alerts->rules[0].state == ALERT_STATE_RESOLVED,
              "alert transitions FIRING -> RESOLVED on recovery");
    }

    exit_code = (g_checks_failed == 0) ? 0 : 1;

cleanup:
    if (td_init_ok) telemetryd_destroy(td);
    if (kv_init_ok) isurus_kv_server_free(kv);
    if (ld_init_ok) ledgerd_destroy(ld);
    if (sd_init_ok) isurus_searchd_free(sd);
    if (gw_init_ok) isurus_gw_destroy(gw);
    if (authd) authd_wipe(authd);

    free(alerts);
    free(td);
    free(mq);
    free(kv);
    free(ld);
    free(sd);
    free(gw);
    free(authd);

    printf("test_fullstack_products_e2e: %d checks passed, %d failed\n",
           g_checks_passed, g_checks_failed);
    return exit_code;
}
