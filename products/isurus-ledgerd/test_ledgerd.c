/*
 * products/isurus-ledgerd/test_ledgerd.c
 *
 * Comprehensive test suite for isurus-ledgerd under strict ISO C99 + ASan/UBSan.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "ledgerd_core.h"
#include "ledger_disk.h"

static void seed_account(ledgerd_t *svc, const char *acct_id, const char *equity_id,
                         int64_t amount_minor, const char *idem_key, int64_t now_ms) {
    isurus_ledger_leg_input_t legs[2];
    uint64_t entry_id = 0ULL;
    uint64_t ob_id = 0ULL;
    uint64_t fence = 0ULL;
    bool replay = false;

    assert(isurus_ledger_money_make(amount_minor, "USD", 2, &legs[0].amount) == ISURUS_LEDGER_OK);
    assert(isurus_ledger_money_make(amount_minor, "USD", 2, &legs[1].amount) == ISURUS_LEDGER_OK);
    legs[0].account_id = acct_id;
    legs[0].side = ISURUS_LEDGER_DEBIT;
    legs[1].account_id = equity_id;
    legs[1].side = ISURUS_LEDGER_CREDIT;

    assert(ledgerd_post_entry(svc, idem_key, "seed", "seeder", 0ULL, now_ms,
                              legs, 2U, &entry_id, &ob_id, &fence, &replay) == LEDGERD_OK);
    assert(entry_id > 0ULL && ob_id > 0ULL && fence > 0ULL && !replay);
}

static void test_accounts_and_bankers_rounding(void) {
    ledgerd_t svc;
    int64_t fee = 0;
    int64_t net = 0;
    isurus_money_t bal;
    ledgerd_transfer_req_t req;
    ledgerd_transfer_res_t res;

    assert(ledgerd_init(&svc, 64U) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "eq:open", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:a", "Alice", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:b", "Bob", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:fee", "Fees", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:a", "Dup", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_ERR_ACCOUNT_EXISTS);
    assert(ledgerd_create_account(&svc, "acct:bad", "BadCCY", ISURUS_LEDGER_ASSET, "us", 2, false) == LEDGERD_ERR_INVALID_ARG);

    /* Banker's rounding (ROUND_HALF_EVEN) exact half-cent tie cases at 5000 bps (50%): */
    assert(ledgerd_compute_fee_split(1, "USD", 2, 5000, &fee, &net) == LEDGERD_OK && fee == 0 && net == 1); /* 0.5 -> 0 */
    assert(ledgerd_compute_fee_split(3, "USD", 2, 5000, &fee, &net) == LEDGERD_OK && fee == 2 && net == 1); /* 1.5 -> 2 */
    assert(ledgerd_compute_fee_split(5, "USD", 2, 5000, &fee, &net) == LEDGERD_OK && fee == 2 && net == 3); /* 2.5 -> 2 */
    assert(ledgerd_compute_fee_split(7, "USD", 2, 5000, &fee, &net) == LEDGERD_OK && fee == 4 && net == 3); /* 3.5 -> 4 */

    seed_account(&svc, "acct:a", "eq:open", 5000, "seed-a", 1000);

    memset(&req, 0, sizeof(req));
    req.idempotency_key = "xfer-half-even";
    req.memo = "Banker fee split";
    req.from_account_id = "acct:a";
    req.to_account_id = "acct:b";
    req.fee_account_id = "acct:fee";
    req.amount_minor = 1005;
    req.currency = "USD";
    req.scale = 2;
    req.fee_bps = 250; /* 2.5% of 1005 = 25.125 -> 25 */
    req.timestamp_ms = 1010;
    assert(ledgerd_transfer(&svc, &req, &res) == LEDGERD_OK);
    assert(res.fee_amount_minor == 25 && res.net_amount_minor == 980);

    /* Idempotency replay must not change balances or emit a second outbox event */
    {
        size_t ob_before = isurus_outbox_count_by_state(&svc.outbox, ISURUS_OUTBOX_STATE_PENDING);
        ledgerd_transfer_res_t rep;
        assert(ledgerd_transfer(&svc, &req, &rep) == LEDGERD_ERR_DUPLICATE_KEY);
        assert(rep.idempotent_replay && rep.entry_id == res.entry_id);
        assert(isurus_outbox_count_by_state(&svc.outbox, ISURUS_OUTBOX_STATE_PENDING) == ob_before);
    }

    assert(ledgerd_get_balance(&svc, "acct:a", &bal) == LEDGERD_OK && bal.amount_minor == 3995);
    assert(ledgerd_get_balance(&svc, "acct:b", &bal) == LEDGERD_OK && bal.amount_minor == 980);
    assert(ledgerd_get_balance(&svc, "acct:fee", &bal) == LEDGERD_OK && bal.amount_minor == 25);

    /* Overdraft denied atomically */
    req.idempotency_key = "xfer-overdraft";
    req.amount_minor = 4000;
    req.fee_bps = 0;
    assert(ledgerd_transfer(&svc, &req, &res) == LEDGERD_ERR_OVERDRAFT);
    assert(ledgerd_get_balance(&svc, "acct:a", &bal) == LEDGERD_OK && bal.amount_minor == 3995);

    ledgerd_destroy(&svc);
    printf("  [PASS] test_accounts_and_bankers_rounding\n");
}

static void test_dlock_fencing_split_brain(void) {
    ledgerd_t svc;
    isurus_dlock_lease_t l1;
    isurus_dlock_lease_t l2;
    ledgerd_transfer_req_t req;
    ledgerd_transfer_res_t res;

    assert(ledgerd_init(&svc, 32U) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "eq:open", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:src", "Source", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:dst", "Dest", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    seed_account(&svc, "acct:src", "eq:open", 1000, "seed-fence", 2000);

    /* Worker 1 acquires lease, Worker 2 is blocked until TTL expires */
    assert(ledgerd_acquire_account_lease(&svc, "acct:src", "w1", 500, 2100, &l1) == LEDGERD_OK);
    assert(ledgerd_acquire_account_lease(&svc, "acct:src", "w2", 500, 2200, &l2) == LEDGERD_ERR_LOCK_HELD);
    assert(ledgerd_acquire_account_lease(&svc, "acct:src", "w2", 500, 2700, &l2) == LEDGERD_OK);
    assert(l2.fencing_token > l1.fencing_token);

    /* Worker 1 cannot release Worker 2's lease */
    assert(ledgerd_release_account_lease(&svc, "acct:src", "w1", l1.fencing_token, 2710) == LEDGERD_ERR_STALE_FENCING);

    /* Worker 2 commits with newer token */
    memset(&req, 0, sizeof(req));
    req.idempotency_key = "fence-ok";
    req.owner_id = "w2";
    req.incoming_fencing_token = l2.fencing_token;
    req.from_account_id = "acct:src";
    req.to_account_id = "acct:dst";
    req.amount_minor = 300;
    req.currency = "USD";
    req.scale = 2;
    req.timestamp_ms = 2720;
    assert(ledgerd_transfer(&svc, &req, &res) == LEDGERD_OK);

    /* Worker 1 wakes up from GC pause and tries split-brain spend with stale token */
    req.idempotency_key = "fence-stale";
    req.owner_id = "w1";
    req.incoming_fencing_token = l1.fencing_token;
    req.amount_minor = 300;
    req.timestamp_ms = 2730;
    assert(ledgerd_transfer(&svc, &req, &res) == LEDGERD_ERR_STALE_FENCING);

    assert(ledgerd_release_account_lease(&svc, "acct:src", "w2", l2.fencing_token, 2740) == LEDGERD_OK);
    ledgerd_destroy(&svc);
    printf("  [PASS] test_dlock_fencing_split_brain\n");
}

static void test_outbox_hmac_and_ssrf(void) {
    ledgerd_t svc;
    const char *secret = "whsec_prod_test_secret_987654";
    int64_t ts = 1750000000LL;
    int64_t out_ts = 0;
    size_t deliveries = 0U;
    size_t processed = 0U;
    char tampered[1024];

    assert(ledgerd_init(&svc, 32U) == LEDGERD_OK);

    /* SSRF guard must reject private IPs, loopback, link-local, metadata, IPv6-mapped metadata, HTTP */
    assert(ledgerd_register_webhook(&svc, "e1", "http://169.254.169.254/latest/meta-data/", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e2", "https://169.254.169.254/latest/meta-data/", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e3", "https://10.20.30.40/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e4", "https://172.16.0.1/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e5", "https://192.168.1.10/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e6", "https://127.0.0.1/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e7", "https://localhost/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e8", "https://[::1]/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e9", "https://[::ffff:169.254.169.254]/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);
    assert(ledgerd_register_webhook(&svc, "e10", "http://webhooks.example.com/hook", secret, strlen(secret)) == LEDGERD_ERR_SSRF_BLOCKED);

    /* Public HTTPS URL is allowed */
    assert(ledgerd_register_webhook(&svc, "good", "https://webhooks.example.com/ledger", secret, strlen(secret)) == LEDGERD_OK);

    assert(ledgerd_create_account(&svc, "eq:open", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:x", "X", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    seed_account(&svc, "acct:x", "eq:open", 500, "seed-wh", 3000);

    processed = ledgerd_relay_outbox(&svc, 3010, ts, 16U, &deliveries);
    assert(processed == 1U && deliveries == 1U);
    assert(isurus_outbox_count_by_state(&svc.outbox, ISURUS_OUTBOX_STATE_PUBLISHED) == 1U);

    /* Verify authentic Stripe-style HMAC-SHA256 signature */
    assert(ledgerd_verify_webhook_sig(
        svc.deliveries[0].signature_header,
        (const uint8_t *)secret, strlen(secret),
        (const uint8_t *)svc.deliveries[0].payload, svc.deliveries[0].payload_len,
        ts + 10, 300, &out_ts
    ) == ISURUS_WH_OK && out_ts == ts);

    /* Tampered payload fails constant-time verification */
    snprintf(tampered, sizeof(tampered), "%s ", svc.deliveries[0].payload);
    assert(ledgerd_verify_webhook_sig(
        svc.deliveries[0].signature_header,
        (const uint8_t *)secret, strlen(secret),
        (const uint8_t *)tampered, strlen(tampered),
        ts + 10, 300, &out_ts
    ) == ISURUS_WH_ERR_BAD_SIGNATURE);

    /* Expired timestamp fails verification */
    assert(ledgerd_verify_webhook_sig(
        svc.deliveries[0].signature_header,
        (const uint8_t *)secret, strlen(secret),
        (const uint8_t *)svc.deliveries[0].payload, svc.deliveries[0].payload_len,
        ts + 301, 300, &out_ts
    ) == ISURUS_WH_ERR_TIMESTAMP_EXPIRED);

    ledgerd_destroy(&svc);
    printf("  [PASS] test_outbox_hmac_and_ssrf\n");
}

typedef struct {
    ledgerd_t *svc;
    int worker_id;
    int count;
    int succeeded;
} worker_arg_t;

static void *concurrent_transfer_worker(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    int i;
    for (i = 0; i < w->count; i++) {
        char idem[64];
        char owner[32];
        ledgerd_transfer_req_t req;
        ledgerd_transfer_res_t res;
        ledgerd_err_t err;

        snprintf(idem, sizeof(idem), "mt-w%d-%d", w->worker_id, i);
        snprintf(owner, sizeof(owner), "worker-%d", w->worker_id);
        memset(&req, 0, sizeof(req));
        req.idempotency_key = idem;
        req.memo = "concurrent";
        req.owner_id = owner;
        /* Alternate directions to stress canonical lock sorting (deadlock freedom) */
        if (w->worker_id % 2 == 0) {
            req.from_account_id = "acct:c1";
            req.to_account_id = "acct:c2";
        } else {
            req.from_account_id = "acct:c2";
            req.to_account_id = "acct:c1";
        }
        req.amount_minor = 10;
        req.currency = "USD";
        req.scale = 2;
        err = ledgerd_transfer(w->svc, &req, &res);
        if (err == LEDGERD_OK) {
            w->succeeded++;
        }
    }
    return NULL;
}

static void test_concurrent_transfers_and_trial_balance(void) {
    ledgerd_t svc;
    pthread_t th[4];
    worker_arg_t args[4];
    int i;
    isurus_ledger_trial_balance_t tb;
    isurus_money_t b1;
    isurus_money_t b2;
    char audit_json[1024];

    assert(ledgerd_init(&svc, 512U) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "eq:open", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:c1", "C1", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledgerd_create_account(&svc, "acct:c2", "C2", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    seed_account(&svc, "acct:c1", "eq:open", 10000, "seed-c1", 4000);
    seed_account(&svc, "acct:c2", "eq:open", 10000, "seed-c2", 4001);

    for (i = 0; i < 4; i++) {
        args[i].svc = &svc;
        args[i].worker_id = i;
        args[i].count = 25;
        args[i].succeeded = 0;
        assert(pthread_create(&th[i], NULL, concurrent_transfer_worker, &args[i]) == 0);
    }
    for (i = 0; i < 4; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    assert(ledgerd_get_balance(&svc, "acct:c1", &b1) == LEDGERD_OK);
    assert(ledgerd_get_balance(&svc, "acct:c2", &b2) == LEDGERD_OK);
    assert(b1.amount_minor + b2.amount_minor == 20000);

    assert(ledgerd_audit_trial_balance(&svc, "USD", &tb, audit_json, sizeof(audit_json)) == LEDGERD_OK);
    assert(tb.balanced && tb.assets == 20000 && tb.equity == 20000);

    /* Simulated corruption MUST be detected by replay verification */
    svc.ledger.accounts[1].balance_minor += 1;
    assert(ledgerd_audit_trial_balance(&svc, "USD", &tb, audit_json, sizeof(audit_json)) == LEDGERD_ERR_TRIAL_BALANCE);

    ledgerd_destroy(&svc);
    printf("  [PASS] test_concurrent_transfers_and_trial_balance\n");
}

static void test_http_router_and_rfc9457(void) {
    ledgerd_t svc;
    int status = 0;
    const char *ctype = NULL;
    char body[2048];

    assert(ledgerd_init(&svc, 64U) == LEDGERD_OK);

    assert(ledgerd_handle_http_request(&svc, "GET", "/health", NULL, &status, &ctype, body, sizeof(body)) == 0);
    assert(status == 200 && strstr(body, "\"status\":\"ok\"") != NULL);

    assert(ledgerd_handle_http_request(&svc, "POST", "/v1/accounts",
        "{\"id\":\"eq:init\",\"type\":\"EQUITY\",\"currency\":\"USD\",\"scale\":2}",
        &status, &ctype, body, sizeof(body)) == 0 && status == 201);
    assert(ledgerd_handle_http_request(&svc, "POST", "/v1/accounts",
        "{\"id\":\"acct:u1\",\"type\":\"ASSET\",\"currency\":\"USD\",\"scale\":2}",
        &status, &ctype, body, sizeof(body)) == 0 && status == 201);

    /* Duplicate account returns 409 RFC 9457 application/problem+json */
    assert(ledgerd_handle_http_request(&svc, "POST", "/v1/accounts",
        "{\"id\":\"acct:u1\",\"type\":\"ASSET\",\"currency\":\"USD\",\"scale\":2}",
        &status, &ctype, body, sizeof(body)) == 0);
    assert(status == 409 && strcmp(ctype, ISURUS_JSP_PROBLEM_MEDIA_TYPE) == 0);
    assert(strstr(body, "\"status\":409") != NULL && strstr(body, "account-exists") != NULL);

    /* SSRF blocked webhook returns 400 RFC 9457 problem */
    assert(ledgerd_handle_http_request(&svc, "POST", "/v1/webhooks",
        "{\"id\":\"bad\",\"url\":\"http://169.254.169.254/latest/meta-data/\",\"secret\":\"s3cr3t\"}",
        &status, &ctype, body, sizeof(body)) == 0);
    assert(status == 400 && strcmp(ctype, ISURUS_JSP_PROBLEM_MEDIA_TYPE) == 0);
    assert(strstr(body, "ssrf-url-blocked") != NULL);

    /* Missing account returns 404 RFC 9457 problem */
    assert(ledgerd_handle_http_request(&svc, "GET", "/v1/accounts/acct:missing",
        NULL, &status, &ctype, body, sizeof(body)) == 0);
    assert(status == 404 && strcmp(ctype, ISURUS_JSP_PROBLEM_MEDIA_TYPE) == 0);

    ledgerd_destroy(&svc);
    printf("  [PASS] test_http_router_and_rfc9457\n");
}

static void test_fx_bankers_rounding(void) {
    ledger_fx_quote_t q;
    int64_t out = 0;
    uint8_t scale = 99U;

    /* Supported currency minor-unit scales */
    assert(ledger_fx_currency_scale("USD", &scale) && scale == 2U);
    assert(ledger_fx_currency_scale("THB", &scale) && scale == 2U);
    assert(ledger_fx_currency_scale("EUR", &scale) && scale == 2U);
    assert(ledger_fx_currency_scale("JPY", &scale) && scale == 0U);
    assert(!ledger_fx_currency_scale("GBP", &scale));
    assert(ledger_fx_default_quote("USD", "GBP", &q) == LEDGERD_ERR_INVALID_ARG);

    /* Exact banker's rounding (ROUND_HALF_EVEN) ties at 0.5x rate */
    memset(&q, 0, sizeof(q));
    memcpy(q.from_ccy, "USD", 4U);
    memcpy(q.to_ccy, "EUR", 4U);
    q.from_scale = 2U;
    q.to_scale = 2U;
    q.rate_micro = 500000ULL; /* 0.5 */
    assert(ledger_fx_convert(1, &q, &out) == LEDGERD_OK && out == 0);   /* 0.5 -> 0 */
    assert(ledger_fx_convert(3, &q, &out) == LEDGERD_OK && out == 2);   /* 1.5 -> 2 */
    assert(ledger_fx_convert(5, &q, &out) == LEDGERD_OK && out == 2);   /* 2.5 -> 2 */
    assert(ledger_fx_convert(7, &q, &out) == LEDGERD_OK && out == 4);   /* 3.5 -> 4 */
    assert(ledger_fx_convert(-3, &q, &out) == LEDGERD_OK && out == -2); /* -1.5 -> -2 */
    assert(ledger_fx_convert(-5, &q, &out) == LEDGERD_OK && out == -2); /* -2.5 -> -2 */

    /* Cross-scale conversion: USD (scale 2) -> JPY (scale 0) at 1 USD = 150.00 JPY */
    memset(&q, 0, sizeof(q));
    memcpy(q.from_ccy, "USD", 4U);
    memcpy(q.to_ccy, "JPY", 4U);
    q.from_scale = 2U;
    q.to_scale = 0U;
    q.rate_micro = 150000000ULL;
    assert(ledger_fx_convert(1000, &q, &out) == LEDGERD_OK && out == 1500); /* $10.00 -> 1500 JPY */
    assert(ledger_fx_convert(1, &q, &out) == LEDGERD_OK && out == 2);       /* $0.01 * 150 = 1.5 -> 2 JPY */
    assert(ledger_fx_convert(3, &q, &out) == LEDGERD_OK && out == 4);       /* $0.03 * 150 = 4.5 -> 4 JPY */

    /* Default quotes across USD/THB/EUR/JPY */
    assert(ledger_fx_default_quote("USD", "THB", &q) == LEDGERD_OK);
    assert(ledger_fx_convert(100, &q, &out) == LEDGERD_OK && out > 3000 && out < 4000);
    assert(ledger_fx_default_quote("EUR", "USD", &q) == LEDGERD_OK);
    assert(ledger_fx_convert(1000, &q, &out) == LEDGERD_OK && out == 1080);
    assert(ledger_fx_default_quote("JPY", "USD", &q) == LEDGERD_OK);
    assert(ledger_fx_convert(1000, &q, &out) == LEDGERD_OK && out == 650);

    /* Spread deduction (100 bps = 1%) */
    memset(&q, 0, sizeof(q));
    memcpy(q.from_ccy, "USD", 4U);
    memcpy(q.to_ccy, "THB", 4U);
    q.from_scale = 2U;
    q.to_scale = 2U;
    q.rate_micro = 35000000ULL;
    q.spread_bps = 100;
    assert(ledger_fx_convert(1000, &q, &out) == LEDGERD_OK && out == 34650); /* 350.00 - 1% = 346.50 */

    printf("  [PASS] test_fx_bankers_rounding\n");
}

#ifndef _WIN32
static void cleanup_test_dir(const char *dir) {
    char path[700];
    snprintf(path, sizeof(path), "%s/%s", dir, LEDGER_DISK_WAL_FILE);
    (void)unlink(path);
    snprintf(path, sizeof(path), "%s/%s", dir, LEDGER_DISK_SNAP_FILE);
    (void)unlink(path);
    snprintf(path, sizeof(path), "%s/%s", dir, LEDGER_DISK_SNAP_TMP_FILE);
    (void)unlink(path);
    snprintf(path, sizeof(path), "%s/%s", dir, LEDGER_DISK_AUDIT_FILE);
    (void)unlink(path);
    (void)rmdir(dir);
}

static void test_disk_journal_torn_tail_and_checkpoint(void) {
    char dir[256];
    ledgerd_t svc;
    ledger_disk_store_t store;
    ledgerd_transfer_req_t req;
    ledgerd_transfer_res_t res;
    isurus_ledger_leg_input_t seed_legs[2];
    uint64_t seed_eid = 0ULL;
    isurus_money_t bal;
    isurus_ledger_trial_balance_t tb;
    char audit_json[1024];
    int fd;
    const uint8_t garbage[19] = { 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    struct stat st;

    snprintf(dir, sizeof(dir), "/tmp/isurus_ledgerd_test_%ld_wal", (long)getpid());
    cleanup_test_dir(dir);

    /* Phase 1: Write accounts + seed + transfer + audit export */
    assert(ledgerd_init(&svc, 64U) == LEDGERD_OK);
    assert(ledger_disk_open(&store, dir, &svc) == 0);

    assert(ledger_disk_create_account(&store, &svc, "eq:open", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == LEDGERD_OK);
    assert(ledger_disk_create_account(&store, &svc, "acct:alice", "Alice", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledger_disk_create_account(&store, &svc, "acct:bob", "Bob", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);
    assert(ledger_disk_create_account(&store, &svc, "acct:fees", "Fees", ISURUS_LEDGER_ASSET, "USD", 2, false) == LEDGERD_OK);

    assert(isurus_ledger_money_make(10000, "USD", 2, &seed_legs[0].amount) == ISURUS_LEDGER_OK);
    assert(isurus_ledger_money_make(10000, "USD", 2, &seed_legs[1].amount) == ISURUS_LEDGER_OK);
    seed_legs[0].account_id = "acct:alice";
    seed_legs[0].side = ISURUS_LEDGER_DEBIT;
    seed_legs[1].account_id = "eq:open";
    seed_legs[1].side = ISURUS_LEDGER_CREDIT;
    assert(ledger_disk_post_entry(&store, &svc, "wal-seed-1", "seed", "sys", 0ULL, 1000,
                                  seed_legs, 2U, &seed_eid, NULL, NULL, NULL) == LEDGERD_OK);

    memset(&req, 0, sizeof(req));
    req.idempotency_key = "wal-xfer-1";
    req.memo = "first";
    req.from_account_id = "acct:alice";
    req.to_account_id = "acct:bob";
    req.fee_account_id = "acct:fees";
    req.amount_minor = 1005;
    req.currency = "USD";
    req.scale = 2;
    req.fee_bps = 250;
    req.timestamp_ms = 1010;
    assert(ledger_disk_transfer(&store, &svc, &req, &res) == LEDGERD_OK);

    /* Export immutable hash-chained audit log */
    assert(ledger_disk_export_audit_log(&svc, store.audit_path) == 0);
    assert(stat(store.audit_path, &st) == 0 && st.st_size > 0);

    ledger_disk_close(&store);
    ledgerd_destroy(&svc);

    /* Inject torn tail bytes into ledger.wal */
    fd = open(store.wal_path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, garbage, sizeof(garbage)) == (ssize_t)sizeof(garbage));
    (void)close(fd);

    /* Phase 2: Reopen must truncate torn tail & recover exact state */
    assert(ledgerd_init(&svc, 64U) == LEDGERD_OK);
    assert(ledger_disk_open(&store, dir, &svc) == 0);
    assert(store.wal_truncated_bytes == sizeof(garbage));
    assert(ledgerd_get_balance(&svc, "acct:alice", &bal) == LEDGERD_OK && bal.amount_minor == 8995);
    assert(ledgerd_get_balance(&svc, "acct:bob", &bal) == LEDGERD_OK && bal.amount_minor == 980);
    assert(ledgerd_get_balance(&svc, "acct:fees", &bal) == LEDGERD_OK && bal.amount_minor == 25);
    assert(ledgerd_audit_trial_balance(&svc, "USD", &tb, audit_json, sizeof(audit_json)) == LEDGERD_OK);
    assert(tb.balanced && tb.assets == 10000 && tb.equity == 10000);

    /* Phase 3: Atomic checkpoint snapshot + subsequent WAL delta transfer */
    assert(ledger_disk_checkpoint(&store, &svc) == 0);
    assert(stat(store.snap_path, &st) == 0 && st.st_size > 0);

    req.idempotency_key = "wal-xfer-2";
    req.memo = "after checkpoint";
    req.amount_minor = 500;
    req.fee_bps = 0;
    req.timestamp_ms = 1020;
    assert(ledger_disk_transfer(&store, &svc, &req, &res) == LEDGERD_OK);

    ledger_disk_close(&store);
    ledgerd_destroy(&svc);

    /* Phase 4: Reopen from snapshot + WAL delta */
    assert(ledgerd_init(&svc, 64U) == LEDGERD_OK);
    assert(ledger_disk_open(&store, dir, &svc) == 0);
    assert(ledgerd_get_balance(&svc, "acct:alice", &bal) == LEDGERD_OK && bal.amount_minor == 8495);
    assert(ledgerd_get_balance(&svc, "acct:bob", &bal) == LEDGERD_OK && bal.amount_minor == 1480);
    assert(ledgerd_get_balance(&svc, "acct:fees", &bal) == LEDGERD_OK && bal.amount_minor == 25);
    assert(ledgerd_audit_trial_balance(&svc, "USD", &tb, audit_json, sizeof(audit_json)) == LEDGERD_OK);
    assert(tb.balanced && tb.assets == 10000 && tb.equity == 10000);

    ledger_disk_close(&store);
    ledgerd_destroy(&svc);
    cleanup_test_dir(dir);
    printf("  [PASS] test_disk_journal_torn_tail_and_checkpoint\n");
}

static void test_fork_sigkill_crash_recovery(void) {
    char dir[256];
    int pipefd[2];
    pid_t pid;
    uint8_t ready = 0U;
    int status = 0;
    const int num_xfers = 50;
    ledgerd_t svc;
    ledger_disk_store_t store;
    isurus_money_t bal;
    isurus_ledger_trial_balance_t tb;
    char audit_json[1024];

    snprintf(dir, sizeof(dir), "/tmp/isurus_ledgerd_kill9_%ld", (long)getpid());
    cleanup_test_dir(dir);

    assert(pipe(pipefd) == 0);
    pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* Child process: create accounts, seed, commit 50 fsync'd transfers, then hang for SIGKILL */
        int k;
        isurus_ledger_leg_input_t seed_legs[2];
        uint64_t seed_eid = 0ULL;
        uint8_t sig_byte = 1U;
        (void)close(pipefd[0]);

        if (ledgerd_init(&svc, 128U) != LEDGERD_OK) _exit(2);
        if (ledger_disk_open(&store, dir, &svc) != 0) _exit(3);

        if (ledger_disk_create_account(&store, &svc, "eq:open", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) != LEDGERD_OK ||
            ledger_disk_create_account(&store, &svc, "acct:alice", "Alice", ISURUS_LEDGER_ASSET, "USD", 2, false) != LEDGERD_OK ||
            ledger_disk_create_account(&store, &svc, "acct:bob", "Bob", ISURUS_LEDGER_ASSET, "USD", 2, false) != LEDGERD_OK ||
            ledger_disk_create_account(&store, &svc, "acct:fees", "Fees", ISURUS_LEDGER_ASSET, "USD", 2, false) != LEDGERD_OK) {
            _exit(4);
        }

        if (isurus_ledger_money_make(100000, "USD", 2, &seed_legs[0].amount) != ISURUS_LEDGER_OK ||
            isurus_ledger_money_make(100000, "USD", 2, &seed_legs[1].amount) != ISURUS_LEDGER_OK) {
            _exit(5);
        }
        seed_legs[0].account_id = "acct:alice";
        seed_legs[0].side = ISURUS_LEDGER_DEBIT;
        seed_legs[1].account_id = "eq:open";
        seed_legs[1].side = ISURUS_LEDGER_CREDIT;
        if (ledger_disk_post_entry(&store, &svc, "k9-seed", "seed", "child", 0ULL, 5000,
                                   seed_legs, 2U, &seed_eid, NULL, NULL, NULL) != LEDGERD_OK) {
            _exit(6);
        }

        for (k = 0; k < num_xfers; k++) {
            char idem[64];
            ledgerd_transfer_req_t req;
            ledgerd_transfer_res_t res;
            snprintf(idem, sizeof(idem), "k9-xfer-%d", k);
            memset(&req, 0, sizeof(req));
            req.idempotency_key = idem;
            req.memo = "durable";
            req.from_account_id = "acct:alice";
            req.to_account_id = "acct:bob";
            req.fee_account_id = "acct:fees";
            req.amount_minor = 1000;
            req.currency = "USD";
            req.scale = 2;
            req.fee_bps = 250; /* 25 fee, 975 net */
            req.timestamp_ms = 5100 + k;
            if (ledger_disk_transfer(&store, &svc, &req, &res) != LEDGERD_OK) {
                _exit(7);
            }
        }

        /* Signal parent that all 50 transfers are fsync'd; intentionally do NOT close or checkpoint! */
        (void)write(pipefd[1], &sig_byte, 1U);
        (void)close(pipefd[1]);
        for (;;) {
            pause();
        }
    }

    /* Parent process: wait for signal, then send SIGKILL (kill -9) */
    (void)close(pipefd[1]);
    assert(read(pipefd[0], &ready, 1U) == 1 && ready == 1U);
    (void)close(pipefd[0]);

    assert(kill(pid, SIGKILL) == 0);
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

    /* Recover in a brand-new ledgerd instance and verify 100% survival */
    assert(ledgerd_init(&svc, 128U) == LEDGERD_OK);
    assert(ledger_disk_open(&store, dir, &svc) == 0);
    assert(svc.ledger.account_count == 4U);
    assert(svc.ledger.entry_count == (size_t)(1 + num_xfers));
    assert(ledgerd_get_balance(&svc, "acct:alice", &bal) == LEDGERD_OK && bal.amount_minor == 50000);
    assert(ledgerd_get_balance(&svc, "acct:bob", &bal) == LEDGERD_OK && bal.amount_minor == 48750);
    assert(ledgerd_get_balance(&svc, "acct:fees", &bal) == LEDGERD_OK && bal.amount_minor == 1250);
    assert(ledgerd_audit_trial_balance(&svc, "USD", &tb, audit_json, sizeof(audit_json)) == LEDGERD_OK);
    assert(tb.balanced && tb.assets == 100000 && tb.equity == 100000);

    ledger_disk_close(&store);
    ledgerd_destroy(&svc);
    cleanup_test_dir(dir);
    printf("  [PASS] test_fork_sigkill_crash_recovery\n");
}
#endif /* !_WIN32 */

int main(void) {
    printf("[test_ledgerd] Starting suite...\n");
    test_accounts_and_bankers_rounding();
    test_dlock_fencing_split_brain();
    test_outbox_hmac_and_ssrf();
    test_concurrent_transfers_and_trial_balance();
    test_http_router_and_rfc9457();
    test_fx_bankers_rounding();
#ifndef _WIN32
    test_disk_journal_torn_tail_and_checkpoint();
    test_fork_sigkill_crash_recovery();
    printf("[test_ledgerd] ALL 8 TEST GROUPS PASSED!\n");
#else
    printf("[test_ledgerd] ALL 6 TEST GROUPS PASSED!\n");
#endif
    return 0;
}
