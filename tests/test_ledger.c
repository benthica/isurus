/*
 * test_ledger.c — Unit tests for runtime/isurus_ledger.h
 * (Native Fixed-Point Money Arithmetic & Immutable Double-Entry Ledger Engine).
 *
 * Also verifies clean co-inclusion with runtime/isurus_rt.h under strict C99.
 */

#include "isurus_rt.h"
#include "isurus_ledger.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    fn(); \
    g_passed++; \
    printf("PASS %s\n", #fn); \
} while (0)

static isurus_money_t must_money(int64_t amount, const char *ccy, uint8_t scale) {
    isurus_money_t m;
    CHECK(isurus_ledger_money_make(amount, ccy, scale, &m) == ISURUS_LEDGER_OK);
    return m;
}

static void test_rt_co_inclusion(void) {
    isurus_ledger_t ledger;
    isurus_money_t m;
    char buf[32];

    isurus_ledger_init(&ledger);
    CHECK(isurus_ledger_money_make(12345, "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), NULL) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "123.45") == 0);
    /* Confirm isurus_rt.h symbols coexist cleanly. */
    CHECK(isurus_str_len(buf) == 6);
    CHECK(strcmp(isurus_ledger_err_str(ISURUS_LEDGER_OK), "OK") == 0);
    isurus_ledger_free(&ledger);
}

static void test_checked_overflow_rejection(void) {
    isurus_money_t max_m = must_money(INT64_MAX, "USD", 2);
    isurus_money_t min_m = must_money(INT64_MIN, "USD", 2);
    isurus_money_t one_m = must_money(1, "USD", 2);
    isurus_money_t neg_one_m = must_money(-1, "USD", 2);
    isurus_money_t out;

    CHECK(isurus_ledger_money_add(max_m, one_m, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_add(min_m, neg_one_m, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_sub(min_m, one_m, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_sub(max_m, neg_one_m, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_neg(min_m, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_neg(max_m, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == -INT64_MAX);

    /* Basis-points multiplication overflow (100.01% of INT64_MAX). */
    CHECK(isurus_ledger_money_mul_bps(max_m, 10001, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_mul_bps(max_m, 10000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == INT64_MAX);
    CHECK(isurus_ledger_money_mul_bps(min_m, 10000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == INT64_MIN);
    CHECK(isurus_ledger_money_mul_bps(min_m, -10000, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_mul_bps(max_m, INT64_MAX, &out) == ISURUS_LEDGER_ERR_OVERFLOW);
}

static void test_bankers_rounding_half_even(void) {
    isurus_money_t out;

    /* 5000 bps = 0.5x:
     *   1 * 0.5 = 0.5 -> 0 (even)
     *   3 * 0.5 = 1.5 -> 2 (even)
     *   5 * 0.5 = 2.5 -> 2 (even)
     *   7 * 0.5 = 3.5 -> 4 (even)
     */
    CHECK(isurus_ledger_money_mul_bps(must_money(1, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 0);
    CHECK(isurus_ledger_money_mul_bps(must_money(3, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 2);
    CHECK(isurus_ledger_money_mul_bps(must_money(5, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 2);
    CHECK(isurus_ledger_money_mul_bps(must_money(7, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 4);

    /* Symmetric negative ties. */
    CHECK(isurus_ledger_money_mul_bps(must_money(-1, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 0);
    CHECK(isurus_ledger_money_mul_bps(must_money(-3, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == -2);
    CHECK(isurus_ledger_money_mul_bps(must_money(-5, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == -2);
    CHECK(isurus_ledger_money_mul_bps(must_money(-7, "USD", 2), 5000, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == -4);

    /* Non-tie boundaries: 0.4999 -> 0, 0.5001 -> 1. */
    CHECK(isurus_ledger_money_mul_bps(must_money(1, "USD", 2), 4999, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 0);
    CHECK(isurus_ledger_money_mul_bps(must_money(1, "USD", 2), 5001, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == 1);
    CHECK(isurus_ledger_money_mul_bps(must_money(-1, "USD", 2), 5001, &out) == ISURUS_LEDGER_OK);
    CHECK(out.amount_minor == -1);
}

static void test_currency_and_scale_mismatch(void) {
    isurus_money_t usd = must_money(1000, "USD", 2);
    isurus_money_t thb = must_money(1000, "THB", 2);
    isurus_money_t usd_s3 = must_money(1000, "USD", 3);
    isurus_money_t out;

    CHECK(isurus_ledger_money_add(usd, thb, &out) == ISURUS_LEDGER_ERR_CURRENCY_MISMATCH);
    CHECK(isurus_ledger_money_sub(usd, thb, &out) == ISURUS_LEDGER_ERR_CURRENCY_MISMATCH);
    CHECK(isurus_ledger_money_add(usd, usd_s3, &out) == ISURUS_LEDGER_ERR_SCALE_MISMATCH);
    CHECK(isurus_ledger_money_sub(usd, usd_s3, &out) == ISURUS_LEDGER_ERR_SCALE_MISMATCH);

    /* Invalid ISO 4217 codes rejected. */
    CHECK(isurus_ledger_money_make(100, "usd", 2, &out) == ISURUS_LEDGER_ERR_INVALID_ARG);
    CHECK(isurus_ledger_money_make(100, "US", 2, &out) == ISURUS_LEDGER_ERR_INVALID_ARG);
    CHECK(isurus_ledger_money_make(100, "USDD", 2, &out) == ISURUS_LEDGER_ERR_INVALID_ARG);
    CHECK(isurus_ledger_money_make(100, "USD", 19, &out) == ISURUS_LEDGER_ERR_INVALID_ARG);
}

static void test_decimal_format_and_parse(void) {
    char buf[64];
    size_t len = 0;
    isurus_money_t m;

    /* Exact formatting cases. */
    m = must_money(12345, "USD", 2);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), &len) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "123.45") == 0 && len == 6);

    m = must_money(5, "USD", 2);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), &len) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "0.05") == 0 && len == 4);

    m = must_money(-5, "USD", 2);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), &len) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "-0.05") == 0 && len == 5);

    m = must_money(0, "USD", 2);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), &len) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "0.00") == 0 && len == 4);

    m = must_money(98765, "JPY", 0);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), &len) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "98765") == 0 && len == 5);

    m = must_money(INT64_MIN, "USD", 2);
    CHECK(isurus_ledger_money_format(&m, buf, sizeof(buf), &len) == ISURUS_LEDGER_OK);
    CHECK(strcmp(buf, "-92233720368547758.08") == 0);

    /* Buffer too small. */
    CHECK(isurus_ledger_money_format(&m, buf, 8, &len) == ISURUS_LEDGER_ERR_BUF_TOO_SMALL);

    /* Exact parsing cases. */
    CHECK(isurus_ledger_money_parse("123.45", "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(m.amount_minor == 12345);
    CHECK(isurus_ledger_money_parse("-0.05", "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(m.amount_minor == -5);
    CHECK(isurus_ledger_money_parse("+42.5", "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(m.amount_minor == 4250);
    CHECK(isurus_ledger_money_parse("42", "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(m.amount_minor == 4200);
    CHECK(isurus_ledger_money_parse("92233720368547758.07", "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(m.amount_minor == INT64_MAX);
    CHECK(isurus_ledger_money_parse("-92233720368547758.08", "USD", 2, &m) == ISURUS_LEDGER_OK);
    CHECK(m.amount_minor == INT64_MIN);

    /* Reject overflow, excess precision, and malformed strings. */
    CHECK(isurus_ledger_money_parse("92233720368547758.08", "USD", 2, &m) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_parse("-92233720368547758.09", "USD", 2, &m) == ISURUS_LEDGER_ERR_OVERFLOW);
    CHECK(isurus_ledger_money_parse("1.234", "USD", 2, &m) == ISURUS_LEDGER_ERR_PARSE);
    CHECK(isurus_ledger_money_parse("1.2.3", "USD", 2, &m) == ISURUS_LEDGER_ERR_PARSE);
    CHECK(isurus_ledger_money_parse("12a", "USD", 2, &m) == ISURUS_LEDGER_ERR_PARSE);
    CHECK(isurus_ledger_money_parse("", "USD", 2, &m) == ISURUS_LEDGER_ERR_PARSE);
    CHECK(isurus_ledger_money_parse(".", "USD", 2, &m) == ISURUS_LEDGER_ERR_PARSE);
}

static void test_balanced_multileg_and_trial_balance(void) {
    isurus_ledger_t ledger;
    uint64_t id1 = 0, id2 = 0, id3 = 0;
    isurus_money_t bal;
    isurus_ledger_trial_balance_t tb;

    isurus_ledger_init(&ledger);
    CHECK(isurus_ledger_create_account(&ledger, "cash", "Cash", ISURUS_LEDGER_ASSET, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "ar", "Accounts Receivable", ISURUS_LEDGER_ASSET, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "ap", "Accounts Payable", ISURUS_LEDGER_LIABILITY, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "equity", "Owner Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "rev", "Sales Revenue", ISURUS_LEDGER_REVENUE, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "exp", "Operating Expense", ISURUS_LEDGER_EXPENSE, "USD", 2, false) == ISURUS_LEDGER_OK);

    /* Duplicate account rejected. */
    CHECK(isurus_ledger_create_account(&ledger, "cash", "Dup", ISURUS_LEDGER_ASSET, "USD", 2, false) == ISURUS_LEDGER_ERR_ACCOUNT_EXISTS);

    /* 1. Owner invests $1,000.00 into Cash. */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "cash",   ISURUS_LEDGER_DEBIT,  must_money(100000, "USD", 2) },
            { "equity", ISURUS_LEDGER_CREDIT, must_money(100000, "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "inv-001", "Initial capital", 1000, legs, 2, &id1) == ISURUS_LEDGER_OK);
        CHECK(id1 == 1);
    }

    /* 2. Multi-leg sale: $200 cash + $300 AR vs $500 revenue. */
    {
        isurus_ledger_leg_input_t legs[3] = {
            { "cash", ISURUS_LEDGER_DEBIT,  must_money(20000, "USD", 2) },
            { "ar",   ISURUS_LEDGER_DEBIT,  must_money(30000, "USD", 2) },
            { "rev",  ISURUS_LEDGER_CREDIT, must_money(50000, "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "sale-001", "Split sale", 2000, legs, 3, &id2) == ISURUS_LEDGER_OK);
        CHECK(id2 == 2);
    }

    /* 3. Expense $150: $50 paid in cash, $100 on accounts payable. */
    {
        isurus_ledger_leg_input_t legs[3] = {
            { "exp",  ISURUS_LEDGER_DEBIT,  must_money(15000, "USD", 2) },
            { "cash", ISURUS_LEDGER_CREDIT, must_money(5000,  "USD", 2) },
            { "ap",   ISURUS_LEDGER_CREDIT, must_money(10000, "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "exp-001", "Server hosting", 3000, legs, 3, &id3) == ISURUS_LEDGER_OK);
        CHECK(id3 == 3);
    }

    /* Real-time balance checks. */
    CHECK(isurus_ledger_get_balance(&ledger, "cash", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 115000);
    CHECK(isurus_ledger_get_balance(&ledger, "ar", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 30000);
    CHECK(isurus_ledger_get_balance(&ledger, "ap", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 10000);
    CHECK(isurus_ledger_get_balance(&ledger, "equity", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 100000);
    CHECK(isurus_ledger_get_balance(&ledger, "rev", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 50000);
    CHECK(isurus_ledger_get_balance(&ledger, "exp", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 15000);

    /* Trial balance: Assets(145000) + Expenses(15000) == Liabilities(10000) + Equity(100000) + Revenue(50000) = 160000. */
    CHECK(isurus_ledger_trial_balance_for_currency(&ledger, "USD", &tb) == ISURUS_LEDGER_OK);
    CHECK(tb.balanced);
    CHECK(tb.assets == 145000);
    CHECK(tb.expenses == 15000);
    CHECK(tb.liabilities == 10000);
    CHECK(tb.equity == 100000);
    CHECK(tb.revenue == 50000);
    CHECK(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_OK);

    /* Tampering with cached balance must be detected by replay verifier. */
    ledger.accounts[0].balance_minor += 1;
    CHECK(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_ERR_TRIAL_BALANCE);
    ledger.accounts[0].balance_minor -= 1;
    CHECK(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_OK);

    isurus_ledger_free(&ledger);
}

static void test_unbalanced_and_idempotency_and_overdraft(void) {
    isurus_ledger_t ledger;
    uint64_t id = 0, dup_id = 0;
    isurus_money_t bal;

    isurus_ledger_init(&ledger);
    CHECK(isurus_ledger_create_account(&ledger, "cash_no_od", "Cash Strict", ISURUS_LEDGER_ASSET, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "cash_od_ok", "Cash Line", ISURUS_LEDGER_ASSET, "USD", 2, true) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "equity", "Equity", ISURUS_LEDGER_EQUITY, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "exp", "Expense", ISURUS_LEDGER_EXPENSE, "USD", 2, false) == ISURUS_LEDGER_OK);

    /* Unbalanced entry must be rejected atomically. */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "cash_no_od", ISURUS_LEDGER_DEBIT,  must_money(10000, "USD", 2) },
            { "equity",     ISURUS_LEDGER_CREDIT, must_money(9999,  "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "bad-1", "Unbalanced", 1, legs, 2, &id) == ISURUS_LEDGER_ERR_UNBALANCED);
        CHECK(ledger.entry_count == 0);
        CHECK(isurus_ledger_get_balance(&ledger, "cash_no_od", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 0);
    }

    /* Valid deposit with idempotency key. */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "cash_no_od", ISURUS_LEDGER_DEBIT,  must_money(5000, "USD", 2) },
            { "equity",     ISURUS_LEDGER_CREDIT, must_money(5000, "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "idem-deposit-1", "Deposit", 2, legs, 2, &id) == ISURUS_LEDGER_OK);
        CHECK(id == 1);
        /* Retry with same idempotency key: rejected, returns original entry ID, no double posting. */
        CHECK(isurus_ledger_post_entry(&ledger, "idem-deposit-1", "Deposit retry", 3, legs, 2, &dup_id) == ISURUS_LEDGER_ERR_DUPLICATE_KEY);
        CHECK(dup_id == 1);
        CHECK(ledger.entry_count == 1);
        CHECK(isurus_ledger_get_balance(&ledger, "cash_no_od", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 5000);
    }

    /* Overdraft guard blocks spending $50.01 from $50.00 strict asset account. */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "exp",        ISURUS_LEDGER_DEBIT,  must_money(5001, "USD", 2) },
            { "cash_no_od", ISURUS_LEDGER_CREDIT, must_money(5001, "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "od-fail-1", "Overdraft", 4, legs, 2, &id) == ISURUS_LEDGER_ERR_OVERDRAFT);
        CHECK(isurus_ledger_get_balance(&ledger, "cash_no_od", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 5000);
        CHECK(isurus_ledger_get_balance(&ledger, "exp", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == 0);
    }

    /* Asset account with allow_overdraft=true permits negative balance. */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "exp",        ISURUS_LEDGER_DEBIT,  must_money(5001, "USD", 2) },
            { "cash_od_ok", ISURUS_LEDGER_CREDIT, must_money(5001, "USD", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "od-ok-1", "Credit line", 5, legs, 2, &id) == ISURUS_LEDGER_OK);
        CHECK(isurus_ledger_get_balance(&ledger, "cash_od_ok", &bal) == ISURUS_LEDGER_OK && bal.amount_minor == -5001);
    }

    CHECK(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_OK);
    isurus_ledger_free(&ledger);
}

static void test_multicurrency_entry_isolation(void) {
    isurus_ledger_t ledger;
    uint64_t id = 0;

    isurus_ledger_init(&ledger);
    CHECK(isurus_ledger_create_account(&ledger, "usd_cash", "USD Cash", ISURUS_LEDGER_ASSET, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "usd_eq",   "USD Eq",   ISURUS_LEDGER_EQUITY, "USD", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "thb_cash", "THB Cash", ISURUS_LEDGER_ASSET, "THB", 2, false) == ISURUS_LEDGER_OK);
    CHECK(isurus_ledger_create_account(&ledger, "thb_eq",   "THB Eq",   ISURUS_LEDGER_EQUITY, "THB", 2, false) == ISURUS_LEDGER_OK);

    /* Balanced per currency inside one multi-currency journal entry. */
    {
        isurus_ledger_leg_input_t legs[4] = {
            { "usd_cash", ISURUS_LEDGER_DEBIT,  must_money(10000, "USD", 2) },
            { "usd_eq",   ISURUS_LEDGER_CREDIT, must_money(10000, "USD", 2) },
            { "thb_cash", ISURUS_LEDGER_DEBIT,  must_money(350000, "THB", 2) },
            { "thb_eq",   ISURUS_LEDGER_CREDIT, must_money(350000, "THB", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "fx-1", "Multi-currency capital", 10, legs, 4, &id) == ISURUS_LEDGER_OK);
    }

    /* Cross-currency imbalance (even though raw integers match!) must fail. */
    {
        isurus_ledger_leg_input_t legs[2] = {
            { "usd_cash", ISURUS_LEDGER_DEBIT,  must_money(1000, "USD", 2) },
            { "thb_eq",   ISURUS_LEDGER_CREDIT, must_money(1000, "THB", 2) }
        };
        CHECK(isurus_ledger_post_entry(&ledger, "fx-bad", "Cross currency", 11, legs, 2, &id) == ISURUS_LEDGER_ERR_UNBALANCED);
    }

    CHECK(isurus_ledger_verify_trial_balance(&ledger) == ISURUS_LEDGER_OK);
    isurus_ledger_free(&ledger);
}

int main(void) {
    RUN_TEST(test_rt_co_inclusion);
    RUN_TEST(test_checked_overflow_rejection);
    RUN_TEST(test_bankers_rounding_half_even);
    RUN_TEST(test_currency_and_scale_mismatch);
    RUN_TEST(test_decimal_format_and_parse);
    RUN_TEST(test_balanced_multileg_and_trial_balance);
    RUN_TEST(test_unbalanced_and_idempotency_and_overdraft);
    RUN_TEST(test_multicurrency_entry_isolation);
    printf("ALL %d TESTS PASSED\n", g_passed);
    return 0;
}
