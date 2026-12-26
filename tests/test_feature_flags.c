/*
 * test_feature_flags.c — Tests for runtime/isurus_feature_flags.h
 *
 * Covers:
 *   - Co-inclusion with runtime/isurus_rt.h
 *   - Deterministic sticky bucketing (0..9999 bps) and cross-flag independence
 *   - Rollout monotonicity (10% subset of 25%)
 *   - Multi-variant A/B/C traffic split statistical balance across 10,000 subjects
 *   - Weight sum validation (<= 10000 bps) and partial split DEFAULT fallback
 *   - Targeting rules: EQ, NEQ, IN_CSV, PREFIX, SEMVER_GTE, SEMVER_LT, PERCENTAGE
 *   - Kill-switch precedence and explicit allow/deny lists
 *   - Unknown flag fallback (FLAG_NOT_FOUND)
 */

#include "isurus_rt.h"
#include "isurus_feature_flags.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_deterministic_sticky_bucketing(void) {
    uint32_t b1;
    uint32_t b2;
    uint32_t b_other_flag;
    uint32_t b_other_salt;
    int i;
    int diff_flag = 0;
    int diff_salt = 0;

    b1 = isurus_ff_bucket_bps("checkout_v2", "salt_a", "user_42");
    b2 = isurus_ff_bucket_bps("checkout_v2", "salt_a", "user_42");
    assert(b1 < 10000u);
    assert(b1 == b2);

    for (i = 0; i < 1000; i++) {
        char subj[32];
        snprintf(subj, sizeof(subj), "user_%d", i);
        b1 = isurus_ff_bucket_bps("flag_alpha", "s1", subj);
        b2 = isurus_ff_bucket_bps("flag_alpha", "s1", subj);
        b_other_flag = isurus_ff_bucket_bps("flag_beta", "s1", subj);
        b_other_salt = isurus_ff_bucket_bps("flag_alpha", "s2", subj);
        assert(b1 < 10000u);
        assert(b1 == b2);
        if (b1 != b_other_flag) {
            diff_flag++;
        }
        if (b1 != b_other_salt) {
            diff_salt++;
        }
    }
    assert(diff_flag > 990);
    assert(diff_salt > 990);

    printf("  [PASS] test_deterministic_sticky_bucketing\n");
}

static void test_rollout_monotonicity(void) {
    isurus_ff_store_t *store = (isurus_ff_store_t *)calloc(1u, sizeof(*store));
    unsigned char in_10[10000];
    int i;
    int count_10 = 0;
    int count_25 = 0;
    size_t rule_idx = 0u;

    assert(store != NULL);
    isurus_ff_store_init(store);
    assert(isurus_ff_add_flag(store, "new_ui", "exp-2026", false, "off") == ISURUS_FF_OK);
    assert(isurus_ff_set_rollout(store, "new_ui", 1000u, "on") == ISURUS_FF_OK);

    for (i = 0; i < 10000; i++) {
        char subj[32];
        isurus_ff_context_t ctx;
        isurus_ff_eval_t ev;
        snprintf(subj, sizeof(subj), "tenant_%d", i);
        isurus_ff_context_init(&ctx, subj);
        ev = isurus_ff_evaluate(store, "new_ui", &ctx);
        in_10[i] = ev.enabled ? 1u : 0u;
        if (ev.enabled) {
            assert(ev.reason == ISURUS_FF_REASON_ROLLOUT);
            assert(strcmp(ev.variant, "on") == 0);
            count_10++;
        } else {
            assert(ev.reason == ISURUS_FF_REASON_DEFAULT);
        }
    }

    /* Increase rollout from 10% (1000 bps) -> 25% (2500 bps) */
    assert(isurus_ff_set_rollout(store, "new_ui", 2500u, "on") == ISURUS_FF_OK);
    for (i = 0; i < 10000; i++) {
        char subj[32];
        isurus_ff_context_t ctx;
        isurus_ff_eval_t ev;
        snprintf(subj, sizeof(subj), "tenant_%d", i);
        isurus_ff_context_init(&ctx, subj);
        ev = isurus_ff_evaluate(store, "new_ui", &ctx);
        if (in_10[i]) {
            /* Monotonicity invariant: every 10% subject must stay in 25% */
            assert(ev.enabled);
        }
        if (ev.enabled) {
            count_25++;
        }
    }
    assert(count_10 > 850 && count_10 < 1150);
    assert(count_25 > 2300 && count_25 < 2700);
    assert(count_25 >= count_10);

    /* Also verify PERCENTAGE predicate monotonicity inside targeting rules */
    assert(isurus_ff_add_flag(store, "rule_pct", "s-rule", false, "off") == ISURUS_FF_OK);
    assert(isurus_ff_add_rule(store, "rule_pct", "r10", true, "v10", &rule_idx) == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_percentage_pred(store, "rule_pct", rule_idx, 1000u) == ISURUS_FF_OK);
    for (i = 0; i < 2000; i++) {
        char subj[32];
        isurus_ff_context_t ctx;
        isurus_ff_eval_t ev;
        snprintf(subj, sizeof(subj), "u_%d", i);
        isurus_ff_context_init(&ctx, subj);
        ev = isurus_ff_evaluate(store, "rule_pct", &ctx);
        in_10[i] = ev.enabled ? 1u : 0u;
    }
    store->flags[1].rules[0].preds[0].threshold_bps = 2500u;
    for (i = 0; i < 2000; i++) {
        char subj[32];
        isurus_ff_context_t ctx;
        isurus_ff_eval_t ev;
        snprintf(subj, sizeof(subj), "u_%d", i);
        isurus_ff_context_init(&ctx, subj);
        ev = isurus_ff_evaluate(store, "rule_pct", &ctx);
        if (in_10[i]) {
            assert(ev.enabled);
            assert(ev.reason == ISURUS_FF_REASON_ROLLOUT);
        }
    }

    free(store);
    printf("  [PASS] test_rollout_monotonicity (10%%=%d, 25%%=%d)\n", count_10, count_25);
}

static void test_ab_traffic_split_balance(void) {
    isurus_ff_store_t *store = (isurus_ff_store_t *)calloc(1u, sizeof(*store));
    int count_a = 0;
    int count_b = 0;
    int count_c = 0;
    int count_default = 0;
    int i;

    assert(store != NULL);
    isurus_ff_store_init(store);
    assert(isurus_ff_add_flag(store, "pricing_exp", "q4-2026", false, "control") == ISURUS_FF_OK);

    /* A=50%, B=30%, C=20% => 10000 bps */
    assert(isurus_ff_add_variant(store, "pricing_exp", "A", 5000u, true, "{\"tier\":1}") == ISURUS_FF_OK);
    assert(isurus_ff_add_variant(store, "pricing_exp", "B", 3000u, true, "{\"tier\":2}") == ISURUS_FF_OK);
    assert(isurus_ff_add_variant(store, "pricing_exp", "C", 2000u, true, "{\"tier\":3}") == ISURUS_FF_OK);
    /* Exceeding 10000 bps must be rejected */
    assert(isurus_ff_add_variant(store, "pricing_exp", "D", 1u, true, "{}") == ISURUS_FF_ERR_WEIGHT_OVERFLOW);

    for (i = 0; i < 10000; i++) {
        char subj[32];
        isurus_ff_context_t ctx;
        isurus_ff_eval_t ev;
        snprintf(subj, sizeof(subj), "subject_%d", i);
        isurus_ff_context_init(&ctx, subj);
        ev = isurus_ff_evaluate(store, "pricing_exp", &ctx);
        assert(ev.enabled);
        assert(ev.reason == ISURUS_FF_REASON_ROLLOUT);
        if (strcmp(ev.variant, "A") == 0) {
            count_a++;
        } else if (strcmp(ev.variant, "B") == 0) {
            count_b++;
        } else if (strcmp(ev.variant, "C") == 0) {
            count_c++;
        } else {
            assert(0 && "unexpected variant");
        }
    }

    assert(count_a + count_b + count_c == 10000);
    /* Within +/- 3.0% of expected counts */
    assert(count_a > 4700 && count_a < 5300);
    assert(count_b > 2700 && count_b < 3300);
    assert(count_c > 1700 && count_c < 2300);

    /* Partial split (25% A, 25% B => 50% default fallback) */
    assert(isurus_ff_add_flag(store, "partial_exp", "p1", false, "fallback") == ISURUS_FF_OK);
    assert(isurus_ff_add_variant(store, "partial_exp", "A", 2500u, true, "") == ISURUS_FF_OK);
    assert(isurus_ff_add_variant(store, "partial_exp", "B", 2500u, true, "") == ISURUS_FF_OK);
    for (i = 0; i < 10000; i++) {
        char subj[32];
        isurus_ff_context_t ctx;
        isurus_ff_eval_t ev;
        snprintf(subj, sizeof(subj), "subj_p_%d", i);
        isurus_ff_context_init(&ctx, subj);
        ev = isurus_ff_evaluate(store, "partial_exp", &ctx);
        if (ev.reason == ISURUS_FF_REASON_DEFAULT) {
            assert(!ev.enabled);
            assert(strcmp(ev.variant, "fallback") == 0);
            count_default++;
        }
    }
    assert(count_default > 4700 && count_default < 5300);

    free(store);
    printf("  [PASS] test_ab_traffic_split_balance (A=%d, B=%d, C=%d, partial_default=%d)\n",
           count_a, count_b, count_c, count_default);
}

static void test_targeting_rules_and_semver(void) {
    isurus_ff_store_t *store = (isurus_ff_store_t *)calloc(1u, sizeof(*store));
    isurus_ff_context_t ctx;
    isurus_ff_eval_t ev;
    size_t r_idx = 0u;
    int cmp = 0;

    assert(store != NULL);
    isurus_ff_store_init(store);

    /* SemVer comparator edge cases */
    assert(isurus_ff_semver_compare("1.2.3", "1.2.3", &cmp) && cmp == 0);
    assert(isurus_ff_semver_compare("v1.10.0", "1.2.9", &cmp) && cmp > 0);
    assert(isurus_ff_semver_compare("2.0.0-alpha.1", "2.0.0", &cmp) && cmp < 0);
    assert(isurus_ff_semver_compare("2.0.0-alpha.2", "2.0.0-alpha.10", &cmp) && cmp < 0);
    assert(!isurus_ff_semver_compare("not-a-semver", "1.0.0", &cmp));

    assert(isurus_ff_add_flag(store, "mobile_dark", "m1", false, "light") == ISURUS_FF_OK);

    assert(isurus_ff_add_rule(store, "mobile_dark", "beta_region", true, "dark", &r_idx) == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_pred(store, "mobile_dark", r_idx, "plan", ISURUS_FF_OP_EQ, "pro") == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_pred(store, "mobile_dark", r_idx, "env", ISURUS_FF_OP_NEQ, "prod-frozen") == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_pred(store, "mobile_dark", r_idx, "country", ISURUS_FF_OP_IN_CSV, "TH, SG, JP") == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_pred(store, "mobile_dark", r_idx, "email", ISURUS_FF_OP_PREFIX, "beta-") == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_pred(store, "mobile_dark", r_idx, "app_version", ISURUS_FF_OP_SEMVER_GTE, "2.4.0") == ISURUS_FF_OK);
    assert(isurus_ff_rule_add_pred(store, "mobile_dark", r_idx, "app_version", ISURUS_FF_OP_SEMVER_LT, "4.0.0") == ISURUS_FF_OK);

    /* Matching context */
    isurus_ff_context_init(&ctx, "user_th");
    assert(isurus_ff_context_set_attr(&ctx, "plan", "pro") == ISURUS_FF_OK);
    assert(isurus_ff_context_set_attr(&ctx, "env", "staging") == ISURUS_FF_OK);
    assert(isurus_ff_context_set_attr(&ctx, "country", "TH") == ISURUS_FF_OK);
    assert(isurus_ff_context_set_attr(&ctx, "email", "beta-alice@example.com") == ISURUS_FF_OK);
    assert(isurus_ff_context_set_attr(&ctx, "app_version", "2.10.1") == ISURUS_FF_OK);
    ev = isurus_ff_evaluate(store, "mobile_dark", &ctx);
    assert(ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_TARGET_MATCH);
    assert(strcmp(ev.variant, "dark") == 0);
    assert(strcmp(ev.matched_rule_id, "beta_region") == 0);

    /* Fails SEMVER_GTE */
    assert(isurus_ff_context_set_attr(&ctx, "app_version", "2.3.9") == ISURUS_FF_OK);
    ev = isurus_ff_evaluate(store, "mobile_dark", &ctx);
    assert(!ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_DEFAULT);

    /* Fails SEMVER_LT */
    assert(isurus_ff_context_set_attr(&ctx, "app_version", "4.0.0") == ISURUS_FF_OK);
    ev = isurus_ff_evaluate(store, "mobile_dark", &ctx);
    assert(!ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_DEFAULT);

    /* Fails invalid semver (fail-closed) */
    assert(isurus_ff_context_set_attr(&ctx, "app_version", "bad") == ISURUS_FF_OK);
    ev = isurus_ff_evaluate(store, "mobile_dark", &ctx);
    assert(!ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_DEFAULT);

    /* Fails IN_CSV */
    assert(isurus_ff_context_set_attr(&ctx, "app_version", "3.0.0") == ISURUS_FF_OK);
    assert(isurus_ff_context_set_attr(&ctx, "country", "US") == ISURUS_FF_OK);
    ev = isurus_ff_evaluate(store, "mobile_dark", &ctx);
    assert(!ev.enabled);

    /* Fails NEQ */
    assert(isurus_ff_context_set_attr(&ctx, "country", "JP") == ISURUS_FF_OK);
    assert(isurus_ff_context_set_attr(&ctx, "env", "prod-frozen") == ISURUS_FF_OK);
    ev = isurus_ff_evaluate(store, "mobile_dark", &ctx);
    assert(!ev.enabled);

    free(store);
    printf("  [PASS] test_targeting_rules_and_semver\n");
}

static void test_kill_switch_lists_and_unknown(void) {
    isurus_ff_store_t *store = (isurus_ff_store_t *)calloc(1u, sizeof(*store));
    isurus_ff_context_t ctx;
    isurus_ff_eval_t ev;

    assert(store != NULL);
    isurus_ff_store_init(store);

    /* Unknown flag */
    isurus_ff_context_init(&ctx, "user_1");
    ev = isurus_ff_evaluate(store, "does_not_exist", &ctx);
    assert(!ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_FLAG_NOT_FOUND);
    assert(strcmp(isurus_ff_reason_name(ev.reason), "FLAG_NOT_FOUND") == 0);

    /* Flag with allow list, deny list, and 100% rollout */
    assert(isurus_ff_add_flag(store, "payments_v3", "pay1", false, "v2") == ISURUS_FF_OK);
    assert(isurus_ff_set_rollout(store, "payments_v3", 10000u, "v3") == ISURUS_FF_OK);
    assert(isurus_ff_set_allow_variant(store, "payments_v3", "vip") == ISURUS_FF_OK);
    assert(isurus_ff_add_allow_subject(store, "payments_v3", "alice") == ISURUS_FF_OK);
    assert(isurus_ff_add_allow_subject(store, "payments_v3", "mallory") == ISURUS_FF_OK);
    assert(isurus_ff_add_deny_subject(store, "payments_v3", "mallory") == ISURUS_FF_OK);

    /* Allow list matches before rollout */
    isurus_ff_context_init(&ctx, "alice");
    ev = isurus_ff_evaluate(store, "payments_v3", &ctx);
    assert(ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_TARGET_MATCH);
    assert(strcmp(ev.variant, "vip") == 0);
    assert(strcmp(ev.matched_rule_id, "allow_list") == 0);

    /* Deny list overrides allow list and rollout */
    isurus_ff_context_init(&ctx, "mallory");
    ev = isurus_ff_evaluate(store, "payments_v3", &ctx);
    assert(!ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_TARGET_MATCH);
    assert(strcmp(ev.matched_rule_id, "deny_list") == 0);

    /* Kill-switch overrides allow list, deny list, and 100% rollout */
    assert(isurus_ff_set_kill_switch(store, "payments_v3", true) == ISURUS_FF_OK);
    isurus_ff_context_init(&ctx, "alice");
    ev = isurus_ff_evaluate(store, "payments_v3", &ctx);
    assert(!ev.enabled);
    assert(ev.reason == ISURUS_FF_REASON_KILL_SWITCH);
    assert(strcmp(isurus_ff_reason_name(ev.reason), "KILL_SWITCH") == 0);
    assert(!isurus_ff_eval_bool(store, "payments_v3", &ctx));

    free(store);
    printf("  [PASS] test_kill_switch_lists_and_unknown\n");
}

int main(void) {
    printf("Running isurus_feature_flags tests...\n");
    test_deterministic_sticky_bucketing();
    test_rollout_monotonicity();
    test_ab_traffic_split_balance();
    test_targeting_rules_and_semver();
    test_kill_switch_lists_and_unknown();
    printf("All isurus_feature_flags tests passed!\n");
    return 0;
}
