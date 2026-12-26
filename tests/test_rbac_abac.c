/*
 * test_rbac_abac.c — Tests for runtime/isurus_rbac_abac.h
 *
 * Covers:
 *   - Co-inclusion with runtime/isurus_rt.h
 *   - Multi-level & diamond role inheritance
 *   - DFS cycle rejection (self, 2-node, 3-node transitive)
 *   - Wildcard resource:action matching (*:*, orders:*, *:read, orders:read)
 *   - Explicit DENY overriding ALLOW (RBAC & ABAC combinations)
 *   - Strict tenant isolation (ISURUS_AUTHZ_DENY_TENANT_MISMATCH & is_super_tenant)
 *   - ABAC predicates (EQ, NEQ, PREFIX, IN_CSV, OWNER_MATCH)
 *   - Default-deny fallback and invalid input fail-closed handling
 *   - Audit trace verification
 */

#include "isurus_rt.h"
#include "isurus_rbac_abac.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_role_inheritance_and_cycles(void) {
    isurus_authz_store_t *store = (isurus_authz_store_t *)calloc(1u, sizeof(*store));
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_decision_t dec;

    assert(store != NULL);
    isurus_authz_store_init(store);

    /* Multi-level hierarchy: admin -> editor -> viewer */
    assert(isurus_authz_role_inherits(store, "acme", "editor", "viewer") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_role_inherits(store, "acme", "admin", "editor") == ISURUS_AUTHZ_OK);

    /* Idempotent duplicate edge */
    assert(isurus_authz_role_inherits(store, "acme", "admin", "editor") == ISURUS_AUTHZ_OK);

    /* Diamond inheritance: lead -> dev_a -> base, lead -> dev_b -> base */
    assert(isurus_authz_role_inherits(store, "acme", "dev_a", "base") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_role_inherits(store, "acme", "dev_b", "base") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_role_inherits(store, "acme", "lead", "dev_a") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_role_inherits(store, "acme", "lead", "dev_b") == ISURUS_AUTHZ_OK);

    /* Self-cycle rejection */
    assert(isurus_authz_role_inherits(store, "acme", "viewer", "viewer") == ISURUS_AUTHZ_ERR_CYCLE);
    /* Direct 2-node cycle rejection */
    assert(isurus_authz_role_inherits(store, "acme", "viewer", "editor") == ISURUS_AUTHZ_ERR_CYCLE);
    /* Transitive 3-node cycle rejection */
    assert(isurus_authz_role_inherits(store, "acme", "viewer", "admin") == ISURUS_AUTHZ_ERR_CYCLE);

    /* Same role names in another tenant are independent */
    assert(isurus_authz_role_inherits(store, "beta", "viewer", "admin") == ISURUS_AUTHZ_OK);

    /* Grant permission on viewer, verify admin inherits transitively */
    assert(isurus_authz_grant_role_perm(store, "acme", "viewer",
                                        "docs:read", ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "acme", "base",
                                        "repo:clone", ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);

    isurus_authz_subject_init(&subj, "acme", "alice", false);
    assert(isurus_authz_subject_add_role(&subj, "admin") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "acme", "docs", "bob");

    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);
    assert(strcmp(dec.matched_role, "viewer") == 0);
    assert(strstr(dec.audit_trace, "ALLOW_RBAC") != NULL);

    /* Verify diamond inheritance */
    isurus_authz_subject_init(&subj, "acme", "carol", false);
    assert(isurus_authz_subject_add_role(&subj, "lead") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "acme", "repo", "org");

    dec = isurus_authz_evaluate(store, &subj, &res, "clone", NULL);
    assert(dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);
    assert(strcmp(dec.matched_role, "base") == 0);

    free(store);
    printf("  [PASS] test_role_inheritance_and_cycles\n");
}

static void test_wildcard_permissions(void) {
    isurus_authz_store_t *store = (isurus_authz_store_t *)calloc(1u, sizeof(*store));
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_decision_t dec;

    assert(store != NULL);
    isurus_authz_store_init(store);

    /* Malformed patterns rejected */
    assert(isurus_authz_grant_role_perm(store, "t1", "r", "no_colon",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_ERR_BAD_PATTERN);
    assert(isurus_authz_grant_role_perm(store, "t1", "r", ":read",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_ERR_BAD_PATTERN);
    assert(isurus_authz_grant_role_perm(store, "t1", "r", "orders:",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_ERR_BAD_PATTERN);

    /* Wildcard grants */
    assert(isurus_authz_grant_role_perm(store, "t1", "root", "*:*",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "t1", "order_mgr", "orders:*",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "t1", "auditor", "*:read",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "t1", "order_reader", "orders:read",
                                        ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);

    /* orders:* matches orders:create and orders:delete, but not invoices:read */
    isurus_authz_subject_init(&subj, "t1", "u1", false);
    assert(isurus_authz_subject_add_role(&subj, "order_mgr") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "t1", "orders", "u2");

    dec = isurus_authz_evaluate(store, &subj, &res, "create", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);
    dec = isurus_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);

    isurus_authz_resource_init(&res, "t1", "invoices", "u2");
    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    /* *:read matches invoices:read but not invoices:write */
    isurus_authz_subject_init(&subj, "t1", "u3", false);
    assert(isurus_authz_subject_add_role(&subj, "auditor") == ISURUS_AUTHZ_OK);
    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);
    dec = isurus_authz_evaluate(store, &subj, &res, "write", NULL);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    /* *:* matches anything in tenant */
    isurus_authz_subject_init(&subj, "t1", "sys", false);
    assert(isurus_authz_subject_add_role(&subj, "root") == ISURUS_AUTHZ_OK);
    dec = isurus_authz_evaluate(store, &subj, &res, "purge", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);

    /* Exact match orders:read does not match orders:read_all */
    isurus_authz_subject_init(&subj, "t1", "u4", false);
    assert(isurus_authz_subject_add_role(&subj, "order_reader") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "t1", "orders", "u2");
    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed);
    dec = isurus_authz_evaluate(store, &subj, &res, "read_all", NULL);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    free(store);
    printf("  [PASS] test_wildcard_permissions\n");
}

static void test_deny_overrides_allow(void) {
    isurus_authz_store_t *store = (isurus_authz_store_t *)calloc(1u, sizeof(*store));
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_decision_t dec;
    size_t rule_idx = 0u;

    assert(store != NULL);
    isurus_authz_store_init(store);

    /* RBAC child allows orders:*, parent explicitly denies orders:delete */
    assert(isurus_authz_role_inherits(store, "acme", "ops", "restricted") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "acme", "ops",
                                        "orders:*", ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "acme", "restricted",
                                        "orders:delete", ISURUS_AUTHZ_EFFECT_DENY) == ISURUS_AUTHZ_OK);

    isurus_authz_subject_init(&subj, "acme", "u1", false);
    assert(isurus_authz_subject_add_role(&subj, "ops") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "acme", "orders", "u2");

    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);

    dec = isurus_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_DENY_EXPLICIT_RBAC);
    assert(strcmp(dec.matched_role, "restricted") == 0);
    assert(strstr(dec.audit_trace, "DENY_EXPLICIT_RBAC") != NULL);

    /* ABAC DENY overrides RBAC ALLOW */
    assert(isurus_authz_add_abac_rule(store, "deny-frozen-orders", "acme",
                                      ISURUS_AUTHZ_EFFECT_DENY,
                                      "orders", "*", &rule_idx) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, rule_idx, ISURUS_ATTR_SRC_RESOURCE,
                                      ISURUS_ABAC_OP_EQ, "status", "frozen") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_resource_set_attr(&res, "status", "frozen") == ISURUS_AUTHZ_OK);

    dec = isurus_authz_evaluate(store, &subj, &res, "update", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_DENY_EXPLICIT_ABAC);
    assert(strcmp(dec.matched_rule_id, "deny-frozen-orders") == 0);
    assert(strstr(dec.audit_trace, "deny-frozen-orders") != NULL);

    /* RBAC DENY overrides ABAC ALLOW */
    assert(isurus_authz_add_abac_rule(store, "allow-owner-delete", "acme",
                                      ISURUS_AUTHZ_EFFECT_ALLOW,
                                      "orders", "delete", &rule_idx) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, rule_idx, ISURUS_ATTR_SRC_SUBJECT,
                                      ISURUS_ABAC_OP_OWNER_MATCH, "", "") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_resource_set_attr(&res, "status", "open") == ISURUS_AUTHZ_OK);
    isurus_authz_str_copy(res.owner_id, sizeof(res.owner_id), "u1");

    dec = isurus_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_DENY_EXPLICIT_RBAC);

    free(store);
    printf("  [PASS] test_deny_overrides_allow\n");
}

static void test_tenant_isolation(void) {
    isurus_authz_store_t *store = (isurus_authz_store_t *)calloc(1u, sizeof(*store));
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_decision_t dec;

    assert(store != NULL);
    isurus_authz_store_init(store);

    assert(isurus_authz_grant_role_perm(store, "tenant_a", "admin",
                                        "*:*", ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_grant_role_perm(store, "tenant_b", "support_ro",
                                        "tickets:read", ISURUS_AUTHZ_EFFECT_ALLOW) == ISURUS_AUTHZ_OK);

    /* Cross-tenant non-super subject MUST fail closed with DENY_TENANT_MISMATCH */
    isurus_authz_subject_init(&subj, "tenant_a", "alice", false);
    assert(isurus_authz_subject_add_role(&subj, "admin") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "tenant_b", "tickets", "bob");

    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_DENY_TENANT_MISMATCH);
    assert(strstr(dec.audit_trace, "DENY_TENANT_MISMATCH") != NULL);

    /* Super-tenant bypasses tenant boundary check, still requires grant in target tenant */
    isurus_authz_subject_init(&subj, "system", "sre_bot", true);
    assert(isurus_authz_subject_add_role(&subj, "support_ro") == ISURUS_AUTHZ_OK);

    dec = isurus_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);

    dec = isurus_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    /* Same-tenant access for tenant_a works */
    isurus_authz_subject_init(&subj, "tenant_a", "alice", false);
    assert(isurus_authz_subject_add_role(&subj, "admin") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "tenant_a", "tickets", "charlie");
    dec = isurus_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_RBAC);

    free(store);
    printf("  [PASS] test_tenant_isolation\n");
}

static void test_abac_predicates(void) {
    isurus_authz_store_t *store = (isurus_authz_store_t *)calloc(1u, sizeof(*store));
    isurus_authz_subject_t subj;
    isurus_authz_resource_t res;
    isurus_authz_env_t env;
    isurus_authz_decision_t dec;
    size_t r_owner = 0u;
    size_t r_region = 0u;
    size_t r_deny_ext = 0u;

    assert(store != NULL);
    isurus_authz_store_init(store);

    /* Rule 1: OWNER_MATCH allows editing own documents */
    assert(isurus_authz_add_abac_rule(store, "owner-edit", "acme",
                                      ISURUS_AUTHZ_EFFECT_ALLOW,
                                      "documents", "edit", &r_owner) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, r_owner, ISURUS_ATTR_SRC_SUBJECT,
                                      ISURUS_ABAC_OP_OWNER_MATCH, "", "") == ISURUS_AUTHZ_OK);

    /* Rule 2: Multi-predicate EQ + IN_CSV + PREFIX + NEQ */
    assert(isurus_authz_add_abac_rule(store, "regional-export", "acme",
                                      ISURUS_AUTHZ_EFFECT_ALLOW,
                                      "reports", "export", &r_region) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, r_region, ISURUS_ATTR_SRC_SUBJECT,
                                      ISURUS_ABAC_OP_EQ, "dept", "finance") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, r_region, ISURUS_ATTR_SRC_SUBJECT,
                                      ISURUS_ABAC_OP_IN_CSV, "region", "apac, emea , us") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, r_region, ISURUS_ATTR_SRC_RESOURCE,
                                      ISURUS_ABAC_OP_PREFIX, "path", "/finance/") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, r_region, ISURUS_ATTR_SRC_RESOURCE,
                                      ISURUS_ABAC_OP_NEQ, "classification", "top_secret") == ISURUS_AUTHZ_OK);

    /* Rule 3: Global DENY if env network is untrusted */
    assert(isurus_authz_add_abac_rule(store, "deny-untrusted-net", "*",
                                      ISURUS_AUTHZ_EFFECT_DENY,
                                      "*", "export", &r_deny_ext) == ISURUS_AUTHZ_OK);
    assert(isurus_authz_rule_add_pred(store, r_deny_ext, ISURUS_ATTR_SRC_ENV,
                                      ISURUS_ABAC_OP_EQ, "network", "public") == ISURUS_AUTHZ_OK);

    /* OWNER_MATCH true vs false vs empty owner */
    isurus_authz_subject_init(&subj, "acme", "owner_1", false);
    isurus_authz_resource_init(&res, "acme", "documents", "owner_1");
    dec = isurus_authz_evaluate(store, &subj, &res, "edit", NULL);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_ABAC);
    assert(strcmp(dec.matched_rule_id, "owner-edit") == 0);

    isurus_authz_resource_init(&res, "acme", "documents", "other_user");
    dec = isurus_authz_evaluate(store, &subj, &res, "edit", NULL);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    isurus_authz_resource_init(&res, "acme", "documents", "");
    dec = isurus_authz_evaluate(store, &subj, &res, "edit", NULL);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    /* Multi-predicate match with corporate env */
    isurus_authz_subject_init(&subj, "acme", "fin_analyst", false);
    assert(isurus_authz_subject_set_attr(&subj, "dept", "finance") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_subject_set_attr(&subj, "region", "emea") == ISURUS_AUTHZ_OK);
    isurus_authz_resource_init(&res, "acme", "reports", "cfo");
    assert(isurus_authz_resource_set_attr(&res, "path", "/finance/q4.csv") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_resource_set_attr(&res, "classification", "internal") == ISURUS_AUTHZ_OK);
    isurus_authz_env_init(&env);
    assert(isurus_authz_env_set_attr(&env, "network", "corp_vpn") == ISURUS_AUTHZ_OK);

    dec = isurus_authz_evaluate(store, &subj, &res, "export", &env);
    assert(dec.allowed && dec.reason_code == ISURUS_AUTHZ_ALLOW_ABAC);
    assert(strcmp(dec.matched_rule_id, "regional-export") == 0);

    /* Switch env network to public -> global ABAC DENY fires */
    assert(isurus_authz_env_set_attr(&env, "network", "public") == ISURUS_AUTHZ_OK);
    dec = isurus_authz_evaluate(store, &subj, &res, "export", &env);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_EXPLICIT_ABAC);
    assert(strcmp(dec.matched_rule_id, "deny-untrusted-net") == 0);

    /* Switch back to corp_vpn, flip classification to top_secret -> NEQ fails -> default deny */
    assert(isurus_authz_env_set_attr(&env, "network", "corp_vpn") == ISURUS_AUTHZ_OK);
    assert(isurus_authz_resource_set_attr(&res, "classification", "top_secret") == ISURUS_AUTHZ_OK);
    dec = isurus_authz_evaluate(store, &subj, &res, "export", &env);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_DEFAULT);

    /* Invalid inputs fail closed */
    dec = isurus_authz_evaluate(NULL, &subj, &res, "export", &env);
    assert(!dec.allowed && dec.reason_code == ISURUS_AUTHZ_DENY_INVALID_INPUT);

    free(store);
    printf("  [PASS] test_abac_predicates\n");
}

int main(void) {
    printf("Running isurus_rbac_abac tests...\n");
    /* Touch isurus_rt.h symbol to verify co-inclusion cleanly. */
    isurus_print("isurus_rt co-inclusion OK");
    test_role_inheritance_and_cycles();
    test_wildcard_permissions();
    test_deny_overrides_allow();
    test_tenant_isolation();
    test_abac_predicates();
    printf("All isurus_rbac_abac tests passed!\n");
    return 0;
}
