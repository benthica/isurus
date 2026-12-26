#include "isurus_migrate.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_MOCK_LEDGER 16

typedef struct {
    int begin_calls;
    int exec_calls;
    int record_calls;
    int commit_calls;
    int rollback_calls;

    int fail_exec_on_version;   /* 0 = never */
    int fail_record_on_version; /* 0 = never */
    int fail_commit;

    /* Committed ledger vs pending (in-tx) ledger */
    isurus_mig_ledger_entry_t committed[MAX_MOCK_LEDGER];
    char committed_hashes[MAX_MOCK_LEDGER][ISURUS_MIG_SHA256_HEX_LEN];
    size_t committed_count;

    isurus_mig_ledger_entry_t pending[MAX_MOCK_LEDGER];
    char pending_hashes[MAX_MOCK_LEDGER][ISURUS_MIG_SHA256_HEX_LEN];
    size_t pending_count;

    uint64_t exec_order[MAX_MOCK_LEDGER];
    size_t exec_order_count;
} mock_db_t;

static void mock_db_init(mock_db_t *db) {
    memset(db, 0, sizeof(*db));
}

static void mock_db_copy_ledger(
    isurus_mig_ledger_entry_t *dst,
    char dst_hashes[][ISURUS_MIG_SHA256_HEX_LEN],
    size_t *dst_count,
    const isurus_mig_ledger_entry_t *src,
    size_t src_count
) {
    size_t i;
    *dst_count = src_count;
    for (i = 0; i < src_count; i++) {
        dst[i].version = src[i].version;
        memcpy(dst_hashes[i], src[i].checksum_hex, ISURUS_MIG_SHA256_HEX_LEN);
        dst[i].checksum_hex = dst_hashes[i];
    }
}

static int mock_begin_tx(void *ctx) {
    mock_db_t *db = (mock_db_t *)ctx;
    db->begin_calls++;
    mock_db_copy_ledger(db->pending, db->pending_hashes, &db->pending_count,
                        db->committed, db->committed_count);
    return 0;
}

static int mock_exec_sql(void *ctx, uint64_t version, const char *sql, isurus_mig_dir_t dir) {
    mock_db_t *db = (mock_db_t *)ctx;
    (void)dir;
    db->exec_calls++;
    if (!sql || sql[0] == '\0') {
        return -1;
    }
    if (db->fail_exec_on_version > 0 && version == (uint64_t)db->fail_exec_on_version) {
        return -1;
    }
    if (db->exec_order_count < MAX_MOCK_LEDGER) {
        db->exec_order[db->exec_order_count++] = version;
    }
    return 0;
}

static int mock_record_applied(void *ctx, uint64_t version, const char *filename,
                               const char *checksum_hex, isurus_mig_dir_t dir) {
    mock_db_t *db = (mock_db_t *)ctx;
    size_t i;
    (void)filename;
    db->record_calls++;
    if (db->fail_record_on_version > 0 && version == (uint64_t)db->fail_record_on_version) {
        return -1;
    }
    if (dir == ISURUS_MIG_DIR_UP) {
        if (db->pending_count >= MAX_MOCK_LEDGER) {
            return -1;
        }
        db->pending[db->pending_count].version = version;
        memcpy(db->pending_hashes[db->pending_count], checksum_hex, ISURUS_MIG_SHA256_HEX_LEN);
        db->pending[db->pending_count].checksum_hex = db->pending_hashes[db->pending_count];
        db->pending_count++;
    } else {
        for (i = 0; i < db->pending_count; i++) {
            if (db->pending[i].version == version) {
                if (i + 1 < db->pending_count) {
                    size_t j;
                    for (j = i; j + 1 < db->pending_count; j++) {
                        db->pending[j].version = db->pending[j + 1].version;
                        memcpy(db->pending_hashes[j], db->pending_hashes[j + 1],
                               ISURUS_MIG_SHA256_HEX_LEN);
                        db->pending[j].checksum_hex = db->pending_hashes[j];
                    }
                }
                db->pending_count--;
                break;
            }
        }
    }
    return 0;
}

static int mock_commit_tx(void *ctx) {
    mock_db_t *db = (mock_db_t *)ctx;
    db->commit_calls++;
    if (db->fail_commit) {
        return -1;
    }
    mock_db_copy_ledger(db->committed, db->committed_hashes, &db->committed_count,
                        db->pending, db->pending_count);
    return 0;
}

static int mock_rollback_tx(void *ctx) {
    mock_db_t *db = (mock_db_t *)ctx;
    db->rollback_calls++;
    mock_db_copy_ledger(db->pending, db->pending_hashes, &db->pending_count,
                        db->committed, db->committed_count);
    return 0;
}

static isurus_mig_callbacks_t mock_callbacks(void) {
    isurus_mig_callbacks_t cb;
    cb.begin_tx = mock_begin_tx;
    cb.exec_sql = mock_exec_sql;
    cb.record_applied = mock_record_applied;
    cb.commit_tx = mock_commit_tx;
    cb.rollback_tx = mock_rollback_tx;
    return cb;
}

/* ── Tests ────────────────────────────────────────────────────────────────── */

static void test_sha256_vectors(void) {
    char hex[ISURUS_MIG_SHA256_HEX_LEN];

    isurus_mig_sha256_hex("", 0, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    isurus_mig_sha256_hex("abc", 3, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    {
        const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        isurus_mig_sha256_hex(msg, strlen(msg), hex);
        assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    }

    printf("[PASS] test_sha256_vectors\n");
}

static void test_filename_parsing(void) {
    isurus_mig_meta_t meta;

    assert(isurus_mig_parse_filename("V001__create_users.sql", &meta) == ISURUS_MIG_OK);
    assert(meta.version == 1);
    assert(strcmp(meta.description, "create_users") == 0);

    assert(isurus_mig_parse_filename("migrations/V2026122601__add-audit_log.sql", &meta) == ISURUS_MIG_OK);
    assert(meta.version == 2026122601ULL);
    assert(strcmp(meta.description, "add-audit_log") == 0);

    assert(isurus_mig_parse_filename("V42__x.sql", &meta) == ISURUS_MIG_OK);
    assert(meta.version == 42);
    assert(strcmp(meta.description, "x") == 0);

    /* Malformed names */
    assert(isurus_mig_parse_filename(NULL, &meta) == ISURUS_MIG_ERR_INVALID_ARG);
    assert(isurus_mig_parse_filename("V001__ok.sql", NULL) == ISURUS_MIG_ERR_INVALID_ARG);
    assert(isurus_mig_parse_filename("", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("v001__lowercase.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V__missing_version.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V000__zero_version.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V001_single_underscore.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V001__.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V001__bad.txt", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V001__has space.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V001__bad;drop.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);
    assert(isurus_mig_parse_filename("V999999999999999999999999__overflow.sql", &meta) == ISURUS_MIG_ERR_MALFORMED_NAME);

    printf("[PASS] test_filename_parsing\n");
}

static void test_ordering_validation(void) {
    uint64_t bad = 0;

    isurus_mig_t dup[] = {
        {"V001__create_users.sql", "CREATE TABLE u (id INT);", "DROP TABLE u;"},
        {"V1__duplicate_users.sql", "CREATE TABLE x (id INT);", "DROP TABLE x;"}
    };
    assert(isurus_mig_validate_sequence(dup, 2, &bad) == ISURUS_MIG_ERR_DUPLICATE_VERSION);
    assert(bad == 1);

    isurus_mig_t non_mono[] = {
        {"V001__first.sql", "CREATE TABLE a (id INT);", "DROP TABLE a;"},
        {"V003__third.sql", "CREATE TABLE c (id INT);", "DROP TABLE c;"},
        {"V002__second.sql", "CREATE TABLE b (id INT);", "DROP TABLE b;"}
    };
    assert(isurus_mig_validate_sequence(non_mono, 3, &bad) == ISURUS_MIG_ERR_NON_MONOTONIC);
    assert(bad == 2);

    isurus_mig_t valid[] = {
        {"V001__first.sql", "CREATE TABLE a (id INT);", "DROP TABLE a;"},
        {"V002__second.sql", "CREATE TABLE b (id INT);", "DROP TABLE b;"},
        {"V010__tenth.sql", "CREATE TABLE j (id INT);", "DROP TABLE j;"}
    };
    assert(isurus_mig_validate_sequence(valid, 3, &bad) == ISURUS_MIG_OK);

    printf("[PASS] test_ordering_validation\n");
}

static void test_up_idempotent_and_down(void) {
    isurus_mig_t migs[] = {
        {"V001__create_users.sql", "CREATE TABLE users (id INT);", "DROP TABLE users;"},
        {"V002__create_posts.sql", "CREATE TABLE posts (id INT);", "DROP TABLE posts;"},
        {"V003__add_index.sql", "CREATE INDEX idx_u ON users(id);", "DROP INDEX idx_u;"}
    };
    isurus_mig_step_t steps[8];
    isurus_mig_plan_t plan;
    mock_db_t db;
    isurus_mig_callbacks_t cb = mock_callbacks();
    isurus_mig_exec_result_t res;
    uint64_t bad = 0;

    mock_db_init(&db);

    /* Partial upgrade to V002 */
    plan.steps = steps;
    plan.capacity = 8;
    plan.count = 0;
    assert(isurus_mig_plan_up(migs, 3, db.committed, db.committed_count, 2, &plan, &bad) == ISURUS_MIG_OK);
    assert(plan.count == 2);
    assert(plan.steps[0].version == 1 && plan.steps[1].version == 2);

    assert(isurus_mig_execute(&plan, &cb, &db, NULL, &res) == ISURUS_MIG_OK);
    assert(res.applied_count == 2);
    assert(!res.rolled_back);
    assert(db.committed_count == 2);
    assert(db.begin_calls == 1 && db.commit_calls == 1 && db.rollback_calls == 0);

    /* Apply remaining (V003) */
    assert(isurus_mig_plan_up(migs, 3, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_OK);
    assert(plan.count == 1 && plan.steps[0].version == 3);
    assert(isurus_mig_execute(&plan, &cb, &db, NULL, &res) == ISURUS_MIG_OK);
    assert(res.applied_count == 1 && db.committed_count == 3);

    /* Idempotent re-run: 0 pending steps, no transaction opened */
    {
        int prev_begins = db.begin_calls;
        assert(isurus_mig_plan_up(migs, 3, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_OK);
        assert(plan.count == 0);
        assert(isurus_mig_execute(&plan, &cb, &db, NULL, &res) == ISURUS_MIG_OK);
        assert(res.planned_count == 0 && res.applied_count == 0);
        assert(db.begin_calls == prev_begins);
    }

    /* Plan down to V001 -> rolls back V003 then V002 */
    db.exec_order_count = 0;
    assert(isurus_mig_plan_down(migs, 3, db.committed, db.committed_count, 1, &plan, &bad) == ISURUS_MIG_OK);
    assert(plan.count == 2);
    assert(plan.steps[0].version == 3 && plan.steps[1].version == 2);
    assert(isurus_mig_execute(&plan, &cb, &db, NULL, &res) == ISURUS_MIG_OK);
    assert(res.applied_count == 2 && db.committed_count == 1);
    assert(db.exec_order_count == 2 && db.exec_order[0] == 3 && db.exec_order[1] == 2);

    /* Missing down SQL rejected */
    migs[0].down_sql = NULL;
    assert(isurus_mig_plan_down(migs, 3, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_ERR_MISSING_DOWN_SQL);
    assert(bad == 1);

    printf("[PASS] test_up_idempotent_and_down\n");
}

static void test_checksum_drift_detection(void) {
    isurus_mig_t migs[] = {
        {"V001__create_users.sql", "CREATE TABLE users (id INT);", "DROP TABLE users;"},
        {"V002__create_posts.sql", "CREATE TABLE posts (id INT);", "DROP TABLE posts;"}
    };
    isurus_mig_step_t steps[4];
    isurus_mig_plan_t plan = {steps, 0, 4, ISURUS_MIG_DIR_UP};
    mock_db_t db;
    isurus_mig_callbacks_t cb = mock_callbacks();
    isurus_mig_exec_result_t res;
    uint64_t bad = 0;

    mock_db_init(&db);
    assert(isurus_mig_plan_up(migs, 2, db.committed, db.committed_count, 1, &plan, &bad) == ISURUS_MIG_OK);
    assert(isurus_mig_execute(&plan, &cb, &db, NULL, &res) == ISURUS_MIG_OK);
    assert(db.committed_count == 1);

    /* Case-insensitive hex check should pass */
    {
        size_t i;
        for (i = 0; i < 64; i++) {
            char c = db.committed_hashes[0][i];
            if (c >= 'a' && c <= 'f') {
                db.committed_hashes[0][i] = (char)(c - 'a' + 'A');
            }
        }
        assert(isurus_mig_verify_ledger(migs, 2, db.committed, db.committed_count, &bad) == ISURUS_MIG_OK);
    }

    /* Mutate already-applied V001 SQL -> drift must be detected */
    migs[0].up_sql = "CREATE TABLE users (id INT, email TEXT);";
    assert(isurus_mig_verify_ledger(migs, 2, db.committed, db.committed_count, &bad) == ISURUS_MIG_ERR_CHECKSUM_MISMATCH);
    assert(bad == 1);
    assert(isurus_mig_plan_up(migs, 2, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_ERR_CHECKSUM_MISMATCH);
    assert(bad == 1);
    assert(isurus_mig_plan_down(migs, 2, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_ERR_CHECKSUM_MISMATCH);
    assert(bad == 1);

    printf("[PASS] test_checksum_drift_detection\n");
}

static void test_rollback_on_sql_error(void) {
    isurus_mig_t migs[] = {
        {"V001__create_users.sql", "CREATE TABLE users (id INT);", "DROP TABLE users;"},
        {"V002__broken.sql", "CREATE TABLE broken (;", "DROP TABLE broken;"},
        {"V003__never_run.sql", "CREATE TABLE never_run (id INT);", "DROP TABLE never_run;"}
    };
    isurus_mig_step_t steps[4];
    isurus_mig_plan_t plan = {steps, 0, 4, ISURUS_MIG_DIR_UP};
    mock_db_t db;
    isurus_mig_callbacks_t cb = mock_callbacks();
    isurus_mig_exec_result_t res;
    uint64_t bad = 0;

    mock_db_init(&db);
    db.fail_exec_on_version = 2;

    assert(isurus_mig_plan_up(migs, 3, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_OK);
    assert(plan.count == 3);

    assert(isurus_mig_execute(&plan, &cb, &db, NULL, &res) == ISURUS_MIG_ERR_EXEC_SQL);
    assert(res.rolled_back);
    assert(res.failed_version == 2);
    assert(res.applied_count == 0);
    assert(db.begin_calls == 1 && db.rollback_calls == 1 && db.commit_calls == 0);
    assert(db.committed_count == 0);

    printf("[PASS] test_rollback_on_sql_error\n");
}

static void test_dry_run_and_per_tx(void) {
    isurus_mig_t migs[] = {
        {"V001__create_users.sql", "CREATE TABLE users (id INT);", "DROP TABLE users;"},
        {"V002__create_posts.sql", "CREATE TABLE posts (id INT);", "DROP TABLE posts;"}
    };
    isurus_mig_step_t steps[4];
    isurus_mig_plan_t plan = {steps, 0, 4, ISURUS_MIG_DIR_UP};
    mock_db_t db;
    isurus_mig_callbacks_t cb = mock_callbacks();
    isurus_mig_exec_opts_t opts;
    isurus_mig_exec_result_t res;
    uint64_t bad = 0;

    mock_db_init(&db);
    assert(isurus_mig_plan_up(migs, 2, db.committed, db.committed_count, 0, &plan, &bad) == ISURUS_MIG_OK);
    assert(plan.count == 2);

    /* Dry run invokes zero callbacks */
    opts.dry_run = true;
    opts.per_migration_tx = false;
    assert(isurus_mig_execute(&plan, &cb, &db, &opts, &res) == ISURUS_MIG_OK);
    assert(res.dry_run && res.planned_count == 2 && res.skipped_count == 2 && res.applied_count == 0);
    assert(db.begin_calls == 0 && db.exec_calls == 0 && db.record_calls == 0 &&
           db.commit_calls == 0 && db.rollback_calls == 0);

    /* Per-migration transaction mode opens/commits one tx per step */
    opts.dry_run = false;
    opts.per_migration_tx = true;
    assert(isurus_mig_execute(&plan, &cb, &db, &opts, &res) == ISURUS_MIG_OK);
    assert(res.applied_count == 2 && db.begin_calls == 2 && db.commit_calls == 2 && db.committed_count == 2);

    printf("[PASS] test_dry_run_and_per_tx\n");
}

int main(void) {
    test_sha256_vectors();
    test_filename_parsing();
    test_ordering_validation();
    test_up_idempotent_and_down();
    test_checksum_drift_detection();
    test_rollback_on_sql_error();
    test_dry_run_and_per_tx();
    printf("All db_migrate C99 tests passed!\n");
    return 0;
}
