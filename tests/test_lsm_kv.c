#include "isurus_rt.h"
#include "isurus_lsm_kv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define LSM_CHECK(cond, msg)                                                  \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void test_crc32c_vector(void) {
    static const uint8_t vec[] = "123456789";
    uint32_t crc = isurus_lsm_crc32c(vec, 9u);
    LSM_CHECK(crc == 0xE3069283u, "CRC32C check value for '123456789' must be 0xE3069283");
    LSM_CHECK(isurus_lsm_crc32c(vec, 0u) == 0u, "CRC32C of empty buffer must be 0");
    printf("[PASS] crc32c vector\n");
}

static void test_wal_encode_replay_and_recovery(void) {
    isurus_lsm_buf_t wal;
    isurus_lsm_memtable_t mt;
    isurus_lsm_wal_replay_report_t rep;
    const uint8_t* val = NULL;
    size_t val_len = 0u;
    size_t valid_after_2 = 0u;
    size_t valid_after_3 = 0u;
    isurus_lsm_status_t st;

    isurus_lsm_buf_init(&wal);
    isurus_lsm_memtable_init(&mt);

    st = isurus_lsm_wal_encode_record(&wal, ISURUS_LSM_OP_PUT, 1u,
                                      (const uint8_t*)"alpha", 5u,
                                      (const uint8_t*)"one", 3u);
    LSM_CHECK(st == ISURUS_LSM_OK, "wal encode PUT alpha");

    st = isurus_lsm_wal_encode_record(&wal, ISURUS_LSM_OP_PUT, 2u,
                                      (const uint8_t*)"beta", 4u,
                                      (const uint8_t*)"two", 3u);
    LSM_CHECK(st == ISURUS_LSM_OK, "wal encode PUT beta");
    valid_after_2 = wal.len;

    st = isurus_lsm_wal_encode_record(&wal, ISURUS_LSM_OP_DELETE, 3u,
                                      (const uint8_t*)"alpha", 5u,
                                      NULL, 0u);
    LSM_CHECK(st == ISURUS_LSM_OK, "wal encode DELETE alpha");
    valid_after_3 = wal.len;

    st = isurus_lsm_wal_encode_record(&wal, ISURUS_LSM_OP_PUT, 4u,
                                      (const uint8_t*)"gamma", 5u,
                                      (const uint8_t*)"three_long_val", 14u);
    LSM_CHECK(st == ISURUS_LSM_OK, "wal encode PUT gamma");

    /* 1. Full clean replay */
    {
        isurus_lsm_db_t db;
        isurus_lsm_db_init(&db);
        st = isurus_lsm_db_recover(&db, wal.data, wal.len, &rep);
        LSM_CHECK(st == ISURUS_LSM_OK, "clean WAL replay succeeds");
        LSM_CHECK(!rep.had_torn_tail, "clean WAL has no torn tail");
        LSM_CHECK(rep.records_replayed == 4u, "clean WAL replayed 4 records");
        LSM_CHECK(rep.valid_bytes == wal.len, "clean WAL valid_bytes == len");
        LSM_CHECK(rep.max_seq == 4u, "clean WAL max_seq == 4");
        LSM_CHECK(db.next_seq == 5u, "db.next_seq updated to 5");

        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"alpha", 5u, &val, &val_len) ==
                      ISURUS_LSM_NOT_FOUND,
                  "alpha deleted by WAL tombstone");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"beta", 4u, &val, &val_len) ==
                      ISURUS_LSM_OK &&
                      val_len == 3u && memcmp(val, "two", 3u) == 0,
                  "beta == 'two' after replay");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"gamma", 5u, &val, &val_len) ==
                      ISURUS_LSM_OK &&
                      val_len == 14u && memcmp(val, "three_long_val", 14u) == 0,
                  "gamma == 'three_long_val' after replay");
        isurus_lsm_db_free(&db);
    }

    /* 2. Torn tail in record HEADER (only 10 bytes of record 3 present) */
    {
        isurus_lsm_db_t db;
        isurus_lsm_db_init(&db);
        st = isurus_lsm_db_recover(&db, wal.data, valid_after_2 + 10u, &rep);
        LSM_CHECK(st == ISURUS_LSM_OK, "torn header stops cleanly");
        LSM_CHECK(rep.had_torn_tail, "torn header flagged");
        LSM_CHECK(rep.records_replayed == 2u, "replayed 2 complete records");
        LSM_CHECK(rep.valid_bytes == valid_after_2, "valid_bytes matches end of rec 2");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"alpha", 5u, &val, &val_len) ==
                      ISURUS_LSM_OK &&
                      val_len == 3u && memcmp(val, "one", 3u) == 0,
                  "alpha still live because torn DELETE was not applied");
        LSM_CHECK(db.next_seq == 3u, "next_seq restored to 3");
        isurus_lsm_db_free(&db);
    }

    /* 3. Torn tail in record PAYLOAD (header + key + partial value of record 4) */
    {
        isurus_lsm_db_t db;
        isurus_lsm_db_init(&db);
        st = isurus_lsm_db_recover(&db, wal.data, wal.len - 5u, &rep);
        LSM_CHECK(st == ISURUS_LSM_OK, "torn payload stops cleanly");
        LSM_CHECK(rep.had_torn_tail, "torn payload flagged");
        LSM_CHECK(rep.records_replayed == 3u, "replayed 3 complete records");
        LSM_CHECK(rep.valid_bytes == valid_after_3, "valid_bytes matches end of rec 3");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"gamma", 5u, &val, &val_len) ==
                      ISURUS_LSM_NOT_FOUND,
                  "torn gamma PUT not applied");
        isurus_lsm_db_free(&db);
    }

    /* 4. Corrupted middle record payload (bit flip in record 2) */
    {
        isurus_lsm_buf_t bad;
        isurus_lsm_db_t db;
        isurus_lsm_buf_init(&bad);
        isurus_lsm_db_init(&db);
        LSM_CHECK(isurus_lsm_buf_append(&bad, wal.data, wal.len) == ISURUS_LSM_OK,
                  "copy wal");
        /* Flip a byte inside record 2's value */
        bad.data[valid_after_2 - 1u] ^= 0x55u;
        st = isurus_lsm_db_recover(&db, bad.data, bad.len, &rep);
        LSM_CHECK(st == ISURUS_LSM_ERR_CORRUPT,
                  "corrupted middle record payload rejected");
        LSM_CHECK(rep.records_replayed == 1u, "stopped after record 1 before corruption");
        isurus_lsm_buf_free(&bad);
        isurus_lsm_db_free(&db);
    }

    /* 5. Corrupted magic in middle record */
    {
        isurus_lsm_buf_t bad;
        isurus_lsm_buf_init(&bad);
        LSM_CHECK(isurus_lsm_buf_append(&bad, wal.data, wal.len) == ISURUS_LSM_OK,
                  "copy wal");
        bad.data[valid_after_2] ^= 0xFFu;
        st = isurus_lsm_wal_replay(bad.data, bad.len, NULL, NULL, &rep);
        LSM_CHECK(st == ISURUS_LSM_ERR_CORRUPT, "bad magic in middle record rejected");
        LSM_CHECK(rep.records_replayed == 2u, "stopped right at corrupted record 3");
        isurus_lsm_buf_free(&bad);
    }

    isurus_lsm_memtable_free(&mt);
    isurus_lsm_buf_free(&wal);
    printf("[PASS] wal encode/replay + torn-tail + corruption detection\n");
}

static void test_memtable_crud_and_tombstones(void) {
    isurus_lsm_memtable_t mt;
    const uint8_t* val = NULL;
    size_t val_len = 0u;
    uint64_t seq = 0u;
    isurus_lsm_status_t st;

    isurus_lsm_memtable_init(&mt);

    st = isurus_lsm_memtable_put(&mt, (const uint8_t*)"k2", 2u,
                                 (const uint8_t*)"v2", 2u, 1u);
    LSM_CHECK(st == ISURUS_LSM_OK, "put k2");
    st = isurus_lsm_memtable_put(&mt, (const uint8_t*)"k1", 2u,
                                 (const uint8_t*)"v1", 2u, 2u);
    LSM_CHECK(st == ISURUS_LSM_OK, "put k1");
    st = isurus_lsm_memtable_put(&mt, (const uint8_t*)"k3", 2u,
                                 (const uint8_t*)"v3", 2u, 3u);
    LSM_CHECK(st == ISURUS_LSM_OK, "put k3");

    /* Verify sorted order */
    LSM_CHECK(mt.len == 3u, "memtable len == 3");
    LSM_CHECK(memcmp(mt.entries[0].key, "k1", 2u) == 0, "sorted[0] == k1");
    LSM_CHECK(memcmp(mt.entries[1].key, "k2", 2u) == 0, "sorted[1] == k2");
    LSM_CHECK(memcmp(mt.entries[2].key, "k3", 2u) == 0, "sorted[2] == k3");

    /* Overwrite with newer seq */
    st = isurus_lsm_memtable_put(&mt, (const uint8_t*)"k2", 2u,
                                 (const uint8_t*)"v2_new", 6u, 4u);
    LSM_CHECK(st == ISURUS_LSM_OK, "overwrite k2");
    st = isurus_lsm_memtable_get(&mt, (const uint8_t*)"k2", 2u, &val, &val_len, &seq, NULL);
    LSM_CHECK(st == ISURUS_LSM_OK && seq == 4u && val_len == 6u &&
                  memcmp(val, "v2_new", 6u) == 0,
              "k2 updated to v2_new");

    /* Older seq write is ignored */
    st = isurus_lsm_memtable_put(&mt, (const uint8_t*)"k2", 2u,
                                 (const uint8_t*)"stale", 5u, 1u);
    LSM_CHECK(st == ISURUS_LSM_OK, "stale write ignored cleanly");
    st = isurus_lsm_memtable_get(&mt, (const uint8_t*)"k2", 2u, &val, &val_len, &seq, NULL);
    LSM_CHECK(st == ISURUS_LSM_OK && seq == 4u && val_len == 6u,
              "k2 kept newer seq");

    /* Tombstone */
    st = isurus_lsm_memtable_del(&mt, (const uint8_t*)"k1", 2u, 5u);
    LSM_CHECK(st == ISURUS_LSM_OK, "del k1");
    st = isurus_lsm_memtable_get(&mt, (const uint8_t*)"k1", 2u, &val, &val_len, &seq, NULL);
    LSM_CHECK(st == ISURUS_LSM_TOMBSTONE && seq == 5u, "k1 is tombstone");

    /* Missing key */
    st = isurus_lsm_memtable_get(&mt, (const uint8_t*)"k9", 2u, &val, &val_len, NULL, NULL);
    LSM_CHECK(st == ISURUS_LSM_NOT_FOUND, "k9 not found");

    isurus_lsm_memtable_free(&mt);
    printf("[PASS] memtable CRUD + tombstones\n");
}

static void test_sstable_flush_and_binary_search(void) {
    isurus_lsm_memtable_t mt;
    isurus_lsm_sstable_t sst, reopened;
    char kbuf[32], vbuf[32];
    const uint8_t* val = NULL;
    size_t val_len = 0u;
    int i;
    isurus_lsm_status_t st;

    isurus_lsm_memtable_init(&mt);
    isurus_lsm_sstable_init(&sst);
    isurus_lsm_sstable_init(&reopened);

    for (i = 0; i < 40; i++) {
        int kn = snprintf(kbuf, sizeof(kbuf), "key_%03d", i * 2);
        int vn = snprintf(vbuf, sizeof(vbuf), "val_%03d", i * 2);
        st = isurus_lsm_memtable_put(&mt, (const uint8_t*)kbuf, (size_t)kn,
                                     (const uint8_t*)vbuf, (size_t)vn,
                                     (uint64_t)(i + 1));
        LSM_CHECK(st == ISURUS_LSM_OK, "populate memtable");
    }
    /* Tombstone on key_020 */
    st = isurus_lsm_memtable_del(&mt, (const uint8_t*)"key_020", 7u, 100u);
    LSM_CHECK(st == ISURUS_LSM_OK, "tombstone key_020");

    /* Flush with sparse interval = 4 -> 10 index entries */
    st = isurus_lsm_memtable_flush(&mt, &sst, 4u);
    LSM_CHECK(st == ISURUS_LSM_OK, "flush memtable to SSTable");
    LSM_CHECK(sst.entry_count == 40u, "sst entry_count == 40");
    LSM_CHECK(sst.index_count == 10u, "sst sparse index_count == 10");

    /* Reopen from raw bytes (validates CRC32C, magic, bounds, index rebuild) */
    st = isurus_lsm_sstable_open(&reopened, sst.buf.data, sst.buf.len);
    LSM_CHECK(st == ISURUS_LSM_OK, "sstable_open round-trip");
    LSM_CHECK(reopened.entry_count == 40u, "reopened entry_count == 40");
    LSM_CHECK(reopened.index_count == 10u, "reopened index_count == 10");

    for (i = 0; i < 40; i++) {
        int kn = snprintf(kbuf, sizeof(kbuf), "key_%03d", i * 2);
        int vn = snprintf(vbuf, sizeof(vbuf), "val_%03d", i * 2);
        st = isurus_lsm_sstable_get(&reopened, (const uint8_t*)kbuf, (size_t)kn,
                                    &val, &val_len, NULL, NULL);
        if (i * 2 == 20) {
            LSM_CHECK(st == ISURUS_LSM_TOMBSTONE, "key_020 returns tombstone");
        } else {
            LSM_CHECK(st == ISURUS_LSM_OK && val_len == (size_t)vn &&
                          memcmp(val, vbuf, (size_t)vn) == 0,
                      "sstable binary search hit matches");
        }
    }

    /* Missing keys: before first, between sparse blocks, after last */
    LSM_CHECK(isurus_lsm_sstable_get(&reopened, (const uint8_t*)"aaa", 3u,
                                     &val, &val_len, NULL, NULL) == ISURUS_LSM_NOT_FOUND,
              "key before first not found");
    LSM_CHECK(isurus_lsm_sstable_get(&reopened, (const uint8_t*)"key_015", 7u,
                                     &val, &val_len, NULL, NULL) == ISURUS_LSM_NOT_FOUND,
              "gap key not found");
    LSM_CHECK(isurus_lsm_sstable_get(&reopened, (const uint8_t*)"zzz", 3u,
                                     &val, &val_len, NULL, NULL) == ISURUS_LSM_NOT_FOUND,
              "key after last not found");

    /* Corrupt SSTable CRC */
    {
        isurus_lsm_sstable_t bad_sst;
        isurus_lsm_sstable_init(&bad_sst);
        sst.buf.data[ISURUS_LSM_SST_HDR_LEN + 20u] ^= 0x01u;
        LSM_CHECK(isurus_lsm_sstable_open(&bad_sst, sst.buf.data, sst.buf.len) ==
                      ISURUS_LSM_ERR_CORRUPT,
                  "corrupted SSTable rejected by CRC32C");
        isurus_lsm_sstable_free(&bad_sst);
    }

    isurus_lsm_sstable_free(&reopened);
    isurus_lsm_sstable_free(&sst);
    isurus_lsm_memtable_free(&mt);
    printf("[PASS] sstable flush + sparse index binary search + CRC\n");
}

static void test_compaction_and_range_scan(void) {
    isurus_lsm_db_t db;
    const uint8_t* val = NULL;
    size_t val_len = 0u;
    isurus_lsm_iter_t it;
    isurus_lsm_kv_view_t kv;
    const char* expected_keys[] = {"b", "c", "d", "e"};
    const char* expected_vals[] = {"b_v2", "c_v1", "d_v3", "e_v1"};
    size_t got = 0u;
    isurus_lsm_status_t st;

    isurus_lsm_db_init(&db);

    /* Batch 1 -> L0[0] (oldest) */
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"a", 1u, (const uint8_t*)"a_v1", 4u) ==
                  ISURUS_LSM_OK, "put a_v1");
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"b", 1u, (const uint8_t*)"b_v1", 4u) ==
                  ISURUS_LSM_OK, "put b_v1");
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"c", 1u, (const uint8_t*)"c_v1", 4u) ==
                  ISURUS_LSM_OK, "put c_v1");
    LSM_CHECK(isurus_lsm_db_flush(&db) == ISURUS_LSM_OK, "flush batch 1");

    /* Batch 2 -> L0[1] (shadows b, deletes a, adds d & e) */
    LSM_CHECK(isurus_lsm_db_del(&db, (const uint8_t*)"a", 1u) == ISURUS_LSM_OK, "del a");
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"b", 1u, (const uint8_t*)"b_v2", 4u) ==
                  ISURUS_LSM_OK, "put b_v2");
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"d", 1u, (const uint8_t*)"d_v1", 4u) ==
                  ISURUS_LSM_OK, "put d_v1");
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"e", 1u, (const uint8_t*)"e_v1", 4u) ==
                  ISURUS_LSM_OK, "put e_v1");
    LSM_CHECK(isurus_lsm_db_flush(&db) == ISURUS_LSM_OK, "flush batch 2");

    /* Live write in MemTable (shadows d) + add f */
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"d", 1u, (const uint8_t*)"d_v3", 4u) ==
                  ISURUS_LSM_OK, "put d_v3");
    LSM_CHECK(isurus_lsm_db_put(&db, (const uint8_t*)"f", 1u, (const uint8_t*)"f_v1", 4u) ==
                  ISURUS_LSM_OK, "put f_v1");

    /* Range scan across MemTable + L0[0] + L0[1] for [a, e] */
    st = isurus_lsm_iter_init(&it, &db, (const uint8_t*)"a", 1u, (const uint8_t*)"e", 1u);
    LSM_CHECK(st == ISURUS_LSM_OK, "iter init");
    while (isurus_lsm_iter_next(&it, &kv)) {
        LSM_CHECK(got < 4u, "no extra keys in range [a, e]");
        LSM_CHECK(kv.key_len == 1u && kv.key[0] == (uint8_t)expected_keys[got][0],
                  "range scan key matches expected sorted order");
        LSM_CHECK(kv.val_len == 4u && memcmp(kv.val, expected_vals[got], 4u) == 0,
                  "range scan value reflects newest version");
        got++;
    }
    LSM_CHECK(got == 4u, "range scan yielded exactly 4 live keys");
    isurus_lsm_iter_free(&it);

    /* Flush MemTable so all 3 SSTables are in L0 */
    LSM_CHECK(isurus_lsm_db_flush(&db) == ISURUS_LSM_OK, "flush batch 3");
    LSM_CHECK(db.level_counts[0] == 3u, "L0 has 3 tables");

    /* Compact L0 -> L1 (NOT bottommost: tombstone 'a' MUST be preserved) */
    LSM_CHECK(isurus_lsm_db_compact_level(&db, 0u) == ISURUS_LSM_OK, "compact L0->L1");
    LSM_CHECK(db.level_counts[0] == 0u && db.level_counts[1] == 1u, "L0 empty, L1 has 1");
    LSM_CHECK(isurus_lsm_sstable_get(&db.levels[1][0], (const uint8_t*)"a", 1u,
                                     &val, &val_len, NULL, NULL) == ISURUS_LSM_TOMBSTONE,
              "non-bottommost compaction preserves tombstone 'a'");
    LSM_CHECK(db.levels[1][0].entry_count == 6u, "L1 has 6 entries (a tombstone + b..f)");

    /* Compact down to bottommost level (ISURUS_LSM_MAX_LEVELS - 1) */
    {
        uint32_t lvl;
        for (lvl = 1u; lvl < ISURUS_LSM_MAX_LEVELS - 1u; lvl++) {
            LSM_CHECK(isurus_lsm_db_compact_level(&db, lvl) == ISURUS_LSM_OK,
                      "compact down one level");
        }
    }
    {
        uint32_t bot = ISURUS_LSM_MAX_LEVELS - 1u;
        LSM_CHECK(db.level_counts[bot] == 1u, "bottommost level has 1 merged table");
        LSM_CHECK(db.levels[bot][0].entry_count == 5u,
                  "bottommost compaction dropped expired tombstone 'a'");
        LSM_CHECK(isurus_lsm_sstable_get(&db.levels[bot][0], (const uint8_t*)"a", 1u,
                                         &val, &val_len, NULL, NULL) == ISURUS_LSM_NOT_FOUND,
                  "tombstone 'a' physically gone at bottommost level");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"b", 1u, &val, &val_len) ==
                      ISURUS_LSM_OK &&
                      val_len == 4u && memcmp(val, "b_v2", 4u) == 0,
                  "b == b_v2 after bottommost compaction");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"d", 1u, &val, &val_len) ==
                      ISURUS_LSM_OK &&
                      val_len == 4u && memcmp(val, "d_v3", 4u) == 0,
                  "d == d_v3 after bottommost compaction");
        LSM_CHECK(isurus_lsm_db_get(&db, (const uint8_t*)"f", 1u, &val, &val_len) ==
                      ISURUS_LSM_OK &&
                      val_len == 4u && memcmp(val, "f_v1", 4u) == 0,
                  "f == f_v1 after bottommost compaction");
    }

    isurus_lsm_db_free(&db);
    printf("[PASS] compaction (shadowing + bottommost tombstone drop) + range scan\n");
}

int main(void) {
    test_crc32c_vector();
    test_wal_encode_replay_and_recovery();
    test_memtable_crud_and_tombstones();
    test_sstable_flush_and_binary_search();
    test_compaction_and_range_scan();
    printf("ALL TESTS PASSED (%d checks)\n", g_checks);
    return 0;
}
