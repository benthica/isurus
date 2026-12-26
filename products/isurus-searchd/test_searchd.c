/* Comprehensive unit & integration test suite for isurus-searchd.
 *
 * Strict ISO C99, zero external deps, NO -lm.
 * Compile & run:
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -I runtime -I products/isurus-searchd \
 *      products/isurus-searchd/test_searchd.c -o /tmp/test_searchd && /tmp/test_searchd
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "searchd_core.h"

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_tests_passed++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

static void assert_valid_json(const char* s) {
    isurus_jsp_value_t* v = NULL;
    isurus_jsp_parse_error_t err;
    isurus_jsp_status_t st = isurus_jsp_parse(s, &v, &err);
    assert(st == ISURUS_JSP_OK && v != NULL);
    isurus_jsp_value_free(v);
}

static void test_lifecycle_and_crud(void) {
    isurus_searchd_t sd;
    const isurus_searchd_doc_t* d;

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_count(&sd) == 0u);

    assert(isurus_searchd_upsert(&sd, 1, "Alpha Cafe", "fresh espresso", 13.7563, 100.5018) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_count(&sd) == 1u);
    d = isurus_searchd_get(&sd, 1);
    assert(d != NULL);
    assert(strcmp(d->title, "Alpha Cafe") == 0);
    assert(strlen(d->geohash) == 7u);

    /* Update existing doc_id in place */
    assert(isurus_searchd_upsert(&sd, 1, "Alpha Roastery", "single origin pour over", 13.7796, 100.5446) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_count(&sd) == 1u);
    d = isurus_searchd_get(&sd, 1);
    assert(d != NULL && strcmp(d->title, "Alpha Roastery") == 0);
    assert(d->lat > 13.77);

    /* Remove */
    assert(isurus_searchd_remove(&sd, 1) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_count(&sd) == 0u);
    assert(isurus_searchd_get(&sd, 1) == NULL);
    assert(isurus_searchd_remove(&sd, 1) == ISURUS_SEARCHD_ERR_NOTFOUND);

    isurus_searchd_free(&sd);
}

static void test_bad_coords_and_rfc9457(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[8];
    char prob[ISURUS_SEARCHD_PROBLEM_BUF_SIZE];
    double nan_val = 0.0 / 0.0;
    double inf_val = 1.0 / 0.0;

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_load_demo_data(&sd) == ISURUS_SEARCHD_OK);

    /* Bad coordinates on upsert */
    assert(isurus_searchd_upsert(&sd, 999, "Bad Lat", "nope", 91.0, 100.0) == ISURUS_SEARCHD_ERR_BAD_GEO);
    assert(isurus_searchd_upsert(&sd, 999, "Bad Lon", "nope", 13.0, -181.0) == ISURUS_SEARCHD_ERR_BAD_GEO);
    assert(isurus_searchd_upsert(&sd, 999, "NaN", "nope", nan_val, 100.0) == ISURUS_SEARCHD_ERR_BAD_GEO);
    assert(isurus_searchd_upsert(&sd, 999, "Inf", "nope", 13.0, inf_val) == ISURUS_SEARCHD_ERR_BAD_GEO);

    /* Bad coordinates on search -> RFC 9457 Problem Details */
    memset(&q, 0, sizeof(q));
    q.query = "espresso";
    q.has_geo = true;
    q.lat = -95.0;
    q.lon = 100.5;
    q.radius_m = 5000.0;
    assert(isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, prob, sizeof(prob)) == ISURUS_SEARCHD_ERR_BAD_GEO);
    assert(strstr(prob, "urn:isurus:searchd:invalid-coordinates") != NULL);
    assert(strstr(prob, "\"status\":400") != NULL);
    assert_valid_json(prob);

    /* Negative radius -> RFC 9457 Problem Details */
    q.lat = 13.75;
    q.radius_m = -10.0;
    assert(isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, prob, sizeof(prob)) == ISURUS_SEARCHD_ERR_BAD_GEO);
    assert(strstr(prob, "urn:isurus:searchd:invalid-radius") != NULL);
    assert_valid_json(prob);

    /* Empty query & no geo -> RFC 9457 Problem Details */
    memset(&q, 0, sizeof(q));
    q.query = "";
    q.has_geo = false;
    assert(isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, prob, sizeof(prob)) == ISURUS_SEARCHD_ERR_BAD_QUERY);
    assert(strstr(prob, "urn:isurus:searchd:empty-query") != NULL);
    assert_valid_json(prob);

    isurus_searchd_free(&sd);
}

static void test_bm25_or_and_prefix(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[16];
    size_t total = 0u;
    int n;

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_load_demo_data(&sd) == ISURUS_SEARCHD_OK);

    /* OR query */
    memset(&q, 0, sizeof(q));
    q.query = "matcha noodles";
    q.mode = ISURUS_BM25_MODE_OR;
    n = isurus_searchd_search(&sd, &q, hits, 16, &total, NULL, NULL, 0);
    assert(n == 2 && total == 2u);
    assert((hits[0].doc_id == 104 && hits[1].doc_id == 105) ||
           (hits[0].doc_id == 105 && hits[1].doc_id == 104));
    assert(hits[0].distance_m < 0.0);

    /* AND query */
    q.query = "matcha espresso";
    q.mode = ISURUS_BM25_MODE_AND;
    n = isurus_searchd_search(&sd, &q, hits, 16, &total, NULL, NULL, 0);
    assert(n == 1 && total == 1u);
    assert(hits[0].doc_id == 104);

    /* Prefix query */
    q.query = "espr*";
    q.mode = ISURUS_BM25_MODE_OR;
    n = isurus_searchd_search(&sd, &q, hits, 16, &total, NULL, NULL, 0);
    assert(n >= 5);

    isurus_searchd_free(&sd);
}

static void test_geo_radius_and_ordering(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[16];
    int n, i;

    assert(isurus_searchd_init(&sd, 6) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_load_demo_data(&sd) == ISURUS_SEARCHD_OK);

    memset(&q, 0, sizeof(q));
    q.has_geo = true;
    q.lat = 13.7376; /* Sukhumvit Matcha Lab (104) */
    q.lon = 100.5604;
    q.radius_m = 4000.0;

    n = isurus_searchd_search(&sd, &q, hits, 16, NULL, NULL, NULL, 0);
    assert(n >= 2);
    assert(hits[0].doc_id == 104);
    assert(hits[0].distance_m < 1.0);

    for (i = 1; i < n; i++) {
        assert(hits[i].distance_m >= hits[i - 1].distance_m);
        assert(hits[i].distance_m <= 4000.0);
        assert(hits[i].doc_id != 108); /* Tokyo must be excluded */
        assert(strlen(hits[i].geohash) == 6u);
    }

    isurus_searchd_free(&sd);
}

static void test_hybrid_feature_flag_ab_ranking(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits_ctrl[8], hits_geo[8];
    isurus_searchd_weights_t w_ctrl, w_geo;
    int n_ctrl, n_geo;

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);

    /* Doc 1: very high BM25 relevance for "espresso", slightly further (~1500m) */
    assert(isurus_searchd_upsert(&sd, 1, "Espresso Espresso Espresso Roastery",
        "espresso bar espresso tasting espresso beans espresso club",
        13.7931, 100.5446) == ISURUS_SEARCHD_OK);

    /* Doc 2: lower BM25 relevance for "espresso", right at the query point (0m) */
    assert(isurus_searchd_upsert(&sd, 2, "Corner Bakery",
        "fresh bread croissants cakes tea milk juice water espresso",
        13.7796, 100.5446) == ISURUS_SEARCHD_OK);

    /* Background corpus so IDF gives real separation to TF differences */
    assert(isurus_searchd_upsert(&sd, 10, "City Park", "trees grass trail", 13.70, 100.50) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 11, "Book Store", "novels history art", 13.71, 100.51) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 12, "Noodle Shop", "ramen broth egg", 13.72, 100.52) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 13, "Art Gallery", "modern sculpture paint", 13.73, 100.53) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 14, "Yoga Studio", "breath stretch calm", 13.74, 100.54) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 15, "Music Hall", "jazz piano stage", 13.75, 100.55) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 16, "Flower Market", "roses orchids lotus", 13.76, 100.56) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 17, "Bike Shop", "frames tires helmets", 13.77, 100.57) == ISURUS_SEARCHD_OK);

    /* Pin explicit allow-list / deny-list or rule to force each variant deterministically */
    assert(isurus_ff_set_allow_variant(&sd.flags, ISURUS_SEARCHD_FLAG_KEY, "geo_heavy") == ISURUS_FF_OK);
    assert(isurus_ff_add_allow_subject(&sd.flags, ISURUS_SEARCHD_FLAG_KEY, "user-geo") == ISURUS_FF_OK);
    assert(isurus_ff_add_deny_subject(&sd.flags, ISURUS_SEARCHD_FLAG_KEY, "user-ctrl") == ISURUS_FF_OK);

    memset(&q, 0, sizeof(q));
    q.query = "espresso";
    q.mode = ISURUS_BM25_MODE_OR;
    q.has_geo = true;
    q.lat = 13.7796;
    q.lon = 100.5446;
    q.radius_m = 5000.0;

    q.subject_key = "user-ctrl";
    n_ctrl = isurus_searchd_search(&sd, &q, hits_ctrl, 8, NULL, &w_ctrl, NULL, 0);
    assert(n_ctrl == 2);
    assert(strcmp(w_ctrl.variant, "control") == 0);
    assert(w_ctrl.text_weight > w_ctrl.geo_weight);

    q.subject_key = "user-geo";
    n_geo = isurus_searchd_search(&sd, &q, hits_geo, 8, NULL, &w_geo, NULL, 0);
    assert(n_geo == 2);
    assert(strcmp(w_geo.variant, "geo_heavy") == 0);
    assert(w_geo.geo_weight > w_geo.text_weight);

    /* Under control (text-heavy), Doc 1 must beat Doc 2; under geo_heavy, Doc 2 must beat Doc 1. */
    assert(hits_ctrl[0].doc_id == 1);
    assert(hits_geo[0].doc_id == 2);

    /* Kill-switch falls back to default variant ("control") */
    assert(isurus_ff_set_kill_switch(&sd.flags, ISURUS_SEARCHD_FLAG_KEY, true) == ISURUS_FF_OK);
    q.subject_key = "user-geo";
    n_geo = isurus_searchd_search(&sd, &q, hits_geo, 8, NULL, &w_geo, NULL, 0);
    assert(n_geo == 2);
    assert(w_geo.reason == ISURUS_FF_REASON_KILL_SWITCH);
    assert(strcmp(w_geo.variant, "control") == 0);
    assert(hits_geo[0].doc_id == 1);

    isurus_searchd_free(&sd);
}

static void test_json_escaping_and_buffer_bounds(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[4];
    isurus_searchd_weights_t w;
    char json[4096];
    char tiny[16];
    size_t out_len = 0u;
    int n;

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert(&sd, 42, "Quote \"Test\" \\ Slash",
        "Line1\nLine2\tTab", 13.75, 100.50) == ISURUS_SEARCHD_OK);

    memset(&q, 0, sizeof(q));
    q.query = "quote";
    q.mode = ISURUS_BM25_MODE_OR;
    n = isurus_searchd_search(&sd, &q, hits, 4, NULL, &w, NULL, 0);
    assert(n == 1);

    assert(isurus_searchd_format_results_json(&q, &w, hits, (size_t)n, 1u,
                                              json, sizeof(json), &out_len) == ISURUS_SEARCHD_OK);
    assert(out_len == strlen(json));
    assert_valid_json(json);

    /* Buffer too small must return ERR_BUF_SMALL without overflowing */
    assert(isurus_searchd_format_results_json(&q, &w, hits, (size_t)n, 1u,
                                              tiny, sizeof(tiny), &out_len) == ISURUS_SEARCHD_ERR_BUF_SMALL);
    assert(isurus_searchd_format_problem_json(400, "urn:test", "Title", "Detail", "/x",
                                              tiny, sizeof(tiny), &out_len) == ISURUS_SEARCHD_ERR_BUF_SMALL);

    isurus_searchd_free(&sd);
}

static void test_thai_unspaced_and_cjk_search(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[8];
    char* toks;
    int n;

    /* Direct segmenter checks */
    toks = isurus_tfi_tokenize_alloc("กาแฟดริปเชียงใหม่", strlen("กาแฟดริปเชียงใหม่"), false);
    assert(toks != NULL);
    assert(strstr(toks, "กาแฟ") != NULL);
    assert(strstr(toks, "ดริป") != NULL);
    assert(strstr(toks, "เชียงใหม่") != NULL);
    free(toks);

    toks = isurus_tfi_tokenize_alloc("ร้านอาหารใกล้ฉัน", strlen("ร้านอาหารใกล้ฉัน"), false);
    assert(toks != NULL);
    assert(strstr(toks, "ร้านอาหาร") != NULL);
    assert(strstr(toks, "ใกล้ฉัน") != NULL);
    free(toks);

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert_ex(&sd, 201,
        "กาแฟดริปเชียงใหม่", "ร้านกาแฟคั่วสดบรรยากาศเงียบสงบในเมืองเชียงใหม่",
        "cafe", "กาแฟ,เชียงใหม่", 18.7883, 98.9853) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert_ex(&sd, 202,
        "ร้านอาหารใกล้ฉัน", "อาหารไทยอร่อยราคาถูกเปิดทุกวัน",
        "restaurant", "อาหาร,ไทย", 13.7563, 100.5018) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert_ex(&sd, 203,
        "ก๋วยเตี๋ยวเป็ด", "ก๋วยเตี๋ยวเป็ดรสเด็ดย่านหลักสี่",
        "restaurant", "ก๋วยเตี๋ยว,หลักสี่", 13.8878, 100.5790) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert_ex(&sd, 204,
        "東京カフェ", "渋谷のスペシャルティコーヒー",
        "cafe", "tokyo,cjk", 35.6595, 139.7004) == ISURUS_SEARCHD_OK);

    /* Unspaced Thai query matches exact doc first */
    memset(&q, 0, sizeof(q));
    q.query = "กาแฟดริปเชียงใหม่";
    q.mode = ISURUS_BM25_MODE_AND;
    n = isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, NULL, 0);
    assert(n == 1 && hits[0].doc_id == 201u);

    /* Sub-phrase unspaced Thai query */
    q.query = "ร้านอาหารใกล้ฉัน";
    q.mode = ISURUS_BM25_MODE_AND;
    n = isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, NULL, 0);
    assert(n == 1 && hits[0].doc_id == 202u);

    /* Partial Thai keyword */
    q.query = "เชียงใหม่";
    q.mode = ISURUS_BM25_MODE_OR;
    n = isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, NULL, 0);
    assert(n == 1 && hits[0].doc_id == 201u);

    /* CJK bigram search */
    q.query = "東京カフェ";
    q.mode = ISURUS_BM25_MODE_AND;
    n = isurus_searchd_search(&sd, &q, hits, 8, NULL, NULL, NULL, 0);
    assert(n == 1 && hits[0].doc_id == 204u);

    isurus_searchd_free(&sd);
}

static void test_fuzzy_typo_recovery(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits_exact[8], hits_fuzzy[8];
    int n_exact, n_fuzzy;

    assert(isurus_tfi_damerau_levenshtein("espreso", 7, "espresso", 8, 2) == 1);
    assert(isurus_tfi_damerau_levenshtein("mactha", 6, "matcha", 6, 2) == 1);
    assert(isurus_tfi_damerau_levenshtein("roastary", 8, "roastery", 8, 2) == 1);

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_load_demo_data(&sd) == ISURUS_SEARCHD_OK);

    /* Exact search misses typo "espreso" */
    memset(&q, 0, sizeof(q));
    q.query = "espreso";
    q.mode = ISURUS_BM25_MODE_OR;
    q.fuzzy = false;
    n_exact = isurus_searchd_search(&sd, &q, hits_exact, 8, NULL, NULL, NULL, 0);
    assert(n_exact == 0);

    /* Fuzzy search recovers "espresso" docs */
    q.fuzzy = true;
    n_fuzzy = isurus_searchd_search(&sd, &q, hits_fuzzy, 8, NULL, NULL, NULL, 0);
    assert(n_fuzzy >= 5);

    /* Score decay: exact "espresso" must score strictly higher than fuzzy "espreso" */
    q.query = "espresso";
    q.fuzzy = false;
    n_exact = isurus_searchd_search(&sd, &q, hits_exact, 8, NULL, NULL, NULL, 0);
    assert(n_exact >= 5);
    assert(hits_exact[0].bm25_score > hits_fuzzy[0].bm25_score);

    /* Transposition typo "mactha" -> "matcha" (doc 104) */
    q.query = "mactha";
    q.fuzzy = true;
    n_fuzzy = isurus_searchd_search(&sd, &q, hits_fuzzy, 8, NULL, NULL, NULL, 0);
    assert(n_fuzzy == 1 && hits_fuzzy[0].doc_id == 104u);

    isurus_searchd_free(&sd);
}

static void test_facet_aggregations(void) {
    isurus_searchd_t sd;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[8];
    isurus_searchd_facets_t facets;
    isurus_searchd_weights_t w;
    char json[8192];
    size_t total = 0u, jlen = 0u;
    int n;

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_load_demo_data(&sd) == ISURUS_SEARCHD_OK);

    memset(&q, 0, sizeof(q));
    q.query = "espresso";
    q.mode = ISURUS_BM25_MODE_OR;
    q.facets = "category,tag";
    q.limit = 2u; /* Verify facets count ALL matches (total), not just limit */

    n = isurus_searchd_search_ex(&sd, &q, hits, 8, &total, &w, &facets, NULL, 0);
    assert(n == 2 && total == 6u);
    assert(facets.group_count == 2u);
    assert(strcmp(facets.groups[0].field, "category") == 0);
    /* cafe has 4 matches among the 6 espresso docs: 101, 102, 104, 108 */
    assert(strcmp(facets.groups[0].buckets[0].value, "cafe") == 0);
    assert(facets.groups[0].buckets[0].count == 4u);
    assert(strcmp(facets.groups[1].field, "tag") == 0);
    assert(strcmp(facets.groups[1].buckets[0].value, "espresso") == 0);
    assert(facets.groups[1].buckets[0].count == 6u);

    assert(isurus_searchd_format_results_json_ex(&q, &w, &facets, hits, (size_t)n, total,
                                                 json, sizeof(json), &jlen) == ISURUS_SEARCHD_OK);
    assert(strstr(json, "\"facets\"") != NULL);
    assert(strstr(json, "\"category\"") != NULL);
    assert(strstr(json, "\"cafe\"") != NULL);
    assert_valid_json(json);

    isurus_searchd_free(&sd);
}

static void test_snapshot_save_reload_and_corruption(void) {
    char dir[] = "/tmp/isurus_searchd_snap_test_XXXXXX";
    char snap_path[256];
    char tmp_path[256];
    isurus_searchd_t sd, reloaded;
    isurus_searchd_query_t q;
    isurus_searchd_hit_t hits[8];
    isurus_searchd_facets_t facets;
    FILE* fp;
    struct stat st;
    int n;

    assert(mkdtemp(dir) != NULL);
    assert(isurus_tfi_build_path(dir, ISURUS_TFI_SNAP_FILENAME, snap_path, sizeof(snap_path)) == ISURUS_TFI_OK);
    assert(isurus_tfi_build_path(dir, ISURUS_TFI_SNAP_TMP_FILENAME, tmp_path, sizeof(tmp_path)) == ISURUS_TFI_OK);

    assert(isurus_searchd_init(&sd, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_load_demo_data(&sd) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_upsert_ex(&sd, 301, "กาแฟดริปเชียงใหม่",
        "เมล็ดกาแฟคั่วอ่อนคุณภาพดี", "cafe", "กาแฟ,ดริป", 18.7883, 98.9853) == ISURUS_SEARCHD_OK);

    assert(isurus_searchd_snapshot_save(&sd, dir) == ISURUS_SEARCHD_OK);
    assert(stat(snap_path, &st) == 0);
    assert(stat(tmp_path, &st) != 0); /* temp file must be atomically renamed away */

    /* Reload into fresh engine */
    assert(isurus_searchd_init(&reloaded, 7) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_snapshot_load(&reloaded, dir) == ISURUS_SEARCHD_OK);
    assert(isurus_searchd_count(&reloaded) == 9u);

    /* Thai search works after reload */
    memset(&q, 0, sizeof(q));
    q.query = "กาแฟดริปเชียงใหม่";
    q.mode = ISURUS_BM25_MODE_AND;
    q.facets = "category";
    n = isurus_searchd_search_ex(&reloaded, &q, hits, 8, NULL, NULL, &facets, NULL, 0);
    assert(n == 1 && hits[0].doc_id == 301u);
    assert(facets.group_count == 1u && facets.groups[0].buckets[0].count == 1u);

    /* Flip one byte inside payload -> CRC32 must detect corruption and leave reloaded intact */
    fp = fopen(snap_path, "r+b");
    assert(fp != NULL);
    assert(fseek(fp, (long)ISURUS_TFI_SNAP_HEADER_SIZE + 2L, SEEK_SET) == 0);
    {
        int ch = fgetc(fp);
        assert(ch != EOF);
        assert(fseek(fp, (long)ISURUS_TFI_SNAP_HEADER_SIZE + 2L, SEEK_SET) == 0);
        assert(fputc(ch ^ 0x55, fp) != EOF);
    }
    assert(fclose(fp) == 0);
    assert(isurus_searchd_snapshot_load(&reloaded, dir) == ISURUS_SEARCHD_ERR_CORRUPT);
    assert(isurus_searchd_count(&reloaded) == 9u); /* unchanged */

    /* Append trailing garbage -> must detect corruption */
    assert(isurus_searchd_snapshot_save(&sd, dir) == ISURUS_SEARCHD_OK);
    fp = fopen(snap_path, "ab");
    assert(fp != NULL);
    assert(fputc(0xAA, fp) != EOF);
    assert(fclose(fp) == 0);
    assert(isurus_searchd_snapshot_load(&reloaded, dir) == ISURUS_SEARCHD_ERR_CORRUPT);

    (void)unlink(snap_path);
    (void)rmdir(dir);
    isurus_searchd_free(&reloaded);
    isurus_searchd_free(&sd);
}

int main(void) {
    printf("Running isurus-searchd tests...\n");
    RUN_TEST(test_lifecycle_and_crud);
    RUN_TEST(test_bad_coords_and_rfc9457);
    RUN_TEST(test_bm25_or_and_prefix);
    RUN_TEST(test_geo_radius_and_ordering);
    RUN_TEST(test_hybrid_feature_flag_ab_ranking);
    RUN_TEST(test_json_escaping_and_buffer_bounds);
    RUN_TEST(test_thai_unspaced_and_cjk_search);
    RUN_TEST(test_fuzzy_typo_recovery);
    RUN_TEST(test_facet_aggregations);
    RUN_TEST(test_snapshot_save_reload_and_corruption);
    printf("All %d isurus-searchd tests PASSED.\n", g_tests_passed);
    return 0;
}
