#include "isurus_rt.h"
#include "isurus_bm25_search.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define BM25_CHECK(cond, msg)                                                 \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static double bm25_abs(double x) {
    return x < 0.0 ? -x : x;
}

static void test_ln_accuracy(void) {
    static const struct {
        double x;
        double expected;
    } cases[] = {
        { 1.0,    0.0 },
        { 2.0,    0.6931471805599453 },
        { 0.5,   -0.6931471805599453 },
        { 2.7182818284590452, 1.0 },
        { 10.0,   2.302585092994046 },
        { 100.0,  4.605170185988092 },
        { 1000.0, 6.907755278982137 },
        { 0.001, -6.907755278982137 },
        { 1e-6,  -13.815510557964274 },
        { 1e9,    20.72326583694641 },
        { 1.5,    0.4054651081081644 },
        { 3.5,    1.252762968495368 }
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        double got = isurus_bm25_ln(cases[i].x);
        double err = bm25_abs(got - cases[i].expected);
        BM25_CHECK(err < 1e-6, "isurus_bm25_ln error must be < 1e-6");
    }
    BM25_CHECK(isurus_bm25_ln(0.0) == 0.0, "ln(0) returns 0.0 safely");
    BM25_CHECK(isurus_bm25_ln(-5.0) == 0.0, "ln(-5) returns 0.0 safely");
}

static void test_param_validation(void) {
    isurus_bm25_index_t idx;
    BM25_CHECK(isurus_bm25_init(NULL) == ISURUS_BM25_ERR_ARG, "init NULL rejected");
    BM25_CHECK(isurus_bm25_init_params(&idx, -0.1, 0.75) == ISURUS_BM25_ERR_ARG, "negative k1 rejected");
    BM25_CHECK(isurus_bm25_init_params(&idx, 1.2, -0.01) == ISURUS_BM25_ERR_ARG, "b < 0 rejected");
    BM25_CHECK(isurus_bm25_init_params(&idx, 1.2, 1.01) == ISURUS_BM25_ERR_ARG, "b > 1 rejected");
    BM25_CHECK(isurus_bm25_init_params(&idx, 1.5, 0.5) == ISURUS_BM25_OK, "valid custom params accepted");
    BM25_CHECK(idx.k1 == 1.5 && idx.b == 0.5, "custom k1 and b stored");
    BM25_CHECK(idx.doc_count == 0 && idx.avgdl == 0.0, "empty index starts at 0");
    isurus_bm25_free(&idx);
}

static void test_indexing_and_utf8(void) {
    isurus_bm25_index_t idx;
    isurus_bm25_result_t res[8];
    int n;

    BM25_CHECK(isurus_bm25_init(&idx) == ISURUS_BM25_OK, "init ok");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 1, "Isurus COMPILES to C99!") == ISURUS_BM25_OK, "add doc 1");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 2, "Hello สวัสดี world café") == ISURUS_BM25_OK, "add doc 2 utf8");
    BM25_CHECK(idx.doc_count == 2, "doc_count == 2");
    BM25_CHECK(bm25_abs(idx.avgdl - 4.0) < 1e-9, "avgdl == 4.0");

    /* ASCII case-folding */
    n = isurus_bm25_search(&idx, "compiles c99", ISURUS_BM25_MODE_AND, res, 8);
    BM25_CHECK(n == 1 && res[0].doc_id == 1, "ASCII case-folded query matches doc 1");

    /* UTF-8 byte-preserving matching */
    n = isurus_bm25_search(&idx, "สวัสดี", ISURUS_BM25_MODE_OR, res, 8);
    BM25_CHECK(n == 1 && res[0].doc_id == 2, "UTF-8 Thai token matches doc 2");

    n = isurus_bm25_search(&idx, "café", ISURUS_BM25_MODE_OR, res, 8);
    BM25_CHECK(n == 1 && res[0].doc_id == 2, "UTF-8 accented token matches doc 2");

    /* Punctuation & empty queries */
    n = isurus_bm25_search(&idx, "", ISURUS_BM25_MODE_OR, res, 8);
    BM25_CHECK(n == 0, "empty query returns 0");
    n = isurus_bm25_search(&idx, "   !!! --- *** ", ISURUS_BM25_MODE_OR, res, 8);
    BM25_CHECK(n == 0, "punctuation-only query returns 0");
    n = isurus_bm25_search(&idx, "nonexistent", ISURUS_BM25_MODE_OR, res, 8);
    BM25_CHECK(n == 0, "unknown term returns 0");

    isurus_bm25_free(&idx);
}

static void test_bm25_ranking_relevance(void) {
    isurus_bm25_index_t idx;
    isurus_bm25_result_t res[10];
    size_t total = 0;
    int n;

    BM25_CHECK(isurus_bm25_init(&idx) == ISURUS_BM25_OK, "init ok");

    /* Common term: "system" appears in all 4 docs. Rare term: "raft" appears only in doc 3. */
    BM25_CHECK(isurus_bm25_add_doc(&idx, 1, "system alpha beta gamma delta epsilon") == ISURUS_BM25_OK, "add 1");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 2, "system omega") == ISURUS_BM25_OK, "add 2");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 3, "system raft consensus") == ISURUS_BM25_OK, "add 3");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 4, "system alpha beta") == ISURUS_BM25_OK, "add 4");

    /* Rare term outranks common term */
    n = isurus_bm25_search(&idx, "system raft", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 4, "OR matches all 4 docs");
    BM25_CHECK(res[0].doc_id == 3, "doc with rare term 'raft' ranks first");
    BM25_CHECK(res[0].score > res[1].score, "rare term doc strictly outscores others");

    /* Length normalization: for common term 'system' (tf=1 in all), shortest doc (doc 2, len=2) ranks first */
    n = isurus_bm25_search(&idx, "system", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 4, "all 4 docs match 'system'");
    BM25_CHECK(res[0].doc_id == 2 && res[1].doc_id == 3 && res[2].doc_id == 4 && res[3].doc_id == 1,
               "length normalization orders shortest -> longest");

    /* Top-K truncation + total_matches */
    n = isurus_bm25_search_ex(&idx, "system", ISURUS_BM25_MODE_OR, res, 2, &total);
    BM25_CHECK(n == 2 && total == 4, "top-K truncates to 2 while reporting total_matches=4");
    BM25_CHECK(res[0].doc_id == 2 && res[1].doc_id == 3, "top-2 are highest scoring docs");

    /* Deterministic tie-breaking: (score desc, doc_id asc) */
    isurus_bm25_free(&idx);
    BM25_CHECK(isurus_bm25_init(&idx) == ISURUS_BM25_OK, "re-init ok");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 30, "exact match") == ISURUS_BM25_OK, "add 30");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 10, "exact match") == ISURUS_BM25_OK, "add 10");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 20, "exact match") == ISURUS_BM25_OK, "add 20");
    n = isurus_bm25_search(&idx, "exact", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 3 && res[0].doc_id == 10 && res[1].doc_id == 20 && res[2].doc_id == 30,
               "equal scores tie-break deterministically by doc_id asc");

    isurus_bm25_free(&idx);
}

static void test_and_or_and_prefix_modes(void) {
    isurus_bm25_index_t idx;
    isurus_bm25_result_t res[10];
    int n;

    BM25_CHECK(isurus_bm25_init(&idx) == ISURUS_BM25_OK, "init ok");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 1, "rust compiler backend") == ISURUS_BM25_OK, "add 1");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 2, "rust runtime memory") == ISURUS_BM25_OK, "add 2");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 3, "compile time checks") == ISURUS_BM25_OK, "add 3");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 4, "compiling fast code") == ISURUS_BM25_OK, "add 4");

    /* OR mode */
    n = isurus_bm25_search(&idx, "rust backend", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 2 && res[0].doc_id == 1 && res[1].doc_id == 2, "OR returns docs 1 and 2");

    /* AND mode */
    n = isurus_bm25_search(&idx, "rust backend", ISURUS_BM25_MODE_AND, res, 10);
    BM25_CHECK(n == 1 && res[0].doc_id == 1, "AND returns only doc 1");

    /* AND mode with one missing term */
    n = isurus_bm25_search(&idx, "rust nonexistent", ISURUS_BM25_MODE_AND, res, 10);
    BM25_CHECK(n == 0, "AND with missing term returns 0");

    /* Prefix search */
    n = isurus_bm25_search(&idx, "compil*", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 3, "prefix compil* matches compiler, compile, compiling");

    /* Prefix + AND */
    n = isurus_bm25_search(&idx, "rust compil*", ISURUS_BM25_MODE_AND, res, 10);
    BM25_CHECK(n == 1 && res[0].doc_id == 1, "AND with prefix matches only doc 1");

    isurus_bm25_free(&idx);
}

static void test_update_and_remove(void) {
    isurus_bm25_index_t idx;
    isurus_bm25_result_t res[10];
    int n;

    BM25_CHECK(isurus_bm25_init(&idx) == ISURUS_BM25_OK, "init ok");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 1, "apple banana") == ISURUS_BM25_OK, "add 1");
    BM25_CHECK(isurus_bm25_add_doc(&idx, 2, "apple cherry") == ISURUS_BM25_OK, "add 2");
    BM25_CHECK(idx.doc_count == 2 && bm25_abs(idx.avgdl - 2.0) < 1e-9, "initial stats");

    /* Update doc 1 (re-index) */
    BM25_CHECK(isurus_bm25_add_doc(&idx, 1, "date elderberry fig grape") == ISURUS_BM25_OK, "update 1");
    BM25_CHECK(idx.doc_count == 2, "doc_count unchanged on update");
    BM25_CHECK(bm25_abs(idx.avgdl - 3.0) < 1e-9, "avgdl updated to (4+2)/2 = 3.0");

    n = isurus_bm25_search(&idx, "banana", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 0, "old term 'banana' no longer matches after update");

    n = isurus_bm25_search(&idx, "elderberry", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 1 && res[0].doc_id == 1, "new term 'elderberry' matches doc 1");

    /* Remove doc 2 */
    BM25_CHECK(isurus_bm25_remove_doc(&idx, 2) == ISURUS_BM25_OK, "remove doc 2");
    BM25_CHECK(isurus_bm25_remove_doc(&idx, 2) == ISURUS_BM25_ERR_NOTFOUND, "double remove returns NOTFOUND");
    BM25_CHECK(isurus_bm25_remove_doc(&idx, 999) == ISURUS_BM25_ERR_NOTFOUND, "unknown remove returns NOTFOUND");
    BM25_CHECK(idx.doc_count == 1 && bm25_abs(idx.avgdl - 4.0) < 1e-9, "stats after removing doc 2");

    n = isurus_bm25_search(&idx, "cherry", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 0, "removed doc term no longer matches");

    /* Remove last doc */
    BM25_CHECK(isurus_bm25_remove_doc(&idx, 1) == ISURUS_BM25_OK, "remove doc 1");
    BM25_CHECK(idx.doc_count == 0 && idx.avgdl == 0.0, "empty stats after removing all docs");

    /* Re-add previously removed doc_id */
    BM25_CHECK(isurus_bm25_add_doc(&idx, 1, "phoenix rising") == ISURUS_BM25_OK, "re-add doc 1");
    n = isurus_bm25_search(&idx, "phoenix", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 1 && res[0].doc_id == 1, "re-added doc matches");
    n = isurus_bm25_search(&idx, "elderberry", ISURUS_BM25_MODE_OR, res, 10);
    BM25_CHECK(n == 0, "stale term from prior doc 1 version does not match");

    isurus_bm25_free(&idx);
}

int main(void) {
    /* Verify co-inclusion with isurus_rt.h works smoothly */
    isurus_str banner = "ok";
    BM25_CHECK(banner[0] == 'o', "co-inclusion with isurus_rt.h");

    test_ln_accuracy();
    test_param_validation();
    test_indexing_and_utf8();
    test_bm25_ranking_relevance();
    test_and_or_and_prefix_modes();
    test_update_and_remove();

    printf("test_bm25_search: PASS (%d checks)\n", g_checks);
    return 0;
}
