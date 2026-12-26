#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "isurus_heap_prof.h"

static void test_basic_alloc_free(void) {
    isurus_hp_stats_t st;
    void* a;
    void* b;

    isurus_hp_reset();
    a = ISURUS_HP_MALLOC(64, "vec_i64");
    b = ISURUS_HP_MALLOC(192, "map_str_i64");
    assert(a != NULL && b != NULL);

    isurus_hp_stats(&st);
    assert(st.total_allocs == 2);
    assert(st.total_frees == 0);
    assert(st.live_allocs == 2);
    assert(st.live_bytes == 256);
    assert(st.peak_bytes == 256);
    assert(st.total_bytes_allocated == 256);

    ISURUS_HP_FREE(a);
    isurus_hp_stats(&st);
    assert(st.live_allocs == 1);
    assert(st.live_bytes == 192);
    assert(st.peak_bytes == 256);

    ISURUS_HP_FREE(b);
    ISURUS_HP_FREE(NULL);
    isurus_hp_stats(&st);
    assert(st.total_allocs == 2);
    assert(st.total_frees == 2);
    assert(st.live_allocs == 0);
    assert(st.live_bytes == 0);
    assert(st.peak_bytes == 256);
}

static void test_calloc_and_realloc(void) {
    isurus_hp_stats_t st;
    unsigned char* buf;
    size_t i;

    isurus_hp_reset();
    buf = (unsigned char*)ISURUS_HP_CALLOC(32, sizeof(unsigned char), "str_buf");
    assert(buf != NULL);
    for (i = 0; i < 32; i++) {
        assert(buf[i] == 0);
    }

    /* Grow */
    buf = (unsigned char*)ISURUS_HP_REALLOC(buf, 128, "str_buf_grown");
    assert(buf != NULL);
    isurus_hp_stats(&st);
    assert(st.live_allocs == 1);
    assert(st.live_bytes == 128);
    assert(st.peak_bytes == 128);

    /* Shrink */
    buf = (unsigned char*)ISURUS_HP_REALLOC(buf, 16, NULL);
    assert(buf != NULL);
    isurus_hp_stats(&st);
    assert(st.live_allocs == 1);
    assert(st.live_bytes == 16);
    assert(st.peak_bytes == 128);

    /* realloc(ptr, 0) frees */
    buf = (unsigned char*)ISURUS_HP_REALLOC(buf, 0, "ignored");
    assert(buf == NULL);
    isurus_hp_stats(&st);
    assert(st.live_allocs == 0);
    assert(st.live_bytes == 0);

    /* realloc(NULL, sz) allocates */
    buf = (unsigned char*)ISURUS_HP_REALLOC(NULL, 48, "from_null");
    assert(buf != NULL);
    isurus_hp_stats(&st);
    assert(st.live_allocs == 1);
    assert(st.live_bytes == 48);
    ISURUS_HP_FREE(buf);
}

static void test_reports_and_leak_detection(void) {
    FILE* txt;
    FILE* js;
    char buf[1024];
    void* leak;
    isurus_hp_stats_t st;

    isurus_hp_reset();
    leak = ISURUS_HP_MALLOC(77, "sample_leak_tag");
    assert(leak != NULL);

    txt = tmpfile();
    assert(txt != NULL);
    isurus_hp_dump_report(txt);
    assert(fseek(txt, 0, SEEK_SET) == 0);
    memset(buf, 0, sizeof(buf));
    assert(fread(buf, 1, sizeof(buf) - 1, txt) > 0);
    fclose(txt);
    assert(strstr(buf, "live_allocs=1") != NULL);
    assert(strstr(buf, "live_bytes=77") != NULL);
    assert(strstr(buf, "sample_leak_tag") != NULL);

    js = tmpfile();
    assert(js != NULL);
    isurus_hp_dump_json(js);
    assert(fseek(js, 0, SEEK_SET) == 0);
    memset(buf, 0, sizeof(buf));
    assert(fread(buf, 1, sizeof(buf) - 1, js) > 0);
    fclose(js);
    assert(strstr(buf, "\"enabled\":true") != NULL);
    assert(strstr(buf, "\"live_bytes\":77") != NULL);
    assert(strstr(buf, "\"tag\":\"sample_leak_tag\"") != NULL);

    ISURUS_HP_FREE(leak);
    isurus_hp_stats(&st);
    assert(st.live_allocs == 0);
    assert(st.live_bytes == 0);
}

static void test_table_growth(void) {
    enum { N = 400 };
    void* ptrs[N];
    size_t expected = 0;
    int i;
    isurus_hp_stats_t st;

    isurus_hp_reset();
    for (i = 0; i < N; i++) {
        size_t sz = (size_t)(i + 1) * 4U;
        ptrs[i] = ISURUS_HP_MALLOC(sz, "growth");
        assert(ptrs[i] != NULL);
        expected += sz;
    }
    isurus_hp_stats(&st);
    assert(st.live_allocs == N);
    assert(st.live_bytes == expected);
    assert(st.peak_bytes == expected);

    for (i = 0; i < N; i++) {
        ISURUS_HP_FREE(ptrs[i]);
    }
    isurus_hp_stats(&st);
    assert(st.live_allocs == 0);
    assert(st.live_bytes == 0);
    assert(st.peak_bytes == expected);
}

int main(void) {
    test_basic_alloc_free();
    test_calloc_and_realloc();
    test_reports_and_leak_detection();
    test_table_growth();
    isurus_hp_shutdown();
    printf("test_heap_prof: ALL PASSED\n");
    return 0;
}
