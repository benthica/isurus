#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_rt.h"

static void* worker(void* arg) {
    int id = *(int*)arg;
    for (int i = 0; i < 2000; i++) {
        size_t n = (size_t)((i + id * 17) % 128) + 1U;
        char* p = (char*)malloc(n + 1U);
        assert(p != NULL);
        memset(p, 'x', n);
        p[n] = '\0';
        isurus_str_own(p);
        assert(isurus_str_len(p) == (int64_t)n);
        assert(isurus_str_len(p) == (int64_t)n); /* TLS hit */
        assert(isurus_str_len(NULL) == 0);
        isurus_str_dec(p);
    }
    return NULL;
}

int main(void) {
    isurus_str_rc_mt = 1;
    /* Null and empty string */
    assert(isurus_str_len(NULL) == 0);
    assert(isurus_str_len("") == 0);
    assert(isurus_str_len("hello") == 5);
    assert(isurus_str_len("hello") == 5);

    /* Generation invalidation test: free + reuse via isurus_str_dec */
    char* a = (char*)malloc(64);
    memset(a, 'a', 10); a[10] = '\0';
    isurus_str_own(a);
    assert(isurus_str_len(a) == 10);
    assert(isurus_str_len(a) == 10);
    isurus_str_dec(a); /* bumps isurus_str_rc_len_gen and frees a */

    char* b = (char*)malloc(64);
    memset(b, 'b', 42); b[42] = '\0';
    isurus_str_own(b);
    assert(isurus_str_len(b) == 42);
    assert(isurus_str_len(b) == 42);
    isurus_str_dec(b);

    /* Eviction test (>4 strings) */
    const char* s[6] = {"a", "bb", "ccc", "dddd", "eeeee", "ffffff"};
    for (int r = 0; r < 10; r++) {
        for (int i = 0; i < 6; i++) {
            assert(isurus_str_len(s[i]) == i + 1);
        }
    }

    /* Multi-threaded stress */
    pthread_t th[4];
    int ids[4] = {1, 2, 3, 4};
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, worker, &ids[i]) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);

    printf("ALL_TESTS_PASS (sizeof(tls)=%zu)\n", sizeof(isurus_str_len_tls_cache));
    return 0;
}
