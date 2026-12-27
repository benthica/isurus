#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *make_str(size_t len) {
    char *s = (char *)malloc(len + 1);
    if (!s) return NULL;
    memset(s, 'x', len);
    s[len] = '\0';
    return s;
}

int main(void) {
    char *a = make_str(4096);
    char *b = make_str(2048);
    if (!a || !b) return 1;
    uint64_t total = 0;
    for (int k = 0; k < 250000; k++) {
        total += (uint64_t)strlen(a) + (uint64_t)strlen(b);
    }
    printf("%llu\n", (unsigned long long)total);
    free(a);
    free(b);
    return 0;
}
