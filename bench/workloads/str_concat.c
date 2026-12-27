#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *build(int64_t appends, size_t *out_len) {
    size_t cap = 64, len = 0;
    char *s = (char *)malloc(cap);
    if (!s) exit(1);
    s[0] = '\0';
    for (int64_t i = 0; i < appends; i++) {
        if (len + 7 > cap) {
            cap *= 2;
            char *grown = (char *)realloc(s, cap);
            if (!grown) exit(1);
            s = grown;
        }
        memcpy(s + len, "abcdef", 7);
        len += 6;
    }
    *out_len = len;
    return s;
}

int main(void) {
    int64_t total = 0;
    for (int64_t round = 0; round < 2200; round++) {
        size_t len = 0;
        char *s = build(100000 + round, &len);
        total += (int64_t)len;
        free(s);
    }
    printf("%" PRId64 "\n", total);
    return 0;
}
