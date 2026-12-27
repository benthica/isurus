#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    size_t cap = 60001;
    char *s = (char *)malloc(cap);
    if (!s) return 1;
    s[0] = '\0';
    size_t len = 0;
    for (int i = 0; i < 30000; i++) {
        memcpy(s + len, "ab", 2);
        len += 2;
        s[len] = '\0';
    }
    printf("%zu\n", len);
    free(s);
    return 0;
}
