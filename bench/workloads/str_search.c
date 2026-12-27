#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    size_t cap = 64, len = 0, hits = 0;
    char *s = (char *)malloc(cap);
    if (!s) return 1;
    s[0] = '\0';
    for (int i = 0; i < 20000; i++) {
        if (len + 9 > cap) {
            cap *= 2;
            char *grown = (char *)realloc(s, cap);
            if (!grown) return 1;
            s = grown;
        }
        memcpy(s + len, "abcdefgh", 9);
        len += 8;
        if (strstr(s, "ghz") != NULL) hits++;
    }
    printf("%zu\n", len + hits);
    free(s);
    return 0;
}
