#include <stdint.h>
#include <stdio.h>

int main(void) {
    int64_t total = 0;
    for (int64_t i = 1; i <= 908; i++) {
        int64_t x = i;
        int64_t y = i + 19350;
        total += x * y;
    }
    printf("%lld\n", (long long)total);
    return 0;
}
