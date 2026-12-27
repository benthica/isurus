#include <cstdint>
#include <iostream>

int main() {
    int64_t total = 0;
    for (int64_t i = 1; i <= 908; i++) {
        int64_t x = i;
        int64_t y = i + 19350;
        total += x * y;
    }
    std::cout << total << '\n';
    return 0;
}
