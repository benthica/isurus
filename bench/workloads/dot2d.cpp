#include <cstdint>
#include <iostream>

int main() {
    int64_t sum = 0;
    for (int64_t i = 0; i < 18000; i++) {
        for (int64_t j = 0; j < 18000; j++) {
            sum += ((i * 3 + j) % 97) * ((j * 5 + i) % 89);
        }
    }
    std::cout << sum << '\n';
    return 0;
}
