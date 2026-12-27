#include <cstdint>
#include <iostream>

static int64_t collatz_steps(int64_t start) {
    int64_t n = start;
    int64_t steps = 0;
    while (n > 1) {
        n = (n % 2 == 0) ? (n / 2) : (3 * n + 1);
        steps++;
    }
    return steps;
}

int main() {
    int64_t total = 0;
    for (int64_t i = 1; i <= 5000000; i++) {
        total += collatz_steps(i);
    }
    std::cout << total << '\n';
    return 0;
}
