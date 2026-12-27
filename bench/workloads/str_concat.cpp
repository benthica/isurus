#include <cstdint>
#include <iostream>
#include <string>

static std::string build(int64_t appends) {
    std::string s;
    for (int64_t i = 0; i < appends; i++) {
        s += "abcdef";
    }
    return s;
}

int main() {
    int64_t total = 0;
    for (int64_t round = 0; round < 2200; round++) {
        total += static_cast<int64_t>(build(100000 + round).size());
    }
    std::cout << total << '\n';
    return 0;
}
