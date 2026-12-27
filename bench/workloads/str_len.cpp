#include <cstdint>
#include <iostream>
#include <string>

int main() {
    std::string a(4096, 'x');
    std::string b(2048, 'y');
    uint64_t total = 0;
    for (int k = 0; k < 250000; k++) {
        total += a.size() + b.size();
    }
    std::cout << total << '\n';
    return 0;
}
