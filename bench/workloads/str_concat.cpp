#include <cstddef>
#include <iostream>
#include <string>

int main() {
    std::string s;
    for (int i = 0; i < 30000; i++) {
        s += "ab";
    }
    std::cout << s.size() << '\n';
    return 0;
}
