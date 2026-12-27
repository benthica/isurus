#include <iostream>
#include <string>

int main() {
    std::string s;
    std::size_t hits = 0;
    for (int i = 0; i < 20000; i++) {
        s += "abcdefgh";
        if (s.find("ghz") != std::string::npos) {
            hits++;
        }
    }
    std::cout << s.size() + hits << '\n';
    return 0;
}
