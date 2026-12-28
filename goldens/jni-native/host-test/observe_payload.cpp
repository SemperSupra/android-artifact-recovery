#include "payload_stats.h"

#include <iostream>
#include <vector>

// The driver accepts one binary vector on stdin, including the empty vector.
int main() {
    std::vector<std::uint8_t> bytes;
    char c;
    while (std::cin.get(c)) {
        if (bytes.size() == 4096) return 2;
        bytes.push_back(static_cast<std::uint8_t>(c));
    }
    if (!std::cin.eof()) return 1;
    const auto stats = aar::golden::analyze_payload(bytes.data(), bytes.size());
    std::cout << stats.fnv1a64 << ' ' << stats.length << ' ' << stats.zero_count
              << ' ' << stats.ascii_count << ' ' << stats.longest_run
              << ' ' << stats.distinct_bytes << '\n';
    return std::cout ? 0 : 1;
}
